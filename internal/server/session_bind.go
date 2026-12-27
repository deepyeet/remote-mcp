package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// Session binding limits. Session IDs are SDK-generated opaque tokens
// (UUID-shaped in practice); 256 bytes is generous headroom while
// keeping a presented/issued header from becoming unbounded map keys.
const (
	maxSessionIDBytes = 256
	maxBoundSessions  = 1024
	// maxSessionsPerPrincipal bounds one principal's share of the
	// global cap (bindings plus in-flight reservations), so a single
	// authenticated caller looping initialize — failed, abandoned or
	// successful — cannot exhaust the table for every other
	// principal. 64 concurrent sessions per node identity is far
	// above any real connector's needs.
	maxSessionsPerPrincipal = 64
	// maxPrincipalBytes bounds the WhoIs-derived principal string.
	// A node FQDN (253) plus a user login (254) plus separators
	// already exceeds 512, and a tag-only identity joins every
	// tag, so the cap is generous; Auth validates the components
	// and the total against this same bound before the binder.
	maxPrincipalBytes = 4096
	// maxInitializeCaptureBytes bounds the response tee used to tell
	// a successful initialize from a failed one. The initialize
	// result is a few hundred bytes; anything larger is bound
	// anyway (fail secure) rather than left unbound.
	maxInitializeCaptureBytes = 1 << 20
)

// SessionIdleTimeout is the idle lifetime of an MCP session. main
// passes it to the SDK as StreamableHTTPOptions.SessionTimeout so the
// SDK actually closes idle sessions, and the binder expires bindings
// on the same clock: a binding idle past the timeout is a tombstone
// (owner 404, others 403) only until the SDK session is certainly
// closed (timeout plus a grace margin), after which it is pruned and
// its cap slot freed. Without the SDK timeout, abandoned sessions
// and their tombstones would accumulate to the cap and stay there.
const SessionIdleTimeout = 24 * time.Hour

// sessionBindingGrace is how long past SessionIdleTimeout a tombstone
// is retained before pruning. The SDK timer resets when a POST
// completes; the binder refreshes lastSeen at POST start and again
// at POST completion (GET/DELETE neither pause nor reset the SDK
// timer, so they never refresh lastSeen either), so by
// lastSeen+timeout the SDK session is closed or closing. The grace
// covers timer/scheduling skew only.
const sessionBindingGrace = 5 * time.Minute

// sessionBinding is the creating principal plus the document access
// resolved for that request. Both are bound: a session's tool surface
// is fixed at registration time (getServer runs per new session), so
// if the same principal later resolves to a different access — a
// WhoIs tag appearing or disappearing, a rule change across a
// restart-free config path — reusing the session would either keep a
// downgraded principal's full tool list or strand an upgraded
// principal on the read surface. Either mismatch is 403 and the
// client re-initializes at its current access.
type sessionBinding struct {
	principal string
	access    protocol.DocumentAccess
	lastSeen  time.Time
	// terminated marks a binding whose session ended (owner
	// DELETE or a 404) while POSTs for it were still in flight.
	// It is retained — counting toward both caps — until the
	// last in-flight POST completes, so the ending cannot free
	// a cap slot that a completion then rebinds past the cap,
	// and other principals keep getting 403 (the owner 404)
	// instead of pass-through to a possibly-live session.
	terminated bool
}

// SessionBinder binds each Mcp-Session-Id to the principal and
// resolved document access that created it (plan section 3.4 / M-24).
// Stateful MCP sessions otherwise carry the tool surface chosen at
// registration time: without binding, a second authenticated
// principal presenting someone else's session ID would inherit their
// document access. A mismatch is rejected 403 before the request
// reaches the MCP handler. The one exception is DELETE by the
// owning principal after its access changed: terminating its own
// session exposes no tool surface, and refusing would strand the
// session (and its cap slot) until idle expiry.
//
// Only session IDs issued by a successful initialize are bound. The
// SDK creates the session (and sets the header) before validating
// the initialize request, then closes the session when
// initialization fails; binding that dead ID would retain a useless
// entry per failed attempt until cap exhaustion. So a
// session-creating POST's response is inspected: a JSON-RPC error,
// or a 202/no-result JSON/SSE response, is a failed initialize and
// is not retained. A presented ID the binder has never seen is
// passed through so the SDK can answer its own 404 (session expired
// / server restarted), which clients use as the re-initialize
// signal; binding unknown IDs would let a caller pre-claim an ID.
// Bindings end on DELETE and on a 404 response, mirroring the SDK
// session lifecycle: dropped at once when no POST is in flight,
// otherwise marked terminated and dropped when the last in-flight
// POST completes.
//
// In-flight requests hold a refcount on the presented ID and a
// binding is never pruned while a request for it is in flight,
// mirroring the SDK, whose idle timer pauses during a POST
// (startPOST/endPOST refs) and only restarts when it completes.
// Without the refcount a POST slower than ttl+grace would have its
// binding pruned mid-flight by another request, leaving the still
// live SDK session unknown to the binder — pass-through for any
// principal. A concurrent DELETE/404 under an in-flight POST marks
// the binding terminated instead of dropping it: completion never
// rebinds or refreshes a terminated (or vanished) binding, because
// reinserting at completion bypassed both caps — the DELETE freed
// the slot, new sessions filled it, and the completion rebind
// landed past the cap, repeatably per cycle. The terminated entry
// keeps counting toward both caps until the last in-flight POST
// completes and drops it.
//
// Bounds: at most maxBoundSessions bindings globally and
// maxSessionsPerPrincipal per principal, in both cases counting
// in-flight reservations so a burst of concurrent initializes cannot
// issue unbound sessions past a cap; a new-session request at a cap
// is 503 rather than issued unbound. Only a POST with no presented
// ID can create a session (the SDK 404s an unknown presented ID),
// so only that shape reserves; a stale-ID request at the cap still
// gets the SDK's 404 re-initialize signal, never a 503. A binding
// idle for
// SessionIdleTimeout expires: the owner gets 404 (re-initialize) and
// any other principal/access still gets 403, until the tombstone is
// pruned after the grace margin (the SDK session is closed by then,
// so the ID is unknown to both layers and reissue of the same ID
// binds cleanly to its new creator). Tombstones count toward both
// caps until pruned, so memory stays bounded.
type SessionBinder struct {
	mu              sync.Mutex
	sessions        map[string]sessionBinding
	inflight        map[string]int // POSTs in flight per presented ID
	pending         int            // reserved slots, all principals
	pendingBy       map[string]int // reserved slots per principal
	ttl             time.Duration
	grace           time.Duration
	max             int
	maxPerPrincipal int
	now             func() time.Time
}

func NewSessionBinder() *SessionBinder {
	return &SessionBinder{
		sessions:        map[string]sessionBinding{},
		inflight:        map[string]int{},
		pendingBy:       map[string]int{},
		ttl:             SessionIdleTimeout,
		grace:           sessionBindingGrace,
		max:             maxBoundSessions,
		maxPerPrincipal: maxSessionsPerPrincipal,
		now:             time.Now,
	}
}

func sessionAuditID(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:8])
}

// validSessionID reports whether id is a plausible SDK session token:
// 1..256 printable ASCII bytes, no whitespace or controls. Anything
// else in the header is rejected before it can reach the SDK or the
// binding map.
func validSessionID(id string) bool {
	if len(id) == 0 || len(id) > maxSessionIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// pruneLocked drops tombstones idle past ttl+grace. The SDK session
// is closed by then (SessionIdleTimeout), so dropping the binding
// cannot expose a live session as "unknown" — unless a request for
// it is still in flight: the SDK idle timer pauses during a POST,
// so a slow request's session outlives lastSeen+ttl+grace and its
// binding must too. Caller holds mu.
func (b *SessionBinder) pruneLocked(now time.Time) {
	for id, binding := range b.sessions {
		if b.inflight[id] == 0 &&
			now.Sub(binding.lastSeen) > b.ttl+b.grace {
			delete(b.sessions, id)
		}
	}
}

// Wrap returns middleware enforcing the binding. It must run inside
// Auth, which puts the principal and resolved access in the request
// context.
func (b *SessionBinder) Wrap(audit *Audit, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal := mcpserver.Principal(r.Context())
		if principal == "" || len(principal) > maxPrincipalBytes {
			audit.Event("session_bind_reject", map[string]any{"reason": "missing principal"})
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		access := mcpserver.DocumentAccess(r.Context())
		presentedValues := r.Header.Values("Mcp-Session-Id")
		if len(presentedValues) > 1 {
			audit.Event("session_bind_reject", map[string]any{
				"principal": principal, "reason": "duplicate session header",
			})
			http.Error(w, "bad request: duplicate Mcp-Session-Id", http.StatusBadRequest)
			return
		}
		presented := r.Header.Get("Mcp-Session-Id")
		if presented != "" && !validSessionID(presented) {
			audit.Event("session_bind_reject", map[string]any{
				"principal": principal, "reason": "invalid session header",
			})
			http.Error(w, "bad request: invalid Mcp-Session-Id", http.StatusBadRequest)
			return
		}
		now := b.now()
		known := false
		ownDelete := false
		heldInflight := false
		if presented != "" {
			b.mu.Lock()
			b.pruneLocked(now)
			binding, ok := b.sessions[presented]
			known = ok
			// The owning principal may always DELETE its own
			// session, even after its resolved access changed
			// or the binding expired: termination exposes no
			// tool surface and frees the cap slot.
			ownDelete = known && binding.principal == principal &&
				r.Method == http.MethodDelete
			if known && !ownDelete &&
				(binding.principal != principal || binding.access != access) {
				b.mu.Unlock()
				reason := "principal mismatch"
				if binding.principal == principal {
					reason = "document access mismatch"
				}
				audit.Event("session_bind_reject", map[string]any{
					"principal": principal, "owner": binding.principal,
					"access": string(access), "bound_access": string(binding.access),
					"session": sessionAuditID(presented), "reason": reason,
				})
				http.Error(w, "forbidden: session belongs to another principal or access level", http.StatusForbidden)
				return
			}
			// A terminated binding's session is already gone
			// (DELETE/404 under a still in-flight POST): the
			// owner gets the 404 re-initialize signal at once
			// rather than pass-through, and the request holds
			// no refcount and refreshes nothing, so it cannot
			// extend the terminated entry's retention. The
			// owning principal's DELETE still passes through.
			if known && binding.terminated && !ownDelete {
				b.mu.Unlock()
				audit.Event("session_bind_expired", map[string]any{
					"principal": principal, "access": string(access),
					"session": sessionAuditID(presented),
					"reason":  "terminated",
				})
				http.Error(w, "session expired: re-initialize", http.StatusNotFound)
				return
			}
			// A POST already in flight pauses the SDK idle
			// timer, so the session is live however old
			// lastSeen looks; never expire under it.
			if known && !ownDelete && b.inflight[presented] == 0 &&
				now.Sub(binding.lastSeen) > b.ttl {
				b.mu.Unlock()
				audit.Event("session_bind_expired", map[string]any{
					"principal": principal, "access": string(access),
					"session": sessionAuditID(presented),
				})
				http.Error(w, "session expired: re-initialize", http.StatusNotFound)
				return
			}
			if known && r.Method == http.MethodPost {
				// Only a POST refreshes lastSeen: GET/DELETE
				// neither pause nor reset the SDK idle timer,
				// so refreshing on them would keep the binding
				// (and its cap slot, and the tombstone 403s)
				// alive past the SDK session's death — a GET
				// stream completing after expiry would
				// resurrect the tombstone outright.
				binding.lastSeen = now
				b.sessions[presented] = binding
				// Hold the binding against pruning until
				// this POST completes, however long it
				// runs. GET/DELETE hold no refcount.
				b.inflight[presented]++
				heldInflight = true
			}
			b.mu.Unlock()
		}
		if heldInflight {
			defer b.releaseInflight(presented)
		}
		// Only a POST with no presented ID can create a session:
		// the SDK looks a presented ID up and 404s when it is
		// unknown, stale-ID re-initialize included, so reserving
		// for a presented ID would only turn that 404 into a
		// 503 at the cap. Reserve a slot (global and
		// per-principal) for the creating shape only; GET and
		// DELETE never issue, and a known session's POST reuses
		// its binding, so existing sessions stay usable at the
		// cap.
		reserved := false
		if r.Method == http.MethodPost && presented == "" {
			if !b.reserve(principal) {
				audit.Event("session_bind_reject", map[string]any{
					"principal": principal, "reason": "session capacity",
				})
				http.Error(w, "session capacity reached", http.StatusServiceUnavailable)
				return
			}
			reserved = true
			defer b.release(principal)
		}
		rec := &sessionCaptureWriter{ResponseWriter: w, capture: reserved}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		// Refresh the presented binding at POST completion too:
		// the SDK idle timer resets when the POST ends, so
		// lastSeen must not lag a long-running request into
		// premature pruning. GET/DELETE completions refresh
		// nothing (they do not reset the SDK timer). A binding
		// terminated under this request (concurrent DELETE or
		// 404) is never refreshed or rebound: it stays
		// terminated, counting toward both caps, until the
		// last in-flight POST completes and drops it. A
		// binding now owned by another principal/access is
		// never overwritten, and a vanished binding is not
		// resurrected — reinserting here bypassed both caps.
		if known && presented != "" && !ownDelete &&
			r.Method == http.MethodPost &&
			status != http.StatusNotFound {
			b.mu.Lock()
			if binding, ok := b.sessions[presented]; ok &&
				!binding.terminated &&
				binding.principal == principal && binding.access == access {
				binding.lastSeen = b.now()
				b.sessions[presented] = binding
			}
			b.mu.Unlock()
		}
		// Bind newly issued session IDs to their creating principal
		// and resolved access, but only for a successful
		// initialize: the SDK sets the header before validating
		// initialize and closes the session on failure, so a
		// failed attempt's ID is dead and retaining it only
		// burns cap. An invalid issued ID is not bound either:
		// the header check above rejects it on the next request,
		// so it can never be used unbound.
		if status < 400 {
			for _, issued := range rec.Header().Values("Mcp-Session-Id") {
				if issued == presented && known {
					continue // echo of the presented binding
				}
				if !validSessionID(issued) {
					audit.Event("session_bind_conflict", map[string]any{
						"principal": principal, "reason": "invalid issued session id",
					})
					continue
				}
				if reserved && !initializeSucceeded(rec, status) {
					audit.Event("session_bind_failed_initialize", map[string]any{
						"principal": principal, "access": string(access),
						"session": sessionAuditID(issued),
					})
					continue
				}
				b.bindIssued(audit, principal, access, issued, reserved)
			}
		}
		// End the binding when the session ended: a 404 for the
		// owner at its bound access, or a successful DELETE by
		// the owning principal at any access (ownDelete). A 404
		// seen at a mismatched access never reaches here (403
		// above), and a cross-principal DELETE likewise. With
		// POSTs still in flight (this request's own included,
		// for a 404 POST) the binding is marked terminated and
		// retained — counting toward both caps — until the last
		// in-flight POST completes and drops it; dropping it
		// here would free the slot and let a completion rebind
		// past the cap, or leave a possibly-live session
		// unknown to the binder for any principal.
		if known && presented != "" && (ownDelete &&
			(status < 400 || status == http.StatusNotFound) ||
			!ownDelete && status == http.StatusNotFound) {
			b.mu.Lock()
			if binding, ok := b.sessions[presented]; ok {
				if ownDelete && binding.principal == principal ||
					!ownDelete && binding.principal == principal &&
						binding.access == access {
					if b.inflight[presented] > 0 {
						binding.terminated = true
						b.sessions[presented] = binding
					} else {
						delete(b.sessions, presented)
					}
				}
			}
			b.mu.Unlock()
		}
	})
}

// releaseInflight drops one in-flight refcount. It runs deferred,
// after the completion handling, so the binding becomes prunable
// only once lastSeen reflects the completion time. The last
// in-flight POST to complete also drops a terminated binding:
// that is the moment its cap slot frees.
func (b *SessionBinder) releaseInflight(sessionID string) {
	b.mu.Lock()
	if b.inflight[sessionID] <= 1 {
		delete(b.inflight, sessionID)
		if binding, ok := b.sessions[sessionID]; ok &&
			binding.terminated {
			delete(b.sessions, sessionID)
		}
	} else {
		b.inflight[sessionID]--
	}
	b.mu.Unlock()
}

// bindIssued records an issued session ID for its creator. A reissued
// ID (the generator repeating an ID whose tombstone was pruned, or
// whose binding expired past the grace margin) binds cleanly to the
// new creator: pruning runs first so the stale entry cannot strand
// the new session under the old principal. A reissue colliding with
// a live binding of the same principal/access just refreshes it; a
// live collision across principals/access keeps the first binding
// (fail closed) and is audited — the second session 403s on its
// next request and re-initializes. A reissue colliding with a
// terminated binding converts that entry to the new creator in
// place: the slot already counted toward both caps, so conversion
// cannot exceed them, and dropping the terminated entry at the
// last old completion would otherwise leave the new live session
// unbound. Audit events are emitted after releasing the binder
// mutex — audit does file/stderr I/O and must never run under it.
func (b *SessionBinder) bindIssued(audit *Audit, principal string, access protocol.DocumentAccess, issued string, reserved bool) {
	var conflict map[string]any
	b.mu.Lock()
	now := b.now()
	b.pruneLocked(now)
	if binding, ok := b.sessions[issued]; ok {
		switch {
		case binding.terminated:
			conflict = map[string]any{
				"principal": principal, "owner": binding.principal,
				"access": string(access), "bound_access": string(binding.access),
				"session": sessionAuditID(issued),
				"reason":  "terminated session id reissued",
			}
			b.sessions[issued] = sessionBinding{
				principal: principal, access: access, lastSeen: now,
			}
		case binding.principal == principal && binding.access == access:
			binding.lastSeen = now
			b.sessions[issued] = binding
		default:
			conflict = map[string]any{
				"principal": principal, "owner": binding.principal,
				"access": string(access), "bound_access": string(binding.access),
				"session": sessionAuditID(issued),
			}
		}
	} else if len(b.sessions) >= b.max && !reserved {
		// Only reachable for an unreserved issuance (a known
		// session's POST reissuing a different ID). A reserved
		// creation always binds: its slot was held from before
		// the SDK issued the ID, and leaving a live session
		// unbound is worse than briefly exceeding the cap by
		// the in-flight count.
		conflict = map[string]any{
			"principal": principal, "reason": "session capacity",
			"session": sessionAuditID(issued),
		}
	} else {
		b.sessions[issued] = sessionBinding{
			principal: principal, access: access, lastSeen: now,
		}
	}
	b.mu.Unlock()
	if conflict != nil {
		audit.Event("session_bind_conflict", conflict)
	}
}

// initializeSucceeded reports whether a session-creating response is
// a successful initialize. The SDK answers initialize with a
// JSON-RPC result (application/json or an SSE data event carrying
// result.protocolVersion); a failed initialize is a JSON-RPC error
// in the same shapes, and a notification-first POST is a bare 202
// with the session already closed. Ambiguous captures fail secure:
// a truncated capture, or a non-JSON/SSE body (never produced by the
// SDK for initialize), binds rather than leaving a possibly-live
// session unbound.
func initializeSucceeded(rec *sessionCaptureWriter, status int) bool {
	if status == http.StatusAccepted {
		return false // notification only; no initialize result
	}
	if rec.truncated {
		return true
	}
	contentType := rec.Header().Get("Content-Type")
	mediaType, _, _ := strings.Cut(contentType, ";")
	switch strings.TrimSpace(strings.ToLower(mediaType)) {
	case "application/json":
		return jsonRPCInitializeOutcome(rec.body)
	case "text/event-stream":
		for _, line := range strings.Split(string(rec.body), "\n") {
			data, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "data:")
			if !ok {
				continue
			}
			if jsonRPCInitializeOutcome([]byte(strings.TrimSpace(data))) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// jsonRPCInitializeOutcome reports whether one JSON-RPC message is an
// initialize result. A message with a top-level error, or a result
// without protocolVersion, is not a successful initialize.
func jsonRPCInitializeOutcome(data []byte) bool {
	var msg struct {
		Result *struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&msg); err != nil {
		return false
	}
	return len(msg.Error) == 0 && msg.Result != nil && msg.Result.ProtocolVersion != ""
}

// reserve claims a slot for a request that may issue a new session,
// enforcing both the global and the per-principal cap. Expired
// tombstones are pruned first so dead bindings never block creation.
func (b *SessionBinder) reserve(principal string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(b.now())
	if len(b.sessions)+b.pending >= b.max {
		return false
	}
	owned := b.pendingBy[principal]
	for _, binding := range b.sessions {
		if binding.principal == principal {
			owned++
		}
	}
	if owned >= b.maxPerPrincipal {
		return false
	}
	b.pending++
	b.pendingBy[principal]++
	return true
}

func (b *SessionBinder) release(principal string) {
	b.mu.Lock()
	b.pending--
	if b.pendingBy[principal] <= 1 {
		delete(b.pendingBy, principal)
	} else {
		b.pendingBy[principal]--
	}
	b.mu.Unlock()
}

// Len reports the number of bound sessions, for tests and diagnostics.
func (b *SessionBinder) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sessions)
}

// sessionCaptureWriter records the response status while preserving
// streaming behavior (Flush) and ResponseController unwrapping. When
// capture is set (session-creating POSTs only) it also tees a
// bounded prefix of the body so the binder can tell a successful
// initialize from a failed one; the client-visible bytes are
// unchanged.
type sessionCaptureWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	capture     bool
	body        []byte
	truncated   bool
}

func (w *sessionCaptureWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status = status
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *sessionCaptureWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.capture && !w.truncated {
		if room := maxInitializeCaptureBytes - len(w.body); len(p) > room {
			w.body = append(w.body, p[:room]...)
			w.truncated = true
		} else {
			w.body = append(w.body, p...)
		}
	}
	return w.ResponseWriter.Write(p)
}

func (w *sessionCaptureWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *sessionCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
