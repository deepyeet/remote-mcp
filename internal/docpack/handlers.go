// Package docpack implements the Go control-plane document pack (plan U1.3):
// C-A1 bundled JSON Schema 2020-12 + ValidateWorkerArgs gating, descriptor-based
// openat2 root ingest/export, ephemeral UDS password resolution, policy routing,
// sync/async worker dispatch, job_status/job_cancel/artifact_manage/capabilities
// handlers, and M-20/C-A2 error sanitization.
package docpack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/pack"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
	"github.com/google/jsonschema-go/jsonschema"
)

const (
	maxRenderImages     = 4
	maxRenderTotalBytes = 2516582 // 2.4 MiB exact schema cap
	defaultAsyncTimeout = 10 * time.Minute
	// Sync tools other than document_render may stage a few small derived
	// files; render is held to maxRenderImages / maxRenderTotalBytes.
	maxSyncProducedFiles = 8
	maxSyncProducedBytes = 16 << 20
	defaultHelloTTL      = 30 * time.Second
	maxHelloTTL          = 5 * time.Minute
	cursorTTL            = time.Hour
)

var reArtifactIDExact = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Config configures a live DocPack runtime instance.
type Config struct {
	DeploymentProfile  protocol.DeploymentProfile
	ArtifactVisibility string
	WorkerSocket       string
	DocstoreDir        string
	AllowedRoots       []string
	ExportRoots        []string
	AllowHardlinks     bool
	PasswordRefsFile   string

	MaxInputBytes      int64
	MaxDocstoreBytes   int64
	MaxPrincipalBytes  int64
	MaxJobOutputBytes  int64
	ReadCacheTTLMin    int
	EphemeralTTLMin    int
	DerivativeTTLHours int
	JobTTLHours        int
	HeavySlots         int
	LightSlots         int
	MaxLightQueue      int
	MaxHeavyQueue      int
	SyncTimeoutMs      int
	MaxWaitMs          int

	Policy        RouterPolicy
	DisabledTools map[string]bool
	Audit         func(event string, fields map[string]any)

	// Injectable timings for deterministic testing (zero = plan defaults).
	Now                    func() time.Time
	MinSyncRemaining       time.Duration
	WorkerDialTimeout      time.Duration
	WorkerHandshakeTimeout time.Duration
	WorkerReadDeadline     time.Duration
	WorkerCancelTimeout    time.Duration
	ProgressMinInterval    time.Duration
	UploadSessionTTL       time.Duration
	AsyncJobDeadline       time.Duration
	HelloTTL               time.Duration // max age of a hello_ack used for dispatch
}

func (c *Config) applyDefaults() error {
	if c.DeploymentProfile == "" {
		c.DeploymentProfile = protocol.ProfileVMDoc
	}
	if c.ArtifactVisibility == "" {
		c.ArtifactVisibility = docstore.VisibilityPrincipal
	}
	if c.MaxInputBytes <= 0 {
		c.MaxInputBytes = 256 << 20
	}
	if c.MaxDocstoreBytes <= 0 {
		c.MaxDocstoreBytes = 15 << 30
	}
	if c.MaxPrincipalBytes <= 0 {
		c.MaxPrincipalBytes = c.MaxDocstoreBytes
	}
	if c.MaxJobOutputBytes <= 0 {
		c.MaxJobOutputBytes = 512 << 20
	}
	if c.ReadCacheTTLMin <= 0 {
		c.ReadCacheTTLMin = 60
	}
	if c.EphemeralTTLMin <= 0 {
		c.EphemeralTTLMin = 60
	}
	if c.DerivativeTTLHours <= 0 {
		c.DerivativeTTLHours = 168
	}
	if c.JobTTLHours <= 0 {
		c.JobTTLHours = 72
	}
	if c.HeavySlots <= 0 {
		c.HeavySlots = 1
	}
	if c.LightSlots <= 0 {
		c.LightSlots = 2
	}
	if c.MaxLightQueue <= 0 {
		c.MaxLightQueue = 16
	}
	if c.MaxHeavyQueue <= 0 {
		c.MaxHeavyQueue = 16
	}
	if c.SyncTimeoutMs <= 0 {
		c.SyncTimeoutMs = 25000
	}
	if c.SyncTimeoutMs > 25000 {
		c.SyncTimeoutMs = 25000
	}
	if c.MaxWaitMs < 0 {
		c.MaxWaitMs = 0
	}
	if c.MaxWaitMs > 20000 {
		c.MaxWaitMs = 20000
	}
	if c.MinSyncRemaining <= 0 {
		c.MinSyncRemaining = 5 * time.Second
	}
	if c.AsyncJobDeadline <= 0 {
		c.AsyncJobDeadline = defaultAsyncTimeout
	}
	if c.HelloTTL <= 0 {
		c.HelloTTL = defaultHelloTTL
	}
	if c.HelloTTL > maxHelloTTL {
		c.HelloTTL = maxHelloTTL
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

type toolSchemaPair struct {
	input  *jsonschema.Resolved
	output *jsonschema.Resolved
	vocab  vocabulary
}

func compilePackSchemas() (map[string]toolSchemaPair, error) {
	tools := pack.Tools()
	out := make(map[string]toolSchemaPair, len(tools))
	for _, t := range tools {
		var inSc, outSc jsonschema.Schema
		if err := json.Unmarshal(t.InputSchemaRaw, &inSc); err != nil {
			return nil, fmt.Errorf("docpack: parse %s input schema: %w", t.Name, err)
		}
		if inSc.Properties == nil {
			inSc.Properties = map[string]*jsonschema.Schema{}
		}
		if _, ok := inSc.Properties["_ack"]; !ok {
			inSc.Properties["_ack"] = &jsonschema.Schema{Type: "boolean"}
		}
		inRes, err := inSc.Resolve(&jsonschema.ResolveOptions{ValidateDefaults: true})
		if err != nil {
			return nil, fmt.Errorf("docpack: resolve %s input schema: %w", t.Name, err)
		}
		if err := json.Unmarshal(t.OutputSchemaRaw, &outSc); err != nil {
			return nil, fmt.Errorf("docpack: parse %s output schema: %w", t.Name, err)
		}
		outRes, err := outSc.Resolve(&jsonschema.ResolveOptions{ValidateDefaults: true})
		if err != nil {
			return nil, fmt.Errorf("docpack: resolve %s output schema: %w", t.Name, err)
		}
		vocab, err := schemaVocabulary(t.OutputSchemaRaw)
		if err != nil {
			return nil, fmt.Errorf("docpack: index %s output schema: %w", t.Name, err)
		}
		out[t.Name] = toolSchemaPair{input: inRes, output: outRes, vocab: vocab}
	}
	return out, nil
}

type activeJob struct {
	requestID string
	cancel    context.CancelFunc

	mu       sync.Mutex
	accepted bool
}

func (a *activeJob) setAccepted() {
	a.mu.Lock()
	a.accepted = true
	a.mu.Unlock()
}

func (a *activeJob) isAccepted() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.accepted
}

// Pack is the live document-pack runtime integrated into remote-mcp.
type Pack struct {
	cfg       Config
	arch      string
	store     *docstore.Store
	roots     *RootSet
	passwords *PasswordResolver
	client    *worker.Client
	pool      *worker.Pool
	transfer  *docstore.TransferHandler
	schemas   map[string]toolSchemaPair

	mu      sync.Mutex
	closed  bool
	active  map[string]*activeJob
	waiters map[string]map[chan struct{}]struct{}
	// idemLocks serializes async submissions per
	// (principal, tool, idempotency_key) from peek through Submit,
	// so concurrent duplicates resolve to one fresh job and the
	// rest replays decided before ingest/secrets (M2 round 3).
	idemMu    sync.Mutex
	idemLocks map[string]*idemLock

	// Aggregate staged-output buffering budget (round 4): bounds
	// total produced bytes held in heap across concurrent jobs.
	bufferMu    sync.Mutex
	bufferBytes int64

	helloMu    sync.RWMutex
	lastHello  *worker.HelloAckFrame
	lastHelloT time.Time
	helloGen   uint64 // bumped on invalidate; stale probes never cache
	helloCall  *helloProbeCall

	wg sync.WaitGroup
}

// maxAggregateBufferBytes caps staged/render/export bytes buffered
// in heap across all concurrent jobs; one max-size job (512 MiB)
// still fits, concurrent large jobs fail resource_limit instead of
// OOMing the control plane.
const maxAggregateBufferBytes = 768 << 20

func (p *Pack) acquireBuffer(bytes int64) bool {
	if bytes <= 0 {
		return true
	}
	p.bufferMu.Lock()
	defer p.bufferMu.Unlock()
	if bytes > maxAggregateBufferBytes-p.bufferBytes {
		return false
	}
	p.bufferBytes += bytes
	return true
}

func (p *Pack) releaseBuffer(bytes int64) {
	if bytes <= 0 {
		return
	}
	p.bufferMu.Lock()
	defer p.bufferMu.Unlock()
	p.bufferBytes -= bytes
	if p.bufferBytes < 0 {
		p.bufferBytes = 0
	}
}

type idemLock struct {
	ch   chan struct{}
	refs int
}

// acquireIdemLock blocks until this submission owns the per-key
// lock or ctx ends. The returned release is idempotent.
func (p *Pack) acquireIdemLock(ctx context.Context, key string) (func(), error) {
	p.idemMu.Lock()
	if p.idemLocks == nil {
		p.idemLocks = map[string]*idemLock{}
	}
	l, ok := p.idemLocks[key]
	if !ok {
		l = &idemLock{ch: make(chan struct{}, 1)}
		l.ch <- struct{}{}
		p.idemLocks[key] = l
	}
	if l.refs >= 16 {
		p.idemMu.Unlock()
		return nil, worker.ErrQueueFull
	}
	l.refs++
	p.idemMu.Unlock()
	select {
	case <-l.ch:
	case <-ctx.Done():
		p.idemMu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(p.idemLocks, key)
		}
		p.idemMu.Unlock()
		return nil, ctx.Err()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			p.idemMu.Lock()
			l.refs--
			if l.refs == 0 {
				delete(p.idemLocks, key)
			}
			p.idemMu.Unlock()
			l.ch <- struct{}{}
		})
	}, nil
}

type helloProbeCall struct {
	done       chan struct{}
	gen        uint64
	advertised *worker.HelloAckFrame
	usable     *worker.HelloAckFrame
	se         *protocol.StructuredError
	stale      bool
}

// TransferHandler returns the /docstore/v1 HTTP handler (must be mounted behind server.Auth).
func (p *Pack) TransferHandler() http.Handler {
	if p == nil || p.transfer == nil {
		return http.NotFoundHandler()
	}
	return p.transfer
}

// Store returns the underlying docstore (for diagnostics/tests).
func (p *Pack) Store() *docstore.Store {
	if p == nil {
		return nil
	}
	return p.store
}

// Close cancels in-flight async workers, waits for background goroutines,
// zeroes cached passwords, and closes roots + docstore cleanly.
func (p *Pack) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	for _, aj := range p.active {
		aj.cancel()
	}
	p.mu.Unlock()

	p.wg.Wait()
	if p.transfer != nil {
		p.transfer.Close()
	}
	if p.passwords != nil {
		p.passwords.Close()
	}
	if p.roots != nil {
		p.roots.Close()
	}
	if p.store != nil {
		return p.store.Close()
	}
	return nil
}

func (p *Pack) executedOn() docstore.ExecutedOn {
	arch := p.arch
	if arch == "" {
		arch = "amd64"
		if runtime.GOARCH == "arm64" {
			arch = "arm64"
		}
	}
	return docstore.ExecutedOn{
		DeploymentProfile: string(p.cfg.DeploymentProfile),
		Arch:              arch,
	}
}

func (p *Pack) baseForbiddenTerms() []string {
	var out []string
	if p.cfg.DocstoreDir != "" {
		out = append(out, p.cfg.DocstoreDir)
	}
	if p.cfg.WorkerSocket != "" {
		out = append(out, p.cfg.WorkerSocket)
	}
	if p.cfg.PasswordRefsFile != "" {
		out = append(out, p.cfg.PasswordRefsFile)
	}
	out = append(out, p.cfg.AllowedRoots...)
	out = append(out, p.cfg.ExportRoots...)
	return out
}

func (p *Pack) notifyJob(jobID string) {
	p.mu.Lock()
	set := p.waiters[jobID]
	for ch := range set {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	p.mu.Unlock()
}

func (p *Pack) subscribeJob(jobID string) (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	p.mu.Lock()
	if p.waiters[jobID] == nil {
		p.waiters[jobID] = map[chan struct{}]struct{}{}
	}
	p.waiters[jobID][ch] = struct{}{}
	p.mu.Unlock()
	return ch, func() {
		p.mu.Lock()
		delete(p.waiters[jobID], ch)
		if len(p.waiters[jobID]) == 0 {
			delete(p.waiters, jobID)
		}
		p.mu.Unlock()
	}
}

func (p *Pack) waitForJob(ctx context.Context, principal, jobID string, waitMs int) (*docstore.Job, error) {
	if waitMs > p.cfg.MaxWaitMs {
		waitMs = p.cfg.MaxWaitMs
	}
	if waitMs > 20000 {
		waitMs = 20000
	}
	job, err := p.store.GetJob(principal, jobID)
	if err != nil || waitMs <= 0 || job.Terminal() {
		return job, err
	}

	ch, unsub := p.subscribeJob(jobID)
	defer unsub()

	timer := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
	defer timer.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		job, err = p.store.GetJob(principal, jobID)
		if err != nil || job.Terminal() {
			return job, err
		}
		select {
		case <-ctx.Done():
			return p.store.GetJob(principal, jobID)
		case <-timer.C:
			return p.store.GetJob(principal, jobID)
		case <-ch:
		case <-ticker.C:
		}
	}
}

func newRequestID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

// decodeStrictArgsObject parses rawArgs as a single UTF-8 JSON object with
// no duplicate keys, depth <= worker.MaxJSONDepth, preserving number precision.
func decodeStrictArgsObject(rawArgs json.RawMessage) (map[string]any, any, error) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	if !utf8.Valid(rawArgs) {
		return nil, nil, errors.New("invalid utf-8")
	}
	// Validate strict JSON (no duplicate keys, depth <= 32, no lone surrogates).
	var instance any
	if err := json.Unmarshal(rawArgs, &instance); err != nil {
		return nil, nil, err
	}
	if _, ok := instance.(map[string]any); !ok {
		return nil, nil, errors.New("expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(rawArgs))
	dec.UseNumber()
	m, ok := decodeNoDupMap(dec, 0)
	if !ok {
		return nil, nil, errors.New("duplicate key or depth exceeded")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, errors.New("trailing JSON data")
	}
	obj, ok := m.(map[string]any)
	if !ok {
		return nil, nil, errors.New("expected JSON object")
	}
	return obj, instance, nil
}

func decodeNoDupMap(dec *json.Decoder, depth int) (any, bool) {
	if depth > worker.MaxJSONDepth {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, true
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			k, ok := ktok.(string)
			if !ok {
				return nil, false
			}
			if _, dup := obj[k]; dup {
				return nil, false
			}
			val, ok := decodeNoDupMap(dec, depth+1)
			if !ok {
				return nil, false
			}
			obj[k] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return obj, true
	case '[':
		arr := []any{}
		for dec.More() {
			val, ok := decodeNoDupMap(dec, depth+1)
			if !ok {
				return nil, false
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return arr, true
	default:
		return nil, false
	}
}

func (p *Pack) validateAndWrapOutput(tool string, data json.RawMessage, images []protocol.Image, links []protocol.ResourceLink) protocol.Result {
	pair, ok := p.schemas[tool]
	if !ok {
		return protocol.ErrorResult("validation_failed", "unknown document tool", "", "list_tools")
	}
	var inst any
	if len(data) == 0 || json.Unmarshal(data, &inst) != nil || pair.output.Validate(inst) != nil {
		return protocol.ErrorResult("validation_failed",
			"document tool output failed schema validation",
			"The off-contract output was withheld; retry later.",
			"retry_later")
	}
	return protocol.Result{
		Data:          data,
		Images:        images,
		ResourceLinks: links,
	}
}

func (p *Pack) clientErrorResult(err error, san *Sanitizer) protocol.Result {
	var ce *worker.ClientError
	if errors.As(err, &ce) {
		return protocol.Result{
			StructError: san.SanitizeWorkerError(&worker.StructuredError{
				ErrorCode:    worker.ErrorCode(ce.Code),
				Error:        ce.Message,
				RetryAfterMs: ce.RetryAfterMs,
			}),
		}
	}
	if errors.Is(err, worker.ErrQueueFull) {
		retry := 1000
		se := san.SanitizeWorkerError(&worker.StructuredError{
			ErrorCode:    "queue_full",
			Error:        "document worker queue is full or insufficient sync budget remains",
			Hint:         "Retry after backoff or use async execution.",
			NextAction:   "retry_later",
			RetryAfterMs: &retry,
		})
		return protocol.Result{StructError: se}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return protocol.Result{StructError: san.SanitizeWorkerError(&worker.StructuredError{
			ErrorCode: "timeout", Error: "operation deadline exceeded",
			Hint: "Retry or split the document into smaller ranges.", NextAction: "retry_later",
		})}
	}
	if errors.Is(err, context.Canceled) {
		return protocol.Result{StructError: san.SanitizeWorkerError(&worker.StructuredError{
			ErrorCode: "cancelled", Error: "operation cancelled", NextAction: "retry_later",
		})}
	}
	return protocol.Result{StructError: san.SanitizeWorkerError(&worker.StructuredError{
		ErrorCode: "worker_crashed", Error: "document worker request failed", NextAction: "retry_later",
	})}
}

// corpusGrantsFor returns the frame grant set for a corpus
// reconcile dispatch, or (nil, false) for non-corpus tools.
// Corpus search is scope-gated: document-scope search needs no
// grant set. A store error fails the dispatch closed rather
// than reconciling against a guessed set.
func (p *Pack) corpusGrantsFor(principal, tool string, args map[string]any) (*[]string, bool, error) {
	isCorpus := tool == "corpus_ingest" ||
		(tool == "document_search" && args["scope"] == "corpus")
	if !isCorpus {
		return nil, false, nil
	}
	ids, truncated, err := p.store.GrantedArtifactIDs(principal, 20000)
	if err != nil {
		return nil, false, err
	}
	return &ids, truncated, nil
}

// Call executes one document/job tool with C-A1 schema+runtime gating first,
// before any store, root, password, or worker side effect.
func (p *Pack) Call(ctx context.Context, principal string, access protocol.DocumentAccess, tool string, rawArgs json.RawMessage) (protocol.Result, error) {
	receiptTime := p.cfg.Now()

	if p == nil || p.store == nil {
		return protocol.WorkerUnavailableResult(), nil
	}
	if principal == "" {
		return protocol.ErrorResult("validation_failed", "authenticated principal is missing", "", "authenticate"), nil
	}
	spec, ok := pack.Lookup(tool)
	if !ok {
		return protocol.ErrorResult("validation_failed", "unknown document tool", "Call tools/list for available tools.", "list_tools"), nil
	}
	if p.cfg.DisabledTools[tool] {
		return protocol.ErrorResult("validation_failed", "tool "+tool+" is disabled on this instance", "", "list_tools"), nil
	}
	if !access.Allows(spec.Access) {
		return protocol.ErrorResult("validation_failed",
			"document access "+string(spec.Access)+" is required for "+tool,
			"This principal's document_access does not permit this tool.",
			"request_document_access"), nil
	}
	if len(rawArgs) > protocol.MaxMessageBytes-4096 {
		return protocol.ErrorResult("validation_failed", "tool arguments exceed maximum size", "", "fix_arguments"), nil
	}

	// C-A1 GATE: strict JSON parse + FULL bundled JSON Schema 2020-12 input validation
	// (additionalProperties: false) BEFORE any store/root/password/worker side effect.
	argsMap, instance, err := decodeStrictArgsObject(rawArgs)
	if err != nil {
		return protocol.ErrorResult("validation_failed",
			"arguments are not a valid JSON object",
			"Pass a single JSON object without duplicate keys matching the tool input schema.",
			"fix_arguments"), nil
	}
	pair, ok := p.schemas[tool]
	if !ok {
		return protocol.ErrorResult("validation_failed", "tool schema is unavailable", "", "list_tools"), nil
	}
	if err := pair.input.Validate(instance); err != nil {
		return protocol.ErrorResult("validation_failed",
			"arguments failed JSON Schema 2020-12 validation",
			"Check required fields, enum values, bounds, and disallowed extra properties.",
			"fix_arguments"), nil
	}
	delete(argsMap, "_ack")

	// Collect form-field sentinels (C-A2) alongside host paths so no worker
	// string can ever echo them.
	formSecret, formOther := ExtractFormFieldSentinelGroups(tool, argsMap)
	san := NewSanitizer(p.baseForbiddenTerms(), formOther)
	san.AddSecretTerms(formSecret)

	switch tool {
	case "document_capabilities":
		return p.handleCapabilities(ctx, access, argsMap, san), nil
	case "artifact_manage":
		return p.handleArtifactManage(principal, argsMap), nil
	case "job_status":
		return p.handleJobStatus(ctx, principal, argsMap), nil
	case "job_cancel":
		return p.handleJobCancel(ctx, principal, argsMap), nil
	}
	if IsSyncReadTool(tool) {
		return p.handleSyncRead(ctx, receiptTime, principal, tool, argsMap, san), nil
	}
	if IsAsyncTool(tool) {
		return p.handleAsyncSubmit(ctx, principal, tool, argsMap, san), nil
	}
	return protocol.ErrorResult("validation_failed", "unsupported document tool", "", "list_tools"), nil
}

// --- Local Go Tools (work even when worker socket is absent) ---

// probeHello performs a fresh handshake. It returns the sanitized frame as
// advertised and the policy-filtered copy that is cached for dispatch. Any
// failure drops the cache so a stale worker is never trusted. Concurrent
// probes are singleflighted: one handshake serves every waiter. A probe
// that started before an invalidation (generation change, e.g. a worker
// crash) never caches or returns its stale result; it retries fresh
// (B4 round 2).
func (p *Pack) probeHello(ctx context.Context) (advertised, usable *worker.HelloAckFrame, se *protocol.StructuredError) {
	for attempt := 0; attempt < 3; attempt++ {
		p.helloMu.Lock()
		if call := p.helloCall; call != nil {
			p.helloMu.Unlock()
			select {
			case <-call.done:
			case <-ctx.Done():
				return nil, nil, p.clientErrorResult(ctx.Err(), NewSanitizer(p.baseForbiddenTerms())).StructError
			}
			if call.stale {
				continue // invalidated mid-probe: retry fresh
			}
			return call.advertised, call.usable, call.se
		}
		call := &helloProbeCall{done: make(chan struct{}), gen: p.helloGen}
		p.helloCall = call
		p.helloMu.Unlock()

		// The probe runs detached from the leader's context: a
		// leader with a short deadline (capabilities probes at 2s)
		// or a cancelled leader must not poison every waiter with
		// its own timeout/cancellation, nor invalidate the cache
		// for a failure that was only the leader's context (hello
		// leader context poisoning, round 3). The handshake has
		// its own client-side timeout; the leader waits like any
		// other waiter and may leave early on its own ctx.
		go func() {
			probeCtx := context.WithoutCancel(ctx)
			call.advertised, call.usable, call.se, call.stale = p.probeHelloOnce(probeCtx, call.gen)
			p.helloMu.Lock()
			if p.helloCall == call {
				p.helloCall = nil
			}
			p.helloMu.Unlock()
			close(call.done)
		}()
		select {
		case <-call.done:
		case <-ctx.Done():
			return nil, nil, p.clientErrorResult(ctx.Err(), NewSanitizer(p.baseForbiddenTerms())).StructError
		}
		if call.stale {
			continue
		}
		return call.advertised, call.usable, call.se
	}
	return nil, nil, &protocol.StructuredError{
		ErrorCode:  "worker_unavailable",
		Error:      "document worker handshake was repeatedly invalidated",
		NextAction: "retry_later",
	}
}

func (p *Pack) helloGeneration() uint64 {
	p.helloMu.RLock()
	defer p.helloMu.RUnlock()
	return p.helloGen
}

func (p *Pack) probeHelloOnce(ctx context.Context, gen uint64) (advertised, usable *worker.HelloAckFrame, se *protocol.StructuredError, stale bool) {
	san := NewSanitizer(p.baseForbiddenTerms())
	ack, err := p.client.Hello(ctx)
	if err != nil {
		stale = p.helloGeneration() != gen
		p.invalidateHelloIfGen(gen)
		return nil, nil, p.clientErrorResult(err, san).StructError, stale
	}
	if vse := ValidateHelloAgainstConfig(ack, p.cfg.DeploymentProfile); vse != nil {
		stale = p.helloGeneration() != gen
		p.invalidateHelloIfGen(gen)
		return nil, nil, vse, stale
	}
	advertised = san.SanitizeHelloAck(ack)
	usable = ApplyPolicyToHello(advertised, p.cfg.Policy)
	p.helloMu.Lock()
	if p.helloGen == gen {
		p.lastHello = usable
		p.lastHelloT = p.cfg.Now()
	}
	p.helloMu.Unlock()
	return advertised, usable, nil, p.helloGeneration() != gen
}

// invalidateHelloIfGen drops the cache only when gen is still
// current: a stale failing probe must not clear a newer healthy
// hello (hello stale error, round 4).
func (p *Pack) invalidateHelloIfGen(gen uint64) {
	p.helloMu.Lock()
	if p.helloGen == gen {
		p.lastHello = nil
		p.lastHelloT = time.Time{}
		p.helloGen++
	}
	p.helloMu.Unlock()
}

func (p *Pack) invalidateHello() {
	p.helloMu.Lock()
	p.lastHello = nil
	p.lastHelloT = time.Time{}
	p.helloGen++
	p.helloMu.Unlock()
}

// cachedHello returns the last validated hello_ack only while unexpired.
func (p *Pack) cachedHello() *worker.HelloAckFrame {
	p.helloMu.RLock()
	defer p.helloMu.RUnlock()
	if age := p.cfg.Now().Sub(p.lastHelloT); age < 0 || age >= p.cfg.HelloTTL {
		return nil
	}
	return p.lastHello
}

// dispatchHello returns an unexpired validated hello_ack, re-handshaking
// when needed. It fails closed (B4).
func (p *Pack) dispatchHello(ctx context.Context) (*worker.HelloAckFrame, *protocol.StructuredError) {
	if h := p.cachedHello(); h != nil {
		return h, nil
	}
	_, h, se := p.probeHello(ctx)
	return h, se
}

// safeLimitLeaf picks the configured limit, or a nearby value
// within [min,max] (max 0 = unbounded), whose decimal spelling
// does not whole-carry the secret. ok=false when every candidate
// in range carries it (capabilities alternatives, round 7).
func safeLimitLeaf(san *Sanitizer, v, min, max int64) (int64, bool) {
	for delta := int64(0); delta <= 4096; delta++ {
		for _, cand := range []int64{v + delta, v - delta} {
			if cand < min || (max > 0 && cand > max) {
				continue
			}
			if !san.ContainsSentinelNormalized(strconv.FormatInt(cand, 10)) {
				return cand, true
			}
		}
		if max > 0 && v-delta < min && v+delta > max {
			break
		}
	}
	return v, false
}

// capabilitiesLimitSpecs is the schema range of every
// capabilities limit, for safe-alternative selection. Schema
// ranges: max_render_images is const 4 and max_render_total_
// bytes caps at 2516582, so a safe alternative must stay inside
// both; the render total alternative goes below the cap,
// never to 25165824 (capabilities alternatives, round 9).
func (p *Pack) capabilitiesLimitSpecs() map[string]struct {
	v, min, max int64
} {
	return map[string]struct {
		v, min, max int64
	}{
		"max_input_bytes":        {p.cfg.MaxInputBytes, 1, 0},
		"max_docstore_bytes":     {p.cfg.MaxDocstoreBytes, 1, 0},
		"max_principal_bytes":    {p.cfg.MaxPrincipalBytes, 1, 0},
		"max_job_output_bytes":   {p.cfg.MaxJobOutputBytes, 1, 0},
		"sync_timeout_ms":        {int64(p.cfg.SyncTimeoutMs), 1000, 25000},
		"max_wait_ms":            {int64(p.cfg.MaxWaitMs), 0, 20000},
		"max_render_images":      {maxRenderImages, maxRenderImages, maxRenderImages},
		"max_render_total_bytes": {maxRenderTotalBytes, 1, maxRenderTotalBytes},
	}
}

func (p *Pack) handleCapabilities(ctx context.Context, access protocol.DocumentAccess, args map[string]any, san *Sanitizer) protocol.Result {
	includeModels := true
	if v, ok := args["include_models"].(bool); ok {
		includeModels = v
	}
	includeLicenses := false
	if v, ok := args["include_licenses"].(bool); ok {
		includeLicenses = v
	}

	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	advertised, hello, helloErr := p.probeHello(probeCtx)
	// Cross-request hello secret (round 7): the cached hello was
	// sanitized only against base terms at probe time. Re-sanitize
	// copies against this request's secrets before any field
	// reaches the payload; the cache itself is never mutated.
	advertised = san.SanitizeHelloAck(advertised)
	hello = ApplyPolicyToHello(san.SanitizeHelloAck(hello), p.cfg.Policy)
	hello = san.SanitizeHelloAck(hello)

	workerOK := hello != nil
	arch := p.executedOn().Arch
	heavySlots := p.cfg.HeavySlots
	lightSlots := p.cfg.LightSlots
	engines := []worker.EngineCapability{}
	models := []worker.ModelCapability{}
	var rawWarnings []string
	rawWarnings = append(rawWarnings, p.store.Warnings()...)
	rawWarnings = append(rawWarnings, CapabilityWarnings(p.cfg.Policy, advertised)...)
	if helloErr != nil && helloErr.ErrorCode != "worker_unavailable" {
		rawWarnings = append(rawWarnings, helloErr.Error)
	}

	var imageDigest string
	if hello != nil {
		arch = hello.Arch
		heavySlots = hello.HeavySlots
		lightSlots = hello.LightSlots
		imageDigest = hello.ImageDigest
		rawWarnings = append(rawWarnings, hello.Warnings...)
		for _, e := range hello.Engines {
			cp := e
			if !includeLicenses {
				cp.License = ""
			}
			engines = append(engines, cp)
		}
		if includeModels {
			for _, m := range hello.Models {
				cp := m
				if !includeLicenses {
					cp.License = ""
				}
				models = append(models, cp)
			}
		}
	}

	payload := map[string]any{
		"worker_ok":          workerOK,
		"deployment_profile": string(p.cfg.DeploymentProfile),
		"arch":               arch,
		"document_access":    string(access),
		"heavy_slots":        heavySlots,
		"light_slots":        lightSlots,
		"engines":            engines,
		"models":             models,
		"limits": map[string]any{
			"max_input_bytes":        p.cfg.MaxInputBytes,
			"max_docstore_bytes":     p.cfg.MaxDocstoreBytes,
			"max_principal_bytes":    p.cfg.MaxPrincipalBytes,
			"max_job_output_bytes":   p.cfg.MaxJobOutputBytes,
			"sync_timeout_ms":        p.cfg.SyncTimeoutMs,
			"max_wait_ms":            p.cfg.MaxWaitMs,
			"max_render_images":      maxRenderImages,
			"max_render_total_bytes": maxRenderTotalBytes,
		},
		"warnings":    san.SanitizeWarnings(rawWarnings),
		"executed_on": p.executedOn(),
	}
	if imageDigest != "" {
		payload["image_digest"] = imageDigest
	}
	// Hello fields jointly with warnings/limits/executed_on: a split
	// across the assembled capabilities payload strips every
	// worker-controlled field. The host defaults themselves are
	// checked too: a whole secret in a bool/enum/false-default leaf
	// (worker_ok=false, arch=amd64, profile/access=off, slots,
	// limits) is replaced by a safe alternative within the schema
	// enum/range, and if no safe alternative exists the request
	// fails closed instead of echoing the secret (capabilities
	// alternatives, round 7).
	// Capabilities keys are exposed leaves too (round 8): a
	// secret equal to worker_ok / heavy_slots / limits, or
	// tiling whole keys, is echoed by the payload shape itself
	// and has no safe alternative, so it fails closed. A worker
	// value fragment completing against a key is likewise
	// unsafe; the alternative payload below is rechecked
	// against the same keys.
	capKeys := ValueKeys(payload)
	if san.HostLeavesWholeOrSplit(capKeys) {
		return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
	}
	leaves := ValueLeavesNoKeys(payload)
	unsafe := san.SplitAcrossChannels(leaves) ||
		san.SplitJointChannelsHost(
			[][]string{leaves}, nil, [][]string{capKeys})
	if !unsafe {
		for _, leaf := range leaves {
			if san.ContainsSentinelNormalized(leaf) {
				unsafe = true
				break
			}
		}
	}
	if unsafe {
		archAlt := san.safeEnumLeaf(p.executedOn().Arch, "amd64", "arm64")
		profileAlt := san.safeEnumLeaf(string(p.cfg.DeploymentProfile),
			"off", "vm-doc", "pi-doc")
		accessAlt := san.safeEnumLeaf(string(access), "off", "read", "full")
		workerOKAlt, boolOK := san.safeBoolLeaf(workerOK)
		heavyAlt := san.safeSlotLeafWithin(p.cfg.HeavySlots, 4)
		lightAlt := san.safeSlotLeafWithin(p.cfg.LightSlots, 8)
		limits := map[string]any{}
		limitsOK := true
		for name, spec := range p.capabilitiesLimitSpecs() {
			alt, ok := safeLimitLeaf(san, spec.v, spec.min, spec.max)
			if !ok {
				limitsOK = false
				break
			}
			limits[name] = alt
		}
		if archAlt == "" || profileAlt == "" || accessAlt == "" || !boolOK ||
			!limitsOK ||
			san.ContainsSentinelNormalized(strconv.Itoa(heavyAlt)) ||
			san.ContainsSentinelNormalized(strconv.Itoa(lightAlt)) {
			return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
		}
		payload["worker_ok"] = workerOKAlt
		payload["deployment_profile"] = profileAlt
		payload["arch"] = archAlt
		payload["document_access"] = accessAlt
		payload["heavy_slots"] = heavyAlt
		payload["light_slots"] = lightAlt
		payload["engines"] = []worker.EngineCapability{}
		payload["models"] = []worker.ModelCapability{}
		payload["limits"] = limits
		payload["warnings"] = []string{}
		payload["executed_on"] = docstore.ExecutedOn{
			DeploymentProfile: profileAlt, Arch: archAlt,
		}
		delete(payload, "image_digest")
		leaves = ValueLeavesNoKeys(payload)
		if san.SplitAcrossChannels(leaves) ||
			san.SplitJointChannelsHost(
				[][]string{leaves}, nil, [][]string{capKeys}) {
			return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
		}
		for _, leaf := range leaves {
			if san.ContainsSentinelNormalized(leaf) {
				return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
			}
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed encoding capabilities", "", "retry_later")
	}
	return p.validateAndWrapOutput("document_capabilities", b, nil, nil)
}

func (p *Pack) handleArtifactManage(principal string, args map[string]any) protocol.Result {
	action, _ := args["action"].(string)
	used, quota := p.store.Usage()
	out := map[string]any{
		"action":               action,
		"docstore_used_bytes":  used,
		"docstore_quota_bytes": quota,
		"executed_on":          p.executedOn(),
	}

	switch action {
	case "list":
		retFilter, _ := args["retention_filter"].(string)
		limit := 50
		if num, ok := args["limit"].(json.Number); ok {
			if n, err := num.Int64(); err == nil && n >= 1 && n <= 200 {
				limit = int(n)
			}
		}
		paramsHash, err := worker.ComputeCursorParamsHashForTool("artifact_manage", args)
		if err != nil {
			return protocol.ErrorResult("validation_failed", "invalid list parameters", "", "fix_arguments")
		}
		offset := 0
		if cursorTok, ok := args["cursor"].(string); ok && cursorTok != "" {
			cp, err := worker.DecodeCursorStrict(cursorTok, "artifact_list", p.cfg.Now(), paramsHash)
			if err != nil {
				if errors.Is(err, worker.ErrCursorStale) {
					return protocol.ErrorResult("cursor_stale", "pagination cursor has expired or parameters changed", "Restart listing without cursor.", "fix_arguments")
				}
				return protocol.ErrorResult("validation_failed", "invalid pagination cursor", "", "fix_arguments")
			}
			if cp.Offset != nil && *cp.Offset >= 0 {
				offset = int(*cp.Offset)
			}
		}
		all, err := p.store.List(principal, retFilter, 0)
		if err != nil {
			return protocol.ErrorResult("validation_failed", "failed listing artifacts", "", "retry_later")
		}
		if offset > len(all) {
			offset = len(all)
		}
		end := offset + limit
		hasMore := end < len(all)
		if end > len(all) {
			end = len(all)
		}
		page := all[offset:end]
		if page == nil {
			page = []docstore.ArtifactSummary{}
		}
		out["artifacts"] = page
		if hasMore {
			nextOff := int64(end)
			nextTok, err := worker.EncodeCursor(worker.CursorPayload{
				V:          1,
				Kind:       "artifact_list",
				ParamsHash: paramsHash,
				Offset:     &nextOff,
				Exp:        p.cfg.Now().Add(cursorTTL).Unix(),
			})
			if err == nil {
				out["next_cursor"] = nextTok
			}
		}

	case "info":
		aid, _ := args["artifact_id"].(string)
		sum, err := p.store.Info(principal, aid)
		if err != nil {
			if errors.Is(err, docstore.ErrNotFound) {
				return protocol.ErrorResult("validation_failed", "artifact not found", "Verify the artifact_id belongs to this principal.", "list_artifacts")
			}
			return protocol.ErrorResult("validation_failed", "failed inspecting artifact", "", "retry_later")
		}
		out["artifact_id"] = aid
		out["artifact"] = sum

	case "delete":
		aid, _ := args["artifact_id"].(string)
		confirm, _ := args["confirm_artifact_id"].(string)
		if aid == "" || confirm != aid {
			return protocol.ErrorResult("validation_failed",
				"confirm_artifact_id must exactly equal artifact_id",
				"Pass both artifact_id and confirm_artifact_id with the same sha256:... value.",
				"fix_arguments")
		}
		delRes, err := p.store.Delete(principal, aid, confirm)
		if err != nil {
			if errors.Is(err, docstore.ErrNotFound) {
				return protocol.ErrorResult("validation_failed", "artifact not found", "", "list_artifacts")
			}
			return protocol.ErrorResult("validation_failed", "failed deleting artifact", "", "retry_later")
		}
		used, quota = p.store.Usage()
		out["docstore_used_bytes"] = used
		out["docstore_quota_bytes"] = quota
		out["artifact_id"] = aid
		out["deleted"] = delRes.Deleted
		out["blob_unlinked"] = delRes.BlobUnlinked
		out["freed_bytes"] = delRes.FreedBytes

	case "gc_cache":
		beforeUsed, _ := p.store.Usage()
		if _, _, err := p.store.ReapExpired(); err != nil {
			return protocol.ErrorResult("validation_failed", "failed running artifact garbage collection", "", "retry_later")
		}
		afterUsed, afterQuota := p.store.Usage()
		freed := beforeUsed - afterUsed
		if freed < 0 {
			freed = 0
		}
		out["docstore_used_bytes"] = afterUsed
		out["docstore_quota_bytes"] = afterQuota
		out["freed_bytes"] = freed

	default:
		return protocol.ErrorResult("validation_failed", "unsupported artifact_manage action", "", "fix_arguments")
	}

	b, err := json.Marshal(out)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed encoding artifact_manage output", "", "retry_later")
	}
	return p.validateAndWrapOutput("artifact_manage", b, nil, nil)
}

func (p *Pack) handleJobStatus(ctx context.Context, principal string, args map[string]any) protocol.Result {
	jobID, hasJobID := args["job_id"].(string)
	if hasJobID && jobID != "" {
		waitMs := 0
		if num, ok := args["wait_ms"].(json.Number); ok {
			if n, err := num.Int64(); err == nil && n > 0 {
				waitMs = int(n)
			}
		}
		job, err := p.waitForJob(ctx, principal, jobID, waitMs)
		if err != nil {
			if errors.Is(err, docstore.ErrNotFound) {
				return protocol.ErrorResult("validation_failed", "job not found", "", "list_jobs")
			}
			return protocol.ErrorResult("validation_failed", "failed retrieving job status", "", "retry_later")
		}
		b, err := p.formatSingleJobStatus(principal, job)
		if err != nil {
			return protocol.ErrorResult("validation_failed", "failed formatting job status", "", "retry_later")
		}
		return p.validateAndWrapOutput("job_status", b, nil, nil)
	}

	stateFilter, _ := args["state_filter"].(string)
	limit := 50
	if num, ok := args["limit"].(json.Number); ok {
		if n, err := num.Int64(); err == nil && n >= 1 && n <= 200 {
			limit = int(n)
		}
	}
	paramsHash, err := worker.ComputeCursorParamsHashForTool("job_status", args)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "invalid list parameters", "", "fix_arguments")
	}
	offset := 0
	if cursorTok, ok := args["cursor"].(string); ok && cursorTok != "" {
		cp, err := worker.DecodeCursorStrict(cursorTok, "job_list", p.cfg.Now(), paramsHash)
		if err != nil {
			if errors.Is(err, worker.ErrCursorStale) {
				return protocol.ErrorResult("cursor_stale", "pagination cursor expired or parameters changed", "", "fix_arguments")
			}
			return protocol.ErrorResult("validation_failed", "invalid pagination cursor", "", "fix_arguments")
		}
		if cp.Offset != nil && *cp.Offset >= 0 {
			offset = int(*cp.Offset)
		}
	}
	all, err := p.store.ListJobs(principal, stateFilter, 0)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed listing jobs", "", "retry_later")
	}
	if offset > len(all) {
		offset = len(all)
	}
	end := offset + limit
	hasMore := end < len(all)
	if end > len(all) {
		end = len(all)
	}
	items := make([]map[string]any, 0, end-offset)
	for _, j := range all[offset:end] {
		item := map[string]any{
			"job_id":       j.JobID,
			"state":        j.State,
			"version":      j.Version,
			"tool":         j.Tool,
			"done":         j.Done,
			"total":        j.Total,
			"stage":        j.Stage,
			"partial":      j.Partial,
			"needs_review": j.NeedsReview,
			"review_count": j.ReviewCount,
			"created_at":   j.CreatedAt,
			"updated_at":   j.UpdatedAt,
		}
		if j.Recipe != "" {
			item["recipe"] = j.Recipe
		}
		if j.OutputArtifactID != "" {
			item["output_artifact_id"] = j.OutputArtifactID
		}
		items = append(items, item)
	}
	out := map[string]any{
		"jobs":        items,
		"executed_on": p.executedOn(),
	}
	if hasMore {
		nextOff := int64(end)
		if nextTok, err := worker.EncodeCursor(worker.CursorPayload{
			V:          1,
			Kind:       "job_list",
			ParamsHash: paramsHash,
			Offset:     &nextOff,
			Exp:        p.cfg.Now().Add(cursorTTL).Unix(),
		}); err == nil {
			out["next_cursor"] = nextTok
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed encoding job list", "", "retry_later")
	}
	return p.validateAndWrapOutput("job_status", b, nil, nil)
}

func (p *Pack) formatSingleJobStatus(principal string, j *docstore.Job) ([]byte, error) {
	m := map[string]any{
		"job_id":      j.JobID,
		"state":       j.State,
		"version":     j.Version,
		"tool":        j.Tool,
		"done":        j.Done,
		"total":       j.Total,
		"stage":       j.Stage,
		"executed_on": p.executedOn(),
	}
	if j.ExecutedOn != nil {
		m["executed_on"] = j.ExecutedOn
	}
	if j.Recipe != "" {
		m["recipe"] = j.Recipe
	}
	switch j.State {
	case docstore.StateQueued, docstore.StateWorking:
	case docstore.StateCompleted:
		m["partial"] = j.Partial
		m["needs_review"] = j.NeedsReview
		m["review_count"] = j.ReviewCount
		items := j.ReviewItems
		if items == nil {
			items = []docstore.ReviewItem{}
		}
		m["review_items"] = items
		outs := j.Outputs
		if outs == nil {
			outs = []docstore.OutputRef{}
		}
		m["outputs"] = outs
		if j.OutputArtifactID != "" {
			m["output_artifact_id"] = j.OutputArtifactID
		}
		if j.ManifestArtifactID != "" {
			m["manifest_artifact_id"] = j.ManifestArtifactID
		}
		if j.ResultArtifactID != "" {
			m["result_truncated"] = true
			m["result_artifact_id"] = j.ResultArtifactID
			origSize := int64(worker.MaxInlineResultBytes + 1)
			if sum, err := p.store.Info(principal, j.ResultArtifactID); err == nil && sum.Bytes > 0 {
				origSize = sum.Bytes
			}
			m["truncation"] = map[string]any{
				"reason":        "inline_result_budget",
				"unit":          "bytes",
				"original_size": origSize,
				"returned_size": 0,
				"artifact_id":   j.ResultArtifactID,
			}
		} else if len(j.Result) > 0 {
			m["result"] = j.Result
		}
	case docstore.StateFailed:
		m["partial"] = j.Partial
		if len(j.Outputs) > 0 {
			m["outputs"] = j.Outputs
		}
		m["error"] = j.Error
	case docstore.StateCancelled:
		if j.Reason != "" {
			m["reason"] = j.Reason
		}
	}
	return json.Marshal(m)
}

// cancelJob is the shared cancellation path for the job_cancel
// tool and the SEP-2663 tasks/cancel adapter: store transition
// plus worker process-group termination, never store-only.
func (p *Pack) cancelJob(ctx context.Context, principal, jobID, reason string) (job *docstore.Job, alreadyTerminal, killedPG bool, err error) {
	job, alreadyTerminal, err = p.store.Cancel(principal, jobID, reason)
	if err != nil {
		return nil, false, false, err
	}
	if !alreadyTerminal {
		p.mu.Lock()
		aj := p.active[jobID]
		p.mu.Unlock()
		if aj != nil {
			wasAccepted := aj.isAccepted()
			aj.cancel()
			// Only a safe token reason crosses to the worker;
			// arbitrary user prose never does (cancel, round 4).
			if err := p.client.Cancel(ctx, aj.requestID, "job_cancelled"); err == nil && wasAccepted {
				killedPG = true
			}
		}
		p.notifyJob(jobID)
	}
	return job, alreadyTerminal, killedPG, nil
}

func (p *Pack) handleJobCancel(ctx context.Context, principal string, args map[string]any) protocol.Result {
	jobID, _ := args["job_id"].(string)
	reason, _ := args["reason"].(string)

	job, alreadyTerminal, killedPG, err := p.cancelJob(ctx, principal, jobID, reason)
	if err != nil {
		if errors.Is(err, docstore.ErrNotFound) {
			return protocol.ErrorResult("validation_failed", "job not found", "", "list_jobs")
		}
		return protocol.ErrorResult("validation_failed", "failed cancelling job", "", "retry_later")
	}

	out := map[string]any{
		"job_id":           job.JobID,
		"state":            job.State,
		"already_terminal": alreadyTerminal,
		"killed_worker_pg": killedPG,
		"executed_on":      p.executedOn(),
	}
	b, err := json.Marshal(out)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed encoding cancel result", "", "retry_later")
	}
	return p.validateAndWrapOutput("job_cancel", b, nil, nil)
}

// --- Source Resolution & Ingest ---

// walkToolSources rewrites every source reference in args to an artifact_id:
// existing artifact ids are ACL-checked and host paths go through hostPath.
// It returns a deep copy of the rewritten maps plus the referenced ids.
func (p *Pack) walkToolSources(principal, tool string, args map[string]any, hostPath func(raw string) (string, *protocol.StructuredError)) (map[string]any, map[string]string, []string, *protocol.StructuredError) {
	resolvedMap := map[string]string{}
	seenRefs := map[string]bool{}
	var refIDs []string

	addRef := func(id string) {
		if !seenRefs[id] {
			seenRefs[id] = true
			refIDs = append(refIDs, id)
		}
	}

	resolveOne := func(raw string) (string, *protocol.StructuredError) {
		trimmed := strings.TrimSpace(raw)
		if reArtifactIDExact.MatchString(trimmed) {
			if !p.store.HasAccess(principal, trimmed) {
				// No oracle leak across principals!
				return "", &protocol.StructuredError{
					ErrorCode:  "validation_failed",
					Error:      "source artifact not found",
					Hint:       "Upload the document or verify artifact ownership.",
					NextAction: "list_artifacts",
				}
			}
			addRef(trimmed)
			return trimmed, nil
		}
		if existing, ok := resolvedMap[raw]; ok {
			addRef(existing)
			return existing, nil
		}
		id, se := hostPath(raw)
		if se != nil {
			return "", se
		}
		resolvedMap[raw] = id
		addRef(id)
		return id, nil
	}

	var walk func(path []string, key string, node any) (any, *protocol.StructuredError)
	walk = func(path []string, key string, node any) (any, *protocol.StructuredError) {
		if isFormFieldMapPath(tool, path) {
			return node, nil
		}
		if key == "quad_overrides" {
			m, ok := node.(map[string]any)
			if !ok {
				return node, nil
			}
			out := make(map[string]any, len(m))
			for k, v := range m {
				if reArtifactIDExact.MatchString(k) {
					if !p.store.HasAccess(principal, k) {
						return nil, &protocol.StructuredError{
							ErrorCode:  "validation_failed",
							Error:      "referenced artifact not found",
							NextAction: "list_artifacts",
						}
					}
					addRef(k)
				}
				out[k] = v
			}
			return out, nil
		}
		if key == "source" || key == "artifact_id" || strings.HasSuffix(key, "_artifact_id") {
			s, ok := node.(string)
			if !ok {
				return node, nil
			}
			id, se := resolveOne(s)
			if se != nil {
				return nil, se
			}
			return id, nil
		}
		if key == "sources" || key == "inputs" || strings.HasSuffix(key, "_artifact_ids") {
			arr, ok := node.([]any)
			if !ok {
				return node, nil
			}
			out := make([]any, len(arr))
			for i, elem := range arr {
				s, ok := elem.(string)
				if !ok {
					out[i] = elem
					continue
				}
				id, se := resolveOne(s)
				if se != nil {
					return nil, se
				}
				out[i] = id
			}
			return out, nil
		}
		switch v := node.(type) {
		case map[string]any:
			out := make(map[string]any, len(v))
			for k, val := range v {
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = k
				rv, se := walk(next, k, val)
				if se != nil {
					return nil, se
				}
				out[k] = rv
			}
			return out, nil
		case []any:
			out := make([]any, len(v))
			for i, elem := range v {
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = "*"
				rv, se := walk(next, "", elem)
				if se != nil {
					return nil, se
				}
				out[i] = rv
			}
			return out, nil
		default:
			return node, nil
		}
	}

	resolvedArgs, se := walk(nil, "", args)
	if se != nil {
		return nil, nil, nil, se
	}
	return resolvedArgs.(map[string]any), resolvedMap, refIDs, nil
}

func mapIngestError(err error) *protocol.StructuredError {
	switch {
	case errors.Is(err, ErrPathOutsideRoots), errors.Is(err, ErrHardlinkRejected):
		return &protocol.StructuredError{
			ErrorCode:  "path_outside_roots",
			Error:      "source path is outside configured allowed_roots or violates link policy",
			Hint:       "Upload the file via /docstore/v1/artifacts or place a regular single-link file inside an allowed root.",
			NextAction: "fix_arguments",
		}
	case errors.Is(err, ErrNotRegularFile):
		return &protocol.StructuredError{
			ErrorCode:  "validation_failed",
			Error:      "source path is not a regular file",
			NextAction: "fix_arguments",
		}
	case errors.Is(err, ErrInputTooLarge), errors.Is(err, docstore.ErrQuota), errors.Is(err, docstore.ErrPayloadTooLarge):
		return &protocol.StructuredError{
			ErrorCode:  "resource_limit",
			Error:      "source exceeds input size cap or docstore quota",
			NextAction: "manage_artifacts",
		}
	default:
		return &protocol.StructuredError{
			ErrorCode:  "validation_failed",
			Error:      "failed ingesting source document",
			NextAction: "fix_arguments",
		}
	}
}

// ingestToolSources ingests host-path sources (openat2 allowed_roots) under
// ctx, drawing on the aggregate quota reservation taken in preflight.
// Call only after preflight accepted the request.
func (p *Pack) ingestToolSources(ctx context.Context, principal, tool string, args map[string]any, retention string, reservation *docstore.QuotaReservation, pre *preflightResult) (map[string]any, map[string]string, []string, *protocol.StructuredError) {
	return p.walkToolSources(principal, tool, args, func(raw string) (string, *protocol.StructuredError) {
		expected := ""
		if pre != nil {
			expected = pre.resolvedMap[raw]
		}
		if expected != "" && p.store.HasAccess(principal, expected) {
			// Dedup: content hash was verified in preflight and
			// the grant already exists; only retention/label may
			// need upgrading. No temp write, no quota charge.
			label := docstore.SanitizeFilenameLabel(filepath.Base(raw))
			putRes, err := p.store.EnsureGrantReserved(principal, expected, retention, label, reservation)
			if err != nil {
				return "", mapIngestError(err)
			}
			return putRes.ArtifactID, nil
		}
		putRes, err := p.roots.IngestExpected(ctx, p.store, principal, raw, retention, p.cfg.MaxInputBytes, p.cfg.AllowHardlinks, reservation, expected)
		if err != nil {
			return "", mapIngestError(err)
		}
		return putRes.ArtifactID, nil
	})
}

func passwordRefError() *protocol.StructuredError {
	return &protocol.StructuredError{
		ErrorCode:  "password_required",
		Error:      "requested password_ref could not be resolved",
		Hint:       "Configure the referenced key in password_refs_file (0600 regular file).",
		NextAction: "provide_password_ref",
	}
}

// resolvePasswords loads ephemeral secrets bound to (principal, scope).
func (p *Pack) resolvePasswords(principal, scope, tool string, args map[string]any) (worker.RequestSecrets, *protocol.StructuredError) {
	secrets, err := p.passwords.ResolveScoped(principal, scope, ExtractPasswordRefs(tool, args))
	if err != nil {
		return nil, passwordRefError()
	}
	return secrets, nil
}

// secretScope binds cached secrets to the exact set of input artifacts.
func secretScope(refIDs []string) string {
	ids := append([]string(nil), refIDs...)
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

type preflightResult struct {
	args            map[string]any // worker args with real artifact_ids
	hasExport       bool
	exportRootIdx   int
	exportedRelPath string
	hostBytes       int64 // unique host-source bytes not already granted
	existingBytes   int64 // bytes of already-granted referenced artifacts
	refIDs          []string
	resolvedMap     map[string]string // raw host path -> artifact_id
	passwordRefs    []string
	idemKey         string // export-folded idempotency key, if any
}

// checkPasswordRefs verifies password_ref existence. It is called
// only after queue/quota/idempotency reservations are held, so a
// request rejected by those checks never reads the secrets file or
// evicts cached entries (CheckRefs side effects, round 3).
func (p *Pack) checkPasswordRefs(pre *preflightResult) *protocol.StructuredError {
	if p.passwords.CheckRefs(pre.passwordRefs) != nil {
		return passwordRefError()
	}
	return nil
}

// verifyResumeParent enforces the U2.6 review-resume invariant
// preflight (the worker re-verifies against the parent manifest):
// resume_from_job must name a completed document_pipeline job owned
// by the principal, with the same recipe and the same ordered
// unique input artifact ids (parent hash match). Index-keyed
// overrides depend on input order, so order is part of the match;
// duplicate inputs collapse to first-seen order because the job
// manifest cannot repeat an (artifact, role) ref. Failures are
// generic: no cross-principal oracle.
func (p *Pack) verifyResumeParent(principal, tool string, dry map[string]any, resume string) *protocol.StructuredError {
	generic := &protocol.StructuredError{
		ErrorCode:  "validation_failed",
		Error:      "resume_from_job does not name a completed document_pipeline job with the same recipe and inputs",
		Hint:       "Resume from the completed job that produced the review items, with identical inputs in the same order.",
		NextAction: "list_jobs",
	}
	if tool != "document_pipeline" {
		return generic
	}
	parent, err := p.store.GetJob(principal, resume)
	if err != nil || parent.Tool != "document_pipeline" || parent.State != "completed" {
		return generic
	}
	recipe, _ := dry["recipe"].(string)
	if recipe == "" || parent.Recipe != recipe {
		return generic
	}
	manifest, err := p.store.ReadManifest(principal, resume)
	if err != nil || manifest.Tool != "document_pipeline" || manifest.Recipe != recipe {
		return generic
	}
	seen := map[string]bool{}
	var current []string
	for _, id := range stringListArg(dry["inputs"]) {
		if id == "" {
			return generic
		}
		if !seen[id] {
			seen[id] = true
			current = append(current, id)
		}
	}
	if len(current) != len(manifest.Inputs) {
		return generic
	}
	for i, ref := range manifest.Inputs {
		if ref.ArtifactID != current[i] {
			return generic
		}
	}
	return nil
}

// preflight performs every check that can reject a request BEFORE any source
// is ingested or any secret is collected (M2): config policy on all nested
// steps, artifact ACLs, export path and destination, worker-args
// validation, source accessibility and aggregate ingest size. Host
// sources are content-hashed (not ingested) so args carry real
// artifact_ids: idempotency peek and dedup quota then decide on the
// same ids Submit will see. Password_ref existence is deliberately
// NOT checked here (see checkPasswordRefs).
func (p *Pack) preflight(ctx context.Context, principal, tool string, args map[string]any) (*preflightResult, *protocol.StructuredError) {
	if se := CheckStaticPolicy(tool, args, p.cfg.Policy); se != nil {
		return nil, se
	}
	invalid := func(msg string) *protocol.StructuredError {
		return &protocol.StructuredError{ErrorCode: "validation_failed", Error: msg, NextAction: "fix_arguments"}
	}
	type hostInfo struct {
		id   string
		size int64
	}
	hosts := map[string]hostInfo{}
	// Aggregate preflight hashing is bounded in count and total
	// bytes and runs under the caller's context, so many/large
	// sources cannot burn unbounded time before queue/quota
	// decisions (HashSource bounded context, round 4). Duplicate
	// content at different paths is hashed once per path but the
	// aggregate cap still applies.
	const maxPreflightSources = 512
	var hashedBytes int64
	dry, resolvedMap, refIDs, se := p.walkToolSources(principal, tool, args, func(raw string) (string, *protocol.StructuredError) {
		if hi, ok := hosts[raw]; ok {
			return hi.id, nil
		}
		if len(hosts) >= maxPreflightSources {
			return "", mapIngestError(docstore.ErrQuota)
		}
		if err := ctx.Err(); err != nil {
			return "", &protocol.StructuredError{ErrorCode: "timeout", Error: "operation deadline exceeded during source preflight", NextAction: "retry_later"}
		}
		remaining := p.cfg.MaxDocstoreBytes - hashedBytes
		if remaining <= 0 {
			return "", mapIngestError(docstore.ErrQuota)
		}
		limit := p.cfg.MaxInputBytes
		if remaining < limit {
			limit = remaining
		}
		id, size, err := p.roots.HashSourceContext(ctx, raw, limit, p.cfg.AllowHardlinks)
		if err != nil {
			if ctx.Err() != nil {
				return "", &protocol.StructuredError{ErrorCode: "timeout", Error: "operation deadline exceeded during source preflight", NextAction: "retry_later"}
			}
			return "", mapIngestError(err)
		}
		hashedBytes += size
		hosts[raw] = hostInfo{id: id, size: size}
		return id, nil
	})
	if se != nil {
		return nil, se
	}
	if resume, ok := dry["resume_from_job"].(string); ok && resume != "" {
		if se := p.verifyResumeParent(principal, tool, dry, resume); se != nil {
			return nil, se
		}
	}
	out := &preflightResult{args: dry, exportRootIdx: -1, refIDs: refIDs, resolvedMap: resolvedMap}
	if idem, _ := dry["idempotency_key"].(string); idem != "" {
		out.idemKey = idem
	}
	for _, id := range refIDs {
		if sum, err := p.store.Info(principal, id); err == nil {
			out.existingBytes += sum.Bytes
		}
	}
	if rawExp, ok := dry["export_path"].(string); ok && rawExp != "" {
		idx, rel, err := p.roots.ResolveExportPath(rawExp)
		if err != nil {
			return nil, mapIngestError(err)
		}
		// Destination existence/confinement is checked now, not after
		// ingest + job execution (export preflight). Dry runs do not
		// export, so an occupied destination does not reject them.
		// An idempotent replay's destination exists because the
		// original job exported it; that is not a rejection.
		replay := false
		if idem, _ := dry["idempotency_key"].(string); idem != "" {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s", idem, idx, rel)))
			replay = p.store.HasIdempotency(principal, tool, "export-"+hex.EncodeToString(sum[:16]))
		}
		if dryRun, _ := dry["dry_run"].(bool); !dryRun && !replay {
			if err := p.roots.CheckExport(idx, rel); err != nil {
				if errors.Is(err, ErrOutputExists) {
					return nil, &protocol.StructuredError{
						ErrorCode:  "output_exists",
						Error:      "export destination already exists",
						NextAction: "fix_arguments",
					}
				}
				return nil, mapIngestError(err)
			}
		}
		out.hasExport, out.exportRootIdx, out.exportedRelPath = true, idx, rel
		delete(dry, "export_path")
		if out.idemKey != "" {
			// Fold export identity into the idempotency key (the
			// worker never sees export_path): same key + different
			// export target is a different job.
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s", out.idemKey, idx, rel)))
			out.idemKey = "export-" + hex.EncodeToString(sum[:16])
			dry["idempotency_key"] = out.idemKey
		}
	}
	refs := ExtractPasswordRefs(tool, dry)
	var placeholders map[string]string
	if len(refs) > 0 {
		placeholders = make(map[string]string, len(refs))
		for _, ref := range refs {
			placeholders[ref] = "x"
		}
	}
	if err := worker.ValidateWorkerArgs(tool, dry, placeholders); err != nil {
		return nil, invalid("arguments failed worker safety validation")
	}
	if err := worker.ValidateToolInputSafety(tool, dry); err != nil {
		return nil, invalid("arguments failed safety conditional check")
	}
	out.passwordRefs = refs
	seenID := map[string]bool{}
	for _, hi := range hosts {
		if seenID[hi.id] {
			continue
		}
		seenID[hi.id] = true
		if p.store.HasAccess(principal, hi.id) {
			continue // dedup: already granted, charges nothing
		}
		out.hostBytes += hi.size
		if out.hostBytes < 0 || out.hostBytes > p.cfg.MaxDocstoreBytes {
			return nil, mapIngestError(docstore.ErrQuota)
		}
	}
	return out, nil
}

// --- Sync Read Tools (7 tools) ---

func (p *Pack) handleSyncRead(ctx context.Context, receiptTime time.Time, principal, tool string, args map[string]any, san *Sanitizer) protocol.Result {
	deadline := receiptTime.Add(time.Duration(p.cfg.SyncTimeoutMs) * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	syncCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	// 1. Reject everything rejectable before any side effect.
	pre, se := p.preflight(syncCtx, principal, tool, args)
	if se != nil {
		return protocol.Result{StructError: se}
	}
	// Worker unavailable/incompatible is refused before ingest or any
	// secret read: a rejected sync request has no side effects (M2).
	hello, helloErr := p.dispatchHello(syncCtx)
	if helloErr != nil {
		return protocol.Result{StructError: helloErr}
	}
	if se := CheckHelloPolicy(tool, pre.args, hello); se != nil {
		return protocol.Result{StructError: se}
	}

	// 2. Reserve aggregate ingest + render output quota before work
	// starts (M1/M2): if the sum does not fit, nothing is ingested.
	reserve := pre.hostBytes
	if tool == "document_render" {
		reserve += maxRenderTotalBytes
	}
	quota, err := p.store.ReserveQuota(principal, reserve)
	if err != nil {
		return mapSubmitError(err)
	}
	defer quota.Release()

	// 3. Acquire the light slot before ingest/secrets, so a queue-full
	// rejection also has no side effects (M2). Fail-fast <5s remaining
	// is re-checked after ingest below.
	release, _, err := p.pool.AcquireSync(syncCtx, principal, deadline)
	if err != nil {
		return p.clientErrorResult(err, san)
	}
	defer release()

	// Password_ref existence is checked only now that hello, quota
	// and slot are held: earlier rejections must not read the
	// secrets file or evict cached entries (round 3).
	if se := p.checkPasswordRefs(pre); se != nil {
		return protocol.Result{StructError: se}
	}

	// 4. Source resolution (read_cache retention keeps read tools non-retaining).
	workerArgs, _, refIDs, se := p.ingestToolSources(syncCtx, principal, tool, args, docstore.RetentionReadCache, quota, pre)
	if se != nil {
		return protocol.Result{StructError: se}
	}

	// 5. Ephemeral password resolution (never persisted/logged). The
	// sync call is terminal on return, so its cache scope is evicted.
	scope := secretScope(refIDs)
	secrets, se := p.resolvePasswords(principal, scope, tool, workerArgs)
	if se != nil {
		return protocol.Result{StructError: se}
	}
	defer worker.ZeroSecrets(secrets)
	defer p.passwords.EvictScope(principal, scope)
	san.AddSecrets(secrets)

	// Host generic strings joint (blocking, round 7): if the
	// inevitable host leaves (states, false/0 defaults, tool,
	// executed_on, generic errors) whole-carry or tile the
	// secret by themselves, no response can be safe; refuse
	// before dispatch. The cached hello is re-sanitized against
	// this request's secrets (cross-request hello secret).
	if san.HostGenericWholeOrSplit(tool, "", "", p.executedOn()) {
		return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
	}
	hello = san.SanitizeHelloAck(hello)
	if se := CheckHelloPolicy(tool, args, hello); se != nil {
		return protocol.Result{StructError: se}
	}
	if err := worker.ValidateWorkerArgs(tool, workerArgs, secrets); err != nil {
		return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
	}

	remaining := deadline.Sub(p.cfg.Now())
	if remaining < p.cfg.MinSyncRemaining {
		return p.clientErrorResult(worker.ErrQueueFull, san)
	}

	ph, err := docstore.PrincipalHash(principal)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "invalid principal", "", "authenticate")
	}
	rawWorkerArgs, err := worker.CanonicalJSON(workerArgs)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed encoding worker args", "", "fix_arguments")
	}

	deadlineMs := int(remaining.Milliseconds())
	if deadlineMs < 100 {
		deadlineMs = 100
	}
	if deadlineMs > 25000 {
		deadlineMs = 25000
	}
	corpusGrants, corpusTruncated, gerr := p.corpusGrantsFor(principal, tool, workerArgs)
	if gerr != nil {
		return protocol.ErrorResult("worker_unavailable", "corpus grant set unavailable", "", "retry")
	}
	reqID := newRequestID("sync")
	req := worker.RequestFrame{
		Proto:                 worker.ProtoVersion,
		Type:                  "request",
		RequestID:             reqID,
		Tool:                  tool,
		Slot:                  "light",
		Args:                  rawWorkerArgs,
		DeadlineMs:            deadlineMs,
		PrincipalHash:         ph,
		CorpusGrants:          corpusGrants,
		CorpusGrantsTruncated: corpusTruncated,
		Secrets:               secrets,
	}

	// Sync scratch is wiped on every exit path.
	scratch := filepath.Join(p.store.Dir(), "jobs", reqID)
	defer func() { _ = os.RemoveAll(scratch) }()

	execRes, err := p.client.Execute(syncCtx, req, worker.ExecHooks{})
	worker.ZeroSecrets(secrets)
	if err != nil {
		p.noteWorkerFailure(err)
		return p.clientErrorResult(err, san)
	}
	resp := execRes.Response
	hostGeneric := HostGenericLeaves(tool, "", "", p.executedOn())
	if !resp.OK {
		if san.SecretSplitJointChannelsHost(
			append(ExtraResponseChannels(&resp), HelloLeaves(hello), ErrorLeaves(resp.Error)),
			[][]string{JSONLeaves(resp.Data)}, [][]string{hostGeneric}) {
			return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
		}
		return protocol.Result{StructError: san.SanitizeWorkerErrorWithChannels(
			resp.Error,
			append(ExtraResponseChannels(&resp), HelloLeaves(hello)),
			[][]string{JSONLeaves(resp.Data)})}
	}
	// Every worker channel jointly: produced all fields + metrics +
	// ErrorData against parsed result-JSON leaves. A split using any
	// unhandled leaf fails before anything is persisted; a split
	// wholly inside result JSON is redacted by SanitizeWorkerJSON.
	if san.WholeSecretInResponseNumbers(&resp) ||
		san.SplitJointChannels(
			append(ExtraResponseChannels(&resp), HelloLeaves(hello)),
			[][]string{JSONLeaves(resp.Data)}) ||
		san.SecretSplitJointChannelsHost(
			append(ExtraResponseChannels(&resp), HelloLeaves(hello)),
			[][]string{JSONLeaves(resp.Data)}, [][]string{hostGeneric}) {
		return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
	}

	data, err := san.SanitizeWorkerJSON(resp.Data, p.schemas[tool].vocab)
	if err != nil {
		data = nil // rejected by output validation below
	}
	out := p.validateAndWrapOutput(tool, data, nil, nil)
	if out.StructError != nil {
		return out
	}

	// 6. Enforce produced-file caps before anything is persisted (M4).
	maxFiles, maxBytes := maxSyncProducedFiles, int64(maxSyncProducedBytes)
	if tool == "document_render" {
		maxFiles, maxBytes = maxRenderImages, maxRenderTotalBytes
	}
	if p.cfg.MaxJobOutputBytes < maxBytes {
		maxBytes = p.cfg.MaxJobOutputBytes
	}
	var declaredSync int64
	for _, pf := range resp.ProducedFiles {
		declaredSync += pf.Bytes
	}
	if !p.acquireBuffer(declaredSync) {
		return protocol.ErrorResult("resource_limit", "aggregate staged output buffering limit reached", "", "retry_later")
	}
	defer p.releaseBuffer(declaredSync)
	blobs, se := readAndVerifyStagedFiles(p.store.Dir(), reqID, resp.ProducedFiles, maxFiles, maxBytes, true, san)
	if se != nil {
		return protocol.Result{StructError: se}
	}
	if tool == "document_render" {
		out.Images, out.ResourceLinks, se = p.collectRenderOutputs(principal, data, blobs, quota, refIDs)
	} else {
		se = p.persistSyncOutputs(principal, blobs, quota, refIDs)
	}
	if se != nil {
		return protocol.Result{StructError: se}
	}
	return out
}

// noteWorkerFailure forces a new handshake after a crash or lost connection.
func (p *Pack) noteWorkerFailure(err error) {
	var ce *worker.ClientError
	if errors.As(err, &ce) && (ce.Code == "worker_crashed" || ce.Code == "worker_unavailable") {
		p.invalidateHello()
	}
}

// persistSyncOutputs stores verified sync outputs, all-or-nothing on quota.
func (p *Pack) persistSyncOutputs(principal string, blobs []docstore.ProducedBlob, quota *docstore.QuotaReservation, inputRefs []string) *protocol.StructuredError {
	return p.persistSyncOutputsLineage(principal, blobs, quota, inputRefs)
}

func (p *Pack) persistSyncOutputsLineage(principal string, blobs []docstore.ProducedBlob, quota *docstore.QuotaReservation, inputRefs []string) *protocol.StructuredError {
	// Dedupe identical content and reserve only bytes that are not
	// already granted to this principal; PutMany then admits the
	// aggregate atomically so a refusal persists nothing (M1 round 2).
	seen := map[string]bool{}
	reqs := make([]docstore.PutRequest, 0, len(blobs))
	var newBytes int64
	for _, b := range blobs {
		id := docstore.ArtifactIDFor(b.Data)
		if seen[id] {
			continue
		}
		seen[id] = true
		if !p.store.HasAccess(principal, id) {
			newBytes += int64(len(b.Data))
		}
		// Provenance: every sync output records the inputs it was
		// derived from (render provenance minor, round 3).
		var lineage []string
		for _, ref := range inputRefs {
			if ref != id {
				lineage = append(lineage, ref)
			}
		}
		reqs = append(reqs, docstore.PutRequest{
			Principal: principal,
			Data:      b.Data,
			MediaType: b.MediaType,
			Retention: b.Retention,
			Label:     b.Label,
			Lineage:   lineage,
		})
	}
	if held := quota.Bytes(); newBytes > held {
		if err := quota.Expand(newBytes - held); err != nil {
			return mapIngestError(err)
		}
	}
	if _, err := p.store.PutMany(reqs, quota); err != nil {
		return mapIngestError(err)
	}
	return nil
}

func (p *Pack) collectRenderOutputs(principal string, data json.RawMessage, blobs []docstore.ProducedBlob, quota *docstore.QuotaReservation, inputRefs []string) ([]protocol.Image, []protocol.ResourceLink, *protocol.StructuredError) {
	limit := func(msg string) ([]protocol.Image, []protocol.ResourceLink, *protocol.StructuredError) {
		return nil, nil, &protocol.StructuredError{ErrorCode: "resource_limit", Error: msg}
	}
	invalid := func(msg string) ([]protocol.Image, []protocol.ResourceLink, *protocol.StructuredError) {
		return nil, nil, &protocol.StructuredError{ErrorCode: "validation_failed", Error: msg}
	}
	var parsed struct {
		ArtifactID        string   `json:"artifact_id"`
		RenderedCount     int      `json:"rendered_count"`
		TotalImageBytes   int64    `json:"total_image_bytes"`
		RenderArtifactIDs []string `json:"render_artifact_ids"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return invalid("invalid document_render response payload")
	}
	if parsed.RenderedCount < 0 || parsed.RenderedCount > maxRenderImages || len(parsed.RenderArtifactIDs) > maxRenderImages {
		return limit("document_render exceeded maximum 4 images cap")
	}
	// Count, ids and declared total must agree exactly with the staged
	// bytes; a lying count/total or duplicated id is off-contract and
	// nothing is persisted (M4 round 2).
	if parsed.RenderedCount != len(parsed.RenderArtifactIDs) {
		return invalid("document_render rendered_count does not match render_artifact_ids")
	}
	// Provenance: the render must name one of this request's inputs
	// as its source (render provenance minor, round 3).
	inputSet := make(map[string]bool, len(inputRefs))
	for _, ref := range inputRefs {
		inputSet[ref] = true
	}
	if parsed.ArtifactID == "" || !inputSet[parsed.ArtifactID] {
		return invalid("document_render artifact_id is not an input of this request")
	}
	if parsed.RenderedCount == 0 || len(parsed.RenderArtifactIDs) == 0 {
		return invalid("document_render produced no images")
	}
	seenIDs := make(map[string]bool, len(parsed.RenderArtifactIDs))
	duplicateIDs := false
	for _, aid := range parsed.RenderArtifactIDs {
		if seenIDs[aid] {
			duplicateIDs = true
		}
		seenIDs[aid] = true
	}
	if parsed.TotalImageBytes > maxRenderTotalBytes || parsed.TotalImageBytes < 0 {
		return limit("document_render exceeded 2.4 MiB total image byte cap")
	}

	// Gather and measure every image to inline before persisting anything.
	staged := make(map[string]docstore.ProducedBlob, len(blobs))
	for _, b := range blobs {
		id := docstore.ArtifactIDFor(b.Data)
		if _, dup := staged[id]; dup {
			return invalid("document_render produced duplicate staged outputs")
		}
		if !seenIDs[id] {
			return invalid("document_render produced an unreferenced staged output")
		}
		staged[id] = b
	}
	type render struct {
		data        []byte
		media, name string
	}
	renders := make([]render, 0, len(parsed.RenderArtifactIDs))
	var total int64
	unproven := false
	for idx, aid := range parsed.RenderArtifactIDs {
		var r render
		if b, ok := staged[aid]; ok {
			r = render{data: b.Data, media: b.MediaType, name: b.Label}
		} else {
			// A pre-existing artifact may only be returned as a
			// render when its lineage proves derivation from the
			// specific source artifact this render names (not
			// merely any input); otherwise a compromised worker
			// could inline any image the principal owns.
			file, sum, err := p.store.OpenBlob(principal, aid)
			if err != nil {
				return invalid("rendered image artifact not available in docstore")
			}
			if sum.Bytes < 0 || sum.Bytes > maxRenderTotalBytes-total {
				_ = file.Close()
				return limit("document_render inline images exceed 2.4 MiB total cap")
			}
			raw := make([]byte, sum.Bytes)
			_, rerr := io.ReadFull(file, raw)
			_ = file.Close()
			if rerr != nil {
				return invalid("rendered image artifact not available in docstore")
			}
			proven := aid == parsed.ArtifactID
			for _, parent := range sum.LineageParents {
				if parent == parsed.ArtifactID {
					proven = true
					break
				}
			}
			if !proven {
				unproven = true
			}
			r = render{data: raw, media: sum.MediaType, name: sum.Label}
		}
		switch r.media {
		case "image/png", "image/jpeg", "image/webp", "image/tiff", "image/gif", "image/bmp", "image/heic", "image/heif":
		default:
			return invalid("document_render output is not an inlineable raster image")
		}
		if clean := NewSanitizer(p.baseForbiddenTerms()).SanitizeProducedLabel(r.name); clean != "" {
			r.name = clean
		} else {
			r.name = ""
		}
		if total += int64(len(r.data)); total > maxRenderTotalBytes {
			return limit("document_render inline images exceed 2.4 MiB total cap")
		}
		if r.name == "" {
			r.name = fmt.Sprintf("render-%d.png", idx+1)
		}
		renders = append(renders, r)
	}
	if duplicateIDs {
		return invalid("document_render render_artifact_ids contains duplicates")
	}
	if parsed.TotalImageBytes != total {
		return invalid("document_render total_image_bytes does not match staged image bytes")
	}
	if unproven {
		return invalid("rendered image artifact has no lineage to this request's inputs")
	}
	if se := p.persistSyncOutputsLineage(principal, blobs, quota, []string{parsed.ArtifactID}); se != nil {
		return nil, nil, se
	}

	var images []protocol.Image
	var links []protocol.ResourceLink
	for i, r := range renders {
		images = append(images, protocol.Image{MIMEType: r.media, Data: r.data})
		sz := int64(len(r.data))
		links = append(links, protocol.ResourceLink{
			URI:       "artifact://sha256/" + strings.TrimPrefix(parsed.RenderArtifactIDs[i], "sha256:"),
			Name:      r.name,
			MIMEType:  r.media,
			SizeBytes: &sz,
		})
	}
	return images, links, nil
}

// --- Async Mutating Tools (10 tools) ---

func (p *Pack) handleAsyncSubmit(ctx context.Context, principal, tool string, args map[string]any, san *Sanitizer) protocol.Result {
	ingestCtx, cancelIngest := context.WithTimeout(ctx, p.cfg.AsyncJobDeadline)
	defer cancelIngest()

	// 1. Reject everything rejectable before any side effect. export_path is
	// resolved here and stripped before Submit/dispatch: the worker never
	// sees it, Go exports in docstore.Complete step 4.
	pre, se := p.preflight(ingestCtx, principal, tool, args)
	if se != nil {
		return protocol.Result{StructError: se}
	}
	// An unreachable worker still queues a durable job (which then fails);
	// an incompatible or misbehaving one is refused outright.
	hello, se := p.dispatchHello(ingestCtx)
	if se != nil && se.ErrorCode != "worker_unavailable" {
		return protocol.Result{StructError: se}
	}
	if se := CheckHelloPolicy(tool, pre.args, hello); se != nil {
		return protocol.Result{StructError: se}
	}
	// Idempotency is decided before any side effect (M2 round 3):
	// serialize per key, then peek. A replay returns the existing
	// job and a conflict is refused without ingest, secret reads,
	// queue or quota consumption.
	waitMs := 0
	if num, ok := args["wait_ms"].(json.Number); ok {
		if n, err := num.Int64(); err == nil && n > 0 {
			waitMs = int(n)
		}
	}
	var releaseIdem func()
	defer func() {
		if releaseIdem != nil {
			releaseIdem()
		}
	}()
	if pre.idemKey != "" {
		var err error
		releaseIdem, err = p.acquireIdemLock(ingestCtx, principal+"\x00"+tool+"\x00"+pre.idemKey)
		if err != nil {
			return p.clientErrorResult(err, san)
		}
		existing, err := p.store.PeekIdempotency(principal, tool, pre.idemKey, pre.args, pre.resolvedMap)
		if err != nil {
			return mapSubmitError(err)
		}
		if existing != nil {
			// Replay: terminal or not, evict any cached secret
			// scope for these inputs (M3 terminal replay).
			p.passwords.EvictScope(principal, secretScope(pre.refIDs))
			// Release the per-key lock before waiting: a replay
			// waiter must not block duplicate submissions for
			// the whole wait_ms (replay lock, round 4).
			if releaseIdem != nil {
				releaseIdem()
				releaseIdem = nil
			}
			job, err := p.waitForJob(ctx, principal, existing.JobID, waitMs)
			if err != nil {
				return protocol.ErrorResult("validation_failed", "failed reading submitted job", "", "job_status")
			}
			b, err := p.formatAsyncToolOutput(job)
			if err != nil {
				return protocol.ErrorResult("validation_failed", "failed formatting async tool output", "", "job_status")
			}
			return p.validateAndWrapOutput(tool, b, nil, nil)
		}
	}

	// Reserve a queue place atomically (M2 round 3): QueueFull was
	// a snapshot, so concurrent submits could all pass it, ingest
	// and resolve secrets, and only then discover the queue was
	// full. The reservation is held through Submit and transferred
	// to the async worker; every rejection below releases it.
	queueRes, err := p.pool.Reserve(SlotFor(tool, pre.args), principal)
	if err != nil {
		return p.clientErrorResult(err, san)
	}
	launched := false
	defer func() {
		if !launched {
			queueRes.Release()
		}
	}()

	// Reserve aggregate ingest + estimated output quota up front: if
	// the sum does not fit, nothing is ingested and no job is created.
	outputReserve := pre.hostBytes + pre.existingBytes
	if outputReserve > p.cfg.MaxJobOutputBytes {
		outputReserve = p.cfg.MaxJobOutputBytes
	}
	if outputReserve < 1 {
		outputReserve = 1
	}
	quota, err := p.store.ReserveQuota(principal, pre.hostBytes+outputReserve)
	if err != nil {
		return mapSubmitError(err)
	}

	// Password_ref existence only after idempotency, queue and
	// quota are held (CheckRefs side effects, round 3).
	if se := p.checkPasswordRefs(pre); se != nil {
		quota.Release()
		return protocol.Result{StructError: se}
	}

	// 2. Source resolution (origin retention for mutating inputs).
	workerArgs, resolvedMap, inputRefs, se := p.ingestToolSources(ingestCtx, principal, tool, args, docstore.RetentionOrigin, quota, pre)
	if se != nil {
		quota.Release()
		return protocol.Result{StructError: se}
	}
	hasExport, exportRootIdx, exportedRelPath := pre.hasExport, pre.exportRootIdx, pre.exportedRelPath
	dryRun, _ := workerArgs["dry_run"].(bool)
	if hasExport {
		delete(workerArgs, "export_path")
	}

	// 3. Resolve password_ref(s) into ephemeral RAM-only secrets (NEVER persisted).
	scope := secretScope(inputRefs)
	secrets, se := p.resolvePasswords(principal, scope, tool, workerArgs)
	if se != nil {
		quota.Release()
		return protocol.Result{StructError: se}
	}
	san.AddSecrets(secrets)
	if err := worker.ValidateWorkerArgs(tool, workerArgs, secrets); err != nil {
		worker.ZeroSecrets(secrets)
		p.passwords.EvictScope(principal, scope)
		quota.Release()
		return protocol.ErrorResult("validation_failed", "arguments failed worker safety validation", "", "fix_arguments")
	}

	idemKey := pre.idemKey
	if hasExport && idemKey != "" {
		workerArgs["idempotency_key"] = idemKey
	}
	recipe, _ := workerArgs["recipe"].(string)

	// Host generic strings joint + cross-request hello secret
	// (blocking/minor, round 7): refuse before Submit when the
	// inevitable job_status/manifest host leaves (states,
	// partial=false, needs_review=false, review_count=0,
	// done/total/stage defaults, tool/recipe/executed_on,
	// generic errors) whole-carry or tile the secret alone, and
	// re-sanitize the cached hello against this request's
	// secrets before policy/dispatch.
	if san.HostGenericWholeOrSplit(tool, recipe, "", p.executedOn()) {
		worker.ZeroSecrets(secrets)
		p.passwords.EvictScope(principal, scope)
		quota.Release()
		return protocol.Result{StructError: san.SafeGenericError("validation_failed")}
	}
	hello = san.SanitizeHelloAck(hello)
	if se := CheckHelloPolicy(tool, workerArgs, hello); se != nil {
		worker.ZeroSecrets(secrets)
		p.passwords.EvictScope(principal, scope)
		quota.Release()
		return protocol.Result{StructError: se}
	}

	// U3.3 preview gate: verify the stored preview binding by
	// preview_artifact_id before any job exists (apply and
	// publish_clean redaction; explicit all-bbox targets are the
	// only preview-free path). The returned stored hash is what
	// DeletePreview consumes after a successful commit.
	consumePreviewID, consumePreviewHash, previewErr := p.verifyPreviewGate(principal, tool, workerArgs)
	if previewErr != nil {
		worker.ZeroSecrets(secrets)
		p.passwords.EvictScope(principal, scope)
		quota.Release()
		return protocol.ErrorResult("validation_failed", "preview binding verification failed; re-run preview with the exact source and targets", "", "run_preview_first")
	}

	// 5. Submit durable job record in docstore (never includes secrets or raw host paths!).
	execOn := p.executedOn()
	subRes, err := p.store.Submit(docstore.SubmitRequest{
		Principal:       principal,
		Tool:            tool,
		Recipe:          recipe,
		Args:            workerArgs,
		ResolvedSources: resolvedMap,
		IdempotencyKey:  idemKey,
		ExecutedOn:      &execOn,
		// Output quota was reserved before ingest (M1/M2); the
		// remaining reservation transfers to the job.
		ReserveBytes: outputReserve,
		Reservation:  quota,
	})
	if err != nil {
		worker.ZeroSecrets(secrets)
		p.passwords.EvictScope(principal, scope)
		quota.Release()
		return mapSubmitError(err)
	}

	if subRes.Replayed {
		// Terminal or not, a replay launches nothing: its secrets and
		// reservation are released/evicted here (M3 terminal replay).
		worker.ZeroSecrets(secrets)
		p.passwords.EvictScope(principal, scope)
		quota.Release()
	} else {
		p.launchAsyncWorker(asyncDispatch{
			jobID:              subRes.Job.JobID,
			principal:          principal,
			tool:               tool,
			recipe:             recipe,
			workerArgs:         workerArgs,
			inputRefs:          inputRefs,
			secrets:            secrets,
			hasExport:          hasExport && !dryRun,
			exportRootIdx:      exportRootIdx,
			exportedRelPath:    exportedRelPath,
			consumePreviewID:   consumePreviewID,
			consumePreviewHash: consumePreviewHash,
			resumeFromJob:      resumeFromJobArg(workerArgs),
			san:                san,
			secretScope:        scope,
			quota:              subRes.Reservation,
			queueRes:           queueRes,
		})
		launched = true
	}

	if releaseIdem != nil {
		releaseIdem()
		releaseIdem = nil
	}

	// 6. Optional bounded wait_ms poll.
	job, err := p.waitForJob(ctx, principal, subRes.Job.JobID, waitMs)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed reading submitted job", "", "job_status")
	}
	b, err := p.formatAsyncToolOutput(job)
	if err != nil {
		return protocol.ErrorResult("validation_failed", "failed formatting async tool output", "", "job_status")
	}
	return p.validateAndWrapOutput(tool, b, nil, nil)
}

func mapSubmitError(err error) protocol.Result {
	switch {
	case errors.Is(err, docstore.ErrQuota):
		return protocol.ErrorResult("resource_limit", "docstore or principal quota exceeded", "Delete unused artifacts with artifact_manage.", "manage_artifacts")
	case errors.Is(err, docstore.ErrIdempotencyConflict):
		return protocol.ErrorResult("validation_failed", "idempotency_key reused with different canonical arguments", "Use a fresh idempotency_key for new parameters.", "fix_arguments")
	case errors.Is(err, docstore.ErrNotFound):
		return protocol.ErrorResult("validation_failed", "referenced artifact or job not found", "", "list_artifacts")
	default:
		return protocol.ErrorResult("validation_failed", "job submission rejected", "", "fix_arguments")
	}
}

func (p *Pack) formatAsyncToolOutput(j *docstore.Job) ([]byte, error) {
	execOn := p.executedOn()
	if j.ExecutedOn != nil {
		execOn = *j.ExecutedOn
	}
	switch j.State {
	case docstore.StateQueued, docstore.StateWorking:
		return json.Marshal(map[string]any{
			"job_id":      j.JobID,
			"state":       j.State,
			"version":     j.Version,
			"done":        j.Done,
			"total":       j.Total,
			"stage":       j.Stage,
			"executed_on": execOn,
		})
	case docstore.StateCompleted:
		if len(j.Result) > 0 {
			return j.Result, nil
		}
		// Fallback to pending-shaped handle shouldn't happen; if result was spilled to artifact, read it.
		return json.Marshal(map[string]any{
			"job_id":      j.JobID,
			"state":       j.State,
			"version":     j.Version,
			"done":        j.Done,
			"total":       j.Total,
			"stage":       j.Stage,
			"executed_on": execOn,
		})
	case docstore.StateFailed:
		return json.Marshal(map[string]any{
			"job_id":      j.JobID,
			"state":       j.State,
			"version":     j.Version,
			"done":        j.Done,
			"total":       j.Total,
			"stage":       j.Stage,
			"partial":     j.Partial,
			"error":       j.Error,
			"executed_on": execOn,
		})
	case docstore.StateCancelled:
		m := map[string]any{
			"job_id":      j.JobID,
			"state":       j.State,
			"version":     j.Version,
			"done":        j.Done,
			"total":       j.Total,
			"stage":       j.Stage,
			"executed_on": execOn,
		}
		if j.Reason != "" {
			m["reason"] = j.Reason
		}
		return json.Marshal(m)
	default:
		return nil, errors.New("unknown job state")
	}
}

// stringListArg normalizes a JSON []any or a rebuilt []string arg.
func stringListArg(raw any) []string {
	switch list := raw.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, entry := range list {
			id, _ := entry.(string)
			out = append(out, id)
		}
		return out
	default:
		return nil
	}
}

// resumeFromJobArg extracts the review-resume parent job id.
func resumeFromJobArg(args map[string]any) string {
	resume, _ := args["resume_from_job"].(string)
	return resume
}

type asyncDispatch struct {
	jobID              string
	principal          string
	tool               string
	recipe             string
	workerArgs         map[string]any
	inputRefs          []string
	secrets            worker.RequestSecrets
	hasExport          bool
	exportRootIdx      int
	exportedRelPath    string
	consumePreviewID   string
	consumePreviewHash string
	resumeFromJob      string     // document_pipeline review-resume lineage
	san                *Sanitizer // read-only once the job is launched
	secretScope        string
	quota              *docstore.QuotaReservation
	queueRes           *worker.QueueReservation
	imageDigest        string // from the hello_ack used for dispatch
}

func (p *Pack) launchAsyncWorker(d asyncDispatch) {
	jobCtx, cancel := context.WithTimeout(context.Background(), p.cfg.AsyncJobDeadline)
	reqID := newRequestID("job")
	aj := &activeJob{requestID: reqID, cancel: cancel}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		cancel()
		worker.ZeroSecrets(d.secrets)
		d.quota.Release()
		d.queueRes.Release()
		_, _ = p.store.Fail(d.jobID, &worker.StructuredError{
			ErrorCode: "worker_unavailable",
			Error:     "document pack is shutting down",
		}, false, nil)
		p.notifyJob(d.jobID)
		return
	}
	p.active[d.jobID] = aj
	p.wg.Add(1)
	p.mu.Unlock()

	go func() {
		defer p.wg.Done()
		defer cancel()
		defer worker.ZeroSecrets(d.secrets)
		defer p.passwords.EvictScope(d.principal, d.secretScope)
		defer func() {
			p.mu.Lock()
			delete(p.active, d.jobID)
			p.mu.Unlock()
			p.notifyJob(d.jobID)
		}()
		// Released exactly once on every exit: success, failure, timeout,
		// cancel or panic (Complete releases it first on success).
		defer d.quota.Release()

		p.runAsyncJob(jobCtx, aj, d)
	}()
}

func (p *Pack) runAsyncJob(ctx context.Context, aj *activeJob, d asyncDispatch) {
	failJob := func(code, msg string, retryMs int) {
		// Host generic fallbacks (rounds 7-8): a fixed fail
		// message or code that whole-carries or tiles the
		// secret -- alone, with the retry value, or with the
		// inevitable host leaves -- is replaced by a safe
		// generic error instead of persisting the echo in the
		// job record. The retry value itself is never echoed
		// verbatim when it carries or completes the secret
		// (secret "1000" with queue_full retry 1000): a nearby
		// safe value is used, or retry_after_ms is omitted.
		hostGeneric := HostGenericLeaves(d.tool, d.recipe, d.jobID, p.executedOn())
		errorLeaves := []string{code, msg}
		if retryMs > 0 {
			errorLeaves = append(errorLeaves, strconv.Itoa(retryMs))
		}
		if d.san.ContainsSentinelNormalized(code) ||
			d.san.ContainsSentinelNormalized(msg) ||
			d.san.SplitAcrossChannels(errorLeaves) ||
			d.san.SecretSplitJointChannelsHost(
				[][]string{errorLeaves}, nil, [][]string{hostGeneric}) {
			gen := d.san.SafeGenericError(code)
			code, msg = gen.ErrorCode, gen.Error
		}
		se := &worker.StructuredError{ErrorCode: worker.ErrorCode(code), Error: msg}
		if retry, ok := d.san.SafeRetryAfterMs(code, msg, retryMs); ok &&
			!d.san.SecretSplitJointChannelsHost(
				[][]string{{code, msg, strconv.Itoa(retry)}}, nil,
				[][]string{hostGeneric}) {
			se.RetryAfterMs = &retry
		}
		_, _ = p.store.Fail(d.jobID, se, false, nil)
		p.notifyJob(d.jobID)
	}

	slot := SlotFor(d.tool, d.workerArgs)
	var release func()
	var err error
	if d.queueRes != nil {
		release, err = d.queueRes.Acquire(ctx)
	} else {
		release, err = p.pool.Acquire(ctx, slot, d.principal)
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			failJob("timeout", "job deadline exceeded while waiting for a worker slot", 0)
			return
		}
		if ctx.Err() != nil {
			// Job was cancelled while waiting for a slot.
			return
		}
		if errors.Is(err, worker.ErrQueueFull) {
			failJob("queue_full", "document worker queue is full", 1000)
			return
		}
		failJob("worker_unavailable", "failed acquiring worker slot", 2000)
		return
	}
	defer release()

	// Check if job was cancelled before we even create scratch or dial worker.
	if cur, err := p.store.GetJob(d.principal, d.jobID); err != nil || cur.Terminal() {
		return
	}

	// Never dispatch against a stale handshake; re-check policy on the
	// capabilities that are current now (B4).
	hello, hse := p.dispatchHello(ctx)
	// Cross-request hello secret (round 7): re-sanitize the
	// cached hello against this job's secrets before policy and
	// before its image digest can reach the manifest.
	hello = d.san.SanitizeHelloAck(hello)
	if hse == nil {
		hse = CheckPolicy(d.tool, d.workerArgs, p.cfg.Policy, hello)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	if hello != nil {
		d.imageDigest = hello.ImageDigest
	}
	if hse != nil {
		retry := 0
		if hse.RetryAfterMs != nil {
			retry = *hse.RetryAfterMs
		}
		failJob(hse.ErrorCode, hse.Error, retry)
		return
	}

	if _, err := p.store.JobScratchDir(d.jobID); err != nil {
		if !errors.Is(err, docstore.ErrTerminal) {
			failJob("worker_unavailable", "failed preparing job scratch directory", 2000)
		}
		return
	}

	ph, err := docstore.PrincipalHash(d.principal)
	if err != nil {
		failJob("validation_failed", "invalid principal", 0)
		return
	}
	rawArgs, err := worker.CanonicalJSON(d.workerArgs)
	if err != nil {
		failJob("validation_failed", "failed encoding worker args", 0)
		return
	}
	deadlineMs := int(p.cfg.AsyncJobDeadline.Milliseconds())
	if deadlineMs < 1000 {
		deadlineMs = 1000
	}
	if deadlineMs > 3600000 {
		deadlineMs = 3600000
	}
	corpusGrants, corpusTruncated, gerr := p.corpusGrantsFor(d.principal, d.tool, d.workerArgs)
	if gerr != nil {
		failJob("worker_unavailable", "corpus grant set unavailable", 2000)
		return
	}
	req := worker.RequestFrame{
		Proto:                 worker.ProtoVersion,
		Type:                  "request",
		RequestID:             aj.requestID,
		JobID:                 d.jobID,
		Tool:                  d.tool,
		Slot:                  slot,
		Args:                  rawArgs,
		DeadlineMs:            deadlineMs,
		PrincipalHash:         ph,
		CorpusGrants:          corpusGrants,
		CorpusGrantsTruncated: corpusTruncated,
		Secrets:               d.secrets,
	}

	startedAt := p.cfg.Now().UTC()
	// Progress is exposed cumulatively via job_status polling, so
	// the split check runs over every exposed progress leaf so far
	// (stage + done/total numbers), not just the current frame: a
	// frame that would complete a split secret with earlier frames
	// is suppressed to the previous counts and a generic stage, and
	// its fragments never enter the exposed history (progress
	// metrics, round 5).
	// Host generic strings joint (blocking, round 7): the
	// progress history starts with every host leaf that will
	// inevitably accompany progress/job_status/terminal output
	// (states, false/0 defaults, tool/recipe/job id,
	// executed_on, generic errors), so a progress fragment that
	// completes the secret only together with a host string is
	// suppressed, and terminal checks inherit the joint set.
	hostGeneric := HostGenericLeaves(d.tool, d.recipe, d.jobID, p.executedOn())
	var progressHistory []string
	var lastProgressDone, lastProgressTotal int64
	execRes, err := p.client.Execute(ctx, req, worker.ExecHooks{
		OnAccepted: func(worker.AcceptedFrame) {
			aj.setAccepted()
			_, _ = p.store.MarkWorking(d.jobID)
			p.notifyJob(d.jobID)
		},
		OnProgress: func(pf worker.ProgressFrame) {
			stage := d.san.SanitizeStage(pf.Stage)
			exposed := []string{
				strconv.Itoa(pf.Done), strconv.Itoa(pf.Total), stage,
			}
			if d.san.ContainsSentinelNormalized(strconv.Itoa(pf.Done)) ||
				d.san.ContainsSentinelNormalized(strconv.Itoa(pf.Total)) ||
				d.san.SplitAcrossChannels(progressHistory, exposed) ||
				d.san.SecretSplitJointChannelsHost([][]string{progressHistory, exposed}, nil, [][]string{hostGeneric}) {
				_, _ = p.store.Progress(d.jobID, lastProgressDone, lastProgressTotal,
					d.san.SanitizeStage("processing"))
				p.notifyJob(d.jobID)
				return
			}
			progressHistory = append(progressHistory, exposed...)
			lastProgressDone, lastProgressTotal = int64(pf.Done), int64(pf.Total)
			_, _ = p.store.Progress(d.jobID, int64(pf.Done), int64(pf.Total), stage)
			p.notifyJob(d.jobID)
		},
	})
	worker.ZeroSecrets(d.secrets)
	finishedAt := p.cfg.Now().UTC()

	// Re-check terminal state (e.g. concurrent job_cancel). Terminal is immutable!
	if cur, gerr := p.store.GetJob(d.principal, d.jobID); gerr == nil && cur.Terminal() {
		return
	}

	if err != nil {
		p.noteWorkerFailure(err)
		var ce *worker.ClientError
		if errors.As(err, &ce) {
			if ce.Code == "cancelled" {
				_, _, _ = p.store.Cancel(d.principal, d.jobID, "cancelled")
				return
			}
			retry := 0
			if ce.RetryAfterMs != nil {
				retry = *ce.RetryAfterMs
			}
			failJob(ce.Code, ce.Message, retry)
			return
		}
		failJob("worker_crashed", "document worker failed unexpectedly", 2000)
		return
	}

	if !execRes.Response.OK {
		// progressHistory jointly with the terminal error: a
		// fragment already exposed via progress polling must
		// suppress the completing fragment here (blocking,
		// round 6).
		if d.san.SecretSplitJointChannelsHost(
			append(ExtraResponseChannels(&execRes.Response), progressHistory, ErrorLeaves(execRes.Response.Error)),
			[][]string{JSONLeaves(execRes.Response.Data)}, [][]string{hostGeneric}) {
			failJob("validation_failed", "worker output failed sanitization", 0)
			return
		}
		san := d.san.SanitizeWorkerErrorWithChannels(execRes.Response.Error,
			append(ExtraResponseChannels(&execRes.Response), progressHistory),
			[][]string{JSONLeaves(execRes.Response.Data)})
		if san.ErrorCode == "cancelled" {
			_, _, _ = p.store.Cancel(d.principal, d.jobID, "cancelled")
			return
		}
		wErr := &worker.StructuredError{
			ErrorCode:    worker.ErrorCode(san.ErrorCode),
			Error:        san.Error,
			Hint:         san.Hint,
			NextAction:   san.NextAction,
			RetryAfterMs: san.RetryAfterMs,
			NeedsInput:   san.NeedsInput,
		}
		partial := execRes.Response.ErrorData != nil && execRes.Response.ErrorData.Partial != nil && *execRes.Response.ErrorData.Partial
		if alt, ok := d.san.safeBoolLeaf(partial); ok {
			// Whole secret in the partial bool leaf: use the
			// safe spelling. Both spellings carrying the secret
			// was refused pre-submit by the host-generic check.
			partial = alt
		}
		_, _ = p.store.Fail(d.jobID, wErr, partial, nil)
		return
	}

	// Every worker channel jointly with progressHistory, before
	// quota/buffer/staging side effects (blocking split secret,
	// rounds 5-6).
	if d.san.WholeSecretInResponseNumbers(&execRes.Response) ||
		d.san.SplitJointChannels(append(ExtraResponseChannels(&execRes.Response), progressHistory),
			[][]string{JSONLeaves(execRes.Response.Data)}) ||
		d.san.SecretSplitJointChannelsHost(
			append(ExtraResponseChannels(&execRes.Response), progressHistory),
			[][]string{JSONLeaves(execRes.Response.Data)}, [][]string{hostGeneric}) {
		failJob("validation_failed", "worker output failed sanitization", 0)
		return
	}
	// Reserve the declared output size before reading it, then verify and
	// read staged files strictly inside jobs/<job_id>/staging/.
	// Declared reserve counts only content not already granted to
	// this principal (dedup quota minor): re-produced known bytes
	// charge nothing at commit.
	var declared int64
	seenDeclared := map[string]bool{}
	for _, pf := range execRes.Response.ProducedFiles {
		if seenDeclared[pf.SHA256] {
			continue
		}
		seenDeclared[pf.SHA256] = true
		if pf.SHA256 != "" && p.store.HasAccess(d.principal, "sha256:"+pf.SHA256) {
			continue
		}
		declared += pf.Bytes
	}
	if held := d.quota.Bytes(); declared > held && declared <= p.cfg.MaxJobOutputBytes {
		if err := d.quota.Expand(declared - held); err != nil {
			failJob("resource_limit", "docstore or principal quota exceeded while committing outputs", 0)
			return
		}
	}
	var declaredTotal int64
	for _, pf := range execRes.Response.ProducedFiles {
		declaredTotal += pf.Bytes
	}
	if !p.acquireBuffer(declaredTotal) {
		failJob("resource_limit", "aggregate staged output buffering limit reached", 0)
		return
	}
	defer p.releaseBuffer(declaredTotal)
	blobs, se := readAndVerifyStagedFiles(p.store.Dir(), d.jobID, execRes.Response.ProducedFiles,
		worker.MaxProducedFiles, p.cfg.MaxJobOutputBytes, false, d.san)
	if se != nil {
		failJob(se.ErrorCode, se.Error, 0)
		return
	}
	// Identical produced content is one artifact; Complete rejects
	// duplicate blobs, so dedupe here (first role/label wins).
	{
		seen := map[string]bool{}
		uniq := blobs[:0]
		for _, b := range blobs {
			id := docstore.ArtifactIDFor(b.Data)
			if seen[id] {
				continue
			}
			seen[id] = true
			uniq = append(uniq, b)
		}
		blobs = uniq
	}
	for i := range blobs {
		if len(blobs[i].Lineage) == 0 && len(d.inputRefs) > 0 {
			blobs[i].Lineage = d.inputRefs
		}
	}

	// Patch result JSON if Go is performing document_transform export.
	resultRaw, err := d.san.SanitizeWorkerJSON(execRes.Response.Data, p.schemas[d.tool].vocab)
	if err != nil {
		failJob("validation_failed", "worker returned off-contract completed output", 0)
		return
	}
	if d.hasExport {
		var obj map[string]any
		if err := json.Unmarshal(resultRaw, &obj); err != nil || obj == nil {
			failJob("validation_failed", "worker returned non-object result", 0)
			return
		}
		obj["exported_rel_path"] = d.exportedRelPath
		patched, err := json.Marshal(obj)
		if err != nil {
			failJob("validation_failed", "failed encoding exported result", 0)
			return
		}
		resultRaw = patched
		// The exported_rel_path value is patched in after
		// SanitizeWorkerJSON, so its whole-secret check must
		// run here, before Complete persists the result or
		// the export callback writes the file: secret
		// "outpdf" with export path "out.pdf" is a whole
		// normalized echo in the completed result, and the
		// split check's single-leaf exemption misses it
		// (exported path whole secret, round 11). Refuse
		// with a typed error instead of completing.
		if secSan := d.san.secretOnly(); secSan.ContainsSentinelNormalized(d.exportedRelPath) ||
			secSan.WholeSecretInLeaves(JSONLeaves(resultRaw)) {
			failJob("validation_failed", "exported result failed sanitization", 0)
			return
		}
	}

	// Validate worker result against the tool's bundled CompletedOutput schema.
	pair := p.schemas[d.tool]
	var resultInst any
	if json.Unmarshal(resultRaw, &resultInst) != nil || pair.output.Validate(resultInst) != nil {
		failJob("validation_failed", "worker returned off-contract completed output", 0)
		return
	}

	// Extract common top-level fields from validated result for docstore.Complete.
	var meta struct {
		OutputArtifactID string                `json:"output_artifact_id"`
		Partial          bool                  `json:"partial"`
		NeedsReview      bool                  `json:"needs_review"`
		ReviewItems      []docstore.ReviewItem `json:"review_items"`
	}
	_ = json.Unmarshal(resultRaw, &meta)

	// U3.3: bind a document_redact preview blob to its job args
	// Go-side (stored on the ephemeral grant at Complete). A
	// worker result that does not match the blob or the computed
	// binding hash fails the job; no unbound preview is granted.
	{
		var resultObj map[string]any
		if err := json.Unmarshal(resultRaw, &resultObj); err != nil {
			failJob("validation_failed", "worker returned non-object result", 0)
			return
		}
		if err := attachPreviewBinding(d.tool, d.workerArgs, blobs, resultObj); err != nil {
			failJob("validation_failed", "preview binding could not be verified", 0)
			return
		}
	}

	// Build export callback for docstore.Complete step 4 (runs unlocked; failure aborts to failed!).
	var exportFn func() error
	var exportErr *worker.StructuredError
	if d.hasExport {
		var exportBytes []byte
		if meta.OutputArtifactID != "" {
			for _, b := range blobs {
				if docstore.ArtifactIDFor(b.Data) == meta.OutputArtifactID {
					exportBytes = b.Data
					break
				}
			}
			if exportBytes == nil {
				if sum, ierr := p.store.Info(d.principal, meta.OutputArtifactID); ierr == nil && p.acquireBuffer(sum.Bytes) {
					defer p.releaseBuffer(sum.Bytes)
					if existing, _, rerr := p.store.Read(d.principal, meta.OutputArtifactID); rerr == nil {
						exportBytes = existing
					}
				}
			}
		} else if len(blobs) > 0 {
			exportBytes = blobs[0].Data
		}
		if exportBytes == nil {
			failJob("validation_failed", "no output artifact available to export", 0)
			return
		}
		// Pre-classify export error via a closure variable captured on error.
		exportErr = &worker.StructuredError{
			ErrorCode: "output_exists",
			Error:     "export destination already exists or violates export root confinement",
		}
		exportFn = func() error {
			err := p.roots.Export(d.exportRootIdx, d.exportedRelPath, exportBytes)
			if err != nil {
				if errors.Is(err, ErrPathOutsideRoots) {
					exportErr.ErrorCode = "path_outside_roots"
					exportErr.Error = "export path violates export_roots confinement"
				} else if errors.Is(err, ErrOutputExists) {
					exportErr.ErrorCode = "output_exists"
					exportErr.Error = "export destination already exists"
				}
				return err
			}
			return nil
		}
	}

	// Handle inline result spill if > MaxInlineResultBytes (256 KiB).
	var inlineResult json.RawMessage
	var resultArtifactID string
	canonRes, err := worker.CanonicalJSONOfRaw(resultRaw)
	if err != nil {
		failJob("validation_failed", "failed canonicalizing completed result", 0)
		return
	}
	if len(canonRes) > worker.MaxInlineResultBytes {
		spilled := docstore.ProducedBlob{
			Data:      canonRes,
			MediaType: "application/json",
			Role:      "sidecar",
			Label:     "result.json",
			Retention: docstore.RetentionDerivative,
			Lineage:   d.inputRefs,
		}
		resultArtifactID = docstore.ArtifactIDFor(canonRes)
		// Spill counts toward the job output cap and quota exactly
		// like a produced file; duplicate spill content is not
		// appended twice (M1 round 2).
		dup := false
		var blobTotal int64
		for _, b := range blobs {
			blobTotal += int64(len(b.Data))
			if docstore.ArtifactIDFor(b.Data) == resultArtifactID {
				dup = true
			}
		}
		if !dup {
			if blobTotal+int64(len(canonRes)) > p.cfg.MaxJobOutputBytes {
				failJob("resource_limit", "job outputs including spilled result exceed size cap", 0)
				return
			}
			blobs = append(blobs, spilled)
		}
	} else {
		inlineResult = canonRes
	}

	// Build the manifest after spill so its output set includes the
	// spilled result artifact.
	manifest, manifestErr := p.buildManifest(d, blobs, startedAt, finishedAt, meta.ReviewItems, execRes.Response.Metrics)
	if manifestErr != nil {
		// R4 (U2.7): manifest lineage must be exact. An input that
		// cannot be resolved in the store (deleted/revoked mid-job)
		// fails the job closed instead of silently producing a
		// subset manifest whose positions no longer match the
		// ordered recipe inputs resume/overrides index by.
		failJob("validation_failed", "job input lineage could not be verified", 0)
		return
	}
	// Manifest jointly with every other channel: manifest fields
	// (input/output labels, media, roles, peak RSS, image digest,
	// review items, ids, timestamps) are persisted and downloadable,
	// so a split between manifest leaves, or manifest + progress /
	// result / produced / metrics, or a whole secret in a manifest
	// bool/enum leaf, fails before Complete persists anything
	// (manifest, rounds 5-6).
	d.san.SanitizeManifest(manifest)
	if d.san.WholeSecretInManifest(manifest) ||
		d.san.SplitJointChannels(
			append([][]string{ManifestLeaves(manifest), progressHistory}, ExtraResponseChannels(&execRes.Response)...),
			[][]string{JSONLeaves(execRes.Response.Data), JSONLeaves(resultRaw)}) ||
		d.san.SecretSplitJointChannelsHost(
			append([][]string{ManifestLeaves(manifest), progressHistory},
				ExtraResponseChannels(&execRes.Response)...),
			[][]string{JSONLeaves(execRes.Response.Data), JSONLeaves(resultRaw)},
			[][]string{hostGeneric}) {
		failJob("validation_failed", "worker output failed manifest sanitization", 0)
		return
	}

	// Reserve the full commit size (blobs + manifest) before Complete;
	// Complete credits this reservation at admission.
	var commitBytes int64
	seenBlob := map[string]bool{}
	for _, b := range blobs {
		id := docstore.ArtifactIDFor(b.Data)
		if seenBlob[id] {
			continue
		}
		seenBlob[id] = true
		if !p.store.HasAccess(d.principal, id) {
			commitBytes += int64(len(b.Data))
		}
	}
	commitBytes += docstore.ManifestEncodedSize(manifest)
	if held := d.quota.Bytes(); commitBytes > held {
		if err := d.quota.Expand(commitBytes - held); err != nil {
			failJob("resource_limit", "docstore or principal quota exceeded while committing outputs", 0)
			return
		}
	}

	completeReq := docstore.CompleteRequest{
		Blobs:            blobs,
		Manifest:         manifest,
		Export:           exportFn,
		ExportError:      exportErr,
		Result:           inlineResult,
		ResultArtifactID: resultArtifactID,
		OutputArtifactID: meta.OutputArtifactID,
		Partial:          meta.Partial,
		NeedsReview:      meta.NeedsReview,
		ReviewItems:      meta.ReviewItems,
		Stage:            "completed",
		Reservation:      d.quota,
	}

	if _, err := p.store.Complete(d.jobID, completeReq); err != nil {
		// If Complete failed before step 5 (e.g. quota or validation) and did
		// not already mark the job failed (export failure marks it failed itself),
		// transition cleanly to failed.
		if cur, gerr := p.store.GetJob(d.principal, d.jobID); gerr == nil && !cur.Terminal() {
			if errors.Is(err, docstore.ErrQuota) {
				failJob("resource_limit", "docstore or principal quota exceeded while committing outputs", 0)
			} else {
				failJob("validation_failed", "failed committing job outputs", 0)
			}
		}
		return
	}

	// Auto-delete consumed ephemeral preview after a successful
	// document_redact apply / publish_clean redaction (plan B-08).
	if d.consumePreviewID != "" {
		_, _ = p.store.DeletePreview(d.principal, d.consumePreviewID, d.consumePreviewHash)
	}
}

func (p *Pack) buildManifest(d asyncDispatch, blobs []docstore.ProducedBlob, startedAt, finishedAt time.Time, reviewItems []docstore.ReviewItem, metrics *worker.ResponseMetrics) (*docstore.Manifest, error) {
	if finishedAt.Before(startedAt) {
		finishedAt = startedAt
	}
	// Pipeline manifest inputs are exactly the ordered unique
	// recipe inputs (parent hash match for review-resume), not every
	// referenced artifact (quad-override keys, preview ids).
	manifestInputRefs := d.inputRefs
	if d.tool == "document_pipeline" {
		if raw := stringListArg(d.workerArgs["inputs"]); len(raw) > 0 {
			seen := map[string]bool{}
			manifestInputRefs = nil
			for _, id := range raw {
				if id != "" && !seen[id] {
					seen[id] = true
					manifestInputRefs = append(manifestInputRefs, id)
				}
			}
		}
	}
	inputs := make([]docstore.ManifestArtifactRef, 0, len(manifestInputRefs))
	var inputIDs []string
	for _, aid := range manifestInputRefs {
		sum, err := p.store.Info(d.principal, aid)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, docstore.ManifestArtifactRef{
			ArtifactID: aid,
			SHA256:     strings.TrimPrefix(aid, "sha256:"),
			Bytes:      sum.Bytes,
			MediaType:  sum.MediaType,
			Role:       "input",
			Label:      sum.Label,
		})
		inputIDs = append(inputIDs, aid)
	}
	var outputIDs []string
	outputs := []docstore.ManifestArtifactRef{}
	seenOut := map[string]bool{}
	for _, b := range blobs {
		id := docstore.ArtifactIDFor(b.Data)
		if !seenOut[id] {
			seenOut[id] = true
			outputIDs = append(outputIDs, id)
			// Fill Outputs exactly as Complete would, so the
			// commit-size estimate marshals the real manifest
			// (manifest quota minor: empty Outputs underestimated
			// it by one ref per output).
			outputs = append(outputs, docstore.ManifestArtifactRef{
				ArtifactID: id,
				SHA256:     strings.TrimPrefix(id, "sha256:"),
				Bytes:      int64(len(b.Data)),
				MediaType:  b.MediaType,
				Role:       b.Role,
				Label:      b.Label,
			})
		}
	}
	sort.Strings(inputIDs)
	sort.Strings(outputIDs)

	durMs := finishedAt.Sub(startedAt).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}
	var peakRSS *int64
	if metrics != nil && metrics.PeakRSSBytes != nil {
		v := *metrics.PeakRSSBytes
		peakRSS = &v
	}

	jobRec, err := p.store.GetJob(d.principal, d.jobID)
	createdTS := startedAt.UTC().Format(time.RFC3339Nano)
	if err == nil && jobRec.CreatedAt != "" {
		createdTS = jobRec.CreatedAt
		if parsed, perr := time.Parse(time.RFC3339Nano, createdTS); perr == nil && startedAt.Before(parsed) {
			startedAt = parsed
			if finishedAt.Before(startedAt) {
				finishedAt = startedAt
			}
		}
	}

	return &docstore.Manifest{
		SchemaVersion:     1,
		JobID:             d.jobID,
		Tool:              d.tool,
		Recipe:            d.recipe,
		ResumedFromJobID:  d.resumeFromJob,
		WorkerImageDigest: d.imageDigest,
		ExecutedOn:        p.executedOn(),
		Inputs:            inputs,
		Outputs:           outputs,
		Engines:           []docstore.EngineProvenance{},
		Steps: []docstore.StepRecord{
			{
				StepID:            "step_1",
				Name:              d.tool,
				Status:            "completed",
				StartedAt:         startedAt.UTC().Format(time.RFC3339Nano),
				FinishedAt:        finishedAt.UTC().Format(time.RFC3339Nano),
				DurationMs:        durMs,
				PeakRSSBytes:      peakRSS,
				InputArtifactIDs:  inputIDs,
				OutputArtifactIDs: outputIDs,
			},
		},
		ReviewItems: reviewItems,
		CreatedAt:   createdTS,
		CompletedAt: finishedAt.UTC().Format(time.RFC3339Nano),
		Warnings:    []string{},
	}, nil
}
