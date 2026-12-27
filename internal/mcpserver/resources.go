package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// U4.2 optional MCP extensions: resources, prompts and the SEP-2663
// tasks adapter. Everything in this file group is additive: with no
// ExtensionBackend configured (document pack disabled, e.g. pi-node-2)
// no resource/prompt/task surface is registered or advertised, and
// every tool behaves exactly as before. With a backend, the surface
// registers only on read/full access servers and every handler
// re-checks the request context's document_access and principal, so
// enforcement matches tools even if a session is somehow reused
// across access levels (the HTTP session binder is the outer gate).

// ExtensionBackend is the document-pack surface the extensions
// delegate to. It is implemented by internal/docpack over the
// docstore job/artifact store; this package deliberately does not
// import docstore/docpack. Implementations must enforce the
// per-principal grant ACL themselves and report ACL denials as
// ErrExtensionNotFound so existence never leaks across principals.
type ExtensionBackend interface {
	// ListArtifacts returns up to limit artifact summaries the
	// principal may read, newest first.
	ListArtifacts(ctx context.Context, principal string, limit int) ([]ArtifactResource, error)
	// ReadArtifact returns artifact bytes after the ACL check,
	// refusing (ErrExtensionTooLarge) rather than truncating when
	// the artifact exceeds maxBytes.
	ReadArtifact(ctx context.Context, principal, artifactID string, maxBytes int64) (*ArtifactContent, error)
	// ListManifests returns up to limit job manifests visible to
	// the principal, newest first.
	ListManifests(ctx context.Context, principal string, limit int) ([]ManifestResource, error)
	// ReadManifest returns the sanitized manifest JSON for a job
	// visible to the principal, capped at maxBytes.
	ReadManifest(ctx context.Context, principal, jobID string, maxBytes int64) ([]byte, error)
	// GetJob returns one job visible to the principal.
	GetJob(ctx context.Context, principal, jobID string) (*JobTask, error)
	// CancelJob cancels one job owned by the principal, with the
	// same worker-termination semantics as the job_cancel tool.
	CancelJob(ctx context.Context, principal, jobID string) (*JobTask, error)
}

// Sentinel backend errors. Anything else is reported to the client
// as a generic internal error; backend error prose (which may carry
// host paths) is never echoed.
var (
	ErrExtensionNotFound    = errors.New("mcpserver: extension object not found")
	ErrExtensionTooLarge    = errors.New("mcpserver: extension object exceeds byte cap")
	ErrExtensionDisabled    = errors.New("mcpserver: extension operation disabled on this instance")
	ErrExtensionUnavailable = errors.New("mcpserver: extension backend unavailable")
)

// ArtifactResource is one concrete artifact resource listing entry.
// Name is a display label only; it must already be free of path
// separators and host paths (the handler re-sanitizes defensively).
type ArtifactResource struct {
	ArtifactID string // sha256:<64 hex>
	Name       string
	MIMEType   string
	SizeBytes  int64
}

// ArtifactContent is one artifact read.
type ArtifactContent struct {
	Data     []byte
	MIMEType string
}

// ManifestResource is one concrete manifest resource listing entry.
type ManifestResource struct {
	JobID string
	Tool  string
}

// JobTask is the backend's view of one durable job, shaped for the
// SEP-2663 tasks adapter. Result carries the job_status-shaped
// structured payload for terminal jobs; it is never raw worker
// output that bypassed the tool output contract.
type JobTask struct {
	JobID     string
	State     string // queued|working|completed|failed|cancelled
	Tool      string
	CreatedAt string
	UpdatedAt string
	Done      int64
	Total     int64
	Stage     string
	// Result is the job_status structured payload for completed
	// and failed jobs (failed also sets IsError).
	Result  json.RawMessage
	IsError bool
	// Reason is the sanitized cancellation reason, when present.
	Reason string
}

// Byte caps. MaxMessageBytes (4 MiB) bounds a whole JSON-RPC
// message. Blob contents cross it base64-encoded (4/3 inflation),
// so the raw cap keeps a blob message inside the bound with
// headroom for the envelope; the value matches the existing
// document_render total-image budget (2.4 MiB). Text contents are
// NOT bounded by the raw cap alone: JSON string escaping inflates
// '<', '>', '&' and most control bytes to six bytes each
// (\u003c etc.), so a cap-sized text artifact of '<' would cross
// as ~15 MB. resourceContents therefore checks the escaped wire
// length and falls back to blob (whose base64 length the raw cap
// already bounds) whenever text would break the message bound.
const (
	maxResourceBytes     = 2516582
	maxManifestBytes     = 1 << 20
	maxListedArtifacts   = 100
	maxListedManifests   = 50
	maxResourceNameRunes = 128
	tasksExtensionID     = "io.modelcontextprotocol/tasks"
	resourceReadAccess   = protocol.AccessRead
	promptAccess         = protocol.AccessRead
	taskReadAccess       = protocol.AccessRead
	taskCancelAccess     = protocol.AccessFull
	extensionAuditEvent  = "mcp_extension"
)

// maxResourceWireBytes bounds the encoded contents string (text
// escaped, or blob base64, quotes included) inside one
// MaxMessageBytes message, reserving headroom for the JSON-RPC
// envelope, URI and MIME type.
const maxResourceWireBytes = protocol.MaxMessageBytes - 4096

var (
	artifactURIRe = regexp.MustCompile(`^artifact://sha256/([0-9a-f]{64})$`)
	manifestURIRe = regexp.MustCompile(`^manifest://(job_[A-Za-z0-9_-]{8,64})$`)
	jobIDRe       = regexp.MustCompile(`^job_[A-Za-z0-9_-]{8,64}$`)
	artifactIDRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// extensionsEnabled reports whether this server surface carries the
// optional extensions: a backend is configured and the surface
// access allows at least read. Off surfaces (and pack-disabled
// instances) advertise nothing.
func (o Options) extensionsEnabled() bool {
	return o.Extensions != nil && o.Access.Allows(protocol.AccessRead)
}

// resourcesPromptsEnabled reports whether the resources/prompts
// surface is live. It is subordinate to disabled_tools like every
// tool: when the backend reports that every document read tool is
// disabled on this instance, resources and prompts are disabled
// too (neither advertised nor served), so disabling the read
// tools cannot be bypassed by reading artifact bytes through
// resources/read. The tasks adapter is unaffected here; it keeps
// its own job_status/job_cancel disabled_tools gates, so e.g.
// tasks/cancel still works when only the read tools are disabled.
func (o Options) resourcesPromptsEnabled() bool {
	if !o.extensionsEnabled() {
		return false
	}
	if gate, ok := o.Extensions.(interface{ ResourcesPromptsDisabled() bool }); ok &&
		gate.ResourcesPromptsDisabled() {
		return false
	}
	return true
}

// extensionGate enforces principal + document_access for one
// extension method, exactly as tool handlers do, and returns the
// principal. Denials are generic JSON-RPC errors that reveal
// neither object existence nor which check failed beyond the
// access level the caller already knows they lack.
func (o Options) extensionGate(ctx context.Context, method string, required protocol.DocumentAccess) (string, error) {
	principal := Principal(ctx)
	if principal == "" {
		o.auditExtension(method, "", DocumentAccess(ctx), false, "validation_failed")
		return "", &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "authenticated principal is missing"}
	}
	if !DocumentAccess(ctx).Allows(required) {
		o.auditExtension(method, principal, DocumentAccess(ctx), false, "validation_failed")
		return "", &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams,
			Message: "document access " + string(required) + " is required for " + method}
	}
	return principal, nil
}

// auditExtension records one sanitized extension event: method
// enum, principal, access, outcome and a structured error_code
// enum only. URIs, hashes, job ids, prompt arguments and document
// content are never logged.
func (o Options) auditExtension(method, principal string, access protocol.DocumentAccess, ok bool, errorCode string) {
	if o.Audit == nil {
		return
	}
	fields := map[string]any{
		"method": method,
		"access": string(access),
		"ok":     ok,
	}
	if principal != "" {
		fields["principal"] = principal
	}
	if !ok {
		if !protocol.ValidErrorCode(errorCode) {
			errorCode = "validation_failed"
		}
		fields["error_code"] = errorCode
	}
	o.Audit(extensionAuditEvent, fields)
}

// extensionError maps a backend error to a client-safe JSON-RPC
// error plus the audit error_code. Not-found covers ACL denials
// (no existence oracle); every other backend failure is generic.
func extensionError(err error) (*jsonrpc.Error, string) {
	switch {
	case errors.Is(err, ErrExtensionNotFound):
		return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "resource not found"}, "validation_failed"
	case errors.Is(err, ErrExtensionTooLarge):
		return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams,
			Message: "resource exceeds the inline cap; use the document transfer download instead"}, "resource_limit"
	case errors.Is(err, ErrExtensionDisabled):
		return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "operation is disabled on this instance"}, "validation_failed"
	case errors.Is(err, ErrExtensionUnavailable):
		return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "document pack is unavailable"}, "worker_unavailable"
	default:
		return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "internal error"}, "worker_crashed"
	}
}

// sanitizeResourceName makes a backend label safe for a resource
// listing: no path separators, controls or host-path shape, bounded
// length, never empty.
func sanitizeResourceName(name, fallback string) string {
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || !utf8.ValidString(name) {
		return fallback
	}
	if utf8.RuneCountInString(name) > maxResourceNameRunes {
		name = string([]rune(name)[:maxResourceNameRunes])
	}
	return name
}

func artifactURI(artifactID string) string {
	return "artifact://sha256/" + strings.TrimPrefix(artifactID, "sha256:")
}

func manifestURI(jobID string) string { return "manifest://" + jobID }

// isTextMediaType reports whether artifact bytes should cross as
// resource text rather than a base64 blob. Only well-known textual
// types qualify, and the bytes must actually be valid UTF-8.
func isTextMediaType(mimeType string, data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	base := strings.TrimSpace(strings.SplitN(mimeType, ";", 2)[0])
	switch base {
	case "text/plain", "text/markdown", "text/csv", "text/html",
		"application/json", "application/xml", "text/xml":
		return true
	}
	return strings.HasPrefix(base, "text/")
}

// jsonStringWireLen returns the length of data encoded as a JSON
// string by encoding/json (HTML escaping on, as the SDK marshals),
// quotes included. It stops early and returns a value > limit as
// soon as the length exceeds limit, so a cap-sized run of '<'
// costs one pass and no 15 MB allocation. The escape table mirrors
// encoding/json: '"' and '\\' and the short escapes \b \f \n \r \t
// cost 2; '<', '>', '&' and the remaining control bytes cost 6
// (\u00xx); U+2028/U+2029 cost 6; an invalid UTF-8 byte costs 3
// (literal U+FFFD); every other rune costs its UTF-8 length. A
// unit test pins this against json.Marshal so a stdlib change
// fails tests rather than the wire bound.
func jsonStringWireLen(data []byte, limit int) int {
	n := 2 // surrounding quotes
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		switch {
		case r == utf8.RuneError && size == 1:
			n += 3 // invalid byte -> literal U+FFFD
		case r < 0x20 || r == '<' || r == '>' || r == '&':
			switch r {
			case '\b', '\f', '\n', '\r', '\t':
				n += 2
			default:
				n += 6
			}
		case r == '"' || r == '\\':
			n += 2
		case r == '\u2028' || r == '\u2029':
			n += 6
		default:
			n += size
		}
		if n > limit {
			return n
		}
		data = data[size:]
	}
	return n
}

// resourceContents builds one contents entry that provably fits
// maxResourceWireBytes on the wire. Text is preferred when the
// caller asks for it and its JSON-escaped length fits; otherwise
// the exact bytes cross as a base64 blob when that fits (the raw
// byte caps guarantee it for artifacts and manifests). Anything
// that fits neither way is refused, never truncated.
func resourceContents(uri, mimeType string, data []byte, preferText bool) (*mcp.ResourceContents, error) {
	rc := &mcp.ResourceContents{URI: uri, MIMEType: mimeType}
	if preferText && jsonStringWireLen(data, maxResourceWireBytes) <= maxResourceWireBytes {
		rc.Text = string(data)
		return rc, nil
	}
	if blobWireLen := 4*((len(data)+2)/3) + 2; blobWireLen <= maxResourceWireBytes {
		rc.Blob = data
		return rc, nil
	}
	return nil, ErrExtensionTooLarge
}

func registerResources(server *mcp.Server, opts Options) {
	server.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "artifact://sha256/{hash}",
		Name:        "document_artifact",
		Description: "One content-addressed document artifact owned by the caller (sha256 hash). " +
			"Reads enforce the per-principal grant ACL and an inline byte cap; larger artifacts use the transfer download.",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return readExtensionResource(ctx, opts, req.Params.URI)
	})
	server.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "manifest://{job_id}",
		Name:        "job_manifest",
		Description: "Provenance manifest JSON for one completed document job owned by the caller.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return readExtensionResource(ctx, opts, req.Params.URI)
	})
}

// listExtensionResources serves resources/list. The SDK's static
// resource set cannot express per-principal listings, so New's
// middleware intercepts the method and this builds the caller's
// bounded listing. Templates still advertise the URI shapes via
// resources/templates/list.
func listExtensionResources(ctx context.Context, opts Options) (*mcp.ListResourcesResult, error) {
	principal, err := opts.extensionGate(ctx, "resources/list", resourceReadAccess)
	if err != nil {
		return nil, err
	}
	if !opts.resourcesPromptsEnabled() {
		rpcErr, code := extensionError(ErrExtensionDisabled)
		opts.auditExtension("resources/list", principal, DocumentAccess(ctx), false, code)
		return nil, rpcErr
	}
	artifacts, err := opts.Extensions.ListArtifacts(ctx, principal, maxListedArtifacts)
	if err != nil {
		rpcErr, code := extensionError(err)
		opts.auditExtension("resources/list", principal, DocumentAccess(ctx), false, code)
		return nil, rpcErr
	}
	manifests, err := opts.Extensions.ListManifests(ctx, principal, maxListedManifests)
	if err != nil {
		rpcErr, code := extensionError(err)
		opts.auditExtension("resources/list", principal, DocumentAccess(ctx), false, code)
		return nil, rpcErr
	}
	out := &mcp.ListResourcesResult{Resources: []*mcp.Resource{}}
	for _, a := range artifacts {
		if !artifactIDRe.MatchString(a.ArtifactID) || a.SizeBytes < 0 {
			continue // never advertise a malformed backend entry
		}
		out.Resources = append(out.Resources, &mcp.Resource{
			URI:      artifactURI(a.ArtifactID),
			Name:     sanitizeResourceName(a.Name, "artifact"),
			MIMEType: a.MIMEType,
			Size:     a.SizeBytes,
		})
		if len(out.Resources) >= maxListedArtifacts {
			break
		}
	}
	for _, m := range manifests {
		if !jobIDRe.MatchString(m.JobID) {
			continue
		}
		name := "manifest"
		if m.Tool != "" {
			name = sanitizeResourceName(m.Tool+" manifest", "manifest")
		}
		out.Resources = append(out.Resources, &mcp.Resource{
			URI:      manifestURI(m.JobID),
			Name:     name,
			MIMEType: "application/json",
		})
		if len(out.Resources) >= maxListedArtifacts+maxListedManifests {
			break
		}
	}
	opts.auditExtension("resources/list", principal, DocumentAccess(ctx), true, "")
	return out, nil
}

func readExtensionResource(ctx context.Context, opts Options, uri string) (*mcp.ReadResourceResult, error) {
	principal, err := opts.extensionGate(ctx, "resources/read", resourceReadAccess)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*mcp.ReadResourceResult, error) {
		rpcErr, code := extensionError(err)
		opts.auditExtension("resources/read", principal, DocumentAccess(ctx), false, code)
		return nil, rpcErr
	}
	// disabled_tools parity: with every document read tool
	// disabled, artifact/manifest bytes do not cross here either.
	// The access gate above runs first, so this config fact is
	// only revealed to a principal who already has read access.
	if !opts.resourcesPromptsEnabled() {
		return fail(ErrExtensionDisabled)
	}
	if m := artifactURIRe.FindStringSubmatch(uri); m != nil {
		content, err := opts.Extensions.ReadArtifact(ctx, principal, "sha256:"+m[1], maxResourceBytes)
		if err != nil {
			return fail(err)
		}
		if content == nil || int64(len(content.Data)) > maxResourceBytes {
			return fail(ErrExtensionTooLarge)
		}
		rc, err := resourceContents(uri, content.MIMEType, content.Data,
			isTextMediaType(content.MIMEType, content.Data))
		if err != nil {
			return fail(err)
		}
		opts.auditExtension("resources/read", principal, DocumentAccess(ctx), true, "")
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{rc}}, nil
	}
	if m := manifestURIRe.FindStringSubmatch(uri); m != nil {
		data, err := opts.Extensions.ReadManifest(ctx, principal, m[1], maxManifestBytes)
		if err != nil {
			return fail(err)
		}
		if int64(len(data)) > maxManifestBytes || !json.Valid(data) {
			return fail(ErrExtensionTooLarge)
		}
		// Manifest JSON is text, but its escaped length is not
		// bounded by the 1 MiB raw cap (a manifest full of '<'
		// escapes past MaxMessageBytes); resourceContents falls
		// back to blob with the exact bytes in that case.
		rc, err := resourceContents(uri, "application/json", data, true)
		if err != nil {
			return fail(err)
		}
		opts.auditExtension("resources/read", principal, DocumentAccess(ctx), true, "")
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{rc}}, nil
	}
	// Malformed or foreign URI: same generic not-found as an ACL
	// denial, and the presented URI is never echoed back.
	return fail(ErrExtensionNotFound)
}
