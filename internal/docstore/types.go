// Package docstore is the U1.2 single-writer durable store for document-pack
// jobs, content-addressed artifacts, per-principal grants, idempotency
// pointers, tombstones and provenance manifests (plan v2 sections 3.2, 3.3,
// 4.3 and unit U1.2).
//
// Durability contract: one process holds exclusive flocks on the state/
// directory and state/.lock for its lifetime (taken before any existing
// entry is tightened, created or scanned); every
// state record is written as a schema_version/version/crc32 envelope via
// temp file (0600) -> fsync(file) -> rename -> fsync(parent dir), with
// parent directories fsynced on creation. All store IO is confined to the
// docstore root (os.OpenRoot): symlink components are refused, modes are
// tightened (dirs 0700, state 0600, blobs/manifests 0400), and blobs are
// served as pinned FDs (OpenBlob), never as paths. Mutations are
// clone-validate-write-swap, so a failed write never diverges memory,
// quota or refcounts from disk; orphan blobs from crashed promotions
// count toward quota until GC. Retention expiry is enforced on access,
// ephemeral_sensitive grants never change retention class, and every
// artifact reference (Submit args, Complete/Fail outputs, lineage,
// manifest refs, preview bindings) is ACL-checked against the principal.
// Corrupt or orphan records/manifests found at startup are quarantined
// under state/corrupt/ and surfaced via path-free Warnings, never silently
// dropped and never bricking startup. Payload validation is delegated to
// internal/worker.ValidateStateRecordEnvelope, the frozen U0.3 runtime gate,
// on both write and load, so nothing schema-invalid is ever persisted or
// reloaded. Backup archives carry a per-file SHA-256 checksum manifest
// that Restore verifies along with the gzip trailer and exact layout.
// Backup/ReapExpired/ReapJobs are offline/maintenance operations holding
// the store mutex for their whole sweep. Startup performance acceptance
// (<250ms at 10k artifacts, benchmarks with ReportAllocs) is VM-only
// (vm-doc amd64); the Pi trigger to re-evaluate (sqlite migration) is
// >500ms startup at 10k artifacts on pi-doc or >25k artifacts.
//
// Layout (plan v2 section 3.3):
//
//	<dir>/state/.lock
//	<dir>/state/jobs/<job_id>.json
//	<dir>/state/artifacts/<2hex>/<sha256>.json
//	<dir>/state/grants/<principal_hash>/<sha256>.json
//	<dir>/state/tombstones/<principal_hash>/<sha256>.json
//	<dir>/state/idempotency/<principal_hash>/<key_hash>.json
//	<dir>/state/corrupt/
//	<dir>/artifacts/sha256/<2hex>/<64hex>   (0400 immutable blobs)
//	<dir>/artifacts/manifests/<job_id>.json (0400 immutable manifests)
//	<dir>/jobs/<job_id>/{staging,tmp}/      (worker scratch, wiped on terminal)
//	<dir>/ingest-tmp/
package docstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Sentinel errors. Callers (U1.3 handlers) map these to structured
// error_codes: ErrQuota -> resource_limit, ErrIdempotencyConflict and
// ErrValidation -> validation_failed, ErrTerminal is reported as
// already_terminal with the existing state, and ErrNotFound is deliberately
// also returned for ACL denials so artifact existence never leaks across
// principals (no oracle).
var (
	ErrLocked              = errors.New("docstore: another instance holds state/.lock")
	ErrClosed              = errors.New("docstore: store is closed")
	ErrNotFound            = errors.New("docstore: not found")
	ErrQuota               = errors.New("docstore: quota exceeded (resource_limit)")
	ErrTerminal            = errors.New("docstore: job is already terminal (immutable)")
	ErrInvalidTransition   = errors.New("docstore: invalid job state transition")
	ErrIdempotencyConflict = errors.New("docstore: idempotency_key reused with different canonical args (validation_failed)")
	ErrValidation          = errors.New("docstore: validation failed")
	ErrExists              = errors.New("docstore: record already exists")
	ErrAmbiguous           = errors.New("docstore: ambiguous durability failure; store poisoned, close and reopen to reconcile")
)

// Job states (plan v2 section 4.3). Terminal states are immutable.
const (
	StateQueued    = "queued"
	StateWorking   = "working"
	StateCompleted = "completed"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

// Retention classes (plan v2 section 3.3, M-16).
const (
	RetentionOrigin             = "origin"
	RetentionDerivative         = "derivative"
	RetentionReadCache          = "read_cache"
	RetentionEphemeralSensitive = "ephemeral_sensitive"
)

// Artifact visibility modes.
const (
	VisibilityPrincipal = "principal"
	VisibilityInstance  = "instance"
)

// Tombstone reasons (artifact.schema.json ArtifactTombstoneRecord).
const (
	ReasonExplicitDelete  = "explicit_delete"
	ReasonTTLReap         = "ttl_reap"
	ReasonPreviewConsumed = "preview_consumed"
	ReasonQuotaGC         = "quota_gc"
)

// Fault-injection step names passed to Config.FaultHook. A hook returning an
// error aborts the operation at that crash boundary, leaving on-disk state
// exactly as a crash there would; tests then reopen the store and assert
// recovery semantics.
const (
	StepSubmitJobWritten         = "submit.job_written"
	StepSubmitIdempotencyWritten = "submit.idempotency_written"
	StepCommitBlobsPromoted      = "commit.1_blobs_promoted"
	StepCommitRecordsWritten     = "commit.2_records_written"
	StepCommitManifestWritten    = "commit.3_manifest_written"
	StepCommitExported           = "commit.4_exported"
	StepCommitJobCompleted       = "commit.5_job_completed"
	StepDeleteTombstoneWritten   = "delete.tombstone_written"
	StepDeleteGrantRemoved       = "delete.grant_removed"
)

// StepDirSyncPrefix prefixes fault-injection steps invoked before every
// directory fsync: "fs.dirsync:<op>:<store-relative-dir>" where op is the
// mutation being made durable (rename, remove, link, mkdir, layout,
// chmod, manifest, lock). Returning an error simulates that fsync
// failing after the mutation is already visible: the operation returns
// ErrAmbiguous and the store is poisoned until Close + reopen. The step
// name contains a store-relative path (hashes/job ids); hooks must not
// log it.
const StepDirSyncPrefix = "fs.dirsync:"

var (
	reJobID = regexp.MustCompile(`^job_[A-Za-z0-9_-]{8,64}$`)
	// PrincipalHash always returns a full SHA-256 hex digest; a shorter
	// principal_hash in a record/dir is unreachable via the API and is
	// treated as corrupt at startup rather than counted toward quota
	// (checked with isHex64, not a regexp, on the startup hot path).
	reIdempotency = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// asyncTools mirrors envelope.schema.json AsyncToolName: the exact 10 tools
// that create durable job records.
var asyncTools = map[string]bool{
	"scan_process": true, "image_process": true, "image_stitch": true,
	"document_ocr": true, "document_transform": true, "form_fill": true,
	"document_redact": true, "document_sanitize": true,
	"document_pipeline": true, "corpus_ingest": true,
}

var validRetentions = map[string]bool{
	RetentionOrigin: true, RetentionDerivative: true,
	RetentionReadCache: true, RetentionEphemeralSensitive: true,
}

var validOutputRoles = map[string]bool{
	"output": true, "variant": true, "sidecar": true, "overlay": true,
	"preview": true, "contact_sheet": true, "diff": true, "render": true,
	"manifest": true, "unflattened": true, "verify_render": true,
}

// Config configures a Store. Zero values take plan v2 defaults.
type Config struct {
	// Dir is the docstore root. Required; created 0700 if absent. Must not
	// be a symlink.
	Dir string
	// MaxDocstoreBytes caps total blob bytes. 0 = 15 GiB (vm-doc default).
	MaxDocstoreBytes int64
	// MaxPrincipalBytes caps summed grant bytes per principal.
	// 0 = MaxDocstoreBytes.
	MaxPrincipalBytes int64
	// MaxBlobBytes caps any single blob (Put/Complete/Read/restore).
	// 0 = 1 GiB (plan max_job_output_bytes ceiling).
	MaxBlobBytes int64
	// Visibility is VisibilityPrincipal (default) or VisibilityInstance.
	Visibility string
	// Retention TTLs. 0 = plan defaults (read_cache 1h,
	// ephemeral_sensitive 1h, derivative 7d). Origin never expires.
	// A negative TTL disables expiry for that class.
	ReadCacheTTL  time.Duration
	EphemeralTTL  time.Duration
	DerivativeTTL time.Duration
	// IdempotencyTTL is the idempotency pointer lifetime. 0 = 24h.
	IdempotencyTTL time.Duration
	// ProgressFlushInterval coalesces progress disk flushes.
	// 0 = 1s. A positive value below 1s is rejected: disk flushes are
	// capped at <=1 Hz (plan v2), so a shorter interval could only be a
	// wiring mistake. Negative = flush every update (test/dev seam,
	// never production wiring).
	ProgressFlushInterval time.Duration
	// VerifyBlobsOnStartup hash-verifies every blob during Open and
	// quarantines mismatches. Default false: the 10k-artifact startup
	// budget (<250ms) is a metadata scan, and blob content is verified
	// at every trust boundary instead (promote, OpenBlob, Read, backup,
	// restore). Enable for offline integrity audits / small stores.
	VerifyBlobsOnStartup bool
	// MaxStartupRecords bounds total entries enumerated during the
	// Open scan -- state records, manifests, blobs, prefix/principal
	// dirs, unknown/top-level and transient entries -- counted as
	// they are enumerated (batched listings abort mid-enumeration),
	// so a corrupt/hostile tree fails startup with a clear error
	// instead of exhausting memory. 0 = 250000.
	MaxStartupRecords int
	// BackupAuthKey, if set (>= 16 bytes), makes Backup emit a
	// version-2 manifest authenticated with HMAC-SHA256 over the file
	// and directory list. Without it the manifest is checksums only:
	// corruption is detected, but an attacker who can rewrite the
	// archive can recompute checksums. Restore requires the same key
	// (RestoreOptions.AuthKey) for authenticated archives and rejects
	// unauthenticated ones when a key is supplied.
	BackupAuthKey []byte
	// Now supplies the clock; nil = time.Now. Tests inject a fake clock.
	Now func() time.Time
	// FaultHook, if set, is invoked at named crash boundaries (Step*
	// constants) with the store mutex held; returning an error aborts
	// the operation there. It must not call back into the Store. It is
	// a test/diagnostic seam and must be nil in production wiring.
	FaultHook func(step string) error
}

func (c *Config) applyDefaults() error {
	if c.Dir == "" {
		return fmt.Errorf("%w: Config.Dir is required", ErrValidation)
	}
	const maxQuota = int64(1) << 62
	if c.MaxDocstoreBytes < 0 || c.MaxPrincipalBytes < 0 || c.MaxBlobBytes < 0 {
		return fmt.Errorf("%w: quotas must be >= 0", ErrValidation)
	}
	if c.MaxDocstoreBytes > maxQuota || c.MaxPrincipalBytes > maxQuota {
		return fmt.Errorf("%w: quotas exceed supported maximum", ErrValidation)
	}
	if c.MaxBlobBytes > 4<<30 {
		return fmt.Errorf("%w: MaxBlobBytes exceeds 4 GiB", ErrValidation)
	}
	if c.MaxDocstoreBytes == 0 {
		c.MaxDocstoreBytes = 15 << 30
	}
	if c.MaxPrincipalBytes == 0 {
		c.MaxPrincipalBytes = c.MaxDocstoreBytes
	}
	if c.MaxBlobBytes == 0 {
		c.MaxBlobBytes = 1 << 30
	}
	if c.MaxPrincipalBytes > c.MaxDocstoreBytes {
		return fmt.Errorf("%w: MaxPrincipalBytes exceeds MaxDocstoreBytes", ErrValidation)
	}
	if c.IdempotencyTTL < 0 {
		return fmt.Errorf("%w: IdempotencyTTL must be >= 0", ErrValidation)
	}
	switch c.Visibility {
	case "":
		c.Visibility = VisibilityPrincipal
	case VisibilityPrincipal, VisibilityInstance:
	default:
		return fmt.Errorf("%w: unknown visibility %q", ErrValidation, c.Visibility)
	}
	if c.ReadCacheTTL == 0 {
		c.ReadCacheTTL = time.Hour
	}
	if c.EphemeralTTL == 0 {
		c.EphemeralTTL = time.Hour
	}
	if c.DerivativeTTL == 0 {
		c.DerivativeTTL = 7 * 24 * time.Hour
	}
	if c.IdempotencyTTL == 0 {
		c.IdempotencyTTL = 24 * time.Hour
	}
	if c.ProgressFlushInterval == 0 {
		c.ProgressFlushInterval = time.Second
	}
	if c.ProgressFlushInterval > 0 && c.ProgressFlushInterval < time.Second {
		return fmt.Errorf("%w: ProgressFlushInterval below 1s violates the <=1Hz flush cap", ErrValidation)
	}
	if c.ProgressFlushInterval > time.Hour {
		return fmt.Errorf("%w: ProgressFlushInterval exceeds 1h", ErrValidation)
	}
	if c.MaxStartupRecords < 0 {
		return fmt.Errorf("%w: MaxStartupRecords must be >= 0", ErrValidation)
	}
	if c.MaxStartupRecords == 0 {
		c.MaxStartupRecords = 250000
	}
	if len(c.BackupAuthKey) > 0 && len(c.BackupAuthKey) < 16 {
		return fmt.Errorf("%w: BackupAuthKey must be at least 16 bytes", ErrValidation)
	}
	if len(c.BackupAuthKey) > 0 {
		c.BackupAuthKey = append([]byte(nil), c.BackupAuthKey...)
	}
	// TTL bounds: a retention/idempotency TTL beyond a year is a wiring
	// mistake (and risks time overflow); negative retention TTLs disable
	// expiry for that class by design.
	for _, ttl := range []time.Duration{c.ReadCacheTTL, c.EphemeralTTL, c.DerivativeTTL, c.IdempotencyTTL} {
		if ttl > 365*24*time.Hour {
			return fmt.Errorf("%w: TTL exceeds 1 year", ErrValidation)
		}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return nil
}

func (c *Config) ttlFor(retention string) (time.Duration, bool) {
	switch retention {
	case RetentionReadCache:
		return c.ReadCacheTTL, c.ReadCacheTTL > 0
	case RetentionEphemeralSensitive:
		return c.EphemeralTTL, c.EphemeralTTL > 0
	case RetentionDerivative:
		return c.DerivativeTTL, c.DerivativeTTL > 0
	default: // origin: explicit delete only
		return 0, false
	}
}

// ExecutedOn mirrors envelope.schema.json ExecutedOn (no hostnames/paths).
type ExecutedOn struct {
	DeploymentProfile string `json:"deployment_profile"`
	Arch              string `json:"arch"`
}

// OutputRef mirrors job.schema.json JobOutputRef.
type OutputRef struct {
	ArtifactID string `json:"artifact_id"`
	Role       string `json:"role"`
	MediaType  string `json:"media_type"`
	Bytes      int64  `json:"bytes"`
	Label      string `json:"label,omitempty"`
}

// ReviewItem mirrors envelope.schema.json ReviewItem. ConfidenceSummary is
// kept raw so its exact validated shape round-trips.
type ReviewItem struct {
	ItemID            string          `json:"item_id"`
	Stage             string          `json:"stage"`
	Reason            string          `json:"reason"`
	Severity          string          `json:"severity"`
	SourceArtifactID  string          `json:"source_artifact_id,omitempty"`
	SourceIndex       *int64          `json:"source_index,omitempty"`
	Page              *int64          `json:"page,omitempty"`
	OverlayArtifactID string          `json:"overlay_artifact_id,omitempty"`
	CandidateQuad     json.RawMessage `json:"candidate_quad,omitempty"`
	CandidateQuads    json.RawMessage `json:"candidate_quads,omitempty"`
	FieldName         string          `json:"field_name,omitempty"`
	ConfidenceSummary json.RawMessage `json:"confidence_summary,omitempty"`
	SuggestedAction   string          `json:"suggested_action,omitempty"`
}

// Job is the durable job record payload (job.schema.json JobRecord). Fields
// that a state forbids are omitted by MarshalJSON for that state; the worker
// envelope validator is the final gate on every write and load.
type Job struct {
	JobID         string `json:"job_id"`
	State         string `json:"state"`
	Version       uint64 `json:"version"`
	Tool          string `json:"tool"`
	Recipe        string `json:"recipe,omitempty"`
	PrincipalHash string `json:"principal_hash"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	StartedAt     string `json:"started_at,omitempty"`
	CompletedAt   string `json:"completed_at,omitempty"`
	Done          int64  `json:"done"`
	Total         int64  `json:"total"`
	Stage         string `json:"stage"`

	// Completed only.
	Partial            bool            `json:"-"`
	NeedsReview        bool            `json:"-"`
	ReviewCount        int64           `json:"-"`
	ReviewItems        []ReviewItem    `json:"-"`
	Outputs            []OutputRef     `json:"-"`
	OutputArtifactID   string          `json:"-"`
	ManifestArtifactID string          `json:"-"`
	ResultArtifactID   string          `json:"-"`
	Result             json.RawMessage `json:"-"`

	// Failed only (Partial/Outputs shared with completed).
	Error *worker.StructuredError `json:"-"`

	// Cancelled only.
	Reason string `json:"-"`

	IdempotencyKey    string      `json:"idempotency_key,omitempty"`
	CanonicalArgsHash string      `json:"canonical_args_hash,omitempty"`
	ExecutedOn        *ExecutedOn `json:"executed_on,omitempty"`
}

// Terminal reports whether the job is in an immutable terminal state.
func (j *Job) Terminal() bool {
	return j.State == StateCompleted || j.State == StateFailed || j.State == StateCancelled
}

func (j Job) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"job_id": j.JobID, "state": j.State, "version": j.Version,
		"tool": j.Tool, "principal_hash": j.PrincipalHash,
		"created_at": j.CreatedAt, "updated_at": j.UpdatedAt,
		"done": j.Done, "total": j.Total, "stage": j.Stage,
	}
	if j.Recipe != "" {
		m["recipe"] = j.Recipe
	}
	if j.IdempotencyKey != "" {
		m["idempotency_key"] = j.IdempotencyKey
	}
	if j.CanonicalArgsHash != "" {
		m["canonical_args_hash"] = j.CanonicalArgsHash
	}
	if j.ExecutedOn != nil {
		m["executed_on"] = j.ExecutedOn
	}
	switch j.State {
	case StateQueued:
		// done must be 0; no started/completed/result/error.
	case StateWorking:
		m["started_at"] = j.StartedAt
	case StateCompleted:
		m["started_at"] = j.StartedAt
		m["completed_at"] = j.CompletedAt
		m["partial"] = j.Partial
		m["needs_review"] = j.NeedsReview
		m["review_count"] = j.ReviewCount
		items := j.ReviewItems
		if items == nil {
			items = []ReviewItem{}
		}
		m["review_items"] = items
		outs := j.Outputs
		if outs == nil {
			outs = []OutputRef{}
		}
		m["outputs"] = outs
		if j.OutputArtifactID != "" {
			m["output_artifact_id"] = j.OutputArtifactID
		}
		if j.ManifestArtifactID != "" {
			m["manifest_artifact_id"] = j.ManifestArtifactID
		}
		if len(j.Result) > 0 {
			m["result"] = j.Result
		}
		if j.ResultArtifactID != "" {
			m["result_artifact_id"] = j.ResultArtifactID
		}
	case StateFailed:
		if j.StartedAt != "" {
			m["started_at"] = j.StartedAt
		}
		m["completed_at"] = j.CompletedAt
		m["partial"] = j.Partial
		if j.Outputs != nil {
			m["outputs"] = j.Outputs
		}
		m["error"] = j.Error
	case StateCancelled:
		if j.StartedAt != "" {
			m["started_at"] = j.StartedAt
		}
		m["completed_at"] = j.CompletedAt
		if j.Reason != "" {
			m["reason"] = j.Reason
		}
	default:
		return nil, fmt.Errorf("%w: unknown job state %q", ErrValidation, j.State)
	}
	return json.Marshal(m)
}

func (j *Job) UnmarshalJSON(raw []byte) error {
	type alias Job // fields without json:"-" only; rest decoded below
	var a alias
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	*j = Job(a)
	var extra struct {
		Partial            *bool                   `json:"partial"`
		NeedsReview        *bool                   `json:"needs_review"`
		ReviewCount        *int64                  `json:"review_count"`
		ReviewItems        []ReviewItem            `json:"review_items"`
		Outputs            []OutputRef             `json:"outputs"`
		OutputArtifactID   string                  `json:"output_artifact_id"`
		ManifestArtifactID string                  `json:"manifest_artifact_id"`
		ResultArtifactID   string                  `json:"result_artifact_id"`
		Result             json.RawMessage         `json:"result"`
		Error              *worker.StructuredError `json:"error"`
		Reason             string                  `json:"reason"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		return err
	}
	if extra.Partial != nil {
		j.Partial = *extra.Partial
	}
	if extra.NeedsReview != nil {
		j.NeedsReview = *extra.NeedsReview
	}
	if extra.ReviewCount != nil {
		j.ReviewCount = *extra.ReviewCount
	}
	j.ReviewItems = extra.ReviewItems
	j.Outputs = extra.Outputs
	j.OutputArtifactID = extra.OutputArtifactID
	j.ManifestArtifactID = extra.ManifestArtifactID
	j.ResultArtifactID = extra.ResultArtifactID
	j.Result = extra.Result
	j.Error = extra.Error
	j.Reason = extra.Reason
	return nil
}

func (j *Job) clone() *Job {
	if j == nil {
		return nil
	}
	c := *j
	c.ReviewItems = cloneReviewItems(j.ReviewItems)
	c.Outputs = append([]OutputRef(nil), j.Outputs...)
	c.Result = append(json.RawMessage(nil), j.Result...)
	c.Error = cloneStructuredError(j.Error)
	if j.ExecutedOn != nil {
		e := *j.ExecutedOn
		c.ExecutedOn = &e
	}
	return &c
}

// Artifact is the blob metadata payload (artifact.schema.json
// ArtifactRecord). EnvelopeVersion is the state envelope version, not part
// of the payload.
type Artifact struct {
	ArtifactID string `json:"artifact_id"`
	Bytes      int64  `json:"bytes"`
	MediaType  string `json:"media_type"`
	Refcount   int64  `json:"refcount"`
	CreatedAt  string `json:"created_at"`
	PageCount  *int64 `json:"page_count,omitempty"`
	WidthPx    *int64 `json:"width_px,omitempty"`
	HeightPx   *int64 `json:"height_px,omitempty"`

	EnvelopeVersion uint64 `json:"-"`

	// persistedRefcount is the refcount last known durable on disk, so
	// reap/startup can persist a correction after a partial delete/upsert
	// failure left the on-disk record stale. nil = unknown.
	persistedRefcount *int64
}

// Grant is the per-principal ACL/lifecycle payload (ArtifactGrantRecord).
// Knowing an artifact_id never grants access; a Grant under the caller's
// principal hash does (unless visibility=instance).
type Grant struct {
	ArtifactID         string                       `json:"artifact_id"`
	PrincipalHash      string                       `json:"principal_hash"`
	Bytes              int64                        `json:"bytes"`
	MediaType          string                       `json:"media_type"`
	Retention          string                       `json:"retention"`
	Pinned             bool                         `json:"pinned"`
	CreatedAt          string                       `json:"created_at"`
	ExpiresAt          string                       `json:"expires_at,omitempty"`
	LineageParents     []string                     `json:"lineage_parents,omitempty"`
	SourceJobID        string                       `json:"source_job_id,omitempty"`
	Label              string                       `json:"label,omitempty"`
	PreviewBindingHash string                       `json:"preview_binding_hash,omitempty"`
	PreviewBinding     *worker.StoredPreviewBinding `json:"preview_binding,omitempty"`

	EnvelopeVersion uint64 `json:"-"`
}

func (g *Grant) clone() *Grant {
	if g == nil {
		return nil
	}
	c := *g
	c.LineageParents = append([]string(nil), g.LineageParents...)
	c.PreviewBinding = clonePreviewBinding(g.PreviewBinding)
	return &c
}

// Deep-clone helpers: nothing returned to a caller, and nothing accepted
// from a caller, may alias store-owned slices/maps/raw JSON. Mutating a
// returned Job/Grant/Manifest or a request after the call must never
// mutate durable in-memory state (aliasing review finding).

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = cloneAny(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = cloneAny(val)
		}
		return out
	case []string:
		return append([]string(nil), t...)
	case []byte:
		return append([]byte(nil), t...)
	case json.RawMessage:
		return append(json.RawMessage(nil), t...)
	default:
		return v
	}
}

func cloneStructuredError(e *worker.StructuredError) *worker.StructuredError {
	if e == nil {
		return nil
	}
	c := *e
	c.NeedsInput = append([]string(nil), e.NeedsInput...)
	if e.RetryAfterMs != nil {
		v := *e.RetryAfterMs
		c.RetryAfterMs = &v
	}
	return &c
}

func clonePreviewBinding(b *worker.StoredPreviewBinding) *worker.StoredPreviewBinding {
	if b == nil {
		return nil
	}
	c := *b
	c.Inputs = append([]string(nil), b.Inputs...)
	if b.Targets != nil {
		c.Targets = cloneAny(b.Targets).([]any)
	}
	if b.Overrides != nil {
		c.Overrides = cloneAny(b.Overrides).(map[string]any)
	}
	return &c
}

func cloneReviewItems(items []ReviewItem) []ReviewItem {
	if items == nil {
		return nil
	}
	out := make([]ReviewItem, len(items))
	for i, it := range items {
		c := it
		c.SourceIndex = cloneInt64Ptr(it.SourceIndex)
		c.Page = cloneInt64Ptr(it.Page)
		c.CandidateQuad = append(json.RawMessage(nil), it.CandidateQuad...)
		c.CandidateQuads = append(json.RawMessage(nil), it.CandidateQuads...)
		c.ConfidenceSummary = append(json.RawMessage(nil), it.ConfidenceSummary...)
		out[i] = c
	}
	return out
}

func (a *Artifact) clone() *Artifact {
	if a == nil {
		return nil
	}
	c := *a
	c.PageCount = cloneInt64Ptr(a.PageCount)
	c.WidthPx = cloneInt64Ptr(a.WidthPx)
	c.HeightPx = cloneInt64Ptr(a.HeightPx)
	c.persistedRefcount = cloneInt64Ptr(a.persistedRefcount)
	return &c
}

// Tombstone is the content-free deletion audit payload
// (ArtifactTombstoneRecord).
type Tombstone struct {
	ArtifactID    string `json:"artifact_id"`
	PrincipalHash string `json:"principal_hash"`
	DeletedAt     string `json:"deleted_at"`
	BlobUnlinked  bool   `json:"blob_unlinked"`
	Reason        string `json:"reason,omitempty"`

	EnvelopeVersion uint64 `json:"-"`
}

// IdempotencyRecord is the 24h pointer payload (envelope IdempotencyRecord).
type IdempotencyRecord struct {
	PrincipalHash     string `json:"principal_hash"`
	Tool              string `json:"tool"`
	IdempotencyKey    string `json:"idempotency_key"`
	CanonicalArgsHash string `json:"canonical_args_hash"`
	JobID             string `json:"job_id"`
	CreatedAt         string `json:"created_at"`
	ExpiresAt         string `json:"expires_at"`

	EnvelopeVersion uint64 `json:"-"`
}

// ArtifactSummary is the caller-facing grant view (ArtifactSummary); it
// omits the internal principal_hash.
type ArtifactSummary struct {
	ArtifactID     string   `json:"artifact_id"`
	Bytes          int64    `json:"bytes"`
	MediaType      string   `json:"media_type"`
	Retention      string   `json:"retention"`
	Pinned         bool     `json:"pinned,omitempty"`
	CreatedAt      string   `json:"created_at"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	LineageParents []string `json:"lineage_parents,omitempty"`
	SourceJobID    string   `json:"source_job_id,omitempty"`
	Label          string   `json:"label,omitempty"`
}

func summaryOf(g *Grant) ArtifactSummary {
	return ArtifactSummary{
		ArtifactID: g.ArtifactID, Bytes: g.Bytes, MediaType: g.MediaType,
		Retention: g.Retention, Pinned: g.Pinned, CreatedAt: g.CreatedAt,
		ExpiresAt: g.ExpiresAt, LineageParents: append([]string(nil), g.LineageParents...),
		SourceJobID: g.SourceJobID, Label: g.Label,
	}
}
