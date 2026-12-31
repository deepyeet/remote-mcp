package docstore

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

// SubmitRequest creates a queued job.
type SubmitRequest struct {
	// JobID optionally pre-allocates the id (must match job_ pattern and
	// be unused). Empty = server-generated.
	JobID string
	// Principal is the caller identity; only its hash is persisted.
	Principal string
	Tool      string
	// Recipe is required for document_pipeline (or taken from
	// Args["recipe"]) and forbidden otherwise. If both are set they must
	// agree.
	Recipe string
	// Args are the tool arguments for canonical idempotency hashing.
	// Control keys (_ack, wait_ms, idempotency_key, cursor) are stripped
	// by the canonicalizer; order-insensitive sets are sorted/deduped and
	// tool defaults materialized, so semantically equal retries hash
	// identically. Args themselves are not persisted. Every artifact
	// reference in Args must be granted to the principal.
	Args map[string]any
	// ResolvedSources maps a raw host-path source value in Args to the
	// artifact_id it was ingested as. Canonical hashing resolves every
	// source/sources/inputs/*_artifact_id(s) value to an artifact_id
	// first (plan v2 section 4.3); an unresolved host path fails closed
	// rather than being hashed or persisted.
	ResolvedSources map[string]string
	IdempotencyKey  string
	Total           int64
	Stage           string
	ExecutedOn      *ExecutedOn
	// ReserveBytes, when >0, atomically reserves that much quota for the
	// job's outputs before a FRESH job record is created (M1). Idempotent
	// replays reserve nothing. The caller owns SubmitResult.Reservation.
	ReserveBytes int64
	// Reservation optionally supplies an already-held reservation whose
	// remaining bytes cover ReserveBytes (e.g. the tail of an aggregate
	// ingest+output reservation taken before ingest, M2 round 2). On a
	// fresh job it is returned as SubmitResult.Reservation; on replay
	// or refusal it is left untouched for the caller to release.
	Reservation *QuotaReservation
}

// SubmitResult reports the job and whether an idempotent replay returned
// an existing job instead of creating one.
type SubmitResult struct {
	Job      *Job
	Replayed bool
	// Reservation is non-nil only for a fresh job with ReserveBytes > 0.
	Reservation *QuotaReservation
}

// CanonicalArgsHash computes the canonical idempotency hash for (tool,
// args) after source resolution, exactly as Submit does. Exported for
// U1.3 handlers and tests.
func CanonicalArgsHash(tool string, args map[string]any, resolved map[string]string) (string, error) {
	hash, _, err := canonicalArgsHashAndRefs(tool, args, resolved)
	return hash, err
}

// asyncToolInputKeys mirrors schemas/v1/tools/<tool>.schema.json input
// properties for the async tools. Unknown top-level keys are rejected
// at Submit rather than silently hashed into a job nobody can run.
var asyncToolInputKeys = map[string]map[string]bool{
	"scan_process":       keySet("_ack", "assemble_pdf", "dewarp", "dewarp_engine", "idempotency_key", "profile", "quad_overrides", "sources", "variants", "wait_ms"),
	"image_process":      keySet("_ack", "idempotency_key", "ops", "preserve_icc", "sources", "wait_ms"),
	"image_stitch":       keySet("_ack", "engine", "idempotency_key", "mode", "ordered", "sources", "wait_ms"),
	"document_ocr":       keySet("_ack", "engine", "extract_kv", "idempotency_key", "languages", "mask_card_digits", "mode", "output_type", "password_ref", "sidecars", "source", "wait_ms"),
	"document_transform": keySet("_ack", "dry_run", "export_path", "idempotency_key", "ops", "password_ref", "sources", "wait_ms"),
	"form_fill":          keySet("_ack", "allow_invalidate_signatures", "appearance_strategy", "flatten", "idempotency_key", "password_ref", "records", "render_verify", "source", "template_artifact_id", "values", "wait_ms"),
	"document_redact":    keySet("_ack", "dpi", "explicit_bboxes_only", "idempotency_key", "mode", "password_ref", "preview_artifact_id", "preview_binding_hash", "re_ocr", "scope", "source", "targets", "wait_ms"),
	"document_sanitize":  keySet("_ack", "dry_run", "idempotency_key", "password_ref", "source", "strip", "wait_ms"),
	"document_pipeline":  keySet("_ack", "idempotency_key", "inputs", "overrides", "params", "password_ref", "recipe", "resume_from_job", "wait_ms"),
	"corpus_ingest":      keySet("_ack", "cursor", "idempotency_key", "ocr_as_needed", "sources", "time_budget_ms", "wait_ms"),
}

var asyncToolRequiredKeys = map[string][]string{
	"scan_process":       {"sources", "profile"},
	"image_process":      {"sources", "ops"},
	"image_stitch":       {"sources", "mode"},
	"document_ocr":       {"source"},
	"document_transform": {"sources", "ops"},
	"document_redact":    {"source", "mode", "targets"},
	"document_sanitize":  {"source", "strip"},
	"document_pipeline":  {"recipe", "inputs"},
	"corpus_ingest":      {"sources"},
	// form_fill: source/template + values/records conditionals are
	// enforced by worker.ValidateWorkerArgs safety checks.
}

func keySet(keys ...string) map[string]bool {
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out
}

var validRecipes = map[string]bool{
	"receipt_archive": true, "photo_scan": true, "searchable_pdf": true,
	"tax_evidence_pack": true, "publish_clean": true, "book_scan": true,
	"stitch_and_ocr": true, "form_fill_batch": true, "image_batch": true,
	"filing_proposal": true,
}

func canonicalArgsHashAndRefs(tool string, args map[string]any, resolved map[string]string) (string, []string, error) {
	if !asyncTools[tool] {
		return "", nil, fmt.Errorf("%w: tool does not create durable jobs", ErrValidation)
	}
	allowed := asyncToolInputKeys[tool]
	for k := range args {
		if !allowed[k] {
			return "", nil, fmt.Errorf("%w: unknown %s arg %q", ErrValidation, tool, k)
		}
	}
	for _, k := range asyncToolRequiredKeys[tool] {
		if _, ok := args[k]; !ok {
			return "", nil, fmt.Errorf("%w: %s requires arg %q", ErrValidation, tool, k)
		}
	}
	clean, refs, err := resolveSources(tool, args, resolved)
	if err != nil {
		return "", nil, err
	}
	raw, hash, err := worker.ComputeCanonicalHashBytes(tool, clean)
	if err != nil {
		return "", nil, fmt.Errorf("%w: canonical args invalid", ErrValidation)
	}
	if len(raw) > 256<<10 {
		return "", nil, fmt.Errorf("%w: canonical args exceed 256 KiB", ErrValidation)
	}
	// Per-tool schema/safety gate on the normalized args (defaults
	// materialized, control keys stripped): secret/host-path
	// scanning, safety conditionals, pipeline/form validation.
	// password_ref jobs are submittable without secrets in docstore:
	// dummy values stand in solely so shape/safety validation can run;
	// real secrets are resolved by the worker layer, never persisted.
	var normalized map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&normalized); err != nil {
		return "", nil, fmt.Errorf("%w: canonical args invalid", ErrValidation)
	}
	dummySecrets := map[string]string{}
	collectPasswordRefs(tool, nil, normalized, dummySecrets)
	var secrets map[string]string
	if len(dummySecrets) > 0 {
		secrets = dummySecrets
	}
	if err := worker.ValidateWorkerArgs(tool, normalized, secrets); err != nil {
		return "", nil, fmt.Errorf("%w: args failed per-tool validation", ErrValidation)
	}
	return hash, refs, nil
}

// collectPasswordRefs collects genuine password_ref values for dummy
// secret validation. Form field maps are literal user data: a form
// field named password_ref (form_fill values/records, pipeline
// params.records/overrides.field_overrides) is a document field, not
// a secret reference, and must neither require a dummy secret nor be
// rejected as an unreferenced one -- mirroring the worker scanner's
// form-field whitelist.
func collectPasswordRefs(tool string, path []string, node any, out map[string]string) {
	if formFieldMapPath(tool, path) {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if k == "password_ref" || k == "owner_password_ref" {
				if s, ok := val.(string); ok {
					out[s] = "x"
				}
			}
			collectPasswordRefs(tool, appendPath(path, k), val, out)
		}
	case []any:
		for _, elem := range v {
			collectPasswordRefs(tool, appendPath(path, "*"), elem, out)
		}
	}
}

// formFieldMapPath reports whether path (keys from root, "*" for array
// elements) is a form field map whose keys/values are literal user data.
func formFieldMapPath(tool string, path []string) bool {
	joined := strings.Join(path, ".")
	switch tool {
	case "form_fill":
		return joined == "values" || joined == "records.*"
	case "document_pipeline":
		return joined == "params.records.*" || joined == "overrides.field_overrides"
	}
	return false
}

func isArtifactRefKey(key string) bool {
	return strings.HasSuffix(key, "_artifact_id") || key == "artifact_id"
}
func isArtifactRefListKey(key string) bool {
	return strings.HasSuffix(key, "_artifact_ids") || key == "sources" || key == "inputs"
}
func isSourceKey(key string) bool {
	return key == "source" || isArtifactRefKey(key)
}

// resolveSources deep-copies args with strict JSON typing, replacing
// source-bearing string values with artifact_ids and collecting every
// referenced artifact_id for ACL checking. Context-aware rules:
//   - source / *_artifact_id values must be strings naming an artifact_id
//     (case-insensitive sha256: prefix normalized) or a resolved ingest;
//   - sources / inputs / *_artifact_ids must be arrays of such strings,
//     or (result maps like variant_artifact_ids) objects whose values
//     are such strings;
//   - quad_overrides keys are page indexes or artifact_ids (collected
//     for ACL, normalized);
//   - form field maps (form_fill values/records[], pipeline
//     params.records[]/overrides.field_overrides) are literal user
//     data: a field named "source" there is not an artifact ref;
//   - export_path must be a validated relative path, never a host path;
//   - only JSON-shaped values (nil/bool/string/finite number/[]any/
//     []string/map[string]any) are accepted anywhere in args.
func resolveSources(tool string, args map[string]any, resolved map[string]string) (map[string]any, []string, error) {
	if args == nil {
		args = map[string]any{}
	}
	r := &sourceResolver{tool: tool, resolved: resolved}
	out, err := r.node(nil, "", args, 0)
	if err != nil {
		return nil, nil, err
	}
	return out.(map[string]any), r.refs, nil
}

type sourceResolver struct {
	tool     string
	resolved map[string]string
	refs     []string
	seenRef  map[string]bool
}

func (r *sourceResolver) addRef(id string) {
	if r.seenRef == nil {
		r.seenRef = map[string]bool{}
	}
	if !r.seenRef[id] {
		r.seenRef[id] = true
		r.refs = append(r.refs, id)
	}
}

func normalizeArtifactIDValue(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) == 71 && strings.EqualFold(v[:7], "sha256:") {
		id := "sha256:" + strings.ToLower(v[7:])
		if _, err := hashOfArtifactID(id); err == nil {
			return id, true
		}
	}
	return "", false
}

func (r *sourceResolver) resolveString(key, v string) (string, error) {
	if id, ok := normalizeArtifactIDValue(v); ok {
		r.addRef(id)
		return id, nil
	}
	if id, ok := r.resolved[v]; ok {
		norm, ok := normalizeArtifactIDValue(id)
		if !ok {
			return "", fmt.Errorf("%w: resolved source for %q is not an artifact_id", ErrValidation, key)
		}
		r.addRef(norm)
		return norm, nil
	}
	return "", fmt.Errorf("%w: %s value is not an artifact_id and has no resolved ingest; host paths are never hashed", ErrValidation, key)
}

// isFormFieldMapPath reports whether path (keys from root, "*" for array
// elements) is a form field map whose keys/values are literal user data.
func (r *sourceResolver) isFormFieldMapPath(path []string) bool {
	return formFieldMapPath(r.tool, path)
}

func copyJSONValue(node any, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("%w: args nesting too deep", ErrValidation)
	}
	switch v := node.(type) {
	case nil, bool, string:
		return v, nil
	case json.Number:
		if _, err := v.Float64(); err != nil {
			return nil, fmt.Errorf("%w: invalid number in args", ErrValidation)
		}
		return v, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("%w: non-finite number in args", ErrValidation)
		}
		return v, nil
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: non-finite number in args", ErrValidation)
		}
		return v, nil
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return v, nil
	case map[string]any:
		if len(v) > 512 {
			return nil, fmt.Errorf("%w: args object too large", ErrValidation)
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			cv, err := copyJSONValue(val, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = cv
		}
		return out, nil
	case []any:
		if len(v) > 4096 {
			return nil, fmt.Errorf("%w: args array too large", ErrValidation)
		}
		out := make([]any, len(v))
		for i, elem := range v {
			cv, err := copyJSONValue(elem, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = cv
		}
		return out, nil
	case []string:
		out := make([]any, len(v))
		for i, s := range v {
			out[i] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported value type in args", ErrValidation)
	}
}

func (r *sourceResolver) node(path []string, key string, node any, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("%w: args nesting too deep", ErrValidation)
	}
	if r.isFormFieldMapPath(path) {
		return copyJSONValue(node, depth)
	}
	// quad_overrides: keys are page indexes or artifact_ids.
	if key == "quad_overrides" {
		m, ok := node.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: quad_overrides must be an object", ErrValidation)
		}
		if len(m) > 512 {
			return nil, fmt.Errorf("%w: quad_overrides too large", ErrValidation)
		}
		out := make(map[string]any, len(m))
		for k, val := range m {
			nk := k
			if id, ok := normalizeArtifactIDValue(k); ok {
				r.addRef(id)
				nk = id
			} else if !validPageIndexKey(k) {
				return nil, fmt.Errorf("%w: quad_overrides key is not a page index or artifact_id", ErrValidation)
			}
			// Keys that normalize to the same artifact_id (case /
			// whitespace variants of sha256:<hex>) are duplicates:
			// silently keeping one would make the canonical hash
			// depend on map iteration order.
			if _, dup := out[nk]; dup {
				return nil, fmt.Errorf("%w: quad_overrides has duplicate normalized key", ErrValidation)
			}
			rv, err := r.node(appendPath(path, nk), "", val, depth+1)
			if err != nil {
				return nil, err
			}
			out[nk] = rv
		}
		return out, nil
	}
	// Source-bearing keys are type-strict before generic handling.
	if isSourceKey(key) {
		s, ok := node.(string)
		if !ok {
			return nil, fmt.Errorf("%w: %s must be an artifact_id string", ErrValidation, key)
		}
		return r.resolveString(key, s)
	}
	if isArtifactRefListKey(key) {
		if m, ok := node.(map[string]any); ok {
			// Map-shaped refs (variant_artifact_ids,
			// sidecar_artifact_ids in results): values are
			// artifact_ids, keys are enum labels.
			if key == "sources" || key == "inputs" {
				return nil, fmt.Errorf("%w: %s must be an array of artifact_id strings", ErrValidation, key)
			}
			if len(m) > 256 {
				return nil, fmt.Errorf("%w: %s exceeds 256 entries", ErrValidation, key)
			}
			out := make(map[string]any, len(m))
			for k, val := range m {
				s, ok := val.(string)
				if !ok {
					return nil, fmt.Errorf("%w: %s values must be artifact_id strings", ErrValidation, key)
				}
				id, err := r.resolveString(key, s)
				if err != nil {
					return nil, err
				}
				out[k] = id
			}
			return out, nil
		}
		var elems []any
		switch v := node.(type) {
		case []any:
			elems = v
		case []string:
			elems = make([]any, len(v))
			for i, s := range v {
				elems[i] = s
			}
		default:
			return nil, fmt.Errorf("%w: %s must be an array of artifact_id strings", ErrValidation, key)
		}
		if len(elems) > 256 {
			return nil, fmt.Errorf("%w: %s exceeds 256 entries", ErrValidation, key)
		}
		out := make([]any, len(elems))
		for i, elem := range elems {
			s, ok := elem.(string)
			if !ok {
				return nil, fmt.Errorf("%w: %s entries must be artifact_id strings", ErrValidation, key)
			}
			id, err := r.resolveString(key, s)
			if err != nil {
				return nil, err
			}
			out[i] = id
		}
		return out, nil
	}
	if key == "export_path" {
		s, ok := node.(string)
		if !ok || worker.ValidateExportedRelPath(s) != nil {
			return nil, fmt.Errorf("%w: export_path must be a relative export path", ErrValidation)
		}
		return s, nil
	}
	switch v := node.(type) {
	case map[string]any:
		if len(v) > 512 {
			return nil, fmt.Errorf("%w: args object too large", ErrValidation)
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			rv, err := r.node(appendPath(path, k), k, val, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		return out, nil
	case []any:
		if len(v) > 4096 {
			return nil, fmt.Errorf("%w: args array too large", ErrValidation)
		}
		out := make([]any, len(v))
		for i, elem := range v {
			rv, err := r.node(appendPath(path, "*"), "", elem, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = rv
		}
		return out, nil
	default:
		return copyJSONValue(node, depth)
	}
}

func appendPath(path []string, elem string) []string {
	out := make([]string, len(path)+1)
	copy(out, path)
	out[len(path)] = elem
	return out
}

func validPageIndexKey(k string) bool {
	if k == "" || len(k) > 5 {
		return false
	}
	if len(k) > 1 && k[0] == '0' {
		return false
	}
	for _, c := range k {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func newJobID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "job_" + hex.EncodeToString(b[:]), nil
}

var reRecipe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Submit persists a queued job, then its idempotency pointer (plan v2
// section 4.3 on-submit ordering). Same (principal, tool, idempotency_key)
// + same canonical hash within the TTL returns the existing job even if
// wait_ms/_ack/set order differed; same key + different hash is
// ErrIdempotencyConflict. Expired pointers are replaced. Every artifact
// referenced by Args must be granted (unexpired) to the principal, and
// quota admission requires headroom before a fresh job is created.
// Idempotent replay is scoped to the submitting principal (the pointer
// key includes the principal hash) and returns that principal's own
// job without re-checking artifact ACL or quota: the caller already
// proved access at first submission, and a retry after source expiry
// must still learn the original outcome instead of duplicating work.
// A pre-allocated JobID belonging to another principal is ErrNotFound
// (no existence oracle).
func (s *Store) Submit(req SubmitRequest) (*SubmitResult, error) {
	ph, err := PrincipalHash(req.Principal)
	if err != nil {
		return nil, err
	}
	if !asyncTools[req.Tool] {
		return nil, fmt.Errorf("%w: tool does not create durable jobs", ErrValidation)
	}
	recipe := req.Recipe
	if req.Args != nil {
		if rawRecipe, present := req.Args["recipe"]; present {
			argRecipe, ok := rawRecipe.(string)
			if !ok {
				return nil, fmt.Errorf("%w: recipe must be a string", ErrValidation)
			}
			if recipe != "" && recipe != argRecipe {
				return nil, fmt.Errorf("%w: recipe disagrees with args recipe", ErrValidation)
			}
			recipe = argRecipe
		}
	}
	if req.Tool == "document_pipeline" && recipe == "" {
		return nil, fmt.Errorf("%w: document_pipeline requires recipe", ErrValidation)
	}
	if req.Tool != "document_pipeline" && recipe != "" {
		return nil, fmt.Errorf("%w: recipe only valid for document_pipeline", ErrValidation)
	}
	if recipe != "" && !reRecipe.MatchString(recipe) {
		return nil, fmt.Errorf("%w: invalid recipe", ErrValidation)
	}
	if recipe != "" && !validRecipes[recipe] {
		return nil, fmt.Errorf("%w: unknown recipe", ErrValidation)
	}
	// Args-carried idempotency_key must agree with the request field;
	// when the field is empty the args value is adopted (canonical
	// hashing strips it either way).
	if req.Args != nil {
		if rawKey, present := req.Args["idempotency_key"]; present {
			argKey, ok := rawKey.(string)
			if !ok {
				return nil, fmt.Errorf("%w: idempotency_key must be a string", ErrValidation)
			}
			if req.IdempotencyKey != "" && req.IdempotencyKey != argKey {
				return nil, fmt.Errorf("%w: idempotency_key disagrees with args", ErrValidation)
			}
			req.IdempotencyKey = argKey
		}
	}
	if req.IdempotencyKey != "" && !reIdempotency.MatchString(req.IdempotencyKey) {
		return nil, fmt.Errorf("%w: invalid idempotency_key", ErrValidation)
	}
	if req.JobID != "" && !reJobID.MatchString(req.JobID) {
		return nil, fmt.Errorf("%w: invalid job_id", ErrValidation)
	}
	if req.Total < 0 || req.Total > 10000000 {
		return nil, fmt.Errorf("%w: total out of range", ErrValidation)
	}
	stage := req.Stage
	if stage == "" {
		stage = "queued"
	}
	if err := validateStage(stage); err != nil {
		return nil, err
	}
	if err := validateExecutedOn(req.ExecutedOn); err != nil {
		return nil, err
	}
	hash, refs, err := canonicalArgsHashAndRefs(req.Tool, req.Args, req.ResolvedSources)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	now := s.now()

	// resume_from_job references another job: owner-only (resuming is a
	// mutation, instance visibility does not widen it).
	if req.Args != nil {
		if rawResume, present := req.Args["resume_from_job"]; present {
			resumeID, ok := rawResume.(string)
			if !ok || !reJobID.MatchString(resumeID) {
				return nil, fmt.Errorf("%w: resume_from_job must be a job_id", ErrValidation)
			}
			if prior, ok := s.jobs[resumeID]; !ok || prior.PrincipalHash != ph {
				return nil, ErrNotFound
			}
		}
	}

	var prevIdemVersion uint64
	if req.IdempotencyKey != "" {
		if rec, ok := s.idempotency[idemKey(ph, req.Tool, req.IdempotencyKey)]; ok {
			prevIdemVersion = rec.EnvelopeVersion
			exp, perr := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
			if perr == nil && exp.After(now) {
				if rec.CanonicalArgsHash != hash {
					return nil, ErrIdempotencyConflict
				}
				if req.JobID != "" && req.JobID != rec.JobID {
					return nil, ErrIdempotencyConflict
				}
				job, ok := s.jobs[rec.JobID]
				if ok && job.PrincipalHash != ph {
					return nil, ErrNotFound
				}
				if ok {
					return &SubmitResult{Job: job.clone(), Replayed: true}, nil
				}
				// Dangling pointer (job reaped): fall through and
				// create a fresh job; the pointer is overwritten
				// with version+1 below.
			}
			// Expired: left in place until the fresh pointer overwrites
			// it, so a failed fresh submit loses nothing.
		} else {
			// No pointer: a previous Submit may have written the job
			// record and then failed writing the pointer (or crashed
			// at that boundary in this process). Within the
			// idempotency TTL, a matching queued/working/completed
			// job is the original submission: replay it and repair
			// the pointer instead of creating a duplicate. A
			// failed/cancelled job (e.g. worker_restarted recovery
			// after a crash before the pointer) is not replayed: a
			// retry creates a fresh job.
			var found *Job
			for _, j := range s.sortedJobs() {
				if j.PrincipalHash != ph || j.Tool != req.Tool ||
					j.IdempotencyKey != req.IdempotencyKey {
					continue
				}
				created, perr := time.Parse(time.RFC3339Nano, j.CreatedAt)
				if perr != nil || now.Sub(created) > s.cfg.IdempotencyTTL {
					continue
				}
				if j.State == StateFailed || j.State == StateCancelled {
					continue
				}
				found = j // sorted by job id; last match wins deterministically
			}
			if found != nil {
				if found.CanonicalArgsHash != hash {
					return nil, ErrIdempotencyConflict
				}
				if req.JobID != "" && req.JobID != found.JobID {
					return nil, ErrIdempotencyConflict
				}
				rec := &IdempotencyRecord{
					PrincipalHash: ph, Tool: req.Tool, IdempotencyKey: req.IdempotencyKey,
					CanonicalArgsHash: hash, JobID: found.JobID,
					CreatedAt: formatTS(now), ExpiresAt: formatTS(now.Add(s.cfg.IdempotencyTTL)),
					EnvelopeVersion: 1,
				}
				if err := s.writeRecordRel(idempotencyRel(ph, req.Tool, req.IdempotencyKey), "idempotency", 1, rec); err != nil {
					if errors.Is(err, ErrAmbiguous) {
						return nil, err
					}
					// Pointer repair is best-effort; the replay
					// itself is the idempotency guarantee.
				} else {
					s.idempotency[idemKey(ph, req.Tool, req.IdempotencyKey)] = rec
				}
				return &SubmitResult{Job: found.clone(), Replayed: true}, nil
			}
		}
	}

	// ACL: every referenced artifact must be the principal's, unexpired.
	for _, ref := range refs {
		refHash, _ := hashOfArtifactID(ref)
		if !s.hasAccessLocked(ph, refHash) {
			return nil, ErrNotFound
		}
	}
	// Quota admission before job submission: a store/principal with no
	// headroom at all accepts no new work (its outputs could not be
	// stored). Idempotent replays above are exempt; exactly-full is
	// refused with ErrQuota, one byte of headroom admits.
	need := req.ReserveBytes
	if need < 1 {
		need = 1
	}
	if err := s.admitWithReservationLocked(ph, need, need, req.Reservation); err != nil {
		return nil, err
	}

	jobID := req.JobID
	if jobID == "" {
		if jobID, err = newJobID(); err != nil {
			return nil, err
		}
	}
	if existing, exists := s.jobs[jobID]; exists {
		// No oracle: a pre-allocated job_id belonging to another
		// principal (principal visibility) is indistinguishable from
		// a free id that then fails ACL/quota checks downstream --
		// it is reported as ErrNotFound, never ErrExists.
		if s.cfg.Visibility == VisibilityPrincipal && existing.PrincipalHash != ph {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("%w: job already exists", ErrExists)
	}
	var executedOn *ExecutedOn
	if req.ExecutedOn != nil {
		e := *req.ExecutedOn
		executedOn = &e
	}
	job := &Job{
		JobID: jobID, State: StateQueued, Version: 1, Tool: req.Tool,
		Recipe: recipe, PrincipalHash: ph,
		CreatedAt: formatTS(now), UpdatedAt: formatTS(now),
		Done: 0, Total: req.Total, Stage: stage,
		IdempotencyKey: req.IdempotencyKey, CanonicalArgsHash: hash,
		ExecutedOn: executedOn,
	}
	// Step 1: job record. Step 2: idempotency pointer. A crash (fault
	// hook) between them leaves a queued job with no pointer; startup
	// recovery fails it as worker_restarted and a retry creates a new
	// job. A plain write error at step 2 rolls the job back so the
	// caller is never told "failed" while a live job exists.
	if err := s.writeRecordRel(jobRel(jobID), "job", job.Version, job); err != nil {
		return nil, err
	}
	s.jobs[jobID] = job
	if err := s.fault(StepSubmitJobWritten); err != nil {
		return nil, err
	}
	if req.IdempotencyKey != "" {
		rec := &IdempotencyRecord{
			PrincipalHash: ph, Tool: req.Tool, IdempotencyKey: req.IdempotencyKey,
			CanonicalArgsHash: hash, JobID: jobID,
			CreatedAt: formatTS(now), ExpiresAt: formatTS(now.Add(s.cfg.IdempotencyTTL)),
			// Version never regresses when an expired/dangling
			// pointer is overwritten.
			EnvelopeVersion: prevIdemVersion + 1,
		}
		if err := s.writeRecordRel(idempotencyRel(ph, req.Tool, req.IdempotencyKey), "idempotency", rec.EnvelopeVersion, rec); err != nil {
			if errors.Is(err, ErrAmbiguous) {
				// Pointer may be visible on disk; no rollback.
				return nil, err
			}
			if rerr := s.fsys.removeRel(jobRel(jobID)); rerr == nil {
				delete(s.jobs, jobID)
			}
			// If the rollback remove failed, the queued job remains
			// and a retry replays it via the no-pointer fallback
			// above instead of duplicating it. An ambiguous rollback
			// poisons the store and surfaces over the pointer error.
			if perr := s.fsys.poisoned(); perr != nil {
				return nil, perr
			}
			return nil, err
		}
		s.idempotency[idemKey(ph, req.Tool, req.IdempotencyKey)] = rec
		if err := s.fault(StepSubmitIdempotencyWritten); err != nil {
			return nil, err
		}
	}
	res := &SubmitResult{Job: job.clone()}
	if req.Reservation != nil && req.Reservation.store == s && req.Reservation.ph == ph {
		res.Reservation = req.Reservation
	} else if req.ReserveBytes > 0 {
		s.reservedDocstore += req.ReserveBytes
		s.reservedPrincipal[ph] += req.ReserveBytes
		res.Reservation = &QuotaReservation{store: s, ph: ph, bytes: req.ReserveBytes}
	}
	return res, nil
}

// HasIdempotency reports whether an unexpired idempotency record
// exists for (principal, tool, key), so handlers can distinguish a
// replay (whose export destination legitimately exists already) from
// a fresh submission during preflight.
func (s *Store) HasIdempotency(principal, tool, key string) bool {
	if key == "" {
		return false
	}
	ph, err := PrincipalHash(principal)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.idempotency[idemKey(ph, tool, key)]
	if !ok {
		return false
	}
	exp, err := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
	return err == nil && exp.After(s.now())
}

// PeekIdempotency resolves an idempotency key against canonical args
// WITHOUT creating anything: it returns the existing job when this
// submission is a replay, ErrIdempotencyConflict when the key was
// used with different args, and (nil, nil) when the submission is
// fresh (no/expired/dangling pointer, or only a failed/cancelled
// no-pointer job). Handlers call it before ingest, secret resolution
// and queue/quota reservation so replays and conflicts have no side
// effects (M2 round 3). Submit remains authoritative under races;
// callers that need replay-vs-fresh atomicity serialize per key.
func (s *Store) PeekIdempotency(principal, tool, key string, args map[string]any, resolved map[string]string) (*Job, error) {
	if key == "" {
		return nil, nil
	}
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	if !reIdempotency.MatchString(key) {
		return nil, fmt.Errorf("%w: invalid idempotency_key", ErrValidation)
	}
	hash, _, err := canonicalArgsHashAndRefs(tool, args, resolved)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	now := s.now()
	if rec, ok := s.idempotency[idemKey(ph, tool, key)]; ok {
		exp, perr := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
		if perr == nil && exp.After(now) {
			if rec.CanonicalArgsHash != hash {
				return nil, ErrIdempotencyConflict
			}
			job, ok := s.jobs[rec.JobID]
			if !ok {
				return nil, nil // dangling: fresh, Submit overwrites
			}
			if job.PrincipalHash != ph {
				return nil, ErrNotFound
			}
			return job.clone(), nil
		}
		return nil, nil // expired: fresh
	}
	// No pointer: mirror Submit's crash-window fallback.
	var found *Job
	for _, j := range s.sortedJobs() {
		if j.PrincipalHash != ph || j.Tool != tool || j.IdempotencyKey != key {
			continue
		}
		created, perr := time.Parse(time.RFC3339Nano, j.CreatedAt)
		if perr != nil || now.Sub(created) > s.cfg.IdempotencyTTL {
			continue
		}
		if j.State == StateFailed || j.State == StateCancelled {
			continue
		}
		found = j
	}
	if found == nil {
		return nil, nil
	}
	if found.CanonicalArgsHash != hash {
		return nil, ErrIdempotencyConflict
	}
	return found.clone(), nil
}

// GetJob returns a job visible to the principal. Another principal's job
// is ErrNotFound (no oracle), except under visibility=instance.
func (s *Store) GetJob(principal, jobID string) (*Job, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	job, ok := s.jobs[jobID]
	if !ok || (s.cfg.Visibility == VisibilityPrincipal && job.PrincipalHash != ph) {
		return nil, ErrNotFound
	}
	return job.clone(), nil
}

// ListJobs returns the principal's jobs, newest first, optionally filtered
// by state ("" = all). limit == 0 means no caller limit (the hard cap
// of 10000 still applies); a negative limit is an error and a limit
// above the cap is clamped to it.
func (s *Store) ListJobs(principal, state string, limit int) ([]*Job, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	if state != "" && state != StateQueued && state != StateWorking &&
		state != StateCompleted && state != StateFailed && state != StateCancelled {
		return nil, fmt.Errorf("%w: unknown state", ErrValidation)
	}
	if limit < 0 {
		return nil, fmt.Errorf("%w: negative limit", ErrValidation)
	}
	if limit > 10000 {
		limit = 10000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	var out []*Job
	for _, j := range s.jobs {
		if s.cfg.Visibility == VisibilityPrincipal && j.PrincipalHash != ph {
			continue
		}
		if state != "" && j.State != state {
			continue
		}
		out = append(out, j.clone())
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].CreatedAt != out[k].CreatedAt {
			return out[i].CreatedAt > out[k].CreatedAt
		}
		return out[i].JobID > out[k].JobID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []*Job{}
	}
	return out, nil
}

func (s *Store) jobForUpdateLocked(jobID string) (*Job, error) {
	job, ok := s.jobs[jobID]
	if !ok {
		return nil, ErrNotFound
	}
	if s.committingJobs[jobID] {
		return nil, fmt.Errorf("%w: job is being committed", ErrInvalidTransition)
	}
	if job.Terminal() {
		return nil, fmt.Errorf("%w: job is %s", ErrTerminal, job.State)
	}
	return job, nil
}

// persistJobLocked bumps version, stamps updated_at, validates and writes.
// The in-memory copy is only swapped in after the durable write succeeds,
// so a failed write never diverges memory from disk.
func (s *Store) persistJobLocked(next *Job) error {
	next.Version++
	next.UpdatedAt = formatTS(s.now())
	if err := s.writeRecordRel(jobRel(next.JobID), "job", next.Version, next); err != nil {
		return err
	}
	s.jobs[next.JobID] = next
	return nil
}

// wipeScratchLocked removes jobs/<job_id> and reports failure instead of
// silently leaving sensitive worker scratch behind.
func (s *Store) wipeScratchLocked(jobID string) error {
	return s.fsys.removeAllRel(jobScratchRel(jobID))
}

func (s *Store) clearProgressLocked(jobID string) {
	delete(s.lastProgressFlush, jobID)
	delete(s.lastProgressWrite, jobID)
	delete(s.progressDirty, jobID)
}

// MarkWorking transitions queued -> working (worker accepted frame).
func (s *Store) MarkWorking(jobID string) (*Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	job, err := s.jobForUpdateLocked(jobID)
	if err != nil {
		return nil, err
	}
	if job.State != StateQueued {
		return nil, fmt.Errorf("%w: %s -> working", ErrInvalidTransition, job.State)
	}
	next := job.clone()
	next.State = StateWorking
	next.StartedAt = formatTS(s.now())
	if next.Stage == "queued" {
		next.Stage = "working"
	}
	if err := s.persistJobLocked(next); err != nil {
		return nil, err
	}
	// The working record was just written; coalesce progress flushes
	// from here so an immediate Progress does not rewrite the record.
	s.lastProgressFlush[jobID] = s.now()
	return next.clone(), nil
}

// Progress updates done/total/stage in memory immediately and coalesces
// disk flushes to Config.ProgressFlushInterval (<=1 Hz; see Config).
// Terminal transitions always flush synchronously (they clone the latest
// in-memory progress). Progress on a queued job is invalid; progress
// never moves done backwards or past total. An unchanged progress report
// is a no-op (no write, no version bump).
func (s *Store) Progress(jobID string, done, total int64, stage string) (*Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	job, err := s.jobForUpdateLocked(jobID)
	if err != nil {
		return nil, err
	}
	if job.State != StateWorking {
		return nil, fmt.Errorf("%w: progress on %s job", ErrInvalidTransition, job.State)
	}
	if done < job.Done || total < 0 || total > 10000000 || done > total ||
		(job.Total > 0 && total > 0 && total < job.Total) {
		return nil, fmt.Errorf("%w: invalid progress", ErrValidation)
	}
	if stage != "" {
		if err := validateStage(stage); err != nil {
			return nil, err
		}
	}
	next := job.clone()
	next.Done, next.Total = done, total
	if stage != "" {
		next.Stage = stage
	}
	if next.Done == job.Done && next.Total == job.Total && next.Stage == job.Stage {
		return job.clone(), nil
	}
	now := s.now()
	if s.cfg.ProgressFlushInterval < 0 ||
		now.Sub(s.lastProgressFlush[jobID]) >= s.cfg.ProgressFlushInterval {
		if err := s.persistJobLocked(next); err != nil {
			return nil, err
		}
		s.lastProgressFlush[jobID] = now
		s.lastProgressWrite[jobID] = now
		delete(s.progressDirty, jobID)
	} else {
		// Coalesced: memory only, version unchanged until flush.
		next.Version = job.Version
		next.UpdatedAt = job.UpdatedAt
		s.jobs[jobID] = next
		s.progressDirty[jobID] = true
	}
	return next.clone(), nil
}

// FlushProgress forces a coalesced progress update to disk. Working jobs
// only; flushing a queued/terminal job is an invalid transition.
// Flushing with nothing coalesced is a no-op (no version churn).
// Explicit flushes are still capped at the <=1 Hz progress-write rate:
// if the last actual progress write (auto-flush or FlushProgress) was
// less than ProgressFlushInterval ago, FlushProgress returns
// ErrInvalidTransition and the update stays coalesced for a later
// flush/terminal transition -- a Progress+FlushProgress loop cannot
// turn into unbounded disk writes. The first explicit flush after
// MarkWorking is always allowed (no progress write has happened yet).
func (s *Store) FlushProgress(jobID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	job, err := s.jobForUpdateLocked(jobID)
	if err != nil {
		return err
	}
	if job.State != StateWorking {
		return fmt.Errorf("%w: flush progress on %s job", ErrInvalidTransition, job.State)
	}
	if !s.progressDirty[jobID] {
		return nil
	}
	now := s.now()
	if s.cfg.ProgressFlushInterval > 0 {
		if last, ok := s.lastProgressWrite[jobID]; ok &&
			now.Sub(last) < s.cfg.ProgressFlushInterval {
			return fmt.Errorf("%w: progress flush rate cap; retry after the flush interval", ErrInvalidTransition)
		}
	}
	if err := s.persistJobLocked(job.clone()); err != nil {
		return err
	}
	s.lastProgressFlush[jobID] = now
	s.lastProgressWrite[jobID] = now
	delete(s.progressDirty, jobID)
	return nil
}

// Cancel transitions queued|working -> cancelled and wipes scratch.
// Cancelling a terminal job returns the existing job with
// alreadyTerminal=true and no error (plan v2 section 4.3); the record is
// never mutated. A scratch-wipe failure is reported with the cancelled
// job (the terminal record is durable; scratch remains for reap/startup).
// Cancel is owner-only under every visibility mode: VisibilityInstance
// widens reads (GetJob/ListJobs/Info/OpenBlob/List/ReadManifest) to any
// principal, never mutations. Another principal's job is ErrNotFound.
func (s *Store) Cancel(principal, jobID, reason string) (job *Job, alreadyTerminal bool, err error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, false, err
	}
	if len([]rune(reason)) > 256 || strings.ContainsAny(reason, "\x00\r\n") ||
		s.hostPathLike(reason) {
		return nil, false, fmt.Errorf("%w: reason invalid or embeds a host path", ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, false, err
	}
	existing, ok := s.jobs[jobID]
	if !ok || existing.PrincipalHash != ph {
		return nil, false, ErrNotFound
	}
	if s.committingJobs[jobID] {
		return nil, false, fmt.Errorf("%w: job is being committed", ErrInvalidTransition)
	}
	if existing.Terminal() {
		return existing.clone(), true, nil
	}
	next := existing.clone()
	next.State = StateCancelled
	next.CompletedAt = formatTS(s.now())
	next.Stage = "cancelled"
	next.Reason = reason
	if err := s.persistJobLocked(next); err != nil {
		return nil, false, err
	}
	s.clearProgressLocked(jobID)
	if err := s.wipeScratchLocked(jobID); err != nil {
		return next.clone(), false, fmt.Errorf("docstore: job cancelled but scratch wipe failed: %w", err)
	}
	return next.clone(), false, nil
}

// validateOutputsLocked checks job output refs cross-record: role enum,
// label, duplicate (artifact,role), ACL/expiry, and byte-size/media
// agreement with the grant or produced-blob expectation.
func (s *Store) validateOutputsLocked(ph string, outputs []OutputRef, expect map[string]manifestExpect) error {
	if len(outputs) > 256 {
		return fmt.Errorf("%w: outputs exceed 256", ErrValidation)
	}
	seen := map[string]bool{}
	for _, o := range outputs {
		hash, err := hashOfArtifactID(o.ArtifactID)
		if err != nil || !validOutputRoles[o.Role] || o.Bytes < 0 ||
			validateMediaType(o.MediaType) != nil || validateLabel(o.Label) != nil {
			return fmt.Errorf("%w: output ref invalid", ErrValidation)
		}
		key := o.ArtifactID + "\x00" + o.Role
		if seen[key] {
			return fmt.Errorf("%w: duplicate output ref", ErrValidation)
		}
		seen[key] = true
		if exp, ok := expect[hash]; ok {
			if o.Bytes != exp.bytes || o.MediaType != exp.mediaType {
				return fmt.Errorf("%w: output size/media mismatch", ErrValidation)
			}
			continue
		}
		g, err := s.grantForLocked(ph, hash)
		if err != nil {
			return err
		}
		if o.Bytes != g.Bytes || o.MediaType != g.MediaType {
			return fmt.Errorf("%w: output size/media mismatch", ErrValidation)
		}
	}
	return nil
}

func (s *Store) validateStructuredError(serr *worker.StructuredError) error {
	if serr == nil {
		return fmt.Errorf("%w: structured error is required", ErrValidation)
	}
	if err := serr.Validate(); err != nil {
		return fmt.Errorf("%w: structured error invalid", ErrValidation)
	}
	if s.hostPathLike(serr.Error) || s.hostPathLike(serr.Hint) || s.hostPathLike(serr.NextAction) {
		return fmt.Errorf("%w: structured error embeds a host path", ErrValidation)
	}
	for _, need := range serr.NeedsInput {
		if s.hostPathLike(need) {
			return fmt.Errorf("%w: structured error embeds a host path", ErrValidation)
		}
	}
	return nil
}

// Fail transitions queued|working -> failed with a structured error and
// optional partial outputs (each ACL/size/media validated).
func (s *Store) Fail(jobID string, serr *worker.StructuredError, partial bool, outputs []OutputRef) (*Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	job, err := s.jobForUpdateLocked(jobID)
	if err != nil {
		return nil, err
	}
	if err := s.validateStructuredError(serr); err != nil {
		return nil, err
	}
	if err := s.validateOutputsLocked(job.PrincipalHash, outputs, nil); err != nil {
		return nil, err
	}
	next := job.clone()
	if err := s.applyFailLocked(next, serr, partial, outputs); err != nil {
		// applyFailLocked returns the persisted job alongside a wipe
		// error; distinguish by state.
		if next.State == StateFailed && s.jobs[jobID] != nil && s.jobs[jobID].State == StateFailed {
			return s.jobs[jobID].clone(), err
		}
		return nil, err
	}
	return next.clone(), nil
}

func (s *Store) failJobLocked(job *Job, serr *worker.StructuredError, partial bool) error {
	next := job.clone()
	return s.applyFailLocked(next, serr, partial, nil)
}

func (s *Store) applyFailLocked(next *Job, serr *worker.StructuredError, partial bool, outputs []OutputRef) error {
	next.State = StateFailed
	next.CompletedAt = formatTS(s.now())
	next.Stage = "failed"
	next.Partial = partial
	if outputs != nil {
		next.Outputs = append([]OutputRef(nil), outputs...)
	} else {
		next.Outputs = nil
	}
	next.Error = cloneStructuredError(serr)
	next.Result, next.ResultArtifactID = nil, ""
	next.NeedsReview, next.ReviewCount, next.ReviewItems = false, 0, nil
	next.OutputArtifactID, next.ManifestArtifactID = "", ""
	if err := s.persistJobLocked(next); err != nil {
		return err
	}
	s.clearProgressLocked(next.JobID)
	if err := s.wipeScratchLocked(next.JobID); err != nil {
		return fmt.Errorf("docstore: job failed but scratch wipe failed: %w", err)
	}
	return nil
}

// ProducedBlob is one verified output file to promote during completion.
// Data is hashed by the store; the artifact_id is derived, never trusted
// from the caller. ExpectedID, if set, must match the derived id.
type ProducedBlob struct {
	Data       []byte
	MediaType  string
	Role       string
	Label      string
	Retention  string // default derivative
	Pinned     bool
	Lineage    []string
	PageCount  *int64
	WidthPx    *int64
	HeightPx   *int64
	ExpectedID string
	// PreviewBinding optionally attaches to an ephemeral_sensitive grant.
	PreviewBinding *worker.StoredPreviewBinding
}

// CompleteRequest carries the 5-step completion commit inputs.
type CompleteRequest struct {
	// Blobs are promoted (step 1) and granted to the job principal
	// (step 2). Outputs in the job record are derived from Blobs unless
	// Outputs is set explicitly (then every referenced artifact must
	// already be granted to the principal or be among Blobs, with
	// matching size/media).
	Blobs   []ProducedBlob
	Outputs []OutputRef
	// Manifest, if set, is written immutably at step 3. Its JobID/Tool/
	// Recipe must match the job; outputs are filled from Blobs if empty,
	// otherwise must equal the job output set; inputs must be granted
	// to the job principal.
	Manifest *Manifest
	// Export, if set, runs at step 4 WITHOUT the store mutex held. It
	// may call back into the Store for unrelated work; mutations of
	// this job or any artifact the commit references are refused with
	// ErrInvalidTransition while committing, and Close/Backup refuse
	// (they do not wait) while an export is in flight, so a callback
	// that calls them gets an error rather than deadlocking. The
	// callback must return: there is no context cancellation, and a
	// callback that blocks forever strands the job in working state
	// with its artifacts guarded. A panic is contained and treated as
	// an export failure. An export
	// error aborts completion: the job transitions to failed with
	// ExportError if set (validated, host-path-free), otherwise a generic
	// failed/output_exists that never embeds the raw export error text.
	// Blobs/grants/manifest from steps 1-3 remain (grant-scoped,
	// reapable), but the job never reports completed.
	Export      func() error
	ExportError *worker.StructuredError
	// Reservation is the job's own quota reservation; it is swapped for
	// persisted usage under the store mutex right before admission so it
	// never double-counts against the job's outputs (M1).
	Reservation *QuotaReservation

	// Result XOR ResultArtifactID, exactly as the schema requires.
	// Inline Result is inner-validated as the tool's CompletedOutput by
	// the envelope gate and capped at 256 KiB canonical JSON there; its
	// job_id/state/recipe and every *_artifact_id reference are
	// cross-checked against this job and the principal's grants.
	Result           json.RawMessage
	ResultArtifactID string

	OutputArtifactID   string
	ManifestArtifactID string
	Partial            bool
	NeedsReview        bool
	ReviewItems        []ReviewItem
	Done               int64 // 0 = keep current (set to Total if Total>0 and !Partial)
	Total              int64 // 0 = keep current
	Stage              string

	// Precomputed by Complete before taking s.mu (mutex hash,
	// round 4): blob ids, existing-blob content verification, and
	// the exact manifest encoded size. Hashing/marshalling up to
	// MaxJobOutputBytes under the store mutex stalled every other
	// store operation behind one job's commit.
	precomputedIDs   []string
	preverifiedBlobs map[string]fs.FileInfo
	manifestBytes    int64
}

type preparedBlob struct {
	blob        ProducedBlob
	id          string
	hash        string
	opts        putOptions
	preverified fs.FileInfo
}

// Complete runs the exact 5-step commit (plan v2 section 4.3):
//  1. promote verified blobs into artifacts/sha256/<ab>/<hash> (0400)
//  2. write state/artifacts + state/grants records (refcount updated)
//  3. write immutable artifacts/manifests/<job_id>.json (0400)
//  4. optional export, mutex released (failure aborts to failed)
//  5. commit point: write job completed (version++, fsync+rename+dir fsync)
//  6. wipe jobs/<job_id>/ scratch (failure reported with the job)
//
// All validation (blobs, outputs, review items, result refs, manifest
// cross-record, export error) and quota admission run before step 1, so
// a validation/quota failure promotes nothing. A crash before step 5
// leaves the job working; startup recovery fails it as worker_restarted
// and steps 1-3 artifacts remain grant-scoped and reapable, never
// half-completed. Retrying Complete with the same request after a
// step 1-3 failure is idempotent.
func (s *Store) Complete(jobID string, req CompleteRequest) (*Job, error) {
	// Hash blobs and size the manifest before the mutex.
	req.precomputedIDs = make([]string, len(req.Blobs))
	req.preverifiedBlobs = map[string]fs.FileInfo{}
	for i, b := range req.Blobs {
		id := ArtifactIDFor(b.Data)
		req.precomputedIDs[i] = id
		if hash, err := hashOfArtifactID(id); err == nil {
			if sum, fi, herr := s.hashBlobRelIdentity(blobRel(hash), int64(len(b.Data))); herr == nil && sum == hash {
				req.preverifiedBlobs[hash] = fi
			}
		}
	}
	req.manifestBytes = ManifestEncodedSize(req.Manifest)
	s.mu.Lock()
	job, next, prepped, outputs, manifest, err := s.prepareCompleteLocked(jobID, req)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	ph := job.PrincipalHash

	// Quota admission before step 1 (overflow-safe sums).
	var newDocstore, newPrincipal int64
	for _, p := range prepped {
		if _, exists := s.artifacts[p.hash]; !exists {
			if _, orphan := s.orphanBlobs[p.hash]; !orphan {
				newDocstore = satAdd(newDocstore, int64(len(p.blob.Data)))
			}
		}
		if !s.hasGrantLocked(ph, p.hash) {
			newPrincipal = satAdd(newPrincipal, int64(len(p.blob.Data)))
		}
	}
	// The immutable manifest is docstore disk too: admit its encoded
	// size (unless an identical manifest already exists) so spill +
	// manifest cannot push a job past quota uncounted (M1 round 2).
	if manifest != nil {
		if _, err := s.fsys.Root.Lstat(manifestRel(manifest.JobID)); err != nil {
			// Exact size, precomputed off-mutex; fall back to
			// computing it here if prepare filled manifest
			// fields the estimate could not see.
			size := req.manifestBytes
			if exact := ManifestEncodedSize(manifest); exact > size {
				size = exact
			}
			newDocstore = satAdd(newDocstore, size)
		}
	}
	if err := s.admitWithReservationLocked(ph, newDocstore, newPrincipal, req.Reservation); err != nil {
		s.mu.Unlock()
		return nil, err
	}

	// Step 1: promote blobs (immutable, content-verified, idempotent).
	for _, p := range prepped {
		if _, err := s.promoteBlobLockedPreverified(p.hash, p.blob.Data, p.preverified); err != nil {
			for _, q := range prepped {
				s.registerOrphanLocked(q.hash)
			}
			s.mu.Unlock()
			return nil, err
		}
	}
	if err := s.fault(StepCommitBlobsPromoted); err != nil {
		for _, q := range prepped {
			s.registerOrphanLocked(q.hash)
		}
		s.mu.Unlock()
		return nil, err
	}

	// Step 2: artifact + grant records (clone-validate-write-swap each).
	for _, p := range prepped {
		if err := s.upsertArtifactGrantLocked(ph, p.hash, p.id, p.opts); err != nil {
			for _, q := range prepped {
				s.registerOrphanLocked(q.hash)
			}
			s.mu.Unlock()
			return nil, err
		}
	}
	if err := s.fault(StepCommitRecordsWritten); err != nil {
		s.mu.Unlock()
		return nil, err
	}

	// Step 3: immutable manifest.
	if manifest != nil {
		if err := s.writeManifestLocked(manifest); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	}
	// Blobs, grants and manifest are persisted; the reservation has
	// been swapped for real usage and is released now. Earlier
	// failures keep it intact for an idempotent Complete retry.
	if r := req.Reservation; r != nil && r.store == s && r.ph == ph {
		r.releaseLocked()
	}
	if err := s.fault(StepCommitManifestWritten); err != nil {
		s.mu.Unlock()
		return nil, err
	}

	// Step 4: export without the mutex. Guard this job and every
	// artifact the commit references (produced, outputs, lineage,
	// manifest/result/review/binding refs) against concurrent mutation
	// while unlocked; the guard is refcounted by job.
	commitRefs := collectCommitRefHashes(req, prepped, outputs, manifest)
	if req.Export != nil {
		s.guardCommitLocked(jobID, ph, commitRefs)
		s.exportsInFlight++
		s.mu.Unlock()
		exportErr := runExport(req.Export)
		s.mu.Lock()
		s.exportsInFlight--
		// Keep the guard (and its expiry pin) through
		// revalidation: grants valid at export start must not
		// fail the commit solely because a TTL passed during
		// export (commit expiry pin, round 5).
		if s.closed {
			s.unguardCommitLocked(jobID, commitRefs)
			s.mu.Unlock()
			return nil, ErrClosed
		}
		if err := s.fsys.poisoned(); err != nil {
			// Another operation hit an ambiguous durability failure
			// during the export; do not commit on a poisoned store.
			s.unguardCommitLocked(jobID, commitRefs)
			s.mu.Unlock()
			return nil, err
		}
		current, ok := s.jobs[jobID]
		if !ok || current.Terminal() {
			s.unguardCommitLocked(jobID, commitRefs)
			s.mu.Unlock()
			if ok {
				return current.clone(), fmt.Errorf("%w: job became terminal during export", ErrTerminal)
			}
			return nil, ErrNotFound
		}
		// Re-validate every referenced grant still exists (deletes were
		// blocked by the guard; expiry is pinned by it).
		if exportErr == nil {
			if err := s.revalidateCommitRefsLocked(ph, current, req, outputs, manifest); err != nil {
				exportErr = err
			}
		}
		s.unguardCommitLocked(jobID, commitRefs)
		if exportErr != nil {
			serr := req.ExportError
			if serr == nil {
				serr = &worker.StructuredError{
					ErrorCode: "output_exists",
					Error:     "export failed",
				}
			}
			failed := current.clone()
			if ferr := s.applyFailLocked(failed, serr, req.Partial, outputs); ferr != nil {
				if s.jobs[jobID] != nil && s.jobs[jobID].State == StateFailed {
					jobCopy := s.jobs[jobID].clone()
					s.mu.Unlock()
					return jobCopy, fmt.Errorf("docstore: export failed, job marked failed: %w", ferr)
				}
				s.mu.Unlock()
				return nil, ferr
			}
			failedCopy := failed.clone()
			s.mu.Unlock()
			return failedCopy, fmt.Errorf("docstore: export failed, job marked failed")
		}
		// Carry latest progress fields into the commit record.
		next.Done, next.Total = current.Done, current.Total
		if req.Total > 0 {
			next.Total = req.Total
		}
		if req.Done > 0 {
			next.Done = req.Done
		} else if !req.Partial && next.Total > 0 {
			next.Done = next.Total
		}
		next.Version = current.Version
	}
	if err := s.fault(StepCommitExported); err != nil {
		s.mu.Unlock()
		return nil, err
	}

	// Step 5: commit point.
	if err := s.persistJobLocked(next); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.clearProgressLocked(jobID)
	if err := s.fault(StepCommitJobCompleted); err != nil {
		s.mu.Unlock()
		return nil, err
	}

	// Step 6: wipe scratch; failure is reported with the completed job.
	if err := s.wipeScratchLocked(jobID); err != nil {
		done := next.clone()
		s.mu.Unlock()
		return done, fmt.Errorf("docstore: job completed but scratch wipe failed: %w", err)
	}
	done := next.clone()
	s.mu.Unlock()
	return done, nil
}

// runExport runs the export callback, converting a panic into an export
// failure (panic value never leaks into errors/records) so the commit
// guard is always released and the job is marked failed instead of the
// store being stranded mid-commit.
func runExport(fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("docstore: export callback panicked")
		}
	}()
	return fn()
}

// collectCommitRefHashes returns every artifact hash a Complete commit
// references: produced blobs and their lineage/preview-binding inputs,
// explicit outputs, output/manifest/result artifact ids, review-item
// refs, manifest inputs/outputs/step/review refs, and any artifact id
// appearing in the inline result (value or map key, e.g.
// variant_artifact_ids). These are exactly the artifacts guarded during
// the export phase and re-validated after it.
func collectCommitRefHashes(req CompleteRequest, prepped []preparedBlob, outputs []OutputRef, manifest *Manifest) []string {
	seen := map[string]bool{}
	var out []string
	addID := func(id string) {
		if h, err := hashOfArtifactID(id); err == nil && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, p := range prepped {
		if !seen[p.hash] {
			seen[p.hash] = true
			out = append(out, p.hash)
		}
		for _, parent := range p.opts.lineage {
			addID(parent)
		}
		if b := p.opts.previewBinding; b != nil {
			addID(b.SourceArtifactID)
			for _, in := range b.Inputs {
				addID(in)
			}
		}
	}
	for _, o := range outputs {
		addID(o.ArtifactID)
	}
	addID(req.OutputArtifactID)
	addID(req.ManifestArtifactID)
	addID(req.ResultArtifactID)
	for _, ri := range req.ReviewItems {
		addID(ri.SourceArtifactID)
		addID(ri.OverlayArtifactID)
	}
	if manifest != nil {
		for _, refs := range [][]ManifestArtifactRef{manifest.Inputs, manifest.Outputs} {
			for _, r := range refs {
				addID(r.ArtifactID)
			}
		}
		for _, st := range manifest.Steps {
			for _, id := range st.InputArtifactIDs {
				addID(id)
			}
			for _, id := range st.OutputArtifactIDs {
				addID(id)
			}
		}
		for _, ri := range manifest.ReviewItems {
			addID(ri.SourceArtifactID)
			addID(ri.OverlayArtifactID)
		}
	}
	if len(req.Result) > 0 {
		var generic any
		if err := json.Unmarshal(req.Result, &generic); err == nil {
			var walk func(node any)
			walk = func(node any) {
				switch v := node.(type) {
				case string:
					addID(v)
				case map[string]any:
					for k, val := range v {
						addID(k)
						walk(val)
					}
				case []any:
					for _, elem := range v {
						walk(elem)
					}
				}
			}
			walk(generic)
		}
	}
	sort.Strings(out)
	return out
}

// revalidateCommitRefsLocked re-checks, after the export phase, that
// every artifact the commit references is still granted (unexpired) to
// the job principal. Produced blobs are granted by then, so no expect
// map is needed.
func (s *Store) revalidateCommitRefsLocked(ph string, job *Job, req CompleteRequest, outputs []OutputRef, manifest *Manifest) error {
	if err := s.validateOutputsLocked(ph, outputs, nil); err != nil {
		return err
	}
	for _, ref := range []string{req.OutputArtifactID, req.ManifestArtifactID, req.ResultArtifactID} {
		if ref == "" {
			continue
		}
		h, err := hashOfArtifactID(ref)
		if err != nil {
			return err
		}
		if !s.hasAccessLocked(ph, h) {
			return ErrNotFound
		}
	}
	for _, ri := range req.ReviewItems {
		for _, ref := range []string{ri.SourceArtifactID, ri.OverlayArtifactID} {
			if ref == "" {
				continue
			}
			h, _ := hashOfArtifactID(ref)
			if !s.hasAccessLocked(ph, h) {
				return ErrNotFound
			}
		}
	}
	if manifest != nil {
		if err := s.validateManifestCrossLocked(ph, manifest, nil); err != nil {
			return err
		}
	}
	if len(req.Result) > 0 {
		if err := s.validateResultRefsLocked(ph, job, req.Result, nil); err != nil {
			return err
		}
	}
	return nil
}

// prepareCompleteLocked validates everything and builds the completed
// record, prepared blobs, outputs and manifest. Caller holds s.mu and
// must unlock on error.
func (s *Store) prepareCompleteLocked(jobID string, req CompleteRequest) (job, next *Job, prepped []preparedBlob, outputs []OutputRef, manifest *Manifest, err error) {
	if err := s.checkOpenLocked(); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	job, err = s.jobForUpdateLocked(jobID)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if job.State != StateWorking {
		return nil, nil, nil, nil, nil, fmt.Errorf("%w: %s -> completed (must be working)", ErrInvalidTransition, job.State)
	}
	if (len(req.Result) > 0) == (req.ResultArtifactID != "") {
		return nil, nil, nil, nil, nil, fmt.Errorf("%w: exactly one of Result or ResultArtifactID is required", ErrValidation)
	}
	if len(req.Blobs) > 256 {
		return nil, nil, nil, nil, nil, fmt.Errorf("%w: too many produced blobs", ErrValidation)
	}
	if req.Done < 0 || req.Total < 0 || req.Total > 10000000 || (req.Total > 0 && req.Done > req.Total) {
		return nil, nil, nil, nil, nil, fmt.Errorf("%w: done/total out of range", ErrValidation)
	}
	if req.Stage != "" {
		if err := validateStage(req.Stage); err != nil {
			return nil, nil, nil, nil, nil, err
		}
	}
	if req.Export == nil && req.ExportError != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("%w: ExportError without Export", ErrValidation)
	}
	if req.ExportError != nil {
		if err := s.validateStructuredError(req.ExportError); err != nil {
			return nil, nil, nil, nil, nil, err
		}
	}
	ph := job.PrincipalHash

	// Validate blobs and derive ids/outputs before touching disk.
	seen := map[string]bool{}
	expect := map[string]manifestExpect{}
	var totalBlobBytes int64
	for i, b := range req.Blobs {
		role := b.Role
		if role == "" {
			role = "output"
		}
		if !validOutputRoles[role] {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: blobs[%d] invalid role", ErrValidation, i)
		}
		b.Role = role
		if b.Retention == "" {
			b.Retention = RetentionDerivative
		}
		id := ""
		if i < len(req.precomputedIDs) {
			id = req.precomputedIDs[i]
		}
		if id == "" {
			id = ArtifactIDFor(b.Data)
		}
		if b.ExpectedID != "" && b.ExpectedID != id {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: blobs[%d] hash mismatch", ErrValidation, i)
		}
		hash, _ := hashOfArtifactID(id)
		if seen[hash] {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: duplicate produced blob", ErrValidation)
		}
		seen[hash] = true
		totalBlobBytes = satAdd(totalBlobBytes, int64(len(b.Data)))
		if totalBlobBytes > s.cfg.MaxDocstoreBytes {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: produced blobs exceed docstore quota", ErrQuota)
		}
		// Deep-copy caller-owned slices/pointers.
		b.Lineage = append([]string(nil), b.Lineage...)
		b.PageCount = cloneInt64Ptr(b.PageCount)
		b.WidthPx = cloneInt64Ptr(b.WidthPx)
		b.HeightPx = cloneInt64Ptr(b.HeightPx)
		b.PreviewBinding = clonePreviewBinding(b.PreviewBinding)
		opts := putOptions{
			bytes: int64(len(b.Data)), mediaType: b.MediaType, retention: b.Retention,
			pinned: b.Pinned, label: b.Label, lineage: b.Lineage, sourceJobID: jobID,
			pageCount: b.PageCount, widthPx: b.WidthPx, heightPx: b.HeightPx,
			previewBinding: b.PreviewBinding,
		}
		prepped = append(prepped, preparedBlob{blob: b, id: id, hash: hash, opts: opts, preverified: req.preverifiedBlobs[hash]})
		expect[hash] = manifestExpect{bytes: int64(len(b.Data)), mediaType: b.MediaType}
	}
	// Refuse to touch any artifact another job's export is guarding,
	// before expiring/upserting anything.
	for _, p := range prepped {
		if s.committingByOtherLocked(p.hash, jobID) {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: artifact is being committed by another job", ErrInvalidTransition)
		}
	}
	// Expire stale grants for produced hashes, then validate options
	// cross-record (lineage/binding/source-job/retention rules).
	for _, p := range prepped {
		if err := s.expireGrantIfNeededLocked(ph, p.hash); err != nil {
			return nil, nil, nil, nil, nil, err
		}
	}
	allowLineage := map[string]bool{}
	for _, p := range prepped {
		allowLineage[p.id] = true
	}
	for i := range prepped {
		prepped[i].opts.allowLineage = allowLineage
		if err := s.validatePutOptionsLocked(ph, prepped[i].hash, prepped[i].id, prepped[i].opts); err != nil {
			return nil, nil, nil, nil, nil, err
		}
	}

	outputs = req.Outputs
	if outputs == nil {
		outputs = make([]OutputRef, 0, len(prepped))
		for _, p := range prepped {
			outputs = append(outputs, OutputRef{
				ArtifactID: p.id, Role: p.blob.Role, MediaType: p.blob.MediaType,
				Bytes: int64(len(p.blob.Data)), Label: p.blob.Label,
			})
		}
	} else {
		outputs = append([]OutputRef(nil), outputs...)
	}
	if err := s.validateOutputsLocked(ph, outputs, expect); err != nil {
		return nil, nil, nil, nil, nil, err
	}

	// Review items: structure + ACL on referenced artifacts.
	reviewItems := cloneReviewItems(req.ReviewItems)
	if err := validateReviewItems(reviewItems); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	for _, ri := range reviewItems {
		for _, ref := range []string{ri.SourceArtifactID, ri.OverlayArtifactID} {
			if ref == "" {
				continue
			}
			h, _ := hashOfArtifactID(ref)
			if _, ok := expect[h]; ok {
				continue
			}
			if !s.hasAccessLocked(ph, h) {
				return nil, nil, nil, nil, nil, ErrNotFound
			}
		}
	}
	if req.NeedsReview != (len(reviewItems) > 0) {
		return nil, nil, nil, nil, nil, fmt.Errorf("%w: needs_review incoherent with review_items", ErrValidation)
	}

	// Artifact-id fields must resolve to produced/granted artifacts.
	for _, ref := range []string{req.OutputArtifactID, req.ManifestArtifactID, req.ResultArtifactID} {
		if ref == "" {
			continue
		}
		h, err := hashOfArtifactID(ref)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if _, ok := expect[h]; ok {
			continue
		}
		if !s.hasAccessLocked(ph, h) {
			return nil, nil, nil, nil, nil, ErrNotFound
		}
	}
	if req.OutputArtifactID != "" {
		found := false
		for _, o := range outputs {
			if o.ArtifactID == req.OutputArtifactID {
				found = true
			}
		}
		if !found {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: output_artifact_id is not among outputs", ErrValidation)
		}
	}

	// Inline result cross-checks (envelope gate inner-validates shape).
	if len(req.Result) > 0 {
		if err := s.validateResultRefsLocked(ph, job, req.Result, expect); err != nil {
			return nil, nil, nil, nil, nil, err
		}
	}

	// Build and dry-validate the completed record before step 1.
	next = job.clone()
	next.State = StateCompleted
	next.CompletedAt = formatTS(s.now())
	next.Stage = req.Stage
	if next.Stage == "" {
		next.Stage = "done"
	}
	if req.Total > 0 {
		next.Total = req.Total
	}
	if req.Done > 0 {
		next.Done = req.Done
	} else if !req.Partial && next.Total > 0 {
		next.Done = next.Total
	}
	if next.Done > next.Total && next.Total > 0 {
		return nil, nil, nil, nil, nil, fmt.Errorf("%w: done exceeds total", ErrValidation)
	}
	next.Partial = req.Partial
	next.NeedsReview = req.NeedsReview
	next.ReviewItems = reviewItems
	next.ReviewCount = int64(len(reviewItems))
	next.Outputs = outputs
	next.OutputArtifactID = req.OutputArtifactID
	next.ManifestArtifactID = req.ManifestArtifactID
	next.Result = append(json.RawMessage(nil), req.Result...)
	next.ResultArtifactID = req.ResultArtifactID
	next.Error = nil
	next.Reason = ""
	candidate := next.clone()
	candidate.Version++
	candidate.UpdatedAt = next.CompletedAt
	if _, err := encodeRecord("job", candidate.Version, candidate); err != nil {
		return nil, nil, nil, nil, nil, err
	}

	if req.Manifest != nil {
		m := req.Manifest.clone()
		if m.JobID == "" {
			m.JobID = jobID
		}
		if m.Tool == "" {
			m.Tool = job.Tool
		}
		if m.Recipe == "" {
			m.Recipe = job.Recipe
		}
		if m.JobID != jobID || m.Tool != job.Tool || m.Recipe != job.Recipe {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: manifest job/tool/recipe mismatch", ErrValidation)
		}
		if len(m.Outputs) == 0 && len(outputs) > 0 {
			for _, o := range outputs {
				h, _ := hashOfArtifactID(o.ArtifactID)
				m.Outputs = append(m.Outputs, ManifestArtifactRef{
					ArtifactID: o.ArtifactID, SHA256: h, Bytes: o.Bytes,
					MediaType: o.MediaType, Role: o.Role, Label: o.Label,
				})
			}
		}
		if m.CreatedAt == "" {
			m.CreatedAt = job.CreatedAt
		}
		if m.CompletedAt == "" {
			m.CompletedAt = next.CompletedAt
		}
		if len(m.ReviewItems) == 0 && len(reviewItems) > 0 {
			m.ReviewItems = cloneReviewItems(reviewItems)
		}
		m.normalize()
		if err := m.Validate(); err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if err := s.validateManifestCrossLocked(ph, m, expect); err != nil {
			return nil, nil, nil, nil, nil, err
		}
		// Full coherence against the candidate completed record:
		// timestamps, review items, exact output set with
		// role/label/bytes/media per output.
		if err := s.validateManifestJobCoherenceLocked(next, m); err != nil {
			return nil, nil, nil, nil, nil, err
		}
		manifest = m
	}
	// Every referenced artifact (not just produced blobs) must be free
	// of another job's export guard, or this commit could mutate state
	// the other commit is about to reference.
	for _, h := range collectCommitRefHashes(req, prepped, outputs, manifest) {
		if s.committingByOtherLocked(h, jobID) {
			return nil, nil, nil, nil, nil, fmt.Errorf("%w: referenced artifact is being committed by another job", ErrInvalidTransition)
		}
	}
	return job, next, prepped, outputs, manifest, nil
}

// validateResultRefsLocked checks inline result identity fields and that
// every artifact reference inside it is produced or granted.
func (s *Store) validateResultRefsLocked(ph string, job *Job, raw json.RawMessage, expect map[string]manifestExpect) error {
	if s.hostPathLike(string(raw)) {
		return fmt.Errorf("%w: result embeds a host path", ErrValidation)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return fmt.Errorf("%w: result is not valid JSON", ErrValidation)
	}
	obj, ok := generic.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: result must be an object", ErrValidation)
	}
	if v, present := obj["job_id"]; present && v != job.JobID {
		return fmt.Errorf("%w: result job_id mismatch", ErrValidation)
	}
	if v, present := obj["state"]; present && v != StateCompleted {
		return fmt.Errorf("%w: result state mismatch", ErrValidation)
	}
	if v, present := obj["recipe"]; present && v != job.Recipe {
		return fmt.Errorf("%w: result recipe mismatch", ErrValidation)
	}
	var walk func(key string, node any) error
	walk = func(key string, node any) error {
		if isSourceKey(key) || isArtifactRefListKey(key) {
			// Reuse resolver strictness without resolved sources.
			r := &sourceResolver{}
			if _, err := r.node([]string{key}, key, node, 0); err != nil {
				return err
			}
			for _, ref := range r.refs {
				h, _ := hashOfArtifactID(ref)
				if _, ok := expect[h]; ok {
					continue
				}
				if !s.hasAccessLocked(ph, h) {
					return ErrNotFound
				}
			}
			return nil
		}
		switch v := node.(type) {
		case map[string]any:
			for k, val := range v {
				if err := walk(k, val); err != nil {
					return err
				}
			}
		case []any:
			for _, elem := range v {
				if err := walk("", elem); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk("", generic)
}

// JobScratchDir creates and returns jobs/<job_id>/{staging,tmp} parent for
// the worker. Only queued/working jobs get scratch; terminal jobs are
// refused so wiped scratch can never be resurrected. The store wipes it
// on every terminal transition and at startup recovery.
func (s *Store) JobScratchDir(jobID string) (string, error) {
	if !reJobID.MatchString(jobID) {
		return "", fmt.Errorf("%w: invalid job_id", ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return "", err
	}
	job, ok := s.jobs[jobID]
	if !ok {
		return "", ErrNotFound
	}
	if job.Terminal() {
		return "", fmt.Errorf("%w: job is %s", ErrTerminal, job.State)
	}
	if s.committingJobs[jobID] {
		return "", fmt.Errorf("%w: job is being committed", ErrInvalidTransition)
	}
	for _, sub := range []string{"", "/staging", "/tmp"} {
		if err := s.fsys.ensureDirRel(jobScratchRel(jobID) + sub); err != nil {
			return "", err
		}
	}
	return filepath.Join(s.root, filepath.FromSlash(jobScratchRel(jobID))), nil
}

// ReapJobs is a maintenance operation holding the store mutex for the
// whole sweep; schedule it off the request path like ReapExpired.
//
// ReapJobs deletes terminal job records older than ttl (job_ttl_hours,
// default 72h in config surface; caller supplies). Idempotency pointers to
// reaped jobs are pruned. Non-terminal jobs are never reaped. Scratch and
// manifest removal failures are reported, not silently ignored.
func (s *Store) ReapJobs(ttl time.Duration) (int, error) {
	if ttl <= 0 {
		return 0, fmt.Errorf("%w: ttl must be positive", ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return 0, err
	}
	cutoff := s.now().Add(-ttl)
	n := 0
	var firstErr error
	for _, job := range s.sortedJobs() {
		if !job.Terminal() {
			continue
		}
		completed, err := time.Parse(time.RFC3339Nano, job.CompletedAt)
		if err != nil || completed.After(cutoff) {
			continue
		}
		if err := s.fsys.removeRel(jobRel(job.JobID)); err != nil {
			return n, err
		}
		delete(s.jobs, job.JobID)
		s.clearProgressLocked(job.JobID)
		if err := s.wipeScratchLocked(job.JobID); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := s.fsys.removeRel(manifestRel(job.JobID)); err != nil && firstErr == nil {
			firstErr = err
		} else {
			delete(s.manifestBytes, job.JobID)
		}
		n++
	}
	for key, rec := range s.idempotency {
		if _, ok := s.jobs[rec.JobID]; !ok {
			if err := s.fsys.removeRel(idempotencyRel(rec.PrincipalHash, rec.Tool, rec.IdempotencyKey)); err != nil && firstErr == nil {
				firstErr = err
			}
			delete(s.idempotency, key)
		}
	}
	s.reconcileQuotaLocked()
	if firstErr == nil {
		firstErr = s.fsys.poisoned()
	}
	return n, firstErr
}
