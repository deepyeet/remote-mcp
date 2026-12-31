package docstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Manifest types mirror schemas/v1/manifest.schema.json. Manifests are
// immutable 0400 files at artifacts/manifests/<job_id>.json (not state
// envelopes); validation here enforces the schema's required/allowed
// fields, enums, caps and coherence (artifact_id hash == sha256 field, no
// host paths) before any write, again on read, and at startup scan where
// corrupt or orphan manifests are quarantined.

// ManifestArtifactRef mirrors ManifestArtifactRef.
type ManifestArtifactRef struct {
	ArtifactID string `json:"artifact_id"`
	SHA256     string `json:"sha256"`
	Bytes      int64  `json:"bytes"`
	MediaType  string `json:"media_type"`
	Role       string `json:"role,omitempty"`
	Label      string `json:"label,omitempty"`
}

// EngineProvenance mirrors EngineProvenance.
type EngineProvenance struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Backend     string `json:"backend,omitempty"`
	ModelName   string `json:"model_name,omitempty"`
	ModelSHA256 string `json:"model_sha256,omitempty"`
}

// StepRecord mirrors StepRecord.
type StepRecord struct {
	StepID            string          `json:"step_id"`
	Name              string          `json:"name"`
	Status            string          `json:"status"`
	StartedAt         string          `json:"started_at"`
	FinishedAt        string          `json:"finished_at"`
	DurationMs        int64           `json:"duration_ms"`
	PeakRSSBytes      *int64          `json:"peak_rss_bytes,omitempty"`
	InputArtifactIDs  []string        `json:"input_artifact_ids,omitempty"`
	OutputArtifactIDs []string        `json:"output_artifact_ids,omitempty"`
	ConfidenceSummary json.RawMessage `json:"confidence_summary,omitempty"`
	ErrorCode         string          `json:"error_code,omitempty"`
	Warnings          []string        `json:"warnings,omitempty"`
}

// Manifest mirrors JobManifest.
type Manifest struct {
	SchemaVersion     int                   `json:"schema_version"`
	JobID             string                `json:"job_id"`
	Tool              string                `json:"tool"`
	Recipe            string                `json:"recipe,omitempty"`
	ResumedFromJobID  string                `json:"resumed_from_job_id,omitempty"`
	WorkerImageDigest string                `json:"worker_image_digest,omitempty"`
	ExecutedOn        ExecutedOn            `json:"executed_on"`
	Inputs            []ManifestArtifactRef `json:"inputs"`
	Outputs           []ManifestArtifactRef `json:"outputs"`
	Engines           []EngineProvenance    `json:"engines"`
	Steps             []StepRecord          `json:"steps"`
	ReviewItems       []ReviewItem          `json:"review_items,omitempty"`
	CreatedAt         string                `json:"created_at"`
	CompletedAt       string                `json:"completed_at"`
	Warnings          []string              `json:"warnings"`
}

func (m *Manifest) clone() *Manifest {
	if m == nil {
		return nil
	}
	c := *m
	c.Inputs = append([]ManifestArtifactRef(nil), m.Inputs...)
	c.Outputs = append([]ManifestArtifactRef(nil), m.Outputs...)
	c.Engines = append([]EngineProvenance(nil), m.Engines...)
	if m.Steps != nil {
		c.Steps = make([]StepRecord, len(m.Steps))
		for i, st := range m.Steps {
			sc := st
			sc.PeakRSSBytes = cloneInt64Ptr(st.PeakRSSBytes)
			sc.InputArtifactIDs = append([]string(nil), st.InputArtifactIDs...)
			sc.OutputArtifactIDs = append([]string(nil), st.OutputArtifactIDs...)
			sc.ConfidenceSummary = append(json.RawMessage(nil), st.ConfidenceSummary...)
			sc.Warnings = append([]string(nil), st.Warnings...)
			c.Steps[i] = sc
		}
	}
	c.ReviewItems = cloneReviewItems(m.ReviewItems)
	c.Warnings = append([]string(nil), m.Warnings...)
	return &c
}

func runeLenBetween(s string, lo, hi int) bool {
	n := utf8.RuneCountInString(s)
	return n >= lo && n <= hi && !strings.ContainsAny(s, "\x00\r\n")
}

func validateManifestRef(r ManifestArtifactRef, ctx string) error {
	hash, err := hashOfArtifactID(r.ArtifactID)
	if err != nil {
		return fmt.Errorf("%w: %s.artifact_id invalid", ErrValidation, ctx)
	}
	if r.SHA256 != hash {
		return fmt.Errorf("%w: %s.sha256 does not match artifact_id", ErrValidation, ctx)
	}
	if r.Bytes < 0 {
		return fmt.Errorf("%w: %s.bytes negative", ErrValidation, ctx)
	}
	if err := validateMediaType(r.MediaType); err != nil {
		return fmt.Errorf("%w: %s.media_type invalid", ErrValidation, ctx)
	}
	if r.Role != "" && !runeLenBetween(r.Role, 1, 64) {
		return fmt.Errorf("%w: %s.role invalid", ErrValidation, ctx)
	}
	if err := validateLabel(r.Label); err != nil {
		return fmt.Errorf("%w: %s.label invalid", ErrValidation, ctx)
	}
	return nil
}

// decodeQuadStrict decodes exactly 4 points x 2 coordinates.
// json.Unmarshal into [4][2]float64 silently discards a 5th point
// or 3rd coordinate, so shape is checked on slices first.
func decodeQuadStrict(raw json.RawMessage) ([4][2]float64, error) {
	var quad [4][2]float64
	var points [][]float64
	if err := json.Unmarshal(raw, &points); err != nil {
		return quad, err
	}
	if len(points) != 4 {
		return quad, fmt.Errorf("quad must have exactly 4 points")
	}
	for i, pt := range points {
		if len(pt) != 2 {
			return quad, fmt.Errorf("quad point must have exactly 2 coordinates")
		}
		quad[i] = [2]float64{pt[0], pt[1]}
	}
	return quad, nil
}

func validateReviewItems(items []ReviewItem) error {
	if len(items) > 256 {
		return fmt.Errorf("%w: review_items exceed 256", ErrValidation)
	}
	seen := map[string]bool{}
	for i, ri := range items {
		if !runeLenBetween(ri.ItemID, 1, 128) || seen[ri.ItemID] ||
			!runeLenBetween(ri.Stage, 1, 64) ||
			!runeLenBetween(ri.Reason, 1, 512) ||
			(ri.Severity != "blocking" && ri.Severity != "warning") ||
			(ri.SourceArtifactID != "" && func() bool { _, err := hashOfArtifactID(ri.SourceArtifactID); return err != nil }()) ||
			(ri.OverlayArtifactID != "" && func() bool { _, err := hashOfArtifactID(ri.OverlayArtifactID); return err != nil }()) ||
			(ri.SourceIndex != nil && (*ri.SourceIndex < 0 || *ri.SourceIndex > 1000000)) ||
			(ri.Page != nil && (*ri.Page < 1 || *ri.Page > 1000000)) ||
			(ri.FieldName != "" && !runeLenBetween(ri.FieldName, 1, 128)) ||
			(ri.SuggestedAction != "" && !runeLenBetween(ri.SuggestedAction, 1, 256)) {
			return fmt.Errorf("%w: review_items[%d] invalid", ErrValidation, i)
		}
		seen[ri.ItemID] = true
		if len(ri.CandidateQuad) > 0 {
			quad, err := decodeQuadStrict(ri.CandidateQuad)
			if err != nil {
				return fmt.Errorf("%w: review_items[%d].candidate_quad invalid", ErrValidation, i)
			}
			if err := worker.ValidateQuad(quad); err != nil {
				return fmt.Errorf("%w: review_items[%d].candidate_quad invalid", ErrValidation, i)
			}
		}
		if len(ri.CandidateQuads) > 0 {
			if err := strictJSONNoDuplicateKeys(ri.CandidateQuads); err != nil {
				return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrValidation, i)
			}
			var labeled map[string]json.RawMessage
			if err := json.Unmarshal(ri.CandidateQuads, &labeled); err != nil {
				return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrValidation, i)
			}
			if len(labeled) < 1 || len(labeled) > 2 {
				return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrValidation, i)
			}
			for label, rawQuad := range labeled {
				if label != "classical" && label != "docaligner" {
					return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrValidation, i)
				}
				quad, err := decodeQuadStrict(rawQuad)
				if err != nil {
					return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrValidation, i)
				}
				if err := worker.ValidateQuad(quad); err != nil {
					return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrValidation, i)
				}
			}
		}
		if len(ri.ConfidenceSummary) > 0 {
			var generic any
			dec := json.NewDecoder(bytes.NewReader(ri.ConfidenceSummary))
			dec.UseNumber()
			if err := dec.Decode(&generic); err != nil {
				return fmt.Errorf("%w: review_items[%d].confidence_summary invalid JSON", ErrValidation, i)
			}
			if err := worker.ValidateConfidenceSummary(generic); err != nil {
				return fmt.Errorf("%w: review_items[%d].confidence_summary invalid", ErrValidation, i)
			}
		}
	}
	return nil
}

// Validate enforces manifest.schema.json semantics strictly: schema
// version must be exactly 1, required arrays must be present (non-nil),
// recipe is pipeline-only, timestamps are ordered, ids are unique, and
// no field embeds a host path.
func (m *Manifest) Validate() error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("%w: manifest schema_version must be 1", ErrValidation)
	}
	if !reJobID.MatchString(m.JobID) {
		return fmt.Errorf("%w: manifest job_id invalid", ErrValidation)
	}
	if !asyncTools[m.Tool] {
		return fmt.Errorf("%w: manifest tool is not an async tool", ErrValidation)
	}
	if m.Tool == "document_pipeline" && m.Recipe == "" {
		return fmt.Errorf("%w: manifest document_pipeline requires recipe", ErrValidation)
	}
	if m.Tool != "document_pipeline" && m.Recipe != "" {
		return fmt.Errorf("%w: manifest recipe only valid for document_pipeline", ErrValidation)
	}
	if m.Recipe != "" && !validRecipes[m.Recipe] {
		return fmt.Errorf("%w: manifest recipe invalid", ErrValidation)
	}
	if m.ResumedFromJobID != "" && (!reJobID.MatchString(m.ResumedFromJobID) || m.ResumedFromJobID == m.JobID) {
		return fmt.Errorf("%w: manifest resumed_from_job_id invalid", ErrValidation)
	}
	if m.WorkerImageDigest != "" && func() bool { _, err := hashOfArtifactID(m.WorkerImageDigest); return err != nil }() {
		return fmt.Errorf("%w: manifest worker_image_digest invalid", ErrValidation)
	}
	if err := validateExecutedOn(&m.ExecutedOn); err != nil {
		return err
	}
	if m.Inputs == nil || m.Outputs == nil || m.Engines == nil || m.Steps == nil || m.Warnings == nil {
		return fmt.Errorf("%w: manifest required arrays must be present", ErrValidation)
	}
	if len(m.Inputs) > 256 || len(m.Outputs) > 256 || len(m.Engines) > 64 ||
		len(m.Steps) > 128 || len(m.ReviewItems) > 256 {
		return fmt.Errorf("%w: manifest array caps exceeded", ErrValidation)
	}
	for _, refs := range []struct {
		name string
		list []ManifestArtifactRef
	}{{"inputs", m.Inputs}, {"outputs", m.Outputs}} {
		// The same artifact may legitimately appear under several
		// roles (output + variant + sidecar), matching the job
		// output model; only an exact (artifact, role) repeat is a
		// duplicate.
		seen := map[string]bool{}
		for i, r := range refs.list {
			if err := validateManifestRef(r, fmt.Sprintf("%s[%d]", refs.name, i)); err != nil {
				return err
			}
			key := r.ArtifactID + "\x00" + r.Role
			if seen[key] {
				return fmt.Errorf("%w: manifest %s duplicate artifact role", ErrValidation, refs.name)
			}
			seen[key] = true
		}
	}
	seenEngines := map[string]bool{}
	for i, e := range m.Engines {
		if !runeLenBetween(e.Name, 1, 64) || !runeLenBetween(e.Version, 1, 64) ||
			(e.Backend != "" && !runeLenBetween(e.Backend, 1, 64)) ||
			(e.ModelName != "" && !runeLenBetween(e.ModelName, 1, 128)) ||
			(e.ModelSHA256 != "" && !isHex64(e.ModelSHA256)) ||
			strings.HasPrefix(e.Name, "/") || strings.HasPrefix(e.ModelName, "/") ||
			strings.Contains(e.Name, "..") || strings.Contains(e.ModelName, "..") {
			return fmt.Errorf("%w: manifest engines[%d] invalid", ErrValidation, i)
		}
		key := e.Name + "\x00" + e.Version + "\x00" + e.Backend
		if seenEngines[key] {
			return fmt.Errorf("%w: manifest duplicate engine", ErrValidation)
		}
		seenEngines[key] = true
	}
	seenSteps := map[string]bool{}
	for i, st := range m.Steps {
		if !runeLenBetween(st.StepID, 1, 64) || seenSteps[st.StepID] || !runeLenBetween(st.Name, 1, 64) {
			return fmt.Errorf("%w: manifest steps[%d] id/name invalid", ErrValidation, i)
		}
		seenSteps[st.StepID] = true
		switch st.Status {
		case "completed", "skipped", "partial", "failed":
		default:
			return fmt.Errorf("%w: manifest steps[%d].status invalid", ErrValidation, i)
		}
		if worker.ValidateTimestampRFC3339(st.StartedAt) != nil ||
			worker.ValidateTimestampRFC3339(st.FinishedAt) != nil ||
			!validTSOrder(st.StartedAt, st.FinishedAt) {
			return fmt.Errorf("%w: manifest steps[%d] timestamps invalid", ErrValidation, i)
		}
		if st.DurationMs < 0 || st.DurationMs > 7*24*3600*1000 ||
			(st.PeakRSSBytes != nil && (*st.PeakRSSBytes < 0 || *st.PeakRSSBytes > 1<<62)) {
			return fmt.Errorf("%w: manifest steps[%d] duration/rss out of range", ErrValidation, i)
		}
		if len(st.InputArtifactIDs) > 256 || len(st.OutputArtifactIDs) > 256 {
			return fmt.Errorf("%w: manifest steps[%d] artifact caps exceeded", ErrValidation, i)
		}
		for _, id := range append(append([]string{}, st.InputArtifactIDs...), st.OutputArtifactIDs...) {
			if func() bool { _, err := hashOfArtifactID(id); return err != nil }() {
				return fmt.Errorf("%w: manifest steps[%d] artifact id invalid", ErrValidation, i)
			}
		}
		if len(st.ConfidenceSummary) > 0 {
			var generic any
			dec := json.NewDecoder(bytes.NewReader(st.ConfidenceSummary))
			dec.UseNumber()
			if err := dec.Decode(&generic); err != nil {
				return fmt.Errorf("%w: manifest steps[%d].confidence_summary invalid JSON", ErrValidation, i)
			}
			if err := worker.ValidateConfidenceSummary(generic); err != nil {
				return fmt.Errorf("%w: manifest steps[%d].confidence_summary invalid", ErrValidation, i)
			}
		}
		if st.ErrorCode != "" && !worker.ValidErrorCode(st.ErrorCode) {
			return fmt.Errorf("%w: manifest steps[%d].error_code invalid", ErrValidation, i)
		}
		if err := validateWarnings(st.Warnings); err != nil {
			return err
		}
	}
	if err := validateReviewItems(m.ReviewItems); err != nil {
		return err
	}
	// Free-text fields must not embed host paths. (writeManifestLocked
	// additionally checks the whole document against this store's root;
	// Validate itself is store-independent, so it checks the generic
	// host-path shapes in every free-text field.)
	for _, refs := range [][]ManifestArtifactRef{m.Inputs, m.Outputs} {
		for _, r := range refs {
			if reHostPath.MatchString(r.Role) || reHostPath.MatchString(r.Label) {
				return fmt.Errorf("%w: manifest ref embeds a host path", ErrValidation)
			}
		}
	}
	for _, e := range m.Engines {
		if reHostPath.MatchString(e.Name) || reHostPath.MatchString(e.Version) ||
			reHostPath.MatchString(e.Backend) || reHostPath.MatchString(e.ModelName) {
			return fmt.Errorf("%w: manifest engine embeds a host path", ErrValidation)
		}
	}
	for _, st := range m.Steps {
		if reHostPath.MatchString(st.StepID) || reHostPath.MatchString(st.Name) {
			return fmt.Errorf("%w: manifest step embeds a host path", ErrValidation)
		}
	}
	for _, ri := range m.ReviewItems {
		if reHostPath.MatchString(ri.Reason) || reHostPath.MatchString(ri.FieldName) ||
			reHostPath.MatchString(ri.SuggestedAction) || reHostPath.MatchString(ri.Stage) {
			return fmt.Errorf("%w: manifest review item embeds a host path", ErrValidation)
		}
	}
	if worker.ValidateTimestampRFC3339(m.CreatedAt) != nil ||
		worker.ValidateTimestampRFC3339(m.CompletedAt) != nil ||
		!validTSOrder(m.CreatedAt, m.CompletedAt) {
		return fmt.Errorf("%w: manifest timestamps invalid", ErrValidation)
	}
	return validateWarnings(m.Warnings)
}

func validateWarnings(w []string) error {
	if len(w) > 64 {
		return fmt.Errorf("%w: warnings exceed 64", ErrValidation)
	}
	seen := map[string]bool{}
	for _, s := range w {
		if !runeLenBetween(s, 1, 512) || reHostPath.MatchString(s) {
			return fmt.Errorf("%w: warning invalid or embeds a host path", ErrValidation)
		}
		if seen[s] {
			return fmt.Errorf("%w: duplicate warning", ErrValidation)
		}
		seen[s] = true
	}
	return nil
}

func (m *Manifest) normalize() {
	// Go-caller convenience only: unset schema version/arrays are
	// filled; an explicitly wrong version still fails Validate.
	if m.SchemaVersion == 0 {
		m.SchemaVersion = 1
	}
	if m.Inputs == nil {
		m.Inputs = []ManifestArtifactRef{}
	}
	if m.Outputs == nil {
		m.Outputs = []ManifestArtifactRef{}
	}
	if m.Engines == nil {
		m.Engines = []EngineProvenance{}
	}
	if m.Steps == nil {
		m.Steps = []StepRecord{}
	}
	if m.Warnings == nil {
		m.Warnings = []string{}
	}
}

func decodeManifest(raw []byte) (*Manifest, error) {
	if int64(len(raw)) > maxManifestBytes {
		return nil, fmt.Errorf("%w: manifest exceeds size cap", ErrValidation)
	}
	if err := strictJSONNoDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("%w: manifest has duplicate keys or trailing data", ErrValidation)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: manifest decode failed", ErrValidation)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: manifest has trailing data", ErrValidation)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// scanManifests validates every manifest at startup: strict layout
// (job_id.json, regular, size cap, mode tightened), strict decode, and
// cross-record identity with its job. Corrupt or orphan manifests are
// quarantined; startup never bricks on one.
func (s *Store) scanManifests() error {
	entries, err := s.fsys.listDirRelCounted("artifacts/manifests", true, s.countStartupEntries)
	if err != nil {
		if s.startupCapExceeded() {
			return err
		}
		s.warnf("could not scan manifests at startup")
		return nil
	}
	var files []scannedFile
	for _, e := range entries {
		rel := "artifacts/manifests/" + e.Name()
		if strings.HasPrefix(e.Name(), ".tmp-") {
			_ = s.removeAllStartupCounted(rel)
			continue
		}
		jobID := strings.TrimSuffix(e.Name(), ".json")
		if e.Type()&fs.ModeSymlink != 0 || e.IsDir() || !e.Type().IsRegular() ||
			!strings.HasSuffix(e.Name(), ".json") || !reJobID.MatchString(jobID) {
			s.quarantine(rel, "manifest")
			continue
		}
		files = append(files, scannedFile{rel: rel})
	}
	if s.startupCapExceeded() {
		return fmt.Errorf("%w: startup record count exceeds cap %d", ErrValidation, s.cfg.MaxStartupRecords)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	// Decode in bounded chunks so decoded manifests (up to the 8 MiB
	// cap each) are quarantined/discarded chunk by chunk instead of
	// retaining every manifest in memory for the whole scan. Worker
	// concurrency is additionally bounded by the in-flight byte
	// budget in parallelScan.
	const manifestChunk = 128
	for start := 0; start < len(files); start += manifestChunk {
		chunk := files[start:min(start+manifestChunk, len(files))]
		manifests, errs := parallelScan(chunk, maxManifestBytes, func(f scannedFile) (*Manifest, error) {
			raw, _, err := s.fsys.readFileRelFast(f.rel, maxManifestBytes, 0o400)
			if err != nil {
				return nil, err
			}
			return decodeManifest(raw)
		})
		for i, f := range chunk {
			if errs[i] != nil {
				s.quarantine(f.rel, "manifest")
				continue
			}
			m := manifests[i]
			jobID := strings.TrimSuffix(strings.TrimPrefix(f.rel, "artifacts/manifests/"), ".json")
			job, ok := s.jobs[jobID]
			// A manifest for a queued/working job is the crash-mid-commit
			// state; recovery below fails the job and the manifest stays
			// as provenance. Incoherent manifests are quarantined.
			if !ok || s.validateManifestJobCoherenceLocked(job, m) != nil {
				s.quarantine(f.rel, "manifest")
			} else if fi, err := s.fsys.Root.Lstat(f.rel); err == nil {
				if s.manifestBytes == nil {
					s.manifestBytes = map[string]int64{}
				}
				s.manifestBytes[jobID] = fi.Size()
			}
		}
	}
	return nil
}

// validateManifestJobCoherenceLocked checks a manifest against its job
// record: identity, timestamps, executed_on, review items, resumed-from
// principal, and (for completed jobs) exact output set with per-output
// role/label/bytes/media agreement. For non-completed jobs the manifest
// is partial provenance, so output/review equality is not required.
func (s *Store) validateManifestJobCoherenceLocked(job *Job, m *Manifest) error {
	if m.JobID != job.JobID || m.Tool != job.Tool || m.Recipe != job.Recipe {
		return fmt.Errorf("%w: manifest job/tool/recipe mismatch", ErrValidation)
	}
	created, err1 := time.Parse(time.RFC3339Nano, m.CreatedAt)
	jobCreated, err2 := time.Parse(time.RFC3339Nano, job.CreatedAt)
	completed, err3 := time.Parse(time.RFC3339Nano, m.CompletedAt)
	if err1 != nil || err2 != nil || err3 != nil || !created.Equal(jobCreated) || completed.Before(jobCreated) {
		return fmt.Errorf("%w: manifest timestamps do not match job", ErrValidation)
	}
	if job.State == StateCompleted && job.CompletedAt != "" {
		jobCompleted, err := time.Parse(time.RFC3339Nano, job.CompletedAt)
		if err != nil || completed.After(jobCompleted.Add(5*time.Minute)) {
			return fmt.Errorf("%w: manifest completed_at after job completion", ErrValidation)
		}
	}
	if job.ExecutedOn != nil && m.ExecutedOn != *job.ExecutedOn {
		return fmt.Errorf("%w: manifest executed_on mismatch", ErrValidation)
	}
	if m.ResumedFromJobID != "" {
		// Dangling is allowed (prior job may be reaped; the manifest
		// is provenance), but a live prior job must belong to the
		// same principal.
		if prior, ok := s.jobs[m.ResumedFromJobID]; ok && prior.PrincipalHash != job.PrincipalHash {
			return ErrNotFound
		}
	}
	if job.State != StateCompleted {
		return nil
	}
	if !reviewItemsEqual(m.ReviewItems, job.ReviewItems) {
		return fmt.Errorf("%w: manifest review_items do not match job", ErrValidation)
	}
	// Exact multiset match: the same artifact may appear under
	// several roles, so each manifest output must consume a distinct
	// job output with identical role/label/bytes/media.
	if len(m.Outputs) != len(job.Outputs) {
		return fmt.Errorf("%w: manifest outputs do not match job outputs", ErrValidation)
	}
	used := make([]bool, len(job.Outputs))
	for _, r := range m.Outputs {
		match := false
		for i, o := range job.Outputs {
			if used[i] || o.ArtifactID != r.ArtifactID {
				continue
			}
			if o.Bytes == r.Bytes && o.MediaType == r.MediaType && o.Role == r.Role && o.Label == r.Label {
				used[i] = true
				match = true
				break
			}
		}
		if !match {
			return fmt.Errorf("%w: manifest output role/label/bytes/media mismatch", ErrValidation)
		}
	}
	return nil
}

func reviewItemsEqual(a, b []ReviewItem) bool {
	if len(a) != len(b) {
		return false
	}
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	if len(a) == 0 {
		return true
	}
	return bytes.Equal(aj, bj)
}

// writeManifestLocked writes the manifest immutably (0400, no-replace).
// Re-writing identical content is idempotent (commit retry); different
// content for the same job is an error, never an overwrite. A pre-existing
// manifest is read back through the confined, capped, regular-file path
// before comparison.
func (s *Store) writeManifestLocked(m *Manifest) error {
	cp := m.clone()
	cp.normalize()
	if err := cp.Validate(); err != nil {
		return err
	}
	if s.hostPathLike(string(mustJSON(cp))) {
		return fmt.Errorf("%w: manifest embeds a host path", ErrValidation)
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxManifestBytes {
		return fmt.Errorf("%w: manifest exceeds size cap", ErrValidation)
	}
	if prev, _, err := s.fsys.readFileRel(manifestRel(cp.JobID), maxManifestBytes, 0o400); err == nil {
		if !bytes.Equal(prev, raw) {
			return fmt.Errorf("%w: manifest already exists with different content", ErrExists)
		}
		if err := s.fsys.syncDirOp("manifest", "artifacts/manifests"); err != nil {
			return s.fsys.markAmbiguous("manifest", manifestRel(cp.JobID), err)
		}
		s.recordManifestBytesLocked(cp.JobID, int64(len(raw)))
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	existed, err := s.fsys.writeAtomicNoReplaceRel(manifestRel(cp.JobID), raw, 0o400)
	if err != nil {
		return err
	}
	if existed {
		prev, _, err := s.fsys.readFileRel(manifestRel(cp.JobID), maxManifestBytes, 0o400)
		if err != nil {
			return err
		}
		if !bytes.Equal(prev, raw) {
			return fmt.Errorf("%w: manifest already exists with different content", ErrExists)
		}
	}
	s.recordManifestBytesLocked(cp.JobID, int64(len(raw)))
	return nil
}

// recordManifestBytesLocked accounts a persisted manifest toward
// docstore quota (manifest quota minor, round 3).
func (s *Store) recordManifestBytesLocked(jobID string, size int64) {
	if s.manifestBytes == nil {
		s.manifestBytes = map[string]int64{}
	}
	s.manifestBytes[jobID] = size
	s.reconcileQuotaLocked()
}

func mustJSON(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

// ManifestEncodedSize returns the exact byte size writeManifestLocked
// will persist for m (clone + normalize + marshal), so quota
// estimates reserve the real manifest size instead of an
// approximation that normalize/review-fill can grow past
// (manifest estimate, round 4). Callers that fill Outputs/
// ReviewItems in Complete must populate them first, as
// buildManifest does.
func ManifestEncodedSize(m *Manifest) int64 {
	if m == nil {
		return 0
	}
	cp := m.clone()
	cp.normalize()
	return int64(len(mustJSON(cp)))
}

// validateManifestCrossLocked checks manifest refs against the job
// principal's grants (or produced blobs supplied via expect), including
// byte size and media type agreement with the artifact/grant records.
func (s *Store) validateManifestCrossLocked(ph string, m *Manifest, expect map[string]manifestExpect) error {
	for _, refs := range [][]ManifestArtifactRef{m.Inputs, m.Outputs} {
		for _, r := range refs {
			hash, _ := hashOfArtifactID(r.ArtifactID)
			if exp, ok := expect[hash]; ok {
				if r.Bytes != exp.bytes || r.MediaType != exp.mediaType {
					return fmt.Errorf("%w: manifest ref size/media mismatch", ErrValidation)
				}
				continue
			}
			g, err := s.grantForLocked(ph, hash)
			if err != nil {
				return err
			}
			if r.Bytes != g.Bytes || r.MediaType != g.MediaType {
				return fmt.Errorf("%w: manifest ref size/media mismatch", ErrValidation)
			}
		}
	}
	// Step artifact references must resolve to inputs/outputs or grants.
	known := map[string]bool{}
	for _, refs := range [][]ManifestArtifactRef{m.Inputs, m.Outputs} {
		for _, r := range refs {
			known[r.ArtifactID] = true
		}
	}
	for _, st := range m.Steps {
		for _, id := range append(append([]string{}, st.InputArtifactIDs...), st.OutputArtifactIDs...) {
			if known[id] {
				continue
			}
			hash, _ := hashOfArtifactID(id)
			if _, ok := expect[hash]; ok {
				continue
			}
			if !s.hasAccessLocked(ph, hash) {
				return ErrNotFound
			}
		}
	}
	for _, ri := range m.ReviewItems {
		for _, id := range []string{ri.SourceArtifactID, ri.OverlayArtifactID} {
			if id == "" || known[id] {
				continue
			}
			hash, _ := hashOfArtifactID(id)
			if _, ok := expect[hash]; ok {
				continue
			}
			if !s.hasAccessLocked(ph, hash) {
				return ErrNotFound
			}
		}
	}
	return nil
}

type manifestExpect struct {
	bytes     int64
	mediaType string
}

// WriteManifest validates and immutably writes a manifest for a completed
// job outside the completion commit (backfill). The job must exist and be
// completed, tool/recipe must match, outputs must equal the job's output
// set, and every ref must be granted to the job principal. Prefer
// Complete's step 3.
func (s *Store) WriteManifest(m *Manifest) error {
	if m == nil {
		return fmt.Errorf("%w: manifest is required", ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	cp := m.clone()
	cp.normalize()
	if err := cp.Validate(); err != nil {
		return err
	}
	job, ok := s.jobs[cp.JobID]
	if !ok {
		return ErrNotFound
	}
	if job.State != StateCompleted {
		return fmt.Errorf("%w: manifest requires a completed job", ErrInvalidTransition)
	}
	if err := s.validateManifestJobCoherenceLocked(job, cp); err != nil {
		return err
	}
	if err := s.validateManifestCrossLocked(job.PrincipalHash, cp, nil); err != nil {
		return err
	}
	// A backfilled manifest is new docstore disk: admit it against
	// quota unless an identical one is already accounted.
	if _, accounted := s.manifestBytes[cp.JobID]; !accounted {
		if _, err := s.fsys.Root.Lstat(manifestRel(cp.JobID)); err != nil {
			if err := s.admitLocked(job.PrincipalHash, int64(len(mustJSON(cp))), 0); err != nil {
				return err
			}
		}
	}
	return s.writeManifestLocked(cp)
}

// ReadManifest returns the manifest for a job visible to the principal,
// re-validated and cross-checked against the job record. Artifact refs
// may dangle after an explicit delete; structural corruption is an error.
// A manifest for a queued/working job is uncommitted (commit step 3 of
// 5) and not readable yet; for failed/cancelled jobs it is provenance.
func (s *Store) ReadManifest(principal, jobID string) (*Manifest, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	if !reJobID.MatchString(jobID) {
		return nil, fmt.Errorf("%w: invalid job_id", ErrValidation)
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
	if job.State == StateQueued || job.State == StateWorking {
		return nil, ErrNotFound
	}
	raw, _, err := s.fsys.readFileRel(manifestRel(jobID), maxManifestBytes, 0o400)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m, err := decodeManifest(raw)
	if err != nil {
		return nil, err
	}
	if err := s.validateManifestJobCoherenceLocked(job, m); err != nil {
		return nil, err
	}
	return m, nil
}
