package docpack

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/pack"
)

// U4.2 extension backend: adapts the docstore artifact/job store
// (the plan's internal/jobs, as built) to the mcpserver resources/
// prompts/tasks surface. Every method enforces the same
// per-principal grant ACL as the tools by delegating to docstore,
// whose ErrNotFound deliberately also covers ACL denials, and
// disabled_tools gates the extension exactly as it gates the
// tools so it cannot be bypassed: job_status/job_cancel gate the
// task methods, and disabling every document read tool disables
// resources/prompts too (ResourcesPromptsDisabled).

var _ mcpserver.ExtensionBackend = (*Pack)(nil)

// ResourcesPromptsDisabled is the mcpserver gate for the
// resources/prompts surface: true when disabled_tools removes
// every document read tool on this instance. The list/read
// methods below enforce it again (defense in depth), so artifact
// and manifest bytes never cross while it holds even if a caller
// reaches the backend directly.
func (p *Pack) ResourcesPromptsDisabled() bool {
	if p == nil {
		return true
	}
	return pack.AllReadToolsDisabled(p.cfg.DisabledTools)
}

func mapExtensionError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, docstore.ErrNotFound):
		return mcpserver.ErrExtensionNotFound
	case errors.Is(err, docstore.ErrValidation):
		// Validation failures on read paths are malformed or
		// corrupt records; report them as not-found rather than
		// echoing store prose that may carry host paths.
		return mcpserver.ErrExtensionNotFound
	default:
		return err
	}
}

func (p *Pack) extensionStore() (*docstore.Store, error) {
	if p == nil || p.store == nil {
		return nil, mcpserver.ErrExtensionUnavailable
	}
	return p.store, nil
}

func (p *Pack) ListArtifacts(_ context.Context, principal string, limit int) ([]mcpserver.ArtifactResource, error) {
	store, err := p.extensionStore()
	if err != nil {
		return nil, err
	}
	if p.ResourcesPromptsDisabled() {
		return nil, mcpserver.ErrExtensionDisabled
	}
	summaries, err := store.List(principal, "", limit)
	if err != nil {
		return nil, mapExtensionError(err)
	}
	san := NewSanitizer(p.baseForbiddenTerms())
	out := make([]mcpserver.ArtifactResource, 0, len(summaries))
	for _, sum := range summaries {
		out = append(out, mcpserver.ArtifactResource{
			ArtifactID: sum.ArtifactID,
			Name:       san.SanitizeProducedLabel(sum.Label),
			MIMEType:   san.SanitizeMediaType(sum.MediaType),
			SizeBytes:  sum.Bytes,
		})
	}
	return out, nil
}

func (p *Pack) ReadArtifact(_ context.Context, principal, artifactID string, maxBytes int64) (*mcpserver.ArtifactContent, error) {
	store, err := p.extensionStore()
	if err != nil {
		return nil, err
	}
	if p.ResourcesPromptsDisabled() {
		return nil, mcpserver.ErrExtensionDisabled
	}
	// Info ACL-checks and reports the recorded size, so an
	// over-cap artifact is refused before its bytes are read.
	info, err := store.Info(principal, artifactID)
	if err != nil {
		return nil, mapExtensionError(err)
	}
	if info.Bytes > maxBytes {
		return nil, mcpserver.ErrExtensionTooLarge
	}
	data, sum, err := store.Read(principal, artifactID)
	if err != nil {
		return nil, mapExtensionError(err)
	}
	if int64(len(data)) > maxBytes {
		return nil, mcpserver.ErrExtensionTooLarge
	}
	san := NewSanitizer(p.baseForbiddenTerms())
	return &mcpserver.ArtifactContent{
		Data:     data,
		MIMEType: san.SanitizeMediaType(sum.MediaType),
	}, nil
}

func (p *Pack) ListManifests(_ context.Context, principal string, limit int) ([]mcpserver.ManifestResource, error) {
	store, err := p.extensionStore()
	if err != nil {
		return nil, err
	}
	if p.ResourcesPromptsDisabled() {
		return nil, mcpserver.ErrExtensionDisabled
	}
	// Scan a bounded window of recent jobs and keep those with a
	// committed manifest artifact; the manifest read itself
	// re-checks visibility and existence.
	jobs, err := store.ListJobs(principal, "", limit*4)
	if err != nil {
		return nil, mapExtensionError(err)
	}
	out := make([]mcpserver.ManifestResource, 0, limit)
	for _, job := range jobs {
		if job.ManifestArtifactID == "" {
			continue
		}
		out = append(out, mcpserver.ManifestResource{JobID: job.JobID, Tool: job.Tool})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (p *Pack) ReadManifest(_ context.Context, principal, jobID string, maxBytes int64) ([]byte, error) {
	store, err := p.extensionStore()
	if err != nil {
		return nil, err
	}
	if p.ResourcesPromptsDisabled() {
		return nil, mcpserver.ErrExtensionDisabled
	}
	manifest, err := store.ReadManifest(principal, jobID)
	if err != nil {
		return nil, mapExtensionError(err)
	}
	san := NewSanitizer(p.baseForbiddenTerms())
	data, err := json.Marshal(san.SanitizeManifest(manifest))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, mcpserver.ErrExtensionTooLarge
	}
	return data, nil
}

// jobTask shapes one store job for the tasks adapter. Terminal
// payloads reuse formatSingleJobStatus, so a task result carries
// exactly the job_status contract (outputs, review items,
// truncation spill, structured error) and nothing the tool would
// have withheld.
func (p *Pack) jobTask(principal string, job *docstore.Job) (*mcpserver.JobTask, error) {
	task := &mcpserver.JobTask{
		JobID:     job.JobID,
		State:     job.State,
		Tool:      job.Tool,
		CreatedAt: job.CreatedAt,
		UpdatedAt: job.UpdatedAt,
		Done:      job.Done,
		Total:     job.Total,
		Stage:     job.Stage,
	}
	switch job.State {
	case docstore.StateCompleted, docstore.StateFailed:
		payload, err := p.formatSingleJobStatus(principal, job)
		if err != nil {
			return nil, err
		}
		task.Result = payload
		task.IsError = job.State == docstore.StateFailed
	case docstore.StateCancelled:
		san := NewSanitizer(p.baseForbiddenTerms())
		task.Reason = san.SanitizeString(job.Reason, 256, "")
	}
	return task, nil
}

func (p *Pack) GetJob(_ context.Context, principal, jobID string) (*mcpserver.JobTask, error) {
	store, err := p.extensionStore()
	if err != nil {
		return nil, err
	}
	if p.cfg.DisabledTools["job_status"] {
		return nil, mcpserver.ErrExtensionDisabled
	}
	job, err := store.GetJob(principal, jobID)
	if err != nil {
		return nil, mapExtensionError(err)
	}
	return p.jobTask(principal, job)
}

func (p *Pack) CancelJob(ctx context.Context, principal, jobID string) (*mcpserver.JobTask, error) {
	if _, err := p.extensionStore(); err != nil {
		return nil, err
	}
	if p.cfg.DisabledTools["job_cancel"] {
		return nil, mcpserver.ErrExtensionDisabled
	}
	job, _, _, err := p.cancelJob(ctx, principal, jobID, "")
	if err != nil {
		return nil, mapExtensionError(err)
	}
	return p.jobTask(principal, job)
}
