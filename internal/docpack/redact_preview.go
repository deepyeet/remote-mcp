package docpack

// U3.3 preview-binding wiring: creation, stored verification, and
// consumption for document_redact and publish_clean.
//
// Creation: a document_redact(mode=preview) job's produced preview
// blob gets a StoredPreviewBinding constructed Go-side from the
// job args (never from worker-claimed targets), after checking the
// worker result's preview_artifact_id / preview_binding_hash match
// the blob bytes and the Go-computed binding hash. The binding
// rides the ephemeral_sensitive grant (1 h TTL).
//
// Verification: apply / publish_clean look the stored binding up
// by preview_artifact_id in the caller's grants and verify every
// identifying field against it before a job is submitted; the
// client hash alone is never trusted (R4-1). explicit_bboxes_only
// with all-bbox targets is the only preview-free path.
//
// publish_clean translation: the frozen pipeline binding hashes
// inputs+targets+overrides, but the only preview-producing tool is
// document_redact, whose binding hashes source+scope+dpi+re_ocr+
// targets. A stored document_pipeline binding verifies directly.
// A stored document_redact binding verifies for publish_clean iff
// it previewed exactly the sole pipeline input at the publish
// defaults (affected_pages/300/re_ocr=true) with the same
// normalized targets (proven by recomputing the redact binding
// hash over the pipeline targets), overrides are empty, and the
// client hash equals the publish_clean binding hash. Anything
// else (multi-input, overrides, non-default scope/dpi/re_ocr)
// fails closed; use explicit bboxes or redact per input first.
//
// Consumption: after a successful apply/publish_clean commit the
// handler hard-deletes the preview grant (DeletePreview with the
// STORED hash, which for the translated publish_clean path is the
// redact hash, not the client publish hash).

import (
	"encoding/json"
	"fmt"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

func redactStringArg(args map[string]any, key string) string {
	s, _ := args[key].(string)
	return s
}

func redactBoolArg(args map[string]any, key string, def bool) bool {
	if v, ok := args[key].(bool); ok {
		return v
	}
	return def
}

func redactIntArg(args map[string]any, key string, def int) int {
	switch v := args[key].(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	}
	return def
}

func redactTargetsArg(value any) ([]any, bool) {
	targets, ok := value.([]any)
	return targets, ok && len(targets) > 0
}

func allBboxTargets(targets []any) bool {
	if len(targets) == 0 {
		return false
	}
	for _, raw := range targets {
		m, ok := raw.(map[string]any)
		if !ok || m["kind"] != "bbox" {
			return false
		}
	}
	return true
}

func cloneTargets(targets []any) []any {
	raw, err := json.Marshal(targets)
	if err != nil {
		return nil
	}
	var out []any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// verifyPreviewGate checks the stored preview binding for an
// apply/publish_clean submission. It returns the preview id and
// STORED hash to consume (hard-delete) after a successful commit,
// or empty strings when no preview is consumed. A non-nil error
// refuses the submission before any job is created.
func (p *Pack) verifyPreviewGate(principal, tool string, workerArgs map[string]any) (string, string, error) {
	switch tool {
	case "document_redact":
		if redactStringArg(workerArgs, "mode") != "apply" {
			return "", "", nil
		}
		targets, ok := redactTargetsArg(workerArgs["targets"])
		if !ok {
			return "", "", fmt.Errorf("document_redact apply requires targets")
		}
		previewID := redactStringArg(workerArgs, "preview_artifact_id")
		clientHash := redactStringArg(workerArgs, "preview_binding_hash")
		if redactBoolArg(workerArgs, "explicit_bboxes_only", false) && allBboxTargets(targets) {
			if previewID == "" {
				return "", "", nil
			}
			// A supplied preview is still verified and consumed.
		}
		stored, err := p.store.PreviewBinding(principal, previewID)
		if err != nil {
			return "", "", fmt.Errorf("preview artifact not found or not a bound preview")
		}
		err = worker.VerifyApplyAgainstStoredPreviewBinding(
			map[string]worker.StoredPreviewBinding{previewID: *stored},
			previewID,
			clientHash,
			redactStringArg(workerArgs, "source"),
			redactStringArg(workerArgs, "scope"),
			redactIntArg(workerArgs, "dpi", 0),
			redactBoolArg(workerArgs, "re_ocr", true),
			targets,
		)
		if err != nil {
			return "", "", err
		}
		return previewID, stored.PreviewBindingHash, nil

	case "document_pipeline":
		if redactStringArg(workerArgs, "recipe") != "publish_clean" {
			return "", "", nil
		}
		params, _ := workerArgs["params"].(map[string]any)
		if params == nil {
			return "", "", nil
		}
		targets, ok := redactTargetsArg(params["redact_targets"])
		if !ok {
			return "", "", nil
		}
		previewID := redactStringArg(params, "preview_artifact_id")
		clientHash := redactStringArg(params, "preview_binding_hash")
		if redactBoolArg(params, "explicit_bboxes_only", false) && allBboxTargets(targets) {
			if previewID == "" {
				return "", "", nil
			}
		}
		inputs := stringListArg(workerArgs["inputs"])
		overrides, _ := workerArgs["overrides"].(map[string]any)
		stored, err := p.store.PreviewBinding(principal, previewID)
		if err != nil {
			return "", "", fmt.Errorf("preview artifact not found or not a bound preview")
		}
		switch stored.Tool {
		case "document_pipeline":
			err = worker.VerifyPublishCleanAgainstStoredPreviewBinding(
				map[string]worker.StoredPreviewBinding{previewID: *stored},
				previewID, clientHash, inputs, targets, overrides,
			)
			if err != nil {
				return "", "", err
			}
			return previewID, stored.PreviewBindingHash, nil
		case "document_redact":
			if err := verifyPublishCleanAgainstRedactPreview(
				stored, previewID, clientHash, inputs, targets, overrides,
			); err != nil {
				return "", "", err
			}
			return previewID, stored.PreviewBindingHash, nil
		default:
			return "", "", fmt.Errorf("stored preview binding tool mismatch")
		}
	}
	return "", "", nil
}

func overridesEmpty(overrides map[string]any) bool {
	for _, value := range overrides {
		if m, ok := value.(map[string]any); ok {
			if len(m) > 0 {
				return false
			}
			continue
		}
		if value != nil {
			return false
		}
	}
	return true
}

func verifyPublishCleanAgainstRedactPreview(
	stored *worker.StoredPreviewBinding,
	previewID, clientHash string,
	inputs []string,
	targets []any,
	overrides map[string]any,
) error {
	if stored.PreviewArtifactID != previewID {
		return fmt.Errorf("stored preview binding id mismatch")
	}
	if err := worker.ValidateStoredPreviewBinding(*stored); err != nil {
		return err
	}
	if len(inputs) != 1 || inputs[0] != stored.SourceArtifactID {
		return fmt.Errorf(
			"publish_clean preview covers exactly its sole input; " +
				"redact multi-input batches per input or use explicit bboxes")
	}
	if !overridesEmpty(overrides) {
		return fmt.Errorf(
			"publish_clean overrides cannot ride a document_redact preview")
	}
	scope := stored.Scope
	if scope == "" {
		scope = "affected_pages"
	}
	dpi := stored.DPI
	if dpi == 0 {
		dpi = 300
	}
	if scope != "affected_pages" || dpi != 300 || !stored.ReOCR {
		return fmt.Errorf(
			"publish_clean redaction uses affected_pages/300/re_ocr=true; " +
				"preview was created with different parameters")
	}
	// Same normalized targets, proven by the redact binding hash.
	redactHash, err := worker.ComputePreviewBindingHash(
		inputs[0], scope, dpi, true, targets)
	if err != nil {
		return err
	}
	if err := worker.VerifyPreviewBinding(
		stored.PreviewBindingHash, redactHash); err != nil {
		return fmt.Errorf("publish_clean targets do not match previewed targets")
	}
	// Client hash binds inputs+targets+overrides for the pipeline.
	return worker.VerifyPublishCleanBinding(
		clientHash, inputs, targets, overrides)
}

// attachPreviewBinding binds a document_redact preview blob to its
// job args. No-op for every other tool/mode. A preview job whose
// worker result does not match the blob/binding fails the job
// instead of granting an unbound (or wrongly bound) preview.
func attachPreviewBinding(
	tool string,
	workerArgs map[string]any,
	blobs []docstore.ProducedBlob,
	result map[string]any,
) error {
	if tool != "document_redact" ||
		redactStringArg(workerArgs, "mode") != "preview" {
		return nil
	}
	targets, ok := redactTargetsArg(workerArgs["targets"])
	if !ok {
		return fmt.Errorf("preview job has no targets")
	}
	source := redactStringArg(workerArgs, "source")
	scope := redactStringArg(workerArgs, "scope")
	if scope == "" {
		scope = "affected_pages"
	}
	dpi := redactIntArg(workerArgs, "dpi", 0)
	if dpi == 0 {
		dpi = 300
	}
	reOCR := redactBoolArg(workerArgs, "re_ocr", true)
	hash, err := worker.ComputePreviewBindingHash(
		source, scope, dpi, reOCR, targets)
	if err != nil {
		return err
	}
	if redactStringArg(result, "preview_binding_hash") != hash {
		return fmt.Errorf("worker preview binding hash mismatch")
	}
	previewID := redactStringArg(result, "preview_artifact_id")
	for i := range blobs {
		if blobs[i].Role != "preview" {
			continue
		}
		if docstore.ArtifactIDFor(blobs[i].Data) != previewID {
			return fmt.Errorf("worker preview artifact id mismatch")
		}
		if blobs[i].Retention != docstore.RetentionEphemeralSensitive {
			return fmt.Errorf("preview blob is not ephemeral_sensitive")
		}
		blobs[i].PreviewBinding = &worker.StoredPreviewBinding{
			Tool:               "document_redact",
			PreviewArtifactID:  previewID,
			PreviewBindingHash: hash,
			SourceArtifactID:   source,
			Scope:              scope,
			DPI:                dpi,
			ReOCR:              reOCR,
			Targets:            cloneTargets(targets),
		}
		return nil
	}
	return fmt.Errorf("preview job produced no preview artifact")
}
