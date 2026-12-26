package docpack

// U3.3 preview-binding wiring tests: Go-side creation on preview
// completion, stored verification for apply/publish_clean, and
// consumption identity (stored hash). Synthetic bytes only.

import (
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

func redactGatePack(t *testing.T) (*Pack, string, string) {
	t.Helper()
	store, err := docstore.Open(docstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	pack := &Pack{store: store}
	principal := "alice@example.com"
	src, err := store.Put(docstore.PutRequest{
		Principal: principal, Data: []byte("%PDF-synthetic-source"),
		MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pack, principal, src.ArtifactID
}

func seedPreview(
	t *testing.T, pack *Pack, principal, sourceID string,
	targets []any,
) (string, string) {
	t.Helper()
	previewData := []byte("%PDF-synthetic-preview")
	previewID := docstore.ArtifactIDFor(previewData)
	hash, err := worker.ComputePreviewBindingHash(
		sourceID, "affected_pages", 300, true, targets)
	if err != nil {
		t.Fatal(err)
	}
	blobs := []docstore.ProducedBlob{{
		Data: previewData, MediaType: "application/pdf",
		Role: "preview", Label: "preview.pdf",
		Retention: docstore.RetentionEphemeralSensitive,
	}}
	args := map[string]any{
		"source": sourceID, "mode": "preview", "targets": targets,
	}
	result := map[string]any{
		"preview_artifact_id":  previewID,
		"preview_binding_hash": hash,
	}
	if err := attachPreviewBinding(
		"document_redact", args, blobs, result); err != nil {
		t.Fatal(err)
	}
	if blobs[0].PreviewBinding == nil {
		t.Fatal("attachPreviewBinding left binding nil")
	}
	if _, err := pack.store.Put(docstore.PutRequest{
		Principal: principal, Data: previewData,
		MediaType:      "application/pdf",
		Retention:      docstore.RetentionEphemeralSensitive,
		PreviewBinding: blobs[0].PreviewBinding,
	}); err != nil {
		t.Fatal(err)
	}
	return previewID, hash
}

func TestRedactPreviewGateApply(t *testing.T) {
	pack, principal, sourceID := redactGatePack(t)
	targets := []any{
		map[string]any{"kind": "text", "query": "SYNTHETIC-SECRET"},
	}
	previewID, hash := seedPreview(t, pack, principal, sourceID, targets)

	apply := map[string]any{
		"source": sourceID, "mode": "apply", "targets": targets,
		"preview_artifact_id":  previewID,
		"preview_binding_hash": hash,
	}
	consumeID, consumeHash, err := pack.verifyPreviewGate(
		principal, "document_redact", apply)
	if err != nil {
		t.Fatal(err)
	}
	if consumeID != previewID || consumeHash != hash {
		t.Fatalf("consume = %q/%q", consumeID, consumeHash)
	}

	// Altered targets, wrong hash, unknown preview, and another
	// principal all fail closed before a job exists.
	bad := map[string]any{
		"source": sourceID, "mode": "apply",
		"targets": []any{
			map[string]any{"kind": "text", "query": "OTHER"},
		},
		"preview_artifact_id":  previewID,
		"preview_binding_hash": hash,
	}
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_redact", bad); err == nil {
		t.Fatal("altered-target apply passed the preview gate")
	}
	badHash := map[string]any{
		"source": sourceID, "mode": "apply", "targets": targets,
		"preview_artifact_id":  previewID,
		"preview_binding_hash": strings.Repeat("0", 64),
	}
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_redact", badHash); err == nil {
		t.Fatal("wrong-hash apply passed the preview gate")
	}
	if _, _, err := pack.verifyPreviewGate(
		"bob@example.com", "document_redact", apply); err == nil {
		t.Fatal("cross-principal apply passed the preview gate")
	}
	noPreview := map[string]any{
		"source": sourceID, "mode": "apply", "targets": targets,
	}
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_redact", noPreview); err == nil {
		t.Fatal("preview-free text apply passed the preview gate")
	}

	// Explicit all-bbox apply needs no preview.
	bbox := map[string]any{
		"source": sourceID, "mode": "apply",
		"targets": []any{map[string]any{
			"kind": "bbox", "page": float64(1),
			"rect": []any{float64(0), float64(0), float64(10), float64(10)},
		}},
		"explicit_bboxes_only": true,
	}
	consumeID, consumeHash, err = pack.verifyPreviewGate(
		principal, "document_redact", bbox)
	if err != nil || consumeID != "" || consumeHash != "" {
		t.Fatalf("bbox gate = %q/%q/%v", consumeID, consumeHash, err)
	}

	// Consumption deletes exactly the bound ephemeral preview.
	if _, err := pack.store.DeletePreview(
		principal, previewID, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := pack.store.PreviewBinding(
		principal, previewID); err == nil {
		t.Fatal("preview binding survived consumption")
	}
}

func TestPublishCleanPreviewGateTranslation(t *testing.T) {
	pack, principal, sourceID := redactGatePack(t)
	targets := []any{
		map[string]any{"kind": "text", "query": "SYNTHETIC-SECRET"},
	}
	previewID, redactHash := seedPreview(
		t, pack, principal, sourceID, targets)
	publishHash, err := worker.ComputePublishCleanBindingHash(
		[]string{sourceID}, targets, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{
		"recipe": "publish_clean",
		"inputs": []any{sourceID},
		"params": map[string]any{
			"redact_targets":       targets,
			"preview_artifact_id":  previewID,
			"preview_binding_hash": publishHash,
		},
	}
	consumeID, consumeHash, err := pack.verifyPreviewGate(
		principal, "document_pipeline", args)
	if err != nil {
		t.Fatal(err)
	}
	// Consumption uses the STORED (redact) hash, not the client
	// publish hash: DeletePreview compares against the grant.
	if consumeID != previewID || consumeHash != redactHash {
		t.Fatalf("consume = %q/%q, want stored hash", consumeID, consumeHash)
	}
	if _, err := pack.store.DeletePreview(
		principal, consumeID, consumeHash); err != nil {
		t.Fatal(err)
	}
}

func TestPublishCleanPreviewGateRejects(t *testing.T) {
	pack, principal, sourceID := redactGatePack(t)
	targets := []any{
		map[string]any{"kind": "text", "query": "SYNTHETIC-SECRET"},
	}
	previewID, _ := seedPreview(t, pack, principal, sourceID, targets)
	other, err := pack.store.Put(docstore.PutRequest{
		Principal: principal, Data: []byte("%PDF-other"),
		MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	mkArgs := func(inputs []any, hash string, overrides map[string]any) map[string]any {
		args := map[string]any{
			"recipe": "publish_clean",
			"inputs": inputs,
			"params": map[string]any{
				"redact_targets":       targets,
				"preview_artifact_id":  previewID,
				"preview_binding_hash": hash,
			},
		}
		if overrides != nil {
			args["overrides"] = overrides
		}
		return args
	}
	// Multi-input cannot ride a single-input preview.
	multiHash, err := worker.ComputePublishCleanBindingHash(
		[]string{sourceID, other.ArtifactID}, targets, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_pipeline",
		mkArgs([]any{sourceID, other.ArtifactID}, multiHash, nil),
	); err == nil {
		t.Fatal("multi-input publish_clean passed a single preview")
	}
	// Overrides cannot ride a document_redact preview.
	overrides := map[string]any{
		"field_overrides": map[string]any{"name": "x"},
	}
	overrideHash, err := worker.ComputePublishCleanBindingHash(
		[]string{sourceID}, targets, overrides)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_pipeline",
		mkArgs([]any{sourceID}, overrideHash, overrides),
	); err == nil {
		t.Fatal("override publish_clean passed a redact preview")
	}
	// Wrong publish hash fails.
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_pipeline",
		mkArgs([]any{sourceID}, strings.Repeat("0", 64), nil),
	); err == nil {
		t.Fatal("wrong publish hash passed the preview gate")
	}
	// No targets: no gate.
	plain := map[string]any{
		"recipe": "publish_clean",
		"inputs": []any{sourceID},
		"params": map[string]any{},
	}
	if id, hash, err := pack.verifyPreviewGate(
		principal, "document_pipeline", plain,
	); err != nil || id != "" || hash != "" {
		t.Fatalf("plain publish_clean gate = %q/%q/%v", id, hash, err)
	}
}

func TestAttachPreviewBindingRejectsMismatch(t *testing.T) {
	_, _, sourceID := redactGatePack(t)
	targets := []any{
		map[string]any{"kind": "text", "query": "SYNTHETIC-SECRET"},
	}
	previewData := []byte("%PDF-synthetic-preview")
	blobs := []docstore.ProducedBlob{{
		Data: previewData, MediaType: "application/pdf",
		Role: "preview", Label: "preview.pdf",
		Retention: docstore.RetentionEphemeralSensitive,
	}}
	args := map[string]any{
		"source": sourceID, "mode": "preview", "targets": targets,
	}
	badResult := map[string]any{
		"preview_artifact_id":  docstore.ArtifactIDFor(previewData),
		"preview_binding_hash": strings.Repeat("0", 64),
	}
	if err := attachPreviewBinding(
		"document_redact", args, blobs, badResult); err == nil {
		t.Fatal("mismatched worker binding hash was attached")
	}
	if blobs[0].PreviewBinding != nil {
		t.Fatal("binding attached despite mismatch")
	}
}

// Probe 5 (U3.3 review): an expired preview authorizes nothing.
// The binding lookup must apply the ephemeral TTL even before
// ReapExpired runs, so apply after expiry fails the gate.
func TestRedactPreviewGateRejectsExpiredPreview(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	store, err := docstore.Open(docstore.Config{
		Dir:          t.TempDir(),
		Now:          func() time.Time { return now },
		EphemeralTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	pack := &Pack{store: store}
	principal := "alice@example.com"
	src, err := store.Put(docstore.PutRequest{
		Principal: principal, Data: []byte("%PDF-synthetic-source"),
		MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	targets := []any{
		map[string]any{"kind": "text", "query": "SYNTHETIC-SECRET"},
	}
	previewID, hash := seedPreview(t, pack, principal, src.ArtifactID, targets)
	apply := map[string]any{
		"source": src.ArtifactID, "mode": "apply", "targets": targets,
		"preview_artifact_id":  previewID,
		"preview_binding_hash": hash,
	}
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_redact", apply,
	); err != nil {
		t.Fatalf("unexpired preview rejected: %v", err)
	}
	// Past the 1h ephemeral TTL, not yet reaped: gate must fail.
	now = now.Add(2 * time.Hour)
	if _, err := store.PreviewBinding(principal, previewID); err == nil {
		t.Fatal("expired preview binding still returned")
	}
	if _, _, err := pack.verifyPreviewGate(
		principal, "document_redact", apply,
	); err == nil {
		t.Fatal("expired preview passed the apply gate")
	}
}
