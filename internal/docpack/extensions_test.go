package docpack

import (
	"context"
	"errors"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/pack"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// U4.2 adapter tests against a real docstore: per-principal ACLs,
// byte caps, disabled_tools gating and cancel delegation.
func TestExtensionBackendACLAndCaps(t *testing.T) {
	store, err := docstore.Open(docstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	pack := &Pack{store: store, active: map[string]*activeJob{}}
	ctx := context.Background()
	alice, bob := "alice@example.com", "bob@example.com"

	put, err := store.Put(docstore.PutRequest{
		Principal: alice, Data: []byte("alice document"),
		MediaType: "text/plain", Retention: docstore.RetentionOrigin,
		Label: "notes.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := store.Submit(docstore.SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": put.ArtifactID},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := sub.Job.JobID

	// Listing is principal-scoped.
	list, err := pack.ListArtifacts(ctx, alice, 10)
	if err != nil || len(list) != 1 || list[0].ArtifactID != put.ArtifactID {
		t.Fatalf("alice ListArtifacts = %+v err=%v", list, err)
	}
	if list, err := pack.ListArtifacts(ctx, bob, 10); err != nil || len(list) != 0 {
		t.Fatalf("bob ListArtifacts = %+v err=%v", list, err)
	}
	// Reads enforce ACL + cap.
	content, err := pack.ReadArtifact(ctx, alice, put.ArtifactID, 1024)
	if err != nil || string(content.Data) != "alice document" {
		t.Fatalf("alice ReadArtifact = %+v err=%v", content, err)
	}
	if _, err := pack.ReadArtifact(ctx, alice, put.ArtifactID, 4); !errors.Is(err, mcpserver.ErrExtensionTooLarge) {
		t.Fatalf("over-cap ReadArtifact err = %v", err)
	}
	if _, err := pack.ReadArtifact(ctx, bob, put.ArtifactID, 1024); !errors.Is(err, mcpserver.ErrExtensionNotFound) {
		t.Fatalf("bob ReadArtifact err = %v, want not-found (no oracle)", err)
	}
	// Manifest for a queued job is not readable yet.
	if _, err := pack.ReadManifest(ctx, alice, jobID, 1<<20); !errors.Is(err, mcpserver.ErrExtensionNotFound) {
		t.Fatalf("queued ReadManifest err = %v", err)
	}
	if manifests, err := pack.ListManifests(ctx, alice, 10); err != nil || len(manifests) != 0 {
		t.Fatalf("ListManifests = %+v err=%v", manifests, err)
	}
	// Job visibility + cancel delegation.
	job, err := pack.GetJob(ctx, alice, jobID)
	if err != nil || job.State != docstore.StateQueued {
		t.Fatalf("alice GetJob = %+v err=%v", job, err)
	}
	if _, err := pack.GetJob(ctx, bob, jobID); !errors.Is(err, mcpserver.ErrExtensionNotFound) {
		t.Fatalf("bob GetJob err = %v", err)
	}
	if _, err := pack.CancelJob(ctx, bob, jobID); !errors.Is(err, mcpserver.ErrExtensionNotFound) {
		t.Fatalf("bob CancelJob err = %v", err)
	}
	// disabled_tools gates task methods like the tools.
	pack.cfg.DisabledTools = map[string]bool{"job_status": true, "job_cancel": true}
	if _, err := pack.GetJob(ctx, alice, jobID); !errors.Is(err, mcpserver.ErrExtensionDisabled) {
		t.Fatalf("disabled GetJob err = %v", err)
	}
	if _, err := pack.CancelJob(ctx, alice, jobID); !errors.Is(err, mcpserver.ErrExtensionDisabled) {
		t.Fatalf("disabled CancelJob err = %v", err)
	}
	pack.cfg.DisabledTools = nil
	cancelled, err := pack.CancelJob(ctx, alice, jobID)
	if err != nil || cancelled.State != docstore.StateCancelled {
		t.Fatalf("alice CancelJob = %+v err=%v", cancelled, err)
	}
	// Nil pack fails closed as unavailable, never panics.
	var nilPack *Pack
	if _, err := nilPack.GetJob(ctx, alice, jobID); !errors.Is(err, mcpserver.ErrExtensionUnavailable) {
		t.Fatalf("nil pack GetJob err = %v", err)
	}
}

// A1: disabling every document read tool disables the resources
// backend too (defense in depth behind the mcpserver gate);
// leaving even one read tool enabled keeps it live.
func TestExtensionBackendResourcesPromptsDisabledGate(t *testing.T) {
	store, err := docstore.Open(docstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	p := &Pack{store: store, active: map[string]*activeJob{}}
	ctx := context.Background()
	alice := "alice@example.com"
	put, err := store.Put(docstore.PutRequest{
		Principal: alice, Data: []byte("alice document"),
		MediaType: "text/plain", Retention: docstore.RetentionOrigin,
		Label: "notes.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := store.Submit(docstore.SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": put.ArtifactID},
	})
	if err != nil {
		t.Fatal(err)
	}
	disabled := map[string]bool{}
	for _, tool := range pack.Tools() {
		if tool.Access == protocol.AccessRead {
			disabled[tool.Name] = true
		}
	}
	p.cfg.DisabledTools = disabled
	if !p.ResourcesPromptsDisabled() {
		t.Fatal("all read tools disabled but ResourcesPromptsDisabled is false")
	}
	if _, err := p.ListArtifacts(ctx, alice, 10); !errors.Is(err, mcpserver.ErrExtensionDisabled) {
		t.Fatalf("disabled ListArtifacts err = %v", err)
	}
	if _, err := p.ReadArtifact(ctx, alice, put.ArtifactID, 1024); !errors.Is(err, mcpserver.ErrExtensionDisabled) {
		t.Fatalf("disabled ReadArtifact err = %v", err)
	}
	if _, err := p.ListManifests(ctx, alice, 10); !errors.Is(err, mcpserver.ErrExtensionDisabled) {
		t.Fatalf("disabled ListManifests err = %v", err)
	}
	if _, err := p.ReadManifest(ctx, alice, sub.Job.JobID, 1<<20); !errors.Is(err, mcpserver.ErrExtensionDisabled) {
		t.Fatalf("disabled ReadManifest err = %v", err)
	}
	// One read tool back on: surface live again.
	delete(disabled, "document_inspect")
	if p.ResourcesPromptsDisabled() {
		t.Fatal("one read tool enabled but ResourcesPromptsDisabled is true")
	}
	content, err := p.ReadArtifact(ctx, alice, put.ArtifactID, 1024)
	if err != nil || string(content.Data) != "alice document" {
		t.Fatalf("re-enabled ReadArtifact = %+v err=%v", content, err)
	}
	var nilPack *Pack
	if !nilPack.ResourcesPromptsDisabled() {
		t.Fatal("nil pack must fail closed as resources/prompts disabled")
	}
}
