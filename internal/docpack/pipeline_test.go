//go:build linux

// U2.6 document_pipeline review-resume tests: parent hash match
// (same recipe + ordered unique inputs), manifest lineage, and
// generic rejection of mismatched / cross-principal / non-pipeline
// parents before any worker dispatch. Synthetic inputs only.
package docpack

import (
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

func pipelineFakeWorker(t *testing.T) (*fakeDocWorker, *atomic.Value) {
	t.Helper()
	var dsDir atomic.Value
	outBytes := []byte("%PDF-1.7\npipeline output\n%%EOF\n")
	manBytes := []byte(`{"schema":"document_pipeline.manifest.v1"}`)
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		dir := dsDir.Load().(string)
		var args map[string]any
		_ = json.Unmarshal(req.Args, &args)
		recipe, _ := args["recipe"].(string)
		out := stage(dir, req, "out.pdf", outBytes, "application/pdf")
		out.Role = "output"
		out.Label = "out.pdf"
		man := stage(dir, req, "pipeline-manifest.json", manBytes, "application/json")
		man.Role = "manifest"
		man.Label = "pipeline-manifest.json"
		respond(conn, req, map[string]any{
			"job_id": req.JobID, "state": "completed", "recipe": recipe,
			"partial":              false,
			"output_artifact_id":   "sha256:" + out.SHA256,
			"manifest_artifact_id": "sha256:" + man.SHA256,
			"steps_done":           1, "steps_total": 1, "needs_review": true,
			"review_items": []any{map[string]any{
				"item_id": "kv-total", "stage": "kv",
				"reason": "receipt_kv_review: total", "severity": "blocking",
				"field_name": "total",
			}},
			"content_warning": "untrusted_document_text",
		}, out, man)
	})
	return fw, &dsDir
}

func TestPipelineResumeParentHashMatch(t *testing.T) {
	fw, dsDir := pipelineFakeWorker(t)
	env := newTestEnv(t, fw.sockPath, nil)
	dsDir.Store(env.docstoreDir)
	inputA := putOrigin(t, env, []byte("%PDF-1.7\nreceipt a\n%%EOF\n"), "application/pdf")
	inputB := putOrigin(t, env, []byte("%PDF-1.7\nreceipt b\n%%EOF\n"), "application/pdf")

	call := func(principal, args string) protocol.Result {
		t.Helper()
		return env.callAudited(t, principal, protocol.AccessFull, "document_pipeline", args)
	}
	parent := jobResult(t, call(alice, fmt.Sprintf(
		`{"recipe":"receipt_archive","inputs":[%q,%q],"wait_ms":3000}`,
		inputA, inputB)))
	if parent["state"] != "completed" {
		t.Fatalf("parent not completed: %v", parent)
	}
	parentID := parent["job_id"].(string)
	// Same recipe + same ordered inputs + overrides resumes, and
	// the child manifest records lineage.
	child := jobResult(t, call(alice, fmt.Sprintf(
		`{"recipe":"receipt_archive","inputs":[%q,%q],"resume_from_job":%q,"overrides":{"field_overrides":{"0.merchant":"Zebra Crossing Books KK"}},"wait_ms":3000}`,
		inputA, inputB, parentID)))
	if child["state"] != "completed" {
		t.Fatalf("resume child not completed: %v", child)
	}
	manifest, err := env.pack.Store().ReadManifest(alice, child["job_id"].(string))
	if err != nil {
		t.Fatalf("ReadManifest child: %v", err)
	}
	if manifest.ResumedFromJobID != parentID {
		t.Fatalf("child manifest ResumedFromJobID = %q, want %q",
			manifest.ResumedFromJobID, parentID)
	}
	if len(manifest.Inputs) != 2 ||
		manifest.Inputs[0].ArtifactID != inputA ||
		manifest.Inputs[1].ArtifactID != inputB {
		t.Fatalf("child manifest inputs = %+v", manifest.Inputs)
	}

	reject := func(name, principal, args string) {
		t.Helper()
		before := fw.reqCount.Load()
		res := call(principal, args)
		if res.StructError == nil || res.StructError.ErrorCode != "validation_failed" {
			t.Fatalf("%s: got %+v, want validation_failed", name, res.StructError)
		}
		if fw.reqCount.Load() != before {
			t.Fatalf("%s: worker dispatched despite resume rejection", name)
		}
	}
	// Different inputs.
	reject("different inputs", alice, fmt.Sprintf(
		`{"recipe":"receipt_archive","inputs":[%q],"resume_from_job":%q,"wait_ms":3000}`,
		inputA, parentID))
	// Same inputs, wrong order (index overrides depend on order).
	reject("reordered inputs", alice, fmt.Sprintf(
		`{"recipe":"receipt_archive","inputs":[%q,%q],"resume_from_job":%q,"wait_ms":3000}`,
		inputB, inputA, parentID))
	// Different recipe.
	reject("different recipe", alice, fmt.Sprintf(
		`{"recipe":"tax_evidence_pack","inputs":[%q,%q],"resume_from_job":%q,"wait_ms":3000}`,
		inputA, inputB, parentID))
	// Cross-principal parent (bob owns the same inputs, not the job).
	for _, data := range []string{"%PDF-1.7\nreceipt a\n%%EOF\n", "%PDF-1.7\nreceipt b\n%%EOF\n"} {
		if _, err := env.pack.Store().Put(docstore.PutRequest{
			Principal: "node:bob", Data: []byte(data),
			MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
		}); err != nil {
			t.Fatal(err)
		}
	}
	reject("cross-principal parent", "node:bob", fmt.Sprintf(
		`{"recipe":"receipt_archive","inputs":[%q,%q],"resume_from_job":%q,"wait_ms":3000}`,
		inputA, inputB, parentID))
	// Unknown parent.
	reject("unknown parent", alice, fmt.Sprintf(
		`{"recipe":"receipt_archive","inputs":[%q,%q],"resume_from_job":"job_missing99","wait_ms":3000}`,
		inputA, inputB))
}
