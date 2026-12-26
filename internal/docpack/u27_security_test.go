//go:build linux

// U2.7 Part 1 security gate tests: R4 manifest lineage fail-closed,
// field-override C-A2 numeric/short-generic usability (distinctive
// values stay secret), and document access fail-closed. Synthetic
// inputs only; no private receipts.
package docpack

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// R4: buildManifest must error, not silently drop, when a manifest
// input cannot be resolved for the principal (deleted/revoked
// mid-job or cross-principal). A subset manifest would break
// resume parent-hash matching and index-keyed overrides.
func TestU27BuildManifestFailsClosedOnUnresolvableInput(t *testing.T) {
	fw, dsDir := pipelineFakeWorker(t)
	env := newTestEnv(t, fw.sockPath, nil)
	dsDir.Store(env.docstoreDir)
	known := putOrigin(t, env, []byte("%PDF-1.7\nreceipt a\n%%EOF\n"), "application/pdf")
	missing := "sha256:" + strings.Repeat("0", 64)

	d := asyncDispatch{
		jobID:     "job_u27r4test",
		principal: alice,
		tool:      "document_pipeline",
		recipe:    "receipt_archive",
		workerArgs: map[string]any{
			"recipe": "receipt_archive",
			"inputs": []any{known, missing},
		},
		inputRefs: []string{known, missing},
	}
	now := time.Now()
	manifest, err := env.pack.buildManifest(d, nil, now, now, nil, nil)
	if err == nil {
		t.Fatalf("buildManifest with unresolvable input: manifest=%+v err=nil, want fail-closed error", manifest)
	}
	if manifest != nil {
		t.Fatalf("buildManifest returned partial manifest %+v alongside error", manifest)
	}

	// Exact lineage when every input resolves.
	d.workerArgs["inputs"] = []any{known}
	d.inputRefs = []string{known}
	manifest, err = env.pack.buildManifest(d, nil, now, now, nil, nil)
	if err != nil {
		t.Fatalf("buildManifest resolvable input: %v", err)
	}
	if len(manifest.Inputs) != 1 || manifest.Inputs[0].ArtifactID != known {
		t.Fatalf("manifest inputs = %+v, want exactly [%s]", manifest.Inputs, known)
	}
}

// C-A2 adjudication: numeric and short-generic field_override
// values are not secret sentinels; distinctive values and
// form_fill values still are.
func TestU27FieldOverrideSentinelExemption(t *testing.T) {
	secret, _ := ExtractFormFieldSentinelGroups("document_pipeline", map[string]any{
		"overrides": map[string]any{"field_overrides": map[string]any{
			"0.total":    json.Number("1100.55"),
			"0.merchant": "Shop",
			"0.date":     "2026-12-20",
			"1.merchant": "Zebra Crossing Books KK",
			"1.note":     "distinctive-secret-value",
		}},
	})
	joined := strings.Join(secret, "|")
	for _, exempt := range []string{"1100.55", "Shop", "2026-12-20"} {
		if strings.Contains(joined, exempt) {
			t.Fatalf("field_override value %q still a secret sentinel: %v", exempt, secret)
		}
	}
	for _, kept := range []string{"Zebra Crossing Books KK", "distinctive-secret-value"} {
		if !strings.Contains(joined, kept) {
			t.Fatalf("distinctive field_override value %q dropped from secret sentinels: %v", kept, secret)
		}
	}
	// form_fill values get no exemption, numeric or short.
	secret, _ = ExtractFormFieldSentinelGroups("form_fill", map[string]any{
		"values": map[string]any{"total": json.Number("1100.55"), "name": "Shop"},
	})
	joined = strings.Join(secret, "|")
	if !strings.Contains(joined, "1100.55") || !strings.Contains(joined, "Shop") {
		t.Fatalf("form_fill values must stay secret sentinels: %v", secret)
	}
}

// End to end through the fake worker: a numeric total override and
// a short merchant override complete instead of being refused
// pre-submit by the host-generic tiling policy.
func TestU27PipelineNumericFieldOverrideCompletes(t *testing.T) {
	fw, dsDir := pipelineFakeWorker(t)
	env := newTestEnv(t, fw.sockPath, nil)
	dsDir.Store(env.docstoreDir)
	input := putOrigin(t, env, []byte("%PDF-1.7\nreceipt a\n%%EOF\n"), "application/pdf")
	for _, overrides := range []string{
		`{"0.total":1100.55}`,
		`{"0.total":"1100.55","0.merchant":"Shop","0.date":"2026-12-20"}`,
		`{"total":11}`,
	} {
		res := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_pipeline",
			fmt.Sprintf(`{"recipe":"receipt_archive","inputs":[%q],"overrides":{"field_overrides":%s},"wait_ms":3000}`,
				input, overrides)))
		if res["state"] != "completed" {
			t.Fatalf("overrides %s: state=%v result=%v, want completed", overrides, res["state"], res)
		}
	}
}

// Access fail-closed: read access cannot run a full-access tool,
// off access cannot run a read tool, and neither reaches the worker.
func TestU27DocumentAccessFailClosed(t *testing.T) {
	fw, dsDir := pipelineFakeWorker(t)
	env := newTestEnv(t, fw.sockPath, nil)
	dsDir.Store(env.docstoreDir)
	input := putOrigin(t, env, []byte("%PDF-1.7\nreceipt a\n%%EOF\n"), "application/pdf")
	before := fw.reqCount.Load()
	res := env.callAudited(t, alice, protocol.AccessRead, "document_pipeline",
		fmt.Sprintf(`{"recipe":"receipt_archive","inputs":[%q],"wait_ms":1000}`, input))
	if res.StructError == nil {
		t.Fatalf("read access ran document_pipeline: %+v", res)
	}
	res = env.callAudited(t, alice, protocol.AccessOff, "document_inspect",
		fmt.Sprintf(`{"source":%q}`, input))
	if res.StructError == nil {
		t.Fatalf("off access ran document_inspect: %+v", res)
	}
	if fw.reqCount.Load() != before {
		t.Fatalf("worker dispatched despite access refusal")
	}
}
