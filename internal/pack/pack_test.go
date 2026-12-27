package pack

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/host"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

var wantOrder = []string{
	"document_capabilities", "document_inspect", "document_find",
	"document_search", "document_extract", "document_render",
	"document_compare", "form_inspect", "scan_process", "image_process",
	"image_stitch", "document_ocr", "document_transform", "form_fill",
	"document_redact", "document_sanitize", "document_pipeline",
	"corpus_ingest", "artifact_manage", "job_status", "job_cancel",
}

var wantRead = []string{
	"document_capabilities", "document_inspect", "document_find",
	"document_search", "document_extract", "document_render",
	"document_compare", "form_inspect", "job_status",
}

func TestRegistryDeterministicOrderAndCounts(t *testing.T) {
	if got := Names(); !reflect.DeepEqual(got, wantOrder) {
		t.Fatalf("registry order:\n got %v\nwant %v", got, wantOrder)
	}
	if got := NamesFor(protocol.AccessOff, nil); len(got) != 0 {
		t.Fatalf("off access sees tools: %v", got)
	}
	if got := NamesFor(protocol.DocumentAccess("bogus"), nil); len(got) != 0 {
		t.Fatalf("invalid access sees tools: %v", got)
	}
	if got := NamesFor(protocol.AccessRead, nil); !reflect.DeepEqual(got, wantRead) {
		t.Fatalf("read snapshot:\n got %v\nwant %v", got, wantRead)
	}
	if got := NamesFor(protocol.AccessFull, nil); !reflect.DeepEqual(got, wantOrder) {
		t.Fatalf("full snapshot:\n got %v\nwant %v", got, wantOrder)
	}
	// disabled_tools is subordinate to nothing.
	disabled := map[string]bool{"document_capabilities": true, "job_cancel": true}
	got := NamesFor(protocol.AccessFull, disabled)
	if len(got) != 19 {
		t.Fatalf("disabled filtering: %v", got)
	}
	for _, name := range got {
		if disabled[name] {
			t.Fatalf("disabled tool %s still advertised", name)
		}
	}
}

// AllReadToolsDisabled drives the U4.2 resources/prompts
// disabled_tools parity gate: only disabling every read tool
// (job_status included) turns the surface off.
func TestAllReadToolsDisabled(t *testing.T) {
	if AllReadToolsDisabled(nil) {
		t.Fatal("no disabled_tools reported all read tools disabled")
	}
	all := map[string]bool{}
	for _, name := range wantRead {
		all[name] = true
	}
	if !AllReadToolsDisabled(all) {
		t.Fatal("every read tool disabled not reported")
	}
	for _, name := range wantRead {
		partial := map[string]bool{}
		for k, v := range all {
			partial[k] = v
		}
		delete(partial, name)
		if AllReadToolsDisabled(partial) {
			t.Fatalf("all read tools but %s disabled reported as all disabled", name)
		}
	}
	// Full-access tools do not count either way.
	all["job_cancel"] = true
	if !AllReadToolsDisabled(all) {
		t.Fatal("all read tools plus job_cancel disabled not reported")
	}
	if AllReadToolsDisabled(map[string]bool{"job_cancel": true}) {
		t.Fatal("only job_cancel disabled reported as all read tools disabled")
	}
}

// Per-instance totals from plan section 4.1 with the full host pack
// (42-tool tooling-wave registry): off 42, read 51 (42+9), full 63
// (42+21). vm-host disables 6 host tools, giving its 36/45/57.
func TestInstanceToolCounts(t *testing.T) {
	hostTools := host.Tools()
	if len(hostTools) != 42 {
		t.Fatalf("host pack = %d tools, want 42", len(hostTools))
	}
	for _, tool := range hostTools {
		if len(tool.OutputSchemaRaw) != 0 {
			t.Fatalf("legacy tool %s gained an OutputSchema", tool.Name)
		}
		if tool.Access != "" || tool.Pack != "" {
			t.Fatalf("legacy tool %s gained pack/access metadata", tool.Name)
		}
	}
	for access, want := range map[protocol.DocumentAccess]int{
		protocol.AccessOff: 42, protocol.AccessRead: 51, protocol.AccessFull: 63,
	} {
		if total := len(hostTools) + len(ToolsFor(access, nil)); total != want {
			t.Fatalf("access %s total %d, want %d", access, total, want)
		}
	}
}

func TestAnnotationsHonest(t *testing.T) {
	type hints struct{ r, d, i, o bool }
	want := map[string]hints{}
	for _, name := range wantRead {
		want[name] = hints{true, false, true, false}
	}
	for _, name := range []string{
		"scan_process", "image_process", "image_stitch", "document_ocr",
		"document_transform", "form_fill", "document_redact",
		"document_sanitize", "document_pipeline", "corpus_ingest",
	} {
		want[name] = hints{false, false, false, false}
	}
	want["artifact_manage"] = hints{false, true, true, false}
	want["job_cancel"] = hints{false, false, true, false}
	if len(want) != 21 {
		t.Fatalf("annotation table covers %d tools", len(want))
	}
	for _, tool := range Tools() {
		w := want[tool.Name]
		a := tool.Annotations
		if a == nil || a.Destructive == nil || a.OpenWorld == nil {
			t.Fatalf("%s annotations not fully explicit: %+v", tool.Name, a)
		}
		got := hints{a.ReadOnly, *a.Destructive, a.Idempotent, *a.OpenWorld}
		if got != w {
			t.Fatalf("%s hints %+v, want %+v", tool.Name, got, w)
		}
		if tool.ReadOnly != a.ReadOnly {
			t.Fatalf("%s ReadOnly mirror mismatch", tool.Name)
		}
	}
}

func TestBundledSchemasAdvertisedAndResolve(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tool := range Tools() {
		for kind, raw := range map[string]json.RawMessage{
			"input": tool.InputSchemaRaw, "output": tool.OutputSchemaRaw,
		} {
			var schema map[string]any
			if err := json.Unmarshal(raw, &schema); err != nil {
				t.Fatalf("%s %s schema: %v", tool.Name, kind, err)
			}
			if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
				t.Fatalf("%s %s schema dialect %v", tool.Name, kind, schema["$schema"])
			}
			if kind == "input" {
				if schema["type"] != "object" {
					t.Fatalf("%s input schema type %v", tool.Name, schema["type"])
				}
				props, _ := schema["properties"].(map[string]any)
				if _, ok := props["_ack"]; !ok {
					t.Fatalf("%s input schema lacks _ack", tool.Name)
				}
			}
			// Embedded copy must byte-match the canonical bundled
			// schema; drift means go:generate was not re-run.
			canonical, err := os.ReadFile(filepath.Join(
				"..", "..", "schemas", "v1", "bundled",
				tool.Name+"."+kind+".schema.json"))
			if err != nil {
				t.Fatalf("canonical schema: %v", err)
			}
			if string(canonical) != string(raw) {
				t.Fatalf("%s %s embedded schema drifted from schemas/v1/bundled; run go generate ./internal/pack/", tool.Name, kind)
			}
		}
	}
}

func TestStubCallAccessAndWorkerUnavailable(t *testing.T) {
	ctx := context.Background()
	result, err := Call(ctx, "node:test", protocol.AccessFull, "document_ocr", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if result.StructError == nil || result.StructError.ErrorCode != "worker_unavailable" {
		t.Fatalf("stub result %+v", result.StructError)
	}
	if err := result.StructError.Validate(); err != nil {
		t.Fatal(err)
	}
	// Read access cannot call a full tool even if it names it directly.
	result, _ = Call(ctx, "node:test", protocol.AccessRead, "document_ocr", json.RawMessage(`{}`))
	if result.StructError == nil || result.StructError.ErrorCode != "validation_failed" {
		t.Fatalf("read->full result %+v", result.StructError)
	}
	result, _ = Call(ctx, "node:test", protocol.AccessOff, "document_capabilities", json.RawMessage(`{}`))
	if result.StructError == nil || result.StructError.ErrorCode != "validation_failed" {
		t.Fatalf("off->read result %+v", result.StructError)
	}
	result, _ = Call(ctx, "node:test", protocol.AccessFull, "nope", json.RawMessage(`{}`))
	if result.StructError == nil || result.StructError.ErrorCode != "validation_failed" {
		t.Fatalf("unknown tool result %+v", result.StructError)
	}
}

func TestErrorCodeEnumMatchesWorker(t *testing.T) {
	if len(protocol.ErrorCodes) != 29 {
		t.Fatalf("protocol error codes = %d, want 29", len(protocol.ErrorCodes))
	}
	seen := map[string]bool{}
	for _, code := range protocol.ErrorCodes {
		if seen[code] {
			t.Fatalf("duplicate error code %s", code)
		}
		seen[code] = true
		if !worker.ValidErrorCode(code) {
			t.Fatalf("protocol code %s unknown to worker enum", code)
		}
	}
}

func TestAvailableMatchesGOOS(t *testing.T) {
	if Available() != (runtime.GOOS == "linux") {
		t.Fatalf("Available()=%v on %s", Available(), runtime.GOOS)
	}
}

// Mutating a returned tool must not corrupt the shared registry:
// schema bytes, annotation hints and the slice itself are deep copies.
func TestRegistryDeepCopy(t *testing.T) {
	first := Tools()
	origIn := string(first[0].InputSchemaRaw)
	origOut := string(first[0].OutputSchemaRaw)
	first[0].InputSchemaRaw[0] = 'X'
	first[0].OutputSchemaRaw[0] = 'X'
	*first[0].Annotations.Destructive = true
	*first[0].Annotations.OpenWorld = true
	first[0].Annotations.ReadOnly = false
	first[0].Name = "mutated"

	second := Tools()
	if second[0].Name != "document_capabilities" ||
		string(second[0].InputSchemaRaw) != origIn ||
		string(second[0].OutputSchemaRaw) != origOut ||
		*second[0].Annotations.Destructive ||
		*second[0].Annotations.OpenWorld ||
		!second[0].Annotations.ReadOnly {
		t.Fatalf("registry corrupted by caller mutation: %+v", second[0])
	}
	// ToolsFor and Lookup go through the same deep copy.
	viaFor := ToolsFor(protocol.AccessRead, nil)
	viaFor[0].InputSchemaRaw[0] = 'Y'
	*viaFor[0].Annotations.Destructive = true
	looked, ok := Lookup("document_capabilities")
	if !ok || string(looked.InputSchemaRaw) != origIn ||
		*looked.Annotations.Destructive {
		t.Fatalf("ToolsFor mutation leaked into registry: %+v", looked)
	}
}
