package worker

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
)

const testdataDir = "../../schemas/v1/testdata"
const schemasV1Dir = "../../schemas/v1"
const bundledDir = "../../schemas/v1/bundled"

type genericVectorFile struct {
	NowEpoch int64 `json:"now_epoch"`
	Vectors  []struct {
		Name          string          `json:"name"`
		Kind          string          `json:"kind"`
		Schema        string          `json:"schema"`
		SchemaValid   *bool           `json:"schema_valid"`
		SemanticValid *bool           `json:"semantic_valid"`
		Valid         *bool           `json:"valid"`
		ExpectStale   bool            `json:"expect_stale"`
		Token         string          `json:"token"`
		Params        map[string]any  `json:"params"`
		Value         json.RawMessage `json:"value"`
	} `json:"vectors"`
}

func boolDefault(p *bool, fallback *bool) bool {
	if p != nil {
		return *p
	}
	if fallback != nil {
		return *fallback
	}
	return false
}

// loadAuthoredSchemaRegistry builds a google/jsonschema-go Loader over all authored
// schemas/v1/*.schema.json and schemas/v1/tools/*.schema.json keyed by $id URI (B1).
func loadAuthoredSchemaRegistry(t *testing.T) (map[string]*jsonschema.Schema, jsonschema.Loader) {
	t.Helper()
	byID := map[string]*jsonschema.Schema{}
	var paths []string
	coreMatches, err := filepath.Glob(filepath.Join(schemasV1Dir, "*.schema.json"))
	if err != nil {
		t.Fatalf("glob core schemas: %v", err)
	}
	toolMatches, err := filepath.Glob(filepath.Join(schemasV1Dir, "tools", "*.schema.json"))
	if err != nil {
		t.Fatalf("glob tool schemas: %v", err)
	}
	paths = append(paths, coreMatches...)
	paths = append(paths, toolMatches...)
	if len(paths) != 28 {
		t.Fatalf("expected 28 authored schemas (7 core + 21 tools), got %d", len(paths))
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read schema %s: %v", p, err)
		}
		var sc jsonschema.Schema
		if err := json.Unmarshal(raw, &sc); err != nil {
			t.Fatalf("unmarshal schema %s: %v", p, err)
		}
		if sc.ID == "" {
			t.Fatalf("schema %s missing $id", p)
		}
		byID[sc.ID] = &sc
	}
	loader := func(u *url.URL) (*jsonschema.Schema, error) {
		clean := *u
		clean.Fragment = ""
		sc, ok := byID[clean.String()]
		if !ok {
			return nil, errors.New("unknown schema URI: " + clean.String())
		}
		// Return a shallow copy to avoid mutating the shared schema during Resolve.
		cp := *sc
		return &cp, nil
	}
	return byID, loader
}

func resolveRef(t *testing.T, loader jsonschema.Loader, ref string) *jsonschema.Resolved {
	t.Helper()
	fullRef := "https://remote-mcp.local/schemas/v1/" + ref
	wrapper := &jsonschema.Schema{
		Schema: "https://json-schema.org/draft/2020-12/schema",
		Ref:    fullRef,
	}
	resolved, err := wrapper.Resolve(&jsonschema.ResolveOptions{
		Loader:           loader,
		ValidateDefaults: true,
	})
	if err != nil {
		t.Fatalf("Resolve(%s): %v", fullRef, err)
	}
	return resolved
}

// TestAllVectorsWithRealJSONSchemaValidator fulfills B1 in Go using google/jsonschema-go
// against ALL authored schemas and ALL testdata files (frames, errors_ack, cursor_ref, records, tools).
func TestAllVectorsWithRealJSONSchemaValidator(t *testing.T) {
	_, loader := loadAuthoredSchemaRegistry(t)
	resolvedCache := map[string]*jsonschema.Resolved{}

	vectorFiles := []string{"frames.json", "errors_ack.json", "cursor_ref.json", "records.json", "tools.json"}
	totalValid := 0
	totalInvalid := 0

	for _, fname := range vectorFiles {
		raw, err := os.ReadFile(filepath.Join(testdataDir, fname))
		if err != nil {
			t.Fatalf("read %s: %v", fname, err)
		}
		var vf genericVectorFile
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatalf("parse %s: %v", fname, err)
		}
		if len(vf.Vectors) == 0 {
			t.Fatalf("%s has no vectors", fname)
		}
		for _, tc := range vf.Vectors {
			if tc.Schema == "" {
				t.Fatalf("%s/%s missing schema ref", fname, tc.Name)
			}
			expectSchemaValid := boolDefault(tc.SchemaValid, tc.Valid)
			if expectSchemaValid {
				totalValid++
			} else {
				totalInvalid++
			}
			t.Run(fname+"/"+tc.Name, func(t *testing.T) {
				res, ok := resolvedCache[tc.Schema]
				if !ok {
					res = resolveRef(t, loader, tc.Schema)
					resolvedCache[tc.Schema] = res
				}
				var val any
				if err := json.Unmarshal(tc.Value, &val); err != nil {
					t.Fatalf("unmarshal vector value: %v", err)
				}
				err := res.Validate(val)
				if expectSchemaValid && err != nil {
					t.Fatalf("expected schema-valid against %s, got error: %v", tc.Schema, err)
				}
				if !expectSchemaValid && err == nil {
					t.Fatalf("expected schema-invalid against %s, but validation passed", tc.Schema)
				}
			})
		}
	}
	t.Logf("B1 Go google/jsonschema-go validated %d schema-valid + %d schema-invalid vectors across %d files",
		totalValid, totalInvalid, len(vectorFiles))
}

// TestBundledStandaloneSchemas fulfills B2 in Go: every bundled schema resolves with Loader:nil
// (zero external refs), passes ValidateDefaults, and validates/rejects every tool vector.
func TestBundledStandaloneSchemas(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join(bundledDir, "*.schema.json"))
	if err != nil {
		t.Fatalf("glob bundled schemas: %v", err)
	}
	if len(matches) != 42 {
		t.Fatalf("expected 42 standalone bundled schemas (21 tools x 2), got %d", len(matches))
	}

	resolvedBundles := map[string]*jsonschema.Resolved{}
	for _, p := range matches {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read bundle %s: %v", p, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse bundle JSON %s: %v", p, err)
		}
		assertNoExternalRefs(t, filepath.Base(p), doc)
		checkPatternsRE2(t, filepath.Base(p), doc)

		var sc jsonschema.Schema
		if err := json.Unmarshal(raw, &sc); err != nil {
			t.Fatalf("unmarshal bundle schema %s: %v", p, err)
		}
		// Loader is nil: any unbundled external $ref fails immediately.
		res, err := sc.Resolve(&jsonschema.ResolveOptions{ValidateDefaults: true})
		if err != nil {
			t.Fatalf("standalone Resolve(%s) with Loader=nil failed: %v", filepath.Base(p), err)
		}
		resolvedBundles[filepath.Base(p)] = res
	}

	// Validate every tool vector in tools.json directly against its standalone bundle.
	raw, err := os.ReadFile(filepath.Join(testdataDir, "tools.json"))
	if err != nil {
		t.Fatalf("read tools.json: %v", err)
	}
	var vf genericVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse tools.json: %v", err)
	}
	for _, tc := range vf.Vectors {
		base := strings.TrimPrefix(tc.Schema, "tools/")
		parts := strings.SplitN(base, ".schema.json#/$defs/", 2)
		if len(parts) != 2 {
			t.Fatalf("unexpected tool schema ref: %s", tc.Schema)
		}
		bundleName := parts[0] + "." + parts[1] + ".schema.json"
		res, ok := resolvedBundles[bundleName]
		if !ok {
			t.Fatalf("missing standalone bundle %s", bundleName)
		}
		expectSchemaValid := boolDefault(tc.SchemaValid, tc.Valid)
		t.Run("bundle/"+tc.Name, func(t *testing.T) {
			var val any
			if err := json.Unmarshal(tc.Value, &val); err != nil {
				t.Fatalf("unmarshal value: %v", err)
			}
			err := res.Validate(val)
			if expectSchemaValid && err != nil {
				t.Fatalf("bundle %s rejected valid vector: %v", bundleName, err)
			}
			if !expectSchemaValid && err == nil {
				t.Fatalf("bundle %s accepted invalid vector", bundleName)
			}
		})
	}
}

func assertNoExternalRefs(t *testing.T, file string, node any) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if !strings.HasPrefix(ref, "#/$defs/") {
				t.Errorf("%s: external or non-local $ref %q found in standalone bundle", file, ref)
			}
		}
		for _, child := range v {
			assertNoExternalRefs(t, file, child)
		}
	case []any:
		for _, child := range v {
			assertNoExternalRefs(t, file, child)
		}
	}
}

func TestFrameGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdataDir, "frames.json"))
	if err != nil {
		t.Fatalf("read frames.json: %v", err)
	}
	var vf genericVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse frames.json: %v", err)
	}

	for _, tc := range vf.Vectors {
		expectSemantic := boolDefault(tc.SemanticValid, tc.Valid)
		t.Run(tc.Name, func(t *testing.T) {
			frame, err := DecodeFrame(tc.Value)
			if expectSemantic {
				if err != nil {
					t.Fatalf("expected valid frame, got error: %v", err)
				}
				reEncoded, err := EncodeFrame(frame)
				if err != nil {
					t.Fatalf("re-encode failed: %v", err)
				}
				var origObj, reObj any
				if err := json.Unmarshal(tc.Value, &origObj); err != nil {
					t.Fatalf("unmarshal orig: %v", err)
				}
				if err := json.Unmarshal(reEncoded, &reObj); err != nil {
					t.Fatalf("unmarshal re-encoded: %v", err)
				}
				if !reflect.DeepEqual(origObj, reObj) {
					t.Fatalf("round-trip semantic mismatch:\norig: %s\nre:   %s", string(tc.Value), string(reEncoded))
				}
			} else if err == nil {
				t.Fatalf("expected invalid frame to fail semantic validation, but decoded %T", frame)
			}
		})
	}
}

func TestWorkerToolNameParityWithSchema(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(schemasV1Dir, "envelope.schema.json"))
	if err != nil {
		t.Fatalf("read envelope.schema.json: %v", err)
	}
	var doc struct {
		Defs struct {
			WorkerToolName struct {
				Enum []string `json:"enum"`
			} `json:"WorkerToolName"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse envelope.schema.json: %v", err)
	}
	schemaSet := map[string]bool{}
	for _, name := range doc.Defs.WorkerToolName.Enum {
		schemaSet[name] = true
	}
	goNames := WorkerToolNames()
	if len(goNames) != 17 || len(schemaSet) != 17 {
		t.Fatalf("expected 17 WorkerToolName entries, got go=%d schema=%d", len(goNames), len(schemaSet))
	}
	for _, name := range goNames {
		if !schemaSet[name] {
			t.Errorf("Go WorkerToolName %q missing from schema", name)
		}
	}
}

func TestWireCodecRoundTripAndLimits(t *testing.T) {
	f1 := AcceptedFrame{Proto: ProtoVersion, Type: "accepted", RequestID: "req-1", Slot: "heavy"}
	f2 := ProgressFrame{Proto: ProtoVersion, Type: "progress", RequestID: "req-1", Done: 2, Total: 5, Stage: "ocr"}
	f3 := ResponseFrame{
		Proto:     ProtoVersion,
		Type:      "response",
		RequestID: "req-1",
		OK:        true,
		Data:      json.RawMessage(`{"status":"ok"}`),
	}

	var buf bytes.Buffer
	for _, f := range []Frame{f1, f2, f3} {
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatalf("WriteFrame(%s): %v", f.FrameType(), err)
		}
	}

	got1, err := ReadFrame(&buf)
	if err != nil || !reflect.DeepEqual(got1, f1) {
		t.Fatalf("frame 1 mismatch: got=%#v err=%v", got1, err)
	}
	got2, err := ReadFrame(&buf)
	if err != nil || !reflect.DeepEqual(got2, f2) {
		t.Fatalf("frame 2 mismatch: got=%#v err=%v", got2, err)
	}
	got3, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("frame 3 read failed: %v", err)
	}
	r3, ok := got3.(ResponseFrame)
	if !ok || r3.RequestID != "req-1" || !r3.OK {
		t.Fatalf("frame 3 mismatch: %#v", got3)
	}
	if _, err := ReadFrame(&buf); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF after draining buffer, got %v", err)
	}

	t.Run("zero_length_header", func(t *testing.T) {
		var hdr [4]byte
		_, err := ReadFrame(bytes.NewReader(hdr[:]))
		if !errors.Is(err, ErrFrameEmpty) {
			t.Fatalf("expected ErrFrameEmpty, got %v", err)
		}
	})

	t.Run("oversize_header_rejected_before_reading_body", func(t *testing.T) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], MaxFrameBytes+1)
		_, err := ReadFrame(bytes.NewReader(hdr[:]))
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}
	})

	t.Run("truncated_body", func(t *testing.T) {
		var b bytes.Buffer
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 100)
		b.Write(hdr[:])
		b.WriteString(`{"proto":1}`)
		_, err := ReadFrame(&b)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
		}
	})

	t.Run("trailing_garbage", func(t *testing.T) {
		raw := []byte(`{"proto":1,"type":"hello"} {"extra":true}`)
		if _, err := DecodeFrame(raw); err == nil {
			t.Fatal("expected trailing JSON garbage to fail")
		}
	})

	t.Run("invalid_utf8", func(t *testing.T) {
		raw := []byte{0x7b, 0xff, 0x7d}
		if _, err := DecodeFrame(raw); err == nil {
			t.Fatal("expected invalid UTF-8 to fail")
		}
	})

	t.Run("oversize_response_data_encode_and_decode", func(t *testing.T) {
		bigVal := strings.Repeat("a", MaxResponseDataBytes)
		bigData := json.RawMessage(`{"blob":"` + bigVal + `"}`)
		resp := ResponseFrame{
			Proto:     ProtoVersion,
			Type:      "response",
			RequestID: "req-big",
			OK:        true,
			Data:      bigData,
		}
		if _, err := EncodeFrame(resp); !errors.Is(err, ErrDataTooLarge) {
			t.Fatalf("expected ErrDataTooLarge on encode, got %v", err)
		}
		rawFrame := []byte(`{"proto":1,"type":"response","request_id":"req-big","ok":true,"data":{"blob":"` + bigVal + `"}}`)
		if _, err := DecodeFrame(rawFrame); !errors.Is(err, ErrDataTooLarge) {
			t.Fatalf("expected ErrDataTooLarge on decode, got %v", err)
		}
	})

	t.Run("oversize_worker_args_and_error_data", func(t *testing.T) {
		bigVal := strings.Repeat("x", MaxWorkerArgsBytes)
		req := RequestFrame{
			Proto:      ProtoVersion,
			Type:       "request",
			RequestID:  "req-big-args",
			Tool:       "document_inspect",
			Slot:       "light",
			Args:       json.RawMessage(`{"source":"sha256:1111111111111111111111111111111111111111111111111111111111111111","note":"` + bigVal + `"}`),
			DeadlineMs: 5000,
		}
		if _, err := EncodeFrame(req); !errors.Is(err, ErrArgsTooLarge) {
			t.Fatalf("expected ErrArgsTooLarge on encode, got %v", err)
		}
		// Valid schema field bounds (64 missing_fields*128 + 32 details*256 4-byte emoji + 2000 unusable_pages = ~80 KiB > 64 KiB).
		bigField := strings.Repeat("🧾", 128)
		bigDetail := strings.Repeat("🧾", 256)
		missing := make([]string, 64)
		for i := range missing {
			missing[i] = bigField
		}
		details := make(map[string]any, 32)
		for i := 0; i < 32; i++ {
			details["k"+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))] = bigDetail
		}
		pages := make([]int, 2000)
		for i := range pages {
			pages[i] = 100000 + i
		}
		errResp := ResponseFrame{
			Proto:     ProtoVersion,
			Type:      "response",
			RequestID: "req-big-err",
			OK:        false,
			Error:     &StructuredError{ErrorCode: ErrorCode("validation_failed"), Error: "bad"},
			ErrorData: &ErrorData{MissingFields: missing, Details: details, UnusablePages: pages},
		}
		if _, err := EncodeFrame(errResp); !errors.Is(err, ErrErrorDataTooLarge) {
			t.Fatalf("expected ErrErrorDataTooLarge for oversize error_data, got %v", err)
		}
	})

	t.Run("produced_files_overflow", func(t *testing.T) {
		files := make([]ProducedFile, MaxProducedFiles+1)
		var total int64
		for i := range files {
			files[i] = ProducedFile{
				RelPath:   "out/f_" + string(rune('a'+(i%26))) + "_" + strings.Repeat("x", i/26+1) + ".pdf",
				SHA256:    strings.Repeat("a", 64),
				Bytes:     10,
				MediaType: "application/pdf",
			}
			total += 10
		}
		resp := ResponseFrame{
			Proto:              ProtoVersion,
			Type:               "response",
			RequestID:          "req-many",
			OK:                 true,
			Data:               json.RawMessage(`{}`),
			ProducedFiles:      files,
			ProducedTotalBytes: &total,
		}
		if _, err := EncodeFrame(resp); !errors.Is(err, ErrTooManyFiles) {
			t.Fatalf("expected ErrTooManyFiles, got %v", err)
		}
	})
}

func TestStructuredErrorAndStateEnvelopeValidators(t *testing.T) {
	if len(validErrorCodes) != 29 {
		t.Fatalf("expected exactly 29 error codes, got %d", len(validErrorCodes))
	}

	raw, err := os.ReadFile(filepath.Join(testdataDir, "errors_ack.json"))
	if err != nil {
		t.Fatalf("read errors_ack.json: %v", err)
	}
	var vf genericVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse errors_ack.json: %v", err)
	}
	for _, tc := range vf.Vectors {
		if tc.Kind != "structured_error" {
			continue
		}
		expectSemantic := boolDefault(tc.SemanticValid, tc.Valid)
		t.Run(tc.Name, func(t *testing.T) {
			var se StructuredError
			err := decodeStrictJSON(tc.Value, &se)
			if err == nil {
				err = se.Validate()
			}
			if expectSemantic && err != nil {
				t.Fatalf("expected valid StructuredError, got: %v", err)
			}
			if !expectSemantic && err == nil {
				t.Fatalf("expected invalid StructuredError to fail, got: %#v", se)
			}
		})
	}

	recRaw, err := os.ReadFile(filepath.Join(testdataDir, "records.json"))
	if err != nil {
		t.Fatalf("read records.json: %v", err)
	}
	var rvf genericVectorFile
	if err := json.Unmarshal(recRaw, &rvf); err != nil {
		t.Fatalf("parse records.json: %v", err)
	}
	for _, tc := range rvf.Vectors {
		if tc.Kind != "state_envelope" {
			continue
		}
		expectSemantic := boolDefault(tc.SemanticValid, tc.Valid)
		t.Run("state_envelope/"+tc.Name, func(t *testing.T) {
			err := ValidateStateRecordEnvelope(tc.Value)
			if expectSemantic && err != nil {
				t.Fatalf("expected valid state envelope, got: %v", err)
			}
			if !expectSemantic && err == nil {
				t.Fatalf("expected invalid state envelope to fail")
			}
			if tc.Name == "neg_state_envelope_crc_mismatch" && !errors.Is(err, ErrCRCMismatch) {
				t.Fatalf("expected ErrCRCMismatch for CRC flip, got: %v", err)
			}
		})
	}
	// Explicit 1-byte payload flip test on a valid StateRecordEnvelope (B3)
	t.Run("state_envelope_payload_byte_flip_rejected", func(t *testing.T) {
		pl := map[string]any{
			"artifact_id": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
			"bytes":       102400,
			"media_type":  "image/jpeg",
			"refcount":    1,
			"created_at":  "2026-12-25T05:00:00Z",
		}
		crc, err := ComputeStateRecordCRC32(1, "artifact", 1, pl)
		if err != nil {
			t.Fatalf("ComputeStateRecordCRC32: %v", err)
		}
		good, _ := json.Marshal(map[string]any{
			"schema_version": 1, "record_type": "artifact", "version": 1, "crc32": crc, "payload": pl,
		})
		if err := ValidateStateRecordEnvelope(good); err != nil {
			t.Fatalf("valid envelope rejected: %v", err)
		}
		flipped := bytes.Replace(good, []byte("102400"), []byte("102401"), 1)
		if err := ValidateStateRecordEnvelope(flipped); !errors.Is(err, ErrCRCMismatch) {
			t.Fatalf("expected ErrCRCMismatch after payload byte flip, got: %v", err)
		}
	})
}

func TestCursorVectorsAndParamsHash(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdataDir, "cursor_ref.json"))
	if err != nil {
		t.Fatalf("read cursor_ref.json: %v", err)
	}
	var vf genericVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse cursor_ref.json: %v", err)
	}
	now := time.Unix(vf.NowEpoch, 0)

	for _, tc := range vf.Vectors {
		expectSemantic := boolDefault(tc.SemanticValid, tc.Valid)
		t.Run(tc.Name, func(t *testing.T) {
			var expectedHash string
			if tc.Params != nil {
				h, err := ComputeCursorParamsHash(tc.Params)
				if err != nil {
					t.Fatalf("ComputeCursorParamsHash: %v", err)
				}
				expectedHash = h
			}
			decoded, err := DecodeCursorWithParams(tc.Token, now, expectedHash)
			if expectSemantic {
				if err != nil {
					t.Fatalf("expected valid cursor, got error: %v", err)
				}
				reTok, err := EncodeCursor(decoded)
				if err != nil {
					t.Fatalf("EncodeCursor failed: %v", err)
				}
				decoded2, err := DecodeCursorWithParams(reTok, now, expectedHash)
				if err != nil {
					t.Fatalf("re-decode failed: %v", err)
				}
				if !reflect.DeepEqual(decoded, decoded2) {
					t.Fatalf("cursor round-trip mismatch: %#v vs %#v", decoded, decoded2)
				}
				if decoded.Kind == "hit_ref" {
					if _, err := DecodeHitRef(reTok, now); err != nil {
						t.Fatalf("DecodeHitRef failed: %v", err)
					}
				}
				// Wrong expectedKind must be rejected (cursor kind discrimination).
				wrongKind := "search"
				if decoded.Kind == "search" {
					wrongKind = "extract"
				}
				if _, err := DecodeCursorStrict(reTok, wrongKind, now, expectedHash); err == nil {
					t.Fatalf("DecodeCursorStrict accepted kind %q when expecting %q", decoded.Kind, wrongKind)
				}
			} else {
				if err == nil {
					t.Fatalf("expected invalid cursor %q to fail, got %#v", tc.Token, decoded)
				}
				if tc.ExpectStale && !errors.Is(err, ErrCursorStale) {
					t.Fatalf("expected ErrCursorStale, got %v", err)
				}
			}
		})
	}
}

type parityFile struct {
	UTF8Truncation []struct {
		Name               string `json:"name"`
		Input              string `json:"input"`
		MaxCodepoints      int    `json:"max_codepoints"`
		Expected           string `json:"expected"`
		Truncated          bool   `json:"truncated"`
		OriginalCodepoints int    `json:"original_codepoints"`
	} `json:"utf8_truncation"`
	RawJSONFrameRejections []struct {
		Name string `json:"name"`
		Raw  string `json:"raw"`
	} `json:"raw_json_frame_rejections"`
	CodepointLengthFrames []struct {
		Name  string `json:"name"`
		Valid bool   `json:"valid"`
		Stage string `json:"stage"`
	} `json:"codepoint_length_frames"`
	Rects []struct {
		Name   string     `json:"name"`
		Rect   [4]float64 `json:"rect"`
		Bounds []float64  `json:"bounds"`
		Valid  bool       `json:"valid"`
	} `json:"rects"`
	Quads []struct {
		Name   string        `json:"name"`
		Quad   [4][2]float64 `json:"quad"`
		Bounds []float64     `json:"bounds"`
		Valid  bool          `json:"valid"`
	} `json:"quads"`
	PageRanges []struct {
		Name      string `json:"name"`
		Spec      string `json:"spec"`
		PageCount int    `json:"page_count"`
		Valid     bool   `json:"valid"`
	} `json:"page_ranges"`
	ExportedRelPaths []struct {
		Name  string `json:"name"`
		Path  string `json:"path"`
		Valid bool   `json:"valid"`
	} `json:"exported_rel_paths"`
	DefaultsNormalization []struct {
		Name        string         `json:"name"`
		Tool        string         `json:"tool"`
		Input       map[string]any `json:"input"`
		Expected    map[string]any `json:"expected"`
		ExpectError bool           `json:"expect_error"`
	} `json:"defaults_normalization"`
	Timestamps []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Valid bool   `json:"valid"`
	} `json:"timestamps"`
	CanonicalHash []struct {
		Name          string          `json:"name"`
		Tool          string          `json:"tool"`
		Input         json.RawMessage `json:"input"`
		CanonicalJSON string          `json:"canonical_json"`
		SHA256        string          `json:"sha256"`
	} `json:"canonical_hash"`
	PublishCleanStrictBool []struct {
		Name   string         `json:"name"`
		Params map[string]any `json:"params"`
		Valid  bool           `json:"valid"`
	} `json:"publish_clean_strict_bool"`
	SafetyConditionals []struct {
		Name  string         `json:"name"`
		Tool  string         `json:"tool"`
		Args  map[string]any `json:"args"`
		Valid bool           `json:"valid"`
	} `json:"safety_conditionals"`
	TruncationCoherence []struct {
		Name        string          `json:"name"`
		Value       json.RawMessage `json:"value"`
		KnownFields []string        `json:"known_fields"`
		Valid       bool            `json:"valid"`
	} `json:"truncation_coherence"`
	CanonicalLexemeEquivalence []struct {
		Name          string `json:"name"`
		RawA          string `json:"raw_a"`
		RawB          string `json:"raw_b"`
		CanonicalJSON string `json:"canonical_json"`
	} `json:"canonical_lexeme_equivalence"`
	Int64Boundaries []struct {
		Name  string `json:"name"`
		Raw   string `json:"raw"`
		Valid bool   `json:"valid"`
	} `json:"int64_boundaries"`
	PipelineBinding struct {
		AbsentEmptyExplicitHash string `json:"absent_empty_explicit_hash"`
		WithOverridesHash       string `json:"with_overrides_hash"`
		PreviewNormalizedHash   string `json:"preview_normalized_hash"`
		PublishCleanBindingHash string `json:"publish_clean_binding_hash"`
		InvalidTypeStrictArgs   []struct {
			Name string         `json:"name"`
			Args map[string]any `json:"args"`
		} `json:"invalid_type_strict_args"`
	} `json:"pipeline_binding"`
	Labels []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Valid bool   `json:"valid"`
	} `json:"labels"`
	ConfidenceSummary []struct {
		Name  string `json:"name"`
		Value any    `json:"value"`
		Valid bool   `json:"valid"`
	} `json:"confidence_summary"`
	EmptyCollectionByteParity []struct {
		Name          string          `json:"name"`
		Input         json.RawMessage `json:"input"`
		CanonicalJSON string          `json:"canonical_json"`
	} `json:"empty_collection_byte_parity"`
	TruncationEnvelopeCoherence []struct {
		Name       string          `json:"name"`
		Truncated  bool            `json:"truncated"`
		Truncation json.RawMessage `json:"truncation"`
		Valid      bool            `json:"valid"`
	} `json:"truncation_envelope_coherence"`
}

// TestSharedParityBattery runs schemas/v1/testdata/parity.json (M3/M4/M5/M6/M12/B4).
func TestSharedParityBattery(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdataDir, "parity.json"))
	if err != nil {
		t.Fatalf("read parity.json: %v", err)
	}
	var pf parityFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		t.Fatalf("parse parity.json: %v", err)
	}

	for _, tc := range pf.UTF8Truncation {
		t.Run("utf8/"+tc.Name, func(t *testing.T) {
			out, trunc, orig := TruncateUTF8(tc.Input, tc.MaxCodepoints)
			if out != tc.Expected || trunc != tc.Truncated || orig != tc.OriginalCodepoints {
				t.Fatalf("got (%q, %v, %d), want (%q, %v, %d)",
					out, trunc, orig, tc.Expected, tc.Truncated, tc.OriginalCodepoints)
			}
		})
	}

	for _, tc := range pf.RawJSONFrameRejections {
		t.Run("raw_reject/"+tc.Name, func(t *testing.T) {
			if _, err := DecodeFrame([]byte(tc.Raw)); err == nil {
				t.Fatalf("expected raw frame %q to fail", tc.Name)
			}
		})
	}

	for _, tc := range pf.CodepointLengthFrames {
		t.Run("codepoint_len/"+tc.Name, func(t *testing.T) {
			f := ProgressFrame{Proto: 1, Type: "progress", RequestID: "req-1", Done: 1, Total: 2, Stage: tc.Stage}
			err := f.Validate()
			if tc.Valid && err != nil {
				t.Fatalf("expected valid stage, got %v", err)
			}
			if !tc.Valid && err == nil {
				t.Fatalf("expected invalid stage length to fail")
			}
		})
	}

	for _, tc := range pf.Rects {
		t.Run("rect/"+tc.Name, func(t *testing.T) {
			var err error
			if len(tc.Bounds) == 2 {
				err = ValidateRectInBounds(tc.Rect, tc.Bounds[0], tc.Bounds[1])
			} else {
				err = ValidateRect(tc.Rect)
			}
			if tc.Valid && err != nil {
				t.Fatalf("expected valid rect, got %v", err)
			}
			if !tc.Valid && err == nil {
				t.Fatalf("expected invalid rect %v to fail", tc.Rect)
			}
		})
	}
	// Non-finite numbers rejected
	if err := ValidateRect([4]float64{0, 0, math.NaN(), 20}); err == nil {
		t.Error("NaN rect accepted")
	}
	if err := ValidateRect([4]float64{0, 0, math.Inf(1), 20}); err == nil {
		t.Error("Inf rect accepted")
	}

	for _, tc := range pf.Quads {
		t.Run("quad/"+tc.Name, func(t *testing.T) {
			var err error
			if len(tc.Bounds) == 2 {
				err = ValidateQuadInBounds(tc.Quad, tc.Bounds[0], tc.Bounds[1])
			} else {
				err = ValidateQuad(tc.Quad)
			}
			if tc.Valid && err != nil {
				t.Fatalf("expected valid quad, got %v", err)
			}
			if !tc.Valid && err == nil {
				t.Fatalf("expected invalid quad %v to fail", tc.Quad)
			}
		})
	}

	for _, tc := range pf.PageRanges {
		t.Run("page_range/"+tc.Name, func(t *testing.T) {
			err := ValidatePageRangeInDoc(tc.Spec, tc.PageCount)
			if tc.Valid && err != nil {
				t.Fatalf("expected valid page range %q, got %v", tc.Spec, err)
			}
			if !tc.Valid && err == nil {
				t.Fatalf("expected invalid page range %q to fail", tc.Spec)
			}
		})
	}

	for _, tc := range pf.ExportedRelPaths {
		t.Run("exported_rel_path/"+tc.Name, func(t *testing.T) {
			err := ValidateExportedRelPath(tc.Path)
			if tc.Valid && err != nil {
				t.Fatalf("expected valid exported_rel_path %q, got %v", tc.Path, err)
			}
			if !tc.Valid && err == nil {
				t.Fatalf("expected invalid exported_rel_path %q to fail", tc.Path)
			}
		})
	}

	for _, tc := range pf.DefaultsNormalization {
		t.Run("defaults/"+tc.Name, func(t *testing.T) {
			got, err := NormalizeToolArgs(tc.Tool, tc.Input)
			if tc.ExpectError {
				if err == nil {
					t.Fatalf("expected NormalizeToolArgs error, got %#v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeToolArgs error: %v", err)
			}
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(tc.Expected)
			var gObj, wObj any
			_ = json.Unmarshal(gotJSON, &gObj)
			_ = json.Unmarshal(wantJSON, &wObj)
			if !reflect.DeepEqual(gObj, wObj) {
				t.Fatalf("normalized mismatch:\ngot:  %s\nwant: %s", gotJSON, wantJSON)
			}
			// Idempotence check
			got2, err := NormalizeToolArgs(tc.Tool, got)
			if err != nil {
				t.Fatalf("second NormalizeToolArgs failed: %v", err)
			}
			got2JSON, _ := json.Marshal(got2)
			if !bytes.Equal(gotJSON, got2JSON) {
				t.Fatalf("NormalizeToolArgs not idempotent: %s vs %s", gotJSON, got2JSON)
			}
		})
	}

	t.Run("publish_clean_strict_bool_vectors", func(t *testing.T) {
		for _, tc := range pf.PublishCleanStrictBool {
			t.Run(tc.Name, func(t *testing.T) {
				err := ValidatePublishCleanPreviewGate(tc.Params)
				if tc.Valid && err != nil {
					t.Fatalf("expected valid publish_clean params, got: %v", err)
				}
				if !tc.Valid && err == nil {
					t.Fatalf("expected invalid publish_clean params to fail")
				}
			})
		}
	})

	t.Run("timestamps_code_and_schema_parity", func(t *testing.T) {
		_, loader := loadAuthoredSchemaRegistry(t)
		tsSchema := resolveRef(t, loader, "envelope.schema.json#/$defs/TimestampRFC3339")
		for _, tc := range pf.Timestamps {
			t.Run(tc.Name, func(t *testing.T) {
				codeErr := ValidateTimestampRFC3339(tc.Value)
				schemaErr := tsSchema.Validate(tc.Value)
				if tc.Valid {
					if codeErr != nil {
						t.Fatalf("code rejected valid timestamp %q: %v", tc.Value, codeErr)
					}
					if schemaErr != nil {
						t.Fatalf("schema rejected valid timestamp %q: %v", tc.Value, schemaErr)
					}
				} else {
					if codeErr == nil {
						t.Fatalf("code accepted invalid timestamp %q", tc.Value)
					}
					if schemaErr == nil {
						t.Fatalf("schema accepted invalid timestamp %q", tc.Value)
					}
				}
			})
		}
	})

	t.Run("canonical_hash_byte_exact", func(t *testing.T) {
		for _, tc := range pf.CanonicalHash {
			t.Run(tc.Name, func(t *testing.T) {
				dec := json.NewDecoder(bytes.NewReader(tc.Input))
				dec.UseNumber()
				var input map[string]any
				if err := dec.Decode(&input); err != nil {
					t.Fatalf("decode input: %v", err)
				}
				gotBytes, gotHash, err := ComputeCanonicalHashBytes(tc.Tool, input)
				if err != nil {
					t.Fatalf("ComputeCanonicalHashBytes: %v", err)
				}
				if string(gotBytes) != tc.CanonicalJSON {
					t.Fatalf("canonical_json mismatch:\ngot:  %s\nwant: %s", string(gotBytes), tc.CanonicalJSON)
				}
				if gotHash != tc.SHA256 {
					t.Fatalf("sha256 mismatch: got %s want %s", gotHash, tc.SHA256)
				}
			})
		}
	})

	t.Run("safety_conditionals", func(t *testing.T) {
		for _, tc := range pf.SafetyConditionals {
			t.Run(tc.Name, func(t *testing.T) {
				err := ValidateToolInputSafety(tc.Tool, tc.Args)
				if tc.Valid && err != nil {
					t.Fatalf("expected valid safety args, got: %v", err)
				}
				if !tc.Valid && err == nil {
					t.Fatalf("expected invalid safety args to fail")
				}
			})
		}
	})

	t.Run("truncation_coherence", func(t *testing.T) {
		for _, tc := range pf.TruncationCoherence {
			t.Run(tc.Name, func(t *testing.T) {
				var tm TruncationMeta
				// Strict decode (R6-B1): exact keys + required-field
				// presence, so missing returned_size is invalid here too,
				// not silently zero.
				if err := decodeStrictJSON(tc.Value, &tm); err != nil {
					if tc.Valid {
						t.Fatalf("strict decode TruncationMeta: %v", err)
					}
					return
				}
				var known map[string]struct{}
				if len(tc.KnownFields) > 0 {
					known = make(map[string]struct{}, len(tc.KnownFields))
					for _, kf := range tc.KnownFields {
						known[kf] = struct{}{}
					}
				}
				err := tm.ValidateWithFields(known)
				if tc.Valid && err != nil {
					t.Fatalf("expected valid TruncationMeta, got: %v", err)
				}
				if !tc.Valid && err == nil {
					t.Fatalf("expected invalid TruncationMeta to fail")
				}
			})
		}
	})

	t.Run("canonical_lexeme_equivalence_and_int64_boundaries", func(t *testing.T) {
		for _, tc := range pf.CanonicalLexemeEquivalence {
			t.Run(tc.Name, func(t *testing.T) {
				ba, err := CanonicalJSONOfRaw([]byte(tc.RawA))
				if err != nil {
					t.Fatalf("CanonicalJSONOfRaw(raw_a): %v", err)
				}
				bb, err := CanonicalJSONOfRaw([]byte(tc.RawB))
				if err != nil {
					t.Fatalf("CanonicalJSONOfRaw(raw_b): %v", err)
				}
				if string(ba) != tc.CanonicalJSON || !bytes.Equal(ba, bb) {
					t.Fatalf("lexeme mismatch: a=%s b=%s want=%s", ba, bb, tc.CanonicalJSON)
				}
			})
		}
		for _, tc := range pf.Int64Boundaries {
			t.Run(tc.Name, func(t *testing.T) {
				_, err := CanonicalJSONOfRaw([]byte(tc.Raw))
				if tc.Valid && err != nil {
					t.Fatalf("expected valid int64 %s, got: %v", tc.Raw, err)
				}
				if !tc.Valid && err == nil {
					t.Fatalf("expected invalid int64 %s to fail", tc.Raw)
				}
			})
		}
		// Direct Go encode int64 overflow via json.Number / uint64
		if _, err := CanonicalJSON(map[string]any{"n": json.Number("9223372036854775808")}); err == nil {
			t.Fatal("expected 2^63 json.Number to fail CanonicalJSON")
		}
		if _, err := CanonicalJSON(map[string]any{"n": json.Number("-9223372036854775809")}); err == nil {
			t.Fatal("expected -2^63-1 json.Number to fail CanonicalJSON")
		}
		if _, err := CanonicalJSON(map[string]any{"n": uint64(1 << 63)}); err == nil {
			t.Fatal("expected uint64(2^63) to fail CanonicalJSON")
		}
	})

	t.Run("exact_size_boundaries_cap_minus_1_cap_cap_plus_1", func(t *testing.T) {
		src := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		// 1. MaxWorkerArgsBytes (512 KiB): {"note":"...","source":"sha256:111..."}
		baseArgs := map[string]any{"source": src, "note": ""}
		baseCanon, err := CanonicalJSON(baseArgs)
		if err != nil {
			t.Fatalf("baseCanon: %v", err)
		}
		for _, delta := range []int{-1, 0, 1} {
			padLen := MaxWorkerArgsBytes - len(baseCanon) + delta
			rawArgs, _ := json.Marshal(map[string]any{"source": src, "note": strings.Repeat("a", padLen)})
			req := RequestFrame{Proto: 1, Type: "request", RequestID: "req-cap", Tool: "document_inspect", Slot: "light", Args: rawArgs, DeadlineMs: 5000}
			err := req.Validate()
			if delta <= 0 && err != nil {
				t.Fatalf("args cap%+d rejected unexpectedly: %v", delta, err)
			}
			if delta > 0 && !errors.Is(err, ErrArgsTooLarge) {
				t.Fatalf("args cap%+d expected ErrArgsTooLarge, got: %v", delta, err)
			}
		}
		// Escaped lexemes (\u0061) whose raw JSON exceeds 512 KiB but canonical JSON == 512 KiB MUST PASS (B1)!
		exactPad := MaxWorkerArgsBytes - len(baseCanon)
		escapedNote := strings.Repeat(`\u0061`, 1000) + strings.Repeat("a", exactPad-1000)
		rawEscaped := []byte(`{"source":"` + src + `","note":"` + escapedNote + `"}`)
		if len(rawEscaped) <= MaxWorkerArgsBytes {
			t.Fatalf("test setup error: rawEscaped len=%d should exceed MaxWorkerArgsBytes", len(rawEscaped))
		}
		reqEsc := RequestFrame{Proto: 1, Type: "request", RequestID: "req-esc", Tool: "document_inspect", Slot: "light", Args: rawEscaped, DeadlineMs: 5000}
		if err := reqEsc.Validate(); err != nil {
			t.Fatalf("escaped lexemes normalizing to exact cap rejected: %v", err)
		}

		// 2. MaxResponseDataBytes (1 MiB) exact cap-1, cap, cap+1
		dataPrefixLen := len(`{"d":""}`)
		for _, delta := range []int{-1, 0, 1} {
			padLen := MaxResponseDataBytes - dataPrefixLen + delta
			resp := ResponseFrame{Proto: 1, Type: "response", RequestID: "req-rcap", OK: true, Data: json.RawMessage(`{"d":"` + strings.Repeat("b", padLen) + `"}`)}
			err := resp.Validate()
			if delta <= 0 && err != nil {
				t.Fatalf("data cap%+d rejected: %v", delta, err)
			}
			if delta > 0 && !errors.Is(err, ErrDataTooLarge) {
				t.Fatalf("data cap%+d expected ErrDataTooLarge, got: %v", delta, err)
			}
		}

		// 3. MaxInlineResultBytes (256 KiB) exact cap-1, cap, cap+1 on StateRecordEnvelope(job/completed)
		resPrefixLen := len(`{"r":""}`)
		for _, delta := range []int{-1, 0, 1} {
			padLen := MaxInlineResultBytes - resPrefixLen + delta
			pl := map[string]any{
				"job_id": "job_20261225abcd1234", "state": "completed", "version": 2, "tool": "document_ocr",
				"principal_hash": "0123456789abcdef0123456789abcdef",
				"created_at":     "2026-12-25T05:00:00Z", "updated_at": "2026-12-25T05:00:12Z",
				"started_at": "2026-12-25T05:00:01Z", "completed_at": "2026-12-25T05:00:12Z",
				"done": 1, "total": 1, "stage": "done", "partial": false, "needs_review": false,
				"review_count": 0, "review_items": []any{}, "outputs": []any{},
				"result": map[string]any{"r": strings.Repeat("c", padLen)},
			}
			crc, err := ComputeStateRecordCRC32(1, "job", 2, pl)
			if err != nil {
				t.Fatalf("crc: %v", err)
			}
			envBytes, _ := CanonicalJSON(map[string]any{
				"schema_version": 1, "record_type": "job", "version": 2, "crc32": crc, "payload": pl,
			})
			err = ValidateStateRecordEnvelope(envBytes)
			// R6-B2: the padded {"r":...} object is not a faithful
			// document_ocr CompletedOutput, so at/under the cap it is
			// rejected by inner validation (ErrInvalidStateRecord, not
			// ErrInlineResultTooLarge); over the cap the size check fires
			// first with ErrInlineResultTooLarge. Valid inner results are
			// accepted in the R6 durable-record test.
			if delta <= 0 && !errors.Is(err, ErrInvalidStateRecord) {
				t.Fatalf("inline result cap%+d expected inner-validation ErrInvalidStateRecord, got: %v", delta, err)
			}
			if delta > 0 && !errors.Is(err, ErrInlineResultTooLarge) {
				t.Fatalf("inline result cap%+d expected ErrInlineResultTooLarge, got: %v", delta, err)
			}
		}
	})

	t.Run("pipeline_and_preview_binding_contract", func(t *testing.T) {
		src := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		src2 := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
		// B3a: absent params == {} == explicit defaults
		hAbsent, err := ComputeCanonicalHash("document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}})
		if err != nil {
			t.Fatalf("hAbsent: %v", err)
		}
		hEmpty, err := ComputeCanonicalHash("document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "params": map[string]any{}})
		if err != nil {
			t.Fatalf("hEmpty: %v", err)
		}
		hExplicit, err := ComputeCanonicalHash("document_pipeline", map[string]any{
			"recipe": "receipt_archive", "inputs": []any{src},
			"params": map[string]any{"output_type": "pdfa-2b", "dewarp": "auto", "extract_kv": true, "assemble_pdf": true, "contact_sheet": true},
		})
		if err != nil {
			t.Fatalf("hExplicit: %v", err)
		}
		if hAbsent != pf.PipelineBinding.AbsentEmptyExplicitHash || hEmpty != hAbsent || hExplicit != hAbsent {
			t.Fatalf("absent/empty/explicit hash mismatch: %s / %s / %s want %s", hAbsent, hEmpty, hExplicit, pf.PipelineBinding.AbsentEmptyExplicitHash)
		}
		// B3b: overrides change canonical hash
		hOv, err := ComputeCanonicalHash("document_pipeline", map[string]any{
			"recipe": "receipt_archive", "inputs": []any{src},
			"overrides": map[string]any{"field_overrides": map[string]any{"total": 1100}},
		})
		if err != nil || hOv != pf.PipelineBinding.WithOverridesHash || hOv == hAbsent {
			t.Fatalf("override hash check failed: got %s want %s err=%v", hOv, pf.PipelineBinding.WithOverridesHash, err)
		}
		// B3c: preview binding requires non-empty targets & normalizes equivalent raw forms
		if _, err := ComputePreviewBindingHash(src, "affected_pages", 300, true, nil); err == nil {
			t.Fatal("expected empty targets to fail ComputePreviewBindingHash")
		}
		rawTargets := []any{
			map[string]any{"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2"},
			map[string]any{"kind": "bbox", "page": 1, "rect": []any{50, 100, 250, 120}},
		}
		explicitTargets := []any{
			map[string]any{"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2", "case_sensitive": false, "whole_word": false, "expand_pt": 3},
			map[string]any{"kind": "bbox", "page": 1, "rect": []any{50, 100, 250, 120}, "expand_pt": 3},
		}
		h, err := ComputePreviewBindingHash(src, "affected_pages", 300, true, rawTargets)
		if err != nil || h != pf.PipelineBinding.PreviewNormalizedHash {
			t.Fatalf("preview binding mismatch: got %s want %s err=%v", h, pf.PipelineBinding.PreviewNormalizedHash, err)
		}
		if err := VerifyPreviewBindingForArgs(h, src, "affected_pages", 300, true, explicitTargets); err != nil {
			t.Fatalf("equivalent normalized targets failed verification: %v", err)
		}
		if err := VerifyPreviewBindingForArgs(h, src, "affected_pages", 300, true, []any{
			map[string]any{"kind": "text", "query": "OTHER", "pages": "1-2"},
		}); !errors.Is(err, ErrPreviewBindMismatch) {
			t.Fatalf("expected ErrPreviewBindMismatch, got: %v", err)
		}
		// B3d: publish_clean binds inputs + normalized targets + overrides
		pcHash, err := ComputePublishCleanBindingHash([]string{src}, []any{map[string]any{"kind": "text", "query": "SECRET"}}, nil)
		if err != nil || pcHash != pf.PipelineBinding.PublishCleanBindingHash {
			t.Fatalf("publish_clean binding mismatch: got %s want %s err=%v", pcHash, pf.PipelineBinding.PublishCleanBindingHash, err)
		}
		if err := VerifyPublishCleanBinding(pcHash, []string{src}, []any{map[string]any{"kind": "text", "query": "SECRET", "case_sensitive": false, "whole_word": false, "expand_pt": 3}}, nil); err != nil {
			t.Fatalf("publish_clean equivalent normalized targets failed: %v", err)
		}
		if err := VerifyPublishCleanBinding(pcHash, []string{src2}, []any{map[string]any{"kind": "text", "query": "SECRET"}}, nil); !errors.Is(err, ErrPreviewBindMismatch) {
			t.Fatalf("swapping publish_clean input should fail binding, got: %v", err)
		}
		if err := VerifyPublishCleanBinding(pcHash, []string{src, src2}, []any{map[string]any{"kind": "text", "query": "SECRET"}}, nil); !errors.Is(err, ErrPreviewBindMismatch) {
			t.Fatalf("adding publish_clean input should fail binding, got: %v", err)
		}
		if err := VerifyPublishCleanBinding(pcHash, []string{src}, []any{map[string]any{"kind": "text", "query": "SECRET"}}, map[string]any{"field_overrides": map[string]any{"k": "v"}}); !errors.Is(err, ErrPreviewBindMismatch) {
			t.Fatalf("adding override after publish_clean preview should fail binding, got: %v", err)
		}
		// B3e: strict pipeline type rejections
		for _, tc := range pf.PipelineBinding.InvalidTypeStrictArgs {
			if err := ValidatePipelineArgs(tc.Args); err == nil {
				t.Fatalf("expected strict pipeline validation failure for %s", tc.Name)
			}
		}
	})

	t.Run("direct_request_frame_invariants_b4", func(t *testing.T) {
		src := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		badFrames := []RequestFrame{
			{Proto: 1, Type: "request", RequestID: "r1", JobID: "job_20261225abcd1234", Tool: "document_redact", Slot: "heavy",
				Args: json.RawMessage(`{"source":"` + src + `","mode":"apply","targets":[{"kind":"text","query":"X"}]}`), DeadlineMs: 60000},
			{Proto: 1, Type: "request", RequestID: "r2", Tool: "document_extract", Slot: "light",
				Args: json.RawMessage(`{"source":"` + src + `","format":"rows","include":["text"]}`), DeadlineMs: 5000},
			{Proto: 1, Type: "request", RequestID: "r3", Tool: "document_render", Slot: "light",
				Args: json.RawMessage(`{"source":"` + src + `","dpi":null}`), DeadlineMs: 5000},
			{Proto: 1, Type: "request", RequestID: "r4", Tool: "document_inspect", Slot: "light",
				Args: json.RawMessage(`{"source":"` + src + `","clientSecret":"x"}`), DeadlineMs: 5000},
			{Proto: 1, Type: "request", RequestID: "r5", Tool: "document_inspect", Slot: "light",
				Args: json.RawMessage(`{"source":"` + src + `","note":"../etc/passwd"}`), DeadlineMs: 5000},
		}
		for i, rf := range badFrames {
			if err := rf.Validate(); err == nil {
				t.Fatalf("direct-constructed RequestFrame[%d] unexpectedly passed Validate()", i)
			}
			if _, err := EncodeFrame(rf); err == nil {
				t.Fatalf("direct-constructed RequestFrame[%d] unexpectedly passed EncodeFrame()", i)
			}
		}
	})

	t.Run("label_quantifier_boundaries_code_and_schema", func(t *testing.T) {
		_, loader := loadAuthoredSchemaRegistry(t)
		lblSchema := resolveRef(t, loader, "envelope.schema.json#/$defs/Label")
		cases := append([]struct {
			Name  string
			Value string
			Valid bool
		}{
			{Name: "valid_256_emoji_max", Value: strings.Repeat("🧾", 256), Valid: true},
			{Name: "invalid_257_emoji_max_plus_1", Value: strings.Repeat("🧾", 257), Valid: false},
		}, func() []struct {
			Name  string
			Value string
			Valid bool
		} {
			out := make([]struct {
				Name  string
				Value string
				Valid bool
			}, len(pf.Labels))
			for i, l := range pf.Labels {
				out[i] = struct {
					Name  string
					Value string
					Valid bool
				}{l.Name, l.Value, l.Valid}
			}
			return out
		}()...)
		for _, tc := range cases {
			t.Run(tc.Name, func(t *testing.T) {
				codeOK := validateLabel(tc.Value)
				schemaErr := lblSchema.Validate(tc.Value)
				if tc.Valid {
					if !codeOK || schemaErr != nil {
						t.Fatalf("valid label rejected: codeOK=%v schemaErr=%v", codeOK, schemaErr)
					}
				} else {
					if codeOK || schemaErr == nil {
						t.Fatalf("invalid label accepted: codeOK=%v schemaErr=%v", codeOK, schemaErr)
					}
				}
			})
		}
	})

	t.Run("job_status_coherence_runtime", func(t *testing.T) {
		// Validate every job_status output vector in tools.json through ValidateJobStatusOutput.
		tvRaw, err := os.ReadFile(filepath.Join(testdataDir, "tools.json"))
		if err != nil {
			t.Fatalf("read tools.json: %v", err)
		}
		var tv genericVectorFile
		if err := json.Unmarshal(tvRaw, &tv); err != nil {
			t.Fatalf("parse tools.json: %v", err)
		}
		checkedJobStatus := 0
		for _, v := range tv.Vectors {
			if v.Schema != "tools/job_status.schema.json#/$defs/output" {
				continue
			}
			checkedJobStatus++
			t.Run("tools_json/"+v.Name, func(t *testing.T) {
				err := ValidateJobStatusOutput(v.Value)
				wantValid := boolDefault(v.SemanticValid, v.Valid)
				if wantValid && err != nil {
					t.Fatalf("expected valid job_status output, got: %v", err)
				}
				if !wantValid && err == nil {
					t.Fatalf("expected invalid job_status output to fail")
				}
			})
		}
		if checkedJobStatus < 8 {
			t.Fatalf("expected >=8 job_status output vectors in tools.json, got %d", checkedJobStatus)
		}

		// Additional cross-branch leakage and boundary checks (R4-6).
		incoherent := []string{
			`{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":1,"outputs":[],"review_items":[],"result":{"ok":true}}`,
			`{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":3,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result":{"ok":true}}`,
			`{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result_truncated":true,"result_artifact_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555","truncation":{"truncated":true,"reason":"inline_result_budget","unit":"bytes","original_size":412000,"returned_size":0,"artifact_id":"sha256:6666666666666666666666666666666666666666666666666666666666666666"}}`,
			// failed without error
			`{"job_id":"job_20261225abcd1237","state":"failed","version":2,"tool":"document_ocr"}`,
			// cancelled with error (cross-branch leakage)
			`{"job_id":"job_20261225abcd1237","state":"cancelled","version":2,"tool":"document_ocr","error":{"error_code":"cancelled","error":"stop"}}`,
			// working with result (cross-branch leakage)
			`{"job_id":"job_20261225abcd1237","state":"working","version":2,"tool":"document_ocr","done":1,"total":2,"stage":"ocr","result":{"ok":true}}`,
			// list output with single-job state field (cross-branch leakage)
			`{"jobs":[],"state":"working"}`,
			// completed spill missing result_artifact_id
			`{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result_truncated":true,"truncation":{"truncated":true,"reason":"inline_result_budget","unit":"bytes","original_size":300000,"returned_size":0,"artifact_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555"}}`,
			// completed with garbage confidence_summary inside review_items
			`{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":true,"review_count":1,"outputs":[],"review_items":[{"kind":"low_confidence","severity":"warning","confidence_summary":{"stage":"ocr","calibration_status":"calibrated","score":1.5,"components":{}}}],"result":{"ok":true}}`,
		}
		for i, raw := range incoherent {
			if err := ValidateJobStatusOutput([]byte(raw)); err == nil {
				t.Fatalf("incoherent job_status[%d] unexpectedly passed", i)
			}
		}
	})

	t.Run("confidence_summary_code_and_schema_parity", func(t *testing.T) {
		_, loader := loadAuthoredSchemaRegistry(t)
		csSchema := resolveRef(t, loader, "envelope.schema.json#/$defs/ConfidenceSummary")
		for _, tc := range pf.ConfidenceSummary {
			t.Run(tc.Name, func(t *testing.T) {
				codeErr := ValidateConfidenceSummary(tc.Value)
				schemaErr := csSchema.Validate(tc.Value)
				if tc.Valid {
					if codeErr != nil {
						t.Fatalf("code rejected valid confidence_summary: %v", codeErr)
					}
					if schemaErr != nil {
						t.Fatalf("schema rejected valid confidence_summary: %v", schemaErr)
					}
				} else {
					if codeErr == nil {
						t.Fatalf("code accepted invalid confidence_summary")
					}
					if schemaErr == nil {
						t.Fatalf("schema accepted invalid confidence_summary")
					}
				}
			})
		}
		// Go-reachable NaN/Inf and >32 components checks
		for name, bad := range map[string]any{
			"nan_score":     map[string]any{"stage": "ocr", "calibration_status": "calibrated", "score": math.NaN(), "components": map[string]any{}},
			"inf_score":     map[string]any{"stage": "ocr", "calibration_status": "calibrated", "score": math.Inf(1), "components": map[string]any{}},
			"nan_component": map[string]any{"stage": "ocr", "calibration_status": "calibrated", "score": 0.5, "components": map[string]any{"x": math.NaN()}},
			"inf_component": map[string]any{"stage": "ocr", "calibration_status": "calibrated", "score": 0.5, "components": map[string]any{"x": math.Inf(-1)}},
			"over_32_comp": func() any {
				c := make(map[string]any, 33)
				for i := 0; i < 33; i++ {
					c[strings.Repeat("k", 1)+string(rune('a'+i/26))+string(rune('a'+i%26))] = i
				}
				return map[string]any{"stage": "ocr", "calibration_status": "calibrated", "score": 0.5, "components": c}
			}(),
		} {
			if err := ValidateConfidenceSummary(bad); err == nil {
				t.Fatalf("ValidateConfidenceSummary accepted %s", name)
			}
		}
	})

	t.Run("empty_collection_byte_parity", func(t *testing.T) {
		for _, tc := range pf.EmptyCollectionByteParity {
			t.Run(tc.Name, func(t *testing.T) {
				gotRaw, err := CanonicalJSONOfRaw(tc.Input)
				if err != nil {
					t.Fatalf("CanonicalJSONOfRaw: %v", err)
				}
				if string(gotRaw) != tc.CanonicalJSON {
					t.Fatalf("CanonicalJSONOfRaw mismatch: got %s want %s", gotRaw, tc.CanonicalJSON)
				}
				var v any
				if err := json.Unmarshal(tc.Input, &v); err != nil {
					t.Fatalf("unmarshal: %v", err)
				}
				gotVal, err := CanonicalJSON(v)
				if err != nil {
					t.Fatalf("CanonicalJSON: %v", err)
				}
				if string(gotVal) != tc.CanonicalJSON {
					t.Fatalf("CanonicalJSON mismatch: got %s want %s", gotVal, tc.CanonicalJSON)
				}
			})
		}
		// ErrorData empty collection preservation (non-nil empty slices/maps must not drop to null or vanish)
		ed := ErrorData{
			MissingFields: []string{},
			Details:       map[string]any{},
		}
		b, err := json.Marshal(ed)
		if err != nil {
			t.Fatalf("marshal ErrorData: %v", err)
		}
		canon, err := CanonicalJSONOfRaw(b)
		if err != nil {
			t.Fatalf("CanonicalJSONOfRaw(ErrorData): %v", err)
		}
		want := `{"details":{},"missing_fields":[]}`
		if string(canon) != want {
			t.Fatalf("ErrorData empty collection byte parity mismatch: got %s want %s", canon, want)
		}
	})

	t.Run("truncation_envelope_coherence", func(t *testing.T) {
		for _, tc := range pf.TruncationEnvelopeCoherence {
			t.Run(tc.Name, func(t *testing.T) {
				var tm *TruncationMeta
				if len(tc.Truncation) > 0 && string(tc.Truncation) != "null" {
					var parsed TruncationMeta
					if err := json.Unmarshal(tc.Truncation, &parsed); err != nil {
						t.Fatalf("unmarshal truncation: %v", err)
					}
					tm = &parsed
				}
				err := ValidateTruncatedEnvelope(tc.Truncated, tm, nil)
				if tc.Valid && err != nil {
					t.Fatalf("expected valid truncated envelope, got: %v", err)
				}
				if !tc.Valid && err == nil {
					t.Fatalf("expected invalid truncated envelope to fail")
				}
			})
		}
	})
}

// TestStoredPreviewBindingVerification tests R4-1 server-side stored-binding lookup
// and exact identifying-field enforcement for both document_redact(apply) and
// document_pipeline(publish_clean).
func TestStoredPreviewBindingVerification(t *testing.T) {
	src1 := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	src2 := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	prevID := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	unknownID := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	otherHash := strings.Repeat("0", 64)

	rawTargets := []any{
		map[string]any{"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2"},
		map[string]any{"kind": "bbox", "page": 1, "rect": []any{50, 100, 250, 120}},
	}
	equivTargets := []any{
		map[string]any{"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2", "case_sensitive": false, "whole_word": false, "expand_pt": 3},
		map[string]any{"kind": "bbox", "page": 1, "rect": []any{50, 100, 250, 120}, "expand_pt": 3},
	}
	diffTargets := []any{
		map[string]any{"kind": "text", "query": "DIFFERENT", "pages": "1-2"},
		map[string]any{"kind": "bbox", "page": 1, "rect": []any{50, 100, 250, 120}},
	}

	hRedact, err := ComputePreviewBindingHash(src1, "affected_pages", 300, true, rawTargets)
	if err != nil {
		t.Fatalf("ComputePreviewBindingHash: %v", err)
	}
	redactStore := map[string]StoredPreviewBinding{
		prevID: {
			Tool:               "document_redact",
			PreviewArtifactID:  prevID,
			PreviewBindingHash: hRedact,
			SourceArtifactID:   src1,
			Scope:              "affected_pages",
			DPI:                300,
			ReOCR:              true,
			Targets:            rawTargets,
		},
	}

	// Positive: exact match and normalized-equivalent match
	if err := VerifyApplyAgainstStoredPreviewBinding(redactStore, prevID, hRedact, src1, "affected_pages", 300, true, rawTargets); err != nil {
		t.Fatalf("exact stored apply failed: %v", err)
	}
	if err := VerifyApplyAgainstStoredPreviewBinding(redactStore, prevID, hRedact, src1, "affected_pages", 300, true, equivTargets); err != nil {
		t.Fatalf("equivalent stored apply failed: %v", err)
	}

	// Negative: unknown preview_artifact_id, missing/wrong hash, and mismatch on EVERY identifying field
	negRedact := []struct {
		name     string
		prevID   string
		clientH  string
		src      string
		scope    string
		dpi      int
		reOCR    bool
		targets  []any
		modStore func() map[string]StoredPreviewBinding
	}{
		{"unknown_preview_artifact_id", unknownID, hRedact, src1, "affected_pages", 300, true, rawTargets, nil},
		{"missing_client_hash", prevID, "", src1, "affected_pages", 300, true, rawTargets, nil},
		{"wrong_client_hash", prevID, otherHash, src1, "affected_pages", 300, true, rawTargets, nil},
		{"mismatch_source_artifact_id", prevID, hRedact, src2, "affected_pages", 300, true, rawTargets, nil},
		{"mismatch_scope", prevID, hRedact, src1, "all_pages", 300, true, rawTargets, nil},
		{"mismatch_dpi", prevID, hRedact, src1, "affected_pages", 150, true, rawTargets, nil},
		{"mismatch_re_ocr", prevID, hRedact, src1, "affected_pages", 300, false, rawTargets, nil},
		{"mismatch_targets", prevID, hRedact, src1, "affected_pages", 300, true, diffTargets, nil},
		{"client_supplied_hash_for_diff_target_not_trusted", prevID, func() string {
			h2, _ := ComputePreviewBindingHash(src2, "affected_pages", 300, true, rawTargets)
			return h2
		}(), src2, "affected_pages", 300, true, rawTargets, nil},
		{"tampered_stored_binding_hash", prevID, otherHash, src1, "affected_pages", 300, true, rawTargets, func() map[string]StoredPreviewBinding {
			cp := redactStore[prevID]
			cp.PreviewBindingHash = otherHash
			return map[string]StoredPreviewBinding{prevID: cp}
		}},
		{"wrong_tool_in_store", prevID, hRedact, src1, "affected_pages", 300, true, rawTargets, func() map[string]StoredPreviewBinding {
			cp := redactStore[prevID]
			cp.Tool = "document_pipeline"
			return map[string]StoredPreviewBinding{prevID: cp}
		}},
	}
	for _, tc := range negRedact {
		t.Run("redact/"+tc.name, func(t *testing.T) {
			st := redactStore
			if tc.modStore != nil {
				st = tc.modStore()
			}
			err := VerifyApplyAgainstStoredPreviewBinding(st, tc.prevID, tc.clientH, tc.src, tc.scope, tc.dpi, tc.reOCR, tc.targets)
			if !errors.Is(err, ErrPreviewBindMismatch) {
				t.Fatalf("expected ErrPreviewBindMismatch, got: %v", err)
			}
		})
	}

	// PublishClean stored preview binding
	pcTargets := []any{map[string]any{"kind": "text", "query": "SECRET"}}
	pcEquiv := []any{map[string]any{"kind": "text", "query": "SECRET", "case_sensitive": false, "whole_word": false, "expand_pt": 3}}
	pcDiff := []any{map[string]any{"kind": "text", "query": "OTHER"}}
	hPC, err := ComputePublishCleanBindingHash([]string{src1}, pcTargets, nil)
	if err != nil {
		t.Fatalf("ComputePublishCleanBindingHash: %v", err)
	}
	pcStore := map[string]StoredPreviewBinding{
		prevID: {
			Tool:               "document_pipeline",
			PreviewArtifactID:  prevID,
			PreviewBindingHash: hPC,
			Inputs:             []string{src1},
			Targets:            pcTargets,
		},
	}
	if err := VerifyPublishCleanAgainstStoredPreviewBinding(pcStore, prevID, hPC, []string{src1}, pcTargets, nil); err != nil {
		t.Fatalf("exact stored publish_clean failed: %v", err)
	}
	if err := VerifyPublishCleanAgainstStoredPreviewBinding(pcStore, prevID, hPC, []string{src1}, pcEquiv, nil); err != nil {
		t.Fatalf("equiv stored publish_clean failed: %v", err)
	}

	negPC := []struct {
		name      string
		prevID    string
		clientH   string
		inputs    []string
		targets   []any
		overrides map[string]any
		store     map[string]StoredPreviewBinding
	}{
		{"unknown_preview_id", unknownID, hPC, []string{src1}, pcTargets, nil, pcStore},
		{"missing_hash", prevID, "", []string{src1}, pcTargets, nil, pcStore},
		{"wrong_hash", prevID, otherHash, []string{src1}, pcTargets, nil, pcStore},
		{"swapped_input", prevID, hPC, []string{src2}, pcTargets, nil, pcStore},
		{"added_input", prevID, hPC, []string{src1, src2}, pcTargets, nil, pcStore},
		{"mismatch_targets", prevID, hPC, []string{src1}, pcDiff, nil, pcStore},
		{"added_overrides", prevID, hPC, []string{src1}, pcTargets, map[string]any{"field_overrides": map[string]any{"a": "b"}}, pcStore},
		{"wrong_tool_redact_store", prevID, hPC, []string{src1}, pcTargets, nil, redactStore},
	}
	for _, tc := range negPC {
		t.Run("publish_clean/"+tc.name, func(t *testing.T) {
			err := VerifyPublishCleanAgainstStoredPreviewBinding(tc.store, tc.prevID, tc.clientH, tc.inputs, tc.targets, tc.overrides)
			if !errors.Is(err, ErrPreviewBindMismatch) {
				t.Fatalf("expected ErrPreviewBindMismatch, got: %v", err)
			}
		})
	}
}

// TestMaxJSONDepthBoundaries enforces R4-3 (MaxJSONDepth == 32) at boundaries
// max-1 (31), max (32), max+1 (33), and extreme (2000) across objects, arrays,
// and mixed nesting through every JSON entry point.
func TestMaxJSONDepthBoundaries(t *testing.T) {
	if MaxJSONDepth != 32 {
		t.Fatalf("expected MaxJSONDepth == 32, got %d", MaxJSONDepth)
	}
	makeObjRaw := func(d int) []byte {
		return []byte(strings.Repeat(`{"a":`, d) + `1` + strings.Repeat(`}`, d))
	}
	makeArrRaw := func(d int) []byte {
		return []byte(strings.Repeat(`[`, d) + `1` + strings.Repeat(`]`, d))
	}
	makeMixedRaw := func(d int) []byte {
		var open, closeBuf strings.Builder
		closers := make([]byte, d)
		for i := 0; i < d; i++ {
			if i%2 == 0 {
				open.WriteString(`{"k":`)
				closers[d-1-i] = '}'
			} else {
				open.WriteByte('[')
				closers[d-1-i] = ']'
			}
		}
		closeBuf.Write(closers)
		return []byte(open.String() + `1` + closeBuf.String())
	}
	makeNestedVal := func(d int) any {
		var v any = 1
		for i := 0; i < d; i++ {
			if i%2 == 0 {
				v = map[string]any{"a": v}
			} else {
				v = []any{v}
			}
		}
		return v
	}

	// 1. CanonicalJSONOfRaw & CanonicalJSON & ComputeCanonicalHashBytes
	for _, shape := range []struct {
		name string
		fn   func(int) []byte
	}{
		{"obj", makeObjRaw},
		{"arr", makeArrRaw},
		{"mixed", makeMixedRaw},
	} {
		for _, depth := range []int{MaxJSONDepth - 1, MaxJSONDepth, MaxJSONDepth + 1, 2000} {
			raw := shape.fn(depth)
			_, err := CanonicalJSONOfRaw(raw)
			if depth <= MaxJSONDepth && err != nil {
				t.Fatalf("CanonicalJSONOfRaw(%s, depth=%d) failed: %v", shape.name, depth, err)
			}
			if depth > MaxJSONDepth && !errors.Is(err, ErrMaxDepthExceeded) {
				t.Fatalf("CanonicalJSONOfRaw(%s, depth=%d) expected ErrMaxDepthExceeded, got: %v", shape.name, depth, err)
			}
		}
	}
	for _, depth := range []int{MaxJSONDepth - 1, MaxJSONDepth, MaxJSONDepth + 1, 2000} {
		v := makeNestedVal(depth)
		_, err := CanonicalJSON(v)
		if depth <= MaxJSONDepth && err != nil {
			t.Fatalf("CanonicalJSON(depth=%d) failed: %v", depth, err)
		}
		if depth > MaxJSONDepth && !errors.Is(err, ErrMaxDepthExceeded) {
			t.Fatalf("CanonicalJSON(depth=%d) expected ErrMaxDepthExceeded, got: %v", depth, err)
		}
	}

	// 2. ComputeCanonicalHashBytes, ValidateWorkerArgs, NormalizeToolArgs
	src := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	// Top-level args object counts as depth 1, so nested depth MaxJSONDepth-1 gives total MaxJSONDepth (ok),
	// while nested depth MaxJSONDepth gives total MaxJSONDepth+1 (reject).
	okArgs := map[string]any{"source": src, "nested": makeNestedVal(MaxJSONDepth - 1)}
	badArgs := map[string]any{"source": src, "nested": makeNestedVal(MaxJSONDepth)}
	extremeArgs := map[string]any{"source": src, "nested": makeNestedVal(2000)}

	if _, _, err := ComputeCanonicalHashBytes("document_inspect", okArgs); err != nil {
		t.Fatalf("ComputeCanonicalHashBytes at max depth failed: %v", err)
	}
	if _, _, err := ComputeCanonicalHashBytes("document_inspect", badArgs); !errors.Is(err, ErrMaxDepthExceeded) {
		t.Fatalf("ComputeCanonicalHashBytes at max+1 expected ErrMaxDepthExceeded, got: %v", err)
	}
	if err := ValidateWorkerArgs("document_inspect", okArgs, nil); err != nil {
		t.Fatalf("ValidateWorkerArgs at max depth failed: %v", err)
	}
	if err := ValidateWorkerArgs("document_inspect", badArgs, nil); !errors.Is(err, ErrMaxDepthExceeded) {
		t.Fatalf("ValidateWorkerArgs at max+1 expected ErrMaxDepthExceeded, got: %v", err)
	}
	if err := ValidateWorkerArgs("document_inspect", extremeArgs, nil); !errors.Is(err, ErrMaxDepthExceeded) {
		t.Fatalf("ValidateWorkerArgs at depth 2000 expected ErrMaxDepthExceeded, got: %v", err)
	}
	if _, err := NormalizeToolArgs("document_inspect", okArgs); err != nil {
		t.Fatalf("NormalizeToolArgs at max depth failed: %v", err)
	}
	if _, err := NormalizeToolArgs("document_inspect", badArgs); !errors.Is(err, ErrMaxDepthExceeded) {
		t.Fatalf("NormalizeToolArgs at max+1 expected ErrMaxDepthExceeded, got: %v", err)
	}

	// 3. DecodeFrame, ValidateStateRecordEnvelope, ValidateJobStatusOutput at depth 33 and 2000
	for _, depth := range []int{MaxJSONDepth + 1, 2000} {
		// Frame envelope is depth 1, data is depth 2, so inner depth-2 reaches total depth
		deepPayload := makeObjRaw(depth - 1)
		frameRaw := []byte(`{"proto":1,"type":"response","request_id":"req-d","ok":true,"data":` + string(deepPayload) + `}`)
		if _, err := DecodeFrame(frameRaw); !errors.Is(err, ErrMaxDepthExceeded) {
			t.Fatalf("DecodeFrame(depth=%d) expected ErrMaxDepthExceeded, got: %v", depth, err)
		}
		stateRaw := []byte(`{"schema_version":1,"record_type":"job","version":1,"crc32":"00000000","payload":` + string(deepPayload) + `}`)
		if err := ValidateStateRecordEnvelope(stateRaw); !errors.Is(err, ErrMaxDepthExceeded) {
			t.Fatalf("ValidateStateRecordEnvelope(depth=%d) expected ErrMaxDepthExceeded, got: %v", depth, err)
		}
		jsRaw := []byte(`{"job_id":"job_20261225abcd1237","state":"completed","version":1,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result":` + string(deepPayload) + `}`)
		if err := ValidateJobStatusOutput(jsRaw); !errors.Is(err, ErrMaxDepthExceeded) {
			t.Fatalf("ValidateJobStatusOutput(depth=%d) expected ErrMaxDepthExceeded, got: %v", depth, err)
		}
	}
}

// TestHelloAckOver64CapabilitiesAndPipelineHardening covers R4-5 (>64 caps)
// and R4-4 (hardened ValidatePipelineArgs unknown param + bad enum).
func TestHelloAckOver64CapabilitiesAndPipelineHardening(t *testing.T) {
	makeEngines := func(n int) []EngineCapability {
		out := make([]EngineCapability, n)
		for i := range out {
			out[i] = EngineCapability{
				Name:      "e" + string(rune('a'+i/26)) + string(rune('a'+i%26)),
				Version:   "1.0",
				Available: true,
				License:   "MIT",
			}
		}
		return out
	}
	makeModels := func(n int) []ModelCapability {
		out := make([]ModelCapability, n)
		for i := range out {
			out[i] = ModelCapability{
				Name:     "m" + string(rune('a'+i/26)) + string(rune('a'+i%26)),
				SHA256:   strings.Repeat("a", 64),
				Verified: true,
				License:  "MIT",
			}
		}
		return out
	}
	f64 := HelloAckFrame{
		Proto: 1, Type: "hello_ack", WorkerVersion: "0.1.0",
		DeploymentProfile: "pi-doc", Arch: "arm64", HeavySlots: 1, LightSlots: 2,
		Engines: makeEngines(64), Models: makeModels(64),
	}
	if err := f64.Validate(); err != nil {
		t.Fatalf("HelloAckFrame rejected exact 64 engines+models: %v", err)
	}
	fEng65 := f64
	fEng65.Engines = makeEngines(65)
	if err := fEng65.Validate(); err == nil {
		t.Fatal("HelloAckFrame accepted 65 engines (>64)")
	}
	fMod65 := f64
	fMod65.Models = makeModels(65)
	if err := fMod65.Validate(); err == nil {
		t.Fatal("HelloAckFrame accepted 65 models (>64)")
	}

	src := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	for name, args := range map[string]map[string]any{
		"unknown_param_key": {
			"recipe": "receipt_archive",
			"inputs": []any{src},
			"params": map[string]any{"bogus_param": true},
		},
		"invalid_enum_output_type": {
			"recipe": "receipt_archive",
			"inputs": []any{src},
			"params": map[string]any{"output_type": "pdfa-9z"},
		},
		"invalid_enum_optimize_profile": {
			"recipe": "publish_clean",
			"inputs": []any{src},
			"params": map[string]any{"optimize_profile": "mega_lossy"},
		},
	} {
		if err := ValidatePipelineArgs(args); err == nil {
			t.Fatalf("ValidatePipelineArgs accepted %s", name)
		}
	}
}

// TestPatternTrailingNewlineAudit verifies every single-line pattern across all 28
// authored schemas explicitly rejects \r and \n via a sibling "not" guard (B1).
func TestPatternTrailingNewlineAudit(t *testing.T) {
	var paths []string
	coreMatches, _ := filepath.Glob(filepath.Join(schemasV1Dir, "*.schema.json"))
	toolMatches, _ := filepath.Glob(filepath.Join(schemasV1Dir, "tools", "*.schema.json"))
	paths = append(paths, coreMatches...)
	paths = append(paths, toolMatches...)
	if len(paths) != 28 {
		t.Fatalf("expected 28 authored schemas, got %d", len(paths))
	}
	var walk func(file, path string, node any)
	walk = func(file, path string, node any) {
		switch tv := node.(type) {
		case map[string]any:
			if pat, ok := tv["pattern"].(string); ok && !strings.HasSuffix(path, ".not") && !strings.Contains(path, ".not.") {
				if _, err := regexp.Compile(pat); err != nil {
					t.Errorf("%s%s: invalid RE2 pattern %q: %v", file, path, pat, err)
				}
				notRaw, hasNot := tv["not"].(map[string]any)
				guarded := false
				if hasNot {
					if np, ok := notRaw["pattern"].(string); ok && np == "[\\r\\n]" {
						guarded = true
					}
					if anyOf, ok := notRaw["anyOf"].([]any); ok {
						for _, branch := range anyOf {
							if bm, ok := branch.(map[string]any); ok {
								if np, ok := bm["pattern"].(string); ok && np == "[\\r\\n]" {
									guarded = true
								}
							}
						}
					}
				}
				if !guarded {
					t.Errorf("%s%s: pattern %q lacks sibling not:{pattern:\"[\\\\r\\\\n]\"} guard", file, path, pat)
				}
			}
			for k, v := range tv {
				walk(file, path+"."+k, v)
			}
		case []any:
			for i, v := range tv {
				walk(file, path+"["+strings.Repeat("x", 0)+string(rune('0'+i%10))+"]", v)
			}
		}
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		walk(filepath.Base(p), "", doc)
	}
}

// TestSchemaVsCodeDefaultsDrift verifies Go's top-level AND nested default tables
// match every schema-declared default across all 21 bundled tool input schemas.
func TestSchemaVsCodeDefaultsDrift(t *testing.T) {
	resolveDef := func(prop map[string]any, defs map[string]any) (any, bool) {
		if d, ok := prop["default"]; ok {
			return d, true
		}
		if ref, ok := prop["$ref"].(string); ok && strings.HasPrefix(ref, "#/$defs/") {
			if target, ok := defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any); ok {
				if d, ok := target["default"]; ok {
					return d, true
				}
			}
		}
		return nil, false
	}
	matches, err := filepath.Glob(filepath.Join(bundledDir, "*.input.schema.json"))
	if err != nil || len(matches) != 21 {
		t.Fatalf("expected 21 bundled input schemas, got %d (err=%v)", len(matches), err)
	}
	nestedMaps := map[string]map[string]any{
		"document_redact__TargetText":              redactTargetDefaults["text"],
		"document_redact__TargetRegex":             redactTargetDefaults["regex"],
		"document_redact__TargetPii":               redactTargetDefaults["pii"],
		"document_redact__TargetBbox":              redactTargetDefaults["bbox"],
		"document_redact__TargetField":             redactTargetDefaults["field"],
		"image_process__OpResize":                  imageProcessOpDefaults["resize"],
		"image_process__OpRotate":                  imageProcessOpDefaults["rotate"],
		"image_process__OpThumbnail":               imageProcessOpDefaults["thumbnail"],
		"image_process__OpContactSheet":            imageProcessOpDefaults["contact_sheet"],
		"image_process__OpPhash":                   imageProcessOpDefaults["phash"],
		"image_process__OpBlurRegion":              imageProcessOpDefaults["blur_region"],
		"image_process__OpStripMetadata":           imageProcessOpDefaults["strip_metadata"],
		"image_process__OpOptimizeForLlm":          imageProcessOpDefaults["optimize_for_llm"],
		"document_transform__OpMerge":              documentTransformOpDefaults["merge"],
		"document_transform__OpResize":             documentTransformOpDefaults["resize"],
		"document_transform__OpWatermark":          documentTransformOpDefaults["watermark"],
		"document_transform__OpBates":              documentTransformOpDefaults["bates"],
		"document_transform__OpNUp":                documentTransformOpDefaults["n_up"],
		"document_transform__OpBooklet":            documentTransformOpDefaults["booklet"],
		"document_transform__OpEncrypt":            documentTransformOpDefaults["encrypt"],
		"document_transform__OpOptimize":           documentTransformOpDefaults["optimize"],
		"document_transform__OpConvert":            documentTransformOpDefaults["convert"],
		"document_transform__OpCheckRepair":        documentTransformOpDefaults["check_repair"],
		"document_transform__BookmarkItem":         {"level": 0},
		"document_transform__PageLabelRange":       {"start_number": 1},
		"document_pipeline__ParamsReceiptArchive":  pipelineParamsDefaults["receipt_archive"],
		"document_pipeline__ParamsPhotoScan":       pipelineParamsDefaults["photo_scan"],
		"document_pipeline__ParamsSearchablePdf":   pipelineParamsDefaults["searchable_pdf"],
		"document_pipeline__ParamsTaxEvidencePack": pipelineParamsDefaults["tax_evidence_pack"],
		"document_pipeline__ParamsPublishClean":    pipelineParamsDefaults["publish_clean"],
		"document_pipeline__ParamsBookScan":        pipelineParamsDefaults["book_scan"],
		"document_pipeline__ParamsStitchAndOcr":    pipelineParamsDefaults["stitch_and_ocr"],
		"document_pipeline__ParamsFormFillBatch":   pipelineParamsDefaults["form_fill_batch"],
		"document_pipeline__ParamsImageBatch":      pipelineParamsDefaults["image_batch"],
		"document_pipeline__ParamsFilingProposal":  pipelineParamsDefaults["filing_proposal"],
	}
	for _, p := range matches {
		tool := strings.TrimSuffix(filepath.Base(p), ".input.schema.json")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		defs, _ := doc["$defs"].(map[string]any)
		props, _ := doc["properties"].(map[string]any)
		schemaTop := map[string]any{}
		for k, pv := range props {
			if pm, ok := pv.(map[string]any); ok {
				if d, ok := resolveDef(pm, defs); ok {
					schemaTop[k] = d
				}
			}
		}
		goTop, ok := toolDefaults[tool]
		if !ok {
			t.Fatalf("tool %q missing from Go toolDefaults", tool)
		}
		sb, _ := json.Marshal(schemaTop)
		gb, _ := json.Marshal(goTop)
		if !bytes.Equal(sb, gb) {
			t.Errorf("top-level defaults drift for %s:\nschema: %s\ngo:     %s", tool, sb, gb)
		}
		for dname, dval := range defs {
			dm, ok := dval.(map[string]any)
			if !ok {
				continue
			}
			dprops, ok := dm["properties"].(map[string]any)
			if !ok {
				continue
			}
			sub := map[string]any{}
			for k, pv := range dprops {
				if pm, ok := pv.(map[string]any); ok {
					if d, ok := resolveDef(pm, defs); ok {
						sub[k] = d
					}
				}
			}
			if len(sub) == 0 {
				continue
			}
			goSub, tracked := nestedMaps[dname]
			if !tracked {
				t.Errorf("untracked nested defaults in %s/$defs/%s: %v", tool, dname, sub)
				continue
			}
			ssb, _ := json.Marshal(sub)
			gsb, _ := json.Marshal(goSub)
			if !bytes.Equal(ssb, gsb) {
				t.Errorf("nested defaults drift for %s:\nschema: %s\ngo:     %s", dname, ssb, gsb)
			}
		}
	}
}

func TestAll21ToolsCoveredInToolsJSON(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdataDir, "tools.json"))
	if err != nil {
		t.Fatalf("read tools.json: %v", err)
	}
	var tv genericVectorFile
	if err := json.Unmarshal(raw, &tv); err != nil {
		t.Fatalf("parse tools.json: %v", err)
	}
	posIn := map[string]bool{}
	posOut := map[string]bool{}
	for _, v := range tv.Vectors {
		if boolDefault(v.SchemaValid, v.Valid) && strings.HasPrefix(v.Schema, "tools/") {
			base := strings.TrimPrefix(v.Schema, "tools/")
			parts := strings.SplitN(base, ".schema.json#/$defs/", 2)
			if len(parts) == 2 {
				if parts[1] == "input" {
					posIn[parts[0]] = true
				} else if parts[1] == "output" {
					posOut[parts[0]] = true
				}
			}
		}
	}
	for tool := range allMCPTools {
		if !posIn[tool] {
			t.Errorf("tools.json missing positive input vector for %s", tool)
		}
		if !posOut[tool] {
			t.Errorf("tools.json missing positive output vector for %s", tool)
		}
	}
}

func checkPatternsRE2(t *testing.T, file string, node any) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if p, ok := v["pattern"].(string); ok {
			if _, err := regexp.Compile(p); err != nil {
				t.Errorf("%s: pattern %q is not valid RE2: %v", file, p, err)
			}
		}
		for _, child := range v {
			checkPatternsRE2(t, file, child)
		}
	case []any:
		for _, child := range v {
			checkPatternsRE2(t, file, child)
		}
	}
}

// --- R5-3: CanonicalJSON typed-container depth -----------------------------

type r5NestMap map[string]r5NestMap
type r5NestSlice []r5NestSlice
type r5NestStruct struct {
	Next *r5NestStruct `json:"next,omitempty"`
	Leaf string        `json:"leaf,omitempty"`
}
type r5DeepMarshaler struct{ depth int }

func (d r5DeepMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(strings.Repeat("[", d.depth) + "1" + strings.Repeat("]", d.depth)), nil
}

func TestCanonicalJSONTypedContainerDepth(t *testing.T) {
	typedMap := func(d int) r5NestMap {
		m := r5NestMap{}
		for i := 1; i < d; i++ {
			m = r5NestMap{"a": m}
		}
		return m
	}
	typedSlice := func(d int) r5NestSlice {
		s := r5NestSlice{}
		for i := 1; i < d; i++ {
			s = r5NestSlice{s}
		}
		return s
	}
	typedStruct := func(d int) *r5NestStruct {
		s := &r5NestStruct{Leaf: "x"}
		for i := 1; i < d; i++ {
			s = &r5NestStruct{Next: s}
		}
		return s
	}
	generic := func(d int, leaf any) any {
		v := leaf
		for i := 0; i < d; i++ {
			v = map[string]any{"a": v}
		}
		return v
	}
	cases := []struct {
		name string
		ok   any
		bad  any
	}{
		{"typed_map", typedMap(MaxJSONDepth), typedMap(MaxJSONDepth + 1)},
		{"typed_slice", typedSlice(MaxJSONDepth), typedSlice(MaxJSONDepth + 1)},
		{"typed_struct", typedStruct(MaxJSONDepth), typedStruct(MaxJSONDepth + 1)},
		{"map_string_string_leaf", generic(MaxJSONDepth-1, map[string]string{"k": "v"}),
			generic(MaxJSONDepth, map[string]string{"k": "v"})},
		{"slice_of_maps", generic(MaxJSONDepth-2, []map[string]any{{"k": 1}}),
			generic(MaxJSONDepth-1, []map[string]any{{"k": 1}})},
		{"typed_inside_generic", generic(MaxJSONDepth/2, typedMap(MaxJSONDepth/2)),
			generic(MaxJSONDepth/2, typedMap(MaxJSONDepth/2+1))},
		{"generic_inside_typed", map[string]any{"a": typedSlice(MaxJSONDepth - 1)},
			map[string]any{"a": typedSlice(MaxJSONDepth)}},
		{"raw_message_cumulative",
			map[string]any{"a": json.RawMessage(strings.Repeat("[", MaxJSONDepth-1) + "1" + strings.Repeat("]", MaxJSONDepth-1))},
			map[string]any{"a": json.RawMessage(strings.Repeat("[", MaxJSONDepth) + "1" + strings.Repeat("]", MaxJSONDepth))}},
		{"custom_marshaler", r5DeepMarshaler{MaxJSONDepth}, r5DeepMarshaler{MaxJSONDepth + 1}},
		{"custom_marshaler_nested", generic(4, r5DeepMarshaler{MaxJSONDepth - 4}),
			generic(4, r5DeepMarshaler{MaxJSONDepth - 3})},
	}
	for _, tc := range cases {
		if _, err := CanonicalJSON(tc.ok); err != nil {
			t.Errorf("%s at depth %d: unexpected reject: %v", tc.name, MaxJSONDepth, err)
		}
		if _, err := CanonicalJSON(tc.bad); err == nil {
			t.Errorf("%s at depth %d: expected reject, got accept", tc.name, MaxJSONDepth+1)
		}
	}
	if _, err := CanonicalJSON(generic(MaxJSONDepth, []byte("hello"))); err != nil {
		t.Errorf("[]byte leaf at depth %d: unexpected reject: %v", MaxJSONDepth, err)
	}
	cyc := map[string]any{}
	cyc["self"] = cyc
	if _, err := CanonicalJSON(cyc); err == nil {
		t.Error("cyclic map: expected reject, got accept")
	}
	type cycStruct struct {
		Self *cycStruct `json:"self,omitempty"`
	}
	cs := &cycStruct{}
	cs.Self = cs
	if _, err := CanonicalJSON(cs); err == nil {
		t.Error("cyclic struct: expected reject, got accept")
	}
}

// --- R5-4: secret-key token/substring scan ---------------------------------

func TestWorkerArgsSecretKeyScan(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	bad := []string{
		"aws_secret_access_key", "pwd", "bearer", "session_cookie",
		"my_password_ref", "PasswordRef", "password_ref_value",
		"awsSecretAccessKey", "sessionCookie", "api_key", "private_key",
		"access_key", "signing_key", "encryption_key", "master_key",
		"refreshToken", "client_secret", "dbPassword", "user_pwd_hash",
		"cookie_header", "authorization", "credentials_file", "passphrase_hint",
	}
	for _, key := range bad {
		args := map[string]any{"source": src, "nested": map[string]any{"deep": map[string]any{key: "x"}}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err == nil {
			t.Errorf("secret key %q at nested depth: expected reject", key)
		}
	}
	typed := map[string]any{"source": src, "nested": map[string]string{"aws_secret_access_key": "x"}}
	if err := ValidateWorkerArgs("document_inspect", typed, nil); err == nil {
		t.Error("typed map secret key: expected reject")
	}
	for _, key := range []string{"idempotency_key", "sort_key", "key", "monkey", "keyboard_layout", "author"} {
		args := map[string]any{"source": src, "nested": map[string]any{key: "x"}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err != nil {
			t.Errorf("legitimate key %q: unexpected reject: %v", key, err)
		}
	}
	args := map[string]any{
		"sources":      []any{src},
		"password_ref": "owner_password_ref",
	}
	if err := ValidateWorkerArgs("document_transform", args, map[string]string{"owner_password_ref": "s3cret"}); err != nil {
		t.Errorf("password_ref flow: unexpected reject: %v", err)
	}
	formArgs := map[string]any{
		"source": src,
		"values": map[string]any{"password": "field text", "access_token": "field label"},
	}
	if err := ValidateWorkerArgs("form_fill", formArgs, nil); err != nil {
		t.Errorf("form field names: unexpected reject: %v", err)
	}
}

// --- R5-c: encode/decode empty-optional symmetry ---------------------------

func TestEncodeFrameEmptyOptionalSymmetry(t *testing.T) {
	zero := int64(0)
	resp := ResponseFrame{
		Proto: ProtoVersion, Type: "response", RequestID: "req-0001", OK: true,
		Data: json.RawMessage(`{"x":1}`), ProducedFiles: []ProducedFile{},
		ProducedTotalBytes: &zero,
	}
	if _, err := EncodeFrame(resp); err == nil {
		t.Error("empty produced_files: expected encode reject")
	}
	empty := ""
	errResp := ResponseFrame{
		Proto: ProtoVersion, Type: "response", RequestID: "req-0001", OK: false,
		Error: &StructuredError{ErrorCode: "bad_input", Error: "nope", NeedsInput: []string{empty}},
	}
	if _, err := EncodeFrame(errResp); err == nil {
		t.Error("empty needs_input: expected encode reject")
	}
	ack := HelloAckFrame{
		Proto: ProtoVersion, Type: "hello_ack", WorkerVersion: "0.1.0",
		DeploymentProfile: "vm-doc", Arch: "amd64", HeavySlots: 1, LightSlots: 2,
		Engines: []EngineCapability{}, Models: []ModelCapability{}, Warnings: []string{},
	}
	payload, err := EncodeFrame(ack)
	if err != nil {
		t.Fatalf("empty warnings/engines/models: unexpected encode reject: %v", err)
	}
	if _, err := DecodeFrame(payload); err != nil {
		t.Fatalf("encoded hello_ack does not decode: %v", err)
	}
	hack := HealthAckFrame{
		Proto: ProtoVersion, Type: "health_ack", OK: true,
		HeavySlots: 1, LightSlots: 2, Warnings: []string{},
	}
	payload, err = EncodeFrame(hack)
	if err != nil {
		t.Fatalf("health_ack empty warnings: unexpected encode reject: %v", err)
	}
	if _, err := DecodeFrame(payload); err != nil {
		t.Fatalf("encoded health_ack does not decode: %v", err)
	}
}

// --- R5-a/b: known field paths + inclusive truncation ----------------------

func TestKnownFieldPathsAndTruncateEdges(t *testing.T) {
	paths := KnownFieldPaths(map[string]any{
		"metadata": map[string]any{"title": "x", "author": map[string]any{"name": "y"}},
		"blocks":   []any{map[string]any{"text": "z"}},
	})
	// R6: array elements contribute indexed and generic paths.
	want := map[string]bool{"metadata": true, "metadata.title": true,
		"metadata.author": true, "metadata.author.name": true, "blocks": true,
		"blocks[0]": true, "blocks[0].text": true, "blocks.text": true}
	if len(paths) != len(want) {
		t.Fatalf("KnownFieldPaths = %v, want keys of %v", paths, want)
	}
	for p := range paths {
		if !want[p] {
			t.Errorf("unexpected path %q", p)
		}
	}
	meta := TruncationMeta{
		Truncated: true, Reason: "field_limit", Unit: "codepoints",
		OriginalSize: 500, ReturnedSize: 200,
		TruncatedFields: []string{"metadata.title"},
	}
	if err := meta.ValidateWithFields(paths); err != nil {
		t.Errorf("exact deep path: unexpected reject: %v", err)
	}
	meta.TruncatedFields = []string{"metadata.subtitle"}
	if err := meta.ValidateWithFields(paths); err == nil {
		t.Error("deep phantom path: expected reject")
	}
	for _, tc := range []struct {
		in        string
		max       int
		want      string
		truncated bool
	}{
		{"abc", 0, "", true},
		{"", 0, "", false},
		{"abc", 1, "…", true},
		{"a", 1, "a", false},
		{"abc", 2, "a…", true},
		{"abcdef", 5, "abcd…", true},
	} {
		got, trunc, _ := TruncateUTF8(tc.in, tc.max)
		if got != tc.want || trunc != tc.truncated {
			t.Errorf("TruncateUTF8(%q,%d) = (%q,%v), want (%q,%v)",
				tc.in, tc.max, got, trunc, tc.want, tc.truncated)
		}
		if n := len([]rune(got)); tc.max >= 0 && n > tc.max {
			t.Errorf("TruncateUTF8(%q,%d) result %d codepoints exceeds budget", tc.in, tc.max, n)
		}
	}
}

// --- R6-B1: Go exact-key audit on every struct decode path -----------------

func TestR6ExactKeyAudit(t *testing.T) {
	health := func(extra string) string {
		return `{"proto":1,"type":"health_ack","ok":true,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2` + extra + `}`
	}
	if _, err := DecodeFrame([]byte(health(""))); err != nil {
		t.Fatalf("valid health_ack rejected: %v", err)
	}
	// Case and Unicode-fold duplicate keys, both orders, plus fold-only.
	for name, raw := range map[string]string{
		"case_dup_exact_first":    `{"proto":1,"type":"health_ack","ok":true,"OK":false,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2}`,
		"case_dup_fold_first":     `{"proto":1,"type":"health_ack","OK":false,"ok":true,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2}`,
		"unicode_dup_exact_first": `{"proto":1,"type":"health_ack","ok":true,"oK":false,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2}`,
		"unicode_dup_fold_first":  `{"proto":1,"type":"health_ack","oK":false,"ok":true,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2}`,
		"unicode_only":            `{"proto":1,"type":"health_ack","oK":true,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2}`,
		"case_only":               `{"proto":1,"type":"health_ack","OK":true,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2}`,
		"missing_required_zero":   `{"proto":1,"type":"health_ack","ok":false,"heavy_busy":0,"heavy_slots":1,"light_busy":0}`,
		"null_required":           `{"proto":1,"type":"health_ack","ok":null,"heavy_busy":0,"heavy_slots":1,"light_busy":0,"light_slots":2}`,
	} {
		if _, err := DecodeFrame([]byte(raw)); err == nil {
			t.Errorf("%s: expected exact-key reject", name)
		}
	}
	// Nested structs: engines[].available / models[].verified are required
	// even though false is the zero value; fold duplicates reject both orders.
	hello := func(engines, models string) string {
		return `{"proto":1,"type":"hello_ack","worker_version":"0.1.0","deployment_profile":"vm-doc","arch":"amd64","heavy_slots":1,"light_slots":2,"engines":` + engines + `,"models":` + models + `}`
	}
	sha := strings.Repeat("a", 64)
	if _, err := DecodeFrame([]byte(hello(`[{"name":"e","available":false}]`, `[{"name":"m","sha256":"`+sha+`","verified":false}]`))); err != nil {
		t.Fatalf("valid hello_ack rejected: %v", err)
	}
	for name, raw := range map[string]string{
		"engine_missing_available": hello(`[{"name":"e"}]`, `[]`),
		"engine_fold_dup_a":        hello(`[{"name":"e","available":true,"Available":false}]`, `[]`),
		"engine_fold_dup_b":        hello(`[{"name":"e","Available":false,"available":true}]`, `[]`),
		"model_missing_verified":   hello(`[]`, `[{"name":"m","sha256":"`+sha+`"}]`),
		"engines_null":             hello(`null`, `[]`),
	} {
		if _, err := DecodeFrame([]byte(raw)); err == nil {
			t.Errorf("%s: expected exact-key reject", name)
		}
	}
	// Response nested: produced_files[].bytes required (0 valid), null
	// produced_files, metrics fold variant, structured-error fold duplicate.
	pf := `{"rel_path":"out.pdf","sha256":"` + sha + `","bytes":0,"media_type":"application/pdf"}`
	resp := func(extra string) string {
		return `{"proto":1,"type":"response","request_id":"r1","ok":true,"data":{"x":1}` + extra + `}`
	}
	if _, err := DecodeFrame([]byte(resp(`,"produced_files":[` + pf + `],"produced_total_bytes":0,"metrics":{"duration_ms":3}`))); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}
	for name, raw := range map[string]string{
		"produced_missing_bytes": resp(`,"produced_files":[{"rel_path":"out.pdf","sha256":"` + sha + `","media_type":"application/pdf"}]`),
		"produced_null":          resp(`,"produced_files":null`),
		"metrics_fold":           resp(`,"metrics":{"Duration_Ms":3}`),
		"error_fold_dup":         `{"proto":1,"type":"response","request_id":"r1","ok":false,"error":{"error_code":"validation_failed","Error_Code":"internal","error":"nope"}}`,
		"error_data_fold":        `{"proto":1,"type":"response","request_id":"r1","ok":false,"error":{"error_code":"validation_failed","error":"nope"},"error_data":{"Failed_Index":1}}`,
		"details_null":           `{"proto":1,"type":"response","request_id":"r1","ok":false,"error":{"error_code":"validation_failed","error":"nope"},"error_data":{"details":null}}`,
	} {
		if _, err := DecodeFrame([]byte(raw)); err == nil {
			t.Errorf("%s: expected exact-key reject", name)
		}
	}
	// Free-form subtrees keep their own key rules: args and error details
	// may carry case/fold-variant keys without exact-key rejection.
	if _, err := DecodeFrame([]byte(`{"proto":1,"type":"request","request_id":"r1","tool":"document_inspect","slot":"light","args":{"ſtage":"x","STAGE":"y"},"deadline_ms":5000}`)); err != nil {
		t.Errorf("free-form args fold keys: unexpected reject: %v", err)
	}
	if _, err := DecodeFrame([]byte(`{"proto":1,"type":"response","request_id":"r1","ok":false,"error":{"error_code":"validation_failed","error":"nope"},"error_data":{"details":{"ſtage":1,"STAGE":2}}}`)); err != nil {
		t.Errorf("free-form details fold keys: unexpected reject: %v", err)
	}
	// Cursor payload: fold duplicates both orders, missing required exp,
	// null bbox element.
	cursorTok := func(raw string) string {
		return "v1:" + base64.RawURLEncoding.EncodeToString([]byte(raw))
	}
	now := time.Unix(1700000000, 0)
	validCursor := `{"v":1,"kind":"job_list","offset":0,"params_hash":"` + sha + `","exp":9999999999}`
	if _, err := DecodeCursor(cursorTok(validCursor), now); err != nil {
		t.Fatalf("valid cursor rejected: %v", err)
	}
	for name, raw := range map[string]string{
		"cursor_fold_dup_a":  `{"v":1,"kind":"job_list","KIND":"search","offset":0,"params_hash":"` + sha + `","exp":9999999999}`,
		"cursor_fold_dup_b":  `{"v":1,"KIND":"search","kind":"job_list","offset":0,"params_hash":"` + sha + `","exp":9999999999}`,
		"cursor_missing_exp": `{"v":1,"kind":"job_list","offset":0,"params_hash":"` + sha + `"}`,
		"cursor_bbox_null":   `{"v":1,"kind":"hit_ref","artifact_id":"sha256:` + strings.Repeat("1", 64) + `","page":1,"bbox":[null,0,1,1],"exp":9999999999}`,
	} {
		if _, err := DecodeCursor(cursorTok(raw), now); err == nil {
			t.Errorf("%s: expected exact-key reject", name)
		}
	}
	// TruncationMeta direct strict decode: missing returned_size (zero-valid)
	// rejects, explicit 0 accepts, fold duplicate both orders rejects.
	var tm TruncationMeta
	if err := decodeStrictJSON([]byte(`{"truncated":true,"reason":"inline_result_budget","unit":"bytes","original_size":412000,"returned_size":0}`), &tm); err != nil {
		t.Fatalf("explicit returned_size 0 rejected: %v", err)
	}
	for name, raw := range map[string]string{
		"missing_returned_size": `{"truncated":true,"reason":"inline_result_budget","unit":"bytes","original_size":412000}`,
		"fold_dup_a":            `{"truncated":true,"reason":"field_limit","unit":"bytes","original_size":10,"returned_size":1,"Returned_Size":2}`,
		"fold_dup_b":            `{"truncated":true,"reason":"field_limit","unit":"bytes","original_size":10,"Returned_Size":2,"returned_size":1}`,
		"null_returned_size":    `{"truncated":true,"reason":"field_limit","unit":"bytes","original_size":10,"returned_size":null}`,
	} {
		var m TruncationMeta
		if err := decodeStrictJSON([]byte(raw), &m); err == nil {
			t.Errorf("truncation %s: expected exact-key reject", name)
		}
	}
	// Job-status spill path: missing truncation.returned_size rejects,
	// explicit 0 accepts.
	spill := `{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":50,"total":50,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result_truncated":true,"result_artifact_id":"sha256:` + strings.Repeat("5", 64) + `","truncation":{"truncated":true,"reason":"inline_result_budget","unit":"bytes","original_size":412000,"returned_size":0,"artifact_id":"sha256:` + strings.Repeat("5", 64) + `"}}`
	if err := ValidateJobStatusOutput([]byte(spill)); err != nil {
		t.Fatalf("valid spill rejected: %v", err)
	}
	if err := ValidateJobStatusOutput([]byte(strings.Replace(spill, `"returned_size":0,`, ``, 1))); err == nil {
		t.Error("spill missing returned_size: expected reject")
	}
	// Stored preview binding: fold duplicate both orders, missing targets,
	// null targets.
	binding := func(toolKeys string) string {
		return `{` + toolKeys + `"preview_artifact_id":"sha256:` + strings.Repeat("1", 64) + `","preview_binding_hash":"` + sha + `","targets":[]}`
	}
	var b StoredPreviewBinding
	if err := decodeStrictJSON([]byte(binding(`"tool":"document_redact",`)), &b); err != nil {
		t.Fatalf("valid binding rejected: %v", err)
	}
	for name, raw := range map[string]string{
		"binding_fold_dup_a":      binding(`"tool":"document_redact","TOOL":"form_fill",`),
		"binding_fold_dup_b":      binding(`"TOOL":"form_fill","tool":"document_redact",`),
		"binding_missing_targets": `{"tool":"document_redact","preview_artifact_id":"sha256:` + strings.Repeat("1", 64) + `","preview_binding_hash":"` + sha + `"}`,
		"binding_null_targets":    `{"tool":"document_redact","preview_artifact_id":"sha256:` + strings.Repeat("1", 64) + `","preview_binding_hash":"` + sha + `","targets":null}`,
	} {
		var bb StoredPreviewBinding
		if err := decodeStrictJSON([]byte(raw), &bb); err == nil {
			t.Errorf("%s: expected exact-key reject", name)
		}
	}
}

// --- R6-M1: secret-scan variants -------------------------------------------

func TestR6SecretScanVariants(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	bad := []string{
		"mytoken", "sessiontoken", "usertoken", "token2", "pwd2", "ssh_key",
		"gpg_key", "rsa_key", "key_material", "master_keys", "session_keys",
		"auth_keys", "passcode", "pass_code", "db_pass", "seed_phrase",
		"private_seed",
		// Close variants of the same families.
		"myToken", "sessionToken", "user_token_2", "tokens2", "mypwd",
		"pgp_key", "api_keys", "private_keys", "signing_keys", "masterKeys",
		"sshKey", "keyMaterial", "passCode", "database_pass", "mydbpass",
		"mnemonic_seed", "recovery_phrase",
	}
	for _, key := range bad {
		args := map[string]any{"source": src, "nested": map[string]any{key: "x"}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err == nil {
			t.Errorf("secret key %q: expected reject", key)
		}
	}
	good := []string{
		"tokenizer", "tokenize", "tokenization", "keywords", "monkey",
		"keyboard_layout", "author", "passage", "passenger", "passed",
		"seedling", "public_key", "sort_key", "idempotency_key", "key",
		"keys", "seed", "pass", "auth", "session", "master", "dbpassage",
	}
	for _, key := range good {
		args := map[string]any{"source": src, "nested": map[string]any{key: "x"}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err != nil {
			t.Errorf("legitimate key %q: unexpected reject: %v", key, err)
		}
	}
}

// --- R6-B2: durable completed JobRecord inner result validation ------------

func r6CompletedEnvelope(t *testing.T, tool string, result map[string]any) []byte {
	t.Helper()
	pl := map[string]any{
		"job_id": "job_20261225abcd1234", "state": "completed", "version": 4, "tool": tool,
		"principal_hash": "0123456789abcdef0123456789abcdef",
		"created_at":     "2026-12-25T05:00:00Z", "updated_at": "2026-12-25T05:00:12Z",
		"started_at": "2026-12-25T05:00:01Z", "completed_at": "2026-12-25T05:00:12Z",
		"done": 1, "total": 1, "stage": "done", "partial": false, "needs_review": false,
		"review_count": 0, "review_items": []any{}, "outputs": []any{},
		"result": result,
	}
	if tool == "document_pipeline" {
		pl["recipe"] = "receipt_archive"
	}
	crc, err := ComputeStateRecordCRC32(1, "job", 4, pl)
	if err != nil {
		t.Fatalf("crc: %v", err)
	}
	env, err := CanonicalJSON(map[string]any{
		"schema_version": 1, "record_type": "job", "version": 4, "crc32": crc, "payload": pl,
	})
	if err != nil {
		t.Fatalf("canonical envelope: %v", err)
	}
	return env
}

func TestR6DurableCompletedInnerResult(t *testing.T) {
	for _, tool := range []string{
		"scan_process", "image_process", "image_stitch", "document_ocr",
		"document_transform", "form_fill", "document_redact",
		"document_sanitize", "document_pipeline", "corpus_ingest",
	} {
		err := ValidateStateRecordEnvelope(r6CompletedEnvelope(t, tool, map[string]any{"garbage": true}))
		if !errors.Is(err, ErrInvalidStateRecord) {
			t.Errorf("garbage inline result for %s: expected ErrInvalidStateRecord, got %v", tool, err)
		}
	}
	validOCR := map[string]any{
		"job_id": "job_20261225abcd1234", "state": "completed",
		"output_artifact_id": "sha256:" + strings.Repeat("2", 64),
		"pdfa_verdict":       "pass",
		"confidence_summary": map[string]any{
			"stage": "ocr", "calibration_status": "calibrated", "score": 0.95,
			"components": map[string]any{"mean_line_conf": 0.95, "arithmetic_ok": true},
		},
		"needs_review":         false,
		"sidecar_artifact_ids": map[string]any{"txt": "sha256:" + strings.Repeat("3", 64)},
		"content_warning":      "untrusted_document_text",
		"review_items":         []any{},
	}
	if err := ValidateStateRecordEnvelope(r6CompletedEnvelope(t, "document_ocr", validOCR)); err != nil {
		t.Errorf("valid OCR inline result: unexpected reject: %v", err)
	}
	wrongJob := map[string]any{}
	for k, v := range validOCR {
		wrongJob[k] = v
	}
	wrongJob["job_id"] = "job_20261225abcd9999"
	if err := ValidateStateRecordEnvelope(r6CompletedEnvelope(t, "document_ocr", wrongJob)); err == nil {
		t.Error("inline result job_id mismatch: expected reject")
	}
	wrongType := map[string]any{}
	for k, v := range validOCR {
		wrongType[k] = v
	}
	wrongType["needs_review"] = "false"
	if err := ValidateStateRecordEnvelope(r6CompletedEnvelope(t, "document_ocr", wrongType)); err == nil {
		t.Error("inline result wrong inner type: expected reject")
	}
}

// --- R6 minors: paths, pattern, truncate-invalid, depth, typed, blank -----

func TestR6KnownFieldPathsDepthArray(t *testing.T) {
	paths := KnownFieldPaths(map[string]any{
		"items":  []any{map[string]any{"title": "a"}, map[string]any{"title": "b", "tags": []any{"x"}}},
		"matrix": []any{[]any{map[string]any{"text": "z"}}},
		"names":  []string{"a", "b"},
	})
	for _, want := range []string{
		"items", "items[0]", "items[0].title", "items[1].title", "items.title",
		"items[1].tags", "items[1].tags[0]", "items.tags", "matrix[0][0].text",
		"matrix.text", "names", "names[0]", "names[1]",
	} {
		if _, ok := paths[want]; !ok {
			t.Errorf("KnownFieldPaths missing %q (have %v)", want, paths)
		}
	}
	// Depth-2000 and cyclic values terminate at the depth cap.
	deep := map[string]any{}
	cur := deep
	for i := 0; i < 2000; i++ {
		next := map[string]any{}
		cur["a"] = next
		cur = next
	}
	deepPaths := KnownFieldPaths(deep)
	maxSegs := 0
	for p := range deepPaths {
		if n := strings.Count(p, ".") + 1; n > maxSegs {
			maxSegs = n
		}
	}
	if maxSegs == 0 || maxSegs > MaxJSONDepth {
		t.Errorf("deep KnownFieldPaths max segments = %d, want 1..%d", maxSegs, MaxJSONDepth)
	}
	cyclic := map[string]any{"name": "x"}
	cyclic["self"] = cyclic
	if p := KnownFieldPaths(cyclic); len(p) == 0 {
		t.Error("cyclic KnownFieldPaths returned empty")
	}
	// Truncated-field pattern: malformed forms reject, array forms accept.
	meta := TruncationMeta{
		Truncated: true, Reason: "field_limit", Unit: "codepoints",
		OriginalSize: 500, ReturnedSize: 200,
	}
	for _, bad := range []string{"a..b", "a.", "a-", "a.-b", "items[]", "items[-1]", "1abc", ".a", "a b"} {
		meta.TruncatedFields = []string{bad}
		if err := meta.ValidateWithFields(nil); err == nil {
			t.Errorf("truncated field %q: expected pattern reject", bad)
		}
	}
	for _, good := range []string{"blocks", "metadata.title", "items[0].title", "items.title", "matrix[0][1].text", "my-field.sub_field"} {
		meta.TruncatedFields = []string{good}
		if err := meta.ValidateWithFields(nil); err != nil {
			t.Errorf("truncated field %q: unexpected reject: %v", good, err)
		}
	}
}

func TestR6TruncateUTF8Invalid(t *testing.T) {
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{"\xff\xfeabc", 10, "��abc"},
		{"\xff\xfeabc", 2, "�…"},
		{"\xff\xfeabc", 1, "…"},
		{"\xff\xfeabc", 0, ""},
		{"a\xc3", 10, "a�"},
		{"\xc0\xaf", 10, "��"},
		{"�x", 10, "�x"},
	} {
		got, _, total := TruncateUTF8(tc.in, tc.max)
		if got != tc.want {
			t.Errorf("TruncateUTF8(%q,%d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("TruncateUTF8(%q,%d) = %q is not valid UTF-8", tc.in, tc.max, got)
		}
		if n := len([]rune(got)); tc.max >= 0 && n > tc.max {
			t.Errorf("TruncateUTF8(%q,%d) result %d codepoints exceeds budget", tc.in, tc.max, n)
		}
		_ = total
	}
	if _, _, total := TruncateUTF8("\xff\xfeabc", 2); total != 5 {
		t.Errorf("TruncateUTF8 invalid total = %d, want 5 sanitized codepoints", total)
	}
}

func TestR6DepthErrorWrap(t *testing.T) {
	deepArr := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	// Cursor: both ErrInvalidCursor and ErrMaxDepthExceeded.
	raw := `{"v":1,"kind":"job_list","offset":0,"params_hash":"` + strings.Repeat("a", 64) + `","exp":9999999999,"x":` + deepArr + `}`
	tok := "v1:" + base64.RawURLEncoding.EncodeToString([]byte(raw))
	if _, err := DecodeCursor(tok, time.Unix(1700000000, 0)); !errors.Is(err, ErrInvalidCursor) || !errors.Is(err, ErrMaxDepthExceeded) {
		t.Errorf("cursor depth error = %v, want ErrInvalidCursor + ErrMaxDepthExceeded", err)
	}
	// State envelope: both ErrInvalidStateRecord and ErrMaxDepthExceeded.
	env := `{"schema_version":1,"record_type":"job","version":1,"crc32":"00000000","payload":` + deepArr + `}`
	if err := ValidateStateRecordEnvelope([]byte(env)); !errors.Is(err, ErrInvalidStateRecord) || !errors.Is(err, ErrMaxDepthExceeded) {
		t.Errorf("state depth error = %v, want ErrInvalidStateRecord + ErrMaxDepthExceeded", err)
	}
	// Frame decode: both ErrInvalidFrame (or depth) chain preserved.
	frame := `{"proto":1,"type":"response","request_id":"r1","ok":true,"data":` + deepArr + `}`
	if _, err := DecodeFrame([]byte(frame)); !errors.Is(err, ErrMaxDepthExceeded) {
		t.Errorf("frame depth error = %v, want ErrMaxDepthExceeded in chain", err)
	}
}

type r6String string

func TestR6TypedSourcesScan(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	if err := ValidateWorkerArgs("document_transform", map[string]any{"sources": []string{src}}, nil); err != nil {
		t.Errorf("typed []string sources: unexpected reject: %v", err)
	}
	if err := ValidateWorkerArgs("document_transform", map[string]any{"sources": []string{"/etc/passwd"}}, nil); err == nil {
		t.Error("typed []string sources host path: expected reject")
	}
	if err := ValidateWorkerArgs("document_inspect", map[string]any{"source": src, "nested": []string{"/etc/passwd"}}, nil); err == nil {
		t.Error("nested []string host path: expected reject")
	}
	if err := ValidateWorkerArgs("document_inspect", map[string]any{"source": r6String(src)}, nil); err != nil {
		t.Errorf("typed string source: unexpected reject: %v", err)
	}
	if err := ValidateWorkerArgs("document_inspect", map[string]any{"source": r6String("/etc/passwd")}, nil); err == nil {
		t.Error("typed string source host path: expected reject")
	}
	if err := ValidateWorkerArgs("document_inspect", map[string]any{"source": src, "nested": []any{r6String("/etc/passwd")}}, nil); err == nil {
		t.Error("typed string array element host path: expected reject")
	}
	if err := ValidateWorkerArgs("document_transform", map[string]any{
		"sources": []string{src}, "password_ref": r6String("owner_password_ref"),
	}, map[string]string{"owner_password_ref": "s3cret"}); err != nil {
		t.Errorf("typed password_ref: unexpected reject: %v", err)
	}
	// Canonical hash: typed sources normalize identically to generic form.
	upper := "SHA256:" + strings.Repeat("A", 64)
	lower := "sha256:" + strings.Repeat("a", 64)
	hTyped, err := ComputeCanonicalHash("", map[string]any{"sources": []string{upper}})
	if err != nil {
		t.Fatalf("typed hash: %v", err)
	}
	hGeneric, err := ComputeCanonicalHash("", map[string]any{"sources": []any{lower}})
	if err != nil {
		t.Fatalf("generic hash: %v", err)
	}
	if hTyped != hGeneric {
		t.Errorf("typed sources hash %s != generic %s", hTyped, hGeneric)
	}
}

func TestR6BlankEOF(t *testing.T) {
	for _, payload := range [][]byte{nil, {}, []byte(""), []byte("  \t\r\n")} {
		if _, err := DecodeFrame(payload); !errors.Is(err, ErrFrameEmpty) {
			t.Errorf("DecodeFrame(%q) = %v, want ErrFrameEmpty", payload, err)
		}
	}
	if _, err := ReadFrame(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Errorf("ReadFrame clean EOF = %v, want io.EOF", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadFrame partial header = %v, want io.ErrUnexpectedEOF", err)
	}
	ws := []byte("  \n")
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ws)))
	buf.Write(hdr[:])
	buf.Write(ws)
	if _, err := ReadFrame(&buf); !errors.Is(err, ErrFrameEmpty) {
		t.Errorf("ReadFrame whitespace body = %v, want ErrFrameEmpty", err)
	}
	buf.Reset()
	binary.BigEndian.PutUint32(hdr[:], 10)
	buf.Write(hdr[:])
	buf.WriteString("{}")
	if _, err := ReadFrame(&buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadFrame partial body = %v, want io.ErrUnexpectedEOF", err)
	}
}

// --- R7: form-field whitelist exact-case / shape-aware ----------------------

func TestR7FormFieldWhitelistShapeCase(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	valid := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"values_map", "form_fill", map[string]any{"source": src, "values": map[string]any{"password": "x", "session_id": "y", "csrf": "z"}}},
		{"values_null", "form_fill", map[string]any{"source": src, "values": map[string]any{"password": nil}}},
		{"records_one_array_maps", "form_fill", map[string]any{"template_artifact_id": src, "records": []any{map[string]any{"password": "x"}, map[string]any{"name": nil}}}},
		{"values_typed_map", "form_fill", map[string]any{"source": src, "values": map[string]string{"password": "x"}}},
		{"records_typed", "form_fill", map[string]any{"template_artifact_id": src, "records": []map[string]any{{"password": "x"}}}},
		{"pipeline_records", "document_pipeline", map[string]any{"recipe": "form_fill_batch", "inputs": []any{src}, "params": map[string]any{"template_artifact_id": src, "records": []any{map[string]any{"password": "x"}}}}},
		{"pipeline_field_overrides", "document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "overrides": map[string]any{"field_overrides": map[string]any{"password": "x"}}}},
	}
	for _, tc := range valid {
		if err := ValidateWorkerArgs(tc.tool, tc.args, nil); err != nil {
			t.Errorf("%s: unexpected reject: %v", tc.name, err)
		}
		if err := ValidateToolInputSafety(tc.tool, tc.args); err != nil {
			t.Errorf("%s safety: unexpected reject: %v", tc.name, err)
		}
		if _, err := NormalizeToolArgs(tc.tool, tc.args); err != nil {
			t.Errorf("%s normalize: unexpected reject: %v", tc.name, err)
		}
	}
	invalid := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"Values_case_plus_valid", "form_fill", map[string]any{"source": src, "values": map[string]any{"name": "x"}, "Values": map[string]any{"password": "x"}}},
		{"RECORDS_case_plus_valid", "form_fill", map[string]any{"template_artifact_id": src, "records": []any{map[string]any{"name": "x"}}, "RECORDS": map[string]any{"password": "x"}}},
		{"Params_case_plus_valid", "document_pipeline", map[string]any{"recipe": "form_fill_batch", "inputs": []any{src}, "params": map[string]any{"template_artifact_id": src, "records": []any{map[string]any{"name": "x"}}}, "Params": map[string]any{"records": []any{map[string]any{"password": "x"}}}}},
		{"Overrides_case_plus_valid", "document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "overrides": map[string]any{"field_overrides": map[string]any{"name": "x"}}, "Overrides": map[string]any{"field_overrides": map[string]any{"password": "x"}}}},
		{"Records_in_params_case", "document_pipeline", map[string]any{"recipe": "form_fill_batch", "inputs": []any{src}, "params": map[string]any{"template_artifact_id": src, "records": []any{map[string]any{"name": "x"}}, "Records": []any{map[string]any{"password": "x"}}}}},
		{"values_array_wrap_secret", "form_fill", map[string]any{"source": src, "values": []any{map[string]any{"password": "x"}}}},
		{"values_array_wrap_benign", "form_fill", map[string]any{"source": src, "values": []any{map[string]any{"name": "x"}}}},
		{"values_scalar", "form_fill", map[string]any{"source": src, "values": "name"}},
		{"values_empty", "form_fill", map[string]any{"source": src, "values": map[string]any{}}},
		{"records_map_secret", "form_fill", map[string]any{"template_artifact_id": src, "records": map[string]any{"password": "x"}}},
		{"records_map_benign", "form_fill", map[string]any{"template_artifact_id": src, "records": map[string]any{"name": "x"}}},
		{"records_double_array", "form_fill", map[string]any{"template_artifact_id": src, "records": []any{[]any{map[string]any{"password": "x"}}}}},
		{"records_scalar_elem", "form_fill", map[string]any{"template_artifact_id": src, "records": []any{"name"}}},
		{"records_empty", "form_fill", map[string]any{"template_artifact_id": src, "records": []any{}}},
		{"params_array_wrap", "document_pipeline", map[string]any{"recipe": "form_fill_batch", "inputs": []any{src}, "params": []any{map[string]any{"records": []any{map[string]any{"password": "x"}}}}}},
		{"overrides_array_wrap", "document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "overrides": []any{map[string]any{"field_overrides": map[string]any{"password": "x"}}}}},
		{"field_overrides_array_wrap", "document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "overrides": map[string]any{"field_overrides": []any{map[string]any{"password": "x"}}}}},
		{"pipeline_records_map", "document_pipeline", map[string]any{"recipe": "form_fill_batch", "inputs": []any{src}, "params": map[string]any{"template_artifact_id": src, "records": map[string]any{"password": "x"}}}},
		{"pipeline_records_double_array", "document_pipeline", map[string]any{"recipe": "form_fill_batch", "inputs": []any{src}, "params": map[string]any{"template_artifact_id": src, "records": []any{[]any{map[string]any{"password": "x"}}}}}},
		{"pipeline_records_wrong_recipe", "document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "params": map[string]any{"records": []any{map[string]any{"password": "x"}}}}},
		{"form_unknown_benign", "form_fill", map[string]any{"source": src, "values": map[string]any{"name": "x"}, "evil": 1}},
		{"form_unknown_nested_values", "form_fill", map[string]any{"source": src, "values": map[string]any{"name": "x"}, "extra": map[string]any{"values": map[string]any{"password": "x"}}}},
		{"pipeline_unknown_benign", "document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "evil": 1}},
	}
	for _, tc := range invalid {
		if err := ValidateWorkerArgs(tc.tool, tc.args, nil); err == nil {
			t.Errorf("%s: expected ValidateWorkerArgs reject", tc.name)
		}
	}
	for name, tc := range map[string]struct {
		tool string
		args map[string]any
	}{
		"Values_null":          {"form_fill", map[string]any{"source": src, "values": map[string]any{"name": "x"}, "Values": map[string]any{"name": nil}}},
		"values_array_null":    {"form_fill", map[string]any{"source": src, "values": []any{map[string]any{"name": nil}}}},
		"records_map_null":     {"form_fill", map[string]any{"template_artifact_id": src, "records": map[string]any{"name": nil}}},
		"records_double_null":  {"form_fill", map[string]any{"template_artifact_id": src, "records": []any{[]any{map[string]any{"name": nil}}}}},
		"field_overrides_null": {"document_pipeline", map[string]any{"recipe": "receipt_archive", "inputs": []any{src}, "overrides": map[string]any{"field_overrides": []any{map[string]any{"name": nil}}}}},
	} {
		if _, err := NormalizeToolArgs(tc.tool, tc.args); err == nil {
			t.Errorf("%s: expected NormalizeToolArgs null reject", name)
		}
	}
}

func TestR7FormWhitelistFrameRegressions(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	frameJSON := func(tool, args string) string {
		return `{"proto":1,"type":"request","request_id":"r1","job_id":"job_20261225abcd1234","tool":"` + tool +
			`","slot":"heavy","args":` + args + `,"deadline_ms":5000}`
	}
	valid := map[string]string{
		"form_values":   frameJSON("form_fill", `{"source":"`+src+`","values":{"password":"x","session_id":"y"}}`),
		"form_records":  frameJSON("form_fill", `{"template_artifact_id":"`+src+`","records":[{"password":"x"}]}`),
		"pipeline_recs": frameJSON("document_pipeline", `{"recipe":"form_fill_batch","inputs":["`+src+`"],"params":{"template_artifact_id":"`+src+`","records":[{"password":"x"}]}}`),
	}
	for name, raw := range valid {
		decoded, err := DecodeFrame([]byte(raw))
		if err != nil {
			t.Errorf("%s decode: unexpected reject: %v", name, err)
			continue
		}
		if _, err := EncodeFrame(decoded); err != nil {
			t.Errorf("%s encode: unexpected reject: %v", name, err)
		}
	}
	invalid := map[string]string{
		"Values_case":         frameJSON("form_fill", `{"source":"`+src+`","values":{"name":"x"},"Values":{"password":"x"}}`),
		"values_array_wrap":   frameJSON("form_fill", `{"source":"`+src+`","values":[{"password":"x"}]}`),
		"records_map":         frameJSON("form_fill", `{"template_artifact_id":"`+src+`","records":{"password":"x"}}`),
		"records_double":      frameJSON("form_fill", `{"template_artifact_id":"`+src+`","records":[[{"password":"x"}]]}`),
		"unknown_benign":      frameJSON("form_fill", `{"source":"`+src+`","values":{"name":"x"},"evil":1}`),
		"Params_case":         frameJSON("document_pipeline", `{"recipe":"form_fill_batch","inputs":["`+src+`"],"params":{"template_artifact_id":"`+src+`","records":[{"name":"x"}]},"Params":{"records":[{"password":"x"}]}}`),
		"params_array_wrap":   frameJSON("document_pipeline", `{"recipe":"form_fill_batch","inputs":["`+src+`"],"params":[{"records":[{"password":"x"}]}]}`),
		"overrides_wrap":      frameJSON("document_pipeline", `{"recipe":"receipt_archive","inputs":["`+src+`"],"overrides":[{"field_overrides":{"password":"x"}}]}`),
		"field_overrides_arr": frameJSON("document_pipeline", `{"recipe":"receipt_archive","inputs":["`+src+`"],"overrides":{"field_overrides":[{"password":"x"}]}}`),
	}
	for name, raw := range invalid {
		if _, err := DecodeFrame([]byte(raw)); err == nil {
			t.Errorf("%s decode: expected reject", name)
		}
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &rawMap); err != nil {
			t.Fatalf("%s unmarshal: %v", name, err)
		}
		var tool string
		_ = json.Unmarshal(rawMap["tool"], &tool)
		f := RequestFrame{
			Proto: ProtoVersion, Type: "request", RequestID: "r1",
			JobID: "job_20261225abcd1234", Tool: tool, Slot: "heavy",
			Args: rawMap["args"], DeadlineMs: 5000,
		}
		if _, err := EncodeFrame(f); err == nil {
			t.Errorf("%s encode: expected reject", name)
		}
	}
}

func TestR7SecretFamilies(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	bad := []string{
		"mnemonic", "mnemonic_phrase", "wallet_mnemonic", "mnemonicPhrase",
		"wallet_seed", "master_seed", "seed_words", "seed_word", "seed_key",
		"recovery_code", "recovery_codes", "backup_code", "auth_code",
		"authenticator_code", "verification_code", "verify_code",
		"recovery_key", "backup_key", "recoveryCode", "verificationCode",
		"pin", "pin_code", "pin_number", "user_pin", "pin2", "userpin",
		"otp", "otp_code", "user_otp", "userotp", "totp", "totp_code",
		"mfa", "mfa_code", "mfaCode",
		"key_file", "keyfile", "key_store", "keystore", "key_pair", "keypair",
		"key_ring", "keyring", "ssh_key_file",
		"aes_key", "hmac_key", "tls_key", "ssl_key", "dsa_key", "ecdsa_key",
		"ed25519_key", "cert_key", "certificate_key", "client_key",
		"db_key", "database_key", "root_key", "admin_key", "service_key",
		"aes_keys", "client_keys", "my_aes_key", "aesKey", "clientKey",
		"serviceKey", "myclientkey", "service_account_key",
		"jwt", "jwt_token", "user_jwt", "myjwt",
		"one_time_code", "sms_code", "passkey", "2fa_code", "wallet_key", "vault_key",
		"session_id", "session_ids", "sessionId", "sessionid",
		"csrf", "csrf_token", "xsrf", "xsrf_token", "mycsrf",
	}
	for _, key := range bad {
		args := map[string]any{"source": src, "nested": map[string]any{key: "x"}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err == nil {
			t.Errorf("secret key %q: expected reject", key)
		}
	}
	good := []string{
		"seed", "seedling", "backup_enabled", "recovery_mode", "auth_mode",
		"verification_report", "verification_passed", "error_code",
		"language_code", "max_codepoints", "pinned", "pinning", "spin",
		"hairpin", "certificate", "cert", "public_key", "sort_key",
		"idempotency_key", "key", "keys", "keyboard_layout",
		"client_keyboard", "service_keyboard", "client_name", "service_name",
		"session_name", "time_code", "auth", "session", "master", "pass", "tokenizer",
		"keywords", "monkey", "author",
	}
	for _, key := range good {
		args := map[string]any{"source": src, "nested": map[string]any{key: "x"}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err != nil {
			t.Errorf("legitimate key %q: unexpected reject: %v", key, err)
		}
	}
}

func TestR8BoundedSecretClosure(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	bad := []string{
		"foo_key", "foo_keys", "fooKey", "foo/key", "foo:key", "foo+key",
		"foo@keys", "foo#key", "nested_keys", "public_keys", "my_public_key",
		"api_key2", "login_key", "wifi_key",
		"foo_code", "foo_codes", "fooCode", "foo/code", "login_code",
		"error_codes", "my_error_code", "language_codes", "otp_code2",
		"user_pass", "admin_pass", "foo/pass", "basic_auth", "user_auth",
		"foo-auth", "proxyAuth",
		"psk", "wifi_psk", "psk2", "mypsk", "pem", "cert_pem", "pem_data",
		"keychain", "keychain_entry", "my_keychain", "dsn", "database_dsn",
		"dsn_value", "my_dsn",
		"connection_string", "connectionString", "connection/string",
		"my_connection_string", "database_url", "databaseUrl",
		"presigned_url", "presignedUrl", "signed_url", "signedUrl",
		"signedurl", "magic_link", "magicLink", "reset_link", "reset-link",
		"security_answer", "securityAnswer",
		"api/key", "api:key", "access+token", "client@secret", "pass/word",
		"private#key", "aws:secret:access:key", "session|cookie",
	}
	for _, key := range bad {
		args := map[string]any{"source": src, "nested": map[string]any{key: "x"}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err == nil {
			t.Errorf("secret key %q: expected reject", key)
		}
	}
	good := []string{
		"key", "keys", "code", "codes", "pass", "auth",
		"public_key", "publicKey", "public/key", "idempotency_key",
		"idempotency-key", "sort_key", "sort.key",
		"error_code", "error/code", "language_code", "languageCode",
		"time_code", "time-code",
		"monkey", "barcode", "decode", "compass", "bypass", "author",
		"keywords", "keyboard_layout", "client_keyboard", "unsigned_url",
		"connection", "database", "signed", "magic", "reset", "security",
		"answer", "url", "link", "string", "auth_mode", "backup_enabled",
		"verification_passed", "max_codepoints", "pinned",
	}
	for _, key := range good {
		args := map[string]any{"source": src, "nested": map[string]any{key: "x"}}
		if err := ValidateWorkerArgs("document_inspect", args, nil); err != nil {
			t.Errorf("legitimate key %q: unexpected reject: %v", key, err)
		}
	}
	// Form field-name whitelist is unchanged by the bounded closure.
	formArgs := map[string]any{
		"source": src,
		"values": map[string]any{"connection_string": "x", "api/key": "y", "basic_auth": "z"},
	}
	if err := ValidateWorkerArgs("form_fill", formArgs, nil); err != nil {
		t.Errorf("form field names: unexpected reject: %v", err)
	}
}

func TestR8ValidateWorkerArgsDirectAPI(t *testing.T) {
	src := "sha256:" + strings.Repeat("1", 64)
	other := "sha256:" + strings.Repeat("2", 64)
	// Safety conditionals for tools other than form_fill/document_pipeline
	// reject through the direct API, matching Python validate_worker_args.
	cases := []struct {
		tool string
		args map[string]any
	}{
		{"document_redact", map[string]any{"source": src, "mode": "bogus", "targets": []any{}}},
		{"document_search", map[string]any{"scope": "corpus", "source": src}},
		{"document_extract", map[string]any{"source": src, "format": "markdown", "include": []any{"images"}}},
		{"artifact_manage", map[string]any{"action": "delete", "artifact_id": src, "confirm_artifact_id": other}},
	}
	for _, tc := range cases {
		if err := ValidateWorkerArgs(tc.tool, tc.args, nil); err == nil {
			t.Errorf("%s: direct ValidateWorkerArgs expected safety reject", tc.tool)
		}
	}
	// Normalized-args size cap also applies through the direct API.
	big := map[string]any{"source": src, "note": strings.Repeat("x", 600000)}
	if err := ValidateWorkerArgs("document_inspect", big, nil); !errors.Is(err, ErrArgsTooLarge) {
		t.Errorf("oversize direct args: expected ErrArgsTooLarge, got %v", err)
	}
	// NormalizeToolArgs is not a standalone validator: it materializes
	// defaults without secret scanning, so only ValidateWorkerArgs rejects.
	secretArgs := map[string]any{"source": src, "nested": map[string]any{"api_key": "x"}}
	if _, err := NormalizeToolArgs("document_inspect", secretArgs); err != nil {
		t.Errorf("normalize-only contract: unexpected error: %v", err)
	}
	if err := ValidateWorkerArgs("document_inspect", secretArgs, nil); err == nil {
		t.Error("ValidateWorkerArgs must reject what normalize alone passes")
	}
}

func TestR7SchemaPropertySecretAudit(t *testing.T) {
	// nestedKeys is error-schema truncation metadata (names of nested
	// fields), never a worker arg; the R8 word-final keys rule flags it
	// in args, and this audit sanctions the schema property only. The
	// sanctioned exceptions idempotency_key/error_code must NOT flag.
	sanctioned := map[string]bool{
		"password_ref": true, "owner_password_ref": true, "secrets": true,
		"nestedKeys": true,
	}
	flagged := map[string]bool{}
	var walk func(node any)
	walk = func(node any) {
		switch tv := node.(type) {
		case map[string]any:
			if props, ok := tv["properties"].(map[string]any); ok {
				for name := range props {
					if isForbiddenSecretKey(name) {
						flagged[name] = true
					}
				}
			}
			for _, v := range tv {
				walk(v)
			}
		case []any:
			for _, v := range tv {
				walk(v)
			}
		}
	}
	files := 0
	err := filepath.Walk(schemasV1Dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".schema.json") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		files++
		walk(doc)
		return nil
	})
	if err != nil {
		t.Fatalf("property audit walk: %v", err)
	}
	if files < 70 {
		t.Fatalf("property audit covered only %d schema files, want authored+bundled", files)
	}
	for name := range flagged {
		if !sanctioned[name] {
			t.Errorf("schema property %q flagged as secret but not sanctioned", name)
		}
	}
	for name := range sanctioned {
		if !flagged[name] {
			t.Errorf("sanctioned property %q not found/flagged in audit", name)
		}
	}
}

func TestR7KnownFieldPathsBranchingCycleCap(t *testing.T) {
	cyc := map[string]any{"name": "x"}
	cyc["a"] = cyc
	cyc["b"] = cyc
	paths := KnownFieldPaths(map[string]any{"root": cyc})
	want := map[string]bool{"root": true, "root.name": true, "root.a": true, "root.b": true}
	if len(paths) != len(want) {
		t.Fatalf("branching cycle paths = %v, want %v", paths, want)
	}
	for p := range paths {
		if !want[p] {
			t.Errorf("unexpected branching-cycle path %q", p)
		}
	}
	self := map[string]any{"name": "x"}
	self["self"] = self
	paths = KnownFieldPaths(self)
	if _, ok := paths["self"]; !ok {
		t.Errorf("self path missing: %v", paths)
	}
	if _, ok := paths["self.self"]; ok {
		t.Errorf("self.self minted through cycle: %v", paths)
	}
	shared := map[string]any{"x": 1}
	paths = KnownFieldPaths(map[string]any{"a": shared, "b": shared})
	for _, p := range []string{"a", "a.x", "b", "b.x"} {
		if _, ok := paths[p]; !ok {
			t.Errorf("shared sibling path %q missing: %v", p, paths)
		}
	}
	node := map[string]any{"name": "x"}
	for i := 0; i < 30; i++ {
		node = map[string]any{"a": node, "b": node}
	}
	paths = KnownFieldPaths(map[string]any{"root": node})
	if len(paths) > MaxKnownFieldPaths {
		t.Errorf("branching DAG paths = %d, exceeds cap %d", len(paths), MaxKnownFieldPaths)
	}
	if len(paths) < MaxKnownFieldPaths/2 {
		t.Errorf("branching DAG paths = %d, cap stopped traversal too early", len(paths))
	}
	wide := make([]any, 200000)
	for i := range wide {
		wide[i] = i
	}
	paths = KnownFieldPaths(map[string]any{"items": wide})
	if len(paths) > MaxKnownFieldPaths {
		t.Errorf("wide paths = %d, exceeds cap %d", len(paths), MaxKnownFieldPaths)
	}
	type nodeMap map[string]any
	typed := nodeMap{"name": "x"}
	typed["a"] = typed
	typed["b"] = typed
	paths = KnownFieldPaths(map[string]any{"root": typed})
	if _, ok := paths["root.a.name"]; ok {
		t.Errorf("typed cycle re-descended: %v", paths)
	}
	if _, ok := paths["root.name"]; !ok {
		t.Errorf("typed paths missing root.name: %v", paths)
	}
}

func TestR7DepthErrorWrapAndTruncateFlag(t *testing.T) {
	deepArr := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	frame := `{"proto":1,"type":"response","request_id":"r1","ok":true,"data":` + deepArr + `}`
	if _, err := DecodeFrame([]byte(frame)); !errors.Is(err, ErrInvalidFrame) || !errors.Is(err, ErrMaxDepthExceeded) {
		t.Errorf("frame depth error = %v, want ErrInvalidFrame + ErrMaxDepthExceeded", err)
	}
	if _, err := CanonicalJSONOfRaw([]byte(deepArr)); !errors.Is(err, ErrInvalidFrame) || !errors.Is(err, ErrMaxDepthExceeded) {
		t.Errorf("canonical raw depth error = %v, want ErrInvalidFrame + ErrMaxDepthExceeded", err)
	}
	src := "sha256:" + strings.Repeat("1", 64)
	f := RequestFrame{
		Proto: ProtoVersion, Type: "request", RequestID: "r1",
		Tool: "document_inspect", Slot: "light",
		Args: json.RawMessage(`{"source":"` + src + `","nested":` + deepArr + `}`), DeadlineMs: 5000,
	}
	if err := f.Validate(); !errors.Is(err, ErrInvalidFrame) || !errors.Is(err, ErrMaxDepthExceeded) {
		t.Errorf("request args depth error = %v, want ErrInvalidFrame + ErrMaxDepthExceeded", err)
	}
	if _, err := EncodeFrame(f); !errors.Is(err, ErrInvalidFrame) || !errors.Is(err, ErrMaxDepthExceeded) {
		t.Errorf("encode depth error = %v, want ErrInvalidFrame + ErrMaxDepthExceeded", err)
	}
	if got, trunc, total := TruncateUTF8("\xff\xfeabc", 10); got != "��abc" || trunc || total != 5 {
		t.Errorf("sanitize-only = (%q,%v,%d), want (��abc,false,5)", got, trunc, total)
	}
	if got, trunc, _ := TruncateUTF8("\xff\xfeabc", 2); got != "�…" || !trunc {
		t.Errorf("sanitize+truncate = (%q,%v), want (�…,true)", got, trunc)
	}
	if got, trunc, _ := TruncateUTF8("abc", 10); got != "abc" || trunc {
		t.Errorf("fits = (%q,%v), want (abc,false)", got, trunc)
	}
}

// ReviewItem.candidate_quads labeled quads.
func TestReviewItemCandidateQuads(t *testing.T) {
	quad := []any{
		[]any{10.0, 10.0}, []any{110.0, 10.0},
		[]any{110.0, 210.0}, []any{10.0, 210.0},
	}
	rotated := []any{quad[1], quad[2], quad[3], quad[0]}
	item := func(labeled any) map[string]any {
		return map[string]any{
			"item_id": "scan-0-1", "stage": "corners",
			"reason": "corner_disagreement", "severity": "blocking",
			"candidate_quads": labeled,
		}
	}
	for _, labeled := range []any{
		map[string]any{"classical": quad},
		map[string]any{"docaligner": quad},
		map[string]any{"classical": quad, "docaligner": quad},
	} {
		if err := validateReviewItemMap(item(labeled), 0); err != nil {
			t.Errorf("valid candidate_quads %v rejected: %v", labeled, err)
		}
	}
	for _, labeled := range []any{
		map[string]any{},
		map[string]any{"other": quad},
		map[string]any{"classical": rotated},
		map[string]any{"docaligner": quad[:3]},
		[]any{quad},
	} {
		if err := validateReviewItemMap(item(labeled), 0); err == nil {
			t.Errorf("invalid candidate_quads %v accepted", labeled)
		}
	}
}

func TestDewarpEngineContract(t *testing.T) {
	src := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	hash := func(tool string, args map[string]any) string {
		t.Helper()
		h, err := ComputeCanonicalHash(tool, args)
		if err != nil {
			t.Fatalf("ComputeCanonicalHash(%s, %v): %v", tool, args, err)
		}
		return h
	}
	scanOmitted := hash("scan_process", map[string]any{
		"sources": []any{src}, "profile": "receipt",
	})
	scanLegacy := hash("scan_process", map[string]any{
		"sources": []any{src}, "profile": "receipt",
		"dewarp_engine": "legacy",
	})
	scanElastic := hash("scan_process", map[string]any{
		"sources": []any{src}, "profile": "receipt",
		"dewarp_engine": "elastic",
	})
	if scanOmitted != scanLegacy {
		t.Fatalf("scan omitted hash %s != explicit legacy %s",
			scanOmitted, scanLegacy)
	}
	if scanOmitted == scanElastic {
		t.Fatal("scan elastic hash equals legacy hash")
	}
	for _, recipe := range []string{
		"receipt_archive", "photo_scan", "book_scan",
	} {
		omitted := hash("document_pipeline", map[string]any{
			"recipe": recipe, "inputs": []any{src},
		})
		empty := hash("document_pipeline", map[string]any{
			"recipe": recipe, "inputs": []any{src},
			"params": map[string]any{},
		})
		legacy := hash("document_pipeline", map[string]any{
			"recipe": recipe, "inputs": []any{src},
			"params": map[string]any{"dewarp_engine": "legacy"},
		})
		elastic := hash("document_pipeline", map[string]any{
			"recipe": recipe, "inputs": []any{src},
			"params": map[string]any{"dewarp_engine": "elastic"},
		})
		if omitted != empty || omitted != legacy {
			t.Fatalf("%s omitted/empty/legacy hashes differ: %s %s %s",
				recipe, omitted, empty, legacy)
		}
		if omitted == elastic {
			t.Fatalf("%s elastic hash equals legacy hash", recipe)
		}
		if err := ValidatePipelineArgs(map[string]any{
			"recipe": recipe, "inputs": []any{src},
			"params": map[string]any{"dewarp_engine": "fragment"},
		}); err != nil {
			t.Fatalf("%s fragment rejected: %v", recipe, err)
		}
		if err := ValidatePipelineArgs(map[string]any{
			"recipe": recipe, "inputs": []any{src},
			"params": map[string]any{"dewarp_engine": "neural"},
		}); err == nil {
			t.Fatalf("%s invalid dewarp_engine accepted", recipe)
		}
	}
	if err := ValidatePipelineArgs(map[string]any{
		"recipe": "tax_evidence_pack", "inputs": []any{src},
		"params": map[string]any{"dewarp_engine": "elastic"},
	}); err == nil {
		t.Fatal("tax_evidence_pack accepted dewarp_engine")
	}
}
