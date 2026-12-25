package worker

import (
	"embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
)

//go:generate sh -c "mkdir -p schemas/tools && cp ../../schemas/v1/*.schema.json schemas/ && cp ../../schemas/v1/tools/*.schema.json schemas/tools/"

//go:embed schemas/*.schema.json schemas/tools/*.schema.json
var frameSchemaFS embed.FS

var (
	frameSchemaOnce     sync.Once
	frameSchemaResolved *jsonschema.Resolved
	frameSchemaErr      error
)

func resolvedFrameSchema() (*jsonschema.Resolved, error) {
	frameSchemaOnce.Do(func() {
		byID := map[string]*jsonschema.Schema{}
		for _, dir := range []string{"schemas", "schemas/tools"} {
			entries, err := frameSchemaFS.ReadDir(dir)
			if err != nil {
				frameSchemaErr = fmt.Errorf("worker: readdir %s: %w", dir, err)
				return
			}
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				rel := dir + "/" + ent.Name()
				raw, err := frameSchemaFS.ReadFile(rel)
				if err != nil {
					frameSchemaErr = fmt.Errorf("worker: read embedded %s: %w", rel, err)
					return
				}
				var sc jsonschema.Schema
				if err := json.Unmarshal(raw, &sc); err != nil {
					frameSchemaErr = fmt.Errorf("worker: parse embedded %s: %w", rel, err)
					return
				}
				if sc.ID == "" {
					frameSchemaErr = fmt.Errorf("worker: embedded %s missing $id", rel)
					return
				}
				byID[sc.ID] = &sc
			}
		}
		loader := func(u *url.URL) (*jsonschema.Schema, error) {
			clean := *u
			clean.Fragment = ""
			sc, ok := byID[clean.String()]
			if !ok {
				return nil, errors.New("unknown schema URI: " + clean.String())
			}
			cp := *sc
			return &cp, nil
		}
		wrapper := &jsonschema.Schema{
			Schema: "https://json-schema.org/draft/2020-12/schema",
			Ref:    "https://remote-mcp.local/schemas/v1/worker_frames.schema.json",
		}
		frameSchemaResolved, frameSchemaErr = wrapper.Resolve(&jsonschema.ResolveOptions{
			Loader:           loader,
			ValidateDefaults: true,
		})
	})
	return frameSchemaResolved, frameSchemaErr
}

// ValidateFrameSchema validates a raw JSON frame payload against the full
// frozen JSON Schema 2020-12 worker_frames.schema.json (C-A1).
func ValidateFrameSchema(payload []byte) error {
	if len(payload) == 0 {
		return ErrFrameEmpty
	}
	if len(payload) > MaxFrameBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFrameBytes)
	}
	resolved, err := resolvedFrameSchema()
	if err != nil {
		return fmt.Errorf("%w: frame schema unavailable: %w", ErrInvalidFrame, err)
	}
	var instance any
	if err := json.Unmarshal(payload, &instance); err != nil {
		return fmt.Errorf("%w: invalid JSON: %w", ErrInvalidFrame, err)
	}
	if err := resolved.Validate(instance); err != nil {
		return fmt.Errorf("%w: schema validation failed: %w", ErrInvalidFrame, err)
	}
	return nil
}

// ReadFrameStrict reads one 4-byte big-endian length-prefixed UDS frame and
// enforces BOTH full JSON Schema 2020-12 validation (ValidateFrameSchema) AND
// strict runtime validation (DecodeFrame) per C-A1.
func ReadFrameStrict(r io.Reader) (Frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, ErrFrameEmpty
	}
	if n > MaxFrameBytes {
		return nil, fmt.Errorf("%w: header declares %d bytes", ErrFrameTooLarge, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	if err := ValidateFrameSchema(buf); err != nil {
		return nil, err
	}
	return DecodeFrame(buf)
}

// WriteFrameStrict encodes a Frame, validates it against the full JSON Schema
// 2020-12 worker_frames.schema.json (C-A1), writes the 4-byte length prefix
// and payload, and zeroes the payload buffer best-effort before returning so
// ephemeral UDS secrets do not linger in memory.
func WriteFrameStrict(w io.Writer, f Frame) error {
	payload, err := EncodeFrame(f)
	if err != nil {
		return err
	}
	defer clear(payload)
	if err := ValidateFrameSchema(payload); err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}
