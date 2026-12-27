package host

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

func TestDeviceInfoUsesRegisteredIdentity(t *testing.T) {
	r, err := NewForDevice("workstation-worker")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	result, err := r.Call(context.Background(), "client", "device_info", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Device protocol.Device `json:"device"`
		EUID   int             `json:"euid"`
	}
	if err := json.Unmarshal(result.Data, &info); err != nil {
		t.Fatal(err)
	}
	if info.Device.ID != "workstation-worker" || info.EUID != os.Geteuid() || info.Device.EUID != strconv.Itoa(os.Geteuid()) {
		t.Fatalf("device identity does not describe this executor: %+v", info)
	}
	var raw struct {
		Device map[string]any `json:"device"`
	}
	if err := json.Unmarshal(result.Data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, present := raw.Device["connected_at"]; present {
		t.Fatal("device metadata must not carry Hub connection time")
	}
}
