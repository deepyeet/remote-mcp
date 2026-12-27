package server

import (
	"testing"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

func TestApplyDefaultsMinimalPiConfig(t *testing.T) {
	p := &DocumentPackConfig{Enabled: true, DeploymentProfile: protocol.ProfilePiDoc}
	p.applyDefaults("/home/agent")
	if p.HeavySlots != 1 || p.LightSlots != 1 {
		t.Fatalf("slots %d/%d", p.HeavySlots, p.LightSlots)
	}
	if len(p.ExportRoots) != 0 {
		t.Fatalf("export must stay disabled, got %v", p.ExportRoots)
	}
	if p.DocstoreDir == "" || p.WorkerSocket == "" || len(p.AllowedRoots) != 1 {
		t.Fatalf("path defaults missing: %+v", p)
	}
	if p.MaxInputBytes != 64<<20 || p.MaxPrincipalBytes != p.MaxDocstoreBytes {
		t.Fatalf("caps not profile-sized")
	}
	// Explicit values win.
	p2 := &DocumentPackConfig{Enabled: true, HeavySlots: 2, MaxInputBytes: 123}
	p2.applyDefaults("/home/agent")
	if p2.HeavySlots != 2 || p2.MaxInputBytes != 123 {
		t.Fatalf("explicit values overridden")
	}
}
