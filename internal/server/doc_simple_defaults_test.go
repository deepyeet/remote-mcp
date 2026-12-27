package server

import (
	"os"
	"path/filepath"
	"runtime"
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

// A minimal config carries only token hash, allowed callers, and
// document_pack {deployment_profile, principal_access} (plus, here,
// explicit temp paths so the test does not touch the real home).
// Enabled and config_version are inferred/defaulted, and every
// cap/TTL/slot/queue/timeout/flag comes from the profile.
func TestMinimalDocumentPackConfigLoads(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("document_pack is Linux-only")
	}
	for _, tc := range []struct {
		profile                    string
		lightSlots                 int
		maxInput, maxStore, maxOut int64
	}{
		{"vm-doc", 2, 256 << 20, 15 << 30, 512 << 20},
		{"pi-doc", 1, 64 << 20, 1 << 30, 256 << 20},
	} {
		base := tempDir0700(t)
		dirs := map[string]string{}
		for _, name := range []string{"docstore", "inbox"} {
			dir := filepath.Join(base, name)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			dirs[name] = dir
		}
		pack := map[string]any{
			"deployment_profile": tc.profile,
			"principal_access": []map[string]any{
				{"match": "tag:agent", "access": "full"},
			},
			"worker_socket": filepath.Join(base, "worker.sock"),
			"docstore_dir":  dirs["docstore"],
			"allowed_roots": []string{dirs["inbox"]},
		}
		cfg, err := loadWithPack(t, pack)
		if err != nil {
			t.Fatalf("%s minimal config rejected: %v", tc.profile, err)
		}
		p := cfg.DocumentPack
		if !p.Enabled || p.ConfigVersion != 1 || cfg.DeploymentProfile() != protocol.DeploymentProfile(tc.profile) {
			t.Fatalf("%s not enabled/defaulted: %+v", tc.profile, p)
		}
		if p.HeavySlots != 1 || p.LightSlots != tc.lightSlots ||
			p.MaxLightQueue != 4 || p.MaxHeavyQueue != 4 ||
			p.SyncTimeoutMs != 25000 || p.MaxWaitMs != 20000 ||
			p.ReadCacheTTLMin != 60 || p.EphemeralTTLMin != 60 ||
			p.DerivativeTTLHours != 168 || p.JobTTLHours != 72 {
			t.Fatalf("%s slot/queue/timeout/TTL defaults wrong: %+v", tc.profile, p)
		}
		if p.MaxInputBytes != tc.maxInput || p.MaxDocstoreBytes != tc.maxStore ||
			p.MaxPrincipalBytes != tc.maxStore || p.MaxJobOutputBytes != tc.maxOut {
			t.Fatalf("%s cap defaults wrong: %+v", tc.profile, p)
		}
		if p.ArtifactVisibility != "principal" || p.AllowHardlinks ||
			p.AllowGhostscriptFallback || p.EnableDocling || p.EnableMineru ||
			p.EnableSemanticSearch || p.EnableURLFetch ||
			len(p.ExportRoots) != 0 || p.PasswordRefsFile != "" ||
			p.DefaultDocumentAccess != protocol.AccessOff ||
			p.LoopbackDocumentAccess != protocol.AccessOff {
			t.Fatalf("%s flag/visibility defaults wrong: %+v", tc.profile, p)
		}
		if cfg.DocumentAccessFor(&Caller{Tags: []string{"tag:agent"}}) != protocol.AccessFull {
			t.Fatalf("%s principal_access not honored", tc.profile)
		}
	}
}

// Inference keys on key presence: explicit enabled:false with a
// non-off profile still fails closed, and profile off with no
// enabled key loads disabled.
func TestMinimalDocumentPackEnabledInference(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("document_pack is Linux-only")
	}
	pack := validPack(t)
	delete(pack, "config_version")
	pack["enabled"] = false // profile stays vm-doc
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("explicit enabled:false with vm-doc accepted")
	}
	cfg, err := loadWithPack(t, map[string]any{
		"deployment_profile": "off",
		"principal_access": []map[string]any{
			{"match": "tag:agent", "access": "full"},
		},
	})
	if err != nil {
		t.Fatalf("profile-off minimal config rejected: %v", err)
	}
	if cfg.DocumentPackEnabled() ||
		cfg.DocumentAccessFor(&Caller{Tags: []string{"tag:agent"}}) != protocol.AccessOff {
		t.Fatal("profile-off pack must stay disabled")
	}
}

// Defaulted paths are created (0700) so a profile+principals config
// loads on a fresh host; explicitly configured paths are never
// created and must pre-exist.
func TestDefaultedDocumentPackDirsCreated(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("document_pack is Linux-only")
	}
	home := tempDir0700(t)
	oldBase := runtimeDirBase
	runtimeDirBase = tempDir0700(t)
	defer func() { runtimeDirBase = oldBase }()

	for i := 0; i < 2; i++ { // second pass: idempotent
		p := &DocumentPackConfig{
			DeploymentProfile: protocol.ProfileVMDoc,
			Enabled:           true,
			PrincipalAccess:   []PrincipalAccess{{Match: "tag:agent", Access: protocol.AccessFull}},
		}
		if err := p.validate("linux", home, instancePaths{}); err != nil {
			t.Fatalf("pass %d minimal validate: %v", i, err)
		}
		for _, dir := range []string{p.DocstoreDir, p.AllowedRoots[0], filepath.Dir(p.WorkerSocket)} {
			fi, err := os.Lstat(dir)
			if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
				t.Fatalf("pass %d defaulted dir %q: %v mode %v", i, dir, err, fi)
			}
		}
		// Canonical default paths, consistent everywhere:
		// ~/doc-inbox (not ~/workspace/doc-inbox) and the
		// XDG-style docstore under ~/.local/share.
		if p.AllowedRoots[0] != filepath.Join(home, "doc-inbox") ||
			p.DocstoreDir != filepath.Join(home, ".local", "share", "remote-mcp", "docstore") {
			t.Fatalf("pass %d default paths drifted: %q %q", i, p.AllowedRoots[0], p.DocstoreDir)
		}
	}
	p := &DocumentPackConfig{
		DeploymentProfile: protocol.ProfileVMDoc,
		Enabled:           true,
		DocstoreDir:       filepath.Join(home, "missing-docstore"),
	}
	if err := p.validate("linux", home, instancePaths{}); err == nil {
		t.Fatal("explicit missing docstore_dir accepted")
	}
	if _, err := os.Lstat(p.DocstoreDir); !os.IsNotExist(err) {
		t.Fatal("explicit docstore_dir was created")
	}
}

// An existing full config keeps every explicit value; defaults
// only fill what is absent.
func TestFullDocumentPackConfigUnchangedByDefaults(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("document_pack is Linux-only")
	}
	cfg, err := loadWithPack(t, validPack(t))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.DocumentPack
	if p.MaxLightQueue != 16 || p.MaxHeavyQueue != 16 ||
		p.LightSlots != 2 || p.MaxInputBytes != 268435456 ||
		p.MaxDocstoreBytes != 16106127360 || len(p.ExportRoots) != 1 ||
		p.LoopbackDocumentAccess != protocol.AccessRead {
		t.Fatalf("explicit full-config values overridden: %+v", p)
	}
}
