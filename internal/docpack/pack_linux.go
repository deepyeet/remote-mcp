//go:build linux

package docpack

import (
	"fmt"
	"runtime"
	"time"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Open initializes the Linux document pack: single-writer docstore,
// descriptor-pinned openat2 roots, password resolver, UDS worker client,
// bounded fair slot pool, HTTP binary transfer handler, and bundled
// 2020-12 input/output schema validators (C-A1).
//
// Worker socket absence at startup is NOT an error: capabilities,
// artifact_manage, job_status, and cancelling queued jobs work directly
// from docstore, while worker-dispatched calls fail structured with
// worker_unavailable until the worker container is deployed (U2.1).
func Open(cfg Config) (*Pack, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	schemas, err := compilePackSchemas()
	if err != nil {
		return nil, err
	}
	store, err := docstore.Open(docstore.Config{
		Dir:               cfg.DocstoreDir,
		MaxDocstoreBytes:  cfg.MaxDocstoreBytes,
		MaxPrincipalBytes: cfg.MaxPrincipalBytes,
		MaxBlobBytes:      maxInt64(cfg.MaxInputBytes, cfg.MaxJobOutputBytes),
		Visibility:        cfg.ArtifactVisibility,
		ReadCacheTTL:      time.Duration(cfg.ReadCacheTTLMin) * time.Minute,
		EphemeralTTL:      time.Duration(cfg.EphemeralTTLMin) * time.Minute,
		DerivativeTTL:     time.Duration(cfg.DerivativeTTLHours) * time.Hour,
		Now:               cfg.Now,
	})
	if err != nil {
		return nil, fmt.Errorf("docpack: open docstore: %w", err)
	}
	roots, err := OpenRoots(cfg.DocstoreDir, cfg.AllowedRoots, cfg.ExportRoots)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("docpack: open roots: %w", err)
	}

	clientCfg := worker.ClientConfig{
		SocketPath:          cfg.WorkerSocket,
		ClientVersion:       "remote-mcp/" + protocol.Version,
		DialTimeout:         cfg.WorkerDialTimeout,
		HandshakeTimeout:    cfg.WorkerHandshakeTimeout,
		ReadDeadline:        cfg.WorkerReadDeadline,
		CancelTimeout:       cfg.WorkerCancelTimeout,
		ProgressMinInterval: cfg.ProgressMinInterval,
		MaxJobOutputBytes:   cfg.MaxJobOutputBytes,
		Now:                 cfg.Now,
	}
	poolCfg := worker.PoolConfig{
		LightSlots:       cfg.LightSlots,
		HeavySlots:       cfg.HeavySlots,
		MaxLightQueue:    cfg.MaxLightQueue,
		MaxHeavyQueue:    cfg.MaxHeavyQueue,
		MinSyncRemaining: cfg.MinSyncRemaining,
		Now:              cfg.Now,
	}
	transfer := docstore.NewTransferHandler(store, docstore.TransferConfig{
		MaxInputBytes:    cfg.MaxInputBytes,
		UploadSessionTTL: cfg.UploadSessionTTL,
		Now:              cfg.Now,
		Audit:            cfg.Audit,
	})

	arch := "amd64"
	if runtime.GOARCH == "arm64" {
		arch = "arm64"
	}

	p := &Pack{
		cfg:       cfg,
		arch:      arch,
		store:     store,
		roots:     roots,
		passwords: NewPasswordResolverWithOptions(cfg.PasswordRefsFile, defaultPasswordTTL, cfg.Now),
		client:    worker.NewClient(clientCfg),
		pool:      worker.NewPool(poolCfg),
		transfer:  transfer,
		schemas:   schemas,
		active:    map[string]*activeJob{},
		waiters:   map[string]map[chan struct{}]struct{}{},
	}
	return p, nil
}
