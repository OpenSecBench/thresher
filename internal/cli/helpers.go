package cli

import (
	"fmt"
	"os"

	"github.com/opensecbench/scanner/internal/config"
	"github.com/opensecbench/scanner/internal/engine"
	"github.com/opensecbench/scanner/internal/git"
	"github.com/opensecbench/scanner/internal/hook"
	"github.com/opensecbench/scanner/internal/store/fs"
)

func loadConfig() (*config.Config, error) {
	path := cfgFile
	if path == "" {
		path = config.DefaultConfigPath()
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, fmt.Errorf("config file not found: %s (run 'scanner init' first)", path)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config validation: %w", err)
	}
	enrichTargetFromGit(cfg)
	return cfg, nil
}

func enrichTargetFromGit(cfg *config.Config) {
	path := cfg.Target.Path
	if !git.IsRepo(path) {
		return
	}
	if cfg.Target.Kind == "" {
		cfg.Target.Kind = "repo"
	}
	if cfg.Target.Ref == "" {
		if ref, err := git.ResolveRef(path); err == nil {
			cfg.Target.Ref = ref
		}
	}
	if cfg.Target.Remote == "" {
		if remote, err := git.Remote(path); err == nil {
			cfg.Target.Remote = remote
		}
	}
}

func newEngine(cfg *config.Config) *engine.Engine {
	store := fs.New(cfg.Store.Path)
	eng := engine.New(cfg, store)
	eng.Registry = fs.NewFileRegistry(cfg.Store.Path)
	if len(cfg.Hooks) > 0 {
		eng.HookBus = hook.NewBus(cfg.Hooks, os.Stderr)
	}
	return eng
}
