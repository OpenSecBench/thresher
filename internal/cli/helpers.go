package cli

import (
	"fmt"
	"os"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/engine"
	"github.com/opensecbench/thresher/internal/git"
	"github.com/opensecbench/thresher/internal/hook"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func logVerbose(format string, args ...any) {
	if verbose || debug {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

func logDebug(format string, args ...any) {
	if debug {
		fmt.Fprintf(os.Stderr, "[debug] "+format+"\n", args...)
	}
}

func loadConfig() (*config.Config, error) {
	path := cfgFile
	if path == "" {
		path = config.DefaultConfigPath()
	}
	logDebug("loading config from %s", path)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, fmt.Errorf("config file not found: %s (run 'thresher init' first)", path)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config validation: %w", err)
	}
	enrichTargetFromGit(cfg)
	logVerbose("target: %s (%s)", cfg.Target.Name, cfg.Target.Path)
	logDebug("store: %s, modules: %d, hooks: %d", cfg.Store.Path, len(cfg.Modules), len(cfg.Hooks))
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
	if verbose || debug {
		eng.LogFunc = logVerbose
	}
	if len(cfg.Hooks) > 0 {
		eng.HookBus = hook.NewBus(cfg.Hooks, os.Stderr)
	}
	return eng
}
