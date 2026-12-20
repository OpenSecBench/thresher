package cli

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/engine"
	"github.com/opensecbench/thresher/internal/git"
	"github.com/opensecbench/thresher/internal/hook"
	kbfs "github.com/opensecbench/thresher/internal/kb/fs"
	"github.com/opensecbench/thresher/internal/llm"
	"github.com/opensecbench/thresher/internal/store/fs"

	_ "github.com/opensecbench/thresher/internal/llm/anthropic"
	_ "github.com/opensecbench/thresher/internal/llm/bedrock"
	_ "github.com/opensecbench/thresher/internal/llm/ollama"
	_ "github.com/opensecbench/thresher/internal/llm/openai"
)

func loadConfig() (*config.Config, error) {
	path := cfgFile
	if path == "" {
		path = config.DefaultConfigPath()
	}
	slog.Debug("loading config", "path", path)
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
	slog.Info("target resolved", "name", cfg.Target.Name, "path", cfg.Target.Path)
	slog.Debug("config loaded", "store", cfg.Store.Path, "modules", len(cfg.Modules), "hooks", len(cfg.Hooks))
	return cfg, nil
}

func enrichTargetFromGit(cfg *config.Config) {
	enrichTargetConfig(&cfg.Target)
	for i := range cfg.Targets {
		enrichTargetConfig(&cfg.Targets[i])
	}
}

func enrichTargetConfig(tc *config.TargetConfig) {
	if !git.IsRepo(tc.Path) {
		return
	}
	if tc.Kind == "" {
		tc.Kind = "repo"
	}
	if tc.Ref == "" {
		if ref, err := git.ResolveRef(tc.Path); err == nil {
			tc.Ref = ref
		}
	}
	if tc.Remote == "" {
		if remote, err := git.Remote(tc.Path); err == nil {
			tc.Remote = remote
		}
	}
}

func parseLabels(raw []string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	labels := make(map[string]string, len(raw))
	for _, s := range raw {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid label %q: expected key=value", s)
		}
		labels[k] = v
	}
	return labels, nil
}

func newEngine(cfg *config.Config) (*engine.Engine, error) {
	store := fs.New(cfg.Store.Path)
	eng := engine.New(cfg, store)
	eng.Chunker.StorePath = cfg.Store.Path
	eng.Registry = fs.NewFileRegistry(cfg.Store.Path)
	eng.Logger = slog.Default()
	if len(cfg.Hooks) > 0 {
		eng.HookBus = hook.NewBus(cfg.Hooks, slog.Default())
	}

	if len(cfg.Providers) > 0 {
		registry := llm.NewRegistry()
		providerConfigs := make(map[string]llm.ProviderConfig, len(cfg.Providers))
		for name, p := range cfg.Providers {
			providerConfigs[name] = llm.ProviderConfig{
				Type:        p.Type,
				Model:       p.Model,
				APIKeyEnv:   p.APIKeyEnv,
				Endpoint:    p.Endpoint,
				Region:      p.Region,
				AWSProfile:  p.AWSProfile,
				AllowLocal:  p.AllowLocal,
				Temperature: p.Temperature,
				Seed:        p.Seed,
				TopP:        p.TopP,
			}
		}
		if err := registry.LoadConfigs(providerConfigs); err != nil {
			return nil, fmt.Errorf("load providers: %w", err)
		}
		configDir := cfg.Dir
		if configDir == "" {
			configDir = "."
		}
		eng.LLMRunner = engine.NewLLMRunner(store, registry, configDir)
		eng.LLMRunner.Logger = slog.Default()
		eng.LLMRunner.KBStores = initKBStores(cfg)
		eng.LLMRunner.KBConfigs = cfg.Knowledge
		eng.Chunker.LLMRegistry = registry
	}

	return eng, nil
}

func initKBStores(cfg *config.Config) map[string]core.KBStore {
	if len(cfg.Knowledge) == 0 {
		return nil
	}

	stores := make(map[string]core.KBStore)
	configDir := cfg.Dir
	if configDir == "" {
		configDir = "."
	}

	for _, kb := range cfg.Knowledge {
		kbType := kb.Type
		if kbType == "" {
			kbType = "fs"
		}

		switch kbType {
		case "fs":
			path := kb.Path
			if path != "" && !filepath.IsAbs(path) {
				path = filepath.Join(configDir, path)
			}
			info, err := os.Stat(path)
			if err != nil {
				slog.Debug("KB path not found, skipping", "name", kb.Name, "path", path)
				continue
			}
			root := path
			if !info.IsDir() {
				root = filepath.Dir(path)
			}
			stores[kb.Name] = kbfs.New(kb.Name, root, kb.Description)
		default:
			slog.Warn("unsupported KB backend, skipping", "name", kb.Name, "type", kbType)
		}
	}

	return stores
}
