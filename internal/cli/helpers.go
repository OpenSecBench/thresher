package cli

import (
	"fmt"
	"os"

	"github.com/opensecbench/scanner/internal/config"
	"github.com/opensecbench/scanner/internal/engine"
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
	return cfg, nil
}

func newEngine(cfg *config.Config) *engine.Engine {
	store := fs.New(cfg.Store.Path)
	return engine.New(cfg, store)
}
