package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/opensecbench/thresher/internal/core"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Target     TargetConfig          `yaml:"target"`
	Targets    []TargetConfig        `yaml:"targets,omitempty"`
	Store      StoreConfig           `yaml:"store,omitempty"`
	Chunking   core.ChunkerSpec      `yaml:"chunking,omitempty"`
	Cache      CacheConfig           `yaml:"cache,omitempty"`
	Modules    []core.ModuleSpec     `yaml:"modules"`
	Pipelines  []PipelineSpec        `yaml:"pipelines,omitempty"`
	Hooks      []core.HookSpec       `yaml:"hooks,omitempty"`
	Defaults   DefaultsConfig        `yaml:"defaults,omitempty"`
	FrozenTags []string              `yaml:"frozen_tags,omitempty"`
	RunCtx     RunContextConfig      `yaml:"run_context,omitempty"`
}

type TargetConfig struct {
	Path   string            `yaml:"path"`
	Name   string            `yaml:"name,omitempty"`
	Remote string            `yaml:"remote,omitempty"`
	Ref    string            `yaml:"ref,omitempty"`
	Kind   string            `yaml:"kind,omitempty"`
	Tags   map[string]string `yaml:"tags,omitempty"`
}

type StoreConfig struct {
	Backend   string          `yaml:"backend,omitempty"`
	Path      string          `yaml:"path,omitempty"`
	Retention RetentionConfig `yaml:"retention,omitempty"`
}

type RetentionConfig struct {
	Snapshots int           `yaml:"snapshots,omitempty"`
	MaxAge    time.Duration `yaml:"max_age,omitempty"`
}

type CacheConfig struct {
	Enabled      *bool    `yaml:"enabled,omitempty"`
	FilePatterns []string `yaml:"file_patterns,omitempty"`
}

type PipelineSpec struct {
	Name    string            `yaml:"name"`
	Modules []string          `yaml:"modules"`
	Tags    map[string]string `yaml:"tags,omitempty"`
}

type DefaultsConfig struct {
	Timeout time.Duration `yaml:"timeout,omitempty"`
	Force   bool          `yaml:"force,omitempty"`
}

type RunContextConfig struct {
	Mode     string            `yaml:"mode,omitempty"`
	Trigger  string            `yaml:"trigger,omitempty"`
	Metadata map[string]string `yaml:"metadata,omitempty"`
}

func (c *CacheConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

func Load(path string) (*Config, error) {
	cfg, err := loadGlobal()
	if err != nil {
		cfg = &Config{}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	cfg.applyDefaults(filepath.Dir(path))
	return cfg, nil
}

func GlobalConfigPath() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "thresher", "config.yaml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "thresher", "config.yaml")
}

func loadGlobal() (*Config, error) {
	path := GlobalConfigPath()
	if path == "" {
		return &Config{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return &Config{}, nil
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse global config: %w", err)
	}
	return &cfg, nil
}

func (c *Config) applyDefaults(configDir string) {
	if c.Target.Path == "" {
		c.Target.Path = "."
	}
	if !filepath.IsAbs(c.Target.Path) {
		c.Target.Path = filepath.Join(configDir, c.Target.Path)
	}

	if c.Target.Name == "" {
		absPath, err := filepath.Abs(c.Target.Path)
		if err == nil {
			c.Target.Name = filepath.Base(absPath)
		} else {
			c.Target.Name = filepath.Base(c.Target.Path)
		}
	}

	if c.Store.Backend == "" {
		c.Store.Backend = "filesystem"
	}
	if c.Store.Path == "" {
		c.Store.Path = ".thresher"
	}
	if !filepath.IsAbs(c.Store.Path) {
		c.Store.Path = filepath.Join(c.Target.Path, c.Store.Path)
	}

	for i := range c.Targets {
		if c.Targets[i].Path != "" && !filepath.IsAbs(c.Targets[i].Path) {
			c.Targets[i].Path = filepath.Join(configDir, c.Targets[i].Path)
		}
		if c.Targets[i].Name == "" && c.Targets[i].Path != "" {
			absPath, err := filepath.Abs(c.Targets[i].Path)
			if err == nil {
				c.Targets[i].Name = filepath.Base(absPath)
			}
		}
	}

	if c.Chunking.Strategy == "" {
		c.Chunking.Strategy = "whole"
	}

	if c.Defaults.Timeout == 0 {
		c.Defaults.Timeout = 5 * time.Minute
	}

	for i := range c.Modules {
		if c.Modules[i].Timeout == 0 {
			c.Modules[i].Timeout = c.Defaults.Timeout
		}
		if c.Modules[i].Scope == "" {
			c.Modules[i].Scope = "target"
		}
	}
}

func (c *Config) Validate() error {
	names := make(map[string]bool)
	for _, m := range c.Modules {
		if m.Name == "" {
			return fmt.Errorf("module name is required")
		}
		if m.Command == "" {
			return fmt.Errorf("module %q: command is required", m.Name)
		}
		if names[m.Name] {
			return fmt.Errorf("duplicate module name: %q", m.Name)
		}
		names[m.Name] = true
	}
	for _, p := range c.Pipelines {
		if p.Name == "" {
			return fmt.Errorf("pipeline name is required")
		}
		for _, mn := range p.Modules {
			if !names[mn] {
				return fmt.Errorf("pipeline %q references unknown module %q", p.Name, mn)
			}
		}
	}
	hookNames := make(map[string]bool)
	for _, h := range c.Hooks {
		if h.Name == "" {
			return fmt.Errorf("hook name is required")
		}
		if hookNames[h.Name] {
			return fmt.Errorf("duplicate hook name: %q", h.Name)
		}
		hookNames[h.Name] = true
		if h.Command == "" && h.URL == "" {
			return fmt.Errorf("hook %q: command or url is required", h.Name)
		}
		// empty On means catch-all (matches every event)
	}
	return nil
}

func (c *Config) ResolveTarget() core.Target {
	kind := core.TargetKind(c.Target.Kind)
	if kind == "" {
		kind = core.TargetDirectory
	}
	return core.Target{
		Kind:   kind,
		Name:   c.Target.Name,
		Path:   c.Target.Path,
		Remote: c.Target.Remote,
		Ref:    c.Target.Ref,
		Tags:   c.Target.Tags,
	}
}

func (c *Config) TagPolicy() *TagPolicy {
	return NewTagPolicy(c.FrozenTags)
}

func (c *Config) IsMultiTarget() bool {
	return len(c.Targets) > 0
}

func (c *Config) ResolveTargets() []core.Target {
	if len(c.Targets) == 0 {
		return []core.Target{c.ResolveTarget()}
	}
	var targets []core.Target
	for _, tc := range c.Targets {
		kind := core.TargetKind(tc.Kind)
		if kind == "" {
			kind = core.TargetDirectory
		}
		targets = append(targets, core.Target{
			Kind:   kind,
			Name:   tc.Name,
			Path:   tc.Path,
			Remote: tc.Remote,
			Ref:    tc.Ref,
			Tags:   tc.Tags,
		})
	}
	return targets
}

func (c *Config) FindModule(name string) *core.ModuleSpec {
	for i := range c.Modules {
		if c.Modules[i].Name == name {
			return &c.Modules[i]
		}
	}
	return nil
}

func (c *Config) FindPipeline(name string) *PipelineSpec {
	for i := range c.Pipelines {
		if c.Pipelines[i].Name == name {
			return &c.Pipelines[i]
		}
	}
	return nil
}

func DefaultConfigPath() string {
	return "thresher.yaml"
}
