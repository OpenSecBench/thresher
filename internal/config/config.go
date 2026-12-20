package config

import (
	"fmt"
	"log/slog"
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
	Providers  map[string]ProviderSpec `yaml:"providers,omitempty"`
	Modules    []core.ModuleSpec     `yaml:"modules"`
	Pipelines  []PipelineSpec        `yaml:"pipelines,omitempty"`
	Hooks      []core.HookSpec       `yaml:"hooks,omitempty"`
	Defaults   DefaultsConfig        `yaml:"defaults,omitempty"`
	FrozenLabels []string            `yaml:"frozen_labels,omitempty"`
	RunCtx     RunContextConfig      `yaml:"run_context,omitempty"`
	Knowledge  []KBConfig            `yaml:"knowledge,omitempty"`

	Dir string `yaml:"-" json:"-"`
}

type KBConfig struct {
	Name        string `yaml:"name"`
	Type        string `yaml:"type,omitempty"`
	Path        string `yaml:"path,omitempty"`
	Mode        string `yaml:"mode,omitempty"`
	Scope       string `yaml:"scope,omitempty"`
	Description string `yaml:"description,omitempty"`
	Bucket      string `yaml:"bucket,omitempty"`
	Prefix      string `yaml:"prefix,omitempty"`
	Endpoint    string `yaml:"endpoint,omitempty"`
	Index       string `yaml:"index,omitempty"`
	Space       string `yaml:"space,omitempty"`
	AuthEnv     string `yaml:"auth_env,omitempty"`
}

type ProviderSpec struct {
	Type        string   `yaml:"type" json:"type"`
	Model       string   `yaml:"model" json:"model"`
	APIKeyEnv   string   `yaml:"api_key_env,omitempty" json:"api_key_env,omitempty"`
	Endpoint    string   `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Region      string   `yaml:"region,omitempty" json:"region,omitempty"`
	AWSProfile  string   `yaml:"aws_profile,omitempty" json:"aws_profile,omitempty"`
	AllowLocal  bool     `yaml:"allow_local,omitempty" json:"allow_local,omitempty"`
	Temperature *float64 `yaml:"temperature,omitempty" json:"temperature,omitempty"`
	Seed        *int     `yaml:"seed,omitempty" json:"seed,omitempty"`
	TopP        *float64 `yaml:"top_p,omitempty" json:"top_p,omitempty"`
}

type TargetConfig struct {
	Path   string            `yaml:"path"`
	Name   string            `yaml:"name,omitempty"`
	Remote string            `yaml:"remote,omitempty"`
	Ref    string            `yaml:"ref,omitempty"`
	Kind   string            `yaml:"kind,omitempty"`
	Labels map[string]string `yaml:"labels,omitempty"`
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
	Name        string            `yaml:"name"`
	Modules     []string          `yaml:"modules"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Concurrency int               `yaml:"concurrency,omitempty"`
}

type DefaultsConfig struct {
	Timeout     time.Duration `yaml:"timeout,omitempty"`
	Force       bool          `yaml:"force,omitempty"`
	Concurrency int           `yaml:"concurrency,omitempty"`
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
	globalCfg, err := loadGlobal()
	if err != nil {
		globalCfg = &Config{}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	cfg := globalCfg
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if len(globalCfg.Providers) > 0 && len(cfg.Providers) > 0 {
		for name := range cfg.Providers {
			if _, existed := globalCfg.Providers[name]; existed {
				slog.Warn("project config overrides global provider", "provider", name, "config", path)
			}
		}
	}

	cfg.Dir = filepath.Dir(path)
	cfg.applyDefaults(cfg.Dir)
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
	for name, p := range c.Providers {
		switch p.Type {
		case "anthropic", "openai", "ollama", "bedrock":
		case "":
			return fmt.Errorf("provider %q: type is required", name)
		default:
			return fmt.Errorf("provider %q: unknown type %q (must be anthropic, openai, ollama, or bedrock)", name, p.Type)
		}
		if p.Model == "" {
			return fmt.Errorf("provider %q: model is required", name)
		}
		if p.Type == "anthropic" || p.Type == "openai" {
			if p.APIKeyEnv == "" {
				return fmt.Errorf("provider %q: api_key_env is required for %s providers", name, p.Type)
			}
		}
	}

	names := make(map[string]bool)
	for _, m := range c.Modules {
		if m.Name == "" {
			return fmt.Errorf("module name is required")
		}
		if m.IsLLM() {
			if m.Command != "" {
				return fmt.Errorf("module %q: type 'llm' modules must not have a command", m.Name)
			}
			if m.Provider == "" {
				return fmt.Errorf("module %q: provider is required for type 'llm' modules", m.Name)
			}
			if _, ok := c.Providers[m.Provider]; !ok {
				return fmt.Errorf("module %q: references unknown provider %q", m.Name, m.Provider)
			}
			if m.Prompt == nil {
				return fmt.Errorf("module %q: prompt is required for type 'llm' modules", m.Name)
			}
			if m.Prompt.System == "" && m.Prompt.SystemFile == "" {
				return fmt.Errorf("module %q: prompt must have system or system_file", m.Name)
			}
			if m.Prompt.System != "" && m.Prompt.SystemFile != "" {
				return fmt.Errorf("module %q: prompt system and system_file are mutually exclusive", m.Name)
			}
			if m.Agent != nil {
				switch m.Agent.ContextManagement {
				case "", "truncate", "summarize":
				default:
					return fmt.Errorf("module %q: agent context_management must be truncate or summarize", m.Name)
				}
			}
		} else {
			if m.Command == "" {
				return fmt.Errorf("module %q: command is required", m.Name)
			}
			if m.Prompt != nil {
				return fmt.Errorf("module %q: prompt is only valid for type 'llm' modules", m.Name)
			}
			if m.Tools != nil {
				return fmt.Errorf("module %q: tools is only valid for type 'llm' modules", m.Name)
			}
			if m.Agent != nil {
				return fmt.Errorf("module %q: agent is only valid for type 'llm' modules", m.Name)
			}
		}
		if names[m.Name] {
			return fmt.Errorf("duplicate module name: %q", m.Name)
		}
		names[m.Name] = true
	}
	for _, m := range c.Modules {
		for _, input := range m.Inputs {
			ref := core.ParseInputRef(input)
			if !names[ref.Module] {
				return fmt.Errorf("module %q: input references unknown module %q", m.Name, ref.Module)
			}
		}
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
		Labels: c.Target.Labels,
	}
}

func (c *Config) LabelPolicy() *LabelPolicy {
	return NewLabelPolicy(c.FrozenLabels)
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
			Labels: tc.Labels,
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
