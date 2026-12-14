package llm

import (
	"fmt"
	"os"
	"sync"
)

type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
	configs   map[string]ProviderConfig
}

func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[string]Provider),
		configs:   make(map[string]ProviderConfig),
	}
}

type ProviderFactory func(cfg ProviderConfig, apiKey string) (Provider, error)

var factories = map[string]ProviderFactory{}

func RegisterFactory(providerType string, factory ProviderFactory) {
	factories[providerType] = factory
}

func (r *Registry) LoadConfigs(configs map[string]ProviderConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for name, cfg := range configs {
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("provider %q: %w", name, err)
		}
		r.configs[name] = cfg
	}
	return nil
}

func (r *Registry) Get(name string) (Provider, error) {
	r.mu.RLock()
	if p, ok := r.providers[name]; ok {
		r.mu.RUnlock()
		return p, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()

	if p, ok := r.providers[name]; ok {
		return p, nil
	}

	cfg, ok := r.configs[name]
	if !ok {
		return nil, fmt.Errorf("unknown provider: %q", name)
	}

	var apiKey string
	if cfg.APIKeyEnv != "" {
		apiKey = os.Getenv(cfg.APIKeyEnv)
		if apiKey == "" {
			return nil, fmt.Errorf("provider %q: environment variable %s is not set", name, cfg.APIKeyEnv)
		}
	}

	factory, ok := factories[cfg.Type]
	if !ok {
		return nil, fmt.Errorf("provider %q: no factory registered for type %q", name, cfg.Type)
	}

	p, err := factory(cfg, apiKey)
	if err != nil {
		return nil, fmt.Errorf("provider %q: %w", name, err)
	}

	r.providers[name] = p
	return p, nil
}

func (r *Registry) Register(name string, provider Provider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[name] = provider
}

func (r *Registry) Has(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.configs[name]
	return ok
}
