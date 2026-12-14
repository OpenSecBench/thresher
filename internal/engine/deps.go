package engine

import (
	"fmt"

	"github.com/opensecbench/thresher/internal/core"
)

func topoSort(modules []core.ModuleSpec) ([]core.ModuleSpec, error) {
	byName := make(map[string]*core.ModuleSpec)
	for i := range modules {
		byName[modules[i].Name] = &modules[i]
	}

	visited := make(map[string]bool)
	inStack := make(map[string]bool)
	var order []string

	var visit func(name string) error
	visit = func(name string) error {
		if inStack[name] {
			return fmt.Errorf("circular dependency involving %q", name)
		}
		if visited[name] {
			return nil
		}
		inStack[name] = true

		spec := byName[name]
		if spec == nil {
			return fmt.Errorf("unknown module %q referenced as dependency", name)
		}

		for _, dep := range spec.Inputs {
			ref := core.ParseInputRef(dep)
			if ref.Qualifier != core.QualifierNone {
				continue
			}
			if err := visit(ref.Module); err != nil {
				return err
			}
		}

		inStack[name] = false
		visited[name] = true
		order = append(order, name)
		return nil
	}

	for _, m := range modules {
		if err := visit(m.Name); err != nil {
			return nil, err
		}
	}

	sorted := make([]core.ModuleSpec, 0, len(order))
	for _, name := range order {
		sorted = append(sorted, *byName[name])
	}
	return sorted, nil
}
