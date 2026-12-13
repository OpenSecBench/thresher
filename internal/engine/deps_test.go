package engine

import (
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func TestTopoSortNoDeps(t *testing.T) {
	modules := []core.ModuleSpec{
		{Name: "a", Command: "a"},
		{Name: "b", Command: "b"},
		{Name: "c", Command: "c"},
	}
	sorted, err := topoSort(modules)
	if err != nil {
		t.Fatal(err)
	}
	if len(sorted) != 3 {
		t.Fatalf("expected 3, got %d", len(sorted))
	}
}

func TestTopoSortWithDeps(t *testing.T) {
	modules := []core.ModuleSpec{
		{Name: "license-check", Command: "lc", Inputs: []string{"sbom-gen"}},
		{Name: "sbom-gen", Command: "sbom"},
		{Name: "scan", Command: "scan"},
	}
	sorted, err := topoSort(modules)
	if err != nil {
		t.Fatal(err)
	}

	idx := make(map[string]int)
	for i, m := range sorted {
		idx[m.Name] = i
	}

	if idx["sbom-gen"] >= idx["license-check"] {
		t.Errorf("sbom-gen should come before license-check, got sbom-gen=%d license-check=%d", idx["sbom-gen"], idx["license-check"])
	}
}

func TestTopoSortCircular(t *testing.T) {
	modules := []core.ModuleSpec{
		{Name: "a", Command: "a", Inputs: []string{"b"}},
		{Name: "b", Command: "b", Inputs: []string{"a"}},
	}
	_, err := topoSort(modules)
	if err == nil {
		t.Fatal("expected error for circular dependency")
	}
}

func TestTopoSortUnknownDep(t *testing.T) {
	modules := []core.ModuleSpec{
		{Name: "a", Command: "a", Inputs: []string{"nonexistent"}},
	}
	_, err := topoSort(modules)
	if err == nil {
		t.Fatal("expected error for unknown dependency")
	}
}
