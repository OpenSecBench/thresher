package executor

import (
	"fmt"
	"sync/atomic"
)

type node struct {
	task       Task
	dependents []*node   // nodes that depend on this one
	remaining  atomic.Int32 // unfinished dependencies
}

type graph struct {
	nodes map[string]*node
}

func buildGraph(tasks []Task) (*graph, error) {
	g := &graph{nodes: make(map[string]*node, len(tasks))}

	for i := range tasks {
		if _, exists := g.nodes[tasks[i].ID]; exists {
			return nil, fmt.Errorf("duplicate task ID: %q", tasks[i].ID)
		}
		g.nodes[tasks[i].ID] = &node{task: tasks[i]}
	}

	for _, t := range tasks {
		n := g.nodes[t.ID]
		for _, depID := range t.Deps {
			dep, ok := g.nodes[depID]
			if !ok {
				return nil, fmt.Errorf("task %q depends on unknown task %q", t.ID, depID)
			}
			dep.dependents = append(dep.dependents, n)
		}
		n.remaining.Store(int32(len(t.Deps)))
	}

	if err := detectCycle(g); err != nil {
		return nil, err
	}

	return g, nil
}

func detectCycle(g *graph) error {
	const (
		white = iota
		gray
		black
	)
	color := make(map[string]int, len(g.nodes))

	var visit func(id string) error
	visit = func(id string) error {
		color[id] = gray
		n := g.nodes[id]
		for _, dep := range n.dependents {
			switch color[dep.task.ID] {
			case gray:
				return fmt.Errorf("circular dependency: %q -> %q", id, dep.task.ID)
			case white:
				if err := visit(dep.task.ID); err != nil {
					return err
				}
			}
		}
		color[id] = black
		return nil
	}

	for id := range g.nodes {
		if color[id] == white {
			if err := visit(id); err != nil {
				return err
			}
		}
	}
	return nil
}
