package executor

import (
	"context"
	"fmt"
	"sync"
)

// Task is a unit of work submitted to the executor.
type Task struct {
	ID   string
	Deps []string // IDs of tasks that must complete before this one starts.
	Fn   func(ctx context.Context) (any, error)
}

// Result is the outcome of a single task.
type Result struct {
	ID    string
	Value any
	Err   error
}

// GateFunc is called before each task executes. If it returns false, the task
// is skipped with the given reason. Use this for budget enforcement, rate
// limiting, or any external condition check.
type GateFunc func(ctx context.Context, taskID string) (proceed bool, reason string)

// OnCompleteFunc is called after each task finishes, before dependents are
// unblocked. The executor holds no locks when calling it, so it may inspect
// or mutate shared state (e.g. accumulate token usage).
type OnCompleteFunc func(result Result)

// Config controls executor behavior.
type Config struct {
	Concurrency int            // Max concurrent tasks. 0 or 1 means sequential.
	Gate        GateFunc       // Optional pre-task gate. Nil means always proceed.
	OnComplete  OnCompleteFunc // Optional post-task callback. Nil means no-op.
}

// Run executes tasks respecting dependency order and concurrency limits.
// Tasks with no unmet dependencies are eligible to run immediately.
// Returns results in completion order. If a task's dependency fails, the
// dependent task is skipped with an error.
//
// Context cancellation stops scheduling new tasks; already-running tasks
// see the cancelled context via their Fn argument.
func Run(ctx context.Context, tasks []Task, cfg Config) []Result {
	if len(tasks) == 0 {
		return nil
	}

	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 1
	}

	g, err := buildGraph(tasks)
	if err != nil {
		return []Result{{Err: err}}
	}

	var (
		mu       sync.Mutex
		results  []Result
		resultOf = make(map[string]*Result, len(tasks))
	)

	appendResult := func(r Result) {
		mu.Lock()
		results = append(results, r)
		resultOf[r.ID] = &results[len(results)-1]
		mu.Unlock()
		if cfg.OnComplete != nil {
			cfg.OnComplete(r)
		}
	}

	sem := make(chan struct{}, concurrency)
	completed := make(chan nodeResult, len(tasks))

	dispatch := func(n *node) {
		sem <- struct{}{} // acquire slot (blocks if at capacity)
		go func() {
			defer func() { <-sem }()
			r := executeTask(ctx, n, cfg.Gate, resultOf, &mu)
			completed <- nodeResult{node: n, result: r}
		}()
	}

	// Seed root tasks.
	for _, n := range g.nodes {
		if n.remaining.Load() == 0 {
			dispatch(n)
		}
	}

	// Main loop: collect results and dispatch newly-ready dependents.
	remaining := len(tasks)
	for remaining > 0 {
		select {
		case nr := <-completed:
			appendResult(nr.result)
			remaining--

			for _, dep := range nr.node.dependents {
				if dep.remaining.Add(-1) == 0 {
					dispatch(dep)
				}
			}

		case <-ctx.Done():
			// Drain any in-flight completions.
			draining := true
			for draining {
				select {
				case nr := <-completed:
					appendResult(nr.result)
					remaining--
				default:
					draining = false
				}
			}
			// Mark everything unfinished as cancelled.
			mu.Lock()
			for _, t := range tasks {
				if _, ok := resultOf[t.ID]; !ok {
					results = append(results, Result{
						ID:  t.ID,
						Err: fmt.Errorf("cancelled: %w", ctx.Err()),
					})
				}
			}
			mu.Unlock()
			return results
		}
	}

	return results
}

type nodeResult struct {
	node   *node
	result Result
}

func executeTask(ctx context.Context, n *node, gate GateFunc, resultOf map[string]*Result, mu *sync.Mutex) Result {
	mu.Lock()
	for _, depID := range n.task.Deps {
		if r, ok := resultOf[depID]; ok && r.Err != nil {
			mu.Unlock()
			return Result{
				ID:  n.task.ID,
				Err: fmt.Errorf("dependency %q failed: %w", depID, r.Err),
			}
		}
	}
	mu.Unlock()

	if gate != nil {
		proceed, reason := gate(ctx, n.task.ID)
		if !proceed {
			return Result{
				ID:  n.task.ID,
				Err: fmt.Errorf("gated: %s", reason),
			}
		}
	}

	if ctx.Err() != nil {
		return Result{
			ID:  n.task.ID,
			Err: fmt.Errorf("cancelled: %w", ctx.Err()),
		}
	}

	val, err := n.task.Fn(ctx)
	return Result{ID: n.task.ID, Value: val, Err: err}
}
