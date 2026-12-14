package executor

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRun_SingleTask(t *testing.T) {
	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) { return "hello", nil }},
	}
	results := Run(context.Background(), tasks, Config{})
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Value != "hello" {
		t.Errorf("expected 'hello', got %v", results[0].Value)
	}
	if results[0].Err != nil {
		t.Errorf("unexpected error: %v", results[0].Err)
	}
}

func TestRun_NoDeps_AllExecute(t *testing.T) {
	var count atomic.Int32
	tasks := make([]Task, 10)
	for i := range tasks {
		tasks[i] = Task{
			ID: fmt.Sprintf("t%d", i),
			Fn: func(ctx context.Context) (any, error) {
				count.Add(1)
				return nil, nil
			},
		}
	}
	results := Run(context.Background(), tasks, Config{Concurrency: 4})
	if int(count.Load()) != 10 {
		t.Errorf("expected 10 executions, got %d", count.Load())
	}
	if len(results) != 10 {
		t.Errorf("expected 10 results, got %d", len(results))
	}
}

func TestRun_LinearChain(t *testing.T) {
	// a -> b -> c: must execute in order
	var order []string
	var mu sync.Mutex
	record := func(id string) func(ctx context.Context) (any, error) {
		return func(ctx context.Context) (any, error) {
			mu.Lock()
			order = append(order, id)
			mu.Unlock()
			return id, nil
		}
	}

	tasks := []Task{
		{ID: "a", Fn: record("a")},
		{ID: "b", Deps: []string{"a"}, Fn: record("b")},
		{ID: "c", Deps: []string{"b"}, Fn: record("c")},
	}
	results := Run(context.Background(), tasks, Config{Concurrency: 4})

	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	// Order must be a, b, c regardless of concurrency.
	if len(order) != 3 || order[0] != "a" || order[1] != "b" || order[2] != "c" {
		t.Errorf("expected [a b c], got %v", order)
	}
}

func TestRun_DiamondDeps(t *testing.T) {
	//     a
	//    / \
	//   b   c
	//    \ /
	//     d
	var order []string
	var mu sync.Mutex
	record := func(id string) func(ctx context.Context) (any, error) {
		return func(ctx context.Context) (any, error) {
			mu.Lock()
			order = append(order, id)
			mu.Unlock()
			return id, nil
		}
	}

	tasks := []Task{
		{ID: "a", Fn: record("a")},
		{ID: "b", Deps: []string{"a"}, Fn: record("b")},
		{ID: "c", Deps: []string{"a"}, Fn: record("c")},
		{ID: "d", Deps: []string{"b", "c"}, Fn: record("d")},
	}
	results := Run(context.Background(), tasks, Config{Concurrency: 4})

	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}
	// a must be first, d must be last. b and c can be either order.
	if order[0] != "a" {
		t.Errorf("expected a first, got %s", order[0])
	}
	if order[3] != "d" {
		t.Errorf("expected d last, got %s", order[3])
	}
}

func TestRun_ConcurrencyActuallyParallel(t *testing.T) {
	// 4 tasks, each sleeps 50ms. With concurrency=4 they should all
	// overlap and finish in ~50ms, not ~200ms.
	start := time.Now()
	tasks := make([]Task, 4)
	for i := range tasks {
		tasks[i] = Task{
			ID: fmt.Sprintf("t%d", i),
			Fn: func(ctx context.Context) (any, error) {
				time.Sleep(50 * time.Millisecond)
				return nil, nil
			},
		}
	}
	Run(context.Background(), tasks, Config{Concurrency: 4})
	elapsed := time.Since(start)
	if elapsed > 150*time.Millisecond {
		t.Errorf("expected ~50ms with concurrency=4, took %v", elapsed)
	}
}

func TestRun_ConcurrencyLimitsParallelism(t *testing.T) {
	// Track max concurrent tasks.
	var running, peak atomic.Int32
	tasks := make([]Task, 8)
	for i := range tasks {
		tasks[i] = Task{
			ID: fmt.Sprintf("t%d", i),
			Fn: func(ctx context.Context) (any, error) {
				cur := running.Add(1)
				for {
					old := peak.Load()
					if cur <= old || peak.CompareAndSwap(old, cur) {
						break
					}
				}
				time.Sleep(30 * time.Millisecond)
				running.Add(-1)
				return nil, nil
			},
		}
	}
	Run(context.Background(), tasks, Config{Concurrency: 2})
	if peak.Load() > 2 {
		t.Errorf("peak concurrency was %d, expected <=2", peak.Load())
	}
}

func TestRun_DependencyFailure_SkipsDependent(t *testing.T) {
	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) {
			return nil, fmt.Errorf("boom")
		}},
		{ID: "b", Deps: []string{"a"}, Fn: func(ctx context.Context) (any, error) {
			t.Error("b should not execute")
			return nil, nil
		}},
	}
	results := Run(context.Background(), tasks, Config{})

	resultMap := make(map[string]Result)
	for _, r := range results {
		resultMap[r.ID] = r
	}
	if resultMap["a"].Err == nil {
		t.Error("a should have errored")
	}
	if resultMap["b"].Err == nil {
		t.Error("b should have been skipped with error")
	}
}

func TestRun_DependencyFailure_IndependentStillRuns(t *testing.T) {
	// a fails, b depends on a (skipped), c is independent (runs)
	var cRan bool
	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) {
			return nil, fmt.Errorf("boom")
		}},
		{ID: "b", Deps: []string{"a"}, Fn: func(ctx context.Context) (any, error) {
			t.Error("b should not run")
			return nil, nil
		}},
		{ID: "c", Fn: func(ctx context.Context) (any, error) {
			cRan = true
			return "ok", nil
		}},
	}
	results := Run(context.Background(), tasks, Config{Concurrency: 2})

	if !cRan {
		t.Error("c should have run despite a failing")
	}
	resultMap := make(map[string]Result)
	for _, r := range results {
		resultMap[r.ID] = r
	}
	if resultMap["c"].Err != nil {
		t.Errorf("c should have succeeded: %v", resultMap["c"].Err)
	}
}

func TestRun_Gate_SkipsTask(t *testing.T) {
	gate := func(ctx context.Context, id string) (bool, string) {
		if id == "b" {
			return false, "budget exceeded"
		}
		return true, ""
	}

	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) { return "a", nil }},
		{ID: "b", Fn: func(ctx context.Context) (any, error) {
			t.Error("b should not execute")
			return "b", nil
		}},
		{ID: "c", Fn: func(ctx context.Context) (any, error) { return "c", nil }},
	}
	results := Run(context.Background(), tasks, Config{Gate: gate, Concurrency: 1})

	resultMap := make(map[string]Result)
	for _, r := range results {
		resultMap[r.ID] = r
	}
	if resultMap["a"].Err != nil {
		t.Errorf("a should succeed: %v", resultMap["a"].Err)
	}
	if resultMap["b"].Err == nil {
		t.Error("b should have been gated")
	}
	if resultMap["c"].Err != nil {
		t.Errorf("c should succeed: %v", resultMap["c"].Err)
	}
}

func TestRun_Gate_GatedTaskBlocksDependent(t *testing.T) {
	gate := func(ctx context.Context, id string) (bool, string) {
		if id == "a" {
			return false, "stopped"
		}
		return true, ""
	}

	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) { return nil, nil }},
		{ID: "b", Deps: []string{"a"}, Fn: func(ctx context.Context) (any, error) {
			t.Error("b should not run")
			return nil, nil
		}},
	}
	results := Run(context.Background(), tasks, Config{Gate: gate})

	resultMap := make(map[string]Result)
	for _, r := range results {
		resultMap[r.ID] = r
	}
	if resultMap["a"].Err == nil {
		t.Error("a should have been gated")
	}
	if resultMap["b"].Err == nil {
		t.Error("b should have been skipped (dep gated)")
	}
}

func TestRun_OnComplete_CalledPerTask(t *testing.T) {
	var completed []string
	var mu sync.Mutex
	onComplete := func(r Result) {
		mu.Lock()
		completed = append(completed, r.ID)
		mu.Unlock()
	}

	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) { return nil, nil }},
		{ID: "b", Fn: func(ctx context.Context) (any, error) { return nil, nil }},
		{ID: "c", Fn: func(ctx context.Context) (any, error) { return nil, nil }},
	}
	Run(context.Background(), tasks, Config{OnComplete: onComplete, Concurrency: 1})

	sort.Strings(completed)
	if len(completed) != 3 {
		t.Fatalf("expected 3 completions, got %d", len(completed))
	}
}

func TestRun_ContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) {
			cancel()
			return "a", nil
		}},
		{ID: "b", Deps: []string{"a"}, Fn: func(ctx context.Context) (any, error) {
			return "b", nil
		}},
		{ID: "c", Deps: []string{"a"}, Fn: func(ctx context.Context) (any, error) {
			return "c", nil
		}},
	}
	results := Run(ctx, tasks, Config{Concurrency: 1})

	// a should have succeeded; b and c may or may not run depending on timing
	resultMap := make(map[string]Result)
	for _, r := range results {
		resultMap[r.ID] = r
	}
	if resultMap["a"].Err != nil {
		t.Errorf("a should have succeeded: %v", resultMap["a"].Err)
	}
	// All tasks should have results (run or cancelled)
	if len(results) != 3 {
		t.Errorf("expected 3 results, got %d", len(results))
	}
}

func TestRun_DuplicateID(t *testing.T) {
	tasks := []Task{
		{ID: "a", Fn: func(ctx context.Context) (any, error) { return nil, nil }},
		{ID: "a", Fn: func(ctx context.Context) (any, error) { return nil, nil }},
	}
	results := Run(context.Background(), tasks, Config{})
	if len(results) == 0 || results[0].Err == nil {
		t.Error("expected error for duplicate IDs")
	}
}

func TestRun_UnknownDep(t *testing.T) {
	tasks := []Task{
		{ID: "a", Deps: []string{"nonexistent"}, Fn: func(ctx context.Context) (any, error) { return nil, nil }},
	}
	results := Run(context.Background(), tasks, Config{})
	if len(results) == 0 || results[0].Err == nil {
		t.Error("expected error for unknown dependency")
	}
}

func TestRun_CircularDep(t *testing.T) {
	tasks := []Task{
		{ID: "a", Deps: []string{"b"}, Fn: func(ctx context.Context) (any, error) { return nil, nil }},
		{ID: "b", Deps: []string{"a"}, Fn: func(ctx context.Context) (any, error) { return nil, nil }},
	}
	results := Run(context.Background(), tasks, Config{})
	if len(results) == 0 || results[0].Err == nil {
		t.Error("expected error for circular dependency")
	}
}

func TestRun_EmptyTasks(t *testing.T) {
	results := Run(context.Background(), nil, Config{})
	if len(results) != 0 {
		t.Errorf("expected 0 results for empty tasks, got %d", len(results))
	}
}

func TestRun_TaskCanAccessDependencyResult(t *testing.T) {
	// Use OnComplete to build a result map, then a dependent task
	// can look up its dependency's value via closure.
	resultMap := &sync.Map{}

	onComplete := func(r Result) {
		resultMap.Store(r.ID, r.Value)
	}

	tasks := []Task{
		{ID: "producer", Fn: func(ctx context.Context) (any, error) {
			return 42, nil
		}},
		{ID: "consumer", Deps: []string{"producer"}, Fn: func(ctx context.Context) (any, error) {
			val, _ := resultMap.Load("producer")
			return fmt.Sprintf("got %v", val), nil
		}},
	}
	results := Run(context.Background(), tasks, Config{OnComplete: onComplete})

	rMap := make(map[string]Result)
	for _, r := range results {
		rMap[r.ID] = r
	}
	if rMap["consumer"].Value != "got 42" {
		t.Errorf("consumer should have received producer's value, got %v", rMap["consumer"].Value)
	}
}

func TestRun_SequentialByDefault(t *testing.T) {
	// Config{} means concurrency=0 → sequential (1).
	var peak atomic.Int32
	var running atomic.Int32
	tasks := make([]Task, 4)
	for i := range tasks {
		tasks[i] = Task{
			ID: fmt.Sprintf("t%d", i),
			Fn: func(ctx context.Context) (any, error) {
				cur := running.Add(1)
				for {
					old := peak.Load()
					if cur <= old || peak.CompareAndSwap(old, cur) {
						break
					}
				}
				time.Sleep(10 * time.Millisecond)
				running.Add(-1)
				return nil, nil
			},
		}
	}
	Run(context.Background(), tasks, Config{})
	if peak.Load() > 1 {
		t.Errorf("default concurrency should be 1, peak was %d", peak.Load())
	}
}

func TestRun_LargeDAG(t *testing.T) {
	// 100 tasks in 10 layers of 10, each layer depends on previous layer.
	var count atomic.Int32
	var tasks []Task
	for layer := 0; layer < 10; layer++ {
		for i := 0; i < 10; i++ {
			id := fmt.Sprintf("L%d-T%d", layer, i)
			var deps []string
			if layer > 0 {
				for j := 0; j < 10; j++ {
					deps = append(deps, fmt.Sprintf("L%d-T%d", layer-1, j))
				}
			}
			tasks = append(tasks, Task{
				ID:   id,
				Deps: deps,
				Fn: func(ctx context.Context) (any, error) {
					count.Add(1)
					return nil, nil
				},
			})
		}
	}
	results := Run(context.Background(), tasks, Config{Concurrency: 8})
	if int(count.Load()) != 100 {
		t.Errorf("expected 100 executions, got %d", count.Load())
	}
	if len(results) != 100 {
		t.Errorf("expected 100 results, got %d", len(results))
	}
	for _, r := range results {
		if r.Err != nil {
			t.Errorf("task %s failed: %v", r.ID, r.Err)
		}
	}
}
