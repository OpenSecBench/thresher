package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
	llmtools "github.com/opensecbench/thresher/internal/llm/tools"
)

const llmChunkerSystem = `You are a code architecture analyst. Your job is to analyze a codebase and group files into logical subsystems for security review.

## Goal

Identify the distinct subsystems in this codebase and group source files by subsystem. Each subsystem should be a coherent unit that a security reviewer can analyze with full context — meaning both sides of a trust boundary stay together, related files across directories are grouped, and the reviewer sees enough to trace data flow through the subsystem.

## How to Analyze

1. Start by exploring the top-level directory structure
2. Read key files (entry points, config, go.mod/package.json/requirements.txt) to understand the architecture
3. Search for import patterns to understand coupling between directories
4. Identify logical boundaries: web handlers, auth/middleware, data layer, CLI, parsers, networking, tooling/deploy

## Subdivision Guidelines

- Group by logical function, not directory structure — files in different directories serving the same subsystem belong together
- Keep both sides of a trust boundary in the same group (e.g., auth middleware + the handlers it protects)
- Split directories that span multiple subsystems (e.g., a handlers/ dir with both public API and admin endpoints)
- Deploy scripts, CI config, test fixtures, and build tooling are their own subsystem ("tooling")
- For small codebases (< ~30 files, < 4 functional areas), return a single chunk

## When Done

Call the report_subsystems tool with your analysis.`

const llmChunkerSimpleSystem = `You are a code architecture analyst. Given a list of source files (paths and brief headers), identify the distinct subsystems and group files by subsystem for security review.

## Guidelines

- Group by logical function, not directory structure
- Keep both sides of a trust boundary together
- Deploy/CI/test files are their own group ("tooling")
- For small codebases, return a single chunk with all files

## Output

Return ONLY a JSON array. No markdown fencing, no explanation. Each element:
{"name": "kebab-case-id", "description": "one sentence", "files": ["path/to/file.go"], "labels": {"subsystem": "name", "exposure": "external|internal", "vuln_classes": "injection,xss"}}`

var reportSubsystemsSchema = json.RawMessage(`{
	"type": "object",
	"properties": {
		"subsystems": {
			"type": "array",
			"items": {
				"type": "object",
				"properties": {
					"name": {"type": "string", "description": "Short kebab-case identifier (e.g., web-handlers, auth-middleware)"},
					"description": {"type": "string", "description": "One sentence describing what this subsystem does"},
					"files": {"type": "array", "items": {"type": "string"}, "description": "Relative file paths belonging to this subsystem"},
					"labels": {
						"type": "object",
						"properties": {
							"exposure": {"type": "string", "enum": ["external", "internal"], "description": "Whether this subsystem handles user/network input"},
							"vuln_classes": {"type": "string", "description": "Comma-separated relevant vulnerability classes"}
						}
					}
				},
				"required": ["name", "description", "files"]
			}
		}
	},
	"required": ["subsystems"]
}`)

type chunkerCache struct {
	Subsystems []llmSubsystem `json:"subsystems"`
}

func (c *Chunker) chunkerCachePath(target string) string {
	if c.StorePath == "" {
		return ""
	}
	return filepath.Join(c.StorePath, ".chunker", target+".json")
}

func (c *Chunker) loadChunkerCache(target string) (*chunkerCache, error) {
	path := c.chunkerCachePath(target)
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cache chunkerCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return nil, nil
	}
	return &cache, nil
}

func (c *Chunker) saveChunkerCache(target string, cache *chunkerCache) error {
	path := c.chunkerCachePath(target)
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// reconcileSubsystems takes a cached subsystem mapping and the current file list,
// and either returns an updated mapping or signals that a full re-chunk is needed.
//
// New files are assigned to the subsystem that owns the most files in the same
// directory (or nearest parent directory). Deleted files are removed. A full
// re-chunk is triggered when new files can't be placed confidently — e.g. a new
// top-level directory appears with multiple files that don't match any subsystem.
func reconcileSubsystems(cached []llmSubsystem, currentFiles []string) ([]llmSubsystem, bool) {
	// Build lookup: file → subsystem index
	fileToSub := make(map[string]int)
	for i, sub := range cached {
		for _, f := range sub.Files {
			fileToSub[f] = i
		}
	}

	currentSet := make(map[string]bool, len(currentFiles))
	for _, f := range currentFiles {
		currentSet[f] = true
	}

	// Find new and deleted files
	var newFiles []string
	for _, f := range currentFiles {
		if _, ok := fileToSub[f]; !ok {
			newFiles = append(newFiles, f)
		}
	}

	deletedCount := 0
	for f := range fileToSub {
		if !currentSet[f] {
			deletedCount++
		}
	}

	// If no changes at all, return as-is
	if len(newFiles) == 0 && deletedCount == 0 {
		return cached, false
	}

	// Build directory→subsystem affinity from existing mapping
	// For each directory, count how many files each subsystem owns in it
	dirAffinity := make(map[string]map[int]int) // dir → subsystem_idx → count
	for f, subIdx := range fileToSub {
		if !currentSet[f] {
			continue // skip deleted
		}
		dir := filepath.Dir(f)
		if dirAffinity[dir] == nil {
			dirAffinity[dir] = make(map[int]int)
		}
		dirAffinity[dir][subIdx]++
	}

	// Try to place each new file by directory proximity
	newFileAssignments := make(map[int][]string) // subsystem_idx → new files
	var unplaceable []string

	for _, f := range newFiles {
		subIdx := findSubsystemByProximity(f, dirAffinity)
		if subIdx >= 0 {
			newFileAssignments[subIdx] = append(newFileAssignments[subIdx], f)
		} else {
			unplaceable = append(unplaceable, f)
		}
	}

	// Decide if we need a full re-chunk
	// Trigger: unplaceable files form a new top-level directory with 5+ files,
	// or unplaceable count exceeds 20% of the codebase
	if shouldRechunk(unplaceable, currentFiles) {
		return nil, true
	}

	// Build updated subsystems
	updated := make([]llmSubsystem, len(cached))
	for i, sub := range cached {
		var kept []string
		for _, f := range sub.Files {
			if currentSet[f] {
				kept = append(kept, f)
			}
		}
		kept = append(kept, newFileAssignments[i]...)
		updated[i] = llmSubsystem{
			Name:        sub.Name,
			Description: sub.Description,
			Files:       kept,
			Labels:      sub.Labels,
		}
	}

	// Any unplaceable files go to "other"
	if len(unplaceable) > 0 {
		otherIdx := -1
		for i, sub := range updated {
			if sub.Name == "other" {
				otherIdx = i
				break
			}
		}
		if otherIdx >= 0 {
			updated[otherIdx].Files = append(updated[otherIdx].Files, unplaceable...)
		} else {
			updated = append(updated, llmSubsystem{
				Name:        "other",
				Description: "Files not assigned to a specific subsystem",
				Files:       unplaceable,
				Labels:      map[string]string{"subsystem": "other"},
			})
		}
	}

	slog.Info("reconciled subsystem mapping",
		"new_files", len(newFiles),
		"deleted_files", deletedCount,
		"placed", len(newFiles)-len(unplaceable),
		"unplaceable", len(unplaceable),
	)

	return updated, false
}

// findSubsystemByProximity walks up the directory tree to find the best subsystem
// for a file based on what other files in nearby directories are assigned to.
func findSubsystemByProximity(file string, dirAffinity map[string]map[int]int) int {
	dir := filepath.Dir(file)
	for dir != "." && dir != "" {
		if counts, ok := dirAffinity[dir]; ok {
			bestIdx, bestCount := -1, 0
			for idx, count := range counts {
				if count > bestCount {
					bestIdx = idx
					bestCount = count
				}
			}
			if bestIdx >= 0 {
				return bestIdx
			}
		}
		dir = filepath.Dir(dir)
	}
	return -1
}

// ensureComplete adds an "other" subsystem for files the LLM didn't assign,
// so the cached mapping always covers every file in the tree.
func ensureComplete(subsystems []llmSubsystem, allFiles []string) []llmSubsystem {
	assigned := make(map[string]bool)
	for _, sub := range subsystems {
		for _, f := range sub.Files {
			assigned[filepath.Clean(f)] = true
		}
	}

	var unassigned []string
	for _, f := range allFiles {
		if !assigned[f] {
			unassigned = append(unassigned, f)
		}
	}

	if len(unassigned) == 0 {
		return subsystems
	}

	// Check if an "other" subsystem already exists
	for i, sub := range subsystems {
		if sub.Name == "other" {
			subsystems[i].Files = append(subsystems[i].Files, unassigned...)
			return subsystems
		}
	}

	return append(subsystems, llmSubsystem{
		Name:        "other",
		Description: "Files not assigned to a specific subsystem",
		Files:       unassigned,
		Labels:      map[string]string{"subsystem": "other"},
	})
}

func shouldRechunk(unplaceable, allFiles []string) bool {
	if len(unplaceable) == 0 {
		return false
	}

	// Need both a meaningful absolute count and a significant ratio.
	// A handful of files in a new utility dir isn't a structural change.
	if len(unplaceable) >= 10 && float64(len(unplaceable))/float64(len(allFiles)) > 0.20 {
		return true
	}

	// A new top-level directory with many files suggests a new subsystem
	topDirCounts := make(map[string]int)
	for _, f := range unplaceable {
		parts := strings.SplitN(f, string(filepath.Separator), 2)
		topDirCounts[parts[0]]++
	}
	for _, count := range topDirCounts {
		if count >= 10 {
			return true
		}
	}

	return false
}

func (c *Chunker) chunkLLM(ctx context.Context, target core.Target) ([]core.Chunk, error) {
	if c.LLMRegistry == nil {
		return nil, fmt.Errorf("llm chunker requires a configured provider (set chunking.config.provider)")
	}

	providerName, _ := c.Spec.Config["provider"].(string)
	if providerName == "" {
		return nil, fmt.Errorf("chunking.config.provider is required for strategy 'llm'")
	}

	provider, err := c.LLMRegistry.Get(providerName)
	if err != nil {
		return nil, fmt.Errorf("get chunker provider %q: %w", providerName, err)
	}

	maxChunks := 8
	if mc, ok := c.Spec.Config["max_chunks"].(int); ok && mc > 0 {
		maxChunks = mc
	}

	files, err := collectFiles(target.Path)
	if err != nil {
		return nil, fmt.Errorf("collect files: %w", err)
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no files found in target %s", target.Path)
	}

	// For small codebases, skip LLM
	if len(files) < 15 {
		hash, byteSize, err := hashFilesAbs(target.Path, files)
		if err != nil {
			return nil, err
		}
		return []core.Chunk{{
			Name:     target.Name,
			Files:    files,
			Hash:     hash,
			ByteSize: byteSize,
		}}, nil
	}

	// Check cache — reconcile if possible, re-chunk only on structural changes
	cached, _ := c.loadChunkerCache(target.Name)
	if cached != nil && len(cached.Subsystems) > 0 {
		reconciled, needsRechunk := reconcileSubsystems(cached.Subsystems, files)
		if !needsRechunk {
			slog.Info("llm chunker using cached subsystem mapping",
				"target", target.Name,
				"subsystems", len(reconciled),
			)
			if saveErr := c.saveChunkerCache(target.Name, &chunkerCache{
				Subsystems: reconciled,
			}); saveErr != nil {
				slog.Warn("failed to update chunker cache", "error", saveErr)
			}
			return buildChunksFromSubsystems(target.Path, files, reconciled)
		}
		slog.Info("llm chunker cache invalidated, re-chunking",
			"target", target.Name,
		)
	}

	mode, _ := c.Spec.Config["mode"].(string)
	if mode == "" {
		mode = "agent"
	}

	var subsystems []llmSubsystem
	switch mode {
	case "agent":
		subsystems, err = c.chunkLLMAgent(ctx, target, provider, files, maxChunks)
	case "simple":
		subsystems, err = c.chunkLLMSimple(ctx, target, provider, files, maxChunks)
	default:
		return nil, fmt.Errorf("unknown llm chunker mode: %s (use 'agent' or 'simple')", mode)
	}
	if err != nil {
		return nil, err
	}

	// Ensure every file is accounted for before caching
	complete := ensureComplete(subsystems, files)

	if saveErr := c.saveChunkerCache(target.Name, &chunkerCache{
		Subsystems: complete,
	}); saveErr != nil {
		slog.Warn("failed to cache chunker mapping", "error", saveErr)
	}

	return buildChunksFromSubsystems(target.Path, files, complete)
}

// chunkLLMAgent uses an agent loop with tools to explore the codebase.
func (c *Chunker) chunkLLMAgent(ctx context.Context, target core.Target, provider llm.Provider, allFiles []string, maxChunks int) ([]llmSubsystem, error) {
	tctx := llmtools.ToolContext{TargetPath: target.Path}
	builtinNames := []string{"read_file", "search", "list_files"}
	var toolSet []llmtools.Tool
	for _, name := range builtinNames {
		t, err := llmtools.NewBuiltin(name, tctx)
		if err != nil {
			return nil, fmt.Errorf("init chunker tool %s: %w", name, err)
		}
		toolSet = append(toolSet, t)
	}

	toolDefs := make([]llm.ToolDef, 0, len(toolSet)+1)
	toolMap := make(map[string]llmtools.Tool, len(toolSet))
	for _, t := range toolSet {
		def := t.Definition()
		toolDefs = append(toolDefs, def)
		toolMap[def.Name] = t
	}

	// Add the report_subsystems tool
	toolDefs = append(toolDefs, llm.ToolDef{
		Name:        "report_subsystems",
		Description: fmt.Sprintf("Report your subsystem groupings. Return at most %d subsystems. Every source file must appear in exactly one subsystem.", maxChunks),
		InputSchema: reportSubsystemsSchema,
	})

	system := llmChunkerSystem + fmt.Sprintf("\n\nReturn at most %d subsystems. Target: %s", maxChunks, target.Name)

	// Seed the agent with the full file tree so it doesn't waste turns listing dirs
	fileTree := buildFileTree(target.Path, allFiles)
	messages := []llm.Message{
		llm.NewTextMessage(llm.RoleUser, fmt.Sprintf("Analyze this codebase and group the files into logical subsystems for security review. The target is '%s'.\n\nHere is the full file tree with brief headers:\n\n%s\n\nUse the tools to read key files if you need more context (entry points, go.mod, imports), then call report_subsystems with your groupings.", target.Name, fileTree)),
	}

	maxTurns := 15
	var totalUsage core.Usage

	for turn := 0; turn < maxTurns; turn++ {
		resp, err := provider.Chat(ctx, &llm.ChatRequest{
			System:    system,
			Messages:  messages,
			MaxTokens: 4096,
			Tools:     toolDefs,
		})
		if err != nil {
			return nil, fmt.Errorf("llm chunker turn %d: %w", turn, err)
		}

		totalUsage.InputTokens += resp.Usage.InputTokens
		totalUsage.OutputTokens += resp.Usage.OutputTokens
		totalUsage.TotalTokens += resp.Usage.InputTokens + resp.Usage.OutputTokens

		// Collect tool calls
		var toolCalls []llm.ToolCall
		for _, block := range resp.Content {
			if block.Type == llm.ContentToolUse {
				toolCalls = append(toolCalls, llm.ToolCall{
					ID:    block.ToolCallID,
					Name:  block.ToolName,
					Input: block.Input,
				})
			}
		}

		if len(toolCalls) == 0 {
			// No tool calls and no report — the LLM just gave text
			if resp.StopReason == llm.StopEndTurn {
				break
			}
			break
		}

		messages = append(messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Content})

		var toolResults []llm.ToolResult
		for _, tc := range toolCalls {
			if tc.Name == "report_subsystems" {
				c.LastUsage = totalUsage
				c.LastUsage.Model = providerName(provider)

				slog.Info("llm chunker produced subsystems",
					"target", target.Name,
					"turn", turn,
					"tokens_in", totalUsage.InputTokens,
					"tokens_out", totalUsage.OutputTokens,
				)

				var report llmSubsystemReport
				if err := json.Unmarshal(tc.Input, &report); err != nil {
					return nil, fmt.Errorf("invalid report_subsystems input: %w", err)
				}
				return report.Subsystems, nil
			}

			// Execute built-in tool
			tool, ok := toolMap[tc.Name]
			if !ok {
				toolResults = append(toolResults, llm.ToolResult{
					ToolCallID: tc.ID,
					Content:    fmt.Sprintf("Unknown tool: %s", tc.Name),
					IsError:    true,
				})
				continue
			}

			slog.Debug("chunker executing tool", "tool", tc.Name, "turn", turn)
			output, execErr := tool.Execute(ctx, tc.Input)
			if execErr != nil {
				toolResults = append(toolResults, llm.ToolResult{
					ToolCallID: tc.ID,
					Content:    fmt.Sprintf("Error: %s", execErr.Error()),
					IsError:    true,
				})
			} else {
				toolResults = append(toolResults, llm.ToolResult{
					ToolCallID: tc.ID,
					Content:    output,
				})
			}
		}

		messages = append(messages, llm.NewToolResultMessage(toolResults))
	}

	c.LastUsage = totalUsage
	c.LastUsage.Model = providerName(provider)

	return nil, fmt.Errorf("llm chunker did not produce subsystem groupings within %d turns", maxTurns)
}

// chunkLLMSimple sends the file tree in one shot.
func (c *Chunker) chunkLLMSimple(ctx context.Context, target core.Target, provider llm.Provider, allFiles []string, maxChunks int) ([]llmSubsystem, error) {
	fileTree := buildFileTree(target.Path, allFiles)

	system := llmChunkerSimpleSystem + fmt.Sprintf("\n\nReturn at most %d subsystems.", maxChunks)

	userMsg := fmt.Sprintf("Analyze this codebase and group the files into logical subsystems for security review.\n\nTarget: %s\n\n## File Tree\n\n%s\n\nReturn ONLY a JSON array of subsystems.",
		target.Name, fileTree)

	resp, err := provider.Chat(ctx, &llm.ChatRequest{
		System:    system,
		Messages:  []llm.Message{llm.NewTextMessage(llm.RoleUser, userMsg)},
		MaxTokens: 4096,
	})
	if err != nil {
		return nil, fmt.Errorf("llm chunker call: %w", err)
	}

	c.LastUsage = core.Usage{
		InputTokens:  resp.Usage.InputTokens,
		OutputTokens: resp.Usage.OutputTokens,
		TotalTokens:  resp.Usage.InputTokens + resp.Usage.OutputTokens,
		Model:        providerName(provider),
	}

	text := extractText(resp)

	slog.Info("llm chunker produced subsystems",
		"target", target.Name,
		"tokens_in", resp.Usage.InputTokens,
		"tokens_out", resp.Usage.OutputTokens,
	)

	return parseLLMSubsystems(text)
}

func providerName(p llm.Provider) string {
	return p.Name()
}

func buildFileTree(root string, files []string) string {
	var sb strings.Builder
	for _, f := range files {
		abs := filepath.Join(root, f)
		header := readFileHeader(abs)
		if header != "" {
			sb.WriteString(fmt.Sprintf("- %s\n  %s\n", f, header))
		} else {
			sb.WriteString(fmt.Sprintf("- %s\n", f))
		}
	}
	return sb.String()
}

func readFileHeader(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}

	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go", ".py", ".js", ".ts", ".java", ".rs", ".rb", ".php", ".c", ".cpp", ".h", ".cs":
	default:
		return ""
	}

	lines := strings.SplitN(string(data), "\n", 20)
	var meaningful []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#!") {
			continue
		}
		meaningful = append(meaningful, trimmed)
		if len(meaningful) >= 3 {
			break
		}
	}

	if len(meaningful) == 0 {
		return ""
	}

	result := strings.Join(meaningful, " | ")
	if len(result) > 200 {
		result = result[:200] + "..."
	}
	return result
}

type llmSubsystem struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Files       []string          `json:"files"`
	Labels      map[string]string `json:"labels"`
}

type llmSubsystemReport struct {
	Subsystems []llmSubsystem `json:"subsystems"`
}

func parseLLMSubsystems(text string) ([]llmSubsystem, error) {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "```") {
		lines := strings.Split(text, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
		}
		for len(lines) > 0 && strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "```") {
			lines = lines[:len(lines)-1]
		}
		text = strings.Join(lines, "\n")
	}

	var subsystems []llmSubsystem
	if err := json.Unmarshal([]byte(text), &subsystems); err != nil {
		return nil, fmt.Errorf("invalid JSON from LLM: %w\nResponse: %s", err, truncateStr(text, 500))
	}

	return subsystems, nil
}

func buildChunksFromSubsystems(root string, allFiles []string, subsystems []llmSubsystem) ([]core.Chunk, error) {
	if len(subsystems) == 0 {
		return nil, fmt.Errorf("LLM returned empty subsystems array")
	}

	assigned := make(map[string]bool)
	fileSet := make(map[string]bool, len(allFiles))
	for _, f := range allFiles {
		fileSet[f] = true
	}

	var chunks []core.Chunk
	for _, sub := range subsystems {
		var validFiles []string
		for _, f := range sub.Files {
			f = filepath.Clean(f)
			if fileSet[f] && !assigned[f] {
				validFiles = append(validFiles, f)
				assigned[f] = true
			}
		}
		if len(validFiles) == 0 {
			continue
		}

		hash, byteSize, err := hashFilesAbs(root, validFiles)
		if err != nil {
			return nil, err
		}

		labels := sub.Labels
		if labels == nil {
			labels = make(map[string]string)
		}
		labels["subsystem"] = sub.Name
		if sub.Description != "" {
			labels["description"] = sub.Description
		}

		chunks = append(chunks, core.Chunk{
			Name:     sub.Name,
			Files:    validFiles,
			Hash:     hash,
			ByteSize: byteSize,
			Labels:   labels,
		})
	}

	var unassigned []string
	for _, f := range allFiles {
		if !assigned[f] {
			unassigned = append(unassigned, f)
		}
	}
	if len(unassigned) > 0 {
		hash, byteSize, err := hashFilesAbs(root, unassigned)
		if err != nil {
			return nil, err
		}
		chunks = append(chunks, core.Chunk{
			Name:     "other",
			Files:    unassigned,
			Hash:     hash,
			ByteSize: byteSize,
			Labels:   map[string]string{"subsystem": "other", "description": "Files not assigned to a specific subsystem"},
		})
	}

	return chunks, nil
}

func extractText(resp *llm.ChatResponse) string {
	for _, block := range resp.Content {
		if block.Type == llm.ContentText {
			return block.Text
		}
	}
	return ""
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
