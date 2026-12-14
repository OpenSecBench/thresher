package protocol

import (
	"bufio"
	"encoding/json"
	"io"
	"log/slog"

	"github.com/opensecbench/thresher/internal/core"
)

var allowedMessages = map[ExecContext]map[MessageType]bool{
	ContextModule: {
		MsgFinding:  true,
		MsgArtifact: true,
		MsgUsage:    true,
		MsgProgress: true,
		MsgSummary:  true,
		MsgStatus:   true,
	},
	ContextChunker: {
		MsgChunk:    true,
		MsgUsage:    true,
		MsgProgress: true,
		MsgStatus:   true,
	},
	ContextHook: {
		MsgFinding:  true,
		MsgUsage:    true,
		MsgProgress: true,
		MsgStatus:   true,
	},
}

func FilteredHandler(execCtx ExecContext, inner MessageHandler) MessageHandler {
	allowed := allowedMessages[execCtx]
	return func(msg OutputMessage) error {
		if !allowed[msg.Type] {
			slog.Debug("dropped message outside capability", "type", msg.Type, "context", execCtx)
			return nil
		}
		return inner(msg)
	}
}

type MessageType string

const (
	MsgStatus   MessageType = "status"
	MsgProgress MessageType = "progress"
	MsgFinding  MessageType = "finding"
	MsgArtifact MessageType = "artifact"
	MsgSummary  MessageType = "summary"
	MsgChunk    MessageType = "chunk"
	MsgUsage    MessageType = "usage"
)

type OutputMessage struct {
	Type    MessageType `json:"type"`
	Message string      `json:"message,omitempty"`

	// progress
	Current int `json:"current,omitempty"`
	Total   int `json:"total,omitempty"`

	// finding
	Finding *core.Finding `json:"finding,omitempty"`

	// artifact
	Artifact *ArtifactOutput `json:"artifact,omitempty"`

	// summary
	TotalFindings int            `json:"total_findings,omitempty"`
	BySeverity    map[string]int `json:"by_severity,omitempty"`

	// chunk (from chunker)
	Chunk *core.Chunk `json:"chunk,omitempty"`

	// usage (token/cost reporting from LLM-based modules)
	Usage *UsageOutput `json:"usage,omitempty"`
}

type UsageOutput struct {
	InputTokens  int64   `json:"input_tokens,omitempty"`
	OutputTokens int64   `json:"output_tokens,omitempty"`
	TotalTokens  int64   `json:"total_tokens,omitempty"`
	Cost         float64 `json:"cost,omitempty"`
	Model        string  `json:"model,omitempty"`
}

type ArtifactOutput struct {
	Kind    string            `json:"kind"`
	Labels  map[string]string `json:"labels,omitempty"`
	Inline  bool              `json:"inline"`
	Content string            `json:"content,omitempty"`
	Path    string            `json:"path,omitempty"`
}

type MessageHandler func(msg OutputMessage) error

func ParseNDJSON(r io.Reader, handler MessageHandler) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	var parseErrors int
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var msg OutputMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			parseErrors++
			continue
		}

		if err := handler(msg); err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	if parseErrors > 0 {
		slog.Warn("skipped malformed NDJSON output lines", "count", parseErrors)
	}
	return nil
}
