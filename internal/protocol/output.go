package protocol

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/opensecbench/scanner/internal/core"
)

type MessageType string

const (
	MsgStatus   MessageType = "status"
	MsgProgress MessageType = "progress"
	MsgFinding  MessageType = "finding"
	MsgArtifact MessageType = "artifact"
	MsgSummary  MessageType = "summary"
	MsgChunk    MessageType = "chunk"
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
}

type ArtifactOutput struct {
	Kind    string            `json:"kind"`
	Tags    map[string]string `json:"tags,omitempty"`
	Inline  bool              `json:"inline"`
	Content string            `json:"content,omitempty"`
	Path    string            `json:"path,omitempty"`
}

type MessageHandler func(msg OutputMessage) error

func ParseNDJSON(r io.Reader, handler MessageHandler) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var msg OutputMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			return fmt.Errorf("parse output line: %w", err)
		}

		if err := handler(msg); err != nil {
			return err
		}
	}

	return scanner.Err()
}
