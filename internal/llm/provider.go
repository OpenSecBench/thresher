package llm

import (
	"context"
	"encoding/json"
)

type Provider interface {
	Chat(ctx context.Context, req *ChatRequest) (*ChatResponse, error)
	Name() string
	SupportsTools() bool
}

type ChatRequest struct {
	System         string
	Messages       []Message
	Model          string
	MaxTokens      int
	Tools          []ToolDef
	ToolChoice     *ToolChoice
	ResponseFormat *ResponseFormat
}

type ResponseFormat struct {
	Type   string          // "json_schema"
	Schema json.RawMessage // JSON Schema for the response
}

type ToolChoice struct {
	Type string // "auto", "required", or "tool"
	Name string // when Type == "tool", the specific tool name
}

type Message struct {
	Role    Role          `json:"role"`
	Content []ContentBlock `json:"content"`
}

type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

type ContentBlock struct {
	Type       ContentType     `json:"type"`
	Text       string          `json:"text,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	ToolName   string          `json:"tool_name,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"`
	Content    string          `json:"content,omitempty"`
	IsError    bool            `json:"is_error,omitempty"`
}

type ContentType string

const (
	ContentText       ContentType = "text"
	ContentToolUse    ContentType = "tool_use"
	ContentToolResult ContentType = "tool_result"
)

type ChatResponse struct {
	Content    []ContentBlock
	Usage      TokenUsage
	StopReason StopReason
}

type StopReason string

const (
	StopEndTurn   StopReason = "end_turn"
	StopToolUse   StopReason = "tool_use"
	StopMaxTokens StopReason = "max_tokens"
)

type TokenUsage struct {
	InputTokens       int64
	OutputTokens      int64
	CacheReadTokens   int64
	CacheCreateTokens int64
}

type ToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type ToolCall struct {
	ID    string
	Name  string
	Input json.RawMessage
}

type ToolResult struct {
	ToolCallID string
	Content    string
	IsError    bool
}

func NewTextMessage(role Role, text string) Message {
	return Message{
		Role: role,
		Content: []ContentBlock{
			{Type: ContentText, Text: text},
		},
	}
}

func NewToolResultMessage(results []ToolResult) Message {
	var blocks []ContentBlock
	for _, r := range results {
		blocks = append(blocks, ContentBlock{
			Type:       ContentToolResult,
			ToolCallID: r.ToolCallID,
			Content:    r.Content,
			IsError:    r.IsError,
		})
	}
	return Message{Role: RoleUser, Content: blocks}
}

func (r *ChatResponse) ToolCalls() []ToolCall {
	var calls []ToolCall
	for _, b := range r.Content {
		if b.Type == ContentToolUse {
			calls = append(calls, ToolCall{
				ID:    b.ToolCallID,
				Name:  b.ToolName,
				Input: b.Input,
			})
		}
	}
	return calls
}

func (r *ChatResponse) Text() string {
	for _, b := range r.Content {
		if b.Type == ContentText {
			return b.Text
		}
	}
	return ""
}
