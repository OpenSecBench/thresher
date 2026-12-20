package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/llm"
)

const defaultEndpoint = "http://localhost:11434"

type Client struct {
	model       string
	endpoint    string
	temperature *float64
	seed        *int
	topP        *float64
	httpClient  *http.Client
}

func New(cfg llm.ProviderConfig, _ string) (*Client, error) {
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	return &Client{
		model:       cfg.Model,
		endpoint:    endpoint,
		temperature: cfg.Temperature,
		seed:        cfg.Seed,
		topP:        cfg.TopP,
		httpClient: &http.Client{
			Timeout: 10 * time.Minute,
		},
	}, nil
}

func (c *Client) Name() string { return "ollama" }

func (c *Client) SupportsTools() bool { return true }

func (c *Client) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatResponse, error) {
	body := c.buildRequest(req)
	resp, err := c.doChat(ctx, body)
	if err != nil && len(body.Tools) > 0 && isServerError(err) {
		resp, err = c.doChat(ctx, body)
	}
	return resp, err
}

func isServerError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "ollama api error (500)")
}

func (c *Client) doChat(ctx context.Context, body apiRequest) (*llm.ChatResponse, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/api/chat", bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("http request: %w", err)
	}
	defer httpResp.Body.Close()

	respBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama api error (%d): %s", httpResp.StatusCode, string(respBody))
	}

	var resp apiResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	return c.parseResponse(&resp), nil
}

type apiRequest struct {
	Model    string         `json:"model"`
	Messages []apiMessage   `json:"messages"`
	Tools    []apiTool      `json:"tools,omitempty"`
	Stream   bool           `json:"stream"`
	Format   string         `json:"format,omitempty"`
	Options  map[string]any `json:"options,omitempty"`
}

type apiMessage struct {
	Role      string        `json:"role"`
	Content   string        `json:"content"`
	ToolCalls []apiToolCall `json:"tool_calls,omitempty"`
}

type apiToolCall struct {
	Function apiToolCallFn `json:"function"`
}

type apiToolCallFn struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type apiTool struct {
	Type     string      `json:"type"`
	Function apiFunction `json:"function"`
}

type apiFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

type apiResponse struct {
	Message          apiResponseMessage `json:"message"`
	Done             bool               `json:"done"`
	PromptEvalCount  int64              `json:"prompt_eval_count"`
	EvalCount        int64              `json:"eval_count"`
}

type apiResponseMessage struct {
	Role      string        `json:"role"`
	Content   string        `json:"content"`
	ToolCalls []apiToolCall `json:"tool_calls,omitempty"`
}

func (c *Client) buildRequest(req *llm.ChatRequest) apiRequest {
	r := apiRequest{
		Model:  c.model,
		Stream: false,
	}

	opts := map[string]any{}
	if c.temperature != nil {
		opts["temperature"] = *c.temperature
	}
	if c.seed != nil {
		opts["seed"] = *c.seed
	}
	if c.topP != nil {
		opts["top_p"] = *c.topP
	}
	if len(opts) > 0 {
		r.Options = opts
	}

	if req.ResponseFormat != nil && req.ResponseFormat.Type == "json_schema" {
		r.Format = "json"
	}

	if req.System != "" {
		r.Messages = append(r.Messages, apiMessage{
			Role:    "system",
			Content: req.System,
		})
	}

	for _, tool := range req.Tools {
		r.Tools = append(r.Tools, apiTool{
			Type: "function",
			Function: apiFunction{
				Name:        tool.Name,
				Description: tool.Description,
				Parameters:  tool.InputSchema,
			},
		})
	}

	for _, msg := range req.Messages {
		switch msg.Role {
		case llm.RoleUser:
			for _, block := range msg.Content {
				switch block.Type {
				case llm.ContentText:
					r.Messages = append(r.Messages, apiMessage{
						Role:    "user",
						Content: block.Text,
					})
				case llm.ContentToolResult:
					r.Messages = append(r.Messages, apiMessage{
						Role:    "tool",
						Content: block.Content,
					})
				}
			}
		case llm.RoleAssistant:
			am := apiMessage{Role: "assistant"}
			for _, block := range msg.Content {
				switch block.Type {
				case llm.ContentText:
					am.Content = block.Text
				case llm.ContentToolUse:
					var args map[string]any
					json.Unmarshal(block.Input, &args)
					am.ToolCalls = append(am.ToolCalls, apiToolCall{
						Function: apiToolCallFn{
							Name:      block.ToolName,
							Arguments: args,
						},
					})
				}
			}
			r.Messages = append(r.Messages, am)
		}
	}

	return r
}

func (c *Client) parseResponse(resp *apiResponse) *llm.ChatResponse {
	result := &llm.ChatResponse{
		Usage: llm.TokenUsage{
			InputTokens:  resp.PromptEvalCount,
			OutputTokens: resp.EvalCount,
		},
		StopReason: llm.StopEndTurn,
	}

	if resp.Message.Content != "" {
		result.Content = append(result.Content, llm.ContentBlock{
			Type: llm.ContentText,
			Text: resp.Message.Content,
		})
	}

	for _, tc := range resp.Message.ToolCalls {
		args, _ := json.Marshal(tc.Function.Arguments)
		result.Content = append(result.Content, llm.ContentBlock{
			Type:     llm.ContentToolUse,
			ToolName: tc.Function.Name,
			Input:    args,
		})
		result.StopReason = llm.StopToolUse
	}

	return result
}

func init() {
	llm.RegisterFactory("ollama", func(cfg llm.ProviderConfig, apiKey string) (llm.Provider, error) {
		return New(cfg, apiKey)
	})
}
