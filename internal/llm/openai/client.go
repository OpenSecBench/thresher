package openai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/opensecbench/thresher/internal/llm"
)

const (
	defaultEndpoint  = "https://api.openai.com/v1"
	defaultMaxTokens = 4096
	maxRetries       = 3
)

type Client struct {
	apiKey      string
	model       string
	endpoint    string
	temperature *float64
	seed        *int
	topP        *float64
	httpClient  *http.Client
}

func New(cfg llm.ProviderConfig, apiKey string) (*Client, error) {
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	return &Client{
		apiKey:      apiKey,
		model:       cfg.Model,
		endpoint:    endpoint,
		temperature: cfg.Temperature,
		seed:        cfg.Seed,
		topP:        cfg.TopP,
		httpClient: &http.Client{
			Timeout: 5 * time.Minute,
		},
	}, nil
}

func (c *Client) Name() string { return "openai" }

func (c *Client) SupportsTools() bool { return true }

func (c *Client) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatResponse, error) {
	body := c.buildRequest(req)

	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	var resp *apiResponse
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(math.Pow(2, float64(attempt-1))) * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}

		resp, lastErr = c.doRequest(ctx, jsonBody)
		if lastErr == nil {
			break
		}
		if !isRetryable(lastErr) {
			return nil, lastErr
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}

	return c.parseResponse(resp), nil
}

type apiRequest struct {
	Model          string            `json:"model"`
	MaxTokens      int               `json:"max_tokens,omitempty"`
	Messages       []apiMessage      `json:"messages"`
	Tools          []apiTool         `json:"tools,omitempty"`
	ToolChoice     any               `json:"tool_choice,omitempty"`
	Temperature    *float64          `json:"temperature,omitempty"`
	Seed           *int              `json:"seed,omitempty"`
	TopP           *float64          `json:"top_p,omitempty"`
	ResponseFormat any               `json:"response_format,omitempty"`
}

type apiMessage struct {
	Role       string           `json:"role"`
	Content    string           `json:"content,omitempty"`
	ToolCalls  []apiToolCall    `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
	Name       string           `json:"name,omitempty"`
}

type apiToolCall struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	Function apiToolCallFn  `json:"function"`
}

type apiToolCallFn struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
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
	Choices []apiChoice `json:"choices"`
	Usage   apiUsage    `json:"usage"`
}

type apiChoice struct {
	Message      apiChoiceMessage `json:"message"`
	FinishReason string           `json:"finish_reason"`
}

type apiChoiceMessage struct {
	Role      string        `json:"role"`
	Content   *string       `json:"content"`
	ToolCalls []apiToolCall `json:"tool_calls,omitempty"`
}

type apiUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

type apiErrorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
}

func (c *Client) buildRequest(req *llm.ChatRequest) apiRequest {
	r := apiRequest{
		Model:       c.model,
		MaxTokens:   defaultMaxTokens,
		Temperature: c.temperature,
		Seed:        c.seed,
		TopP:        c.topP,
	}

	if req.MaxTokens > 0 {
		r.MaxTokens = req.MaxTokens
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

	if req.ToolChoice != nil {
		switch req.ToolChoice.Type {
		case "required":
			r.ToolChoice = "required"
		case "tool":
			r.ToolChoice = map[string]any{
				"type":     "function",
				"function": map[string]string{"name": req.ToolChoice.Name},
			}
		case "auto":
			r.ToolChoice = "auto"
		}
	}

	if req.ResponseFormat != nil && req.ResponseFormat.Type == "json_schema" {
		r.ResponseFormat = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "report_findings",
				"strict": false,
				"schema": json.RawMessage(req.ResponseFormat.Schema),
			},
		}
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
						Role:       "tool",
						ToolCallID: block.ToolCallID,
						Content:    block.Content,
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
					args := string(block.Input)
					am.ToolCalls = append(am.ToolCalls, apiToolCall{
						ID:   block.ToolCallID,
						Type: "function",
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

func (c *Client) doRequest(ctx context.Context, body []byte) (*apiResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)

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
		apiErr := &openaiError{StatusCode: httpResp.StatusCode}
		json.Unmarshal(respBody, apiErr)
		if apiErr.ErrorBody.Message == "" {
			apiErr.ErrorBody.Message = string(respBody)
		}
		return nil, apiErr
	}

	var resp apiResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	return &resp, nil
}

type openaiError struct {
	ErrorBody  apiErrorBody `json:"error"`
	StatusCode int          `json:"-"`
}

func (e *openaiError) Error() string {
	return fmt.Sprintf("openai api error (%d): %s: %s", e.StatusCode, e.ErrorBody.Type, e.ErrorBody.Message)
}

func (c *Client) parseResponse(resp *apiResponse) *llm.ChatResponse {
	result := &llm.ChatResponse{
		Usage: llm.TokenUsage{
			InputTokens:  resp.Usage.PromptTokens,
			OutputTokens: resp.Usage.CompletionTokens,
		},
	}

	if len(resp.Choices) == 0 {
		result.StopReason = llm.StopEndTurn
		return result
	}

	choice := resp.Choices[0]
	switch choice.FinishReason {
	case "stop":
		result.StopReason = llm.StopEndTurn
	case "tool_calls":
		result.StopReason = llm.StopToolUse
	case "length":
		result.StopReason = llm.StopMaxTokens
	default:
		result.StopReason = llm.StopEndTurn
	}

	if choice.Message.Content != nil && *choice.Message.Content != "" {
		result.Content = append(result.Content, llm.ContentBlock{
			Type: llm.ContentText,
			Text: *choice.Message.Content,
		})
	}

	for _, tc := range choice.Message.ToolCalls {
		result.Content = append(result.Content, llm.ContentBlock{
			Type:       llm.ContentToolUse,
			ToolCallID: tc.ID,
			ToolName:   tc.Function.Name,
			Input:      json.RawMessage(tc.Function.Arguments),
		})
	}

	return result
}

func isRetryable(err error) bool {
	oaErr, ok := err.(*openaiError)
	if !ok {
		return true
	}
	return oaErr.StatusCode == 429 || oaErr.StatusCode >= 500
}

func init() {
	llm.RegisterFactory("openai", func(cfg llm.ProviderConfig, apiKey string) (llm.Provider, error) {
		return New(cfg, apiKey)
	})
}
