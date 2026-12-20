package anthropic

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
	defaultEndpoint  = "https://api.anthropic.com"
	apiVersion       = "2023-06-01"
	defaultMaxTokens = 4096
	maxRetries       = 3
)

type Client struct {
	apiKey      string
	model       string
	endpoint    string
	temperature *float64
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
		topP:        cfg.TopP,
		httpClient: &http.Client{
			Timeout: 5 * time.Minute,
		},
	}, nil
}

func (c *Client) Name() string { return "anthropic" }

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
	Model       string        `json:"model"`
	MaxTokens   int           `json:"max_tokens"`
	System      []systemBlock `json:"system,omitempty"`
	Messages    []apiMessage  `json:"messages"`
	Tools       []apiTool     `json:"tools,omitempty"`
	ToolChoice  any           `json:"tool_choice,omitempty"`
	Temperature *float64      `json:"temperature,omitempty"`
	TopP        *float64      `json:"top_p,omitempty"`
}

type systemBlock struct {
	Type         string        `json:"type"`
	Text         string        `json:"text"`
	CacheControl *cacheControl `json:"cache_control,omitempty"`
}

type cacheControl struct {
	Type string `json:"type"`
}

type apiMessage struct {
	Role    string           `json:"role"`
	Content []apiContentPart `json:"content"`
}

type apiContentPart struct {
	Type       string          `json:"type"`
	Text       string          `json:"text,omitempty"`
	ID         string          `json:"id,omitempty"`
	Name       string          `json:"name,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"`
	ToolUseID  string          `json:"tool_use_id,omitempty"`
	Content    json.RawMessage `json:"content,omitempty"`
	IsError    bool            `json:"is_error,omitempty"`
}

type apiTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type apiResponse struct {
	ID         string             `json:"id"`
	Content    []apiResponseBlock `json:"content"`
	StopReason string             `json:"stop_reason"`
	Usage      apiUsage           `json:"usage"`
}

type apiResponseBlock struct {
	Type  string          `json:"type"`
	Text  string          `json:"text,omitempty"`
	ID    string          `json:"id,omitempty"`
	Name  string          `json:"name,omitempty"`
	Input json.RawMessage `json:"input,omitempty"`
}

type apiUsage struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
}

type apiError struct {
	Type       string         `json:"type"`
	ErrorBody apiErrorDetail `json:"error"`
	StatusCode int           `json:"-"`
}

type apiErrorDetail struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func (e *apiError) Error() string {
	return fmt.Sprintf("anthropic api error (%d): %s: %s", e.StatusCode, e.ErrorBody.Type, e.ErrorBody.Message)
}

func (c *Client) buildRequest(req *llm.ChatRequest) apiRequest {
	r := apiRequest{
		Model:       c.model,
		MaxTokens:   defaultMaxTokens,
		Temperature: c.temperature,
		TopP:        c.topP,
	}

	if req.MaxTokens > 0 {
		r.MaxTokens = req.MaxTokens
	}

	if req.System != "" {
		r.System = []systemBlock{
			{
				Type:         "text",
				Text:         req.System,
				CacheControl: &cacheControl{Type: "ephemeral"},
			},
		}
	}

	for _, tool := range req.Tools {
		r.Tools = append(r.Tools, apiTool{
			Name:        tool.Name,
			Description: tool.Description,
			InputSchema: tool.InputSchema,
		})
	}

	if req.ToolChoice != nil {
		switch req.ToolChoice.Type {
		case "required":
			r.ToolChoice = map[string]string{"type": "any"}
		case "tool":
			r.ToolChoice = map[string]string{"type": "tool", "name": req.ToolChoice.Name}
		case "auto":
			r.ToolChoice = map[string]string{"type": "auto"}
		}
	}

	for _, msg := range req.Messages {
		am := apiMessage{Role: string(msg.Role)}
		for _, block := range msg.Content {
			switch block.Type {
			case llm.ContentText:
				am.Content = append(am.Content, apiContentPart{
					Type: "text",
					Text: block.Text,
				})
			case llm.ContentToolUse:
				am.Content = append(am.Content, apiContentPart{
					Type:  "tool_use",
					ID:    block.ToolCallID,
					Name:  block.ToolName,
					Input: block.Input,
				})
			case llm.ContentToolResult:
				am.Content = append(am.Content, apiContentPart{
					Type:      "tool_result",
					ToolUseID: block.ToolCallID,
					Content:   marshalToolResultContent(block.Content),
					IsError:   block.IsError,
				})
			}
		}
		r.Messages = append(r.Messages, am)
	}

	return r
}

func (c *Client) doRequest(ctx context.Context, body []byte) (*apiResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", c.apiKey)
	httpReq.Header.Set("anthropic-version", apiVersion)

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
		apiErr := &apiError{StatusCode: httpResp.StatusCode}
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

func (c *Client) parseResponse(resp *apiResponse) *llm.ChatResponse {
	result := &llm.ChatResponse{
		Usage: llm.TokenUsage{
			InputTokens:       resp.Usage.InputTokens,
			OutputTokens:      resp.Usage.OutputTokens,
			CacheReadTokens:   resp.Usage.CacheReadInputTokens,
			CacheCreateTokens: resp.Usage.CacheCreationInputTokens,
		},
	}

	switch resp.StopReason {
	case "end_turn":
		result.StopReason = llm.StopEndTurn
	case "tool_use":
		result.StopReason = llm.StopToolUse
	case "max_tokens":
		result.StopReason = llm.StopMaxTokens
	}

	for _, block := range resp.Content {
		switch block.Type {
		case "text":
			result.Content = append(result.Content, llm.ContentBlock{
				Type: llm.ContentText,
				Text: block.Text,
			})
		case "tool_use":
			result.Content = append(result.Content, llm.ContentBlock{
				Type:       llm.ContentToolUse,
				ToolCallID: block.ID,
				ToolName:   block.Name,
				Input:      block.Input,
			})
		}
	}

	return result
}

func marshalToolResultContent(text string) json.RawMessage {
	b, _ := json.Marshal(text)
	return b
}

func isRetryable(err error) bool {
	apiErr, ok := err.(*apiError)
	if !ok {
		return true
	}
	return apiErr.StatusCode == 429 || apiErr.StatusCode >= 500
}

func init() {
	llm.RegisterFactory("anthropic", func(cfg llm.ProviderConfig, apiKey string) (llm.Provider, error) {
		return New(cfg, apiKey)
	})
}
