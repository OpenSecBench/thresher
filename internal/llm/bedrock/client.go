package bedrock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/opensecbench/thresher/internal/llm"
)

const (
	apiVersion       = "bedrock-2023-05-31"
	defaultMaxTokens = 4096
	bedrockService   = "bedrock"
)

type Client struct {
	model       string
	region      string
	endpoint    string
	temperature *float64
	topP        *float64
	awsCfg      aws.Config
	httpClient  *http.Client
}

func New(cfg llm.ProviderConfig, _ string) (*Client, error) {
	var opts []func(*awsconfig.LoadOptions) error

	if cfg.Region != "" {
		opts = append(opts, awsconfig.WithRegion(cfg.Region))
	}
	if cfg.AWSProfile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(cfg.AWSProfile))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}

	region := awsCfg.Region
	if region == "" {
		return nil, fmt.Errorf("bedrock provider requires region (config, AWS_REGION env, or aws profile)")
	}

	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://bedrock-runtime.%s.amazonaws.com", region)
	}

	return &Client{
		model:       cfg.Model,
		region:      region,
		endpoint:    endpoint,
		temperature: cfg.Temperature,
		topP:        cfg.TopP,
		awsCfg:      awsCfg,
		httpClient: &http.Client{
			Timeout: 5 * time.Minute,
		},
	}, nil
}

func (c *Client) Name() string { return "bedrock" }

func (c *Client) SupportsTools() bool { return true }

func (c *Client) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatResponse, error) {
	body := c.buildRequest(req)

	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	modelID := "anthropic." + c.model
	url := fmt.Sprintf("%s/model/%s/invoke", c.endpoint, modelID)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	if err := c.signRequest(ctx, httpReq, jsonBody); err != nil {
		return nil, fmt.Errorf("sign request: %w", err)
	}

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
		return nil, fmt.Errorf("bedrock api error (%d): %s", httpResp.StatusCode, string(respBody))
	}

	var resp apiResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	return c.parseResponse(&resp), nil
}

func (c *Client) signRequest(ctx context.Context, req *http.Request, body []byte) error {
	creds, err := c.awsCfg.Credentials.Retrieve(ctx)
	if err != nil {
		return fmt.Errorf("retrieve aws credentials: %w", err)
	}

	hash := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(hash[:])

	signer := v4.NewSigner()
	return signer.SignHTTP(ctx, creds, req, payloadHash, bedrockService, c.region, time.Now())
}

type apiRequest struct {
	AnthropicVersion string        `json:"anthropic_version"`
	MaxTokens        int           `json:"max_tokens"`
	System           []systemBlock `json:"system,omitempty"`
	Messages         []apiMessage  `json:"messages"`
	Tools            []apiTool     `json:"tools,omitempty"`
	Temperature      *float64      `json:"temperature,omitempty"`
	TopP             *float64      `json:"top_p,omitempty"`
}

type systemBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type apiMessage struct {
	Role    string           `json:"role"`
	Content []apiContentPart `json:"content"`
}

type apiContentPart struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   json.RawMessage `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
}

type apiTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type apiResponse struct {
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
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

func (c *Client) buildRequest(req *llm.ChatRequest) apiRequest {
	r := apiRequest{
		AnthropicVersion: apiVersion,
		MaxTokens:        defaultMaxTokens,
		Temperature:      c.temperature,
		TopP:             c.topP,
	}

	if req.MaxTokens > 0 {
		r.MaxTokens = req.MaxTokens
	}

	if req.System != "" {
		r.System = []systemBlock{{Type: "text", Text: req.System}}
	}

	for _, tool := range req.Tools {
		r.Tools = append(r.Tools, apiTool{
			Name:        tool.Name,
			Description: tool.Description,
			InputSchema: tool.InputSchema,
		})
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
				contentJSON, _ := json.Marshal(block.Content)
				am.Content = append(am.Content, apiContentPart{
					Type:      "tool_result",
					ToolUseID: block.ToolCallID,
					Content:   contentJSON,
					IsError:   block.IsError,
				})
			}
		}
		r.Messages = append(r.Messages, am)
	}

	return r
}

func (c *Client) parseResponse(resp *apiResponse) *llm.ChatResponse {
	result := &llm.ChatResponse{
		Usage: llm.TokenUsage{
			InputTokens:  resp.Usage.InputTokens,
			OutputTokens: resp.Usage.OutputTokens,
		},
	}

	switch resp.StopReason {
	case "end_turn":
		result.StopReason = llm.StopEndTurn
	case "tool_use":
		result.StopReason = llm.StopToolUse
	case "max_tokens":
		result.StopReason = llm.StopMaxTokens
	default:
		result.StopReason = llm.StopEndTurn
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

func init() {
	llm.RegisterFactory("bedrock", func(cfg llm.ProviderConfig, apiKey string) (llm.Provider, error) {
		return New(cfg, apiKey)
	})
}
