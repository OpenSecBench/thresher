package bedrock

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/llm"
)

const (
	apiVersion       = "bedrock-2023-05-31"
	defaultMaxTokens = 4096
	service          = "bedrock"
)

type Client struct {
	model      string
	region     string
	endpoint   string
	httpClient *http.Client
}

func New(cfg llm.ProviderConfig, _ string) (*Client, error) {
	region := cfg.Region
	if region == "" {
		region = os.Getenv("AWS_REGION")
		if region == "" {
			region = os.Getenv("AWS_DEFAULT_REGION")
		}
	}
	if region == "" {
		return nil, fmt.Errorf("bedrock provider requires region (config or AWS_REGION env)")
	}

	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://bedrock-runtime.%s.amazonaws.com", region)
	}

	return &Client{
		model:    cfg.Model,
		region:   region,
		endpoint: endpoint,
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

	if err := c.signRequest(httpReq, jsonBody); err != nil {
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

type apiRequest struct {
	AnthropicVersion string        `json:"anthropic_version"`
	MaxTokens        int           `json:"max_tokens"`
	System           []systemBlock `json:"system,omitempty"`
	Messages         []apiMessage  `json:"messages"`
	Tools            []apiTool     `json:"tools,omitempty"`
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

func (c *Client) signRequest(req *http.Request, body []byte) error {
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	sessionToken := os.Getenv("AWS_SESSION_TOKEN")

	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set")
	}

	now := time.Now().UTC()
	dateStamp := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")

	req.Header.Set("X-Amz-Date", amzDate)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	payloadHash := sha256Hex(body)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signedHeaders, canonicalHeaders := buildCanonicalHeaders(req)
	canonicalRequest := strings.Join([]string{
		req.Method,
		req.URL.Path,
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := dateStamp + "/" + c.region + "/" + service + "/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveKey(secretKey, dateStamp, c.region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	return nil
}

func buildCanonicalHeaders(req *http.Request) (signedHeaders, canonicalHeaders string) {
	headers := map[string]string{
		"host":         req.URL.Host,
		"content-type": req.Header.Get("Content-Type"),
	}
	if v := req.Header.Get("X-Amz-Date"); v != "" {
		headers["x-amz-date"] = v
	}
	if v := req.Header.Get("X-Amz-Security-Token"); v != "" {
		headers["x-amz-security-token"] = v
	}
	if v := req.Header.Get("X-Amz-Content-Sha256"); v != "" {
		headers["x-amz-content-sha256"] = v
	}

	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonical strings.Builder
	for _, k := range keys {
		canonical.WriteString(k + ":" + headers[k] + "\n")
	}

	return strings.Join(keys, ";"), canonical.String()
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func deriveKey(secret, dateStamp, region, svc string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(svc))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func init() {
	llm.RegisterFactory("bedrock", func(cfg llm.ProviderConfig, apiKey string) (llm.Provider, error) {
		return New(cfg, apiKey)
	})
}
