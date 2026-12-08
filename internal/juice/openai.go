package juice

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	maxPromptChars   = 32000
	maxInputImages   = 4
	maxSeedValue     = 2147483647
	DefaultModelID   = "juice-1"
	LatestModelAlias = "juice-latest"
)

type ChatParams struct {
	Model        string
	Prompt       string
	Images       []string
	Seed         *int
	Stream       bool
	IncludeUsage bool
}

type openAIChatRequest struct {
	Model         string          `json:"model"`
	Messages      []openAIMessage `json:"messages"`
	Seed          *int            `json:"seed,omitempty"`
	N             *int            `json:"n,omitempty"`
	Stream        bool            `json:"stream,omitempty"`
	StreamOptions *struct {
		IncludeUsage bool `json:"include_usage,omitempty"`
	} `json:"stream_options,omitempty"`
	Tools             []json.RawMessage `json:"tools,omitempty"`
	Functions         []json.RawMessage `json:"functions,omitempty"`
	ToolChoice        json.RawMessage   `json:"tool_choice,omitempty"`
	FunctionCall      json.RawMessage   `json:"function_call,omitempty"`
	ResponseFormat    json.RawMessage   `json:"response_format,omitempty"`
	ReferenceIDs      []string          `json:"reference_ids,omitempty"`
	JuiceReferenceIDs []string          `json:"juice_reference_ids,omitempty"`
}

// openAIMessage uses value json.RawMessage fields for tool_calls, function_call,
// and tool_call_id so explicit presence (including null, [], or "") is detected
// and rejected (absent keys remain len==0).
type openAIMessage struct {
	Role         string          `json:"role"`
	Content      json.RawMessage `json:"content"`
	ToolCalls    json.RawMessage `json:"tool_calls,omitempty"`
	FunctionCall json.RawMessage `json:"function_call,omitempty"`
	ToolCallID   json.RawMessage `json:"tool_call_id,omitempty"`
}

type openAIContentPart struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	ImageURL *struct {
		URL string `json:"url"`
	} `json:"image_url,omitempty"`
}

func NormalizeModel(model string) string {
	m := strings.TrimSpace(model)
	switch strings.ToLower(m) {
	case "", DefaultModelID:
		return DefaultModelID
	case LatestModelAlias:
		return LatestModelAlias
	default:
		return m
	}
}

func ParseChatRequest(raw []byte, fallbackModel string) (ChatParams, error) {
	if len(raw) == 0 {
		return ChatParams{}, errors.New("request body is empty")
	}
	var req openAIChatRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return ChatParams{}, fmt.Errorf("invalid chat completion JSON: %w", err)
	}
	if len(req.Messages) == 0 {
		return ChatParams{}, errors.New("messages must not be empty")
	}
	if req.N != nil && *req.N != 1 {
		return ChatParams{}, errors.New("juice chat completions only supports n=1")
	}
	if len(req.Tools) > 0 || len(req.Functions) > 0 {
		return ChatParams{}, errors.New("juice does not support tool or function calling")
	}
	if err := validateOptionalToolChoice(req.ToolChoice); err != nil {
		return ChatParams{}, err
	}
	if err := validateOptionalToolChoice(req.FunctionCall); err != nil {
		return ChatParams{}, err
	}
	if err := validateResponseFormat(req.ResponseFormat); err != nil {
		return ChatParams{}, err
	}
	if len(req.ReferenceIDs) > 0 || len(req.JuiceReferenceIDs) > 0 {
		return ChatParams{}, errors.New("reference_ids are account-scoped in Juice and are not supported across pooled accounts")
	}

	model := NormalizeModel(req.Model)
	if strings.TrimSpace(req.Model) == "" && strings.TrimSpace(fallbackModel) != "" {
		model = NormalizeModel(fallbackModel)
	}

	var textSegments []string
	var images []string
	multiTurn := countRoleMessages(req.Messages) > 1

	for _, msg := range req.Messages {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		switch role {
		case "system", "developer", "user", "assistant":
		default:
			return ChatParams{}, fmt.Errorf("unsupported message role %q", msg.Role)
		}
		if len(msg.ToolCalls) > 0 || len(msg.ToolCallID) > 0 {
			return ChatParams{}, errors.New("juice does not support tool_calls or tool_call_id fields")
		}
		if len(msg.FunctionCall) > 0 {
			return ChatParams{}, errors.New("juice does not support function_call field on messages")
		}

		text, msgImages, err := extractMessageContent(msg.Content)
		if err != nil {
			return ChatParams{}, err
		}
		for _, img := range msgImages {
			if len(images) >= maxInputImages {
				return ChatParams{}, fmt.Errorf("juice supports at most %d input images", maxInputImages)
			}
			images = append(images, img)
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		if multiTurn {
			switch role {
			case "system", "developer":
				textSegments = append(textSegments, "Instructions:\n"+text)
			case "assistant":
				textSegments = append(textSegments, "Previous response:\n"+text)
			default:
				textSegments = append(textSegments, text)
			}
		} else {
			textSegments = append(textSegments, text)
		}
	}

	prompt := strings.TrimSpace(strings.Join(textSegments, "\n\n"))
	if prompt == "" {
		return ChatParams{}, errors.New("prompt text is required")
	}
	if len([]rune(prompt)) > maxPromptChars {
		return ChatParams{}, fmt.Errorf("prompt exceeds Juice limit of %d characters", maxPromptChars)
	}

	if req.Seed != nil && (*req.Seed < 0 || *req.Seed > maxSeedValue) {
		return ChatParams{}, fmt.Errorf("seed must be between 0 and %d", maxSeedValue)
	}

	includeUsage := req.StreamOptions != nil && req.StreamOptions.IncludeUsage

	return ChatParams{
		Model:        model,
		Prompt:       prompt,
		Images:       images,
		Seed:         req.Seed,
		Stream:       req.Stream,
		IncludeUsage: includeUsage,
	}, nil
}

func validateOptionalToolChoice(raw json.RawMessage) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == `"none"` {
		return nil
	}
	return errors.New("juice does not support tool_choice or function_call")
}

func validateResponseFormat(raw json.RawMessage) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var rf struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &rf); err != nil {
		return errors.New("invalid response_format")
	}
	if strings.EqualFold(strings.TrimSpace(rf.Type), "text") {
		return nil
	}
	return fmt.Errorf("juice does not support response_format type %q", rf.Type)
}

func countRoleMessages(msgs []openAIMessage) int {
	nonEmpty := 0
	for _, m := range msgs {
		if len(m.Content) > 0 && string(m.Content) != "null" {
			nonEmpty++
		}
	}
	return nonEmpty
}

func validateImageURL(raw string) error {
	if strings.HasPrefix(raw, "data:image/") {
		if !strings.Contains(raw, ",") {
			return errors.New("invalid data:image URL")
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Hostname()) == "" {
		return errors.New("juice images must be valid https:// URLs with a host or data:image/... URLs")
	}
	return nil
}

func extractMessageContent(raw json.RawMessage) (string, []string, error) {
	trimmed := bytesTrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", nil, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", nil, fmt.Errorf("invalid message content string: %w", err)
		}
		return s, nil, nil
	}
	if trimmed[0] == '[' {
		var parts []openAIContentPart
		if err := json.Unmarshal(trimmed, &parts); err != nil {
			return "", nil, fmt.Errorf("invalid message content parts: %w", err)
		}
		var texts []string
		var images []string
		for _, part := range parts {
			partType := strings.ToLower(strings.TrimSpace(part.Type))
			switch partType {
			case "text", "input_text":
				if t := strings.TrimSpace(part.Text); t != "" {
					texts = append(texts, t)
				}
			case "image_url", "input_image":
				if part.ImageURL == nil || strings.TrimSpace(part.ImageURL.URL) == "" {
					return "", nil, errors.New("image_url content part must include a non-empty url")
				}
				u := strings.TrimSpace(part.ImageURL.URL)
				if err := validateImageURL(u); err != nil {
					return "", nil, err
				}
				images = append(images, u)
			default:
				return "", nil, fmt.Errorf("unsupported message content part type %q", part.Type)
			}
		}
		return strings.Join(texts, "\n"), images, nil
	}
	return "", nil, errors.New("unsupported message content format")
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func mapFinishReason(gen Generation) string {
	if gen.Stages != nil && gen.Stages.Page != nil && gen.Stages.Page.FinishReason != nil {
		switch strings.ToLower(strings.TrimSpace(*gen.Stages.Page.FinishReason)) {
		case "length", "max_tokens":
			return "length"
		case "content_filter":
			return "content_filter"
		}
	}
	return "stop"
}

func openAIUsageMap(u *GenerationUsage) map[string]any {
	if u == nil || u.PromptTokens == nil || u.CompletionTokens == nil {
		return nil
	}
	if *u.PromptTokens < 0 || *u.CompletionTokens < 0 {
		return nil
	}
	pt := *u.PromptTokens
	ct := *u.CompletionTokens
	return map[string]any{
		"prompt_tokens":     pt,
		"completion_tokens": ct,
		"total_tokens":      pt + ct,
	}
}

func EffectiveModel(gen Generation, requestedModel string) string {
	if strings.TrimSpace(gen.Model) != "" {
		return strings.TrimSpace(gen.Model)
	}
	if strings.TrimSpace(requestedModel) != "" {
		return strings.TrimSpace(requestedModel)
	}
	return DefaultModelID
}

func BuildChatCompletionResponse(gen Generation, html, requestedModel string) ([]byte, error) {
	id := gen.ID
	if id == "" {
		id = fmt.Sprintf("chatcmpl-juice-%d", time.Now().UnixNano())
	}
	resp := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   EffectiveModel(gen, requestedModel),
		"choices": []map[string]any{
			{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": html,
				},
				"finish_reason": mapFinishReason(gen),
			},
		},
	}
	if usage := openAIUsageMap(gen.Usage); usage != nil {
		resp["usage"] = usage
	}
	return json.Marshal(resp)
}

func BuildStreamRoleChunk(genID, model string, created int64, includeUsage bool) []byte {
	return buildStreamChunk(genID, model, created, []map[string]any{
		{
			"index":         0,
			"delta":         map[string]any{"role": "assistant"},
			"finish_reason": nil,
		},
	}, nil, includeUsage)
}

func BuildStreamHeartbeatChunk(genID, model string, created int64, includeUsage bool) []byte {
	return buildStreamChunk(genID, model, created, []map[string]any{
		{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": nil,
		},
	}, nil, includeUsage)
}

func BuildStreamContentChunk(genID, model string, created int64, content string, includeUsage bool) []byte {
	return buildStreamChunk(genID, model, created, []map[string]any{
		{
			"index":         0,
			"delta":         map[string]any{"content": content},
			"finish_reason": nil,
		},
	}, nil, includeUsage)
}

func BuildStreamFinishChunk(genID, model string, created int64, gen Generation, includeUsage bool) []byte {
	return buildStreamChunk(genID, model, created, []map[string]any{
		{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": mapFinishReason(gen),
		},
	}, nil, includeUsage)
}

func BuildStreamUsageChunk(genID, model string, created int64, usage *GenerationUsage) []byte {
	u := openAIUsageMap(usage)
	if u == nil {
		return nil
	}
	return buildStreamChunk(genID, model, created, []map[string]any{}, u, false)
}

func buildStreamChunk(genID, model string, created int64, choices []map[string]any, usage map[string]any, includeNullUsage bool) []byte {
	chunk := map[string]any{
		"id":      genID,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": choices,
	}
	if usage != nil {
		chunk["usage"] = usage
	} else if includeNullUsage {
		chunk["usage"] = nil
	}
	raw, _ := json.Marshal(chunk)
	return append(append([]byte("data: "), raw...), '\n', '\n')
}

func BuildStreamDone() []byte {
	return []byte("data: [DONE]\n\n")
}
