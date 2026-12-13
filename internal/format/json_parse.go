package format

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/opensecbench/thresher/internal/core"
)

func ParseJSONFindings(r io.Reader) ([]core.Finding, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	var findings []core.Finding
	if err := json.Unmarshal(data, &findings); err == nil && len(findings) > 0 {
		return findings, nil
	}

	var wrapper struct {
		Findings []core.Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &wrapper); err == nil && len(wrapper.Findings) > 0 {
		return wrapper.Findings, nil
	}

	return nil, fmt.Errorf("JSON does not contain a findings array (expected [{...}] or {\"findings\":[{...}]})")
}
