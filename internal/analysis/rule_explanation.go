package analysis

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/levapveeskela/lv24-vigil/internal/guidance"
	"github.com/levapveeskela/lv24-vigil/internal/llm"
	"github.com/levapveeskela/lv24-vigil/internal/model"
)

// ExplainRule only accepts registry metadata. Keep it separate from Explain,
// which can include a source window and evidence in a model request.
func (a *Analyzer) ExplainRule(ctx context.Context, meta model.RuleMeta) (string, error) {
	data, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	resp, err := a.complete(ctx, llm.Request{
		System:   guidance.Current().SystemPrompt(),
		Messages: []llm.Message{{Role: llm.RoleUser, Content: string(data)}},
	})
	if err != nil {
		return "", fmt.Errorf("explain rule: %w", err)
	}
	return cleanExplanation(resp.Text)
}
