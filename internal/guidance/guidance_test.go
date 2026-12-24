package guidance

import (
	"strings"
	"testing"
)

func TestGuideVersionIsOnlyMetadata(t *testing.T) {
	guide := Current()
	if guide.SchemaVersion != "1" || guide.Version != "1.2" || len(guide.Tools) != 14 {
		t.Fatal("expected guidance 1.2, schema 1 and 14 tools")
	}
	prompt := guide.SystemPrompt()
	guide.Version = "unrelated-release"
	if prompt != guide.SystemPrompt() || strings.Contains(prompt, "Vigil 1.") {
		t.Fatal("version metadata must not appear in model instructions")
	}
	for _, tool := range guide.Tools {
		if !strings.Contains(prompt, tool.Name+" — "+tool.Instruction) {
			t.Errorf("missing instruction for %s", tool.Name)
		}
	}
}

func TestRuleMetadataCannotEstablishRuntimeEvents(t *testing.T) {
	policy := Current().Policy
	for _, required := range []string{
		"3–4 коротких предложения", "Правило предупреждает", "условия применимости",
		"не подтверждают установку, запуск или инцидент", "Не давай гарантий",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("missing evidence boundary %q", required)
		}
	}
}

func TestPromptConstrainsExplanation(t *testing.T) {
	prompt := Current().SystemPrompt()
	for _, required := range []string{
		"по-русски", "без Markdown", "без вступления", "Не указывай версию продукта",
		"Не меняй уровень", "границы вывода", "безопасное исправление", "что проверить",
		"Ты не видел исходный код", "не запрашивай код", "Не предлагай поиск уязвимостей",
		"Ты не вправе вызывать инструменты", "Отсутствие меры не доказывает",
	} {
		if !strings.Contains(prompt, required) {
			t.Errorf("missing constraint %q", required)
		}
	}
}
