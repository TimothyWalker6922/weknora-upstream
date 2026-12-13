package vlm

import (
	"context"
	"github.com/Tencent/WeKnora/internal/models/admission"
)

type managed struct{ admission.Model }

func (m managed) Predict(ctx context.Context, raw [][]byte, prompt string) (string, error) {
	return m.PredictWithOptions(ctx, raw, prompt, nil)
}
func (m managed) PredictWithOptions(ctx context.Context, raw [][]byte, prompt string, o *PredictOptions) (string, error) {
	if len(raw) != 1 || prompt != "OCR:" || o != nil {
		return "", admission.Denied
	}
	out, e := m.Call(ctx, "ocr", map[string]any{"media": raw[0], "query": prompt})
	return out.Content, e
}
