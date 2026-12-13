package embedding

import (
	"context"
	"github.com/Tencent/WeKnora/internal/models/admission"
)

type managed struct{ admission.Model }

func (m managed) GetDimensions() int { return 2560 }
func (m managed) Embed(ctx context.Context, text string) ([]float32, error) {
	rows, e := m.batch(ctx, []string{text}, "query")
	if e != nil {
		return nil, e
	}
	return rows[0], nil
}
func (m managed) BatchEmbed(ctx context.Context, texts []string) ([][]float32, error) {
	return m.batch(ctx, texts, "document")
}
func (m managed) BatchEmbedWithPool(ctx context.Context, _ Embedder, texts []string) ([][]float32, error) {
	return m.BatchEmbed(ctx, texts)
}
func (m managed) batch(ctx context.Context, texts []string, purpose string) ([][]float32, error) {
	out, e := m.Call(ctx, "embedding", map[string]any{"inputs": texts, "purpose": purpose})
	if e != nil || len(out.Vectors) != len(texts) {
		return nil, admission.Denied
	}
	var rows [][]float32
	for _, r := range out.Vectors {
		if len(r.Values) != 2560 {
			return nil, admission.Denied
		}
		rows = append(rows, r.Values)
	}
	return rows, nil
}
