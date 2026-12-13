package rerank

import (
	"context"
	"github.com/Tencent/WeKnora/internal/models/admission"
)

type managed struct{ admission.Model }

func (m managed) Rerank(ctx context.Context, q string, docs []string) ([]RankResult, error) {
	out, e := m.Call(ctx, "rerank", map[string]any{"inputs": docs, "query": q, "top_n": len(docs)})
	if e != nil || len(out.Results) != len(docs) {
		return nil, admission.Denied
	}
	var rows []RankResult
	for _, r := range out.Results {
		if r.Index < 0 || r.Index >= len(docs) {
			return nil, admission.Denied
		}
		rows = append(rows, RankResult{Index: r.Index, RelevanceScore: r.Score, Document: DocumentInfo{Text: docs[r.Index]}})
	}
	return rows, nil
}
