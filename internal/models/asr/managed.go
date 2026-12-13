package asr

import (
	"context"
	"github.com/Tencent/WeKnora/internal/models/admission"
)

type managed struct{ admission.Model }

func (m managed) Transcribe(ctx context.Context, raw []byte, _ string) (*TranscriptionResult, error) {
	out, e := m.Call(ctx, "asr", map[string]any{"media": raw})
	if e != nil || out.Content == "" {
		return nil, admission.Denied
	}
	return &TranscriptionResult{Text: out.Content}, nil
}
