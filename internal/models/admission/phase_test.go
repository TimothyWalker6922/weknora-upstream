package admission_test

import (
	"context"
	"github.com/Tencent/WeKnora/internal/models/admission"
	"github.com/Tencent/WeKnora/internal/models/asr"
	"github.com/Tencent/WeKnora/internal/models/chat"
	"github.com/Tencent/WeKnora/internal/models/embedding"
	"github.com/Tencent/WeKnora/internal/models/rerank"
	"github.com/Tencent/WeKnora/internal/models/vlm"

	"os"
	"testing"
)

func TestManagedPhase(t *testing.T) {
	ctx := context.Background()
	c, err := chat.NewChat(&chat.ChatConfig{ModelID: os.Getenv("HB_MODEL")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []chat.Message{{Role: "user", Content: "海珠"}}
	if _, e := c.Chat(ctx, msg, nil); e != admission.Denied {
		t.Fatal("unbound chat")
	}
	a, e := asr.NewASR(&asr.Config{})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.Transcribe(ctx, nil, ""); e != admission.Denied {
		t.Fatal("unbound audio")
	}
	v, e := vlm.NewVLM(&vlm.Config{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = v.Predict(ctx, [][]byte{{1}}, "OCR:"); e != admission.Denied {
		t.Fatal("unbound image")
	}
	r, e := rerank.NewReranker(&rerank.RerankerConfig{})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.Rerank(ctx, "one", []string{"two"}); e != admission.Denied {
		t.Fatal("unbound rerank")
	}
	b, e := embedding.NewEmbedder(embedding.Config{Dimensions: 2560}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.Embed(ctx, "one"); e != admission.Denied {
		t.Fatal("unbound embedding")
	}
}
