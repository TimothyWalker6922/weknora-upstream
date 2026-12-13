package chat

import (
	"context"
	"github.com/Tencent/WeKnora/internal/models/admission"
	"github.com/Tencent/WeKnora/internal/types"
	"reflect"
)

type managed struct{ admission.Model }

func (m managed) Chat(ctx context.Context, msg []Message, o *ChatOptions) (*types.ChatResponse, error) {
	var n int
	if o != nil {
		if !reflect.DeepEqual(*o, ChatOptions{MaxTokens: o.MaxTokens, MaxCompletionTokens: o.MaxCompletionTokens}) {
			return nil, admission.Denied
		}
		n = o.MaxCompletionTokens
		if n == 0 {
			n = o.MaxTokens
		}
	}
	var messages []map[string]string
	for _, v := range msg {
		if !reflect.DeepEqual(v, Message{Role: v.Role, Content: v.Content}) {
			return nil, admission.Denied
		}
		messages = append(messages, map[string]string{"role": v.Role, "content": v.Content})
	}
	out, err := m.Call(ctx, "llm", map[string]any{"messages": messages, "max_tokens": n})
	if err != nil || out.Content == "" {
		return nil, admission.Denied
	}
	return &types.ChatResponse{Content: out.Content}, nil
}
func (m managed) ChatStream(context.Context, []Message, *ChatOptions) (<-chan types.StreamResponse, error) {
	return nil, admission.Denied
}
