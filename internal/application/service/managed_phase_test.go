package service

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Tencent/WeKnora/internal/event"
	"github.com/Tencent/WeKnora/internal/models/chat"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/stretchr/testify/require"
)

// Uses the upstream scheduler and owner restoration. The QA callback
// deliberately has no tool permissions or external write capabilities.
func TestManagedAutomationPhase(t *testing.T) {
	if os.Getenv("HB_MODEL") == "" {
		t.Skip("requires isolated platform")
	}
	f := newAutomationFixture(t)
	a := f.create(t, types.AutomationPatch{Instruction: ptr("海珠")})
	run, e := f.svc.RunNow(f.ctx, a.ID)
	require.NoError(t, e)
	c, e := chat.NewChat(&chat.ChatConfig{ModelID: os.Getenv("HB_MODEL")}, nil)
	require.NoError(t, e)
	f.sessions.run = func(ctx context.Context, q *types.QARequest, bus *event.EventBus) error {
		if _, e := os.NewFile(3, "observed").WriteString(run.ID + "\n"); e != nil {
			return e
		}
		if _, e := os.NewFile(4, "ready").Read(make([]byte, 1)); e != nil {
			return e
		}
		out, e := c.Chat(ctx, []chat.Message{{Role: "user", Content: q.Query}}, nil)
		if e != nil {
			return e
		}
		next, e := c.Chat(ctx, []chat.Message{{Role: "user", Content: out.Content}}, nil)
		if e != nil {
			return e
		}
		return complete(ctx, bus, event.AgentCompleteData{FinalAnswer: next.Content})
	}
	f.svc.tick(f.ctx)
	var done types.AutomationRun
	require.Eventually(t, func() bool {
		if len(f.svc.slots) != 0 {
			return false
		}
		return f.db.Where("id = ?", run.ID).First(&done).Error == nil && done.Status != types.AutomationRunQueued && done.Status != types.AutomationRunRunning
	}, 50*time.Second, 50*time.Millisecond)
	require.Equal(t, types.AutomationRunSucceeded, done.Status)
	require.Equal(t, "助手", done.Answer)
}
