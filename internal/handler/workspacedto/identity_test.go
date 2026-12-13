package workspacedto

import (
	"encoding/json"
	"testing"

	"github.com/Tencent/WeKnora/internal/types"
)

func TestWorkspaceSelector(t *testing.T) {
	id, ok := AgentInput(Assistant, 0)
	if !ok || id != types.BuiltinWeKnoraAssistantID {
		t.Fatal("builtin selection")
	}
	for _, input := range []string{id, "builtin-future-unknown", " " + Assistant} {
		if _, ok := AgentInput(input, 0); ok {
			t.Fatal("reserved selector accepted")
		}
	}
	if _, ok := AgentInput(Assistant, 7); ok {
		t.Fatal("shared assistant")
	}
	if v, ok := AgentInput("user-agent", 7); !ok || v != "user-agent" {
		t.Fatal("changed ordinary selection")
	}
	row := &types.Session{LastRequestState: &types.SessionLastRequestState{AgentID: id}}
	out := Sessions([]*types.SessionListItem{{Session: *row, IMAgentID: id}})
	if out[0].IMAgentID != Assistant || out[0].LastRequestState.AgentID != Assistant || row.LastRequestState.AgentID != id {
		t.Fatal("selection restore")
	}
}

func TestWorkspaceHistoryAndStream(t *testing.T) {
	const key = "search_weknora_docs"
	const want = "search_product_docs"
	const original = "WeKnora"
	p := &types.PendingPromptView{Kind: types.AgentPromptKindToolApproval, Request: types.JSON(`{"service_name":"WeKnora","args":{"service_name":"WeKnora","n":9007199254740993}}`)}
	row := &types.Message{Content: key, AgentID: types.BuiltinWeKnoraAssistantID, PendingPrompt: p,
		AgentSteps: types.AgentSteps{{ToolCalls: []types.ToolCall{{Name: key, Args: map[string]any{"tool_name": key}, Target: &types.ToolCallTarget{Name: "read_weknora_doc"}}}, Approvals: []types.ToolApprovalRecord{{ServiceName: original}}}}}
	before, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	out := Messages([]*types.Message{row})[0]
	call := out.AgentSteps[0].ToolCalls[0]
	if out.AgentID != Assistant || call.Name != want || call.Target.Name != "read_product_doc" || call.Args["tool_name"] != key || out.Content != key || out.AgentSteps[0].Approvals[0].ServiceName != "workspace" {
		t.Fatal("history mapping")
	}
	if string(out.PendingPrompt.Request) != `{"args":{"service_name":"WeKnora","n":9007199254740993},"service_name":"workspace"}` {
		t.Fatal("approval payload")
	}
	after, err := json.Marshal(row)
	if err != nil || string(after) != string(before) {
		t.Fatal("history mutated")
	}
	for _, kind := range []types.ResponseType{types.ResponseTypeToolCall, types.ResponseTypeToolResult} {
		data := map[string]any{"tool_name": key, "output": key}
		r := &types.StreamResponse{ResponseType: kind, Data: data, Content: "Calling tool: " + key}
		Stream(r)
		if r.Data["tool_name"] != want || data["tool_name"] != key || r.Data["output"] != key {
			t.Fatal("stream mapping")
		}
		if (r.Content == "Calling tool: "+want) != (kind == types.ResponseTypeToolCall) {
			t.Fatal("unexpected body change")
		}
	}
}

func TestWorkspaceLegacyReferences(t *testing.T) {
	for _, kind := range []string{"kb", "doc", "chunk"} {
		old := "weknora://" + kind + "/a-1"
		current := "native://" + kind + "/a-1"
		input := "查看 " + old + " [原件](" + old + ")，" + current
		row := &types.Message{Role: "assistant", Content: input}
		if got := Messages([]*types.Message{row})[0].Content; got != "查看 "+current+" [原件]("+current+")，"+current {
			t.Fatal(got)
		}
		if row.Content != input {
			t.Fatal("changed original reply")
		}
		row.Role = "user"
		if Messages([]*types.Message{row})[0].Content != input {
			t.Fatal("changed user content")
		}
		for _, s := range []string{"`" + old + "`", "~~~\n" + old + "\n~~~", "<code>" + old + "</code>", "[" + old + "](https://example.invalid)", "https://example.invalid/?query=" + old, old + "/nested", old + "?other"} {
			if referenceView(s) != s {
				t.Fatal("unexpected change", s)
			}
		}
	}
}
