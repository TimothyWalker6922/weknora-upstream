// Package workspacedto translates reserved browser identifiers at the HTTP
// boundary only. Never use presentation values for authorization or storage.
package workspacedto

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/Tencent/WeKnora/internal/types"
)

const Assistant = "builtin-workspace-assistant"

// AgentInput preserves ordinary selectors for the existing authorization
// path. The workspace assistant cannot be selected from a shared tenant.
func AgentInput(id string, source uint64) (string, bool) {
	switch id {
	case Assistant:
		if source != 0 {
			return "", false
		}
		return types.BuiltinWeKnoraAssistantID, true
	case types.BuiltinWeKnoraAssistantID:
		return "", false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(id)), "builtin-") && !types.IsBuiltinAgentID(id) {
		return "", false
	}
	return id, true
}

func agent(id string) string {
	if id == types.BuiltinWeKnoraAssistantID {
		return Assistant
	}
	return id
}

func tool(name string) string {
	switch name {
	case "search_weknora_docs":
		return "search_product_docs"
	case "read_weknora_doc":
		return "read_product_doc"
	}
	return name
}

func service(name string) string {
	if name == "WeKnora" {
		return "workspace"
	}
	return name
}

func Session(row *types.Session) *types.Session {
	if row == nil || row.LastRequestState == nil {
		return row
	}
	out := *row
	state := *row.LastRequestState
	state.AgentID = agent(state.AgentID)
	out.LastRequestState = &state
	return &out
}

func Sessions(rows []*types.SessionListItem) []*types.SessionListItem {
	out := slices.Clone(rows)
	for i, row := range rows {
		if row == nil {
			continue
		}
		item := *row
		item.Session = *Session(&row.Session)
		item.IMAgentID = agent(row.IMAgentID)
		out[i] = &item
	}
	return out
}

// Leave the approval arguments, human decision, and original JSON intact.
func prompt(p *types.PendingPromptView) *types.PendingPromptView {
	if p == nil || p.Kind != types.AgentPromptKindToolApproval {
		return p
	}
	var request map[string]json.RawMessage
	if json.Unmarshal(p.Request, &request) != nil {
		return p
	}
	var name string
	if json.Unmarshal(request["service_name"], &name) != nil || name == service(name) {
		return p
	}
	request["service_name"] = json.RawMessage(`"workspace"`)
	raw, err := json.Marshal(request)
	if err != nil {
		return p
	}
	view := *p
	view.Request = types.JSON(raw)
	return &view
}

func prompts(rows []*types.PendingPromptView) []*types.PendingPromptView {
	out := slices.Clone(rows)
	for i, row := range rows {
		out[i] = prompt(row)
	}
	return out
}

func Messages(rows []*types.Message) []*types.Message {
	out := slices.Clone(rows)
	for i, row := range rows {
		if row == nil {
			continue
		}
		m := *row
		if row.Role == "assistant" {
			m.Content = referenceView(row.Content)
		}
		m.AgentID = agent(row.AgentID)
		m.PendingPrompt = prompt(row.PendingPrompt)
		m.PromptHistory = prompts(row.PromptHistory)
		m.DelegatedPrompts = prompts(row.DelegatedPrompts)
		m.AgentSteps = slices.Clone(row.AgentSteps)
		for j := range m.AgentSteps {
			step := &m.AgentSteps[j]
			step.ToolCalls = slices.Clone(step.ToolCalls)
			for k := range step.ToolCalls {
				call := &step.ToolCalls[k]
				call.Name = tool(call.Name)
				if call.Target != nil {
					target := *call.Target
					target.Name = tool(target.Name)
					target.ToolName = tool(target.ToolName)
					target.ServiceName = service(target.ServiceName)
					call.Target = &target
				}
			}
			step.Approvals = slices.Clone(step.Approvals)
			for k, a := range step.Approvals {
				step.Approvals[k].ServiceName = service(a.ServiceName)
			}
		}
		out[i] = &m
	}
	return out
}

// Stream receives a fresh response, but its Data still aliases replay events.
func Stream(response *types.StreamResponse) {
	data := response.Data
	switch response.ResponseType {
	case types.ResponseTypeToolCall, types.ResponseTypeToolResult:
		if name, ok := data["tool_name"].(string); ok && name != tool(name) {
			response.Data = maps.Clone(data)
			response.Data["tool_name"] = tool(name)
			if response.ResponseType == types.ResponseTypeToolCall && response.Content == "Calling tool: "+name {
				response.Content = "Calling tool: " + tool(name)
			}
		}
	case types.ResponseTypeToolApprovalRequired:
		if name, ok := data["service_name"].(string); ok && name != service(name) {
			response.Data = maps.Clone(data)
			response.Data["service_name"] = service(name)
		}
	case types.ResponseTypeAgentPromptRequired:
		if data["kind"] != types.AgentPromptKindToolApproval {
			return
		}
		if req, ok := data["request"].(map[string]any); ok {
			if name, ok := req["service_name"].(string); ok && name != service(name) {
				copy := maps.Clone(req)
				copy["service_name"] = service(name)
				response.Data = maps.Clone(data)
				response.Data["request"] = copy
			}
		}
	}
}
