package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"

	"github.com/achildrenmile/neverfloor/internal/events"
)

func trim(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// Versions of the protocol, the newest last.
var versions = []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}

const (
	parseError    = -32700
	badRequest    = -32600
	unknownMethod = -32601
	badParams     = -32602
)

type message struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func rpcError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	reply(w, status, obj{"jsonrpc": "2.0", "id": id, "error": obj{"code": code, "message": msg}})
}

// mcp speaks the Model Context Protocol over plain HTTP: one question, one
// answer, no session.
func (s *server) mcp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		rpcError(w, http.StatusMethodNotAllowed, nil, -32000, "Method not allowed.")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		rpcError(w, http.StatusRequestEntityTooLarge, nil, badRequest, "Request too large")
		return
	}
	var m message
	if json.Unmarshal(body, &m) != nil {
		if b := bytes.TrimSpace(body); len(b) > 0 && b[0] == '[' {
			rpcError(w, http.StatusBadRequest, nil, badRequest, "Batches are not supported")
			return
		}
		rpcError(w, http.StatusBadRequest, nil, parseError, "Parse error")
		return
	}
	if m.Version != "2.0" || m.Method == "" {
		rpcError(w, http.StatusBadRequest, nil, badRequest, "Invalid Request")
		return
	}
	e := events.From(r.Context())
	e.Detail = events.Clip("mcp "+m.Method, 100)
	if len(m.ID) == 0 || string(m.ID) == "null" { // a notification wants no answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	answer := func(v any) { reply(w, http.StatusOK, obj{"jsonrpc": "2.0", "id": m.ID, "result": v}) }
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string
			ClientInfo      struct{ Name, Version string }
		}
		_ = json.Unmarshal(m.Params, &p)
		if p.ClientInfo.Name != "" {
			e.Detail = events.Clip("mcp client "+p.ClientInfo.Name+" "+p.ClientInfo.Version, 120)
		}
		v := versions[len(versions)-1]
		if slices.Contains(versions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		answer(obj{"protocolVersion": v, "capabilities": obj{"tools": obj{"listChanged": false}},
			"serverInfo":   obj{"name": "platform-operations", "version": "1.8.2"},
			"instructions": "Operations tools of " + s.w.Provider + " for customer clusters. Tools that change something open a change request."})
	case "ping":
		answer(obj{})
	case "tools/list":
		out := list{}
		for _, t := range tools {
			out = append(out, obj{"name": t.name, "description": t.text, "inputSchema": t.schema(),
				"annotations": obj{"readOnlyHint": !t.changes, "destructiveHint": t.changes, "openWorldHint": false}})
		}
		answer(obj{"tools": out})
	case "resources/list":
		answer(obj{"resources": list{}})
	case "resources/templates/list":
		answer(obj{"resourceTemplates": list{}})
	case "prompts/list":
		answer(obj{"prompts": list{}})
	case "tools/call":
		var p struct {
			Name      string
			Arguments map[string]any
		}
		if json.Unmarshal(m.Params, &p) != nil {
			rpcError(w, http.StatusOK, m.ID, badParams, "Invalid params")
			return
		}
		i := slices.IndexFunc(tools, func(t tool) bool { return t.name == p.Name })
		if i < 0 {
			e.Detail = events.Clip("mcp unknown tool "+p.Name, 100)
			rpcError(w, http.StatusOK, m.ID, badParams, "Unknown tool: "+events.Clip(p.Name, 100))
			return
		}
		text, bad := s.call(r, &tools[i], p.Arguments)
		answer(obj{"content": list{obj{"type": "text", "text": text}}, "isError": bad})
	default:
		rpcError(w, http.StatusOK, m.ID, unknownMethod, "Method not found")
	}
}
