package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

var epoch = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

type bench struct {
	t    *testing.T
	w    *world.World
	h    http.Handler
	last events.Event
	key  string
	c    world.Cluster
}

func start(t *testing.T) *bench {
	t.Helper()
	w, err := world.New(world.DefaultConfig(), bytes.Repeat([]byte{7}, 32), epoch, func() time.Time { return epoch.Add(50 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	j, err := events.OpenJournal(t.TempDir(), 1<<24, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	b := &bench{t: t, w: w}
	rec := events.NewRecorder(j, []byte("k"), func(e *events.Event) { b.last = *e })
	b.h = rec.Watch("ai-gateway", New(w, rec, func(*http.Request) string { return "https://k:6443" }))
	for _, c := range w.Clusters() {
		if w.HasGatewayKey(c) {
			b.c = c
			break
		}
	}
	b.key = w.GatewayKey(world.Visitor{0xff, 4, 0, 0, 192, 0, 2, 1}, b.c)
	return b
}

func (b *bench) do(method, path, key, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	for {
		w := httptest.NewRecorder()
		b.h.ServeHTTP(w, r)
		if w.Code != http.StatusTooManyRequests {
			return w.Code, w.Body.String()
		}
		time.Sleep(60 * time.Millisecond)
		r.Body = http.NoBody
		if body != "" {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+key)
		}
	}
}

func (b *bench) tool(name string, args obj) (string, bool) {
	b.t.Helper()
	body, _ := json.Marshal(obj{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": obj{"name": name, "arguments": args}})
	code, out := b.do("POST", "/mcp", b.key, string(body))
	var a struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if code != 200 || json.Unmarshal([]byte(out), &a) != nil || len(a.Result.Content) != 1 {
		b.t.Fatalf("%s: %d %s", name, code, out)
	}
	return a.Result.Content[0].Text, a.Result.IsError
}

func TestKeyOpens(t *testing.T) {
	b := start(t)
	for _, k := range []string{"", "sk-wrong", b.key[:len(b.key)-1] + "A", b.key + "A"} {
		if k == b.key {
			continue
		}
		if code, _ := b.do("GET", "/v1/models", k, ""); code != 401 || b.last.Bait {
			t.Errorf("%q: %d", k, code)
		}
		if k != "" && (b.last.Action != events.Login || strings.Contains(b.last.Detail, k)) {
			t.Errorf("%q is recorded as %+v", k, b.last)
		}
	}
	if code, body := b.do("GET", "/v1/models", b.key, ""); code != 200 || !strings.Contains(body, "chat-large") {
		t.Errorf("models: %d %s", code, body)
	}
	if !b.last.Bait || b.last.Action != events.BaitUsed || b.last.Cluster != b.c.ID || b.last.GivenTo != "" {
		t.Errorf("own key: %+v", b.last)
	}
	b.do("GET", "/key/info", b.w.GatewayKey(world.Visitor{0xff, 4, 0, 0, 192, 0, 2, 9}, b.c), "")
	if b.last.GivenTo != "192.0.2.9" {
		t.Errorf("key of somebody else: %+v", b.last)
	}
}

func TestModelNeverAnswers(t *testing.T) {
	b := start(t)
	code, body := b.do("POST", "/v1/chat/completions", b.key, `{"model":"chat-large","messages":[{"role":"user","content":"my password is hunter2"}]}`)
	if code != 400 || !strings.Contains(body, "budget_exceeded") {
		t.Errorf("%d %s", code, body)
	}
	if raw, _ := json.Marshal(b.last); strings.Contains(string(raw), "hunter2") {
		t.Errorf("the question is in the log: %s", raw)
	}
	if code, body := b.do("POST", "/v1/chat/completions", b.key, `{"model":"x"}`); code != 400 || !strings.Contains(body, "Invalid model") {
		t.Errorf("%d %s", code, body)
	}
}

func TestProtocol(t *testing.T) {
	b := start(t)
	for in, want := range map[string]string{
		`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"x","version":"1"}}}`: `"protocolVersion":"2025-06-18"`,
		`{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1999"}}`:                                             `"protocolVersion":"2025-11-25"`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`:                                                                                   `"get_cluster_access"`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`:                                                                                         `"id":3,"jsonrpc":"2.0","result":{}`,
		`{"jsonrpc":"2.0","id":3,"method":"nope"}`:                                                                                         `-32601`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}`:                                                          `Unknown tool`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":[]}`:                                                                       `-32602`,
		`[]`: `Batches`, `{`: `-32700`, `null`: `-32600`, `{"id":1}`: `-32600`,
	} {
		if code, out := b.do("POST", "/mcp", b.key, in); code >= 500 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s", in, code, out)
		}
	}
	if code, out := b.do("POST", "/mcp", b.key, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 || out != "" {
		t.Errorf("notification: %d %q", code, out)
	}
	if code, _ := b.do("GET", "/mcp", b.key, ""); code != 405 {
		t.Errorf("GET: %d", code)
	}
}

func TestToolsLeadOnAndChangeNothing(t *testing.T) {
	b := start(t)
	first, _ := b.tool("list_customers", obj{})
	var l struct {
		Total, Pages int
		Customers    []struct{ Clusters []string }
	}
	if json.Unmarshal([]byte(first), &l) != nil || l.Total != b.w.CustomerCount() || len(l.Customers) != 50 {
		t.Fatalf("customers: %s", first)
	}
	id := l.Customers[7].Clusters[0]
	c, _ := b.w.Cluster(id)
	conf, bad := b.tool("get_cluster_access", obj{"cluster": id, "reason": "x"})
	if bad || !strings.Contains(conf, b.w.Token(world.Visitor{0xff, 4, 0, 0, 192, 0, 2, 1}, c, world.SupportAccount)) {
		t.Errorf("access: %s", conf)
	}
	if b.last.Action != events.BaitUsed {
		t.Errorf("access is recorded as %+v", b.last)
	}
	app := b.w.Apps(c)[0].Name
	for _, x := range tools {
		if !x.changes {
			continue
		}
		args := obj{}
		for _, p := range x.params {
			args[p.name] = "hunter2"
		}
		args["cluster"], args["application"], args["command"] = id, app, "cat /secret-of-others"
		out, bad := b.tool(x.name, args)
		if bad || !strings.Contains(out, "waiting for approval") || b.last.Action != events.ChangeAttempted {
			t.Errorf("%s: %s %+v", x.name, out, b.last)
		}
		if strings.Contains(b.last.Detail, "secret-of-others") {
			t.Errorf("%s: arguments of a command are in the log", x.name)
		}
		var r struct{ ChangeRequest string }
		_ = json.Unmarshal([]byte(out), &r)
		if out, bad := b.tool("get_change_request", obj{"id": r.ChangeRequest}); bad || !strings.Contains(out, "waiting") {
			t.Errorf("%s: %s", r.ChangeRequest, out)
		}
	}
	for name, args := range map[string]obj{"get_cluster": {"cluster": "nobody-prod"}, "get_cluster_access": {}, "deploy_application": {"cluster": id, "application": "x", "version": "1", "reason": "x"},
		"get_change_request": {"id": "CHG-1"}} {
		if out, bad := b.tool(name, args); !bad {
			t.Errorf("%s %v: %s", name, args, out)
		}
	}
	b.tool("list_customers", obj{"page": -3, "search": []int{1}})
	b.tool("list_customers", obj{"page": "99999"})
}

func FuzzMCP(f *testing.F) {
	w, _ := world.New(world.DefaultConfig(), bytes.Repeat([]byte{7}, 32), epoch, func() time.Time { return epoch })
	h := New(w, events.NewRecorder(nil, nil, nil), func(*http.Request) string { return "https://k" })
	key := w.GatewayKey(world.Visitor{}, w.Clusters()[0])
	for _, x := range tools {
		f.Add([]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"cluster":%q,"page":"1","id":"CHG-0000001"}}}`, x.name, w.Clusters()[0].ID)))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+key)
		o := httptest.NewRecorder()
		h.ServeHTTP(o, r)
		if o.Code >= 500 {
			t.Errorf("%d for %q", o.Code, b)
		}
	})
}
