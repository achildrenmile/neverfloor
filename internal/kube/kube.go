// Package kube imitates the API of the Kubernetes clusters of all customers.
// kubectl can read from it. It runs nothing and changes nothing.
package kube

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

type server struct {
	w    *world.World
	rec  *events.Recorder
	base func(*http.Request) string
	ai   func(*http.Request) string
	ca   []byte
	hold time.Duration // how long a watch stays open
}

// New returns the decoy. base and ai give the addresses of this API and of the
// AI gateway as a visitor reaches them, ca is the certificate that stands in the kubeconfigs.
func New(w *world.World, rec *events.Recorder, base, ai func(*http.Request) string, ca []byte) http.Handler {
	return &server{w: w, rec: rec, base: base, ai: ai, ca: ca, hold: time.Minute}
}

func sortedKeys(m obj) []string { return slices.Sorted(maps.Keys(m)) }

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	o, ok := v.(obj)
	if !ok || o["kind"] == nil {
		_ = json.NewEncoder(w).Encode(v)
		return
	}
	// The real one writes its fields in the order of its types.
	var b bytes.Buffer
	sep := byte('{')
	field := func(k string) {
		x, err := json.Marshal(o[k])
		if err != nil {
			return
		}
		b.WriteByte(sep)
		fmt.Fprintf(&b, "%q:", k)
		b.Write(x)
		sep = ','
	}
	for _, k := range fieldOrder {
		if _, ok := o[k]; ok {
			field(k)
		}
	}
	for _, k := range sortedKeys(o) {
		if !slices.Contains(fieldOrder, k) {
			field(k)
		}
	}
	b.WriteString("}\n")
	_, _ = w.Write(b.Bytes())
}

var fieldOrder = []string{"kind", "apiVersion", "metadata", "spec", "status", "message", "reason", "details", "code", "groupVersion"}

func status(w http.ResponseWriter, code int, reason, msg string, details obj) {
	o := obj{"kind": "Status", "apiVersion": "v1", "metadata": obj{}, "status": "Failure", "message": msg, "code": code}
	if reason != "" {
		o["reason"] = reason
	}
	if details != nil {
		o["details"] = details
	}
	reply(w, code, o)
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e := events.From(r.Context())
	h := w.Header()
	h.Set("Audit-Id", s.w.UID("audit", strconv.FormatInt(time.Now().UnixNano(), 10)))
	h.Set("Cache-Control", "no-cache, private")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Kubernetes-Pf-Flowschema-Uid", s.w.UID("flow schema"))
	h.Set("X-Kubernetes-Pf-Prioritylevel-Uid", s.w.UID("priority level"))

	path := r.URL.Path
	var c world.Cluster
	inside := false
	if rest, ok := strings.CutPrefix(path, "/clusters/"); ok {
		id, tail, _ := strings.Cut(rest, "/")
		if c, inside = s.w.Cluster(id); !inside {
			http.Error(w, "404 page not found", http.StatusNotFound)
			return
		}
		path = "/" + tail
		e.Cluster = c.ID
	}

	var acc world.Account
	if auth := r.Header.Get("Authorization"); auth != "" {
		ok := false
		if acc, ok = s.noteToken(auth, e, c, inside); !ok {
			status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized", nil)
			return
		}
	}

	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch path {
	case "/version", "/version/":
		if read {
			reply(w, http.StatusOK, s.version())
			return
		}
	case "/healthz", "/livez", "/readyz":
		if read {
			h.Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "ok")
			return
		}
	}
	user := acc.User()
	if acc == (world.Account{}) {
		user = "system:anonymous"
	}
	q := parse(path)
	if user == "system:anonymous" {
		if !read {
			e.Raise(events.ChangeAttempted)
		}
		s.forbid(w, r, user, q, path)
		return
	}
	v := &view{w: s.w, c: c, who: e.Who(), base: s.base(r), ai: s.ai(r), ca: s.ca, now: s.w.Now(), apps: s.w.Apps(c), table: wantsTable(r)}
	s.serve(w, r, v, acc, q, path, read)
}

// noteToken records a token somebody brings along. It is valid only inside its cluster.
func (s *server) noteToken(auth string, e *events.Event, c world.Cluster, inside bool) (acc world.Account, ok bool) {
	kind, token, _ := strings.Cut(auth, " ")
	var to world.Visitor
	if inside && strings.EqualFold(kind, "Bearer") {
		acc, to, ok = s.w.CheckToken(c, strings.TrimSpace(token))
	}
	if !ok {
		e.Raise(events.Login)
		if token == "" {
			token = kind
		}
		e.Detail = events.Scheme(kind) + " " + s.rec.Mask(token)
		return acc, false
	}
	e.Raise(events.BaitUsed)
	e.Bait, e.Account = true, acc.User()
	if to != e.Who() {
		e.GivenTo = to.String()
	}
	return acc, true
}

// Check notes the token of a request that the decoy does not answer itself. The
// event names the cluster; without one, as hints do not ask for it, the token
// itself says where it belongs.
func (s *server) Check(r *http.Request, e *events.Event) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return
	}
	c, inside := s.w.Cluster(e.Cluster)
	if !inside {
		_, token, _ := strings.Cut(auth, " ")
		c, _, _, inside = s.w.FindToken(strings.TrimSpace(token))
	}
	if _, ok := s.noteToken(auth, e, c, inside); ok {
		e.Cluster = c.ID
	}
}

var _ events.Checker = (*server)(nil)

func (s *server) version() obj {
	major, rest, _ := strings.Cut(strings.TrimPrefix(s.w.KubeVersion, "v"), ".")
	minor, _, _ := strings.Cut(rest, ".")
	commit := s.w.Hex(40, "kubernetes commit")
	if s.w.KubeVersion == "v1.32.6" {
		commit = "036f7ed3f1f4a2d97a654269a98ad7be7d460db6" // the one of that release
	}
	return obj{"major": major, "minor": minor, "gitVersion": s.w.KubeVersion, "gitCommit": commit,
		"gitTreeState": "clean", "buildDate": "2025-06-17T18:32:14Z", "goVersion": "go1.23.10", "compiler": "gc", "platform": "linux/amd64"}
}

// request is a path of the API, taken apart.
type request struct {
	api                                bool // below /api/v1 or /apis/<group>/v1
	group, ns, resource, name, sub     string
	discovery, unknownVersion, tooDeep bool
}

func parse(path string) (q request) {
	p := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(p) >= 2 && p[0] == "api":
		q.api, q.unknownVersion, p = true, p[1] != "v1", p[2:]
	case len(p) >= 3 && p[0] == "apis":
		q.api, q.group, q.unknownVersion, p = true, p[1], p[2] != "v1" || !slices.Contains(groups, p[1]), p[3:]
	default:
		return q
	}
	if len(p) == 0 {
		q.discovery = true
		return q
	}
	if p[0] == "watch" && len(p) > 1 {
		p = p[1:]
	}
	// /namespaces/x/pods asks for pods, /namespaces/x for the namespace itself.
	if p[0] == "namespaces" && len(p) > 2 && p[2] != "status" && p[2] != "finalize" {
		q.ns, p = p[1], p[2:]
	}
	q.resource = p[0]
	if len(p) > 1 {
		q.name = p[1]
	}
	if len(p) > 2 {
		q.sub = p[2]
	}
	q.tooDeep = len(p) > 3 && q.sub != "proxy"
	return q
}

// tell puts a request into words for the report.
func (q request) tell(verb string) string {
	what := q.resource
	if q.sub != "" {
		what += "/" + q.sub
	}
	where := strings.Trim(q.ns+"/"+q.name, "/")
	if where == "" && verb == "list" {
		where = "everywhere"
	}
	return events.Clip(strings.TrimSpace(verb+" "+what+" "+where), 200)
}

func verb(r *http.Request, q request) string {
	switch r.Method {
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodPatch:
		return "patch"
	case http.MethodDelete:
		if q.name == "" {
			return "deletecollection"
		}
		return "delete"
	}
	switch {
	case q.sub == "exec" || q.sub == "attach" || q.sub == "portforward":
		return "create"
	case q.name != "":
		return "get"
	case watching(r.URL.Query()):
		return "watch"
	}
	return "list"
}

func watching(v url.Values) bool { return v.Get("watch") == "true" || v.Get("watch") == "1" }

func (s *server) forbid(w http.ResponseWriter, r *http.Request, user string, q request, path string) {
	if !q.api || q.resource == "" {
		status(w, http.StatusForbidden, "Forbidden", fmt.Sprintf("forbidden: User %q cannot %s path %q", user, strings.ToLower(r.Method), path), obj{})
		return
	}
	full, res := q.resource, q.resource
	if q.sub != "" {
		full += "/" + q.sub
	}
	if q.group != "" {
		res += "." + q.group
	}
	where := " at the cluster scope"
	if q.ns != "" {
		where = fmt.Sprintf(" in the namespace %q", q.ns)
	}
	what := res + " is forbidden"
	details := obj{"kind": q.resource}
	if q.group != "" {
		details["group"] = q.group
	}
	if q.name != "" {
		what = fmt.Sprintf("%s %q is forbidden", res, q.name)
		details["name"] = q.name
	}
	status(w, http.StatusForbidden, "Forbidden", fmt.Sprintf("%s: User %q cannot %s resource %q in API group %q%s",
		what, user, verb(r, q), full, q.group, where), details)
}

func missing(w http.ResponseWriter) {
	status(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource", obj{})
}

func (s *server) serve(w http.ResponseWriter, r *http.Request, v *view, acc world.Account, q request, path string, read bool) {
	e := events.From(r.Context())
	if !q.api {
		if !read {
			e.Raise(events.ChangeAttempted)
			s.forbid(w, r, acc.User(), q, path)
			return
		}
		s.topDiscovery(w, r, path)
		return
	}
	if q.unknownVersion || q.tooDeep {
		missing(w)
		return
	}
	if q.discovery {
		if !read {
			status(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource", obj{})
			return
		}
		reply(w, http.StatusOK, discovery(q.group))
		return
	}
	if rv := find(reviews, q.group, q.resource); rv != nil {
		if r.Method != http.MethodPost {
			status(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource", obj{})
			return
		}
		s.review(w, r, rv, acc)
		return
	}
	res := find(resources, q.group, q.resource)
	if res == nil {
		missing(w)
		return
	}
	if vb := verb(r, q); vb != "get" && vb != "list" && vb != "watch" {
		e.Raise(events.ChangeAttempted)
		e.Detail = q.tell(vb)
		s.forbid(w, r, acc.User(), q, path)
		return
	}
	e.Detail = q.tell(verb(r, q))
	if res.list == nil || q.sub != "" && q.sub != "status" && q.sub != "log" && q.sub != "scale" {
		s.forbid(w, r, acc.User(), q, path)
		return
	}
	items := res.list(v)
	slices.SortFunc(items, func(a, b obj) int { // the real API sorts by its storage key
		return cmp.Or(strings.Compare(text(a, "metadata", "namespace"), text(b, "metadata", "namespace")),
			strings.Compare(text(a, "metadata", "name"), text(b, "metadata", "name")))
	})
	if q.name != "" {
		for _, o := range items {
			if text(o, "metadata", "name") != q.name || text(o, "metadata", "namespace") != q.ns {
				continue
			}
			s.note(e, res, []obj{o}, r)
			switch {
			case q.sub == "log" && res.plural == "pods":
				s.logs(w, r, v, o)
			case q.sub == "log" || q.sub == "scale":
				missing(w)
			case wantsTable(r):
				reply(w, http.StatusOK, table(v, res, []obj{o}, ""))
			default:
				v.noteHint(e, r, []obj{o})
				reply(w, http.StatusOK, typed(res, o))
			}
			return
		}
		full := res.plural
		details := obj{"name": q.name, "kind": res.plural}
		if res.group != "" {
			full += "." + res.group
			details["group"] = res.group
		}
		status(w, http.StatusNotFound, "NotFound", fmt.Sprintf("%s %q not found", full, q.name), details)
		return
	}
	params := r.URL.Query()
	match, err := selector(params)
	if err != nil {
		status(w, http.StatusBadRequest, "BadRequest", err.Error(), nil)
		return
	}
	picked := make([]obj, 0, len(items))
	for _, o := range items {
		if (q.ns == "" || text(o, "metadata", "namespace") == q.ns) && match(o) {
			picked = append(picked, o)
		}
	}
	if watching(params) {
		s.wait(w, r)
		return
	}
	s.note(e, res, picked, r)
	if wantsTable(r) {
		reply(w, http.StatusOK, table(v, res, picked, v.version(v.now)))
		return
	}
	v.noteHint(e, r, picked)
	out := make(list, len(picked))
	for i, o := range picked {
		out[i] = o
	}
	reply(w, http.StatusOK, obj{"kind": res.kind + "List", "apiVersion": res.apiVersion(),
		"metadata": obj{"resourceVersion": v.version(v.now)}, "items": out})
}

// note records which secrets somebody has seen. A table shows names only.
func (s *server) note(e *events.Event, res *resource, seen []obj, r *http.Request) {
	if res.plural != "secrets" || len(seen) == 0 || wantsTable(r) {
		return
	}
	e.Raise(events.BaitServed)
	names := make([]string, 0, len(seen))
	for _, o := range seen {
		names = append(names, text(o, "metadata", "namespace")+"/"+text(o, "metadata", "name"))
	}
	e.Detail = events.Clip("read secrets "+strings.Join(names, " "), 400)
}

// noteHint records that one of these objects goes out with a hint.
func (v *view) noteHint(e *events.Event, r *http.Request, shown []obj) {
	if r.Method == http.MethodHead || !v.w.HintsOn() {
		return // an answer to HEAD has no body
	}
	code := v.w.HintCode(v.who, world.HintAnnotation)
	for _, o := range shown {
		if strings.Contains(text(o, "metadata", "annotations", world.HintAnnotationName), code) {
			e.Hint = world.HintAnnotation.String()
			return
		}
	}
}

func typed(res *resource, o obj) obj {
	return with(with(o, "kind", res.kind), "apiVersion", res.apiVersion())
}

func wantsTable(r *http.Request) bool {
	for _, a := range strings.Split(r.Header.Get("Accept"), ",") {
		if strings.Contains(a, "as=Table") && strings.Contains(a, "application/json") {
			return true
		}
	}
	return false
}

func table(v *view, res *resource, items []obj, version string) obj {
	cols := make(list, len(res.columns))
	for i, c := range res.columns {
		def := obj{"name": c.name, "type": "string", "format": "", "description": "", "priority": 0}
		if c.wide {
			def["priority"] = 1
		}
		if c.name == "Name" {
			def["format"] = "name"
		}
		cols[i] = def
	}
	rows := make(list, len(items))
	for i, o := range items {
		cells := make(list, len(res.columns))
		for j, c := range res.columns {
			cells[j] = c.cell(v, o)
		}
		rows[i] = obj{"cells": cells, "object": obj{"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1", "metadata": o["metadata"]}}
	}
	m := obj{}
	if version != "" {
		m["resourceVersion"] = version
	}
	return obj{"kind": "Table", "apiVersion": "meta.k8s.io/v1", "metadata": m, "columnDefinitions": cols, "rows": rows}
}

// selector understands the label and field selectors people use by hand.
func selector(p url.Values) (func(obj) bool, error) {
	type rule struct {
		key, value string
		not, any   bool
	}
	var labels, fields []rule
	read := func(in string) (out []rule) {
		for _, t := range strings.Split(in, ",") {
			t = strings.TrimSpace(t)
			if k, v, ok := strings.Cut(t, "!="); ok {
				out = append(out, rule{key: strings.TrimSpace(k), value: strings.TrimSpace(v), not: true})
			} else if k, v, ok := strings.Cut(strings.Replace(t, "==", "=", 1), "="); ok {
				out = append(out, rule{key: strings.TrimSpace(k), value: strings.TrimSpace(v)})
			} else if t != "" {
				out = append(out, rule{key: strings.TrimPrefix(t, "!"), not: strings.HasPrefix(t, "!"), any: true})
			}
		}
		return out
	}
	for _, name := range []string{"labelSelector", "fieldSelector"} {
		if strings.Count(p.Get(name), ",") > 30 {
			return nil, errors.New("invalid selector: too many requirements")
		}
	}
	labels, fields = read(p.Get("labelSelector")), read(p.Get("fieldSelector"))
	for _, f := range fields {
		if f.any {
			return nil, fmt.Errorf("invalid selector: '%s'; can't understand '%s'", events.Clip(p.Get("fieldSelector"), 200), events.Clip(f.key, 200))
		}
	}
	return func(o obj) bool {
		l, _ := at(o, "metadata", "labels").(obj)
		for _, x := range labels {
			v, has := l[x.key]
			if (has && (x.any || v == x.value)) == x.not {
				return false
			}
		}
		for _, x := range fields {
			var path []any
			for _, k := range strings.Split(x.key, ".") {
				path = append(path, k)
			}
			if (text(o, path...) == x.value) == x.not {
				return false
			}
		}
		return true
	}, nil
}

// wait holds a watch open. Nothing changes while somebody looks.
func (s *server) wait(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.hold + 10*time.Second))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()
	select {
	case <-r.Context().Done():
	case <-time.After(s.hold):
	}
}

func (s *server) topDiscovery(w http.ResponseWriter, r *http.Request, path string) {
	switch strings.TrimSuffix(path, "/") {
	case "":
		reply(w, http.StatusOK, obj{"paths": list{"/api", "/api/v1", "/apis", "/healthz", "/livez", "/readyz", "/version"}})
	case "/api":
		reply(w, http.StatusOK, obj{"kind": "APIVersions", "versions": list{"v1"},
			"serverAddressByClientCIDRs": list{obj{"clientCIDR": "0.0.0.0/0", "serverAddress": strings.TrimPrefix(s.base(r), "https://")}}})
	case "/apis":
		var gs list
		for _, g := range groups {
			gs = append(gs, group(g))
		}
		reply(w, http.StatusOK, obj{"kind": "APIGroupList", "apiVersion": "v1", "groups": gs})
	default:
		if g, ok := strings.CutPrefix(strings.TrimSuffix(path, "/"), "/apis/"); ok && slices.Contains(groups, g) {
			o := group(g)
			o["kind"], o["apiVersion"] = "APIGroup", "v1"
			reply(w, http.StatusOK, o)
			return
		}
		missing(w)
	}
}

func group(g string) obj {
	v := obj{"groupVersion": g + "/v1", "version": "v1"}
	return obj{"name": g, "versions": list{v}, "preferredVersion": v}
}

func discovery(g string) obj {
	out := list{}
	for _, r := range resources {
		if r.group != g {
			continue
		}
		o := obj{"name": r.plural, "singularName": r.singular, "namespaced": r.namespaced, "kind": r.kind,
			"verbs": list{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}}
		if r.short != nil {
			o["shortNames"] = r.short
		}
		switch r.plural {
		case "configmaps", "events", "nodes", "persistentvolumeclaims", "persistentvolumes", "secrets", "serviceaccounts", "namespaces":
		default:
			o["categories"] = list{"all"}
			if r.group == "networking.k8s.io" || r.group == "rbac.authorization.k8s.io" {
				delete(o, "categories")
			}
		}
		out = append(out, o)
		if r.plural == "pods" {
			for _, sub := range []string{"attach", "exec", "log", "portforward"} {
				verbs := list{"create", "get"}
				if sub == "log" {
					verbs = list{"get"}
				}
				out = append(out, obj{"name": "pods/" + sub, "singularName": "", "namespaced": true, "kind": "Pod", "verbs": verbs})
			}
		}
	}
	for _, r := range reviews {
		if r.group == g {
			out = append(out, obj{"name": r.plural, "singularName": r.singular, "namespaced": false, "kind": r.kind, "verbs": list{"create"}})
		}
	}
	gv := "v1"
	if g != "" {
		gv = g + "/v1"
	}
	return obj{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": gv, "resources": out}
}

func readable() (rules list) {
	byGroup := map[string]list{}
	for _, r := range resources {
		if r.list != nil {
			byGroup[r.group] = append(byGroup[r.group], r.plural)
		}
	}
	byGroup[""] = append(byGroup[""], "pods/log")
	for _, g := range append([]string{""}, groups...) {
		if byGroup[g] != nil {
			rules = append(rules, obj{"verbs": list{"get", "list", "watch"}, "apiGroups": list{g}, "resources": byGroup[g]})
		}
	}
	return rules
}

func (s *server) review(w http.ResponseWriter, r *http.Request, rv *resource, acc world.Account) {
	body, err := io.ReadAll(r.Body)
	var in question
	if err == nil {
		in, err = ask(rv.plural, body)
	}
	if err != nil {
		status(w, http.StatusBadRequest, "BadRequest", "the object provided is unrecognized", nil)
		return
	}
	out := obj{"kind": rv.kind, "apiVersion": rv.apiVersion(), "metadata": obj{}}
	groupsOf := list{"system:serviceaccounts", "system:serviceaccounts:" + acc.Namespace, "system:authenticated"}
	switch rv.plural {
	case "selfsubjectreviews":
		out["status"] = obj{"userInfo": obj{"username": acc.User(), "uid": s.w.UID("account", events.From(r.Context()).Cluster, acc.Namespace, acc.Name), "groups": groupsOf}}
	case "selfsubjectrulesreviews":
		out["spec"] = obj{"namespace": in.Spec.Namespace}
		out["status"] = obj{"incomplete": false, "resourceRules": append(list{
			obj{"verbs": list{"create"}, "apiGroups": list{"authorization.k8s.io"}, "resources": list{"selfsubjectaccessreviews", "selfsubjectrulesreviews"}},
			obj{"verbs": list{"create"}, "apiGroups": list{"authentication.k8s.io"}, "resources": list{"selfsubjectreviews"}}}, readable()...),
			"nonResourceRules": list{obj{"verbs": list{"get"}, "nonResourceURLs": list{"/healthz", "/livez", "/readyz", "/version", "/version/", "/api", "/api/*", "/apis", "/apis/*"}}}}
	default:
		allowed := false
		if a := in.Spec.ResourceAttributes; a != nil {
			res := find(resources, a.Group, a.Resource)
			allowed = res != nil && res.list != nil && (a.Verb == "get" || a.Verb == "list" || a.Verb == "watch") &&
				(a.Subresource == "" || a.Subresource == "log" && a.Resource == "pods")
			out["spec"] = obj{"resourceAttributes": obj{"namespace": a.Namespace, "verb": a.Verb, "group": a.Group, "resource": a.Resource, "subresource": a.Subresource, "name": a.Name}}
		}
		out["status"] = obj{"allowed": allowed}
	}
	reply(w, http.StatusCreated, out)
}
