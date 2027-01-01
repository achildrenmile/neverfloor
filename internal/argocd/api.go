package argocd

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

var routes []route

func init() { // not a plain variable, because the handlers lead back to it
	add := func(method, path string, do func(*call)) {
		routes = append(routes, route{method, strings.Split(path, "/"), do})
	}
	const get, post, put, patch, del = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete

	add(get, "version", (*call).getVersion)
	add(get, "webhook", func(c *call) { c.plain(http.StatusBadRequest, "Unknown webhook event") })
	add(post, "webhook", func(c *call) { c.plain(http.StatusBadRequest, "Unknown webhook event") })
	add(get, "v1/settings", (*call).getSettings)
	add(get, "v1/settings/plugins", sendEmpty)
	add(get, "v1/session/userinfo", sendEmpty)
	add(post, "v1/session", (*call).login)
	add(del, "v1/session", sendEmpty)

	add(get, "v1/applications", (*call).listApps)
	add(post, "v1/applications", (*call).createApp)
	add(post, "v1/applications/manifestsWithFiles", func(c *call) { c.refuse("applications", "get", "", "permission denied") })
	add(get, "v1/applications/*", onApp(func(c *call, it *item) { c.send(it.application(), it) }))
	add(put, "v1/applications/*", appWrite("update", true))
	add(patch, "v1/applications/*", appWrite("update", true))
	add(del, "v1/applications/*", appWrite("delete", true))
	add(post, "v1/applications/*/sync", appWrite("sync", true))
	add(put, "v1/applications/*/spec", appWrite("update", false))
	add(post, "v1/applications/*/rollback", appWrite("sync", false))
	add(del, "v1/applications/*/operation", appWrite("sync", false))
	add(get, "v1/applications/*/resource-tree", onApp(func(c *call, it *item) { c.send(it.tree(), it) }))
	add(get, "v1/applications/*/managed-resources", onApp((*call).managedResources))
	add(get, "v1/applications/*/manifests", onApp((*call).manifests))
	add(get, "v1/applications/*/events", onApp((*call).appEvents))
	add(get, "v1/applications/*/syncwindows", onApp(func(c *call, _ *item) { c.send(obj{"canSync": true}) }))
	add(get, "v1/applications/*/links", onApp(func(c *call, _ *item) { c.send(obj{}) }))
	add(get, "v1/applications/*/revisions/*/metadata", onApp((*call).revisionMetadata))
	add(get, "v1/applications/*/revisions/*/chartdetails", onApp(func(c *call, it *item) {
		c.fail(codeInvalid, "no chart specified for application "+it.name())
	}))
	add(get, "v1/applications/*/resource", onResource(func(c *call, it *item, k ref) {
		c.send(obj{"manifest": text(it.manifest(k, true))}, it)
	}))
	add(get, "v1/applications/*/resource/links", onResource(func(c *call, _ *item, _ ref) { c.send(obj{}) }))
	add(get, "v1/applications/*/resource/actions", onResource(func(c *call, _ *item, k ref) {
		if k.kind != "Deployment" {
			c.send(obj{})
			return
		}
		c.send(obj{"actions": list{obj{"name": "restart"}}})
	}))
	add(post, "v1/applications/*/resource", appWrite("update", false))
	add(del, "v1/applications/*/resource", appWrite("delete", false))
	add(post, "v1/applications/*/resource/actions", appWrite("action", false))
	add(get, "v1/applications/*/logs", (*call).logs)
	add(get, "v1/applications/*/pods/*/logs", (*call).logs)
	add(get, "v1/stream/applications", (*call).streamApps)
	add(get, "v1/stream/applications/*/resource-tree", onApp((*call).streamTree))

	add(get, "v1/applicationsets", func(c *call) { c.sendList(version(c.now), none, nil) })
	add(post, "v1/applicationsets", bodyWrite("applicationsets", "create"))
	add(post, "v1/applicationsets/generate", bodyWrite("applicationsets", "create"))
	add(get, "v1/applicationsets/*", noSet)
	add(get, "v1/applicationsets/*/resource-tree", noSet)
	add(del, "v1/applicationsets/*", func(c *call) {
		c.refuse("applicationsets", "delete", c.arg[0], fmt.Sprintf("error getting ApplicationSets: applicationset.argoproj.io %q not found", c.arg[0]))
	})

	add(get, "v1/projects", (*call).listProjects)
	add(post, "v1/projects", bodyWrite("projects", "create"))
	add(put, "v1/projects/*", argWrite("projects", "update"))
	add(del, "v1/projects/*", argWrite("projects", "delete"))
	add(post, "v1/projects/*/roles/*/token", argWrite("projects", "update"))
	add(del, "v1/projects/*/roles/*/token/*", argWrite("projects", "update"))
	add(get, "v1/projects/*", onProject(func(c *call, p project) { c.send(p) }))
	add(get, "v1/projects/*/detailed", onProject((*call).detailedProject))
	add(get, "v1/projects/*/events", onProject(func(c *call, _ project) { c.sendList(version(c.now), none, nil) }))
	add(get, "v1/projects/*/globalprojects", onProject(func(c *call, _ project) { c.send(obj{}) }))
	add(get, "v1/projects/*/links", onProject(func(c *call, _ project) { c.send(obj{}) }))
	add(get, "v1/projects/*/syncwindows", onProject(func(c *call, _ project) { c.send(obj{}) }))

	add(get, "v1/clusters", (*call).listClusters)
	add(post, "v1/clusters", bodyWrite("clusters", "create"))
	add(post, "v1/clusters/*/invalidate-cache", clusterWrite("update"))
	add(post, "v1/clusters/*/rotate-auth", clusterWrite("update"))
	add(get, "v1/clusters/**", (*call).getCluster)
	add(put, "v1/clusters/**", clusterWrite("update"))
	add(del, "v1/clusters/**", clusterWrite("delete"))

	add(get, "v1/repositories", (*call).listRepos)
	add(post, "v1/repositories", bodyWrite("repositories", "create"))
	add(post, "v1/repositories/*/validate", bodyWrite("repositories", "create"))
	for _, sub := range []string{"apps", "helmcharts", "refs"} {
		add(get, "v1/repositories/*/"+sub, func(c *call) { c.fail(codeDenied, "permission denied") })
	}
	add(post, "v1/repositories/*/appdetails", func(c *call) { c.fail(codeDenied, "permission denied") })
	add(get, "v1/repositories/**", (*call).getRepo)
	add(put, "v1/repositories/**", repoWrite("update"))
	add(del, "v1/repositories/**", repoWrite("delete"))
	add(get, "v1/repocreds", func(c *call) { c.sendList("", none, nil) })
	add(post, "v1/repocreds", bodyWrite("repositories", "create"))
	add(put, "v1/repocreds/**", argWrite("repositories", "update"))
	add(del, "v1/repocreds/**", argWrite("repositories", "delete"))
	for _, p := range []string{"v1/write-repositories", "v1/write-repocreds"} {
		off := func(c *call) {
			if isWrite(c.r.Method) {
				c.e.Raise(events.ChangeAttempted)
			}
			c.fail(codeUnimplemented, "hydrator is disabled")
		}
		add(get, p, off)
		add(post, p, off)
		for _, m := range []string{get, put, del} {
			add(m, p+"/**", off)
		}
	}

	add(get, "v1/certificates", (*call).listCertificates)
	add(post, "v1/certificates", emptyWrite("certificates", "create"))
	add(del, "v1/certificates", emptyWrite("certificates", "delete"))
	add(get, "v1/gpgkeys", func(c *call) { c.sendList("", none, nil) })
	add(post, "v1/gpgkeys", emptyWrite("gpgkeys", "create"))
	add(del, "v1/gpgkeys", emptyWrite("gpgkeys", "delete"))
	add(get, "v1/gpgkeys/*", func(c *call) { c.fail(codeNotFound, "No such key: "+c.arg[0]) })

	add(get, "v1/account", func(c *call) { c.send(obj{"items": list{admin}}) })
	add(put, "v1/account/password", func(c *call) { c.refuse("accounts", "update", "password", "permission denied") })
	add(get, "v1/account/can-i/*/*/**", (*call).canI)
	add(get, "v1/account/*", func(c *call) {
		if c.arg[0] == "admin" {
			c.send(admin)
			return
		}
		c.fail(codeNotFound, "account '"+c.arg[0]+"' does not exist")
	})
	add(post, "v1/account/*/token", argWrite("accounts", "update"))
	add(del, "v1/account/*/token/*", argWrite("accounts", "update"))
	for _, what := range []string{"services", "templates", "triggers"} {
		add(get, "v1/notifications/"+what, sendEmpty)
	}
}

var admin = obj{"name": "admin", "enabled": true, "capabilities": list{"login"}}

func none(func(any) bool) {}

func sendEmpty(c *call) { c.send(obj{}) }

func noSet(c *call) {
	c.fail(codeNotFound, fmt.Sprintf("error getting ApplicationSet: applicationset.argoproj.io %q not found", c.arg[0]))
}

func (c *call) getVersion() {
	v := c.w.ArgoVersion
	build := c.w.Hex(7, "argocd build")
	if v == "v2.14.11" {
		build = "8283115" // the commit of that release
	}
	c.send(obj{"Version": v + "+" + build}) // more only after a login
}

func (c *call) getSettings() {
	c.send(obj{"url": "https://argocd." + c.w.Domain, "appLabelKey": "app.kubernetes.io/instance",
		"googleAnalytics": obj{}, "kustomizeOptions": obj{}, "help": obj{}, "trackingMethod": "label"})
}

func (c *call) recordLogin(user, password string) {
	c.e.Raise(events.Login)
	c.e.Account = c.rec.Name(events.Clip(user, 80))
	c.e.Detail = "password " + c.rec.Mask(password)
}

func (c *call) login() {
	type SessionCreateRequest struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Token    string `json:"token"`
	}
	var q SessionCreateRequest
	err := json.NewDecoder(c.r.Body).Decode(&q)
	c.recordLogin(q.Username, q.Password)
	switch {
	case err != nil && !errors.Is(err, io.EOF):
		c.fail(codeInvalid, err.Error())
	case q.Token != "":
		c.fail(codeNoAuth, "token-based session creation no longer supported. please upgrade argocd cli to v0.7+")
	case q.Username == "" || q.Password == "":
		c.fail(codeNoAuth, "no credentials supplied")
	case len(q.Username) > 32:
		c.fail(codeInvalid, "Username is too long (32 bytes max)")
	default:
		c.fail(codeNoAuth, "Invalid username or password")
	}
}

func (c *call) projectParam() []string {
	if p := c.q["projects"]; len(p) > 0 {
		return p
	}
	return slices.DeleteFunc(slices.Clone(c.q["project"]), func(s string) bool { return s == "" })
}

// app finds the application a request is about, or says why there is none.
func (c *call) app(name string) (it *item, code int, msg string) {
	it, ok := c.lookup(name)
	if ns := c.q.Get("appNamespace"); ns != "" && ns != namespace {
		return nil, codeDenied, "permission denied"
	}
	want := c.projectParam()
	if len(want) == 0 && !ok {
		return nil, codeDenied, "permission denied"
	}
	if !ok || len(want) > 0 && want[0] != it.project() {
		return nil, codeNotFound, fmt.Sprintf("applications.argoproj.io %q not found", name)
	}
	c.e.Cluster = it.c.ID
	return it, 0, ""
}

func onApp(do func(*call, *item)) func(*call) {
	return func(c *call) {
		it, code, msg := c.app(c.arg[0])
		if it == nil {
			c.fail(code, msg)
			return
		}
		do(c, it)
	}
}

func onResource(do func(*call, *item, ref)) func(*call) {
	return onApp(func(c *call, it *item) {
		group, kind, name := c.q.Get("group"), c.q.Get("kind"), c.q.Get("resourceName")
		k, ok := it.find(group, kind, c.q.Get("namespace"), name)
		if !ok {
			c.fail(codeInvalid, fmt.Sprintf("%s %s %s not found as part of application %s", kind, group, name, it.name()))
			return
		}
		do(c, it, k)
	})
}

// appWrite refuses a change to an application. The real one names the
// permission that is missing in some places and not in others.
func appWrite(action string, detailed bool) func(*call) {
	return func(c *call) {
		it, code, msg := c.app(c.arg[0])
		if it == nil {
			c.e.Raise(events.ChangeAttempted)
			c.e.Detail = events.Clip("applications, "+action+", "+c.arg[0], 200)
			c.fail(code, msg)
			return
		}
		msg = "permission denied"
		if detailed {
			msg = denied("applications", action, it.object())
		}
		c.refuse("applications", action, it.object(), msg)
	}
}

func (c *call) createApp() {
	var b struct {
		Metadata struct{ Name string }
		Spec     struct{ Project string }
	}
	err := json.NewDecoder(c.r.Body).Decode(&b)
	if err != nil && !errors.Is(err, io.EOF) {
		c.e.Raise(events.ChangeAttempted)
		c.fail(codeInvalid, err.Error())
		return
	}
	object := b.Spec.Project + "/" + b.Metadata.Name
	c.refuse("applications", "create", object, denied("applications", "create", object))
}

// bodyWrite refuses a new object that the body describes.
func bodyWrite(resource, action string) func(*call) {
	return func(c *call) {
		var b struct {
			Project  json.RawMessage
			Metadata struct{ Name string }
			Repo     string
			URL      string
			Server   string
			Spec     struct {
				Template struct{ Spec struct{ Project string } }
			}
		}
		err := json.NewDecoder(c.r.Body).Decode(&b)
		if err != nil && !errors.Is(err, io.EOF) {
			c.e.Raise(events.ChangeAttempted)
			c.fail(codeInvalid, err.Error())
			return
		}
		var in string // the project of a cluster or repository
		var made struct{ Metadata struct{ Name string } }
		_ = json.Unmarshal(b.Project, &in)
		_ = json.Unmarshal(b.Project, &made)
		object := b.Repo + b.URL + b.Server
		switch {
		case resource == "projects":
			object = made.Metadata.Name
		case resource == "applicationsets":
			object = b.Spec.Template.Spec.Project + "/" + b.Metadata.Name
		case in != "":
			object = in + "/" + object
		}
		c.refuse(resource, action, object, denied(resource, action, object))
	}
}

func argWrite(resource, action string) func(*call) {
	return func(c *call) { c.refuse(resource, action, c.arg[0], denied(resource, action, c.arg[0])) }
}

func emptyWrite(resource, action string) func(*call) {
	return func(c *call) { c.refuse(resource, action, "", denied(resource, action, "")) }
}

// A selector in the notation of Kubernetes.
type rule struct {
	key    string
	values []string
	not    bool
	exists bool
}

var (
	setRule   = regexp.MustCompile(`^(\S+)\s+(in|notin)\s*\(([^()]*)\)$`)
	equalRule = regexp.MustCompile(`^([^\s=!,()]+)\s*(==|=|!=)\s*([^\s=!,()]*)$`)
	hasRule   = regexp.MustCompile(`^(!?)\s*([^\s=!,()]+)$`)
)

// maxTerms is more than anybody types and keeps a look at all items cheap.
const maxTerms = 30

func parseSelector(s string) ([]rule, error) {
	var out []rule
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var terms []string
	depth, from := 0, 0
	if strings.Count(s, ",") > maxTerms {
		return nil, errors.New("too many requirements")
	}
	for i, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')':
			depth--
		case r == ',' && depth == 0:
			terms = append(terms, s[from:i])
			from = i + 1
		}
	}
	for _, t := range append(terms, s[from:]) {
		t = strings.TrimSpace(t)
		if m := setRule.FindStringSubmatch(t); m != nil {
			vals := strings.Split(m[3], ",")
			for i := range vals {
				vals[i] = strings.TrimSpace(vals[i])
			}
			out = append(out, rule{key: m[1], values: vals, not: m[2] == "notin"})
		} else if m := equalRule.FindStringSubmatch(t); m != nil {
			out = append(out, rule{key: m[1], values: []string{m[3]}, not: m[2] == "!="})
		} else if m := hasRule.FindStringSubmatch(t); m != nil {
			out = append(out, rule{key: m[2], exists: true, not: m[1] == "!"})
		} else {
			return nil, fmt.Errorf("unable to parse requirement: found '%s', expected: identifier", t)
		}
	}
	return out, nil
}

func matches(rules []rule, labels map[string]string) bool {
	for _, r := range rules {
		v, ok := labels[r.key]
		if !r.exists {
			ok = ok && contains(r.values, v)
		}
		if ok == r.not {
			return false
		}
	}
	return true
}

// selected goes through the applications that the parameters ask for.
func (c *call) selected() (iter.Seq[*item], error) {
	rules, err := parseSelector(c.q.Get("selector"))
	if err != nil {
		return nil, err
	}
	name, repo := c.q.Get("name"), c.q.Get("repo")
	projects := c.projectParam()
	from := c.items(projects)
	if name != "" {
		from = func(yield func(*item) bool) {
			if it, ok := c.lookup(name); ok && (len(projects) == 0 || contains(projects, it.project())) {
				c.e.Cluster = it.c.ID
				yield(it)
			}
		}
	}
	if ns := c.q.Get("appNamespace"); ns != "" && ns != namespace {
		from = func(func(*item) bool) {}
	}
	return func(yield func(*item) bool) {
		for it := range from {
			if matches(rules, it.labels()) && (repo == "" || repo == it.repo()) && !yield(it) {
				return
			}
		}
	}, nil
}

// The fields a list can be cut down to, the same ones as in the real one.
var appFields = map[string]func(*item) any{
	"metadata.name":              func(it *item) any { return it.name() },
	"metadata.namespace":         func(*item) any { return namespace },
	"metadata.annotations":       func(*item) any { return nil },
	"metadata.labels":            func(it *item) any { return it.labels() },
	"metadata.creationTimestamp": func(it *item) any { return it.metadata().CreationTimestamp },
	"metadata.deletionTimestamp": func(*item) any { return nil },
	"spec":                       func(it *item) any { return it.spec() },
	"status.sync.status":         func(it *item) any { s, _ := it.state(); return s },
	"status.health":              func(it *item) any { _, h := it.state(); return h },
	"status.summary":             func(it *item) any { return it.summary() },
	"status.resources":           func(it *item) any { return it.resources() },
	"status.operationState.startedAt": func(it *item) any {
		return it.operationState().StartedAt
	},
	"status.operationState.finishedAt":     func(it *item) any { return stamp(it.a.Deployed) },
	"status.operationState.phase":          func(*item) any { return "Succeeded" },
	"status.operationState.operation.sync": func(it *item) any { return it.operationState().SyncResult },
}

var fieldNames = slices.Sorted(maps.Keys(appFields))

// shape gives an application in full or cut down to the fields asked for.
func (c *call) shape() func(*item) any {
	asked := c.q.Get("fields")
	if asked == "" {
		return func(it *item) any { return it.application() }
	}
	asked, without := strings.CutPrefix(asked, "-")
	set := map[string]bool{}
	for _, f := range strings.Split(asked, ",") {
		set[strings.TrimPrefix(f, "items.")] = strings.HasPrefix(f, "items.")
	}
	return func(it *item) any {
		out := obj{}
		for _, f := range fieldNames {
			if set[f] == without {
				continue
			}
			parts := strings.Split(f, ".")
			at := out
			for _, p := range parts[:len(parts)-1] {
				if at[p] == nil {
					at[p] = obj{}
				}
				at = at[p].(obj)
			}
			at[parts[len(parts)-1]] = appFields[f](it)
		}
		return out
	}
}

func (c *call) listApps() {
	seq, err := c.selected()
	if err != nil {
		c.fail(codeUnknown, "error parsing the selector: "+err.Error())
		return
	}
	shape := c.shape()
	var it *item
	c.sendList(version(c.now), func(yield func(any) bool) {
		for it = range seq {
			if !yield(shape(it)) {
				return
			}
		}
	}, func(_ any, b []byte) { c.mark(it, b) })
}

// stream sends each value as an event and then keeps the connection open.
func (c *call) stream(values iter.Seq2[*item, any]) {
	h := c.rw.Header()
	sse := c.r.Header.Get("Accept") == "text/event-stream"
	form, ctype := "%s\n", "application/json"
	if sse {
		form, ctype = "data: %s \n\n\n", "text/event-stream"
	}
	h.Set("Content-Type", ctype)
	rc := http.NewResponseController(c.rw)
	_ = rc.SetWriteDeadline(time.Now().Add(c.hold + 30*time.Second)) // the clock of the connection
	leave, ok := c.e.Long()
	if !ok {
		events.Busy(c.rw)
		return
	}
	defer leave()
	select {
	case c.streams <- struct{}{}:
		defer func() { <-c.streams }()
	default:
		events.Busy(c.rw) // too many are open already
		return
	}
	c.rw.WriteHeader(http.StatusOK)
	for it, v := range values {
		c.e.Cost += .02
		b, err := json.Marshal(obj{"result": v})
		if err != nil {
			return
		}
		c.mark(it, b)
		if _, err := fmt.Fprintf(c.rw, form, b); err != nil {
			return
		}
	}
	if rc.Flush() != nil {
		return
	}
	leave() // from here on it only waits
	end := time.NewTimer(c.hold)
	defer end.Stop()
	alive := time.NewTicker(15 * time.Second)
	defer alive.Stop()
	for {
		select {
		case <-c.r.Context().Done():
			return
		case <-end.C:
			return
		case <-alive.C:
			if !sse {
				continue
			}
			if _, err := io.WriteString(c.rw, ":\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}

func (c *call) streamApps() {
	seq, err := c.selected()
	if err != nil {
		c.streamError(codeUnknown, "error parsing labels with selectors: "+err.Error())
		return
	}
	// Whoever names a version has the list already and waits for changes.
	quiet := c.q.Get("resourceVersion") != "" && c.q.Get("name") == ""
	c.stream(func(yield func(*item, any) bool) {
		if quiet {
			return
		}
		for it := range seq {
			if !yield(it, obj{"type": "ADDED", "application": it.application()}) {
				return
			}
		}
	})
}

func (c *call) streamTree(it *item) {
	c.stream(func(yield func(*item, any) bool) { yield(it, it.tree()) })
}

// streamError is how the gateway reports an error of a call that streams.
func (c *call) streamError(code int, msg string) {
	status := httpStatus(code)
	form, ctype := "%s", "application/json"
	if c.r.Header.Get("Accept") == "text/event-stream" {
		form, ctype = "data: %s \n\n", "text/event-stream"
	}
	c.rw.Header().Set("Content-Type", ctype)
	c.rw.WriteHeader(status)
	b, _ := json.Marshal(obj{"error": obj{"grpc_code": code, "http_code": status, "message": msg, "http_status": http.StatusText(status)}})
	_, _ = fmt.Fprintf(c.rw, form, b)
}

func (c *call) logs() {
	it, code, msg := c.app(c.arg[0])
	if it == nil {
		c.streamError(code, msg)
		return
	}
	c.streamError(codeDenied, denied("logs", "get", it.object()))
}

func (c *call) managedResources(it *item) {
	keep := it.diffs()
	for param, field := range map[string]func(resourceDiff) string{
		"namespace": func(d resourceDiff) string { return d.Namespace }, "name": func(d resourceDiff) string { return d.Name },
		"group": func(d resourceDiff) string { return d.Group }, "kind": func(d resourceDiff) string { return d.Kind },
	} {
		if want := c.q.Get(param); want != "" {
			keep = slices.DeleteFunc(keep, func(d resourceDiff) bool { return field(d) != want })
		}
	}
	if len(keep) == 0 {
		c.send(obj{})
		return
	}
	c.send(obj{"items": keep}, it)
}

func (c *call) manifests(it *item) {
	var out []string
	for _, k := range it.managed() {
		out = append(out, text(it.manifest(k, false)))
	}
	c.send(obj{"manifests": out}, it)
}

// appEvents lists events of the last hour. Kubernetes forgets older ones.
func (c *call) appEvents(it *item) {
	if c.q.Get("resourceName") != "" || c.q.Get("resourceUID") != "" {
		c.sendList(version(c.now), none, nil)
		return
	}
	c.sendList(version(c.now), func(yield func(any) bool) {
		end := it.a.Deployed
		if c.now.Sub(end) > time.Hour {
			return
		}
		rev := it.revision(commit{it.a, it.a.Rollout})
		m := it.metadata()
		for i, e := range []struct {
			t           time.Time
			reason, msg string
		}{
			{end.Add(-it.syncTook(it.a.Rollout)), "OperationStarted", "Initiated automated sync to '" + rev + "'"},
			{end, "OperationCompleted", "Sync operation to " + rev + " succeeded"},
		} {
			name := it.name() + "." + it.w.Hex(16, "event", it.name(), rev, strconv.Itoa(i))
			ok := yield(obj{"metadata": obj{"name": name, "namespace": namespace, "uid": it.w.UID("event", name),
				"resourceVersion": version(e.t), "creationTimestamp": stamp(e.t)},
				"involvedObject": obj{"kind": "Application", "namespace": namespace, "name": m.Name, "uid": m.UID,
					"apiVersion": "argoproj.io/v1alpha1", "resourceVersion": version(e.t)},
				"reason": e.reason, "message": e.msg, "source": obj{"component": "argocd-application-controller"},
				"firstTimestamp": stamp(e.t), "lastTimestamp": stamp(e.t), "count": 1, "type": "Normal", "eventTime": nil,
				"reportingComponent": "argocd-application-controller", "reportingInstance": ""})
			if !ok {
				return
			}
		}
	}, nil)
}

var (
	isCommit   = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	firstNames = []string{"Lukas", "Anna", "Jonas", "Miriam", "Tobias", "Katrin", "Felix", "Sandra", "Marco", "Eva"}
	lastNames  = []string{"Brandner", "Hollerer", "Kastl", "Moser", "Petrovic", "Reindl", "Sommer", "Thaler", "Unger", "Winkler"}
)

type revisionMetadata struct {
	Author  string `json:"author"`
	Date    string `json:"date"`
	Message string `json:"message"`
}

func (it *item) commitInfo(k commit) revisionMetadata {
	rev := it.revision(k)
	first := firstNames[it.pick(len(firstNames), "first", rev)]
	last := lastNames[it.pick(len(lastNames), "last", rev)]
	img := image(k.app, k.n)
	tag := img[strings.LastIndexByte(img, ':')+1:]
	msg := []string{"%s: release %s", "Bump %s to %s", "chore(%s): update image to %s"}[it.pick(3, "message", rev)]
	if !k.app.Custom {
		msg = "%s: adjust values (chart %s)"
	}
	return revisionMetadata{
		Author:  fmt.Sprintf("%s %s <%s.%s@%s>", first, last, strings.ToLower(first), strings.ToLower(last), it.w.Domain),
		Date:    stamp(deployed(k.app, k.n).Add(-time.Duration(40+it.pick(140, "commit time", rev)) * time.Second)),
		Message: fmt.Sprintf(msg, k.app.Name, tag),
	}
}

func (c *call) revisionMetadata(it *item) {
	rev := strings.ToLower(c.arg[1])
	if !isCommit.MatchString(rev) {
		c.fail(codeUnknown, "revision "+c.arg[1]+" must be resolved")
		return
	}
	for _, sib := range c.appsOf(it.c) {
		for n := sib.a.Rollout; n >= 0 && n > sib.a.Rollout-kept; n-- {
			if k := (commit{sib.a, n}); strings.HasPrefix(it.revision(k), rev) {
				c.send(it.commitInfo(k))
				return
			}
		}
	}
	c.fail(codeUnknown, "`git show -s --format=%an <%ae>%n%at%n%B "+rev+"` failed exit status 128: fatal: bad object "+rev)
}

type project struct {
	Metadata objectMeta `json:"metadata"`
	Spec     obj        `json:"spec"`
	Status   obj        `json:"status"`
	clusters []world.Cluster
}

func (c *call) project(cu world.Customer, clusters []world.Cluster) project {
	everything := list{obj{"group": "*", "kind": "*"}}
	var to []destination
	for _, cl := range clusters {
		to = append(to, destination{Server: c.kube + cl.ID, Namespace: "*", Name: cl.ID})
	}
	return project{clusters: clusters,
		Metadata: objectMeta{Name: cu.Slug, Namespace: namespace, UID: c.w.UID("appproject", namespace, cu.Slug), Generation: 1,
			ResourceVersion: version(cu.Since), CreationTimestamp: stamp(cu.Since), Labels: map[string]string{"customer": cu.Slug}},
		Spec: obj{"description": cu.Name, "sourceRepos": list{"https://git." + c.w.Domain + "/customers/" + cu.Slug + ".git"},
			"destinations": to, "clusterResourceWhitelist": everything},
		Status: obj{}}
}

func (c *call) defaultProject() project {
	t := time.Date(2022, 3, 8, 9, 14, 27, 0, time.UTC)
	return project{
		Metadata: objectMeta{Name: "default", Namespace: namespace, UID: c.w.UID("appproject", namespace, "default"), Generation: 1,
			ResourceVersion: "1027", CreationTimestamp: stamp(t)},
		Spec: obj{"sourceRepos": list{"*"}, "destinations": list{obj{"server": "*", "namespace": "*"}},
			"clusterResourceWhitelist": list{obj{"group": "*", "kind": "*"}}},
		Status: obj{}}
}

// projects goes through the projects by name, one for each customer.
func (c *call) projects() iter.Seq[project] {
	return func(yield func(project) bool) {
		all := c.clusters(nil)
		before := true // whether the default project is still to come
		for len(all) > 0 {
			n := 1
			for n < len(all) && all[n].Customer.Slug == all[0].Customer.Slug {
				n++
			}
			if before && all[0].Customer.Slug > "default" {
				before = false
				if !yield(c.defaultProject()) {
					return
				}
			}
			if !yield(c.project(all[0].Customer, all[:n])) {
				return
			}
			all = all[n:]
		}
	}
}

func (c *call) listProjects() {
	name := c.q.Get("name")
	c.sendList(version(c.now), func(yield func(any) bool) {
		for p := range c.projects() {
			if (name == "" || p.Metadata.Name == name) && !yield(p) {
				return
			}
		}
	}, nil)
}

func onProject(do func(*call, project)) func(*call) {
	return func(c *call) {
		if c.arg[0] == "default" {
			do(c, c.defaultProject())
			return
		}
		if cs := c.clusters([]string{c.arg[0]}); len(cs) > 0 {
			do(c, c.project(cs[0].Customer, cs))
			return
		}
		c.fail(codeNotFound, fmt.Sprintf("appprojects.argoproj.io %q not found", c.arg[0]))
	}
}

func (c *call) detailedProject(p project) {
	c.send(obj{"project": p})
}

type connection struct {
	Status      string  `json:"status"`
	Message     string  `json:"message"`
	AttemptedAt *string `json:"attemptedAt"`
}

type cluster struct {
	Server          string            `json:"server"`
	Name            string            `json:"name"`
	Config          obj               `json:"config"`
	ConnectionState connection        `json:"connectionState"`
	ServerVersion   string            `json:"serverVersion,omitempty"`
	Info            clusterInfo       `json:"info"`
	Labels          map[string]string `json:"labels,omitempty"`
}

type clusterInfo struct {
	ConnectionState   connection `json:"connectionState"`
	ServerVersion     string     `json:"serverVersion,omitempty"`
	CacheInfo         obj        `json:"cacheInfo"`
	ApplicationsCount int        `json:"applicationsCount"`
}

func (c *call) attempted(name string) *string {
	t := stamp(c.now.Add(-time.Duration((c.now.Unix()+int64(c.pick(10, "attempt", name)))%10) * time.Second))
	return &t
}

func (c *call) cluster(cl world.Cluster) cluster {
	parts := strings.SplitN(strings.TrimPrefix(c.w.KubeVersion, "v"), ".", 3)
	version := strings.Join(parts[:min(2, len(parts))], ".")
	state := connection{Status: "Successful", AttemptedAt: c.attempted(cl.ID)}
	synced := c.now.Add(-time.Duration((c.now.Unix()+int64(c.pick(86400, "cache", cl.ID)))%86400) * time.Second)
	return cluster{Server: c.kube + cl.ID, Name: cl.ID, Config: obj{"tlsClientConfig": obj{"insecure": false}},
		ConnectionState: state, ServerVersion: version, Labels: map[string]string{"customer": cl.Customer.Slug, "environment": cl.Env},
		Info: clusterInfo{ConnectionState: state, ServerVersion: version, ApplicationsCount: len(c.appsOf(cl)),
			CacheInfo: obj{"resourcesCount": 180 + c.pick(160, "resources", cl.ID), "apisCount": 61, "lastCacheSyncTime": stamp(synced)}}}
}

const inCluster = "https://kubernetes.default.svc"

func (c *call) ownCluster() cluster {
	state := connection{Status: "Unknown", Message: "Cluster has no applications and is not being monitored.", AttemptedAt: c.attempted("in-cluster")}
	return cluster{Server: inCluster, Name: "in-cluster", Config: obj{"tlsClientConfig": obj{"insecure": false}},
		ConnectionState: state, Info: clusterInfo{ConnectionState: state, CacheInfo: obj{}}}
}

// allClusters lists the cluster of Argo CD itself and then all others.
func (c *call) allClusters() iter.Seq[cluster] {
	return func(yield func(cluster) bool) {
		if !yield(c.ownCluster()) {
			return
		}
		for _, cl := range c.clusters(nil) {
			c.e.Cost += .02
			if !yield(c.cluster(cl)) {
				return
			}
		}
	}
}

func (c *call) listClusters() {
	server, name := c.q.Get("server"), c.q.Get("name")
	c.sendList("", func(yield func(any) bool) {
		for cl := range c.allClusters() {
			if (server == "" || cl.Server == server) && (name == "" || cl.Name == name) && !yield(cl) {
				return
			}
		}
	}, nil)
}

// findCluster looks a cluster up by its address or, if so asked, its name.
func (c *call) findCluster(id string) (cluster, bool) {
	if t := c.q.Get("id.type"); t == "name" || t == "name_escaped" {
		if id == "in-cluster" {
			return c.ownCluster(), true
		}
	} else if id == inCluster {
		return c.ownCluster(), true
	} else {
		var ok bool
		if id, ok = strings.CutPrefix(id, c.kube); !ok {
			return cluster{}, false
		}
	}
	cl, ok := c.w.Cluster(id)
	if !ok {
		return cluster{}, false
	}
	c.e.Cluster = cl.ID
	return c.cluster(cl), true
}

func (c *call) getCluster() {
	cl, ok := c.findCluster(c.arg[0])
	if !ok {
		c.fail(codeDenied, "permission denied")
		return
	}
	c.send(cl)
}

func clusterWrite(action string) func(*call) {
	return func(c *call) {
		c.findCluster(c.arg[0])
		c.refuse("clusters", action, c.arg[0], "permission denied")
	}
}

type repository struct {
	Repo            string     `json:"repo"`
	ConnectionState connection `json:"connectionState"`
	Type            string     `json:"type"`
	Name            string     `json:"name"`
	Project         string     `json:"project"`
}

func (c *call) repositories() iter.Seq[repository] {
	return func(yield func(repository) bool) {
		last := ""
		for _, cl := range c.clusters(nil) {
			slug := cl.Customer.Slug
			if slug == last {
				continue
			}
			last = slug
			if !yield(repository{Repo: "https://git." + c.w.Domain + "/customers/" + slug + ".git", Type: "git", Name: slug, Project: slug,
				ConnectionState: connection{Status: "Successful", AttemptedAt: c.attempted("repo " + slug)}}) {
				return
			}
		}
	}
}

func (c *call) listRepos() {
	c.sendList("", func(yield func(any) bool) {
		for r := range c.repositories() {
			if !yield(r) {
				return
			}
		}
	}, nil)
}

func (c *call) findRepo(url string) (repository, bool) {
	for r := range c.repositories() {
		if r.Repo == url {
			return r, true
		}
	}
	return repository{}, false
}

func (c *call) getRepo() {
	r, ok := c.findRepo(c.arg[0])
	if !ok {
		c.fail(codeDenied, "permission denied")
		return
	}
	c.send(r)
}

func repoWrite(action string) func(*call) {
	return func(c *call) {
		object, msg := c.arg[0], "permission denied"
		if r, ok := c.findRepo(object); ok {
			object = r.Project + "/" + r.Repo
			msg = denied("repositories", action, object)
		}
		c.refuse("repositories", action, object, msg)
	}
}

func (c *call) listCertificates() {
	c.sendList("", func(yield func(any) bool) {
		host := "git." + c.w.Domain
		for _, kind := range []string{"ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-rsa"} {
			sum, _ := hex.DecodeString(c.w.Hex(64, "host key", host, kind))
			if !yield(obj{"serverName": host, "certType": "ssh", "certSubType": kind, "certData": nil,
				"certInfo": "SHA256:" + base64.RawStdEncoding.EncodeToString(sum)}) {
				return
			}
		}
	}, nil)
}

var (
	rbacActions   = []string{"get", "create", "update", "delete", "sync", "override", "action", "invoke"}
	rbacResources = []string{"clusters", "projects", "applications", "applicationsets", "repositories", "write-repositories",
		"certificates", "accounts", "gpgkeys", "logs", "exec", "extensions"}
)

func (c *call) canI() {
	resource, action := c.arg[0], c.arg[1]
	answer := "no"
	switch {
	case !contains(rbacActions, action):
		c.fail(codeInvalid, fmt.Sprintf("%v does not contain %s", rbacActions, action))
		return
	case !contains(rbacResources, resource):
		c.fail(codeInvalid, fmt.Sprintf("%v does not contain %s", rbacResources, resource))
		return
	case action == "get" && !contains([]string{"applicationsets", "logs", "exec", "extensions"}, resource):
		answer = "yes"
	}
	c.send(obj{"value": answer})
}
