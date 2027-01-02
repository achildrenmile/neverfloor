package argocd

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"iter"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The pages are of our own design. They need no script and load nothing.

const css = `
:root{--ink:#1c2733;--soft:#5d6b7a;--line:#d9e0e7;--back:#f3f5f8;--card:#fff;--accent:#2f5d8a;--ok:#2c8a57;--warn:#b7791f;--bad:#c0392b;--run:#2b6cb0}
@media (prefers-color-scheme:dark){:root{--ink:#e3e9ef;--soft:#97a5b4;--line:#2f3b48;--back:#151b22;--card:#1d2630;--accent:#8ab6e0;--ok:#5cc08a;--warn:#e0a84a;--bad:#ea7565;--run:#74b0ea}}
*{box-sizing:border-box}
body{margin:0;background:var(--back);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
a{color:var(--accent)}
header{display:flex;flex-wrap:wrap;gap:6px 22px;align-items:center;padding:12px 24px;background:var(--card);border-bottom:1px solid var(--line)}
header b{font-size:17px}
header a{text-decoration:none}
header .end{margin-left:auto;color:var(--soft)}
main{max-width:1280px;margin:0 auto;padding:22px 24px 60px}
h1{font-size:22px;margin:0 0 14px;overflow-wrap:anywhere}
h2{font-size:16px;margin:28px 0 10px}
form.filter{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:16px}
input,select,button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:7px 10px}
button{background:var(--accent);border-color:var(--accent);color:var(--card);cursor:pointer}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px;margin:14px 0}
.tile{background:var(--card);border:1px solid var(--line);border-top:3px solid var(--soft);border-radius:8px;padding:12px 14px;overflow-wrap:anywhere}
.tile.Healthy{border-top-color:var(--ok)}.tile.Degraded{border-top-color:var(--bad)}.tile.Progressing{border-top-color:var(--run)}
.tile>a{font-weight:600;text-decoration:none}
dl{display:grid;grid-template-columns:max-content 1fr;gap:3px 14px;margin:8px 0 0;font-size:14px}
dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere}
.tag{font-size:13px;font-weight:600;margin-right:12px;color:var(--soft)}
.Healthy.tag,.Synced.tag{color:var(--ok)}.Degraded.tag{color:var(--bad)}.Progressing.tag{color:var(--run)}.OutOfSync.tag{color:var(--warn)}
.panel{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px;overflow-x:auto}
.tree,.tree ul{list-style:none;margin:0;padding:0}
.tree ul{margin-left:12px;padding-left:18px;border-left:1px solid var(--line)}
.tree li{padding:4px 0}
.kind{display:inline-block;min-width:110px;color:var(--soft);font-size:13px}
pre{margin:0;font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
details{border-top:1px solid var(--line);padding:8px 0}details:first-child{border-top:0}
summary{cursor:pointer}
details pre{padding:10px 0 4px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:7px 14px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--soft);font-weight:500}
nav.pages{display:flex;gap:16px;align-items:center;color:var(--soft)}
.login{max-width:340px;margin:9vh auto}
.login label{display:block;margin:12px 0}.login input{width:100%;margin-top:4px}
.login button{width:100%;margin-top:8px}
.error{color:var(--bad)}
`

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"css": func() template.CSS { return css },
}).Parse(`
{{define "head"}}<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} - Argo CD</title><style>{{css}}</style></head><body>
<header><b>Argo CD</b><a href="/applications">Applications</a><a href="/settings">Settings</a>
<span class="end">{{.Version}} &middot; anonymous &middot; <a href="/login">Log in</a></span></header><main>{{end}}

{{define "foot"}}</main></body></html>
{{end}}

{{define "apps"}}{{template "head" .}}<h1>Applications</h1>
<form class="filter" action="/applications">
<input name="search" value="{{.Search}}" placeholder="Name" aria-label="Name">
<input name="proj" value="{{.Project}}" placeholder="Project" aria-label="Project">
<select name="health" aria-label="Health">{{$h := .Health}}<option value="">Any health</option>{{range .Healths}}<option{{if eq . $h}} selected{{end}}>{{.}}</option>{{end}}</select>
<select name="sync" aria-label="Sync">{{$s := .Sync}}<option value="">Any sync status</option>{{range .Syncs}}<option{{if eq . $s}} selected{{end}}>{{.}}</option>{{end}}</select>
<button>Filter</button></form>
<div>{{range .Counts}}<span class="tag {{.Name}}">{{.Name}} {{.N}}</span>{{end}}</div>
<div class="tiles">{{range .Tiles}}<div class="tile {{.Health}}"><a href="/applications/argocd/{{.Name}}">{{.Name}}</a><br>
<span class="tag {{.Health}}">{{.Health}}</span><span class="tag {{.Sync}}">{{.Sync}}</span>
<dl><dt>Project</dt><dd>{{.Project}}</dd><dt>Path</dt><dd>{{.Path}}</dd><dt>Target</dt><dd>{{.Branch}}</dd>
<dt>Namespace</dt><dd>{{.Namespace}}</dd><dt>Last sync</dt><dd>{{.Synced}}</dd></dl></div>{{else}}<p>No matching applications found.</p>{{end}}</div>
<nav class="pages">{{if .Prev}}<a href="{{.Prev}}">Previous</a>{{end}}<span>Page {{.Page}} of {{.Pages}}, {{.Total}} applications</span>{{if .Next}}<a href="{{.Next}}">Next</a>{{end}}</nav>
{{template "foot"}}{{end}}

{{define "nodes"}}{{range .}}<li><span class="kind">{{.Kind}}</span> {{.Name}} {{if .Health}}<span class="tag {{.Health}}">{{.Health}}</span>{{end}}{{range .Info}}<span class="tag">{{.}}</span>{{end}}{{if .Children}}<ul>{{template "nodes" .Children}}</ul>{{end}}</li>{{end}}{{end}}

{{define "app"}}{{template "head" .}}<h1>{{.Title}}</h1>
<div><span class="tag {{.Health.Status}}">{{.Health.Status}}</span><span class="tag {{.Sync}}">{{.Sync}}</span>{{.Health.Message}}</div>
<h2>Summary</h2><div class="panel"><dl>
<dt>Project</dt><dd><a href="/applications?proj={{.Spec.Project}}">{{.Spec.Project}}</a></dd>
<dt>Cluster</dt><dd>{{.Spec.Destination.Server}}</dd><dt>Namespace</dt><dd>{{.Spec.Destination.Namespace}}</dd>
<dt>Repository</dt><dd>{{.Spec.Source.RepoURL}}</dd><dt>Path</dt><dd>{{.Spec.Source.Path}}</dd><dt>Target revision</dt><dd>{{.Spec.Source.TargetRevision}}</dd>
<dt>Sync policy</dt><dd>{{if .Spec.SyncPolicy.Automated}}Automated, prune, self heal{{else}}Manual{{end}}</dd>
<dt>Labels</dt><dd>{{range $k, $v := .Labels}}{{$k}}={{$v}} {{end}}</dd>
<dt>Images</dt><dd>{{range .Summary.Images}}{{.}} {{end}}</dd>
{{if .Summary.ExternalURLs}}<dt>URLs</dt><dd>{{range .Summary.ExternalURLs}}{{.}} {{end}}</dd>{{end}}</dl></div>{{if .Spec.Info}}
<h2>Info</h2><div class="panel"><dl>{{range .Spec.Info}}<dt>{{.Name}}</dt><dd><pre>{{.Value}}</pre></dd>{{end}}</dl></div>{{end}}
<h2>Resources</h2><div class="panel"><ul class="tree">{{template "nodes" .Tree}}</ul></div>
<h2>History</h2><div class="panel"><table><tr><th>ID</th><th>Deployed</th><th>Revision</th><th>Author</th><th>Message</th></tr>
{{range .History}}<tr><td>{{.ID}}</td><td>{{.At}}</td><td>{{.Revision}}</td><td>{{.Author}}</td><td>{{.Message}}</td></tr>{{end}}</table></div>
<h2>Helm values</h2><div class="panel"><pre>{{.Spec.Source.Helm.Values}}</pre></div>
<h2>Live manifests</h2><div class="panel">{{range .Manifests}}<details><summary>{{.Name}}</summary>{{if .Link}}<p>Annotations are not shown here, <a href="{{.Link}}">show in full</a></p>{{end}}<pre>{{.Text}}</pre></details>{{end}}</div>
{{template "foot"}}{{end}}

{{define "node"}}{{template "head" .}}<h1>{{.Title}}</h1><p><a href="{{.Back}}">{{.App}}</a></p>
<h2>Live manifest</h2><div class="panel"><pre>{{.Text}}</pre></div>{{template "foot"}}{{end}}

{{define "login"}}{{template "head" .}}<form class="login" method="post" action="/login"><h1>Log in</h1>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<label>Username<input name="username" value="{{.User}}" autocomplete="username"></label>
<label>Password<input name="password" type="password" autocomplete="current-password"></label>
<button>Log in</button></form>{{template "foot"}}{{end}}

{{define "settings"}}{{template "head" .}}<h1>Settings</h1><div class="panel"><table>
<tr><td><a href="/settings/repos">Repositories</a></td><td>Connected repositories</td></tr>
<tr><td><a href="/settings/clusters">Clusters</a></td><td>Connected clusters</td></tr>
<tr><td><a href="/settings/projects">Projects</a></td><td>Projects and what they may deploy to</td></tr></table></div>{{template "foot"}}{{end}}

{{define "table"}}{{template "head" .}}<h1>{{.Title}}</h1><div class="panel"><table><tr>{{range .Columns}}<th>{{.}}</th>{{end}}</tr>
{{range .Rows}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>
{{end}}</table></div>{{template "foot"}}{{end}}

{{define "missing"}}{{template "head" .}}<h1>{{.Title}}</h1><p>{{.Text}}</p>{{template "foot"}}{{end}}
`))

type base struct{ Title, Version string }

func (c *call) base(title string) base { return base{title, c.w.ArgoVersion} }

// render writes a page. If items are given, it looks for their tokens and hints in it.
func (c *call) render(code int, name string, data any, items ...*item) {
	if len(items) == 0 {
		out, done := c.open(code, "text/html; charset=utf-8")
		defer done()
		_ = pages.ExecuteTemplate(out, name, data)
		return
	}
	var b bytes.Buffer
	if err := pages.ExecuteTemplate(&b, name, data); err != nil {
		c.plain(http.StatusInternalServerError, "Internal Server Error")
		return
	}
	for _, it := range items {
		c.mark(it, b.Bytes())
	}
	out, done := c.open(code, "text/html; charset=utf-8")
	defer done()
	_, _ = out.Write(b.Bytes())
}

func (c *call) page(path string) {
	h := c.rw.Header()
	// As the real one sends them. A policy of our own would be the same on every
	// installation, and one search in a scan index would find them all.
	h.Set("X-Frame-Options", "sameorigin")
	h.Set("X-XSS-Protection", "1")
	h.Set("Content-Security-Policy", "frame-ancestors 'self';")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-cache, private, max-age=0")
	m := c.r.Method
	if m != http.MethodGet && m != http.MethodHead && (m != http.MethodPost || path != "/login") {
		h.Set("Allow", "GET, HEAD")
		c.plain(http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}
	switch path {
	case "/":
		http.Redirect(c.rw, c.r, "/applications", http.StatusFound)
	case "/applications":
		c.appsPage()
	case "/login":
		c.loginPage()
	case "/settings":
		c.render(http.StatusOK, "settings", c.base("Settings"))
	case "/settings/clusters":
		c.table("Clusters", []string{"Name", "Address", "Version", "Status", "Applications"}, func(yield func([]string) bool) {
			for cl := range c.allClusters() {
				if !yield([]string{cl.Name, cl.Server, cl.ServerVersion, cl.ConnectionState.Status, strconv.Itoa(cl.Info.ApplicationsCount)}) {
					return
				}
			}
		})
	case "/settings/projects":
		c.table("Projects", []string{"Name", "Description", "Clusters"}, func(yield func([]string) bool) {
			for p := range c.projects() {
				desc, _ := p.Spec["description"].(string)
				names := "*"
				if len(p.clusters) > 0 {
					names = ""
					for _, cl := range p.clusters {
						names += cl.ID + " "
					}
				}
				if !yield([]string{p.Metadata.Name, desc, names}) {
					return
				}
			}
		})
	case "/settings/repos":
		c.table("Repositories", []string{"Type", "Name", "Repository", "Project", "Status"}, func(yield func([]string) bool) {
			for r := range c.repositories() {
				if !yield([]string{r.Type, r.Name, r.Repo, r.Project, r.ConnectionState.Status}) {
					return
				}
			}
		})
	default:
		if rest, ok := strings.CutPrefix(path, "/applications/"); ok {
			c.appPage(rest)
			return
		}
		c.missing("Page not found", "There is nothing at this address.")
	}
}

func (c *call) missing(title, msg string) {
	c.render(http.StatusNotFound, "missing", struct {
		base
		Text string
	}{c.base(title), msg})
}

func (c *call) table(title string, columns []string, rows iter.Seq[[]string]) {
	c.render(http.StatusOK, "table", struct {
		base
		Columns []string
		Rows    iter.Seq[[]string]
	}{c.base(title), columns, rows})
}

func (c *call) loginPage() {
	data := struct {
		base
		User, Error string
	}{base: c.base("Log in")}
	if c.r.Method != http.MethodPost {
		c.render(http.StatusOK, "login", data)
		return
	}
	user, password := c.r.PostFormValue("username"), c.r.PostFormValue("password")
	c.recordLogin(user, password)
	data.User, data.Error = strings.ToValidUTF8(user[:min(len(user), 200)], ""), "Invalid username or password"
	c.render(http.StatusUnauthorized, "login", data)
}

func (c *call) ago(t time.Time) string {
	d := c.now.Sub(t)
	unit := func(n int, name string) string {
		if n != 1 {
			name += "s"
		}
		return fmt.Sprintf("%d %s ago", n, name)
	}
	switch {
	case d < time.Minute:
		return "a few seconds ago"
	case d < time.Hour:
		return unit(int(d/time.Minute), "minute")
	case d < 24*time.Hour:
		return unit(int(d/time.Hour), "hour")
	}
	return unit(int(d/(24*time.Hour)), "day")
}

type tile struct{ Name, Project, Health, Sync, Path, Branch, Namespace, Synced string }

type count struct {
	Name string
	N    int
}

const perPage = 24

func (c *call) appsPage() {
	data := struct {
		base
		Search, Project, Health, Sync string
		Healths, Syncs                []string
		Counts                        []count
		Tiles                         []tile
		Page, Pages, Total            int
		Prev, Next                    string
	}{base: c.base("Applications"), Search: c.q.Get("search"), Project: c.q.Get("proj"), Health: c.q.Get("health"), Sync: c.q.Get("sync"),
		Healths: []string{"Healthy", "Progressing", "Degraded"}, Syncs: []string{"Synced", "OutOfSync"}}
	number, err := strconv.Atoi(c.q.Get("page"))
	if err != nil || number < 1 || number > 100_000 {
		number = 1
	}
	var projects []string
	if data.Project != "" {
		projects = []string{data.Project}
	}
	seen := map[string]int{}
	var last []tile
	for it := range c.items(projects) {
		sync, h := it.state()
		if !strings.Contains(it.name(), strings.ToLower(data.Search)) || data.Health != "" && h.Status != data.Health || data.Sync != "" && sync != data.Sync {
			continue
		}
		seen[h.Status]++
		seen[sync]++
		// Keep the page asked for, or the last one if there are fewer.
		if data.Total/perPage < number {
			if data.Total%perPage == 0 {
				last = last[:0]
			}
			branch := "main"
			if it.c.Env == "test" {
				branch = "develop"
			}
			last = append(last, tile{it.name(), it.project(), h.Status, sync, "apps/" + it.a.Name, branch, it.a.Namespace, c.ago(it.a.Deployed)})
		}
		data.Total++
	}
	data.Tiles = last
	data.Pages = max(1, (data.Total+perPage-1)/perPage)
	data.Page = min(number, data.Pages)
	for _, n := range append(data.Healths, data.Syncs...) {
		data.Counts = append(data.Counts, count{n, seen[n]})
	}
	link := func(n int) string {
		q := url.Values{}
		for k, v := range map[string]string{"search": data.Search, "proj": data.Project, "health": data.Health, "sync": data.Sync} {
			if v != "" {
				q.Set(k, v)
			}
		}
		q.Set("page", strconv.Itoa(n))
		return "/applications?" + q.Encode()
	}
	if data.Page > 1 {
		data.Prev = link(data.Page - 1)
	}
	if data.Page < data.Pages {
		data.Next = link(data.Page + 1)
	}
	c.render(http.StatusOK, "apps", data)
}

type shownNode struct {
	Kind, Name, Health string
	Info               []string
	Children           []shownNode
}

// branch gathers the nodes below a parent; an empty one gives the roots.
func branch(t tree, parent string) (out []shownNode) {
	for _, n := range t.Nodes {
		above := ""
		if len(n.ParentRefs) > 0 {
			above = n.ParentRefs[0].UID
		}
		if above != parent {
			continue
		}
		s := shownNode{Kind: n.Kind, Name: n.Name, Children: branch(t, n.UID)}
		if n.Health != nil {
			s.Health = n.Health.Status
		}
		for _, i := range n.Info {
			if i.Name == "Revision" {
				s.Info = append(s.Info, i.Value)
				continue
			}
			s.Info = append(s.Info, i.Name+": "+i.Value)
		}
		out = append(out, s)
	}
	return out
}

func (c *call) appPage(rest string) {
	ns, name, two := strings.Cut(rest, "/")
	if !two {
		name = ns
	}
	name, err := url.PathUnescape(name)
	it, ok := c.lookup(name)
	if err != nil || !ok || two && ns != namespace {
		c.missing("Application not found", "The application does not exist or you have no access to it.")
		return
	}
	if !two {
		http.Redirect(c.rw, c.r, "/applications/"+namespace+"/"+it.name(), http.StatusFound)
		return
	}
	c.e.Cluster = it.c.ID
	type entry struct {
		ID                            int
		At, Revision, Author, Message string
	}
	type manifest struct{ Name, Text, Link string }
	// This page shows the note of an application, and an event holds one place. So
	// it leaves out the annotations and says so. The whole object stands on a page of its own
	// for the deployment, at an address like the one the real one uses.
	// All applications are like that, or those with a hint would stand out.
	self := "/applications/" + namespace + "/" + it.name()
	node := "apps/Deployment/" + it.a.Namespace + "/" + it.a.Name + "/0"
	if c.w.HintsOn() && c.q.Get("node") == node {
		c.render(http.StatusOK, "node", struct {
			base
			App, Back, Text string
		}{c.base("Deployment " + it.a.Name), it.name(), self, yaml(it.manifest(ref{"apps", "v1", "Deployment", it.a.Name}, true))}, it)
		return
	}
	sync, h := it.state()
	data := struct {
		base
		Sync      string
		Health    health
		Spec      appSpec
		Labels    map[string]string
		Summary   summary
		Tree      []shownNode
		History   []entry
		Manifests []manifest
	}{base: c.base(it.name()), Sync: sync, Health: h, Spec: it.spec(), Labels: it.labels(), Summary: it.summary(), Tree: branch(it.tree(), "")}
	for n := it.a.Rollout; n >= 0 && n > it.a.Rollout-kept; n-- {
		k := commit{it.a, n}
		m := it.commitInfo(k)
		data.History = append(data.History, entry{n, stamp(deployed(it.a, n)), it.revision(k)[:7], m.Author, m.Message})
	}
	for _, k := range it.managed() {
		o, link := it.manifest(k, true), ""
		if c.w.HintsOn() && k.kind == "Deployment" {
			delete(o["metadata"].(obj), "annotations")
			link = self + "?" + url.Values{"node": {node}}.Encode()
		}
		data.Manifests = append(data.Manifests, manifest{k.kind + " " + k.name, yaml(o), link})
	}
	c.render(http.StatusOK, "app", data, it)
}

func yaml(v any) string {
	var b strings.Builder
	writeYAML(&b, v, "")
	return b.String()
}

// writeYAML writes the few kinds of values our manifests are made of.
func writeYAML(b io.Writer, v any, indent string) {
	inline := func(v any) bool {
		switch v := v.(type) {
		case obj:
			return len(v) == 0
		case list:
			return len(v) == 0
		}
		return true
	}
	switch v := v.(type) {
	case obj:
		if len(v) == 0 {
			fmt.Fprint(b, "{}\n")
		}
		for i, k := range slices.Sorted(maps.Keys(v)) {
			if i > 0 {
				fmt.Fprint(b, indent)
			}
			fmt.Fprintf(b, "%s:", k)
			switch {
			case inline(v[k]):
				fmt.Fprint(b, " ")
				writeYAML(b, v[k], indent)
			default:
				deeper := indent + "  "
				if _, ok := v[k].(list); ok {
					deeper = indent
				}
				fmt.Fprint(b, "\n"+deeper)
				writeYAML(b, v[k], deeper)
			}
		}
	case list:
		if len(v) == 0 {
			fmt.Fprint(b, "[]\n")
		}
		for i, x := range v {
			if i > 0 {
				fmt.Fprint(b, indent)
			}
			fmt.Fprint(b, "- ")
			writeYAML(b, x, indent+"  ")
		}
	case string:
		if strings.Contains(v, "\n") {
			fmt.Fprintf(b, "|-\n%s  %s\n", indent, strings.ReplaceAll(v, "\n", "\n"+indent+"  "))
			return
		}
		// Whatever could be read as something else than text gets quotes.
		if _, err := strconv.ParseFloat(v, 64); err == nil || v == "" || v == "true" || v == "false" || strings.HasSuffix(v, ":") || strings.Contains(v, ": ") || strings.ContainsAny(v[:1], "*&!%@`{}[]'\"#|>,?-") {
			fmt.Fprintf(b, "%q\n", v)
			return
		}
		fmt.Fprintf(b, "%s\n", v)
	default:
		fmt.Fprintf(b, "%v\n", v)
	}
}
