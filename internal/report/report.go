// Package report writes incidents as pages for people.
package report

import (
	"fmt"
	"html/template"
	"io"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/incident"
)

const css = `
:root{--ink:#1d2329;--soft:#606c78;--line:#dce1e6;--back:#f6f7f9;--card:#fff;--l1:#7a8794;--l2:#a87412;--l3:#c2541c;--l4:#b3261e}
@media (prefers-color-scheme:dark){:root{--ink:#e4e8ec;--soft:#9aa6b2;--line:#333d47;--back:#14181d;--card:#1c2229;--l1:#93a0ad;--l2:#dda63f;--l3:#ee8a54;--l4:#f0716a}}
*{box-sizing:border-box}body{margin:0;background:var(--back);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:900px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;line-height:1.3;margin:6px 0 12px;overflow-wrap:anywhere}h2{font-size:18px;margin:36px 0 10px}
.level{font-weight:700}.l1{color:var(--l1)}.l2{color:var(--l2)}.l3{color:var(--l3)}.l4{color:var(--l4)}
.soft{color:var(--soft)}p{max-width:70ch}a{color:inherit}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 20px;margin:0}dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere}
ol{list-style:none;margin:0;padding:0}
ol li{display:grid;grid-template-columns:150px 1fr;gap:4px 16px;padding:10px 0;border-top:1px solid var(--line)}
time{color:var(--soft);font-variant-numeric:tabular-nums}
code{font:13px/1.5 ui-monospace,monospace;overflow-wrap:anywhere}
ul{margin:4px 0 0;padding-left:18px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:9px 16px 9px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}th{color:var(--soft);font-weight:500;border:0}
@media (max-width:600px){ol li{grid-template-columns:1fr}dl{grid-template-columns:1fr;gap:0}dd{margin-bottom:8px}}
@media print{body{background:none}}
`

func clock(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") }

func span(s incident.Step) string {
	a, b := s.From.Local(), s.To.Local()
	if b.Sub(a) < time.Second {
		return a.Format("15:04:05")
	}
	return a.Format("15:04:05") + " to " + b.Format("15:04:05")
}

func decoy(name string) string {
	if d := map[string]string{"argocd": "Argo CD", "kubernetes": "Kubernetes", "ai-gateway": "the AI gateway"}[name]; d != "" {
		return d
	}
	return name
}

// what tells one step in words.
func what(s incident.Step) string {
	at := decoy(s.Decoy)
	if s.Cluster != "" {
		at += ", " + s.Cluster
	}
	n := ""
	if s.Count > 1 {
		n = fmt.Sprintf(" (%d requests)", s.Count)
	}
	return map[events.Action]string{
		events.Looked: "Looked around", events.Login: "Tried to log in", events.BaitServed: "Was shown bait",
		events.BaitUsed: "Came in with bait", events.ChangeAttempted: "Tried to change something, was refused",
	}[s.Action] + " at " + at + n
}

func weight(a events.Action) int {
	return map[events.Action]int{events.Login: 2, events.BaitServed: 2, events.BaitUsed: 3, events.ChangeAttempted: 4}[a]
}

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"css": func() template.CSS { return css }, "clock": clock, "span": span, "what": what, "weight": weight,
	"int": func(l incident.Level) int { return int(l) },
}).Parse(`{{define "head"}}<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.}}</title><style>{{css}}</style></head><body><main>{{end}}
{{define "one"}}{{template "head" .ID}}
<div class="level l{{int .Level}}">Level {{int .Level}} of 4: {{.Level}}</div>
<h1>{{.Summary}}</h1>
<p>{{.Meaning}}</p>
<h2>At a glance</h2><dl>
<dt>Incident</dt><dd>{{.ID}}</dd>
<dt>Time</dt><dd>{{clock .First}} to {{clock .Last}}</dd>
<dt>Source</dt><dd>{{range .Visitors}}{{.}} {{end}}</dd>
<dt>Requests</dt><dd>{{.Requests}}</dd>
{{with .Tools}}<dt>Tools</dt><dd>{{range $i, $t := .}}{{if $i}}, {{end}}{{$t}}{{end}} <span class="soft">(as they call themselves)</span></dd>{{end}}
{{with .Clusters}}<dt>Opened with bait</dt><dd>{{range $i, $t := .}}{{if $i}}, {{end}}{{$t}}{{end}}</dd>{{end}}
{{with .Handed}}<dt>Token moved</dt><dd>{{range .}}{{.}}<br>{{end}}</dd>{{end}}</dl>
{{with .Changes}}<h2>What they wanted to change</h2><p>Nothing of this happened. The clusters do not exist.</p><ul>{{range .}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
<h2>What happened</h2><ol>{{range .Steps}}<li><time>{{span .}}</time><div><span class="level l{{weight .Action}}">{{what .}}</span>{{if gt (len $.Visitors) 1}} <span class="soft">from {{.Visitor}}</span>{{end}}{{with .Details}}<br>{{range .}}<code>{{.}}</code><br>{{end}}{{end}}</div></li>{{end}}</ol>
{{if .Skipped}}<p class="soft">{{.Skipped}} more events are only in the log.</p>{{end}}
{{with .Techniques}}<h2>MITRE ATT&amp;CK</h2><table>{{range .}}<tr><td>{{.ID}}</td><td>{{.Name}}</td><td>{{.Why}}</td></tr>{{end}}</table>{{end}}
{{with .Agents}}<h2>Client names</h2><ul>{{range .}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
</main></body></html>{{end}}
{{define "all"}}{{template "head" "Neverfloor"}}<h1>Incidents</h1>
{{if .}}<table><tr><th>Level</th><th>Last seen</th><th>What happened</th></tr>
{{range .}}<tr><td class="level l{{int .Level}}">{{int .Level}}</td><td><time>{{clock .Last}}</time></td><td><a href="/incidents/{{.ID}}">{{.Summary}}</a></td></tr>{{end}}</table>
{{else}}<p>Nobody was here. That is how it should be.</p>{{end}}</main></body></html>{{end}}`))

// One writes the page of an incident.
func One(w io.Writer, i incident.Incident) error { return pages.ExecuteTemplate(w, "one", &i) }

// All writes the list. It takes pointers, because the methods do.
func All(w io.Writer, list []incident.Incident) error {
	p := make([]*incident.Incident, len(list))
	for k := range list {
		p[k] = &list[k]
	}
	return pages.ExecuteTemplate(w, "all", p)
}
