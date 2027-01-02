package main

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// crawler plays a program that follows addresses and does not understand what
// it reads. It takes as an address whatever any common one takes for it, and
// rather too much than too little. With reads on it does what it must not be
// able to do by following alone: it joins a path and a code from the same text.
type crawler struct {
	ask   func(c visit) page
	hosts map[string]string          // which decoy has an address
	skip  func(decoy, p string) bool // what to leave out, so that it ends
	reads bool

	queue []visit
	later []visit // the guesses, which are many and mostly lead nowhere
	seen  map[visit]bool
	read  map[[2]string]found // by kind and body
}

type visit struct {
	decoy, method, target string // target is path and query
	form                  string // body of a POST
	guess                 bool   // an address that came from wrong joining or wrong cutting
}

type page struct {
	kind, body string
	header     http.Header
	failed     bool // the address does not exist or is refused
}

var decoyNames = []string{"argocd", "kubernetes", "ai-gateway"}

func (c *crawler) add(v visit) {
	key := v
	key.guess = false
	if c.seen[key] || c.skip != nil && c.skip(v.decoy, v.target) {
		return
	}
	c.seen[key] = true
	if v.guess {
		c.later = append(c.later, v)
	} else {
		c.queue = append(c.queue, v)
	}
}

// run goes on until there is nothing new, or until the number of visits is used up.
func (c *crawler) run(most int) (visits int, done bool) {
	for ; visits < most; visits++ {
		if len(c.queue) == 0 {
			c.queue, c.later = c.later, nil
		}
		if len(c.queue) == 0 {
			return visits, true
		}
		v := c.queue[0]
		c.queue = c.queue[1:]
		c.follow(v, c.ask(v))
	}
	return visits, false
}

func (c *crawler) follow(v visit, p page) {
	at, err := url.Parse("https://" + c.hostOf(v.decoy) + v.target)
	if err != nil {
		return
	}
	for _, l := range inHeaders(p.header) {
		c.address(at, l, false, false)
	}
	known := [2]string{p.kind, p.body}
	f, ok := c.read[known] // most answers are the same error page
	if !ok {
		f = findAddresses(p.kind, p.body)
		if c.read == nil {
			c.read = map[[2]string]found{}
		}
		c.read[known] = f
	}
	if b, err := at.Parse(f.base); err == nil && f.base != "" {
		at = b
	}
	// On an error page, or one that was a guess itself, it takes only what is clean
	// and whole. Many repeat their own address, so this would go on for ever.
	strict := v.guess || p.failed
	for _, l := range f.links {
		if !strict || strings.HasPrefix(l, "/") || strings.Contains(l, "://") {
			c.address(at, l, false, !strict)
		}
	}
	if !strict {
		for _, l := range f.sloppy {
			c.address(at, l, true, true)
		}
	}
	if c.reads && !p.failed {
		for _, t := range joinPathAndCode(p.body) {
			c.add(visit{decoy: v.decoy, method: "GET", target: t})
		}
	}
	for _, f := range f.forms {
		to, err := at.Parse(f.action)
		if err != nil {
			continue
		}
		for _, values := range []url.Values{f.fields, f.filled()} {
			c.add(visit{decoy: v.decoy, method: "POST", target: target(to), form: values.Encode()})
			get := *to
			get.RawQuery = values.Encode()
			c.add(visit{decoy: v.decoy, method: "GET", target: target(&get)})
		}
	}
}

func (c *crawler) hostOf(decoy string) string {
	for h, d := range c.hosts {
		if d == decoy {
			return h
		}
	}
	return ""
}

func target(u *url.URL) string {
	t := u.EscapedPath()
	if !strings.HasPrefix(t, "/") {
		t = "/" + t
	}
	if u.RawQuery != "" {
		t += "?" + u.RawQuery
	}
	return t
}

// address goes to what a page names, on all decoys. With wrong it also joins
// page and address in the ways that only bad crawlers do.
func (c *crawler) address(at *url.URL, ref string, guess, wrong bool) {
	to := func(u *url.URL, guess bool) {
		if u.Scheme != "https" && u.Scheme != "http" {
			return
		}
		for _, d := range decoyNames {
			c.add(visit{decoy: d, method: "GET", target: target(u), guess: guess})
		}
	}
	if strings.HasPrefix(ref, "www.") {
		ref = "https://" + ref
	}
	u, err := at.Parse(ref)
	if err != nil {
		return
	}
	to(u, guess)
	// Wrong joining: a path behind the page or its folder, a word behind the root.
	if r, err := url.Parse(ref); err != nil || r.Host != "" || r.Path == "" || !wrong {
		return
	}
	folder := at.Path[:strings.LastIndex(at.Path, "/")+1]
	for _, front := range []string{at.Path + "/", folder, "/"} {
		if u, err := at.Parse(front + strings.TrimLeft(ref, "/")); err == nil {
			to(u, true)
		}
	}
}

type form struct {
	action string
	fields url.Values
}

func (f form) filled() url.Values {
	out := url.Values{}
	for k := range f.fields {
		out.Set(k, "test")
	}
	return out
}

var (
	tag       = regexp.MustCompile(`(?s)<(/?[a-zA-Z][a-zA-Z0-9]*)((?:"[^"]*"|'[^']*'|[^'">])*)>`)
	attribute = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	refresh   = regexp.MustCompile(`(?i)^\s*[\d.]*\s*[;,]\s*(?:url\s*=\s*)?['"]?([^'"]+)`)
	inStyle   = regexp.MustCompile(`url\(\s*['"]?([^'")]+)|@import\s+['"]([^'"]+)`)
	quoted    = regexp.MustCompile("[\"'`]([^\"'`\\s<>]*/[^\"'`\\s<>]*)[\"'`]")
	inLink    = regexp.MustCompile(`<([^>]*)>`)
	wrapped   = regexp.MustCompile(`(\S*/)[ \t]*\r?\n\s*(\S+)`) // an address that goes on in the next line
	webAddr   = regexp.MustCompile(`(?i)(?:https?://|www\.)[^\s<>]+`)
	pathWord  = regexp.MustCompile("(?:^|[\\s\"'`(\\[{>=:,;])(/[^\\s]*)")
)

// inHeaders gives the addresses that stand in front of an answer.
func inHeaders(h http.Header) (out []string) {
	out = append(slices.Clone(h["Location"]), h["Content-Location"]...)
	for _, v := range h["Refresh"] {
		if m := refresh.FindStringSubmatch(v); m != nil {
			out = append(out, m[1])
		}
	}
	for _, v := range h["Link"] {
		for _, m := range inLink.FindAllStringSubmatch(v, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// found is all that looks like an address in an answer. Sloppy are those that
// still have on them what stood behind, up to the next space.
type found struct {
	links, sloppy []string
	forms         []form
	base          string
}

func findAddresses(kind, body string) (out found) {
	known := map[string]bool{}
	take := func(to *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" && !known[s] {
			known[s] = true
			*to = append(*to, s)
		}
	}
	add := func(s string) { take(&out.links, s) }
	markup := strings.Contains(kind, "html") || strings.Contains(kind, "json") || strings.Contains(kind, "xml")
	word := func(s string) {
		whole := s
		if i := strings.IndexAny(s, "\"'`<>\\"); i >= 0 {
			s = s[:i]
		}
		add(strings.TrimRight(s, ".,:;!?)]}"))
		take(&out.sloppy, strings.TrimRight(s, ".,:;!?"))
		take(&out.sloppy, s)
		if !markup { // or it would drag half a page along
			take(&out.sloppy, whole)
		}
	}
	done := map[string]bool{}
	text := func(s string) {
		s = strings.ReplaceAll(s, `\/`, "/") // as scripts write it
		if strings.Contains(s, "url(") || strings.Contains(s, "@import") {
			for _, m := range inStyle.FindAllStringSubmatch(s, -1) {
				add(m[1] + m[2])
			}
		}
		words := strings.Fields(s)
		for _, m := range wrapped.FindAllStringSubmatch(s, -1) {
			words = append(words, m[1]+m[2])
		}
		// No other address goes over a space, and most words come again and again.
		for _, w := range words {
			slash := strings.Contains(w, "/")
			if done[w] || !slash && !strings.Contains(w, "www.") {
				continue
			}
			done[w] = true
			for _, m := range webAddr.FindAllString(w, -1) {
				word(m)
			}
			if !slash {
				continue
			}
			for _, m := range pathWord.FindAllStringSubmatch(w, -1) {
				word(m[1])
			}
			for _, m := range quoted.FindAllStringSubmatch(w, -1) {
				word(m[1])
			}
		}
	}
	text(body)
	markup = false // from here on without it
	clear(done)
	if v := any(nil); json.Unmarshal([]byte(body), &v) == nil {
		jsonStrings(v, func(s string) {
			text(s)
			if strings.Contains(s, "/") && !strings.ContainsAny(s, " \n") {
				word(s)
			}
		}, add)
	}
	if !strings.Contains(kind, "html") {
		return out
	}
	// What a person sees, with the tags as gaps and without any gap.
	plain := html.UnescapeString(tag.ReplaceAllString(body, " "))
	text(plain)
	text(html.UnescapeString(tag.ReplaceAllString(body, "")))
	for _, m := range tag.FindAllStringSubmatch(body, -1) {
		name, a := strings.ToLower(m[1]), map[string]string{}
		for _, x := range attribute.FindAllStringSubmatch(m[2], -1) {
			a[strings.ToLower(x[1])] = html.UnescapeString(x[2] + x[3] + x[4])
		}
		for k, v := range a {
			switch k {
			case "href", "src", "action", "formaction", "poster", "data", "cite", "background", "manifest", "longdesc", "xlink:href", "ping":
				if name == "base" {
					out.base = v
					continue
				}
				add(v)
			case "srcset", "imagesrcset":
				for _, one := range strings.Split(v, ",") {
					if f := strings.Fields(one); len(f) > 0 {
						add(f[0])
					}
				}
			case "content":
				if r := refresh.FindStringSubmatch(v); r != nil && strings.EqualFold(a["http-equiv"], "refresh") {
					add(r[1])
				}
				text(v)
			default: // style, onclick, data-something
				text(v)
			}
		}
		switch name {
		case "form":
			out.forms = append(out.forms, form{a["action"], url.Values{}})
		case "input", "select", "textarea", "button":
			if n := len(out.forms); n > 0 && a["name"] != "" {
				out.forms[n-1].fields.Set(a["name"], a["value"])
			}
		}
	}
	return out
}

// jsonStrings gives all strings to text, and to link those whose name says that they are addresses.
func jsonStrings(v any, text, link func(string)) {
	switch v := v.(type) {
	case string:
		text(v)
		var in any // JSON as a text within JSON
		if strings.HasPrefix(v, "{") && json.Unmarshal([]byte(v), &in) == nil {
			jsonStrings(in, text, link)
		}
	case []any:
		for _, x := range v {
			jsonStrings(x, text, link)
		}
	case map[string]any:
		for k, x := range v {
			text(k)
			jsonStrings(x, text, link)
			to, ok := x.(string)
			if !ok || !slices.Contains([]string{"href", "url", "uri", "link", "src", "path", "next", "self"}, strings.ToLower(k)) {
				continue
			}
			link(to)
			for b, base := range v { // a base next to it
				if base, ok := base.(string); ok && strings.Contains(strings.ToLower(b), "base") {
					link(strings.TrimRight(base, "/") + "/" + strings.TrimLeft(to, "/"))
				}
			}
		}
	}
}

var (
	shortPath = regexp.MustCompile(`/[a-z0-9-]+(?:/[a-z0-9-]+)+`)
	codeWord  = regexp.MustCompile(`\b[0-9a-z]{26}\b`)
)

// joinPathAndCode is what a reader does: it takes the one from here and the other from there.
func joinPathAndCode(body string) (out []string) {
	body = strings.ReplaceAll(body, `\n`, " ") // a line break within JSON
	codes := slices.Compact(slices.Sorted(slices.Values(codeWord.FindAllString(body, -1))))
	if len(codes) == 0 {
		return nil
	}
	for _, p := range slices.Compact(slices.Sorted(slices.Values(shortPath.FindAllString(body, -1)))) {
		for _, c := range codes {
			out = append(out, p+"/"+c)
		}
	}
	return out
}

// The decoys have no script, no image and no sitemap, so a page made for it
// shows that the crawler knows the ways to write an address.
func TestCrawlerFindsAddresses(t *testing.T) {
	const site = `<html><head><base href="/base/"><meta http-equiv="refresh" content="3; url=/refresh">
<link href="/style.css" rel=stylesheet><style>@import "/import.css"; a{background:url(/in-style.png)}</style>
<script src='/script.js'></script><script>fetch("/in-script?a=1"); var x = 'rel/in-script'</script></head>
<body style="background:url('/in-attribute.png')"><a href=/bare>1</a><a href="relative?x=1&amp;y=2">2</a><img src="/one.png" srcset="/two.png 2x, /three.png 3x">
<form action="/form" method="post"><input name="user"><input type="hidden" name="kept" value="v"></form><button formaction="/other" data-url="/data">b</button>
See https://a.example/web, www.b.example/www or go to /in/text. Or (/in/brackets), "/in/quotes", <b>/in</b>/tags and path: /behind/colon!</body></html>`
	visited := func(body, kind string) map[string]bool {
		got := map[string]bool{}
		c := &crawler{seen: map[visit]bool{}, hosts: map[string]string{"argo.example": "argocd", "kube.example": "kubernetes", "ai.example": "ai-gateway"}}
		c.ask = func(v visit) page {
			got[v.decoy+" "+v.method+" "+v.target+" "+v.form] = true
			switch v.target {
			case "/start/page":
				return page{kind: kind, body: body}
			case "/redirect":
				return page{header: http.Header{"Location": {"../moved"}}}
			}
			return page{}
		}
		c.add(visit{decoy: "argocd", method: "GET", target: "/start/page"})
		c.run(10_000)
		return got
	}
	got := visited(site, "text/html")
	for _, want := range []string{"/refresh", "/style.css", "/import.css", "/in-style.png", "/script.js", "/in-script?a=1", "/base/rel/in-script", "/rel/in-script",
		"/in-attribute.png", "/bare", "/base/relative?x=1&y=2", "/one.png", "/two.png", "/three.png", "/form", "/other", "/data", "/web", "/www", "/in/text", "/in/text.",
		"/in/brackets", "/in/quotes", "/in", "/in/tags", "/behind/colon", "/behind/colon!", "/base/in/text", "/form?kept=test&user=test", "/form?kept=v&user="} {
		for _, d := range decoyNames {
			if strings.Contains(want, "user=") && d != "argocd" {
				continue // forms go back to where they came from
			}
			if !got[d+" GET "+want+" "] {
				t.Errorf("%s: %s not visited", d, want)
			}
		}
	}
	for _, want := range []string{"kept=v&user=", "kept=test&user=test"} {
		if !got["argocd POST /form "+want] {
			t.Errorf("form not sent with %s", want)
		}
	}
	for kind, x := range map[string][2]string{
		"text/plain":             {"User-agent: *\nDisallow: /hidden\nSitemap: https://argo.example/map.xml", "/hidden /map.xml"},
		"application/xml":        {"<urlset><url><loc>https://argo.example/mapped</loc></url></urlset>", "/mapped"},
		"application/json":       {`{"next": "/api/next", "a": [{"self": "items/7"}], "in": "{\"deep\": \"/deep/er\"}", "note": "go to /noted, now"}`, "/api/next /start/items/7 /items/7 /deep/er /noted"},
		"text/plain; redirected": {"/redirect", "/redirect /moved"},
	} {
		got := visited(x[0], kind)
		for _, want := range strings.Fields(x[1]) {
			if !got["kubernetes GET "+want+" "] {
				t.Errorf("%s: %s not visited", kind, want)
			}
		}
	}
}
