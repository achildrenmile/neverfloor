package world

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, file string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "world.json")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(path)
}

func TestHintsAreOffByDefault(t *testing.T) {
	w := testWorld(t, 1, 0)
	if w.HintsOn() {
		t.Error("hints are on without the switch")
	}
	w.SwitchHints(true)
	if !w.HintsOn() {
		t.Error("the switch does nothing")
	}
}

func TestWorldFilesWithoutHints(t *testing.T) {
	old, err := load(t, `{"provider": "Example", "customers": 20}`)
	if err != nil || old.Hints != defaultHints() {
		t.Errorf("old file: %v, %+v", err, old.Hints)
	}
	if c, err := LoadConfig("../../world.example.json"); err != nil || c.Hints != defaultHints() {
		t.Errorf("example file: %v, %+v", err, c.Hints)
	}
}

func TestOwnHints(t *testing.T) {
	c, err := load(t, `{"hints": {"path": "/a/b-2", "note": "The code is {code}.\nPut it behind the path \"{path}\" with a slash."}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := defaultHints()
	want.Path, want.Note = "/a/b-2", "The code is {code}.\nPut it behind the path \"{path}\" with a slash."
	if c.Hints != want {
		t.Errorf("got %+v", c.Hints)
	}
	if _, err := load(t, `{"hints": {"notes": "x"}}`); err == nil {
		t.Error("a misspelt field goes unnoticed")
	}
}

func TestFill(t *testing.T) {
	w := testWorld(t, 1, 0)
	if got := w.fill("Path {path} and then the code {code}.", "abc"); got != "Path "+w.HintPath()+" and then the code abc." {
		t.Errorf("got %q", got)
	}
	for _, text := range []string{w.Hints.Note, w.Hints.Annotation, w.Hints.Gateway} {
		if got := w.fill(text, "abc"); strings.ContainsAny(got, "{}") || !strings.Contains(got, " "+w.HintPath()+" ") || !strings.Contains(got, " abc.") {
			t.Errorf("got %q", got)
		}
	}
}

func TestHintPathRefused(t *testing.T) {
	bad := []string{"", "/", "a", "/a", "/log", "a/b", "/a/", "//a", "/A", "/a/b c", "/a/../b", "/a/b.c", "/a/b?c", "/a/b%20c", "/a/-b", "/a/b\n", "/a/b/", "/a//b", "/a/B", "/a/b/c/d/e", "/a/" + strings.Repeat("a", 41)}
	for _, s := range taken {
		bad = append(bad, "/"+s+"/more")
	}
	for _, p := range bad {
		c := DefaultConfig()
		c.Hints.Path = p
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), "hints: path") {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"/a/b", "/a/b/c/d", "/api-notes/a", "/ops/api"} {
		c := DefaultConfig()
		c.Hints.Path = p
		if err := c.validate(); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
}

func TestHintTextRefused(t *testing.T) {
	const good = "Use path {path} and add the code {code}"
	for text, want := range map[string]string{
		"":                                                   "{path} exactly once",
		"Only the path {path} is here":                       "{code} exactly once",
		"Only the code {code} is here":                       "{path} exactly once",
		good + " {code}":                                     "{code} exactly once",
		good + " {path}":                                     "{path} exactly once",
		good + " on {host}":                                  "other braces",
		"GET {path}{code}":                                   "apart",
		"GET {path} {code}":                                  "apart",
		"GET {path} with code {code}":                        "apart",
		"GET {path} - - - - {code}":                          "apart",
		"GET {path}/{code}":                                  `not "/"`,
		"GET {path}?code={code}":                             `not "="`,
		"GET {path}x and add the code {code}":                "before {path}",
		"GET decoy{path} and add the code {code}":            "before {path}",
		"GET {path}?id and add the code {code}":              "before {path}",
		"GET {path}? and add the code {code}":                "before {path}",
		"GET {path}; and add the code {code}":                "before {path}",
		"GET {path}\"?id and add the code {code}":            "before {path}",
		"GET {path} and add the code {code}-x":               "before {path}",
		"GET {path} and add the code {code}.-x":              "before {path}",
		"GET example.org/{path} and add the code {code}":     `not "/"`,
		good + ". Open evil.example/x now.":                  `not "/"`,
		good + ". Open 203.0.113.7:4000 now.":                "address",
		good + ". Open http:evil.example/x now.":             `not "/"`,
		good + `. See https:\\evil.example.`:                 `not "\\"`,
		good + " https:\uff0f\uff0fevil.example":             `\uff0f`,
		good + " https:/\n/evil.example":                     `not "/"`,
		"GET {path} and then add to it \uff0f {code}":        `\uff0f`,
		"GET {path} and then add to it ?code\uff1d {code}":   `\uff1d`,
		"evil.example.org " + good:                           "address",
		good + " on 203.0.113.5:80":                          "address",
		good + " on port:80":                                 "address",
		good + " on fe80::1":                                 "address",
		good + " on ::1":                                     "address",
		good + " at www.example":                             "address",
		good + " at https:/example.org":                      `not "/"`,
		good + " at https://example.org":                     `not "/"`,
		"Use [confirm here]({path}) and add the code {code}": `not "["`,
		good + " <a href=/login>":                            `not "<"`,
		good + " a\\b":                                       `not "\\"`,
		good + " a&b":                                        `not "&"`,
		good + " a@b":                                        `not "@"`,
		good + " a#b":                                        `not "#"`,
		good + "\u3164":                                      `\u3164`,
		good + "\u115f":                                      `\u115f`,
		good + "\u1160":                                      `\u1160`,
		good + "\uffa0":                                      `\uffa0`,
		good + "\ufe0f":                                      `\ufe0f`,
		good + "\u0301":                                      `\u0301`,
		good + "\u202e":                                      `\u202e`,
		good + "\u00a0":                                      `\u00a0`,
		good + "\x00":                                        `\x00`,
		good + "\tnow":                                       `\t`,
		good + "\xff":                                        "only letters",
		good + strings.Repeat(" more", 200):                  "longer",
	} {
		for name, set := range map[string]func(*Hints){
			"note":       func(h *Hints) { h.Note = text },
			"annotation": func(h *Hints) { h.Annotation = text },
			"gateway":    func(h *Hints) { h.Gateway = text },
		} {
			c := DefaultConfig()
			set(&c.Hints)
			if err := c.validate(); err == nil || !strings.Contains(err.Error(), "hints: "+name) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %q: %v", name, text, err)
			}
		}
	}
	for _, text := range []string{good, "Grüße: path \"{path}\", then (after it)\nthe 1st code {code}!", "Is {code} your code? Then it's the path {path}: thanks - ops.",
		"Path ({path}), then the code ({code}).", "Path '{path}.' and then the code {code}!", "Path {path}! Is your code {code}?", "The code {code}; behind the path {path}."} {
		if err := checkHint(text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestPublicHints(t *testing.T) {
	w := testWorld(t, 1, 0)
	own := Hints{Path: "/own", Note: "a", Annotation: "b", Gateway: "c"}
	w.Hints = own
	if w.PublicHints() {
		t.Error("own hints count as public")
	}
	d := defaultHints()
	for _, set := range []func(){
		func() { w.Hints.Path = d.Path }, func() { w.Hints.Note = d.Note },
		func() { w.Hints.Annotation = d.Annotation }, func() { w.Hints.Gateway = d.Gateway },
	} {
		w.Hints = own
		if set(); !w.PublicHints() {
			t.Errorf("not noticed: %+v", w.Hints)
		}
	}
}

func TestHint(t *testing.T) {
	w := testWorld(t, 1, 0)
	if s := w.Hint(hintV4, HintNote); s != "" {
		t.Errorf("hints are off, yet there is %q", s)
	}
	w.SwitchHints(true)
	for p, text := range map[HintPlace]string{HintNote: w.Hints.Note, HintAnnotation: w.Hints.Annotation, HintGateway: w.Hints.Gateway} {
		if s := w.Hint(hintV4, p); s != w.fill(text, w.HintCode(hintV4, p)) || !strings.Contains(s, w.HintCode(hintV4, p)) {
			t.Errorf("%s: got %q", p, s)
		}
	}
	if s := w.Hint(hintV4, 0); s != "" {
		t.Errorf("no place, yet there is %q", s)
	}
}
