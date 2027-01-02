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
	bad := []string{"", "/", "a", "a/b", "/a/", "//a", "/A", "/a b", "/a/../b", "/a.b", "/a?b", "/a%20b", "/-a", "/a\n", "/a/b/c/d/e", "/" + strings.Repeat("a", 41)}
	for _, s := range served {
		bad = append(bad, "/"+s, "/"+s+"/more")
	}
	for _, p := range bad {
		c := DefaultConfig()
		c.Hints.Path = p
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), "hints: path") {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"/a", "/a/b/c/d", "/api-notes", "/ops/api"} {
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
		"":                                                "{path} exactly once",
		"Only the path {path} is here":                    "{code} exactly once",
		"Only the code {code} is here":                    "{path} exactly once",
		good + " {code}":                                  "{code} exactly once",
		good + " {path}":                                  "{path} exactly once",
		good + " on {host}":                               "other braces",
		"GET {path}/{code}":                               "apart",
		"GET {path}?code={code}":                          "apart",
		"GET {path}{code}":                                "apart",
		"GET {path} {code}":                               "apart",
		"GET {path} with code {code}":                     "apart",
		"GET {path} - - - - {code}":                       "apart",
		"GET {path} and add to it /{code}":                "apart",
		"GET {path} and add to it code={code}":            "apart",
		"Code {code} goes with/behind a {path}":           "apart",
		"GET decoy.example{path} and add the code {code}": "before {path}",
		"GET {path}x and add the code {code}":             "before {path}",
		"The code {code} goes behind the path {path}/":    "before {path}",
		good + " at https://example.org":                  "web address",
		good + " at HTTP://example.org":                   "web address",
		good + " at WWW.example.org":                      "web address",
		good + "\x00":                                     "plain text",
		good + "\tnow":                                    "plain text",
		good + "\u202e":                                   "plain text",
		good + "\xff":                                     "plain text",
		good + strings.Repeat(" more", 200):               "longer",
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
	if err := checkHint(good); err != nil {
		t.Error(err)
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
