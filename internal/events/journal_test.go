package events

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var noon = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func open(t *testing.T, dir string) *Journal {
	t.Helper()
	j, err := OpenJournal(dir, 1<<20, 5*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	return j
}

func fill(t *testing.T, j *Journal, from time.Time, n int) {
	t.Helper()
	for i := range n {
		if err := j.Add(&Event{Time: from.Add(time.Duration(i) * time.Minute), Visitor: "192.0.2.1", Path: fmt.Sprint("/", i), Detail: `,"seal":"x"}`}); err != nil {
			t.Fatal(err)
		}
	}
}

func problems(t *testing.T, dir, key string) string {
	t.Helper()
	c, err := Verify(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(c.Problems, "\n")
}

func TestJournalHoldsOverRestarts(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	key := j.FirstKey()
	fill(t, j, noon, 10)
	j.Close()
	j = open(t, dir)
	if j.FirstKey() != "" {
		t.Error("the key is shown a second time")
	}
	fill(t, j, noon.Add(24*time.Hour), 10)
	if p := problems(t, dir, key); p != "" {
		t.Error(p)
	}
	if p := problems(t, dir, strings.Repeat("ab", 32)); !strings.Contains(p, "does not belong") {
		t.Errorf("another key fits: %s", p)
	}
	for _, f := range []string{sealFile, "2026-12-01.jsonl"} {
		if raw, _ := os.ReadFile(filepath.Join(dir, f)); strings.Contains(string(raw), key) || strings.Contains(fmt.Sprintf("%x", raw), key) {
			t.Errorf("%s holds the first key", f)
		}
	}
}

func TestJournalShowsEveryChange(t *testing.T) {
	line := regexp.MustCompile(`(?m)^.*\n`)
	for name, x := range map[string]struct {
		do   func(string) string
		want string
	}{
		"value": {func(s string) string { return strings.Replace(s, `"path":"/3"`, `"path":"/4"`, 1) }, "entry 3 was changed"},
		"space": {func(s string) string { return strings.Replace(s, `"path":"/3"`, `"path": "/3"`, 1) }, "entry 3 was changed"},
		"seal":  {func(s string) string { return strings.Replace(s, `"}`+"\n", `" }`+"\n", 1) }, "was changed"},
		"left out": {func(s string) string {
			l := line.FindAllString(s, -1)
			return strings.Join(append(l[:3:3], l[4:]...), "")
		}, "entries 3 to 3 are missing"},
		"swapped": {func(s string) string {
			l := line.FindAllString(s, -1)
			l[3], l[4] = l[4], l[3]
			return strings.Join(l, "")
		}, "wrong place"},
		"twice":     {func(s string) string { return s + line.FindString(s) }, "wrong place"},
		"cut":       {func(s string) string { l := line.FindAllString(s, -1); return strings.Join(l[:7], "") }, "the end is missing: entries 7 to 9"},
		"garbage":   {func(s string) string { return "hello\n" + s }, "a line is damaged"},
		"all empty": {func(string) string { return "" }, "the end is missing"},
	} {
		dir := t.TempDir()
		j := open(t, dir)
		fill(t, j, noon, 10)
		path := filepath.Join(dir, "2026-12-01.jsonl")
		raw, _ := os.ReadFile(path)
		if err := os.WriteFile(path, []byte(x.do(string(raw))), 0o600); err != nil {
			t.Fatal(err)
		}
		if p := problems(t, dir, j.FirstKey()); !strings.Contains(p, x.want) {
			t.Errorf("%s: %q", name, p)
		}
	}
}

// Whoever has the machine has the present key. That must not help with the past.
func TestPresentKeyDoesNotOpenThePast(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	first := j.FirstKey()
	fill(t, j, noon, 10)
	j.Close()
	// Cut the log and go on writing with the present key, number moved back.
	path := filepath.Join(dir, "2026-12-01.jsonl")
	raw, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(raw), "\n")
	os.WriteFile(path, []byte(strings.Join(lines[:4], "")), 0o600)
	seal, _ := os.ReadFile(filepath.Join(dir, sealFile))
	seal[7] = 4
	os.WriteFile(filepath.Join(dir, sealFile), seal, 0o600)
	j = open(t, dir)
	fill(t, j, noon, 6)
	if p := problems(t, dir, first); !strings.Contains(p, "entry 4 was changed") || !strings.Contains(p, "does not belong") {
		t.Errorf("a forged past goes unnoticed: %q", p)
	}
}

func TestJournalAfterPowerCut(t *testing.T) {
	for name, cut := range map[string]func(path string, seal []byte){
		"key not moved on": func(path string, seal []byte) { os.WriteFile(filepath.Join(filepath.Dir(path), sealFile), seal, 0o600) },
		"half a line": func(path string, _ []byte) {
			f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString(`{"seq":10,"ti`)
			f.Close()
		},
	} {
		dir := t.TempDir()
		j := open(t, dir)
		fill(t, j, noon, 9)
		before, _ := os.ReadFile(filepath.Join(dir, sealFile))
		fill(t, j, noon.Add(time.Hour), 1)
		j.Close()
		cut(filepath.Join(dir, "2026-12-01.jsonl"), before)
		k := open(t, dir)
		fill(t, k, noon.Add(2*time.Hour), 3)
		p := problems(t, dir, j.FirstKey())
		if name == "half a line" {
			p = strings.TrimSpace(strings.Replace(p, "2026-12-01.jsonl: a line is damaged, after entry 10", "", 1))
		}
		if p != "" {
			t.Errorf("%s: %s", name, p)
		}
	}
}

func TestJournalForgetsAndLimits(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	for d := range 9 {
		fill(t, j, noon.Add(time.Duration(d)*24*time.Hour), 2)
	}
	files, _ := dayFiles(dir)
	if len(files) != 6 || files[0] != "2026-12-04.jsonl" {
		t.Errorf("kept %v", files)
	}
	if p := problems(t, dir, j.FirstKey()); p != "" {
		t.Error(p)
	}
	_, _, size := j.Stats()
	sum := int64(0)
	for _, f := range files {
		st, _ := os.Stat(filepath.Join(dir, f))
		sum += st.Size()
	}
	if size != sum {
		t.Errorf("size is %d, counted %d", sum, size)
	}
	j.limit = size + 1000
	for range 100 {
		j.Add(&Event{Time: noon.Add(9 * 24 * time.Hour), Action: Looked})
	}
	if err := j.Add(&Event{Time: noon.Add(9 * 24 * time.Hour), Action: BaitUsed, Bait: true}); err != nil {
		t.Errorf("no room for what matters: %v", err)
	}
	if _, dropped, size := j.Stats(); dropped == 0 || size > j.limit {
		t.Errorf("dropped %d, size %d of %d", dropped, size, j.limit)
	}
}

func TestSealIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	fill(t, j, noon, 1)
	j.Close()
	os.Remove(filepath.Join(dir, sealFile))
	if _, err := OpenJournal(dir, 1<<20, time.Hour); err == nil {
		t.Error("a log without its seal was continued")
	}
}

// The copy on another machine is made while the log goes on.
func TestVerifyGrowingCopy(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	fill(t, j, noon, 10)
	j.Close()
	path := filepath.Join(dir, "2026-12-01.jsonl")
	raw, _ := os.ReadFile(path)
	os.Remove(filepath.Join(dir, sealFile))
	os.WriteFile(path, raw[:len(raw)-30], 0o600)
	c, err := Verify(dir, j.FirstKey())
	if err != nil || !c.Growing || c.Entries != 9 || len(c.Problems) != 0 {
		t.Errorf("a cut last line: %+v, %v", c, err)
	}
	os.WriteFile(path, []byte(strings.Replace(string(raw), `"path":"/3"`, `"path":"/4"`, 1)), 0o600)
	if p := problems(t, dir, j.FirstKey()); !strings.Contains(p, "entry 3 was changed") {
		t.Errorf("a change goes unnoticed: %q", p)
	}
	os.WriteFile(path, []byte("hello\n"+string(raw)), 0o600)
	if p := problems(t, dir, j.FirstKey()); !strings.Contains(p, "a line is damaged") {
		t.Errorf("a damaged line goes unnoticed: %q", p)
	}
}

func TestNobodyFillsTheLogAlone(t *testing.T) {
	dir := t.TempDir()
	j, err := OpenJournal(dir, 50<<20, 5*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	long := strings.Repeat("<", 300)
	for range 10_000 {
		j.Add(&Event{Time: noon, Visitor: "192.0.2.1", Path: long})
	}
	if _, dropped, size := j.Stats(); dropped == 0 || size > shareLooks+1000 {
		t.Errorf("one visitor wrote %d bytes, %d dropped", size, dropped)
	}
	for _, e := range []*Event{{Visitor: "192.0.2.1", Action: ChangeAttempted}, {Visitor: "192.0.2.2"}, {Time: noon.Add(24 * time.Hour), Visitor: "192.0.2.1"}} {
		if e.Time.IsZero() {
			e.Time = noon
		}
		if err := j.Add(e); err != nil {
			t.Errorf("no room for %+v: %v", e, err)
		}
	}
	if p := problems(t, dir, j.FirstKey()); p != "" {
		t.Error(p)
	}
}

func TestFullLogForgetsTheOldest(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	for d := range 4 {
		fill(t, j, noon.Add(time.Duration(d)*24*time.Hour), 50)
	}
	_, _, size := j.Stats()
	j.limit = size
	if err := j.Add(&Event{Time: noon.Add(3 * 24 * time.Hour), Visitor: "192.0.2.9", Action: BaitUsed, Bait: true}); err != nil {
		t.Error(err)
	}
	if files, _ := dayFiles(dir); len(files) != 3 || files[0] != "2026-12-02.jsonl" {
		t.Errorf("kept %v", files)
	}
	if p := problems(t, dir, j.FirstKey()); p != "" {
		t.Error(p)
	}
}

func TestSince(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	for d := range 3 {
		fill(t, j, noon.Add(time.Duration(d)*24*time.Hour), 10)
	}
	for from, want := range map[uint64]int{0: 30, 9: 21, 10: 20, 25: 5, 30: 0} {
		n := 0
		if err := Since(dir, from, func([]byte) error { n++; return nil }); err != nil || n != want {
			t.Errorf("from %d: %d lines, %v", from, n, err)
		}
	}
	n := 0
	if err := Read(dir, noon.Add(24*time.Hour), func(*Event) { n++ }); err != nil || n != 20 {
		t.Errorf("read %d events, %v", n, err)
	}
}

// Damage must not keep the program from starting.
func TestEndlessLine(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	fill(t, j, noon, 3)
	j.Close()
	f, _ := os.OpenFile(filepath.Join(dir, "2026-12-01.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(strings.Repeat("x", 3<<20) + "\n")
	f.Close()
	j, err := OpenJournal(dir, 50<<20, 5*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	fill(t, j, noon.Add(time.Hour), 2)
	n := 0
	if err := Read(dir, time.Time{}, func(*Event) { n++ }); err != nil || n != 5 {
		t.Errorf("read %d events, %v", n, err)
	}
}

// Junk that anybody can send must not use up the room of what bait leads to.
func TestJunkDoesNotHideBait(t *testing.T) {
	dir := t.TempDir()
	j, err := OpenJournal(dir, 50<<20, 5*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	for _, bait := range []bool{false, true} {
		for range 30_000 {
			a := ChangeAttempted
			if bait {
				a = BaitUsed
			}
			j.Add(&Event{Time: noon, Visitor: "192.0.2.1", Action: a, Bait: bait, Path: strings.Repeat("x", 200)})
		}
	}
	if err := j.Add(&Event{Time: noon, Visitor: "192.0.2.1", Action: ChangeAttempted, Bait: true, Detail: "delete"}); err != nil {
		t.Error(err)
	}
	said := 0
	Read(dir, time.Time{}, func(e *Event) {
		if strings.HasPrefix(e.Detail, "share of the day used up") {
			said++
		}
	})
	if said != 2 {
		t.Errorf("the log says %d times that a share is used up", said)
	}
}

func TestHarmlessNeverPushesOutBait(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	fill(t, j, noon, 20)
	j.Add(&Event{Time: noon.Add(24 * time.Hour), Visitor: "192.0.2.2", Action: BaitUsed, Bait: true})
	later := noon.Add(48 * time.Hour)
	for n := range 20_000 {
		j.Add(&Event{Time: later, Visitor: fmt.Sprint("v", n), Path: strings.Repeat("x", 200)})
	}
	files, _ := dayFiles(dir)
	if len(files) != 2 || files[0] != "2026-12-02.jsonl" {
		t.Errorf("kept %v", files)
	}
	if err := j.Add(&Event{Time: later, Visitor: "192.0.2.3", Action: BaitUsed, Bait: true}); err != nil {
		t.Error(err)
	}
	if p := problems(t, dir, j.FirstKey()); p != "" {
		t.Error(p)
	}
}

func TestVerifyMissingBeginning(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	fill(t, j, noon, 10)
	fill(t, j, noon.Add(24*time.Hour), 10)
	path := filepath.Join(dir, "2026-12-02.jsonl")
	raw, _ := os.ReadFile(path)
	os.Remove(filepath.Join(dir, "2026-12-01.jsonl"))
	if p := problems(t, dir, j.FirstKey()); !strings.Contains(p, "the beginning is missing: entries 0 to 9") {
		t.Errorf("a deleted day goes unnoticed: %q", p)
	}
	os.WriteFile(path, []byte(strings.Join(strings.SplitAfter(string(raw), "\n")[4:], "")), 0o600)
	if p := problems(t, dir, j.FirstKey()); !strings.Contains(p, "the beginning is missing: entries 0 to 13") {
		t.Errorf("a cut beginning goes unnoticed: %q", p)
	}
}

func TestVerifyEndlessNumber(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	fill(t, j, noon, 3)
	os.Remove(filepath.Join(dir, sealFile))
	f, _ := os.OpenFile(filepath.Join(dir, "2026-12-01.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":1000000000000000,"seal":"00"}` + "\n")
	f.Close()
	if p := problems(t, dir, j.FirstKey()); !strings.Contains(p, "cannot be true") {
		t.Errorf("%q", p)
	}
}
