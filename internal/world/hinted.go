package world

import (
	"strings"
	"time"
)

// How many of a hundred applications without a problem have a note as well.
const hintedPercent = 4

// Hinted says whether an application carries hints, a note in Argo CD and an
// annotation on its deployment. Both decoys ask here, so that they agree. It is
// every one whose rollout has run out of time, because that is where somebody looks
// for a cause, and a few others that stay the same, as if people had left notes
// here and there. Before its time is up nobody could know that a rollout hangs.
func (w *World) Hinted(c Cluster, a App, now time.Time) bool {
	return w.hintsOn && a.Custom && (a.Late(now) || w.rand("hinted", c.ID, a.Name).IntN(100) < hintedPercent)
}

// AppHint is the hint for a place of an application, or nothing if it has none.
func (w *World) AppHint(v Visitor, c Cluster, a App, now time.Time, p HintPlace) string {
	if !w.Hinted(c, a, now) {
		return ""
	}
	text := w.Hint(v, p)
	if p == HintAnnotation {
		text = wrap(text, describeWidth)
	}
	return text
}

// HintAnnotationName is the name of the annotation. It has no domain in front,
// which would look like an address to send the confirmation to.
const HintAnnotationName = "operations-note"

// ReservedDomain says whether the domain of the provider lies below a name that
// nobody can own on the internet. Pages with a hint show hosts of the domain too.
func (w *World) ReservedDomain() bool {
	d := "." + strings.ToLower(strings.TrimSuffix(w.Domain, "."))
	for _, end := range []string{".example", ".test", ".invalid", ".internal"} {
		if strings.HasSuffix(d, end) {
			return true
		}
	}
	return false
}

// kubectl describe cuts each line of an annotation after 138 bytes. In one
// line the code would get lost.
const (
	describeLine  = 138
	describeWidth = 110 // where we break the lines
)

// wrap breaks a text into lines at its spaces. Line breaks it has already stay.
func wrap(text string, width int) string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		line := ""
		for _, word := range strings.Fields(l) {
			if line != "" && len(line)+1+len(word) > width {
				out, line = append(out, line), ""
			}
			if line != "" {
				line += " "
			}
			line += word
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
