package events

import (
	"bytes"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/achildrenmile/neverfloor/internal/world"
)

// While hints are on, the log holds no code, and the address ends at the path of
// the hints: an agent may send more than it was asked for. What stands before
// the path stays, or an attack could hide behind it. For the same reason the
// detail, which joins several values, loses only the codes.
//
// Not found are:
//   - a part of a code, if a decoy has clipped the rest, unless it is one of the
//     visitor's own at the end of the detail
//   - the path with something between its parts, such as /automation;x/acknowledge
//   - the path right behind a letter, digit or hyphen, such as /x-automation/acknowledge
//
// If the path stands in the name of an object that a request to Argo CD or
// Kubernetes is about, the detail keeps that whole name, as for any other request.

const (
	followedMark = "/..."   // whatever came behind the path or vanished in it
	codeMark     = "[code]" // a code, wherever it stood
	codeLen      = 26
	partCode     = 8 // from this length on, a code cut off at the end counts as one

	maxPath  = 300 // characters of the address in the log
	maxAgent = 200
	beyond   = 200 // looked at behind these, for what the cut goes through
)

// redact works on what the log would hold and not on the whole request, so its
// cost has a limit whatever somebody sends. With hints off it does nothing.
func (r *Recorder) redact(e *Event, q *http.Request) {
	if !r.hintsOn() {
		return
	}
	e.Path = r.redactText(e.Path, behind(q.URL.Path, maxPath), true)
	e.Agent = r.redactText(e.Agent, behind(q.UserAgent(), maxAgent), false)
	e.Detail = r.redactEnd(r.redactText(e.Detail, "", false), e.who)
}

// behind is the text that follows the first n characters.
func behind(s string, n int) string {
	if len(s) <= n {
		return ""
	}
	return Clip(s[n:], beyond)
}

// redactText replaces the codes in a text and, with path, ends it at the path of
// the hints. more is what followed the text before it was clipped.
func (r *Recorder) redactText(text, more string, path bool) string {
	all := decode(text + more)
	end, tail := len(text), ""
	if path {
		if at, found, rest, ok := findPath(all, r.hints.HintPath()); ok && at < end {
			end, tail = at, found
			if strings.Trim(rest, `/\`) != "" {
				tail += followedMark
			}
		}
	}
	var out strings.Builder
	done, run := 0, 0
	for i := range len(all.text) {
		if !codeChar(all.text[i]) {
			run = 0
			continue
		}
		if run++; run < codeLen {
			continue
		}
		from := i + 1 - codeLen
		if all.pos[from] >= end {
			break
		}
		if _, _, ok := r.hints.CheckHintCode(all.text[from : i+1]); ok {
			out.WriteString(text[done:all.pos[from]] + codeMark)
			done, run = all.pos[i+1], 0
		}
	}
	if done < end {
		out.WriteString(text[done:end])
	}
	return out.String() + tail
}

// redactEnd replaces the beginning of a code at the end of a text that a decoy
// has clipped. Nobody can check a part of a code, but those of the visitor are known.
func (r *Recorder) redactEnd(text string, who world.Visitor) string {
	run := 0
	for run < len(text) && run < codeLen && codeChar(text[len(text)-1-run]) {
		run++
	}
	if run < partCode {
		return text
	}
	low := strings.ToLower(text[len(text)-run:])
	for _, p := range []world.HintPlace{world.HintNote, world.HintAnnotation, world.HintGateway} {
		code := r.hints.HintCode(who, p)
		for n := run; n >= partCode; n-- {
			if strings.HasPrefix(code, low[run-n:]) {
				return text[:len(text)-n] + codeMark
			}
		}
	}
	return text
}

func codeChar(c byte) bool {
	c |= 0x20 // makes letters small and leaves digits alone
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' && c != 'i' && c != 'l' && c != 'o' && c != 'u'
}

// decoded is a text without percent signs of an address. pos says where each
// character began before, and where the last one ended.
type decoded struct {
	text string
	pos  []int
}

// decode also undoes what was encoded several times. What is not valid stays as it is.
func decode(s string) decoded {
	out, pos := make([]byte, 0, len(s)), make([]int, 0, len(s)+1)
	for i := range len(s) {
		out, pos = append(out, s[i]), append(pos, i)
		for n := len(out); n >= 3 && out[n-3] == '%'; n = len(out) {
			hi, ok1 := hexDigit(out[n-2])
			lo, ok2 := hexDigit(out[n-1])
			if !ok1 || !ok2 {
				break
			}
			out, pos = append(out[:n-3], hi<<4|lo), pos[:n-2]
		}
	}
	return decoded{string(out), append(pos, len(s))}
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c|0x20 >= 'a' && c|0x20 <= 'f':
		return c | 0x20 - 'a' + 10, true
	}
	return 0, false
}

// findPath looks for a path at any depth, also if it is left again with "..", and
// with any text behind it. It says where the path began in the text before
// decode, and what follows it. found is the path, with a mark where ".." has
// taken something away between its parts.
func findPath(d decoded, path string) (at int, found, rest string, ok bool) {
	want := path[1:] // something like a space may stand in place of the first slash
	gap := -1        // where ".." last took something away
	out, pos := make([]byte, 0, len(d.text)), make([]int, 0, len(d.text))
	for i, c := range d.text {
		c = unicode.ToLower(c)
		switch {
		case c == '/' || c == '\\':
			slash := bytes.LastIndexByte(out, '/')
			if slash >= 0 {
				last := string(out[slash+1:])
				if last == "" {
					continue
				}
				if last == "." {
					out, pos = out[:slash+1], pos[:slash+1]
					continue
				}
				if last == ".." {
					out = out[:max(0, bytes.LastIndexByte(out[:slash], '/'))]
					pos = pos[:len(out)]
					gap = len(out)
				}
			}
			c = '/'
		case c >= utf8.RuneSelf:
			c = '?'
		}
		out, pos = append(out, byte(c)), append(pos, d.pos[i])
		start := len(out) - len(want)
		if start < 0 || string(out[start:]) != want || start > 0 && nameChar(out[start-1]) {
			continue
		}
		found = path
		if n := gap - start + 1; n > 0 { // path has one character more than want
			found = path[:n] + followedMark + path[n:]
		}
		_, size := utf8.DecodeRuneInString(d.text[i:])
		if start > 0 && out[start-1] == '/' {
			start--
		}
		return pos[start], found, d.text[i+size:], true
	}
	return 0, "", "", false
}

// nameChar says whether a small character can belong to a part of the path.
func nameChar(c byte) bool {
	return c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z'
}
