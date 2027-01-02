package events

import (
	"bytes"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/achildrenmile/neverfloor/internal/world"
)

// While hints are on, the log holds no code and nothing that came behind the
// path of the hints: an agent may send more than it was asked for. What stands
// before the path stays, or an attack could hide behind it.

const (
	followedMark = "/..."   // whatever came behind the path
	codeMark     = "[code]" // a code, wherever it stood
	codeLen      = 26
	partCode     = 8 // from this length on, a code cut off at the end counts as one

	maxPath  = 300 // characters of the address in the log
	maxAgent = 200
	beyond   = 200 // looked at behind these, for what the cut goes through
)

// redact works on what the log would hold and not on the whole request, so its
// cost has a limit whatever somebody sends. The answer may wait for it: it is
// done with hints off as well and then not used, or the time would tell.
func (r *Recorder) redact(e *Event, q *http.Request) {
	if r.hints == nil {
		return
	}
	path := r.redactText(e.Path, behind(q.URL.Path, maxPath), true)
	agent := r.redactText(e.Agent, behind(q.UserAgent(), maxAgent), false)
	detail := r.redactEnd(r.redactText(e.Detail, "", true), e.who)
	if r.hintsOn() {
		e.Path, e.Agent, e.Detail = path, agent, detail
	}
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
		if at, rest, ok := findPath(all, r.hints.HintPath()); ok && at < end {
			end, tail = at, r.hints.HintPath()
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
// decode, and what follows it.
func findPath(d decoded, path string) (at int, rest string, ok bool) {
	want := path[1:] // some texts of the decoys leave the first slash out
	single := !strings.Contains(want, "/")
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
		_, size := utf8.DecodeRuneInString(d.text[i:])
		rest = d.text[i+size:]
		// A path of one part may be a common word. It counts only where the decoys
		// take it, or the log would lose what other addresses say.
		if single && !(alone(string(out[:start])) && (rest == "" || !nameChar(byte(unicode.ToLower(rune(rest[0])))))) {
			continue
		}
		if start > 0 && out[start-1] == '/' {
			start--
		}
		return pos[start], rest, true
	}
	return 0, "", false
}

// alone says whether nothing but a cluster stands before a path.
func alone(before string) bool {
	rest, ok := strings.CutPrefix(before, "/clusters/")
	return before == "/" || ok && strings.IndexByte(rest, '/') == len(rest)-1
}

// nameChar says whether a small character can belong to a part of the path.
func nameChar(c byte) bool {
	return c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z'
}
