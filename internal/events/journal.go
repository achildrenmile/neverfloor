package events

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// The journal is one file per day with one event per line. Every line is
// sealed with a key of its own. The next key is the hash of the last one, and
// the last one is overwritten. Whoever takes over the machine finds only the
// key for the future: entries of the past cannot be changed or left out
// without the first key noticing. That one is shown once and stored nowhere.

const (
	dayFile  = "2006-01-02.jsonl"
	sealFile = "seal"
	sealMark = `,"seal":"`
	maxLine  = 1 << 20
)

// What one visitor may write on a day: nobody fills the log alone. What
// matters has room of its own.
const (
	shareLooks   = 1 << 20
	shareSerious = 4 << 20
	shareFollows = 64 << 10 // one confirmation tells it all
	maxSharers   = 50_000
)

// What an entry is worth. Anybody can pretend to change something, so only
// bait makes an entry serious, and each kind has a share of its own. That way
// a confirmation finds room after any number of looks and attempted changes.
type worth int

const (
	look worth = iota
	change
	followed
	bait
	baitChange
)

func worthOf(e *Event) worth {
	switch {
	case e.Bait && e.Action >= ChangeAttempted:
		return baitChange
	case e.Bait:
		return bait
	case e.Followed != "":
		return followed
	case e.Action >= ChangeAttempted:
		return change
	}
	return look
}

type share struct {
	visitor string
	worth   worth
}

// The log speaks of itself under this name. No decoy has it.
const (
	ownName   = "log"
	forgotMsg = "older days deleted, the log begins with entry %d"
)

type sealKey [sha256.Size]byte

func (k sealKey) next() sealKey { return sha256.Sum256(append([]byte("next seal"), k[:]...)) }

func (k sealKey) seal(line []byte) string {
	m := hmac.New(sha256.New, k[:])
	m.Write(line)
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// Journal is the log on disk.
type Journal struct {
	mu      sync.Mutex
	dir     string
	keep    time.Duration
	limit   int64
	size    int64 // of all files
	day     string
	f       *os.File
	sealf   *os.File
	seq     uint64
	key     sealKey
	dropped uint64
	first   string
	used    map[share]int64 // on this day
	keeps   string          // a day known to hold bait
	forgot  bool            // a day was deleted, and the log does not say so yet
}

// OpenJournal continues the log in dir. It holds up to limit bytes and
// forgets days that are older than keep.
func OpenJournal(dir string, limit int64, keep time.Duration) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	j := &Journal{dir: dir, limit: limit, keep: keep, used: map[share]int64{}}
	path := filepath.Join(dir, sealFile)
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if files, err := dayFiles(dir); err != nil || len(files) > 0 {
			return nil, fmt.Errorf("%s holds a log but the seal is missing: move the log away to start a new one", dir)
		}
		if _, err := rand.Read(j.key[:]); err != nil {
			return nil, err
		}
		j.first = hex.EncodeToString(j.key[:])
	case err != nil:
		return nil, err
	case len(raw) != 8+len(j.key):
		return nil, fmt.Errorf("%s is damaged", path)
	default:
		j.seq = binary.BigEndian.Uint64(raw)
		copy(j.key[:], raw[8:])
	}
	if j.sealf, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600); err != nil {
		return nil, err
	}
	if err := j.recover(); err != nil {
		j.sealf.Close()
		return nil, err
	}
	return j, nil
}

// FirstKey is the key that checks the whole log. It is only known to the
// start that began the log.
func (j *Journal) FirstKey() string { return j.first }

// recover follows up what a power cut may have left undone.
func (j *Journal) recover() error {
	files, err := dayFiles(j.dir)
	if err != nil {
		return err
	}
	for _, f := range files {
		st, err := os.Stat(filepath.Join(j.dir, f))
		if err != nil {
			return err
		}
		j.size += st.Size()
	}
	if len(files) > 0 {
		path := filepath.Join(j.dir, files[len(files)-1])
		last, whole, err := lastLine(path)
		if err != nil {
			return err
		}
		if !whole {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return err
			}
			_, err = f.WriteString("\n")
			if err := errors.Join(err, f.Close()); err != nil {
				return err
			}
		}
		// The line was written, but the key was not moved on. One step is all
		// that can be missing; anything else is not ours to repair.
		var e struct{ Seq uint64 }
		if json.Unmarshal(last, &e) == nil && e.Seq == j.seq && len(last) > 0 {
			j.seq, j.key = j.seq+1, j.key.next()
		}
	}
	return j.saveKey()
}

func (j *Journal) saveKey() error {
	b := binary.BigEndian.AppendUint64(nil, j.seq)
	_, err := j.sealf.WriteAt(append(b, j.key[:]...), 0)
	return err
}

func lastLine(path string) (line []byte, whole bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	const most = 64 << 10
	from := max(0, st.Size()-most)
	b := make([]byte, st.Size()-from)
	if _, err := f.ReadAt(b, from); err != nil && err != io.EOF {
		return nil, false, err
	}
	whole = len(b) == 0 || b[len(b)-1] == '\n'
	b = bytes.TrimSuffix(b, []byte("\n"))
	return b[bytes.LastIndexByte(b, '\n')+1:], whole, nil
}

func dayFiles(dir string) ([]string, error) {
	all, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range all {
		if _, err := time.Parse(dayFile, e.Name()); err == nil {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// Add seals an event and writes it.
func (j *Journal) Add(e *Event) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.turn(e.Time); err != nil {
		j.dropped++
		return err
	}
	who := share{e.Visitor, worthOf(e)}
	// A flood of harmless requests must not use up the room for what matters.
	room, most := j.limit/5*4, int64(shareLooks)
	if who.worth >= bait {
		room, most = j.limit, shareSerious
	} else if who.worth == followed {
		most = shareFollows
	}
	if j.used[who] > most {
		j.dropped++
		return errors.New("this visitor has used up the share of the day")
	}
	line, err := j.line(e)
	if err != nil {
		j.dropped++
		return err
	}
	size := int64(len(line))
	if j.used[who]+size > most { // the last one says so
		c := *e // the alarm goes on with the whole one
		e = &c
		e.Detail = Clip("share of the day used up, more like this is not written: "+e.Detail, 200)
		j.used[who] = most + 1
	}
	for j.size+size+200 > room && j.forgetOldest(who.worth >= bait) {
	}
	if j.size+size+200 > room {
		j.dropped++
		return errors.New("the log is full")
	}
	if _, ok := j.used[who]; ok || len(j.used) < maxSharers {
		j.used[who] += size
	}
	if j.forgot {
		if err := j.append(&Event{Time: e.Time, Decoy: ownName, Detail: fmt.Sprintf(forgotMsg, j.firstSeq())}); err != nil {
			j.dropped++
			return err
		}
		j.forgot = false
	}
	if err := j.append(e); err != nil {
		j.dropped++
		return err
	}
	return nil
}

func (j *Journal) line(e *Event) ([]byte, error) {
	e.Seq = j.seq
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // it would make some signs six times as long
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	line := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	line = append(line[:len(line)-1:len(line)-1], sealMark+j.key.seal(line)+"\"}\n"...)
	return line, nil
}

func (j *Journal) append(e *Event) error {
	line, err := j.line(e)
	if err != nil {
		return err
	}
	n, err := j.f.Write(line)
	j.size += int64(n)
	if err != nil {
		return err
	}
	j.seq, j.key = j.seq+1, j.key.next()
	return j.saveKey()
}

// turn opens the file of the day and forgets the old ones.
func (j *Journal) turn(now time.Time) error {
	day := now.UTC().Format(dayFile)
	if day <= j.day { // never go back, even if the clock does
		return nil
	}
	f, err := os.OpenFile(filepath.Join(j.dir, day), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if j.f != nil {
		j.f.Close()
	}
	j.f, j.day = f, day
	clear(j.used)
	files, err := dayFiles(j.dir)
	if err != nil {
		return err
	}
	oldest := now.UTC().Add(-j.keep).Format(dayFile)
	for _, name := range files {
		if name >= oldest {
			break
		}
		j.forget(name)
	}
	return nil
}

func (j *Journal) forget(name string) bool {
	path := filepath.Join(j.dir, name)
	st, err := os.Stat(path)
	if err != nil || os.Remove(path) != nil {
		return false
	}
	j.size -= st.Size()
	j.forgot = true
	if name == j.keeps {
		j.keeps = ""
	}
	return true
}

// forgetOldest makes room, but never at the cost of the present day. What is
// harmless never pushes out a day on which bait was used.
func (j *Journal) forgetOldest(serious bool) bool {
	if !serious && j.keeps != "" {
		return false
	}
	files, err := dayFiles(j.dir)
	if err != nil || len(files) < 2 || files[0] >= j.day {
		return false
	}
	if !serious {
		held := false
		_ = eachLine(filepath.Join(j.dir, files[0]), func(b []byte) error {
			held = held || bytes.Contains(b, []byte(`,"bait":true`))
			return nil
		})
		if held {
			j.keeps = files[0]
			return false
		}
	}
	return j.forget(files[0])
}

// firstSeq is the number of the oldest entry that is left.
func (j *Journal) firstSeq() uint64 {
	files, _ := dayFiles(j.dir)
	for _, name := range files {
		n, found := uint64(0), false
		_ = eachLine(filepath.Join(j.dir, name), func(b []byte) error {
			if n, found = number(b); found {
				return errStop
			}
			return nil
		})
		if found {
			return n
		}
	}
	return j.seq
}

var errStop = errors.New("stop")

func number(line []byte) (uint64, bool) {
	var e struct{ Seq *uint64 }
	if json.Unmarshal(line, &e) != nil || e.Seq == nil {
		return 0, false
	}
	return *e.Seq, true
}

// Stats tells the number of entries so far, of dropped ones and the size.
func (j *Journal) Stats() (entries, dropped uint64, size int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.seq, j.dropped, j.size
}

// Close closes the files.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	var err error
	if j.f != nil {
		err = j.f.Close()
	}
	return errors.Join(err, j.sealf.Close())
}

// Lines calls f for every line in the log, from the oldest on.
func Lines(dir string, f func(file string, line []byte) error) error {
	files, err := dayFiles(dir)
	if err != nil {
		return err
	}
	for _, name := range files {
		if err := eachLine(filepath.Join(dir, name), func(b []byte) error { return f(name, b) }); err != nil {
			return err
		}
	}
	return nil
}

func eachLine(path string, f func([]byte) error) error {
	r, err := os.Open(path)
	if err != nil {
		return err
	}
	defer r.Close()
	in := bufio.NewReaderSize(r, 64<<10)
	var line []byte
	for {
		part, more, err := in.ReadLine()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(line) < maxLine { // the rest of a longer one is damage, not ours
			line = append(line, part...)
		}
		if more {
			continue
		}
		if err := f(line); err != nil {
			return err
		}
		line = line[:0]
	}
}

// Since calls f for every line from the entry with the number from on, and
// does not read the days before it.
func Since(dir string, from uint64, f func(line []byte) error) error {
	files, err := dayFiles(dir)
	if err != nil {
		return err
	}
	for len(files) > 1 {
		first, ok := uint64(0), false
		err := eachLine(filepath.Join(dir, files[1]), func(b []byte) error { first, ok = number(b); return errStop })
		if err != nil && !errors.Is(err, errStop) {
			return err
		}
		if !ok || first > from {
			break
		}
		files = files[1:]
	}
	for _, name := range files {
		if err := eachLine(filepath.Join(dir, name), func(b []byte) error {
			if n, ok := number(b); ok && n < from {
				return nil
			}
			return f(b)
		}); err != nil {
			return err
		}
	}
	return nil
}

// Read calls f for every event since a time that can be read.
func Read(dir string, since time.Time, f func(*Event)) error {
	files, err := dayFiles(dir)
	if err != nil {
		return err
	}
	for _, name := range files {
		if name < since.UTC().Format(dayFile) {
			continue
		}
		if err := eachLine(filepath.Join(dir, name), func(line []byte) error {
			var e Event
			if json.Unmarshal(line, &e) == nil && !e.Time.Before(since) && !e.Time.IsZero() && e.Decoy != ownName {
				f(&e)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// Check is the result of a look at the seals.
type Check struct {
	Entries  int
	From, To uint64 // numbers of the first and the last entry
	Growing  bool   // a copy without the seal file: nobody can tell what is missing at its end
	Problems []string
}

// maxGap is more than the log can lose in between.
const maxGap = 50_000_000

func scan(s string, n *uint64) bool {
	got, err := fmt.Sscanf(s, forgotMsg, n)
	return err == nil && got == 1
}

// Verify checks the log in dir with the first key. Without the seal file it
// is the copy of a log that goes on: its last line may be cut off.
func Verify(dir, first string) (c Check, err error) {
	var key sealKey
	raw, err := hex.DecodeString(strings.TrimSpace(first))
	if err != nil || len(raw) != len(key) {
		return c, errors.New("this is not a key: it has 64 hexadecimal digits")
	}
	copy(key[:], raw)
	state, err := os.ReadFile(filepath.Join(dir, sealFile))
	end := uint64(math.MaxUint64)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		c.Growing = true
	case err != nil:
		return c, err
	case len(state) != 8+len(key):
		return c, errors.New("the seal is damaged")
	default:
		end = binary.BigEndian.Uint64(state)
	}
	found := func(format string, a ...any) {
		if len(c.Problems) < 50 {
			c.Problems = append(c.Problems, fmt.Sprintf(format, a...))
		}
	}
	at := uint64(0)
	move := func(to uint64) {
		for ; at < to; at++ {
			key = key.next()
		}
	}
	expect, begun, torn := uint64(0), false, ""
	allowed := uint64(0) // so many entries the log says it has deleted itself
	err = Lines(dir, func(file string, line []byte) error {
		var e struct {
			Seq    uint64
			Seal   string
			Decoy  string
			Detail string
		}
		if torn != "" {
			found("%s", torn)
			torn = ""
		}
		i := bytes.LastIndex(line, []byte(sealMark))
		if i < 0 || json.Unmarshal(line, &e) != nil {
			if c.Growing {
				torn = fmt.Sprintf("%s: a line is damaged, after entry %d", file, expect)
				return nil
			}
			found("%s: a line is damaged, after entry %d", file, expect)
			return nil
		}
		if e.Seq < expect || e.Seq >= end {
			found("%s: entry %d is in the wrong place", file, e.Seq)
			return nil
		}
		if e.Seq-expect > maxGap { // each number costs a step, and a forged one could ask for endless steps
			found("%s: entry %d cannot be true", file, e.Seq)
			return nil
		}
		if begun && e.Seq > expect {
			found("%s: entries %d to %d are missing", file, expect, e.Seq-1)
		}
		move(e.Seq)
		if !hmac.Equal([]byte(key.seal(append(line[:i:i], '}'))), []byte(e.Seal)) || string(line[i:]) != sealMark+e.Seal+`"}` {
			found("%s: entry %d was changed", file, e.Seq)
		} else if e.Decoy == ownName {
			if n := uint64(0); scan(e.Detail, &n) {
				allowed = max(allowed, n)
			}
		}
		if !begun {
			c.From, begun = e.Seq, true
		}
		c.Entries++
		c.To, expect = e.Seq, e.Seq+1
		return nil
	})
	if err != nil {
		return c, err
	}
	if c.From > allowed {
		found("the beginning is missing: entries 0 to %d, and the log does not say that it deleted them", c.From-1)
	}
	if c.Growing {
		return c, nil
	}
	if expect < end {
		found("the end is missing: entries %d to %d", expect, end-1)
	}
	if end-at <= maxGap {
		move(end)
	}
	if !hmac.Equal(key[:], state[8:]) {
		found("the seal does not belong to this key: wrong key, or somebody replaced the log")
	}
	return c, nil
}
