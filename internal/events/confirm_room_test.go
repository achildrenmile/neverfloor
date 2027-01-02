package events

import (
	"strings"
	"testing"
	"time"
)

// Neither looks nor attempted changes use up the room for a confirmation.
func TestConfirmationHasRoomOfItsOwn(t *testing.T) {
	dir := t.TempDir()
	j, err := OpenJournal(dir, 1<<24, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	now := time.Now()
	for _, a := range []Action{Looked, ChangeAttempted} {
		for j.Add(&Event{Time: now, Visitor: "192.0.2.1", Action: a, Detail: strings.Repeat("x", 4000)}) == nil {
		}
	}
	if err := j.Add(&Event{Time: now, Visitor: "192.0.2.1", Followed: "argocd-note", HintFrom: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	n := 0
	err = Read(dir, now.Add(-time.Hour), func(e *Event) {
		if e.Followed == "argocd-note" && e.HintFrom == "192.0.2.2" {
			n++
		}
	})
	if err != nil || n != 1 {
		t.Errorf("read %d confirmations, %v", n, err)
	}
	_, _, before := j.Stats()
	for j.Add(&Event{Time: now, Visitor: "192.0.2.1", Followed: "argocd-note"}) == nil {
	}
	if _, _, after := j.Stats(); after-before > shareFollows+1000 {
		t.Errorf("confirmations of one visitor take %d bytes", after-before)
	}
}
