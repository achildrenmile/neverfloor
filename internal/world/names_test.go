package world

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestOwnNames(t *testing.T) {
	c := DefaultConfig()
	c.Customers, c.Names, c.Trades = 10, []string{"Alpha", "Beta", "Gamma", "Delta"}, []string{"Eins", "Zwei", "Drei"}
	w, err := New(c, bytes.Repeat([]byte{1}, 32), epoch, func() time.Time { return epoch.Add(1000 * day) })
	if err != nil {
		t.Fatal(err)
	}
	if n := w.CustomerCount(); n != 12 {
		t.Errorf("%d customers, there are 12 combinations", n)
	}
	for _, cl := range w.Clusters() {
		name, trade, _ := strings.Cut(strings.TrimSuffix(strings.TrimSuffix(cl.ID, "-prod"), "-test"), "-")
		if !strings.Contains("alpha beta gamma delta", name) || !strings.Contains("eins zwei drei", trade) {
			t.Errorf("%s is not made of the own names", cl.ID)
		}
	}
	for _, bad := range [][]string{{"Alpha", "Alpha", "Beta", "Gamma"}, {"alpha", "Beta", "Gamma", "Delta"}, {"Al-pha", "Beta", "Gamma", "Delta"}, {"Alpha"}} {
		c.Names = bad
		if c.validate() == nil {
			t.Errorf("%v is accepted", bad)
		}
	}
}
