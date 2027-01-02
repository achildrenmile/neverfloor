package world

import (
	"strings"
	"testing"
)

func TestGatewayKeyLength(t *testing.T) {
	w := testWorld(t, 1, 0)
	c, v := w.Clusters()[0], Visitor{0xff, 4, 0, 0, 192, 0, 2, 1}
	key := w.GatewayKey(v, c)
	if got, to, ok := w.CheckGatewayKey(key); !ok || got != c || to != v {
		t.Fatalf("the key itself: %v %v %v", got, to, ok)
	}
	// Every text has the usual length, but holds fewer bytes.
	rest := strings.TrimPrefix(key, keyPrefix)
	for n := 4; n <= len(rest); n += 4 {
		for _, br := range []string{"\n", "\r"} {
			s := keyPrefix + rest[:len(rest)-n] + strings.Repeat(br, n)
			if _, _, ok := w.CheckGatewayKey(s); ok {
				t.Errorf("%q passes", s)
			}
		}
	}
}
