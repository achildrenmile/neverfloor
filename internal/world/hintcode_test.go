package world

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var (
	hintV4 = VisitorOf(netip.MustParseAddr("192.0.2.7"))
	hintV6 = VisitorOf(netip.MustParseAddr("2001:db8:1:2::3"))
)

func refuseHintCode(t *testing.T, w *World, code string) {
	t.Helper()
	if p, to, ok := w.CheckHintCode(code); ok || p != 0 || to != (Visitor{}) {
		t.Errorf("%q: got %v %v %v", code, p, to, ok)
	}
}

func TestHintPlace(t *testing.T) {
	for p, name := range map[HintPlace]string{
		HintNote: "argocd-note", HintAnnotation: "kubernetes-annotation", HintGateway: "ai-gateway-start",
	} {
		if p.String() != name {
			t.Errorf("%d is called %q", p, p)
		}
		if got, ok := ParseHintPlace(name); !ok || got != p {
			t.Errorf("%q: got %v %v", name, got, ok)
		}
	}
	for _, s := range []string{"", "unknown", "ARGOCD-NOTE", "argocd-note "} {
		if p, ok := ParseHintPlace(s); ok || p != 0 {
			t.Errorf("%q must not be a place", s)
		}
	}
}

func TestHintCode(t *testing.T) {
	w, later, other := testWorld(t, 1, 0), testWorld(t, 1, 100*day), testWorld(t, 2, 0)
	seen := map[string]bool{}
	for _, v := range []Visitor{hintV4, hintV6} {
		for p := range hintPlaces {
			code := w.HintCode(v, p)
			if len(code) != hintCodeLen || code != strings.ToLower(code) || seen[code] {
				t.Errorf("%v %v: bad code %q", v, p, code)
			}
			seen[code] = true
			if later.HintCode(v, p) != code {
				t.Errorf("%v %v: the code changed", v, p)
			}
			for _, c := range []string{code, strings.ToUpper(code)} {
				if gp, to, ok := w.CheckHintCode(c); !ok || gp != p || to != v {
					t.Errorf("%q: got %v %v %v", c, gp, to, ok)
				}
			}
			refuseHintCode(t, other, code)
		}
	}
	for _, p := range []HintPlace{0, -1, 4, 257} {
		if code := w.HintCode(hintV4, p); code != "" {
			t.Errorf("place %d has the code %q", p, code)
		}
	}
}

func TestHintCodeRefused(t *testing.T) {
	w := testWorld(t, 1, 0)
	for _, v := range []Visitor{hintV4, hintV6} {
		for p := range hintPlaces {
			code := w.HintCode(v, p)
			for i := range code {
				// Every byte, except the same letter in upper case.
				for b := 0; b < 256; b++ {
					if s := string([]byte{byte(b)}); !strings.EqualFold(s, code[i:i+1]) {
						refuseHintCode(t, w, code[:i]+s+code[i+1:])
					}
				}
				refuseHintCode(t, w, code[:i])
				refuseHintCode(t, w, code[i+1:])
			}
			for _, s := range []string{"0", " ", "\n", "=", "======", code} {
				refuseHintCode(t, w, code+s)
				refuseHintCode(t, w, s+code)
			}
		}
	}
	for _, s := range []string{
		"", " ", "hello", strings.Repeat("0", 26), strings.Repeat("z", 26), strings.Repeat("\n", 26),
		strings.Repeat("\r", 26), strings.Repeat("\x00", 26), strings.Repeat("\xff", 26), strings.Repeat("=", 26),
		strings.Repeat("0", 23) + "\u212a", // the Kelvin sign becomes a k in lower case
		strings.Repeat("0", 1<<20),
	} {
		refuseHintCode(t, w, s)
	}
}

// Blocks made by hand with the right key: every byte of the check counts, and
// so does the place.
func TestHintCodeCheck(t *testing.T) {
	w := testWorld(t, 1, 0)
	seal := func(place byte, spoil func(check []byte)) string {
		var plain, sealed [16]byte
		copy(plain[:], hintV4[:])
		plain[8] = place
		copy(plain[9:], w.mac("hint check", string(plain[:9])))
		spoil(plain[9:])
		w.block.Encrypt(sealed[:], plain[:])
		return b32.EncodeToString(sealed[:])
	}
	right := func([]byte) {}
	for p := range hintPlaces {
		if seal(byte(p), right) != w.HintCode(hintV4, p) {
			t.Fatalf("%v: the block made by hand is not the code", p)
		}
		for i := range 7 {
			for bit := range 8 {
				refuseHintCode(t, w, seal(byte(p), func(check []byte) { check[i] ^= 1 << bit }))
			}
		}
	}
	for _, p := range []byte{0, 4, 255} {
		refuseHintCode(t, w, seal(p, right))
	}
}

func TestHintCodeIsNoOtherBait(t *testing.T) {
	w := testWorld(t, 1, 0)
	c := w.Clusters()[0]
	a := SupportAccount
	for _, v := range []Visitor{hintV4, hintV6} {
		key, token := w.GatewayKey(v, c), w.Token(v, c, a)
		if _, _, ok := w.CheckGatewayKey(key); !ok {
			t.Fatal("the gateway key itself is refused")
		}
		if _, _, ok := w.CheckToken(c, token); !ok {
			t.Fatal("the token itself is refused")
		}
		rawKey, err := b64.DecodeString(strings.TrimPrefix(key, keyPrefix))
		if err != nil {
			t.Fatal(err)
		}
		unsigned, sig, _ := strings.Cut(token[len(w.tokenHead(c))+1:], ".")
		unsigned = w.tokenHead(c) + "." + unsigned
		rawSig, err := b64.DecodeString(sig)
		if err != nil {
			t.Fatal(err)
		}
		// As they are, cut to length, and their encrypted blocks in the form of a code.
		for _, s := range []string{
			key, key[:hintCodeLen], key[len(keyPrefix):][:hintCodeLen], token, token[:hintCodeLen], sig[:hintCodeLen],
			b32.EncodeToString(rawKey[:16]), b32.EncodeToString(rawSig[:16]),
		} {
			refuseHintCode(t, w, s)
		}

		for p := range hintPlaces {
			code := w.HintCode(v, p)
			sealed, err := b32.DecodeString(code)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{
				code, keyPrefix + code, keyPrefix + code + "000000",
				keyPrefix + b64.EncodeToString(append(bytes.Clone(sealed), rawKey[16:]...)),
			} {
				if _, _, ok := w.CheckGatewayKey(s); ok {
					t.Errorf("%q passes as a gateway key", s)
				}
			}
			for _, s := range []string{
				code, unsigned + "." + code,
				unsigned + "." + b64.EncodeToString(append(bytes.Clone(sealed), rawSig[16:]...)),
			} {
				if _, _, ok := w.CheckToken(c, s); ok {
					t.Errorf("%q passes as a token", s)
				}
				if _, _, _, ok := w.FindToken(s); ok {
					t.Errorf("%q is found as a token", s)
				}
			}
		}
	}
}

func FuzzCheckHintCode(f *testing.F) {
	w, err := New(DefaultConfig(), bytes.Repeat([]byte{1}, 32), epoch, func() time.Time { return epoch })
	if err != nil {
		f.Fatal(err)
	}
	code := w.HintCode(hintV4, HintNote)
	for _, s := range []string{"", code, strings.ToUpper(code), code[1:], code + "0", strings.Repeat("\n", 26)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		// Whatever is accepted must be exactly the code that was given out.
		if p, to, ok := w.CheckHintCode(s); ok && w.HintCode(to, p) != strings.ToLower(s) {
			t.Errorf("%q passes as a code for %v %v", s, to, p)
		}
	})
}
