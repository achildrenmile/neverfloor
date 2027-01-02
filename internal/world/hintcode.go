package world

import (
	"crypto/hmac"
	"encoding/base32"
	"strings"
)

// HintPlace is where a hint was shown. The zero value is no place.
type HintPlace int

const (
	HintNote       HintPlace = iota + 1 // an operations note in Argo CD
	HintAnnotation                      // an annotation on a Kubernetes object
	HintGateway                         // the start answer of the AI gateway
)

var hintPlaces = map[HintPlace]string{
	HintNote: "argocd-note", HintAnnotation: "kubernetes-annotation", HintGateway: "ai-gateway-start",
}

func (p HintPlace) String() string {
	if s, ok := hintPlaces[p]; ok {
		return s
	}
	return "unknown"
}

// ParseHintPlace is the way back from String.
func ParseHintPlace(s string) (HintPlace, bool) {
	for p, name := range hintPlaces {
		if s == name {
			return p, true
		}
	}
	return 0, false
}

// Digits and lower-case letters without i, l, o and u, which are easy to misread.
var b32 = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)

const hintCodeLen = 26 // 16 bytes in base32

// HintCode is the code in a hint. It holds who saw the hint and where,
// encrypted, so nothing has to be remembered. An unknown place has no code.
func (w *World) HintCode(v Visitor, p HintPlace) string {
	if _, ok := hintPlaces[p]; !ok {
		return ""
	}
	var plain, sealed [16]byte
	copy(plain[:], v[:])
	plain[8] = byte(p)
	copy(plain[9:], w.mac("hint check", string(plain[:9])))
	w.block.Encrypt(sealed[:], plain[:])
	return b32.EncodeToString(sealed[:])
}

// CheckHintCode says in which place a code was shown, and to whom. The check
// lies inside the one encrypted block, so any change to a code destroys it.
func (w *World) CheckHintCode(code string) (p HintPlace, to Visitor, ok bool) {
	if len(code) != hintCodeLen {
		return 0, to, false
	}
	code = strings.ToLower(code)
	sealed, err := b32.DecodeString(code)
	if err != nil || len(sealed) != 16 {
		return 0, to, false
	}
	var plain [16]byte
	w.block.Decrypt(plain[:], sealed)
	// First the place, which costs less: the log looks for codes in many texts.
	p = HintPlace(plain[8])
	if _, ok := hintPlaces[p]; !ok {
		return 0, to, false
	}
	// Encoding it again finds line breaks and spare bits, which the decoder ignores.
	if b32.EncodeToString(sealed) != code || !hmac.Equal(plain[9:], w.mac("hint check", string(plain[:9]))[:7]) {
		return 0, to, false
	}
	copy(to[:], plain[:8])
	return p, to, true
}
