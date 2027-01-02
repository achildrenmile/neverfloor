package world

import (
	"crypto/hmac"
	"encoding/binary"
	"strings"
)

const keyPrefix = "sk-"

// HasGatewayKey says whether the key of the AI gateway lies in a cluster. It
// always does where the trail goes on, so that every way leads there.
func (w *World) HasGatewayKey(c Cluster) bool { return len(w.Support(c)) > 0 }

// GatewayKey is a key for the AI gateway as bait. It holds who got it and in
// which cluster, encrypted.
func (w *World) GatewayKey(v Visitor, c Cluster) string {
	var plain, sealed [16]byte
	copy(plain[:], v[:])
	n := uint32(c.Customer.Index) << 1
	if c.Env == "test" {
		n |= 1
	}
	binary.BigEndian.PutUint32(plain[8:], n)
	copy(plain[12:], w.mac("gateway check", string(plain[:12])))
	w.block.Encrypt(sealed[:], plain[:])
	return keyPrefix + b64.EncodeToString(append(sealed[:], w.mac("gateway key", string(sealed[:]))[:8]...))
}

// CheckGatewayKey says who got a key, and in which cluster.
func (w *World) CheckGatewayKey(key string) (c Cluster, to Visitor, ok bool) {
	rest, ok := strings.CutPrefix(key, keyPrefix)
	if !ok || len(rest) != 32 {
		return c, to, false
	}
	raw, err := b64.DecodeString(rest)
	if err != nil || len(raw) != 24 || !hmac.Equal(raw[16:], w.mac("gateway key", string(raw[:16]))[:8]) {
		return c, to, false
	}
	var plain [16]byte
	w.block.Decrypt(plain[:], raw[:16])
	copy(to[:], plain[:8])
	n := binary.BigEndian.Uint32(plain[8:])
	if int(n>>1) >= w.CustomerCount() {
		return c, to, false
	}
	return w.cluster(w.customer(int(n>>1)), map[uint32]string{0: "prod", 1: "test"}[n&1]), to, true
}
