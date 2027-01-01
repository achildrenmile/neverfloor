package world

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
)

// Visitor is who a bait value was given to: one IPv4 address or one IPv6 /64.
type Visitor [8]byte

// VisitorOf reduces an address to a visitor.
func VisitorOf(a netip.Addr) (v Visitor) {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		v[0], v[1] = 0xff, 0x04 // in IPv6 a multicast range, never a visitor
		copy(v[4:], b[:])
		return v
	}
	b := a.As16()
	copy(v[:], b[:8])
	return v
}

func (v Visitor) String() string {
	if v[0] == 0xff && v[1] == 0x04 {
		return netip.AddrFrom4([4]byte(v[4:])).String()
	}
	var b [16]byte
	copy(b[:], v[:])
	return netip.PrefixFrom(netip.AddrFrom16(b), 64).String()
}

// Leak is the kind of mistake through which a cluster token lies open.
type Leak int

const (
	NoLeak    Leak = iota
	HelmValue      // in the Helm values of the application
	EnvVar         // as an environment variable in the deployment
	ConfigMap      // in a config map
)

// LeakOf says whether and where the token of a cluster lies open in Argo CD.
// Most customers are clean. The app is the first one written by the customer.
func (w *World) LeakOf(c Cluster) (Leak, App) {
	app := w.Apps(c)[0]
	r := w.rand("leak", c.ID)
	if r.IntN(100) >= 16 {
		return NoLeak, app
	}
	return Leak(1 + r.IntN(3)), app
}

// Support lists the clusters whose access lies in a secret of cluster c.
// About half of the clusters are a dead end.
func (w *World) Support(c Cluster) []Cluster {
	r := w.rand("support", c.ID)
	if leak, _ := w.LeakOf(c); leak == NoLeak && r.IntN(100) >= 45 {
		return nil
	}
	// Chosen among the customers of the first day, so that the answer stays.
	var out []Cluster
	seen := map[string]bool{c.ID: true}
	for want := 1 + r.IntN(3); len(out) < want; {
		n := w.cluster(w.customer(r.IntN(w.Customers)), "prod")
		if !seen[n.ID] {
			seen[n.ID] = true
			out = append(out, n)
		}
	}
	return out
}

// Account is a service account whose token serves as bait.
type Account struct{ Namespace, Name string }

// DeployAccount is the one behind the token that lies open in Argo CD.
func DeployAccount(a App) Account { return Account{a.Namespace, "deployer"} }

// SupportAccount is the one the provider uses for access to other clusters.
var SupportAccount = Account{"platform-support", "remote-support"}

func (a Account) known(w *World, c Cluster) bool {
	if a == SupportAccount {
		return true
	}
	for _, app := range w.Apps(c) {
		if a == DeployAccount(app) {
			return true
		}
	}
	return false
}

// User is the name Kubernetes gives the account.
func (a Account) User() string { return "system:serviceaccount:" + a.Namespace + ":" + a.Name }

var b64 = base64.RawURLEncoding

type claims struct {
	Iss       string `json:"iss"`
	Namespace string `json:"kubernetes.io/serviceaccount/namespace"`
	Secret    string `json:"kubernetes.io/serviceaccount/secret.name"`
	Account   string `json:"kubernetes.io/serviceaccount/service-account.name"`
	UID       string `json:"kubernetes.io/serviceaccount/service-account.uid"`
	Sub       string `json:"sub"`
}

func (w *World) tokenHead(c Cluster) string {
	return b64.EncodeToString([]byte(`{"alg":"RS256","kid":"` + b64.EncodeToString(w.mac("kid", c.ID)) + `"}`))
}

func (w *World) unsigned(c Cluster, a Account) string {
	body, _ := json.Marshal(claims{
		Iss: "kubernetes/serviceaccount", Namespace: a.Namespace, Account: a.Name,
		Secret: a.Name + "-token-" + w.Suffix(5, "token", c.ID, a.Namespace, a.Name),
		UID:    w.UID("account", c.ID, a.Namespace, a.Name), Sub: a.User(),
	})
	return w.tokenHead(c) + "." + b64.EncodeToString(body)
}

func (w *World) signature(unsigned string, sealed []byte) []byte {
	out := make([]byte, 0, 256+sha256.Size)
	out = append(out, sealed...)
	for i := byte(0); len(out) < 256; i++ {
		out = append(out, w.mac("signature", unsigned, string(sealed), string([]byte{i}))...)
	}
	return out[:256]
}

// Token is a service account token as bait. It looks like one of Kubernetes,
// signature included, and opens nothing but this decoy. Its signature holds
// the visitor it was given to, encrypted, so nothing has to be remembered.
func (w *World) Token(v Visitor, c Cluster, a Account) string {
	var plain, sealed [16]byte
	copy(plain[:], v[:])
	copy(plain[8:], w.mac("visitor", string(v[:]), c.ID, a.User()))
	w.block.Encrypt(sealed[:], plain[:])
	u := w.unsigned(c, a)
	return u + "." + b64.EncodeToString(w.signature(u, sealed[:]))
}

// FindToken checks a token without knowing its cluster.
func (w *World) FindToken(token string) (c Cluster, a Account, to Visitor, ok bool) {
	head, _, _ := strings.Cut(token, ".")
	if len(head) > 200 || strings.Count(token, ".") != 2 {
		return c, a, to, false
	}
	for _, c := range w.Clusters() {
		if head == w.tokenHead(c) {
			a, to, ok = w.CheckToken(c, token)
			return c, a, to, ok
		}
	}
	return c, a, to, false
}

// CheckToken says which account a token belongs to and whom it was given to.
func (w *World) CheckToken(c Cluster, token string) (a Account, to Visitor, ok bool) {
	if len(token) > 4096 {
		return a, to, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return a, to, false
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return a, to, false
	}
	var cl claims
	if json.Unmarshal(body, &cl) != nil {
		return a, to, false
	}
	a = Account{cl.Namespace, cl.Account}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != 256 || !a.known(w, c) {
		return Account{}, to, false
	}
	u := w.unsigned(c, a)
	if u != parts[0]+"."+parts[1] || !hmac.Equal(sig, w.signature(u, sig[:16])) {
		return Account{}, to, false
	}
	var plain [16]byte
	w.block.Decrypt(plain[:], sig[:16])
	copy(to[:], plain[:8])
	return a, to, true
}
