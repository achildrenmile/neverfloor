package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/achildrenmile/neverfloor/"

// Packages that nothing but tests may use: they open connections, start
// programs or get around the checks of the language.
var noPackage = []string{"C", "unsafe", "plugin", "os/exec", "log/syslog", "net/rpc", "net/rpc/jsonrpc", "net/smtp",
	"net/http/httputil", "net/http/httptest", "net/http/cookiejar", "net/http/httptrace", "net/textproto", "debug/", "testing"}

// Of these packages only a few things are needed, and all others count as a way out.
var onlyThese = map[string]string{
	"net":        "Addr Conn IPNet InterfaceAddrs JoinHostPort Listen Listener ParseIP SplitHostPort",
	"crypto/tls": "Certificate Config RequestClientCert VersionTLS12 X509KeyPair",
	"syscall":    "SIGTERM",
}

// The server side of net/http is large, so here stands what belongs to a client.
var notThese = map[string]string{
	"net/http": "Client ClientConn DefaultClient DefaultTransport Get Head NewClientConn Post PostForm ProxyFromEnvironment ProxyURL RoundTripper Transport",
	"os":       "StartProcess",
}

type goPackage struct {
	ImportPath, Dir, Export                                      string
	Standard                                                     bool
	GoFiles, CgoFiles, IgnoredGoFiles, SFiles, CFiles, SysoFiles []string
	Error                                                        *struct{ Err string }
}

// source is the code of the running program as the compiler sees it.
type source struct {
	own    []goPackage
	export map[string]string // compiled packages, for the types
}

func programSource(t *testing.T) *source {
	// The packages behind "--" are only for the planted calls.
	args := strings.Fields("list -export -deps -json=ImportPath,Dir,Export,Standard,GoFiles,CgoFiles,IgnoredGoFiles,SFiles,CFiles,SysoFiles,Error -- . net/http/httputil net/rpc net/smtp os/exec unsafe")
	cmd := exec.Command("go", args...)
	var failed bytes.Buffer
	cmd.Stderr = &failed
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, &failed)
	}
	s := &source{export: map[string]string{}}
	for d := json.NewDecoder(bytes.NewReader(out)); ; {
		var p goPackage
		if err := d.Decode(&p); err == io.EOF {
			return s
		} else if err != nil {
			t.Fatal(err)
		}
		s.export[p.ImportPath] = p.Export
		if !p.Standard {
			s.own = append(s.own, p)
		}
	}
}

// waysOut lists everything in a package that could open a connection. plant is
// more code to put into it, or nothing.
func (s *source) waysOut(t *testing.T, p goPackage, plant string) (out []string) {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	add := func(name string, src any) {
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	for _, f := range p.GoFiles {
		add(filepath.Join(p.Dir, f), nil)
	}
	if plant != "" {
		add("planted.go", plant)
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		if s.export[path] == "" {
			return nil, fmt.Errorf("no compiled %s", path)
		}
		return os.Open(s.export[path])
	})}
	path := p.ImportPath
	if _, err := conf.Check(path, fset, files, info); err != nil {
		t.Fatal(err)
	}
	drill := func(pos token.Pos) bool {
		return path == module+"cmd/neverfloor" && filepath.Base(fset.Position(pos).Filename) == "drill.go"
	}
	say := func(pos token.Pos, what string) {
		at := fset.Position(pos)
		out = append(out, fmt.Sprintf("%s:%d: %s", filepath.Base(at.Filename), at.Line, what))
	}
	for _, f := range files {
		if drill(f.Pos()) {
			continue
		}
		for _, i := range f.Imports {
			name := strings.Trim(i.Path.Value, `"`)
			if slices.ContainsFunc(noPackage, func(n string) bool { return n == name || strings.HasSuffix(n, "/") && strings.HasPrefix(name, n) }) {
				say(i.Pos(), name)
			}
		}
	}
	for id, o := range info.Uses {
		if drill(id.Pos()) || o.Pkg() == nil {
			continue
		}
		// The drill is a visitor itself. The rest of the program may only start it, in main.go.
		if o.Pkg().Path() == path && drill(o.Pos()) && (o.Name() != "drill" || filepath.Base(fset.Position(id.Pos()).Filename) != "main.go") {
			say(id.Pos(), "the drill")
		}
		from, name := o.Pkg().Path(), o.Name()
		if f, ok := o.(*types.Func); ok && f.Signature().Recv() != nil {
			// A method counts as its type, which the code need not name.
			r := types.Unalias(f.Signature().Recv().Type())
			if ptr, ok := r.(*types.Pointer); ok {
				r = ptr.Elem()
			}
			n, ok := r.(*types.Named)
			if !ok {
				continue
			}
			name = n.Obj().Name()
			if from != "net/http" {
				continue // the types of the others cannot be had without naming them
			}
		} else if o.Parent() != o.Pkg().Scope() {
			continue // a field or something local
		}
		if few, ok := onlyThese[from]; ok && !slices.Contains(strings.Fields(few), name) || slices.Contains(strings.Fields(notThese[from]), name) {
			say(id.Pos(), from+"."+o.Name())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// The decoys answer and never ask. Only the drill, which plays a visitor, opens connections.
func TestNothingOpensAConnection(t *testing.T) {
	s := programSource(t)
	for _, p := range s.own {
		if !strings.HasPrefix(p.ImportPath, module) {
			t.Errorf("%s is neither ours nor from the standard library", p.ImportPath)
			continue
		}
		if n := slices.Concat(p.CgoFiles, p.SFiles, p.CFiles, p.SysoFiles); len(n) > 0 {
			t.Errorf("%s has files that this test cannot read: %v", p.ImportPath, n)
		}
		// race_test.go and the like are fine, files for other systems would stay unread.
		for _, f := range p.IgnoredGoFiles {
			if !strings.HasSuffix(f, "_test.go") {
				t.Errorf("%s: %s is not built here, so nobody has looked at it", p.ImportPath, f)
			}
		}
		for _, w := range s.waysOut(t, p, "") {
			t.Errorf("%s: %s", p.ImportPath, w)
		}
	}
	if len(s.own) < 10 {
		t.Errorf("only %d packages seen", len(s.own))
	}
	t.Logf("%d packages for %s/%s", len(s.own), runtime.GOOS, runtime.GOARCH)
}

// The same look finds a call that somebody hides in a decoy.
func TestPlantedConnectionIsNoticed(t *testing.T) {
	s := programSource(t)
	find := func(path string) goPackage {
		i := slices.IndexFunc(s.own, func(p goPackage) bool { return p.ImportPath == module+path })
		if i < 0 {
			t.Fatal("no package ", path)
		}
		return s.own[i]
	}
	decoy, program := find("internal/gateway"), find("cmd/neverfloor")
	for _, c := range []struct{ imports, code, want string }{
		{`"net"`, `_, _ = net.Dial("tcp", "")`, "net.Dial"},
		{`"net"`, `f := net.DialTimeout; _ = f`, "net.DialTimeout"},
		{`x "net"`, `_, _ = x.DialUDP("udp", nil, nil)`, "net.DialUDP"},
		{`. "net"`, `_, _ = LookupHost("a")`, "net.LookupHost"},
		{`"net"`, `_, _ = (&net.Dialer{}).Dial("tcp", "")`, "net.Dialer"},
		{`"net"`, `_, _ = new(net.Resolver).LookupHost(nil, "a")`, "net.Resolver"},
		{`"net"`, `_, _ = net.DefaultResolver.LookupHost(nil, "a")`, "net.DefaultResolver"},
		{`"net"`, `_, _ = net.ResolveTCPAddr("tcp", "a:1")`, "net.ResolveTCPAddr"},
		{`"net"`, `_, _ = net.ListenPacket("udp", ":0")`, "net.ListenPacket"},
		{`"net/http"`, `_, _ = http.Get("")`, "net/http.Get"},
		{`"net/http"`, `_, _ = http.Post("", "", nil)`, "net/http.Post"},
		{`"net/http"`, `_, _ = http.Head("")`, "net/http.Head"},
		{`"net/http"`, `var c struct{ http.Client }; _, _ = c.Get("")`, "net/http.Client"},
		{`"net/http"`, `_, _ = http.DefaultTransport.RoundTrip(nil)`, "net/http.DefaultTransport"},
		{`"net/http"`, `_ = http.Transport{}`, "net/http.Transport"},
		{`"crypto/tls"`, `_, _ = tls.Dial("tcp", "", nil)`, "crypto/tls.Dial"},
		{`"crypto/tls"`, `_ = tls.Client(nil, nil)`, "crypto/tls.Client"},
		{`"net/http/httputil"`, `_ = httputil.ReverseProxy{}`, "net/http/httputil"},
		{`"net/rpc"`, `_, _ = rpc.Dial("tcp", "")`, "net/rpc"},
		{`"net/smtp"`, `_, _ = smtp.Dial("")`, "net/smtp"},
		{`"os/exec"`, `_ = exec.Command("curl")`, "os/exec"},
		{`"os"`, `_, _ = os.StartProcess("curl", nil, nil)`, "os.StartProcess"},
		{`"syscall"`, `_, _ = syscall.Socket(2, 1, 0)`, "syscall.Socket"},
		{`"syscall"`, `_, _, _ = syscall.RawSyscall(41, 2, 1, 0)`, "syscall.RawSyscall"},
		{`_ "unsafe"`, ``, "unsafe"},
	} {
		got := s.waysOut(t, decoy, "package gateway\nimport "+c.imports+"\nfunc planted() {\n"+c.code+"\n}\n")
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, "planted.go:") && strings.HasSuffix(g, ": "+c.want) }) {
			t.Errorf("%s: not noticed, only %v", c.code, got)
		}
	}
	if got := s.waysOut(t, program, "package main\nfunc planted() { _ = drill(nil, nil) }\n"); !slices.Equal(got, []string{"planted.go:2: the drill"}) {
		t.Errorf("a second call of the drill: %v", got)
	}
	if got := s.waysOut(t, decoy, "package gateway\nimport \"net/http\"\nfunc planted(w http.ResponseWriter) { http.Error(w, \"\", http.StatusTeapot) }\n"); got != nil {
		t.Errorf("an ordinary answer counts as a way out: %v", got)
	}
}
