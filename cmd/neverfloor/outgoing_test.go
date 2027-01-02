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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/achildrenmile/neverfloor/"

// The packages the program may use. Whoever needs another one looks first whether
// it can open a connection or start a program.
var packages = strings.Fields(`bufio bytes cmp compress/gzip context crypto/aes crypto/cipher crypto/ecdsa crypto/elliptic crypto/hmac
	crypto/rand crypto/sha256 crypto/tls crypto/x509 crypto/x509/pkix encoding/base32 encoding/base64 encoding/binary encoding/hex
	encoding/json encoding/pem errors flag fmt html/template io io/fs iter log maps math math/big math/rand/v2 net net/http net/netip
	net/url os os/signal path/filepath regexp runtime/debug slices strconv strings sync syscall time unicode unicode/utf8`)

// Of these packages only some things are fine, and all others count as a way out. Constants are always fine.
var onlyThese = map[string]string{
	"net":        "Addr Conn IP IPNet InterfaceAddrs JoinHostPort Listen Listener ParseIP SplitHostPort",
	"crypto/tls": "Certificate Config ConnectionState X509KeyPair",
	"syscall":    "",
	"os":         "Args Exit File Interrupt MkdirAll Open OpenFile ReadDir ReadFile Remove Stat Stderr Stdin Stdout WriteFile",
	"net/http": "ErrServerClosed Error HTTP2Config Handler HandlerFunc Header LocalAddrContextKey MaxBytesError MaxBytesReader " +
		"NewResponseController NewServeMux NotFound Redirect Request ResponseController ResponseWriter ServeMux Server StatusText",
}

// Listening to a name asks the DNS for it. So these are the only lines of main.go that have
// to do with it, each one once. All addresses come from the settings of the owner.
var listening = []string{
	`kubeServer := server(*kubeAddr, rec.Watch("kubernetes", kube.New(w, rec, kubeBase, aiBase, kubeCert.CA)), kubeCert.Server)`,
	`servers := []*http.Server{`,
	`server(*argoAddr, rec.Watch("argocd", argocd.New(w, rec, kubeBase)), argoCert.Server),`,
	`server(*aiAddr, rec.Watch("ai-gateway", gateway.New(w, rec, kubeBase)), aiCert.Server),`,
	`own := &http.Server{Addr: *statusAddr, Handler: status.New(tracker, journal, logDir), ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 5 * time.Minute}`,
	`ownListener, err := net.Listen("tcp", own.Addr)`,
	`l, err := net.Listen("tcp", s.Addr)`,
	`func server(addr string, h http.Handler, cert tls.Certificate) *http.Server {`,
	`return &http.Server{`,
	`Addr: addr, Handler: h,`,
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
	args := strings.Fields("list -export -deps -json=ImportPath,Dir,Export,Standard,GoFiles,CgoFiles,IgnoredGoFiles,SFiles,CFiles,SysoFiles,Error -- . net/http/httputil net/http/cgi go/build net/rpc net/smtp os/exec unsafe")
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

// waysOut lists everything in a package that could open a connection. changed
// holds files with other content than on the disk, or new ones.
func (s *source) waysOut(t *testing.T, p goPackage, changed map[string]string) (out []string) {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	lines := map[string][]string{}
	for _, name := range slices.Compact(slices.Sorted(slices.Values(append(slices.Collect(maps.Keys(changed)), p.GoFiles...)))) {
		text, ok := changed[name]
		if !ok {
			b, err := os.ReadFile(filepath.Join(p.Dir, name))
			if err != nil {
				t.Fatal(err)
			}
			text = string(b)
		}
		f, err := parser.ParseFile(fset, name, text, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files, lines[name] = append(files, f), strings.Split(text, "\n")
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		if s.export[path] == "" {
			return nil, fmt.Errorf("no compiled %s", path)
		}
		return os.Open(s.export[path])
	})}
	if _, err := conf.Check(p.ImportPath, fset, files, info); err != nil {
		t.Fatal(err)
	}
	program := p.ImportPath == module+"cmd/neverfloor"
	at := func(pos token.Pos) (file string, line int) {
		x := fset.Position(pos)
		return x.Filename, x.Line
	}
	say := func(pos token.Pos, what string) {
		file, line := at(pos)
		out = append(out, fmt.Sprintf("%s:%d: %s", file, line, what))
	}

	// The drill plays a visitor and may connect, but only inside its plain functions: an
	// init, a variable or a method could run without anybody calling the drill. And only
	// the command of that name may start it.
	type part struct{ from, to token.Pos }
	var free, start []part
	for _, f := range files {
		file, _ := at(f.Pos())
		for _, i := range f.Imports {
			if name := strings.Trim(i.Path.Value, `"`); !strings.HasPrefix(name, module) && !slices.Contains(packages, name) {
				say(i.Pos(), "package "+name+` is not in the list "packages" in outgoing_test.go. Add it if it can neither connect nor start a program.`)
			}
		}
		for _, d := range f.Decls {
			d, ok := d.(*ast.FuncDecl)
			if !program || !ok || d.Recv != nil || d.Name.Name == "init" {
				continue
			}
			if file == "drill.go" {
				free = append(free, part{d.Body.Pos(), d.Body.End()})
			} else if file == "main.go" && d.Name.Name == "main" {
				ast.Inspect(d, func(n ast.Node) bool {
					if c, ok := n.(*ast.CaseClause); ok && len(c.List) == 1 && types.ExprString(c.List[0]) == `"drill"` {
						start = append(start, part{c.Pos(), c.End()})
					}
					return true
				})
			}
		}
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			if a, ok := n.(*ast.AssignStmt); ok && program {
				for _, l := range a.Lhs {
					if x, ok := ast.Unparen(l).(*ast.StarExpr); ok && types.Identical(info.TypeOf(x), types.Typ[types.String]) {
						say(l.Pos(), "changes a setting: the addresses must stay as the owner gave them. Use a variable of your own.")
					}
				}
			}
			return true
		})
	}
	in := func(parts []part, pos token.Pos) bool {
		return slices.ContainsFunc(parts, func(p part) bool { return p.from <= pos && pos < p.to })
	}

	listens := map[string][]int{} // the known lines, and where they stand
	for id, o := range info.Uses {
		if in(free, id.Pos()) || o.Pkg() == nil {
			continue
		}
		from, name := o.Pkg().Path(), o.Name()
		f, isFunc := o.(*types.Func)
		if program && isFunc && from == p.ImportPath {
			if file, _ := at(o.Pos()); file == "drill.go" && !(name == "drill" && in(start, id.Pos())) {
				say(id.Pos(), `the drill: it connects, so only its case in main() may start it. Call it nowhere else, and use none of its functions.`)
			}
		}
		if isFunc && strings.HasPrefix(name, "ListenAndServe") { // of any type
			say(id.Pos(), name+": it takes its address from somewhere else. Use net.Listen and Serve, as run does.")
			continue
		}
		_, isConst := o.(*types.Const)
		few, checked := onlyThese[from]
		field, isVar := o.(*types.Var)
		isField := isVar && field.IsField()
		if checked && !isConst && !isField {
			known := name
			if isFunc && f.Signature().Recv() != nil {
				known = receiver(f) // the code need not name the type
			}
			if !slices.Contains(strings.Fields(few), known) {
				say(id.Pos(), from+"."+name+` is not in the list "onlyThese" in outgoing_test.go. Add `+known+` there if it can neither connect, look up a name nor start a program.`)
				continue
			}
		}
		if from == "net" && name == "Listen" || from == "net/http" && (name == "Server" || name == "Addr" && isField) ||
			program && from == p.ImportPath && name == "server" && isFunc {
			file, line := at(id.Pos())
			text := strings.TrimSpace(lines[file][line-1])
			if !program || file != "main.go" || !slices.Contains(listening, text) {
				say(id.Pos(), `listens: this line is not in the list "listening" in outgoing_test.go. Add it there if its address comes only from the owner's settings.`)
			} else if !slices.Contains(listens[text], line) {
				if listens[text] = append(listens[text], line); len(listens[text]) > 1 {
					say(id.Pos(), `listens once more: this line of the list "listening" in outgoing_test.go may stand in main.go only once. Write the second one differently and add it there if its address comes only from the owner's settings.`)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// receiver is the name of the type that a method belongs to.
func receiver(f *types.Func) string {
	r := types.Unalias(f.Signature().Recv().Type())
	if p, ok := r.(*types.Pointer); ok {
		r = types.Unalias(p.Elem())
	}
	if n, ok := r.(*types.Named); ok {
		return n.Obj().Name()
	}
	return "a type without a name"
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
		for _, w := range s.waysOut(t, p, nil) {
			t.Errorf("%s: %s", p.ImportPath, w)
		}
	}
	if len(s.own) < 10 {
		t.Errorf("only %d packages seen", len(s.own))
	}
	t.Logf("%d packages for %s/%s", len(s.own), runtime.GOOS, runtime.GOARCH)
}

// The same look finds a way out that somebody hides in the program.
func TestPlantedConnectionIsNoticed(t *testing.T) {
	s := programSource(t)
	find := func(path string) goPackage {
		i := slices.IndexFunc(s.own, func(p goPackage) bool { return p.ImportPath == module+path })
		if i < 0 {
			t.Fatal("no package ", path)
		}
		return s.own[i]
	}
	check := func(p goPackage, what, file, text, want string) {
		t.Helper()
		got := s.waysOut(t, p, map[string]string{file: text})
		if !slices.ContainsFunc(got, func(g string) bool {
			return strings.HasPrefix(g, file+":") && (strings.Contains(g, ": "+want+" ") || strings.Contains(g, ": "+want+": "))
		}) {
			t.Errorf("%s: not noticed as %s, only %v", what, want, got)
		}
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
		{`"net"`, `_, _ = net.Listen("tcp", "a.example:0")`, "listens"},
		{`"net/http"`, `_ = http.ListenAndServe("a.example:0", nil)`, "ListenAndServe"},
		{`"net/http"`, `_ = (&http.Server{}).ListenAndServe()`, "ListenAndServe"},
		{`"net/http"`, `var s interface{ ListenAndServe() error } = new(http.Server); _ = s.ListenAndServe()`, "ListenAndServe"},
		{`"net/http"`, `_ = http.Server{Addr: "a.example:0"}`, "listens"},
		{`"net/http"`, `_, _ = http.Get("")`, "net/http.Get"},
		{`"net/http"`, `_, _ = http.Post("", "", nil)`, "net/http.Post"},
		{`"net/http"`, `_, _ = http.Head("")`, "net/http.Head"},
		{`"net/http"`, `var c struct{ http.Client }; _, _ = c.Get("")`, "net/http.Client"},
		{`"net/http"`, `_, _ = http.DefaultTransport.RoundTrip(nil)`, "net/http.DefaultTransport"},
		{`"net/http"`, `_ = http.Transport{}`, "net/http.Transport"},
		{`"crypto/tls"`, `_, _ = tls.Dial("tcp", "", nil)`, "crypto/tls.Dial"},
		{`"crypto/tls"`, `_ = tls.Client(nil, nil)`, "crypto/tls.Client"},
		{`"net/http/httputil"`, `_ = httputil.ReverseProxy{}`, "package net/http/httputil"},
		{`"net/http/cgi"`, `_ = cgi.Handler{Path: "curl"}`, "package net/http/cgi"},
		{`"go/build"`, `_, _ = build.Import("a.example/b", "", 0)`, "package go/build"},
		{`"net/rpc"`, `_, _ = rpc.Dial("tcp", "")`, "package net/rpc"},
		{`"net/smtp"`, `_, _ = smtp.Dial("")`, "package net/smtp"},
		{`"os/exec"`, `_ = exec.Command("curl")`, "package os/exec"},
		{`"os"`, `_, _ = os.StartProcess("curl", nil, nil)`, "os.StartProcess"},
		{`"syscall"`, `_, _ = syscall.Socket(2, 1, 0)`, "syscall.Socket"},
		{`"syscall"`, `_, _, _ = syscall.RawSyscall(41, 2, 1, 0)`, "syscall.RawSyscall"},
		{`_ "unsafe"`, ``, "package unsafe"},
	} {
		check(decoy, c.code, "planted.go", "package gateway\nimport "+c.imports+"\nfunc planted() {\n"+c.code+"\n}\n", c.want)
	}

	read := func(file string) string {
		b, err := os.ReadFile(filepath.Join(program.Dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const get = `_, _ = http.Get("")`
	for _, c := range []struct{ code, want string }{
		{"func init() { " + get + " }", "net/http.Get"},
		{`var planted, _ = http.Get("")`, "net/http.Get"},
		{"var planted = func() int { " + get + "; return 0 }()", "net/http.Get"},
		{"var planted = drill(nil, nil)", "the drill"},
		{"type planted struct{}\nfunc (planted) String() string { " + get + "; return \"\" }", "net/http.Get"},
	} {
		check(program, "drill.go with "+c.code, "drill.go", read("drill.go")+"\n"+c.code+"\n", c.want)
	}
	const before = "\tservers := []*http.Server{\n"
	for _, c := range []struct{ code, want string }{
		{"go drill(nil, nil)", "the drill"},
		{"_ = drill", "the drill"},
		{`_, _ = net.Listen("tcp", "a.example:0")`, "listens"},
		{"_ = server(\"a.example:0\", nil, aiCert.Server)", "listens"},
		{`kubeServer.Addr = "a.example:0"`, "listens"},
		{`*statusAddr = "a.example:0"`, "changes a setting"},
		{"_ = kubeServer.ListenAndServe()", "ListenAndServe"},
		{"{\nown := kubeServer\nownListener, err := net.Listen(\"tcp\", own.Addr)\n_, _ = ownListener, err\n}", "listens once more"},
	} {
		text := strings.Replace(read("main.go"), before, c.code+"\n"+before, 1)
		if text == read("main.go") {
			t.Fatal("main.go has changed: no place to plant")
		}
		check(program, "run with "+c.code, "main.go", text, c.want)
	}

	// What is ordinary does not count.
	if got := s.waysOut(t, decoy, map[string]string{"planted.go": "package gateway\nimport \"net/http\"\nfunc planted(w http.ResponseWriter) { http.Error(w, \"\", http.StatusTeapot) }\n"}); got != nil {
		t.Errorf("an ordinary answer counts as a way out: %v", got)
	}
}
