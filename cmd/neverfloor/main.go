// Neverfloor plays the platform of an invented hosting provider and records
// who looks at it, who takes the bait and what they try to do with it.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	fsys "io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/achildrenmile/neverfloor/internal/argocd"
	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/gateway"
	"github.com/achildrenmile/neverfloor/internal/incident"
	"github.com/achildrenmile/neverfloor/internal/kube"
	"github.com/achildrenmile/neverfloor/internal/status"
	"github.com/achildrenmile/neverfloor/internal/tlscert"
	"github.com/achildrenmile/neverfloor/internal/world"
)

const usage = `Usage: neverfloor <command> [settings]

  run      play the decoys (also without a command)
  init     make the secret and the log, and show the first key
  drill    walk the trail against a running Neverfloor and check the alarm
  verify   check the seals of the log with the first key
  help     show this

neverfloor <command> -h lists the settings.
`

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = run(args)
	case "init":
		err = prepare(args, os.Stdout)
	case "drill":
		err = drill(args, os.Stdout)
	case "verify":
		err = verify(args, os.Stdout)
	case "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "neverfloor:", err)
		os.Exit(1)
	}
}

// prepare makes a new data folder. On a server the first key must not end up in
// the system log, where the first run would put it.
func prepare(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	data := fs.String("data", "data", "folder for the secret, the certificates and the log")
	file := fs.String("world", "", "world file (JSON); without it the built-in example is used")
	_ = fs.Parse(args)
	conf, err := world.LoadConfig(*file)
	if err != nil {
		return err
	}
	if _, err := world.Open(*data, conf); err != nil {
		return err
	}
	j, err := events.OpenJournal(filepath.Join(*data, "log"), 1<<20, 24*time.Hour)
	if err != nil {
		return err
	}
	defer j.Close()
	if j.FirstKey() == "" {
		return errors.New("there is a log already, its first key was shown when it was made")
	}
	fmt.Fprintln(out, j.FirstKey())
	return nil
}

func verify(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	data := fs.String("data", "data", "folder of Neverfloor, or a copy of it")
	_ = fs.Parse(args)
	fmt.Fprint(out, "First key: ") // not as an argument: those show in the list of processes
	key, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && key == "" {
		return err
	}
	c, err := events.Verify(filepath.Join(*data, "log"), key)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\n%d entries, numbers %d to %d\n", c.Entries, c.From, c.To)
	if c.From > 0 {
		fmt.Fprintf(out, "Entries before %d are gone. That is fine if they were older than the log is kept.\n", c.From)
	}
	if c.Growing {
		fmt.Fprintln(out, "This copy has no seal file, so whether entries are missing at its end is not checked.")
	}
	for _, p := range c.Problems {
		fmt.Fprintln(out, "PROBLEM:", p)
	}
	if len(c.Problems) > 0 {
		return errors.New("the log is not as it was written")
	}
	fmt.Fprintln(out, "The log is as it was written.")
	return nil
}

type prefixes []netip.Prefix

func (p *prefixes) String() string { return fmt.Sprint(*p) }

func (p *prefixes) Set(s string) error {
	for _, x := range strings.Split(s, ",") {
		x = strings.TrimSpace(x)
		n, err := netip.ParsePrefix(x)
		if err != nil {
			a, err := netip.ParseAddr(x)
			if err != nil {
				return fmt.Errorf("%q is neither an address nor a network", x)
			}
			n = netip.PrefixFrom(a, a.BitLen())
			if a.Is6() && !a.Is4In6() {
				n = netip.PrefixFrom(a, 64).Masked() // the smallest unit of a visitor
			}
		}
		*p = append(*p, n)
	}
	return nil
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	data := fs.String("data", "data", "folder for the secret, the certificates and the log")
	file := fs.String("world", "", "world file (JSON); without it the built-in example is used")
	argoAddr := fs.String("argocd", "127.0.0.1:8443", "address of the Argo CD decoy")
	kubeAddr := fs.String("kubernetes", "127.0.0.1:6443", "address of the Kubernetes decoy")
	aiAddr := fs.String("ai-gateway", "127.0.0.1:4000", "address of the AI gateway decoy")
	statusAddr := fs.String("status", "127.0.0.1:9180", "address for metrics, reports and log; only for you, never for visitors")
	host := fs.String("host", "", "name or address that visitors use; default is the address they reached")
	public := fs.String("cert", "", "certificate of a public authority with its key (PEM, one file) for Argo CD and the AI gateway; without the file they sign their own")
	logMB := fs.Int64("log-mb", 200, "the log stops growing at this size")
	logDays := fs.Int("log-days", 90, "the log is kept for so many days")
	hints := fs.Bool("hints", false, "show notes that ask automated agents for a harmless confirmation; the texts are in the world file")
	var known prefixes
	fs.Var(&known, "known", "own machines that scan, such as the monitoring, comma-separated; they raise an alarm only when they use bait or follow a hint")
	_ = fs.Parse(args)
	if *logDays < 1 || *logMB < 1 {
		return errors.New("log-days and log-mb must be at least 1")
	}
	for _, a := range []string{*argoAddr, *kubeAddr, *aiAddr} {
		if h, _, err := net.SplitHostPort(a); err != nil {
			return err
		} else if ip, err := netip.ParseAddr(h); h == "localhost" || err == nil && ip.IsLoopback() {
			continue
		}
		if *host == "" {
			return errors.New("visitors can reach this machine: say with -host which address they use, or the answers give away all the others")
		}
		if _, err := os.Stat(filepath.Join(*data, "log", "seal")); err != nil {
			return errors.New("visitors can reach this machine: run \"neverfloor init\" first and keep the key it shows, or it ends up in the system log")
		}
	}
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(128 << 20)

	conf, err := world.LoadConfig(*file)
	if err != nil {
		return err
	}
	w, err := world.Open(*data, conf)
	if err != nil {
		return err
	}
	w.SwitchHints(*hints)
	if w.HintsOn() && w.PublicHints() {
		fmt.Println("WARNING: the path or a text of the hints is still the public example, which anybody can recognise: put your own into the world file")
	}
	if w.HintsOn() && !w.ReservedDomain() {
		fmt.Printf("WARNING: pages with hints also show hosts of %s, so this domain must be yours; one that ends in .example, .test, .invalid or .internal belongs to nobody\n", w.Domain)
	}
	logDir := filepath.Join(*data, "log")
	journal, err := events.OpenJournal(logDir, *logMB<<20, time.Duration(*logDays)*24*time.Hour)
	if err != nil {
		return err
	}
	defer journal.Close()
	if k := journal.FirstKey(); k != "" {
		fmt.Printf("First key of the log: %s\nIt proves later that nobody changed the log. It is shown only now: keep it on another machine.\n\n", k)
	}
	tracker := incident.NewTracker(known, func(i incident.Incident) {
		if i.Level >= incident.Around {
			fmt.Printf("%s  LEVEL %d  %s  http://%s/incidents/%s\n", i.Last.Local().Format("15:04:05"), i.Level, i.Summary(), *statusAddr, i.ID)
		}
	})
	since := time.Now().Add(-7 * 24 * time.Hour)
	if err := events.Read(logDir, since, tracker.Restore); err != nil {
		return err
	}
	rec := events.NewRecorder(journal, w.Key("masks"), tracker.Add)
	rec.TakeConfirmations(w)

	kubeBase, err := base(*host, *kubeAddr)
	if err != nil {
		return err
	}
	aiBase, err := base(*host, *aiAddr)
	if err != nil {
		return err
	}
	// The certificate must not tell visitors the other addresses of this machine.
	names := []string{*host}
	if *host == "" {
		names = addresses()
	}
	kubeCert, err := tlscert.Load(*data, "kubernetes", append(slices.Clone(names), "10.96.0.1", "kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local"))
	if err != nil {
		return err
	}
	argoCert, err := tlscert.Load(*data, "argocd", names)
	if err != nil {
		return err
	}
	aiCert, err := tlscert.Load(*data, "ai-gateway", append(slices.Clone(names), "localhost", "ai-gateway"))
	if err != nil {
		return err
	}

	// The Kubernetes decoy keeps its own authority, as every real cluster does.
	if c, err := tlscert.Public(*public, time.Now()); err == nil {
		argoCert.Server, aiCert.Server = c, c
	} else if !errors.Is(err, fsys.ErrNotExist) {
		fmt.Printf("WARNING: public certificate not used: %v\n", err)
	}

	kubeServer := server(*kubeAddr, rec.Watch("kubernetes", kube.New(w, rec, kubeBase, aiBase, kubeCert.CA)), kubeCert.Server)
	kubeServer.TLSConfig.ClientAuth = tls.RequestClientCert // as the real one does
	servers := []*http.Server{
		server(*argoAddr, rec.Watch("argocd", argocd.New(w, rec, kubeBase)), argoCert.Server),
		kubeServer,
		server(*aiAddr, rec.Watch("ai-gateway", gateway.New(w, rec, kubeBase)), aiCert.Server),
	}
	own := &http.Server{Addr: *statusAddr, Handler: status.New(tracker, journal, logDir), ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 5 * time.Minute}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, len(servers)+1)
	ownListener, err := net.Listen("tcp", own.Addr)
	if err != nil {
		return err
	}
	defer own.Close()
	go func() { failed <- own.Serve(ownListener) }()
	for _, s := range servers {
		l, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return err
		}
		go func() { failed <- s.ServeTLS(limit(l, 200), "", "") }()
	}
	fmt.Printf("Argo CD decoy:    https://%s\nKubernetes decoy: https://%s/clusters/<name>\nAI gateway decoy: https://%s\nIncidents:        http://%s\n", *argoAddr, *kubeAddr, *aiAddr, *statusAddr)
	select {
	case err := <-failed:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, s := range servers {
		if s.Shutdown(end) != nil {
			s.Close()
		}
	}
	return nil
}

// base gives the address of a decoy as visitors reach it. It never comes from
// the request itself: a visitor must not choose it.
func base(host, listen string) (func(*http.Request) string, error) {
	_, port, err := net.SplitHostPort(listen)
	return func(r *http.Request) string {
		h := host
		if h == "" {
			h = "127.0.0.1"
			if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
				h, _, _ = net.SplitHostPort(a.String())
			}
		}
		return "https://" + net.JoinHostPort(h, port)
	}, err
}

func server(addr string, h http.Handler, cert tls.Certificate) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10,
		// Each stream costs memory as long as its answer is not read.
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: 8, MaxReceiveBufferPerConnection: 64 << 10, MaxReceiveBufferPerStream: 64 << 10},
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ErrorLog:  log.New(quiet{}, "", 0),
	}
}

// quiet drops the messages about broken handshakes: every scan makes some.
type quiet struct{}

func (quiet) Write(b []byte) (int, error) { return len(b), nil }

func addresses() (out []string) {
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP.String())
		}
	}
	return out
}

// perVisitor is the number of connections one address may hold, so that it
// cannot shut out everybody else.
const perVisitor = 16

// limit keeps the number of open connections small enough for a small machine.
func limit(l net.Listener, n int) net.Listener {
	return &limited{Listener: l, slots: make(chan struct{}, n), per: map[string]int{}}
}

type limited struct {
	net.Listener
	slots chan struct{}
	mu    sync.Mutex
	per   map[string]int
}

func (l *limited) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.slots
			return nil, err
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if a, err := netip.ParseAddr(host); err == nil {
			host = world.VisitorOf(a.WithZone("")).String()
		}
		if !l.take(host) {
			c.Close()
			continue
		}
		return &counted{Conn: c, free: sync.OnceFunc(func() { l.leave(host); <-l.slots })}, nil
	}
}

func (l *limited) take(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per[host] >= perVisitor {
		return false
	}
	l.per[host]++
	return true
}

func (l *limited) leave(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per[host]--; l.per[host] == 0 {
		delete(l.per, host)
	}
}

type counted struct {
	net.Conn
	free func()
}

func (c *counted) Close() error {
	defer c.free()
	return c.Conn.Close()
}
