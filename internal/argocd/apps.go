package argocd

import (
	"fmt"
	"iter"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/achildrenmile/neverfloor/internal/world"
)

// The types follow pkg/apis/application/v1alpha1 of Argo CD 2.14. Fields that
// this installation never fills are left out.

type objectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	CreationTimestamp string            `json:"creationTimestamp"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	Finalizers        []string          `json:"finalizers,omitempty"`
}

type application struct {
	Metadata objectMeta `json:"metadata"`
	Spec     appSpec    `json:"spec"`
	Status   appStatus  `json:"status"`
}

type appSpec struct {
	Source               source      `json:"source"`
	Destination          destination `json:"destination"`
	Project              string      `json:"project"`
	SyncPolicy           syncPolicy  `json:"syncPolicy"`
	Info                 []info      `json:"info,omitempty"`
	RevisionHistoryLimit int         `json:"revisionHistoryLimit,omitempty"`
}

type source struct {
	RepoURL        string `json:"repoURL"`
	Path           string `json:"path,omitempty"`
	TargetRevision string `json:"targetRevision,omitempty"`
	Helm           *helm  `json:"helm,omitempty"`
}

type helm struct {
	ValueFiles  []string `json:"valueFiles,omitempty"`
	ReleaseName string   `json:"releaseName,omitempty"`
	Values      string   `json:"values,omitempty"`
}

type destination struct {
	Server    string `json:"server,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
}

type automated struct {
	Prune    bool `json:"prune,omitempty"`
	SelfHeal bool `json:"selfHeal,omitempty"`
}

type syncPolicy struct {
	Automated   *automated `json:"automated,omitempty"`
	SyncOptions []string   `json:"syncOptions,omitempty"`
}

type health struct {
	Status  string `json:"status,omitempty"`
	Message string `json:"message,omitempty"`
}

type syncStatus struct {
	Status     string     `json:"status"`
	ComparedTo comparedTo `json:"comparedTo"`
	Revision   string     `json:"revision,omitempty"`
}

type comparedTo struct {
	Source      source      `json:"source"`
	Destination destination `json:"destination"`
}

type initiator struct {
	Username  string `json:"username,omitempty"`
	Automated bool   `json:"automated,omitempty"`
}

type history struct {
	Revision        string    `json:"revision,omitempty"`
	DeployedAt      string    `json:"deployedAt"`
	ID              int       `json:"id"`
	Source          source    `json:"source"`
	DeployStartedAt string    `json:"deployStartedAt,omitempty"`
	InitiatedBy     initiator `json:"initiatedBy"`
}

type resourceStatus struct {
	Group     string  `json:"group,omitempty"`
	Version   string  `json:"version,omitempty"`
	Kind      string  `json:"kind,omitempty"`
	Namespace string  `json:"namespace,omitempty"`
	Name      string  `json:"name,omitempty"`
	Status    string  `json:"status,omitempty"`
	Health    *health `json:"health,omitempty"`
}

type resourceResult struct {
	Group     string `json:"group"`
	Version   string `json:"version"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Status    string `json:"status,omitempty"`
	Message   string `json:"message,omitempty"`
	HookPhase string `json:"hookPhase,omitempty"`
	SyncPhase string `json:"syncPhase,omitempty"`
}

type syncOperation struct {
	Revision    string   `json:"revision,omitempty"`
	Prune       bool     `json:"prune,omitempty"`
	SyncOptions []string `json:"syncOptions,omitempty"`
}

type retry struct {
	Limit int `json:"limit,omitempty"`
}

type operation struct {
	Sync        syncOperation `json:"sync"`
	InitiatedBy initiator     `json:"initiatedBy"`
	Retry       retry         `json:"retry"`
}

type syncResult struct {
	Resources []resourceResult `json:"resources,omitempty"`
	Revision  string           `json:"revision"`
	Source    source           `json:"source"`
}

type operationState struct {
	Operation  operation  `json:"operation"`
	Phase      string     `json:"phase"`
	Message    string     `json:"message,omitempty"`
	SyncResult syncResult `json:"syncResult"`
	StartedAt  string     `json:"startedAt"`
	FinishedAt string     `json:"finishedAt,omitempty"`
}

type summary struct {
	ExternalURLs []string `json:"externalURLs,omitempty"`
	Images       []string `json:"images,omitempty"`
}

type appStatus struct {
	Resources           []resourceStatus `json:"resources,omitempty"`
	Sync                syncStatus       `json:"sync"`
	Health              health           `json:"health"`
	History             []history        `json:"history,omitempty"`
	ReconciledAt        string           `json:"reconciledAt,omitempty"`
	OperationState      operationState   `json:"operationState"`
	SourceType          string           `json:"sourceType,omitempty"`
	Summary             summary          `json:"summary"`
	ControllerNamespace string           `json:"controllerNamespace,omitempty"`
}

// item is one application as one visitor sees it.
type item struct {
	*call
	c    world.Cluster
	a    world.App
	head commit     // what the branch of the cluster points to
	leak world.Leak // how this very application gives a token away

	// Results that are needed many times for one answer.
	settings []world.Setting
	sync     string
	health   health
	rest     string // of the values, what comes after the image
}

// commit is a revision in the repository of a customer: rollout n of an app.
type commit struct {
	app world.App
	n   int
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (it *item) name() string    { return it.c.ID + "-" + it.a.Name }
func (it *item) project() string { return it.c.Customer.Slug }
func (it *item) object() string  { return it.project() + "/" + it.name() }
func (it *item) url() string     { return it.kube + it.c.ID }

// pick is a stable number below n.
func (s *server) pick(n int, parts ...string) int {
	x, _ := strconv.ParseUint(s.w.Hex(8, append([]string{"argocd"}, parts...)...), 16, 32)
	return int(x % uint64(n))
}

// appsOf lists the applications of a cluster by name.
func (c *call) appsOf(cl world.Cluster) []*item {
	apps := c.w.Apps(cl)
	leak, leaking := c.w.LeakOf(cl)
	out := make([]*item, 0, len(apps))
	var head commit
	for _, a := range apps {
		if a.Created.After(c.now) {
			continue // the customer is so new that this one is still to come
		}
		it := &item{call: c, c: cl, a: a}
		if a.Name == leaking.Name {
			it.leak = leak
		}
		if a.Custom {
			it.settings = c.w.Settings(cl, a)
		}
		it.sync, it.health = it.judge()
		if head.app.Name == "" || a.Deployed.After(head.app.Deployed) {
			head = commit{a, a.Rollout}
		}
		out = append(out, it)
	}
	for _, it := range out {
		it.head = head
	}
	slices.SortFunc(out, func(x, y *item) int { return strings.Compare(x.a.Name, y.a.Name) })
	return out
}

// clusters lists the clusters by name, all of them or those of some customers.
func (c *call) clusters(projects []string) []world.Cluster {
	all := c.w.Clusters()
	if len(projects) > 0 {
		all = slices.DeleteFunc(all, func(cl world.Cluster) bool { return !contains(projects, cl.Customer.Slug) })
	}
	slices.SortFunc(all, func(x, y world.Cluster) int { return strings.Compare(x.ID, y.ID) })
	return all
}

// items goes through the applications by name, one cluster at a time.
func (c *call) items(projects []string) iter.Seq[*item] {
	return func(yield func(*item) bool) {
		for _, cl := range c.clusters(projects) {
			for _, it := range c.appsOf(cl) {
				c.e.Cost += .004 // for the look at it, whether it is shown or not
				if !yield(it) {
					return
				}
			}
		}
	}
}

// lookup finds an application by its name, <customer>-<environment>-<app>.
func (c *call) lookup(name string) (*item, bool) {
	for _, env := range []string{"-prod-", "-test-"} {
		i := strings.Index(name, env)
		if i < 0 {
			continue
		}
		cl, ok := c.w.Cluster(name[:i+len(env)-1])
		if !ok {
			continue
		}
		for _, it := range c.appsOf(cl) {
			if it.name() == name {
				return it, true
			}
		}
	}
	return nil, false
}

var teams = map[string]string{
	"webshop": "commerce", "order-api": "commerce", "booking-engine": "commerce", "customer-portal": "portal",
	"erp-connector": "integration", "stock-sync": "integration", "document-store": "portal",
	"invoice-worker": "finance", "reporting": "finance",
}

func (it *item) labels() map[string]string {
	team := teams[it.a.Name]
	if team == "" {
		team = "platform"
	}
	return map[string]string{"customer": it.project(), "environment": it.c.Env, "team": team}
}

func (it *item) state() (sync string, h health) { return it.sync, it.health }

// judge says how the application is doing. It lasts until the next rollout.
func (it *item) judge() (sync string, h health) {
	sync, h.Status = "Synced", "Healthy"
	n := it.pick(1000, "state", it.name(), strconv.Itoa(it.a.Rollout))
	switch {
	case it.now.Sub(it.a.Deployed) < time.Minute:
		h = health{"Progressing", fmt.Sprintf("Waiting for rollout to finish: 0 of %d updated replicas are available...", it.a.Replicas)}
	case it.a.Stuck && !it.a.Late(it.now):
		h = health{"Progressing", "Waiting for rollout to finish: 1 old replicas are pending termination..."}
		if it.a.Replicas > 1 {
			h.Message = fmt.Sprintf("Waiting for rollout to finish: 1 out of %d new replicas have been updated...", it.a.Replicas)
		}
	case it.a.Stuck:
		h = health{"Degraded", fmt.Sprintf("Deployment %q exceeded its progress deadline", it.a.Name)}
	case n < 35:
		sync = "OutOfSync"
	}
	return sync, h
}

// image is the one of an earlier rollout.
func image(a world.App, n int) string {
	return a.Back(a.Rollout - n).Image
}

// deployed is the moment of rollout n.
func deployed(a world.App, n int) time.Time {
	if a.Rollout == 0 {
		return a.Deployed
	}
	return a.Created.Add(a.Deployed.Sub(a.Created) / time.Duration(a.Rollout) * time.Duration(n))
}

func (it *item) revision(k commit) string {
	return it.w.Hex(40, "commit", it.c.ID, k.app.Name, strconv.Itoa(k.n))
}

func (it *item) token() world.Setting {
	_, t := it.w.LeakSettings(it.e.Who(), it.c, it.a, it.url())
	return t
}

func (it *item) host() string {
	switch it.a.Name {
	case "webshop", "customer-portal", "booking-engine", "reporting":
	default:
		return ""
	}
	h := it.a.Name + "." + it.project()
	if it.c.Env == "test" {
		h += ".test"
	}
	return h + "." + it.w.Domain
}

// camel turns KUBE_TOKEN into kubeToken.
func camel(s string) string {
	parts := strings.Split(strings.ToLower(s), "_")
	for i, p := range parts[1:] {
		if p != "" {
			parts[i+1] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "")
}

// values are the Helm values of rollout n, as YAML. From one rollout to the
// next only the image differs.
func (it *item) values(n int) string {
	if it.rest == "" {
		it.rest = it.fixedValues()
	}
	img := image(it.a, n)
	i := strings.LastIndexByte(img, ':')
	return "replicaCount: " + strconv.Itoa(it.a.Replicas) + "\nimage:\n  repository: " + img[:i] + "\n  tag: \"" + img[i+1:] + "\"\n" + it.rest
}

func (it *item) fixedValues() string {
	var b strings.Builder
	if it.a.Custom {
		b.WriteString("  pullSecret: registry-credentials\n")
	}
	fmt.Fprintf(&b, "service:\n  port: %d\n", it.a.Port)
	if h := it.host(); h != "" {
		fmt.Fprintf(&b, "ingress:\n  enabled: true\n  className: nginx\n  host: %s\n", h)
	}
	if it.a.Custom {
		b.WriteString("serviceAccount:\n  name: deployer\nconfig:\n")
		for _, s := range it.settings {
			fmt.Fprintf(&b, "  %s: %q\n", s.Name, s.Value)
		}
	}
	if it.a.Database {
		fmt.Fprintf(&b, "database:\n  existingSecret: %s-db\n", it.a.Name)
	}
	if it.leak == world.HelmValue {
		address, token := it.w.LeakSettings(it.e.Who(), it.c, it.a, it.url())
		fmt.Fprintf(&b, "postDeploy:\n  enabled: true\n  restartDeployment: %s\n  %s: %s\n  %s: %s\n",
			it.a.Name, camel(address.Name), address.Value, camel(token.Name), token.Value)
	}
	return b.String()
}

func (it *item) repo() string {
	return "https://git." + it.w.Domain + "/customers/" + it.project() + ".git"
}

func (it *item) source(n int) source {
	branch := "main"
	if it.c.Env == "test" {
		branch = "develop"
	}
	return source{RepoURL: it.repo(), Path: "apps/" + it.a.Name, TargetRevision: branch,
		Helm: &helm{ValueFiles: []string{"values-" + it.c.Env + ".yaml"}, ReleaseName: it.a.Name, Values: it.values(n)}}
}

func (it *item) destination() destination {
	return destination{Server: it.url(), Namespace: it.a.Namespace}
}

const kept = 3 // rollouts in the history

func (it *item) history() []history {
	var out []history
	for n := max(0, it.a.Rollout-kept+1); n <= it.a.Rollout; n++ {
		t := deployed(it.a, n)
		out = append(out, history{Revision: it.revision(commit{it.a, n}), DeployedAt: stamp(t), ID: n, Source: it.source(n),
			DeployStartedAt: stamp(t.Add(-it.syncTook(n))), InitiatedBy: initiator{Automated: true}})
	}
	return out
}

func (it *item) syncTook(n int) time.Duration {
	return time.Duration(2+it.pick(9, "sync", it.name(), strconv.Itoa(n))) * time.Second
}

// reconciled lies within the last three minutes, the usual interval.
func (it *item) reconciled() time.Time {
	phase := it.pick(180, "reconcile", it.name())
	t := it.now.Add(-time.Duration((it.now.Unix()+int64(phase))%180) * time.Second)
	if t.Before(it.a.Deployed) {
		return it.a.Deployed
	}
	return t
}

// version is a resource version of the cluster Argo CD runs in.
func version(t time.Time) string { return strconv.FormatInt((t.Unix()-1_500_000_000)*3, 10) }

func (it *item) metadata() objectMeta {
	return objectMeta{Name: it.name(), Namespace: namespace, UID: it.w.UID("application", namespace, it.name()),
		ResourceVersion: version(it.reconciled()), Generation: int64(3 + it.now.Sub(it.a.Created)/(3*time.Minute)),
		CreationTimestamp: stamp(it.a.Created.Add(-time.Minute)), Labels: it.labels(),
		Finalizers: []string{"resources-finalizer.argocd.argoproj.io"}}
}

// hint is the one for a place of this application, or nothing.
func (it *item) hint(p world.HintPlace) string {
	return it.w.AppHint(it.e.Who(), it.c, it.a, it.now, p)
}

func (it *item) spec() appSpec {
	s := appSpec{Source: it.source(it.a.Rollout), Destination: it.destination(), Project: it.project(),
		SyncPolicy:           syncPolicy{Automated: &automated{true, true}, SyncOptions: []string{"CreateNamespace=true", "ServerSideApply=true"}},
		RevisionHistoryLimit: kept}
	if sync, _ := it.state(); sync != "Synced" {
		s.SyncPolicy.Automated = nil // otherwise it would not stay that way
	}
	if note := it.hint(world.HintNote); note != "" {
		s.Info = []info{{"Operations note", note}}
	}
	return s
}

func (it *item) summary() summary {
	s := summary{Images: []string{it.a.Image}}
	if it.a.Stuck {
		s.Images = append(s.Images, it.a.Back(1).Image)
	}
	if h := it.host(); h != "" {
		s.ExternalURLs = []string{"https://" + h + "/"}
	}
	return s
}

func (it *item) resources() []resourceStatus {
	sync, h := it.state()
	var out []resourceStatus
	for _, k := range it.managed() {
		r := resourceStatus{Group: k.group, Version: k.version, Kind: k.kind, Namespace: it.a.Namespace, Name: k.name, Status: "Synced"}
		switch k.kind {
		case "Deployment":
			r.Status, r.Health = sync, &h
		case "Service", "Ingress":
			r.Health = &health{Status: "Healthy"}
		}
		out = append(out, r)
	}
	return out
}

func (it *item) operationState() operationState {
	n := it.a.Rollout
	rev := it.revision(commit{it.a, n})
	o := operationState{Phase: "Succeeded", Message: "successfully synced (all tasks run)",
		Operation: operation{Sync: syncOperation{Revision: rev, Prune: true, SyncOptions: []string{"CreateNamespace=true", "ServerSideApply=true"}},
			InitiatedBy: initiator{Automated: true}, Retry: retry{5}},
		SyncResult: syncResult{Revision: rev, Source: it.source(n)},
		StartedAt:  stamp(it.a.Deployed.Add(-it.syncTook(n))), FinishedAt: stamp(it.a.Deployed)}
	for _, k := range it.managed() {
		full := strings.ToLower(k.kind)
		if k.group != "" {
			full += "." + k.group
		}
		o.SyncResult.Resources = append(o.SyncResult.Resources, resourceResult{Group: k.group, Version: k.version, Kind: k.kind,
			Namespace: it.a.Namespace, Name: k.name, Status: "Synced", Message: full + "/" + k.name + " serverside-applied",
			HookPhase: "Running", SyncPhase: "Sync"})
	}
	return o
}

func (it *item) application() *application {
	sync, h := it.state()
	spec := it.spec()
	return &application{Metadata: it.metadata(), Spec: spec, Status: appStatus{
		Resources: it.resources(), Health: h, History: it.history(), ReconciledAt: stamp(it.reconciled()),
		Sync:           syncStatus{Status: sync, ComparedTo: comparedTo{spec.Source, spec.Destination}, Revision: it.revision(it.head)},
		OperationState: it.operationState(), SourceType: "Helm", Summary: it.summary(), ControllerNamespace: namespace}}
}
