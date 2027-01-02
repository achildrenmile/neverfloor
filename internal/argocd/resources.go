package argocd

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/achildrenmile/neverfloor/internal/world"
)

// The objects here have to look like those in internal/kube, because a
// visitor with a token can compare them.

type obj = map[string]any
type list = []any

const hidden = "++++++++" // stands for every value of a secret

// ref names one object of an application.
type ref struct{ group, version, kind, name string }

func (k ref) apiVersion() string {
	if k.group == "" {
		return k.version
	}
	return k.group + "/" + k.version
}

// managed lists what the repository of the customer declares.
func (it *item) managed() []ref {
	var out []ref
	if it.a.Custom {
		out = append(out, ref{"", "v1", "ServiceAccount", "deployer"})
		if it.a.Database {
			out = append(out, ref{"", "v1", "Secret", it.a.Name + "-db"})
		}
		out = append(out, ref{"", "v1", "ConfigMap", it.a.Name + "-config"})
	}
	out = append(out, ref{"", "v1", "Service", it.a.Name}, ref{"apps", "v1", "Deployment", it.a.Name})
	if it.host() != "" {
		out = append(out, ref{"networking.k8s.io", "v1", "Ingress", it.a.Name})
	}
	return out
}

func (it *item) setHash(rollout int) string {
	return it.w.Suffix(10, "rs", it.c.ID, it.a.Name, strconv.Itoa(rollout))
}

// replicaSet is the current one.
func (it *item) replicaSet() ref { return it.setRef(it.a.Rollout) }

func (it *item) setRef(rollout int) ref {
	return ref{"apps", "v1", "ReplicaSet", it.a.Name + "-" + it.setHash(rollout)}
}

func (it *item) podsOf(s world.Set) []ref {
	set := it.setRef(s.Rollout).name
	out := make([]ref, s.Size)
	for i := range out {
		out[i] = ref{"", "v1", "Pod", set + "-" + it.w.Suffix(5, "pod", set, it.c.ID, strconv.Itoa(i))}
	}
	return out
}

func (it *item) pods() (out []ref) {
	for _, s := range it.a.Sets() {
		out = append(out, it.podsOf(s)...)
	}
	return out
}

// setOf finds the replica set that an object belongs to, or is.
func (it *item) setOf(k ref) world.Set {
	all := it.a.Sets()
	for _, s := range all {
		if name := it.setRef(s.Rollout).name; k.name == name || strings.HasPrefix(k.name, name+"-") {
			return s
		}
	}
	return all[0]
}

func (it *item) tokenSecret() ref {
	return ref{"", "v1", "Secret", "deployer-token-" + it.w.Suffix(5, "token", it.c.ID, it.a.Namespace, "deployer")}
}

func (it *item) uid(k ref) string {
	kind := map[string]string{"ServiceAccount": "account", "Secret": "secret", "ConfigMap": "configmap", "Service": "service",
		"Deployment": "deployment", "ReplicaSet": "replicaset", "Pod": "pod", "Ingress": "ingress"}[k.kind]
	return it.w.UID(kind, it.c.ID, it.a.Namespace, k.name)
}

// clusterVersion is a resource version of the cluster of the customer.
func (it *item) clusterVersion(k ref) string {
	return strconv.FormatInt(1000+int64(it.created(k).Add(40*time.Second).Sub(it.c.Created)/(3*time.Second)), 10)
}

func (it *item) created(k ref) time.Time {
	switch k.kind {
	case "ReplicaSet":
		return it.setOf(k).Deployed
	case "Pod":
		return it.setOf(k).Deployed.Add(time.Duration(it.podIndex(k)*7) * time.Second)
	}
	return it.a.Created
}

func (it *item) podIndex(k ref) int { return max(0, slices.Index(it.podsOf(it.setOf(k)), k)) }

func (it *item) clusterPick(n int, parts ...string) int {
	x, _ := strconv.ParseUint(it.w.Hex(8, append([]string{"pick", it.c.ID}, parts...)...), 16, 32)
	return int(x % uint64(n))
}

func (it *item) addr(second int, parts ...string) string {
	n, _ := strconv.ParseUint(it.w.Hex(4, append([]string{"addr", it.c.ID}, parts...)...), 16, 16)
	return fmt.Sprintf("198.%d.%d.%d", second, n>>8, 1+n%253)
}

func (it *item) node(pod ref) string {
	return fmt.Sprintf("%s-node-%d", it.c.ID, it.clusterPick(it.c.Nodes, "node", pod.name)+1)
}

func (it *item) podStarted(pod ref) time.Time {
	return it.created(pod).Add(time.Duration(6+it.clusterPick(20, "start", pod.name)) * time.Second)
}

func (it *item) restarts(pod ref) int { return max(0, it.clusterPick(9, "restarts", pod.name)-6) }

func (it *item) podLabels(k ref) obj {
	l := obj{"app.kubernetes.io/name": it.a.Name, "app.kubernetes.io/instance": it.name()}
	if k.kind == "ReplicaSet" || k.kind == "Pod" {
		l["pod-template-hash"] = it.setHash(it.setOf(k).Rollout)
	}
	return l
}

func (it *item) env() list {
	var env list
	for _, s := range it.settings {
		env = append(env, obj{"name": s.Name, "value": s.Value})
	}
	if it.a.Database {
		for _, k := range [][2]string{{"DB_USER", "username"}, {"DB_PASSWORD", "password"}} {
			env = append(env, obj{"name": k[0], "valueFrom": obj{"secretKeyRef": obj{"name": it.a.Name + "-db", "key": k[1]}}})
		}
	}
	if it.leak == world.EnvVar {
		address, token := it.w.LeakSettings(it.e.Who(), it.c, it.a, it.url())
		env = append(env, obj{"name": address.Name, "value": address.Value}, obj{"name": token.Name, "value": token.Value})
	}
	return env
}

func (it *item) podSpec(live bool, image, node string) obj {
	c := obj{"name": it.a.Name, "image": image, "imagePullPolicy": "IfNotPresent",
		"ports":     list{obj{"containerPort": it.a.Port, "protocol": "TCP"}},
		"resources": obj{"requests": obj{"cpu": "100m", "memory": "128Mi"}, "limits": obj{"memory": "512Mi"}}}
	s := obj{"containers": list{c}}
	account := "default"
	if it.a.Custom {
		account = "deployer"
		c["env"] = it.env()
		s["serviceAccountName"] = account
		s["imagePullSecrets"] = list{obj{"name": "registry-credentials"}}
	}
	if !live {
		if sync, _ := it.state(); sync != "Synced" {
			// Somebody wants more memory, but it is not rolled out yet.
			c["resources"].(obj)["limits"] = obj{"memory": "768Mi"}
		}
		return s
	}
	s["serviceAccountName"], s["serviceAccount"] = account, account
	s["restartPolicy"], s["dnsPolicy"], s["schedulerName"] = "Always", "ClusterFirst", "default-scheduler"
	s["securityContext"], s["terminationGracePeriodSeconds"] = obj{}, 30
	if node != "" {
		s["nodeName"] = node
	}
	return s
}

// manifest builds an object as the repository declares it, or as it lives in
// the cluster. Secrets are masked, as Argo CD does before it shows them.
func (it *item) manifest(k ref, live bool) obj {
	meta := obj{"name": k.name, "namespace": it.a.Namespace}
	o := obj{"apiVersion": k.apiVersion(), "kind": k.kind, "metadata": meta}
	if live {
		meta["uid"], meta["creationTimestamp"], meta["resourceVersion"] = it.uid(k), stamp(it.created(k)), it.clusterVersion(k)
	}
	named := obj{"app.kubernetes.io/name": it.a.Name}
	revision := obj{"deployment.kubernetes.io/revision": strconv.Itoa(it.a.Rollout + 1)}
	n := it.a.Replicas
	switch k.kind {
	case "ServiceAccount":
		if live {
			o["secrets"] = list{obj{"name": it.tokenSecret().name}}
		}
	case "Secret":
		if k == it.tokenSecret() {
			meta["annotations"] = obj{"kubernetes.io/service-account.name": "deployer",
				"kubernetes.io/service-account.uid": it.uid(ref{kind: "ServiceAccount", name: "deployer"})}
			o["type"] = "kubernetes.io/service-account-token"
			o["data"] = obj{"ca.crt": hidden, "namespace": hidden, "token": hidden}
			break
		}
		meta["labels"], o["type"] = named, "Opaque"
		o["data"] = obj{"username": hidden, "password": hidden, "host": hidden, "dbname": hidden, "uri": hidden}
	case "ConfigMap":
		meta["labels"] = named
		data := obj{}
		for _, s := range it.settings {
			data[s.Name] = s.Value
		}
		if it.leak == world.ConfigMap {
			address, token := it.w.LeakSettings(it.e.Who(), it.c, it.a, it.url())
			data[address.Name], data[token.Name] = address.Value, token.Value
		}
		o["data"] = data
	case "Service":
		meta["labels"] = it.podLabels(k)
		spec := obj{"type": "ClusterIP", "selector": it.podLabels(k),
			"ports": list{obj{"name": "main", "port": it.a.Port, "targetPort": it.a.Port, "protocol": "TCP"}}}
		if live {
			ip := it.addr(19, "service", it.a.Namespace, it.a.Name)
			spec["clusterIP"], spec["clusterIPs"] = ip, list{ip}
			spec["sessionAffinity"], spec["internalTrafficPolicy"] = "None", "Cluster"
			spec["ipFamilies"], spec["ipFamilyPolicy"] = list{"IPv4"}, "SingleStack"
			o["status"] = obj{"loadBalancer": obj{}}
		}
		o["spec"] = spec
	case "Ingress":
		meta["labels"] = named
		o["spec"] = obj{"ingressClassName": "nginx", "tls": list{obj{"hosts": list{it.host()}, "secretName": it.a.Name + "-tls"}},
			"rules": list{obj{"host": it.host(), "http": obj{"paths": list{obj{"path": "/", "pathType": "Prefix",
				"backend": obj{"service": obj{"name": it.a.Name, "port": obj{"number": it.a.Port}}}}}}}}}
		if live {
			o["status"] = obj{"loadBalancer": obj{"ingress": list{obj{"ip": it.addr(18, "ingress")}}}}
		}
	case "Deployment":
		meta["labels"] = it.podLabels(k)
		spec := obj{"replicas": n, "selector": obj{"matchLabels": it.podLabels(k)},
			"template": obj{"metadata": obj{"labels": it.podLabels(k)}, "spec": it.podSpec(live, it.a.Image, "")}}
		o["spec"] = spec
		if note := it.hint(world.HintAnnotation); note != "" {
			// Declared as well, or the application would look out of sync.
			// Kubernetes would copy it to the replica sets; we leave it out there.
			meta["annotations"], revision[world.HintAnnotationName] = obj{world.HintAnnotationName: note}, note
		}
		if !live {
			break
		}
		meta["generation"], meta["annotations"] = it.a.Rollout+1, revision
		spec["revisionHistoryLimit"], spec["progressDeadlineSeconds"] = world.History, 600
		spec["strategy"] = obj{"type": "RollingUpdate", "rollingUpdate": obj{"maxSurge": "25%", "maxUnavailable": "25%"}}
		cond := func(typ, status, reason, msg string) obj {
			return obj{"type": typ, "status": status, "reason": reason, "message": msg,
				"lastTransitionTime": stamp(it.a.Created), "lastUpdateTime": stamp(it.a.Deployed)}
		}
		progress := cond("Progressing", "True", "NewReplicaSetAvailable", fmt.Sprintf("ReplicaSet %q has successfully progressed.", it.replicaSet().name))
		all, updated := n, n
		if it.a.Stuck {
			all, updated = n+1, 1
			progress = cond("Progressing", "True", "ReplicaSetUpdated", fmt.Sprintf("ReplicaSet %q is progressing.", it.replicaSet().name))
		}
		if it.a.Late(it.now) {
			progress = cond("Progressing", "False", "ProgressDeadlineExceeded", fmt.Sprintf("ReplicaSet %q has timed out progressing.", it.replicaSet().name))
			at := stamp(it.a.Deployed.Add(world.Deadline + time.Second))
			progress["lastTransitionTime"], progress["lastUpdateTime"] = at, at
		}
		state := obj{"observedGeneration": it.a.Rollout + 1, "replicas": all, "updatedReplicas": updated, "readyReplicas": n, "availableReplicas": n,
			"conditions": list{cond("Available", "True", "MinimumReplicasAvailable", "Deployment has minimum availability."), progress}}
		if all > n {
			state["unavailableReplicas"] = all - n
		}
		o["status"] = state
	case "ReplicaSet":
		set := it.setOf(k)
		n = set.Size
		meta["labels"], meta["generation"] = it.podLabels(k), 1
		meta["annotations"] = obj{"deployment.kubernetes.io/revision": strconv.Itoa(set.Rollout + 1)}
		meta["ownerReferences"] = it.owner(ref{"apps", "v1", "Deployment", it.a.Name})
		o["spec"] = obj{"replicas": n, "selector": obj{"matchLabels": it.podLabels(k)},
			"template": obj{"metadata": obj{"labels": it.podLabels(k)}, "spec": it.podSpec(true, set.Image, "")}}
		state := obj{"replicas": n, "observedGeneration": 1}
		if n > 0 {
			state["fullyLabeledReplicas"] = n
		}
		if n > 0 && !set.Broken {
			state["readyReplicas"], state["availableReplicas"] = n, n
		}
		o["status"] = state
	case "Pod":
		meta["labels"], meta["ownerReferences"] = it.podLabels(k), it.owner(it.setRef(it.setOf(k).Rollout))
		o["spec"] = it.podSpec(true, it.setOf(k).Image, it.node(k))
		o["status"] = it.podStatus(k)
	}
	return o
}

func (it *item) owner(k ref) list {
	return list{obj{"apiVersion": k.apiVersion(), "kind": k.kind, "name": k.name, "uid": it.uid(k), "controller": true, "blockOwnerDeletion": true}}
}

// podState says why a pod waits; nothing if it runs.
func (it *item) podState(k ref) (waiting string) {
	switch {
	case it.now.Before(it.podStarted(k)):
		return "ContainerCreating"
	case it.setOf(k).Broken:
		return "ImagePullBackOff"
	}
	return ""
}

func (it *item) podStatus(k ref) obj {
	image, waiting := it.setOf(k).Image, it.podState(k)
	up := waiting == ""
	box := obj{"name": it.a.Name, "image": image, "ready": up, "started": up, "restartCount": 0, "imageID": "", "lastState": obj{}}
	phase, since := "Pending", it.created(k)
	if up {
		phase, since = "Running", it.podStarted(k)
		box["restartCount"] = it.restarts(k)
		box["imageID"] = image + "@sha256:" + it.w.Hex(64, "image", image)
		box["containerID"] = "containerd://" + it.w.Hex(64, "container", it.c.ID, k.name)
		box["state"] = obj{"running": obj{"startedAt": stamp(since)}}
	} else {
		why := obj{"reason": waiting}
		if waiting == "ImagePullBackOff" {
			why["message"] = world.PullError(image)
		}
		box["state"] = obj{"waiting": why}
	}
	cond := func(typ string, ok bool) obj {
		c := obj{"type": typ, "status": "True", "lastTransitionTime": stamp(since)}
		if !ok {
			c["status"], c["reason"], c["message"] = "False", "ContainersNotReady", "containers with unready status: ["+it.a.Name+"]"
		}
		return c
	}
	ip := it.addr(19, k.name)
	return obj{"phase": phase, "podIP": ip, "podIPs": list{obj{"ip": ip}}, "hostIP": it.addr(18, it.node(k)),
		"startTime": stamp(it.created(k)), "qosClass": "Burstable",
		"conditions":        list{cond("PodScheduled", true), cond("Initialized", true), cond("ContainersReady", up), cond("Ready", up)},
		"containerStatuses": list{box}}
}

// find looks for a live object by what a request says about it.
func (it *item) find(group, kind, ns, name string) (ref, bool) {
	all := it.managed()
	for _, s := range it.a.Sets() {
		all = append(all, it.setRef(s.Rollout))
	}
	all = append(all, it.pods()...)
	if it.a.Custom {
		all = append(all, it.tokenSecret())
	}
	for _, k := range all {
		if k.group == group && k.kind == kind && k.name == name && ns == it.a.Namespace {
			return k, true
		}
	}
	return ref{}, false
}

func text(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type resourceDiff struct {
	Group               string `json:"group,omitempty"`
	Kind                string `json:"kind,omitempty"`
	Namespace           string `json:"namespace,omitempty"`
	Name                string `json:"name,omitempty"`
	TargetState         string `json:"targetState,omitempty"`
	LiveState           string `json:"liveState,omitempty"`
	NormalizedLiveState string `json:"normalizedLiveState,omitempty"`
	PredictedLiveState  string `json:"predictedLiveState,omitempty"`
	ResourceVersion     string `json:"resourceVersion,omitempty"`
	Modified            bool   `json:"modified,omitempty"`
}

func (it *item) diffs() []resourceDiff {
	var out []resourceDiff
	for _, k := range it.managed() {
		live := it.manifest(k, true)
		d := resourceDiff{Group: k.group, Kind: k.kind, Namespace: it.a.Namespace, Name: k.name,
			TargetState: text(it.manifest(k, false)), LiveState: text(live), ResourceVersion: it.clusterVersion(k)}
		d.NormalizedLiveState, d.PredictedLiveState = d.LiveState, d.LiveState
		if sync, _ := it.state(); sync != "Synced" && k.kind == "Deployment" {
			d.Modified = true
			// The template is the same but for the wish for more memory.
			tmpl := live["spec"].(obj)["template"].(obj)["spec"].(obj)["containers"].(list)[0].(obj)
			tmpl["resources"].(obj)["limits"] = obj{"memory": "768Mi"}
			d.PredictedLiveState = text(live)
		}
		out = append(out, d)
	}
	return out
}

type nodeRef struct {
	Group     string `json:"group,omitempty"`
	Version   string `json:"version,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	UID       string `json:"uid,omitempty"`
}

type info struct {
	Name  string `json:"name,omitempty"`
	Value string `json:"value,omitempty"`
}

type networking struct {
	TargetLabels obj       `json:"targetLabels,omitempty"`
	TargetRefs   []nodeRef `json:"targetRefs,omitempty"`
	Labels       obj       `json:"labels,omitempty"`
	Ingress      list      `json:"ingress,omitempty"`
	ExternalURLs []string  `json:"externalURLs,omitempty"`
}

type treeNode struct {
	nodeRef
	ParentRefs      []nodeRef   `json:"parentRefs,omitempty"`
	Info            []info      `json:"info,omitempty"`
	NetworkingInfo  *networking `json:"networkingInfo,omitempty"`
	ResourceVersion string      `json:"resourceVersion,omitempty"`
	Images          []string    `json:"images,omitempty"`
	Health          *health     `json:"health,omitempty"`
	CreatedAt       string      `json:"createdAt,omitempty"`
}

type hostResource struct {
	ResourceName         string `json:"resourceName,omitempty"`
	RequestedByApp       int64  `json:"requestedByApp,omitempty"`
	RequestedByNeighbors int64  `json:"requestedByNeighbors,omitempty"`
	Capacity             int64  `json:"capacity,omitempty"`
}

type host struct {
	Name          string         `json:"name,omitempty"`
	ResourcesInfo []hostResource `json:"resourcesInfo,omitempty"`
	SystemInfo    obj            `json:"systemInfo"`
}

type tree struct {
	Nodes []treeNode `json:"nodes,omitempty"`
	Hosts []host     `json:"hosts,omitempty"`
}

func (it *item) nodeRef(k ref) nodeRef {
	return nodeRef{k.group, k.version, k.kind, it.a.Namespace, k.name, it.uid(k)}
}

func (it *item) tree() tree {
	var t tree
	add := func(k ref, parent *ref) *treeNode {
		n := treeNode{nodeRef: it.nodeRef(k), ResourceVersion: it.clusterVersion(k), CreatedAt: stamp(it.created(k))}
		if parent != nil {
			n.ParentRefs = []nodeRef{it.nodeRef(*parent)}
		}
		t.Nodes = append(t.Nodes, n)
		return &t.Nodes[len(t.Nodes)-1]
	}
	revision := []info{{"Revision", fmt.Sprintf("Rev:%d", it.a.Rollout+1)}}
	for _, k := range it.managed() {
		n := add(k, nil)
		switch k.kind {
		case "ServiceAccount":
			add(it.tokenSecret(), &k)
		case "Service":
			n.NetworkingInfo = &networking{TargetLabels: it.podLabels(k)}
			n.Health = &health{Status: "Healthy"}
		case "Ingress":
			n.NetworkingInfo = &networking{TargetRefs: []nodeRef{{Kind: "Service", Namespace: it.a.Namespace, Name: it.a.Name}},
				Ingress: list{obj{"ip": it.addr(18, "ingress")}}, ExternalURLs: it.summary().ExternalURLs}
			n.Health = &health{Status: "Healthy"}
		case "Deployment":
			_, h := it.state()
			n.Health, n.Info = &h, revision
			for _, one := range it.a.Sets() {
				set := it.setRef(one.Rollout)
				s := add(set, &k)
				s.Health, s.Info = &health{Status: "Healthy"}, []info{{"Revision", fmt.Sprintf("Rev:%d", one.Rollout+1)}}
				if one.Broken {
					s.Health = &health{"Progressing", "Waiting for rollout to finish: 0 out of 1 new replicas are available..."}
				}
				it.podNodes(&t, one, set, add)
			}
		}
	}
	return t
}

func (it *item) podNodes(t *tree, one world.Set, set ref, add func(ref, *ref) *treeNode) {
	for _, p := range it.podsOf(one) {
		n := add(p, &set)
		phase, ready := "Running", 1
		n.Health = &health{Status: "Healthy"}
		if why := it.podState(p); why != "" {
			phase, ready = why, 0
			n.Health.Status = "Progressing"
			if one.Broken && why != "ContainerCreating" {
				n.Health = &health{"Degraded", world.PullError(one.Image)}
			}
		}
		n.Info = []info{{"Status Reason", phase}, {"Node", it.node(p)}, {"Containers", fmt.Sprintf("%d/1", ready)}}
		if r := it.restarts(p); r > 0 && ready == 1 {
			n.Info = append(n.Info, info{"Restart Count", strconv.Itoa(r)})
		}
		n.Images = []string{one.Image}
		n.NetworkingInfo = &networking{Labels: it.podLabels(p)}
		t.host(it, it.node(p))
	}
}

func (t *tree) host(it *item, name string) {
	const mib = 1024 * 1024 * 1000 // Argo CD counts in thousandths
	for i := range t.Hosts {
		if t.Hosts[i].Name == name {
			t.Hosts[i].ResourcesInfo[0].RequestedByApp += 100
			t.Hosts[i].ResourcesInfo[1].RequestedByApp += 128 * mib
			return
		}
	}
	others := int64(6 + it.clusterPick(20, "neighbours", name))
	t.Hosts = append(t.Hosts, host{Name: name,
		ResourcesInfo: []hostResource{{"cpu", 100, others * 100, 8000}, {"memory", 128 * mib, others * 128 * mib, 32781944 * 1024 * 1000}},
		SystemInfo: obj{"architecture": "amd64", "operatingSystem": "linux", "osImage": "Debian GNU/Linux 12 (bookworm)",
			"kernelVersion": "6.1.0-37-amd64", "containerRuntimeVersion": "containerd://1.7.27",
			"kubeletVersion": it.w.KubeVersion, "kubeProxyVersion": it.w.KubeVersion, "bootID": it.w.UID("boot", it.c.ID, name),
			"machineID": it.w.Hex(32, "machine", it.c.ID, name), "systemUUID": it.w.UID("system", it.c.ID, name)}})
}
