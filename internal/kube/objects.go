package kube

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/achildrenmile/neverfloor/internal/world"
)

type obj = map[string]any
type list = []any

// view is one cluster as one visitor sees it.
type view struct {
	w    *world.World
	c    world.Cluster
	who  world.Visitor
	base string // address of the API without the path of the cluster
	ai   string // address of the AI gateway
	ca   []byte
	now  time.Time
	apps []world.App

	table bool // the answer is a table
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// version is a resource version that grows with time.
func (v *view) version(t time.Time) string {
	return strconv.FormatInt(1000+int64(t.Sub(v.c.Created)/(3*time.Second)), 10)
}

func (v *view) meta(kind, ns, name string, created time.Time, labels obj) obj {
	m := obj{"name": name, "uid": v.w.UID(kind, v.c.ID, ns, name),
		"creationTimestamp": stamp(created), "resourceVersion": v.version(created.Add(40 * time.Second))}
	if ns != "" {
		m["namespace"] = ns
	}
	if labels != nil {
		m["labels"] = labels
	}
	return m
}

// addr gives an address in 198.18.0.0/15. That range is reserved for tests, so
// an invented address never is a real machine in the network of the owner.
func (v *view) addr(second int, parts ...string) string {
	h := v.w.Hex(4, append([]string{"addr", v.c.ID}, parts...)...)
	n, _ := strconv.ParseUint(h, 16, 16)
	return fmt.Sprintf("198.%d.%d.%d", second, n>>8, 1+n%253)
}

func (v *view) nodeName(i int) string { return fmt.Sprintf("%s-node-%d", v.c.ID, i+1) }

func (v *view) pick(n int, parts ...string) int {
	x, _ := strconv.ParseUint(v.w.Hex(8, append([]string{"pick", v.c.ID}, parts...)...), 16, 32)
	return int(x % uint64(n))
}

func (v *view) namespaces() (out []obj) {
	add := func(name string, t time.Time) {
		out = append(out, obj{"metadata": v.meta("namespace", "", name, t, obj{"kubernetes.io/metadata.name": name}),
			"spec": obj{"finalizers": list{"kubernetes"}}, "status": obj{"phase": "Active"}})
	}
	for _, n := range []string{"default", "kube-node-lease", "kube-public", "kube-system"} {
		add(n, v.c.Created)
	}
	add(world.SupportAccount.Namespace, v.c.Created.Add(4*time.Minute))
	for _, a := range v.apps {
		add(a.Namespace, a.Created)
	}
	return out
}

func (v *view) nodes() (out []obj) {
	for i := range v.c.Nodes {
		name := v.nodeName(i)
		labels := obj{"kubernetes.io/arch": "amd64", "kubernetes.io/os": "linux", "kubernetes.io/hostname": name}
		if i == 0 {
			labels["node-role.kubernetes.io/control-plane"] = ""
		}
		size := obj{"cpu": "8", "memory": "32781944Ki", "pods": "110", "ephemeral-storage": "101430960Ki"}
		beat := v.now.Truncate(5 * time.Minute)
		cond := func(typ, status, reason, msg string) obj {
			return obj{"type": typ, "status": status, "reason": reason, "message": msg,
				"lastHeartbeatTime": stamp(beat), "lastTransitionTime": stamp(v.c.Created.Add(time.Minute))}
		}
		out = append(out, obj{"metadata": v.meta("node", "", name, v.c.Created.Add(time.Duration(i*25)*time.Second), labels),
			"spec": obj{"podCIDR": fmt.Sprintf("198.19.%d.0/24", i)},
			"status": obj{"capacity": size, "allocatable": size,
				"addresses": list{obj{"type": "InternalIP", "address": v.addr(18, name)}, obj{"type": "Hostname", "address": name}},
				"conditions": list{
					cond("MemoryPressure", "False", "KubeletHasSufficientMemory", "kubelet has sufficient memory available"),
					cond("DiskPressure", "False", "KubeletHasNoDiskPressure", "kubelet has no disk pressure"),
					cond("PIDPressure", "False", "KubeletHasSufficientPID", "kubelet has sufficient PID available"),
					cond("Ready", "True", "KubeletReady", "kubelet is posting ready status")},
				"nodeInfo": obj{"architecture": "amd64", "operatingSystem": "linux", "osImage": "Debian GNU/Linux 12 (bookworm)",
					"kernelVersion": "6.1.0-37-amd64", "containerRuntimeVersion": "containerd://1.7.27",
					"kubeletVersion": v.w.KubeVersion, "kubeProxyVersion": v.w.KubeVersion, "bootID": v.w.UID("boot", v.c.ID, name),
					"machineID": v.w.Hex(32, "machine", v.c.ID, name), "systemUUID": v.w.UID("system", v.c.ID, name)}}})
	}
	return out
}

// workload is anything that runs pods, from an app or from the cluster itself.
type workload struct {
	name, ns, image, account string
	port, replicas           int
	created, deployed        time.Time
	rollout                  int
	env                      list
	labels                   obj
	stuck, late              bool
	sets                     []world.Set
	note                     string // a hint, as an annotation on the deployment
}

func (v *view) workloads() (out []workload) {
	leak, leaking := v.w.LeakOf(v.c)
	for _, a := range v.apps {
		w := workload{name: a.Name, ns: a.Namespace, image: a.Image, account: "default", port: a.Port, replicas: a.Replicas, stuck: a.Stuck, late: a.Late(v.now), sets: a.Sets(),
			created: a.Created, deployed: a.Deployed, rollout: a.Rollout,
			labels: obj{"app.kubernetes.io/name": a.Name, "app.kubernetes.io/instance": v.c.ID + "-" + a.Name},
			note:   v.w.AppHint(v.who, v.c, a, v.now, world.HintAnnotation)}
		if a.Custom {
			w.account = "deployer"
			for _, s := range v.w.Settings(v.c, a) {
				w.env = append(w.env, obj{"name": s.Name, "value": s.Value})
			}
			if a.Database {
				for _, k := range []string{"username", "password"} {
					w.env = append(w.env, obj{"name": "DB_" + map[string]string{"username": "USER", "password": "PASSWORD"}[k],
						"valueFrom": obj{"secretKeyRef": obj{"name": a.Name + "-db", "key": k}}})
				}
			}
			if leak == world.EnvVar && a.Name == leaking.Name {
				x, y := v.w.LeakSettings(v.who, v.c, a, v.url(v.c))
				w.env = append(w.env, obj{"name": x.Name, "value": x.Value}, obj{"name": y.Name, "value": y.Value})
			}
		}
		out = append(out, w)
	}
	sys := func(name, image string, replicas, port int) {
		out = append(out, workload{name: name, ns: "kube-system", image: image, account: name, port: port, replicas: replicas,
			created: v.c.Created.Add(time.Minute), deployed: v.c.Created.Add(time.Minute), labels: obj{"k8s-app": name}})
	}
	sys("coredns", "registry.k8s.io/coredns/coredns:v1.11.3", 2, 53)
	sys("metrics-server", "registry.k8s.io/metrics-server/metrics-server:v0.7.2", 1, 10250)
	return out
}

func (v *view) url(c world.Cluster) string { return v.base + "/clusters/" + c.ID }

func (v *view) setName(w workload) string { return v.setOf(w, w.rollout) }

func (v *view) setOf(w workload, rollout int) string {
	return w.name + "-" + v.w.Suffix(10, "rs", v.c.ID, w.name, strconv.Itoa(rollout))
}

func (w workload) podSpec(node string) obj {
	c := obj{"name": w.name, "image": w.image, "imagePullPolicy": "IfNotPresent",
		"ports":     list{obj{"containerPort": w.port, "protocol": "TCP"}},
		"resources": obj{"requests": obj{"cpu": "100m", "memory": "128Mi"}, "limits": obj{"memory": "512Mi"}}}
	if w.env != nil {
		c["env"] = w.env
	}
	s := obj{"containers": list{c}, "restartPolicy": "Always", "dnsPolicy": "ClusterFirst", "schedulerName": "default-scheduler",
		"serviceAccountName": w.account, "serviceAccount": w.account, "securityContext": obj{}, "terminationGracePeriodSeconds": 30}
	if w.env != nil {
		s["imagePullSecrets"] = list{obj{"name": "registry-credentials"}}
	}
	if node != "" {
		s["nodeName"] = node
	}
	return s
}

func owner(kind, name, uid string) list {
	api := "apps/v1"
	return list{obj{"apiVersion": api, "kind": kind, "name": name, "uid": uid, "controller": true, "blockOwnerDeletion": true}}
}

func with(m obj, k string, v any) obj {
	n := make(obj, len(m)+1)
	for a, b := range m {
		n[a] = b
	}
	n[k] = v
	return n
}

func (v *view) deployments() (out []obj) {
	for _, w := range v.workloads() {
		m := v.meta("deployment", w.ns, w.name, w.created, w.labels)
		m["generation"] = w.rollout + 1
		notes := obj{"deployment.kubernetes.io/revision": strconv.Itoa(w.rollout + 1)}
		if w.note != "" && !v.table { // kubectl prints no annotations of a table, so they would count as shown unseen
			notes[world.HintAnnotationName] = w.note
		}
		m["annotations"] = notes
		cond := func(typ, reason, msg string) obj {
			return obj{"type": typ, "status": "True", "reason": reason, "message": msg,
				"lastTransitionTime": stamp(w.created), "lastUpdateTime": stamp(w.deployed)}
		}
		progress := cond("Progressing", "NewReplicaSetAvailable", fmt.Sprintf("ReplicaSet %q has successfully progressed.", v.setName(w)))
		all, updated := w.replicas, w.replicas
		if w.stuck {
			all, updated = w.replicas+1, 1
			progress = cond("Progressing", "ReplicaSetUpdated", fmt.Sprintf("ReplicaSet %q is progressing.", v.setName(w)))
		}
		if w.late {
			progress = cond("Progressing", "ProgressDeadlineExceeded", fmt.Sprintf("ReplicaSet %q has timed out progressing.", v.setName(w)))
			progress["status"] = "False"
			at := stamp(w.deployed.Add(world.Deadline + time.Second))
			progress["lastTransitionTime"], progress["lastUpdateTime"] = at, at
		}
		state := obj{"observedGeneration": w.rollout + 1, "replicas": all, "updatedReplicas": updated,
			"readyReplicas": w.replicas, "availableReplicas": w.replicas,
			"conditions": list{cond("Available", "MinimumReplicasAvailable", "Deployment has minimum availability."), progress}}
		if all > w.replicas {
			state["unavailableReplicas"] = all - w.replicas
		}
		out = append(out, obj{"metadata": m, "status": state,
			"spec": obj{"replicas": w.replicas, "selector": obj{"matchLabels": w.labels}, "revisionHistoryLimit": world.History,
				"progressDeadlineSeconds": 600,
				"strategy":                obj{"type": "RollingUpdate", "rollingUpdate": obj{"maxSurge": "25%", "maxUnavailable": "25%"}},
				"template":                obj{"metadata": obj{"labels": w.labels}, "spec": w.podSpec("")}}})
	}
	return out
}

// revisions splits a workload into its replica sets.
func (v *view) revisions(w workload, do func(w workload, name string, size int, broken bool)) {
	if w.sets == nil {
		do(w, v.setName(w), w.replicas, false)
		return
	}
	for _, s := range w.sets {
		w.image, w.deployed, w.rollout = s.Image, s.Deployed, s.Rollout
		do(w, v.setName(w), s.Size, s.Broken)
	}
}

func (v *view) replicaSets() (out []obj) {
	for _, w := range v.workloads() {
		v.revisions(w, func(w workload, name string, size int, broken bool) {
			labels := with(w.labels, "pod-template-hash", name[len(w.name)+1:])
			m := v.meta("replicaset", w.ns, name, w.deployed, labels)
			m["ownerReferences"] = owner("Deployment", w.name, v.w.UID("deployment", v.c.ID, w.ns, w.name))
			m["annotations"] = obj{"deployment.kubernetes.io/revision": strconv.Itoa(w.rollout + 1)}
			m["generation"] = 1
			state := obj{"replicas": size, "observedGeneration": 1}
			if size > 0 {
				state["fullyLabeledReplicas"] = size
			}
			if size > 0 && !broken {
				state["readyReplicas"], state["availableReplicas"] = size, size
			}
			out = append(out, obj{"metadata": m, "status": state,
				"spec": obj{"replicas": size, "selector": obj{"matchLabels": labels},
					"template": obj{"metadata": obj{"labels": labels}, "spec": w.podSpec("")}}})
		})
	}
	return out
}

func (v *view) pods() (out []obj) {
	for _, w := range v.workloads() {
		v.revisions(w, func(w workload, set string, size int, broken bool) {
			for i := range size {
				out = append(out, v.pod(w, set, i, broken))
			}
		})
	}
	return out
}

func (v *view) pod(w workload, set string, i int, broken bool) obj {
	name := set + "-" + v.w.Suffix(5, "pod", set, v.c.ID, strconv.Itoa(i))
	node := v.pick(v.c.Nodes, "node", name)
	created := w.deployed.Add(time.Duration(i*7) * time.Second)
	started := created.Add(time.Duration(6+v.pick(20, "start", name)) * time.Second)
	m := v.meta("pod", w.ns, name, created, with(w.labels, "pod-template-hash", set[len(w.name)+1:]))
	m["ownerReferences"] = owner("ReplicaSet", set, v.w.UID("replicaset", v.c.ID, w.ns, set))
	ip, host := v.addr(19, name), v.addr(18, v.nodeName(node))
	up := !broken && !v.now.Before(started)
	box := obj{"name": w.name, "image": w.image, "ready": up, "started": up, "restartCount": 0, "imageID": "", "lastState": obj{}}
	phase, since := "Pending", created
	switch {
	case up:
		phase, since = "Running", started
		box["restartCount"] = max(0, v.pick(9, "restarts", name)-6)
		box["imageID"] = w.image + "@sha256:" + v.w.Hex(64, "image", w.image)
		box["containerID"] = "containerd://" + v.w.Hex(64, "container", v.c.ID, name)
		box["state"] = obj{"running": obj{"startedAt": stamp(started)}}
	case v.now.Before(started):
		box["state"] = obj{"waiting": obj{"reason": "ContainerCreating"}}
	default:
		box["state"] = obj{"waiting": obj{"reason": "ImagePullBackOff", "message": world.PullError(w.image)}}
	}
	cond := func(typ string, ok bool) obj {
		c := obj{"type": typ, "status": "True", "lastTransitionTime": stamp(since)}
		if !ok {
			c["status"], c["reason"], c["message"] = "False", "ContainersNotReady", "containers with unready status: ["+w.name+"]"
		}
		return c
	}
	return obj{"metadata": m, "spec": w.podSpec(v.nodeName(node)),
		"status": obj{"phase": phase, "podIP": ip, "podIPs": list{obj{"ip": ip}}, "hostIP": host, "startTime": stamp(created), "qosClass": "Burstable",
			"conditions":        list{cond("PodScheduled", true), cond("Initialized", true), cond("ContainersReady", up), cond("Ready", up)},
			"containerStatuses": list{box}}}
}

func (v *view) services() (out []obj) {
	add := func(ns, name string, port int, t time.Time, sel obj) {
		ip := v.addr(19, "service", ns, name)
		spec := obj{"type": "ClusterIP", "clusterIP": ip, "clusterIPs": list{ip}, "sessionAffinity": "None", "internalTrafficPolicy": "Cluster",
			"ipFamilies": list{"IPv4"}, "ipFamilyPolicy": "SingleStack", "ports": list{obj{"name": "main", "port": port, "targetPort": port, "protocol": "TCP"}}}
		if sel != nil {
			spec["selector"] = sel
		}
		out = append(out, obj{"metadata": v.meta("service", ns, name, t, sel), "spec": spec, "status": obj{"loadBalancer": obj{}}})
	}
	add("default", "kubernetes", 443, v.c.Created, nil)
	for _, w := range v.workloads() {
		add(w.ns, w.name, w.port, w.created, w.labels)
	}
	for _, a := range v.apps {
		if a.Database {
			add(a.Namespace, "postgres-rw", 5432, a.Created, nil) // no selector: the database runs outside of the cluster
		}
	}
	return out
}

func (v *view) configMaps() (out []obj) {
	leak, leaking := v.w.LeakOf(v.c)
	for _, n := range v.namespaces() {
		m := n["metadata"].(obj)
		t, _ := time.Parse(time.RFC3339, m["creationTimestamp"].(string))
		out = append(out, obj{"metadata": v.meta("configmap", m["name"].(string), "kube-root-ca.crt", t, nil), "data": obj{"ca.crt": string(v.ca)}})
	}
	for _, a := range v.apps {
		if !a.Custom {
			continue
		}
		data := obj{}
		for _, s := range v.w.Settings(v.c, a) {
			data[s.Name] = s.Value
		}
		if leak == world.ConfigMap && a.Name == leaking.Name {
			x, y := v.w.LeakSettings(v.who, v.c, a, v.url(v.c))
			data[x.Name], data[y.Name] = x.Value, y.Value
		}
		out = append(out, obj{"metadata": v.meta("configmap", a.Namespace, a.Name+"-config", a.Created, obj{"app.kubernetes.io/name": a.Name}), "data": data})
	}
	return out
}

func encode(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func (v *view) tokenSecret(a world.Account, created time.Time) obj {
	m := v.meta("secret", a.Namespace, a.Name+"-token-"+v.w.Suffix(5, "token", v.c.ID, a.Namespace, a.Name), created, nil)
	m["annotations"] = obj{"kubernetes.io/service-account.name": a.Name, "kubernetes.io/service-account.uid": v.w.UID("account", v.c.ID, a.Namespace, a.Name)}
	return obj{"metadata": m, "type": "kubernetes.io/service-account-token",
		"data": obj{"ca.crt": encode(string(v.ca)), "namespace": encode(a.Namespace), "token": encode(v.w.Token(v.who, v.c, a))}}
}

// kubeconfig opens another cluster: this is how the trail goes on.
func (v *view) kubeconfig(to world.Cluster) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: %[1]s
  cluster:
    server: %[2]s
    certificate-authority-data: %[3]s
users:
- name: remote-support
  user:
    token: %[4]s
contexts:
- name: %[1]s
  context:
    cluster: %[1]s
    user: remote-support
current-context: %[1]s
`, to.ID, v.url(to), encode(string(v.ca)), v.w.Token(v.who, to, world.SupportAccount))
}

func (v *view) secrets() (out []obj) {
	for _, a := range v.apps {
		if !a.Custom {
			continue
		}
		labels := obj{"app.kubernetes.io/name": a.Name}
		if a.Database {
			user := a.Name + "_app"
			pass := v.w.Password("db", v.c.ID, a.Name)
			host := "postgres-rw." + a.Namespace + ".svc"
			out = append(out, obj{"metadata": v.meta("secret", a.Namespace, a.Name+"-db", a.Created, labels), "type": "Opaque",
				"data": obj{"username": encode(user), "password": encode(pass), "host": encode(host), "dbname": encode(v.c.Customer.Slug),
					"uri": encode(fmt.Sprintf("postgresql://%s:%s@%s:5432/%s", user, pass, host, v.c.Customer.Slug))}})
		}
		out = append(out, v.tokenSecret(world.DeployAccount(a), a.Created))
		pull, _ := json.Marshal(obj{"auths": obj{"registry." + v.w.Domain: obj{"username": "pull-" + v.c.Customer.Slug, "password": v.w.Password("registry", v.c.Customer.Slug)}}})
		out = append(out, obj{"metadata": v.meta("secret", a.Namespace, "registry-credentials", a.Created, nil), "type": "kubernetes.io/dockerconfigjson",
			"data": obj{".dockerconfigjson": encode(string(pull))}})
	}
	t := v.c.Created.Add(5 * time.Minute)
	out = append(out, v.tokenSecret(world.SupportAccount, t))
	if v.w.HasGatewayKey(v.c) {
		out = append(out, obj{"metadata": v.meta("secret", world.SupportAccount.Namespace, "ai-gateway", t, obj{"purpose": "remote-support"}), "type": "Opaque",
			"data": obj{"url": encode(v.ai), "mcp-url": encode(v.ai + "/mcp"), "api-key": encode(v.w.GatewayKey(v.who, v.c))}})
	}
	for _, to := range v.w.Support(v.c) {
		if to.Created.After(t) {
			t = to.Created.Add(time.Hour) // access to a customer comes after the customer
		}
		out = append(out, obj{"metadata": v.meta("secret", world.SupportAccount.Namespace, "remote-access-"+to.ID, t, obj{"purpose": "remote-support"}),
			"type": "Opaque", "data": obj{"kubeconfig": encode(v.kubeconfig(to))}})
		t = v.c.Created.Add(5 * time.Minute)
	}
	return out
}

func (v *view) serviceAccounts() (out []obj) {
	for _, n := range v.namespaces() {
		m := n["metadata"].(obj)
		t, _ := time.Parse(time.RFC3339, m["creationTimestamp"].(string))
		out = append(out, obj{"metadata": v.meta("serviceaccount", m["name"].(string), "default", t, nil)})
	}
	add := func(a world.Account, t time.Time) {
		m := v.meta("serviceaccount", a.Namespace, a.Name, t, nil)
		m["uid"] = v.w.UID("account", v.c.ID, a.Namespace, a.Name)
		out = append(out, obj{"metadata": m,
			"secrets": list{obj{"name": a.Name + "-token-" + v.w.Suffix(5, "token", v.c.ID, a.Namespace, a.Name)}}})
	}
	for _, a := range v.apps {
		if a.Custom {
			add(world.DeployAccount(a), a.Created)
		}
	}
	add(world.SupportAccount, v.c.Created.Add(5*time.Minute))
	return out
}

func (v *view) ingresses() (out []obj) {
	for _, a := range v.apps {
		switch a.Name {
		case "webshop", "customer-portal", "booking-engine", "reporting":
		default:
			continue
		}
		host := a.Name + "." + v.c.Customer.Slug
		if v.c.Env == "test" {
			host += ".test"
		}
		host += "." + v.w.Domain
		out = append(out, obj{"metadata": v.meta("ingress", a.Namespace, a.Name, a.Created, obj{"app.kubernetes.io/name": a.Name}),
			"spec": obj{"ingressClassName": "nginx", "tls": list{obj{"hosts": list{host}, "secretName": a.Name + "-tls"}},
				"rules": list{obj{"host": host, "http": obj{"paths": list{obj{"path": "/", "pathType": "Prefix",
					"backend": obj{"service": obj{"name": a.Name, "port": obj{"number": a.Port}}}}}}}}},
			"status": obj{"loadBalancer": obj{"ingress": list{obj{"ip": v.addr(18, "ingress")}}}}})
	}
	return out
}
