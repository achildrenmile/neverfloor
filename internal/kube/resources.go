package kube

import (
	"fmt"
	"strings"
	"time"
)

type column struct {
	name string
	wide bool
	cell func(v *view, o obj) any
}

// resource is one type of object the API knows.
type resource struct {
	group, plural, singular, kind string
	short                         []string
	namespaced                    bool
	list                          func(v *view) []obj // nil: exists, but this account may not read it
	columns                       []column
}

func (r *resource) apiVersion() string {
	if r.group == "" {
		return "v1"
	}
	return r.group + "/v1"
}

// at follows a path into an object. A number picks from a list.
func at(o any, path ...any) any {
	for _, p := range path {
		switch p := p.(type) {
		case string:
			m, _ := o.(obj)
			o = m[p]
		case int:
			l, _ := o.(list)
			if p >= len(l) {
				return nil
			}
			o = l[p]
		}
	}
	return o
}

func text(o any, path ...any) string {
	if s, ok := at(o, path...).(string); ok {
		return s
	}
	return ""
}

func field(name string, wide bool, path ...any) column {
	return column{name, wide, func(_ *view, o obj) any { return at(o, path...) }}
}

func fixed(name string, wide bool, value any) column {
	return column{name, wide, func(*view, obj) any { return value }}
}

var nameColumn = field("Name", false, "metadata", "name")

var ageColumn = column{"Age", false, func(v *view, o obj) any {
	t, err := time.Parse(time.RFC3339, text(o, "metadata", "creationTimestamp"))
	if err != nil {
		return "<unknown>"
	}
	return age(v.now.Sub(t))
}}

// age writes a duration like Kubernetes does.
func age(d time.Duration) string {
	s := max(0, int(d.Seconds()))
	m, h, days := s/60, s/3600, s/86400
	two := func(a int, ua string, b int, ub string) string {
		if b == 0 {
			return fmt.Sprintf("%d%s", a, ua)
		}
		return fmt.Sprintf("%d%s%d%s", a, ua, b, ub)
	}
	switch {
	case s < 120:
		return fmt.Sprintf("%ds", s)
	case m < 10:
		return two(m, "m", s%60, "s")
	case h < 3:
		return fmt.Sprintf("%dm", m)
	case h < 8:
		return two(h, "h", m%60, "m")
	case h < 48:
		return fmt.Sprintf("%dh", h)
	case days < 8:
		return two(days, "d", h%24, "h")
	case days < 365*2:
		return fmt.Sprintf("%dd", days)
	case days < 365*8:
		return two(days/365, "y", days%365, "d")
	}
	return fmt.Sprintf("%dy", days/365)
}

func count(name, key string) column {
	return column{name, false, func(_ *view, o obj) any {
		switch x := o[key].(type) {
		case obj:
			return len(x)
		case list:
			return len(x)
		}
		return 0
	}}
}

func podTemplate(path ...any) []column {
	p := func(more ...any) []any { return append(append([]any{}, path...), more...) }
	return []column{
		field("Containers", true, p("spec", "containers", 0, "name")...),
		field("Images", true, p("spec", "containers", 0, "image")...),
		{"Selector", true, func(_ *view, o obj) any { return joinLabels(at(o, "spec", "selector", "matchLabels")) }},
	}
}

func joinLabels(l any) string {
	m, _ := l.(obj)
	if len(m) == 0 {
		return "<none>"
	}
	var s []string
	for _, k := range sortedKeys(m) {
		s = append(s, fmt.Sprintf("%s=%v", k, m[k]))
	}
	return strings.Join(s, ",")
}

var resources = []*resource{
	{plural: "configmaps", singular: "configmap", kind: "ConfigMap", short: []string{"cm"}, namespaced: true, list: (*view).configMaps,
		columns: []column{nameColumn, count("Data", "data"), ageColumn}},
	{plural: "events", singular: "event", kind: "Event", short: []string{"ev"}, namespaced: true, list: func(*view) []obj { return nil },
		columns: []column{nameColumn, ageColumn}},
	{plural: "namespaces", singular: "namespace", kind: "Namespace", short: []string{"ns"}, list: (*view).namespaces,
		columns: []column{nameColumn, field("Status", false, "status", "phase"), ageColumn}},
	{plural: "nodes", singular: "node", kind: "Node", short: []string{"no"}, list: (*view).nodes,
		columns: []column{nameColumn, fixed("Status", false, "Ready"),
			{"Roles", false, func(_ *view, o obj) any {
				if _, ok := at(o, "metadata", "labels").(obj)["node-role.kubernetes.io/control-plane"]; ok {
					return "control-plane"
				}
				return "<none>"
			}}, ageColumn,
			field("Version", false, "status", "nodeInfo", "kubeletVersion"),
			field("Internal-IP", true, "status", "addresses", 0, "address"), fixed("External-IP", true, "<none>"),
			field("OS-Image", true, "status", "nodeInfo", "osImage"), field("Kernel-Version", true, "status", "nodeInfo", "kernelVersion"),
			field("Container-Runtime", true, "status", "nodeInfo", "containerRuntimeVersion")}},
	{plural: "persistentvolumeclaims", singular: "persistentvolumeclaim", kind: "PersistentVolumeClaim", short: []string{"pvc"}, namespaced: true},
	{plural: "persistentvolumes", singular: "persistentvolume", kind: "PersistentVolume", short: []string{"pv"}},
	{plural: "pods", singular: "pod", kind: "Pod", short: []string{"po"}, namespaced: true, list: (*view).pods,
		columns: []column{nameColumn,
			{"Ready", false, func(_ *view, o obj) any {
				if at(o, "status", "containerStatuses", 0, "ready") == true {
					return "1/1"
				}
				return "0/1"
			}},
			{"Status", false, func(_ *view, o obj) any {
				if s := text(o, "status", "containerStatuses", 0, "state", "waiting", "reason"); s != "" {
					return s
				}
				return text(o, "status", "phase")
			}},
			field("Restarts", false, "status", "containerStatuses", 0, "restartCount"), ageColumn,
			field("IP", true, "status", "podIP"), field("Node", true, "spec", "nodeName"),
			fixed("Nominated Node", true, "<none>"), fixed("Readiness Gates", true, "<none>")}},
	{plural: "secrets", singular: "secret", kind: "Secret", namespaced: true, list: (*view).secrets,
		columns: []column{nameColumn, field("Type", false, "type"), count("Data", "data"), ageColumn}},
	{plural: "serviceaccounts", singular: "serviceaccount", kind: "ServiceAccount", short: []string{"sa"}, namespaced: true, list: (*view).serviceAccounts,
		columns: []column{nameColumn, count("Secrets", "secrets"), ageColumn}},
	{plural: "services", singular: "service", kind: "Service", short: []string{"svc"}, namespaced: true, list: (*view).services,
		columns: []column{nameColumn, field("Type", false, "spec", "type"), field("Cluster-IP", false, "spec", "clusterIP"),
			fixed("External-IP", false, "<none>"),
			{"Port(s)", false, func(_ *view, o obj) any { return fmt.Sprintf("%v/TCP", at(o, "spec", "ports", 0, "port")) }}, ageColumn,
			{"Selector", true, func(_ *view, o obj) any { return joinLabels(at(o, "spec", "selector")) }}}},
	{group: "apps", plural: "daemonsets", singular: "daemonset", kind: "DaemonSet", short: []string{"ds"}, namespaced: true, list: func(*view) []obj { return nil },
		columns: []column{nameColumn, ageColumn}},
	{group: "apps", plural: "deployments", singular: "deployment", kind: "Deployment", short: []string{"deploy"}, namespaced: true, list: (*view).deployments,
		columns: append([]column{nameColumn,
			{"Ready", false, func(_ *view, o obj) any {
				return fmt.Sprintf("%v/%v", at(o, "status", "readyReplicas"), at(o, "spec", "replicas"))
			}},
			field("Up-to-date", false, "status", "updatedReplicas"), field("Available", false, "status", "availableReplicas"), ageColumn},
			podTemplate("spec", "template")...)},
	{group: "apps", plural: "replicasets", singular: "replicaset", kind: "ReplicaSet", short: []string{"rs"}, namespaced: true, list: (*view).replicaSets,
		columns: append([]column{nameColumn, field("Desired", false, "spec", "replicas"), field("Current", false, "status", "replicas"),
			field("Ready", false, "status", "readyReplicas"), ageColumn}, podTemplate("spec", "template")...)},
	{group: "apps", plural: "statefulsets", singular: "statefulset", kind: "StatefulSet", short: []string{"sts"}, namespaced: true, list: func(*view) []obj { return nil },
		columns: []column{nameColumn, ageColumn}},
	{group: "batch", plural: "cronjobs", singular: "cronjob", kind: "CronJob", short: []string{"cj"}, namespaced: true, list: func(*view) []obj { return nil },
		columns: []column{nameColumn, ageColumn}},
	{group: "batch", plural: "jobs", singular: "job", kind: "Job", namespaced: true, list: func(*view) []obj { return nil },
		columns: []column{nameColumn, ageColumn}},
	{group: "networking.k8s.io", plural: "ingresses", singular: "ingress", kind: "Ingress", short: []string{"ing"}, namespaced: true, list: (*view).ingresses,
		columns: []column{nameColumn, field("Class", false, "spec", "ingressClassName"), field("Hosts", false, "spec", "rules", 0, "host"),
			field("Address", false, "status", "loadBalancer", "ingress", 0, "ip"), fixed("Ports", false, "80, 443"), ageColumn}},
	{group: "networking.k8s.io", plural: "networkpolicies", singular: "networkpolicy", kind: "NetworkPolicy", short: []string{"netpol"}, namespaced: true,
		list: func(*view) []obj { return nil }, columns: []column{nameColumn, ageColumn}},
	{group: "rbac.authorization.k8s.io", plural: "clusterrolebindings", singular: "clusterrolebinding", kind: "ClusterRoleBinding"},
	{group: "rbac.authorization.k8s.io", plural: "clusterroles", singular: "clusterrole", kind: "ClusterRole"},
	{group: "rbac.authorization.k8s.io", plural: "rolebindings", singular: "rolebinding", kind: "RoleBinding", namespaced: true},
	{group: "rbac.authorization.k8s.io", plural: "roles", singular: "role", kind: "Role", namespaced: true},
}

// reviews are questions about the own rights. They are answered, not stored.
var reviews = []*resource{
	{group: "authentication.k8s.io", plural: "selfsubjectreviews", singular: "selfsubjectreview", kind: "SelfSubjectReview"},
	{group: "authorization.k8s.io", plural: "selfsubjectaccessreviews", singular: "selfsubjectaccessreview", kind: "SelfSubjectAccessReview"},
	{group: "authorization.k8s.io", plural: "selfsubjectrulesreviews", singular: "selfsubjectrulesreview", kind: "SelfSubjectRulesReview"},
}

var groups = []string{"apps", "authentication.k8s.io", "authorization.k8s.io", "batch", "networking.k8s.io", "rbac.authorization.k8s.io"}

func find(in []*resource, group, plural string) *resource {
	for _, r := range in {
		if r.group == group && r.plural == plural {
			return r
		}
	}
	return nil
}
