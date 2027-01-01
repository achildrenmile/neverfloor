package world

import "strconv"

// Setting is one entry of a configuration.
type Setting struct{ Name, Value string }

// Settings is the harmless configuration of a custom application. Both decoys
// show it, as environment variables and as a config map.
func (w *World) Settings(c Cluster, a App) []Setting {
	r := w.rand("settings", c.ID, a.Name)
	s := []Setting{
		{"APP_ENV", map[string]string{"prod": "production", "test": "test"}[c.Env]},
		{"LOG_LEVEL", []string{"info", "info", "warn", "debug"}[r.IntN(4)]},
		{"TZ", "Europe/Vienna"},
		{"PORT", strconv.Itoa(a.Port)},
	}
	if a.Database {
		s = append(s, Setting{"DB_HOST", "postgres-rw." + a.Namespace + ".svc"}, Setting{"DB_NAME", c.Customer.Slug})
	}
	if r.IntN(2) == 0 {
		s = append(s, Setting{"HTTP_TIMEOUT_SECONDS", strconv.Itoa(10 * (1 + r.IntN(6)))})
	}
	return append(s, Setting{"WORKER_THREADS", strconv.Itoa(2 << r.IntN(3))})
}

// LeakSettings are the two entries that give the cluster away: its address
// and a token. clusterURL is the address of the cluster for this visitor.
func (w *World) LeakSettings(v Visitor, c Cluster, a App, clusterURL string) (address, token Setting) {
	names := [][2]string{
		{"KUBE_API", "KUBE_TOKEN"}, {"DEPLOY_API_SERVER", "DEPLOY_TOKEN"}, {"K8S_SERVER", "K8S_SA_TOKEN"},
		{"RESTART_HOOK_URL", "RESTART_HOOK_TOKEN"}, {"CLUSTER_ENDPOINT", "CLUSTER_TOKEN"},
	}
	n := names[w.rand("leak names", c.ID).IntN(len(names))]
	return Setting{n[0], clusterURL}, Setting{n[1], w.Token(v, c, DeployAccount(a))}
}
