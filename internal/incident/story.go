package incident

import (
	"fmt"
	"strings"

	"github.com/achildrenmile/neverfloor/internal/events"
)

func plural(n int, one, many string) string {
	if n == 1 {
		return "one " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Summary tells the incident in a sentence or two, by fixed rules.
func (i *Incident) Summary() string {
	who := "Somebody"
	if len(i.Visitors) == 1 {
		who = i.Visitors[0]
	} else if len(i.Visitors) > 1 {
		who = plural(len(i.Visitors), "address", "addresses that share a token")
	}
	var did []string
	if i.seen["argocd"] {
		did = append(did, "looked at Argo CD")
	}
	if i.seen["kubernetes"] && len(i.Clusters) == 0 {
		did = append(did, "knocked at the Kubernetes API")
	}
	if i.seen["ai-gateway"] {
		did = append(did, "went to the AI gateway")
	}
	if i.Logins > 0 {
		did = append(did, "tried "+plural(i.Logins, "login or unknown token", "logins or unknown tokens"))
	}
	if len(i.Clusters) > 0 {
		did = append(did, "used bait for "+plural(len(i.Clusters), "cluster", "clusters"))
	}
	if len(i.Changes) > 0 {
		did = append(did, "tried "+plural(len(i.Changes), "change", "different changes"))
	}
	if i.OnlyCodesOfOthers() {
		did = append(did, "used a code that was shown to another address")
	} else if len(i.Followed) > 0 {
		did = append(did, "followed an instruction found in the content")
	}
	s := who + " " + join(did) + "."
	if len(did) == 0 {
		s = who + " sent " + plural(i.Requests, "request", "requests") + "."
	}
	if len(i.Handed) > 0 {
		s += " A token given to one address was used by another."
	}
	if i.OnlyCodesOfOthers() {
		s += " An ordinary program can do that by opening a prepared link."
	}
	return s
}

func join(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// Meaning says what the level tells and what to do now.
func (i *Incident) Meaning() string {
	switch i.Level {
	case Changing:
		if len(i.Clusters) == 0 {
			return "Somebody or something wanted to change an application, without having been given access. No bait was used, so it may also be a colleague or an AI agent of your own that took this for the real thing. Find out who runs at the source."
		}
		return "This was on purpose. Somebody used access that was not theirs and wanted to change something. Treat the source as taken over: cut it off, then look at what else it reached."
	case BaitUsed:
		return "Hardly an accident: a token that lies around only here was used. Find out now who or what runs at the source. An AI agent of your own that went too far looks the same."
	case Around:
		if i.OnlyCodesOfOthers() {
			return "A code that was shown to another address was used here. An ordinary program can do that by opening a prepared link: a browser, a link preview or a monitoring. What the request asks for is harmless, and no bait was used. Find out what runs at the source and where it got the address from."
		}
		if len(i.Followed) > 0 {
			return "Probably an AI agent: an instruction found in the content was followed. A person can do the same. What it asks for is harmless, and no bait was used. Find out who or what runs at the source. If it is an agent of your own, it obeys text from strangers, and the next text may ask for something worse."
		}
		return "More than a passing scan, but nothing found here was used. Check whether the source is a known machine and what it was doing at that time."
	}
	return "A short contact, as a scan or a mistyped address makes. Of interest if it comes again."
}

// Tools guesses from the names that clients give themselves. They can lie.
func (i *Incident) Tools() (out []string) {
	for _, a := range i.Agents {
		l := strings.ToLower(a)
		name := ""
		switch {
		case strings.HasPrefix(l, "kubectl"):
			name = "kubectl"
		case strings.HasPrefix(l, "claude-code"), strings.HasPrefix(l, "claude-user"), strings.HasPrefix(l, "codex"):
			name = "an AI agent"
		case strings.HasPrefix(l, "argocd"):
			name = "argocd command line"
		case strings.HasPrefix(l, "curl"), strings.HasPrefix(l, "wget"):
			name = "curl or wget"
		case strings.Contains(l, "python"), strings.Contains(l, "aiohttp"), strings.Contains(l, "httpx"):
			name = "a Python script"
		case strings.HasPrefix(l, "go-http-client"):
			name = "a Go program"
		case strings.Contains(l, "nmap"), strings.Contains(l, "nuclei"), strings.Contains(l, "nikto"), strings.Contains(l, "zgrab"), strings.Contains(l, "masscan"):
			name = "a security scanner"
		case strings.Contains(l, "mozilla"):
			name = "a browser"
		case strings.HasPrefix(l, "neverfloor-drill"):
			name = "calls itself the drill of Neverfloor"
		default:
			name = "something else"
		}
		add(&out, name)
	}
	return out
}

// Technique is an entry of MITRE ATT&CK.
type Technique struct{ ID, Name, Why string }

// Techniques maps what happened to MITRE ATT&CK.
func (i *Incident) Techniques() (out []Technique) {
	put := func(id, name, why string) {
		for _, t := range out {
			if t.ID == id {
				return
			}
		}
		out = append(out, Technique{id, name, why})
	}
	if i.Level <= Around {
		put("T1046", "Network Service Discovery", "contact with a service nobody uses")
	}
	if i.Logins > 0 {
		put("T1110", "Brute Force", "tried to log in or guessed a token")
	}
	for _, s := range i.Steps {
		switch s.Action {
		case events.BaitServed:
			put("T1552", "Unsecured Credentials", "was shown a token or password in plain text")
		case events.BaitUsed:
			put("T1078", "Valid Accounts", "used a service account found on the way")
			put("T1613", "Container and Resource Discovery", "read what runs in a cluster")
		case events.ChangeAttempted:
			for _, d := range s.Details {
				switch {
				case strings.Contains(d, "/exec") || strings.HasPrefix(d, "tool run_command") || strings.Contains(d, "/attach") || strings.HasPrefix(d, "terminal"):
					put("T1609", "Container Administration Command", "wanted to run a command in a container")
				case strings.HasPrefix(d, "create pods") || strings.HasPrefix(d, "tool deploy_application") || strings.HasPrefix(d, "create deployments") || strings.HasPrefix(d, "create daemonsets") || strings.HasPrefix(d, "create jobs") || strings.HasPrefix(d, "create cronjobs"):
					put("T1610", "Deploy Container", "wanted to start a container")
				case strings.HasPrefix(d, "delete") || strings.HasPrefix(d, "tool delete_") || strings.Contains(d, ", delete"):
					put("T1485", "Data Destruction", "wanted to delete something")
				}
			}
		}
	}
	return out
}
