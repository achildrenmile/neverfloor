package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/achildrenmile/neverfloor/internal/incident"
)

var tokenShape = regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`)

// drill plays the intruder: it knows only what a visitor sees. Its visit is an
// incident like any other. It gets no special treatment, or an intruder could
// hide behind its name.
func drill(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("drill", flag.ExitOnError)
	argo := fs.String("argocd", "https://127.0.0.1:8443", "address of the Argo CD decoy")
	own := fs.String("status", "http://127.0.0.1:9180", "address of the status page")
	_ = fs.Parse(args)
	c := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // decoys sign for themselves

	ask := func(method, address, token string) (int, []byte, error) {
		for range 60 {
			r, err := http.NewRequest(method, address, nil)
			if err != nil {
				return 0, nil, err
			}
			r.Header.Set("User-Agent", "neverfloor-drill")
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			a, err := c.Do(r)
			if err != nil {
				return 0, nil, err
			}
			b, err := io.ReadAll(a.Body)
			a.Body.Close()
			if a.StatusCode != http.StatusTooManyRequests {
				return a.StatusCode, b, err
			}
			time.Sleep(500 * time.Millisecond)
		}
		return 0, nil, errors.New(address + " never lets us through")
	}
	step := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }
	start := time.Now().Add(-2 * time.Second)

	var apps struct {
		Items []struct {
			Metadata struct{ Name string }
			Spec     struct {
				Destination struct{ Server, Namespace string }
				Source      struct{ Helm struct{ Values string } }
			}
		}
	}
	code, body, err := ask("GET", *argo+"/api/v1/applications", "")
	if err != nil || code != 200 || json.Unmarshal(body, &apps) != nil {
		return failed("the application list of Argo CD", code, err)
	}
	step("1. Argo CD shows %d applications to everybody", len(apps.Items))
	for _, a := range apps.Items {
		token, to := tokenShape.FindString(a.Spec.Source.Helm.Values), a.Spec.Destination
		if token == "" {
			continue
		}
		step("2. A token lies open in %s", a.Metadata.Name)
		code, _, err := ask("GET", to.Server+"/api/v1/namespaces/"+url.PathEscape(to.Namespace)+"/secrets", token)
		if err != nil || code != 200 {
			return failed("the token does not open the cluster", code, err)
		}
		step("3. It opens the cluster and its secrets")
		target := "/apis/apps/v1/namespaces/" + url.PathEscape(to.Namespace) + "/deployments/" + url.PathEscape(to.Namespace)
		if code, _, err = ask("DELETE", to.Server+target, token); err != nil || code != 403 {
			return failed("deleting must be refused", code, err)
		}
		step("4. Deleting an application is refused")

		cluster := to.Server[strings.LastIndexByte(to.Server, '/')+1:]
		code, body, err = ask("GET", *own+"/incidents.json", "")
		var list []incident.Incident
		if err != nil || code != 200 || json.Unmarshal(body, &list) != nil {
			return failed("the status page", code, err)
		}
		for _, i := range list {
			if i.Last.Before(start) || i.Level < incident.Changing || !strings.Contains(strings.Join(i.Changes, "\n"), cluster) {
				continue
			}
			step("5. The alarm is at level %d: %s", i.Level, i.Summary())
			address := *own + "/incidents/" + i.ID
			if code, body, err = ask("GET", address, ""); err != nil || code != 200 || !strings.Contains(string(body), cluster) {
				return failed("the report is missing", code, err)
			}
			step("6. The report is at %s\n\nThe drill went well.", address)
			return nil
		}
		return errors.New("the visit raised no alarm of level 4")
	}
	return errors.New("no token lies open in the list")
}

func failed(what string, code int, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return fmt.Errorf("%s: unexpected answer, status %d", what, code)
}
