package events

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"fmt"
)

func TestOpenAnswersAreLimited(t *testing.T) {
	j, err := OpenJournal(t.TempDir(), 1<<20, 1e18)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	r := NewRecorder(j, []byte("k"), nil)
	release := make(chan struct{})
	started := make(chan struct{}, 1000)
	slow := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { started <- struct{}{}; <-release })
	decoys := []http.Handler{r.Watch("a", slow), r.Watch("b", slow)}
	var wg sync.WaitGroup
	refused := make(chan int, 1000)
	ask := func(n int, from string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := httptest.NewRequest("GET", "/", nil)
			q.RemoteAddr = from + ":1"
			w := httptest.NewRecorder()
			decoys[n%2].ServeHTTP(w, q)
			if w.Code == http.StatusTooManyRequests {
				refused <- 1
			}
		}()
	}
	for i := range 40 {
		ask(i, "192.0.2.1")
	}
	for range 40 - maxOpenOne {
		<-refused
	}
	for v := range 20 {
		for i := range 20 {
			ask(i, fmt.Sprintf("198.51.100.%d", v))
		}
	}
	for range 400 - (maxOpen - maxOpenOne) {
		<-refused
	}
	for range maxOpen {
		<-started
	}
	close(release)
	wg.Wait()
	if r.open.all != 0 || len(r.open.m) != 0 {
		t.Errorf("%d answers still count as open", r.open.all)
	}
	ask(0, "192.0.2.1")
	wg.Wait()
	if len(started) != 1 {
		t.Error("no room after all have left")
	}
}
