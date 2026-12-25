/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// reads remembers what the API server answered, until somebody writes an object of that kind.
//
// In a cluster the controllers read from a cache. In these tests they ask the API server, a
// hundred times and more for each look at an application, and nine of ten answers are the same
// as the last one. Nothing but the tests writes to this API server, so an answer stays right
// until the next write. Whoever writes past cfg breaks that: make other clients from a copy of
// cfg. With TEST_EVERY_READ=1 every read goes to the API server.
type reads struct {
	sync.Mutex
	writes  map[string]int                 // by kind
	answers map[string]map[string]*reading // by kind and question
	paused  time.Time                      // no answer is kept before this time
}

type reading struct {
	http.Response
	body []byte
}

func (a *reading) to(r *http.Request) *http.Response {
	response := a.Response
	response.Header, response.Request = a.Header.Clone(), r
	response.Body = io.NopCloser(bytes.NewReader(a.body))
	return &response
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (a *reads) wrap(next http.RoundTripper) http.RoundTripper {
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		kind, question := kindAsked(r), questionOf(r)
		if r.Method != http.MethodGet {
			// Before, so that nobody gets an old answer after the write, and after, so that
			// nobody keeps one that was given while it went on.
			a.wrote(kind)
			defer a.wrote(kind)
			return next.RoundTrip(r)
		}
		if question == "" {
			return next.RoundTrip(r)
		}
		a.Lock()
		known, writes := a.answers[kind][question], a.writes[kind]
		a.Unlock()
		if known != nil {
			return known.to(r), nil
		}
		response, err := next.RoundTrip(r)
		if err != nil || response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNotFound {
			return response, err
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			return nil, err
		}
		answer := &reading{*response, body}
		a.Lock()
		defer a.Unlock()
		if a.writes[kind] == writes && time.Now().After(a.paused) {
			if a.answers[kind] == nil {
				a.answers[kind] = map[string]*reading{}
			}
			a.answers[kind][question] = answer
		}
		return answer.to(r), nil
	})
}

func (a *reads) wrote(kind string) {
	a.Lock()
	defer a.Unlock()
	if kind == schemas {
		// It changes what the API server says about all objects of a kind, a little later.
		a.paused = time.Now().Add(2 * servedAfter)
		for kind := range a.answers {
			a.writes[kind]++
		}
		clear(a.answers)
	}
	a.writes[kind]++
	delete(a.answers, kind)
}

const schemas = "apiextensions.k8s.io"

// kindAsked returns the kind that a request is about. All that have no group count as one,
// because the API server itself notes in a quota what a new pod takes. So do the schemas.
func kindAsked(r *http.Request) string {
	path := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case path[0] == "api":
		return "core"
	case len(path) < 4 || path[1] == schemas:
		return path[min(1, len(path)-1)]
	case path[3] == "namespaces" && len(path) > 5:
		return path[1] + "/" + path[5]
	}
	return path[1] + "/" + path[3]
}

// questionOf returns what tells a read from others, or "" for one whose answer isn't kept: what
// the API server changes by itself, and what depends on the rights of a user.
func questionOf(r *http.Request) string {
	path := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	groups := r.Header.Values("Impersonate-Group")
	if len(path) < 3 || path[0] == "apis" && (len(path) < 4 || path[1] == schemas) || path[0] != "api" && path[0] != "apis" ||
		r.URL.Query().Has("watch") || r.Header.Get("Impersonate-User") != "" && !slices.Contains(groups, "system:masters") {
		return ""
	}
	return strings.Join(slices.Concat([]string{r.URL.String()}, r.Header.Values("Accept"), r.Header.Values("Impersonate-User"), groups), "\n")
}

func TestReadsForgetWhatWasWritten(t *testing.T) {
	asked := 0
	during := func() {}
	var client http.RoundTripper
	server := roundTripper(func(r *http.Request) (*http.Response, error) {
		asked++
		if r.Method == http.MethodGet {
			during()
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(strconv.Itoa(asked)))}, nil
	})
	do := func(method, path string, headers ...string) string {
		t.Helper()
		r, err := http.NewRequest(method, "https://api"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(headers); i += 2 {
			r.Header.Add(headers[i], headers[i+1])
		}
		response, err := client.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const queues, caches = "/apis/chorister.dev/v1alpha1/namespaces/a/choqueues", "/apis/chorister.dev/v1alpha1/chocaches"
	for name, tt := range map[string]struct {
		path string
		do   func()
		asks bool
	}{
		"nothing":                       {queues, func() {}, false},
		"a write of another kind":       {queues, func() { do("PUT", "/apis/chorister.dev/v1alpha1/namespaces/a/chocaches/x") }, false},
		"a write in it":                 {queues, func() { do("PUT", queues+"/x") }, true},
		"a write of a status":           {queues, func() { do("PATCH", queues+"/x/status") }, true},
		"a write in another namespace":  {caches, func() { do("DELETE", "/apis/chorister.dev/v1alpha1/namespaces/b/chocaches/x") }, true},
		"a pod, which a quota counts":   {"/api/v1/namespaces/a/resourcequotas", func() { do("POST", "/api/v1/namespaces/a/pods") }, true},
		"another schema":                {queues, func() { do("PUT", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/x") }, true},
		"a watch, which isn't a list":   {queues + "?watch=true", func() {}, true},
		"a schema, which changes alone": {"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/x", func() {}, true},
	} {
		client = (&reads{writes: map[string]int{}, answers: map[string]map[string]*reading{}}).wrap(server)
		before := do("GET", tt.path)
		tt.do()
		if asks := do("GET", tt.path) != before; asks != tt.asks {
			t.Errorf("after %s: asks again: %v, want %v", name, asks, tt.asks)
		}
	}

	client = (&reads{writes: map[string]int{}, answers: map[string]map[string]*reading{}}).wrap(server)
	during = func() { during = func() {}; do("PUT", queues+"/x") }
	if old := do("GET", queues); do("GET", queues) == old {
		t.Error("it kept an answer that was given while somebody wrote")
	}
	admin, user := []string{"Impersonate-User", "a", "Impersonate-Group", "system:masters"}, []string{"Impersonate-User", "b"}
	if got := do("GET", queues, admin...); got == do("GET", queues) || got != do("GET", queues, admin...) {
		t.Error("one got the answer for another")
	}
	if got := do("GET", queues, user...); got == do("GET", queues, user...) {
		t.Error("it kept what depends on the rights of a user")
	}
	do("PUT", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/x")
	if got := do("GET", queues); got == do("GET", queues) {
		t.Error("it kept an answer while the API server may still go by the old schema")
	}
}
