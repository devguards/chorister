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

package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/client-go/rest"
)

// Everybody reads all applications at once. One with a quota that Go works on without an end must not stop the
// command line and the page, which both take their configuration from here.
func TestLoadConfigReadsEndlessQuantities(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"apiVersion":"chorister.dev/v1alpha1","kind":"ChoApplication",`+
			`"spec":{"policy":{"quotas":{"defaultPerDomain":{"cpu":"1e2147483648"}}}}}`)
	}))
	defer server.Close()
	t.Setenv("KUBECONFIG", t.TempDir()+"/none")
	cmd := &cobra.Command{}
	cmd.Flags().String("server", server.URL, "")
	config, err := loadConfig(cmd)
	if err != nil {
		t.Fatal(err)
	}
	client, err := rest.HTTPClientFor(config)
	if err != nil {
		t.Fatal(err)
	}
	client.Timeout = 5 * time.Second
	resp, err := client.Get(server.URL + "/apis/chorister.dev/v1alpha1/namespaces/a/choapplications/a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(body), `"cpu":"9P"`) {
		t.Errorf("got %s, %v", body, err)
	}
}
