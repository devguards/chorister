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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
)

func TestServe_RefusesNonLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:8080": true, "localhost:8080": true, "[::1]:8080": true,
		"0.0.0.0:8080": false, ":8080": false, "10.0.0.4:8080": false, "evil.example:80": false,
	} {
		if err := requireLoopback(addr); (err == nil) != ok {
			t.Errorf("requireLoopback(%q) = %v, want allowed=%v", addr, err, ok)
		}
	}
}

func TestServe_BlocksCrossOriginAndRebinding(t *testing.T) {
	handler := dashboardHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for name, tc := range map[string]struct {
		host, origin string
		want         int
	}{
		"same origin":   {"127.0.0.1:8080", "http://127.0.0.1:8080", http.StatusOK},
		"cross origin":  {"127.0.0.1:8080", "https://evil.example", http.StatusForbidden},
		"rebound host":  {"evil.example:8080", "http://evil.example:8080", http.StatusForbidden},
		"no origin CLI": {"localhost:8080", "", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodPost, "/promotions/x/approve", strings.NewReader(""))
		req.Host = tc.host
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: got %d, want %d", name, rec.Code, tc.want)
		}
	}
}

// The CLI client reads and writes built-in kinds as well as the CRDs.
func TestCLIScheme_KnowsBuiltInKinds(t *testing.T) {
	scheme, err := newCLIScheme()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apiutil.GVKForObject(&corev1.Namespace{}, scheme); err != nil {
		t.Error(err)
	}
	if _, err := apiutil.GVKForObject(&networkingv1.NetworkPolicy{}, scheme); err != nil {
		t.Error(err)
	}
}
