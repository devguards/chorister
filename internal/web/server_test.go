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

package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// "Not found" is only for what isn't there. Who may not look hears that, and what to do about it.
func TestWhyNothingIsShown(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, choristerv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	const approve, reject, app = "POST /promotions/shop-web-1/approve", "POST /promotions/shop-web-1/reject", "GET /apps/shop"
	const noRight = `ben has no active membership that lets them decide about request "shop-web-1" in namespace cho-system`
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "things"}, "x", errors.New("no access"))
	for name, test := range map[string]struct {
		err   error // of every question to the API server
		where string
		code  int
		says  string
	}{
		"approve, no right":      {forbidden, approve, http.StatusForbidden, noRight},
		"reject, no right":       {forbidden, reject, http.StatusForbidden, noRight},
		"application, no right":  {forbidden, app, http.StatusForbidden, "no access"},
		"approve, not there":     {nil, approve, http.StatusNotFound, "not found"},
		"reject, not there":      {nil, reject, http.StatusNotFound, "not found"},
		"application, not there": {nil, app, http.StatusNotFound, "not found"},
		"approve, no answer":     {errors.New("timeout"), approve, http.StatusInternalServerError, "timeout"},
		"application, no answer": {errors.New("timeout"), app, http.StatusInternalServerError, "timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme)
			if test.err != nil {
				c = c.WithInterceptorFuncs(interceptor.Funcs{
					Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
						return test.err
					},
					List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
						return test.err
					},
				})
			}
			method, path, _ := strings.Cut(test.where, " ")
			answer := httptest.NewRecorder()
			NewServer(c.Build(), "ben").ServeHTTP(answer, httptest.NewRequest(method, path, nil))
			text := answer.Body.String()
			if answer.Code != test.code || !strings.Contains(text, test.says) {
				t.Errorf("answers %d %q, want %d with %q", answer.Code, text, test.code, test.says)
			}
			if test.code != http.StatusNotFound && strings.Contains(text, "not found") || strings.Contains(text, "--namespace") {
				t.Errorf("says what isn't so, or what a page can't do: %s", text)
			}
		})
	}
}
