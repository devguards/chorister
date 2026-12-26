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

package v1alpha1

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/quantities"
)

// NewServer returns the server for all webhooks. None of them gets a quantity that would keep it busy without an
// end, see the package quantities. scheme knows the kinds that they get.
func NewServer(options webhook.Options, scheme *runtime.Scheme) webhook.Server {
	return &server{Server: webhook.NewServer(options), scheme: scheme}
}

type server struct {
	webhook.Server
	scheme *runtime.Scheme
}

// Register implements webhook.Server.
func (s *server) Register(path string, hook http.Handler) {
	if admits, ok := hook.(*admission.Webhook); ok {
		admits.Handler = &requestChecker{next: admits.Handler, scheme: s.scheme}
	}
	s.Server.Register(path, hook)
}

// maxEntries is how many entries all lists in a spec may have together. The webhooks compare lists with each other,
// so a hundred thousand names in one of them would take minutes, long after the API server has given up.
const maxEntries = 5000

// entriesOf counts them, also those inside of others.
func entriesOf(raw []byte) int {
	var object struct{ Spec any }
	if len(raw) < 2*maxEntries || json.Unmarshal(raw, &object) != nil {
		return 0 // No room for that many, or the next one hears about it.
	}
	var count func(value any) int
	count = func(value any) (n int) {
		switch value := value.(type) {
		case map[string]any:
			for _, below := range value {
				n += count(below)
			}
		case []any:
			n = len(value)
			for _, below := range value {
				n += count(below)
			}
		}
		return n
	}
	return count(object.Spec)
}

type requestChecker struct {
	next   admission.Handler
	scheme *runtime.Scheme
}

// Handle implements admission.Handler. It refuses a value, or a number of entries, that comes with this request. One that is there already
// has to stay possible, or nobody could correct or delete the object, and chorister couldn't write its status:
// the webhook gets the nearest value that is fit for use. What others may write into kinds that aren't ours is up to Kubernetes.
func (c *requestChecker) Handle(ctx context.Context, req admission.Request) admission.Response {
	into, err := c.scheme.New(schema.GroupVersionKind{Group: req.Kind.Group, Version: req.Kind.Version, Kind: req.Kind.Kind})
	if err != nil {
		return c.next.Handle(ctx, req) // It has no Go type, so nothing reads it into one.
	}
	var before, after []quantities.Found
	req.OldObject.Raw, before = quantities.Tame(req.OldObject.Raw, into)
	req.Object.Raw, after = quantities.Tame(req.Object.Raw, into)
	if req.Kind.Group == choristerv1alpha1.GroupVersion.Group {
		for _, found := range after {
			if !slices.Contains(before, found) {
				return admission.Denied(found.Path + ": " + quantities.Error(found.Text).Error())
			}
		}
		if entries := entriesOf(req.Object.Raw); entries > maxEntries && entries > entriesOf(req.OldObject.Raw) {
			return admission.Denied(fmt.Sprintf("all lists in the spec have %d entries together, and chorister takes at most %d", entries, maxEntries))
		}
	}
	return c.next.Handle(ctx, req)
}
