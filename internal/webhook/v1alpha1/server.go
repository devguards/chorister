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
	"strings"

	"gomodules.xyz/jsonpatch/v2"
	admissionv1 "k8s.io/api/admission/v1"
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
		admits.Handler = &requestChecker{next: admits.Handler, scheme: s.scheme, mutates: strings.HasPrefix(path, "/mutate-")}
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

// identified returns an update with what the API server puts into its metadata if it came without that, as
// "kubectl replace" sends it from a manifest. The API server does so after admission, and the webhooks seal for a UID, and
// look at the times. An update with the UID of another object stays as it is: the API server refuses it as a conflict.
// generateName is as it was at the creation, see keepGenerateName.
func identified(before, after []byte) []byte {
	var object, metadata map[string]json.RawMessage
	var old struct{ Metadata map[string]json.RawMessage }
	if json.Unmarshal(before, &old) != nil || json.Unmarshal(after, &object) != nil || json.Unmarshal(object["metadata"], &metadata) != nil || metadata == nil {
		return after // The next one hears about it.
	}
	empty := func(value json.RawMessage) bool {
		return slices.Contains([]string{"", "null", `""`, "0"}, string(value))
	}
	if uid := metadata["uid"]; !empty(uid) && string(uid) != string(old.Metadata["uid"]) {
		return after
	}
	changed := false
	for _, field := range []string{"uid", "creationTimestamp", "deletionTimestamp", "deletionGracePeriodSeconds", "generation"} {
		if value, ok := old.Metadata[field]; ok && empty(metadata[field]) && !empty(value) {
			metadata[field], changed = value, true
		}
	}
	if name := old.Metadata["generateName"]; !empty(name) && string(name) != string(metadata["generateName"]) {
		metadata["generateName"], changed = name, true
	} else if empty(name) && !empty(metadata["generateName"]) {
		delete(metadata, "generateName")
		changed = true
	}
	if !changed {
		return after
	}
	object["metadata"], _ = json.Marshal(metadata) // it came from JSON
	data, _ := json.Marshal(object)
	return data
}

// keepGenerateName adds to the answer to an update that generateName stays as it was. It means nothing after the
// creation, and a manifest for "kubectl replace" often lacks it, but the API server would take that from the update.
// The seals of all notes on the object are for this generateName, so nobody would know its authors any more: also not
// if somebody gives one to an object that was made without it.
func keepGenerateName(sent, checked []byte, answer admission.Response) admission.Response {
	name := func(raw []byte) string {
		var object struct{ Metadata struct{ GenerateName string } }
		_ = json.Unmarshal(raw, &object) // The webhook read it already.
		return object.Metadata.GenerateName
	}
	switch kept := name(checked); {
	case !answer.Allowed || kept == name(sent):
	case kept == "":
		answer.Patches = append(answer.Patches, jsonpatch.NewOperation("remove", "/metadata/generateName", nil))
	default:
		answer.Patches = append(answer.Patches, jsonpatch.NewOperation("add", "/metadata/generateName", kept))
	}
	return answer
}

type requestChecker struct {
	next   admission.Handler
	scheme *runtime.Scheme
	// mutates is false for a webhook that may only say yes or no: the API server refuses its patches.
	mutates bool
}

// Handle implements admission.Handler. It refuses a value, or a number of entries, that comes with this request. One that is there already
// has to stay possible, or nobody could correct or delete the object, and chorister couldn't write its status:
// the webhook gets the nearest value that is fit for use. What others may write into kinds that aren't ours is up to Kubernetes.
func (c *requestChecker) Handle(ctx context.Context, req admission.Request) admission.Response {
	into, err := c.scheme.New(schema.GroupVersionKind{Group: req.Kind.Group, Version: req.Kind.Version, Kind: req.Kind.Kind})
	if err != nil {
		return c.next.Handle(ctx, req) // It has no Go type, so nothing reads it into one.
	}
	sent := req.Object.Raw
	var before, after []quantities.Found
	req.OldObject.Raw, before = quantities.Tame(req.OldObject.Raw, into)
	req.Object.Raw, after = quantities.Tame(req.Object.Raw, into)
	if req.Kind.Group == choristerv1alpha1.GroupVersion.Group {
		if req.Operation == admissionv1.Update {
			req.Object.Raw = identified(req.OldObject.Raw, req.Object.Raw)
		}
		for _, found := range after {
			if !slices.Contains(before, found) {
				return admission.Denied(found.Path + ": " + quantities.Error(found.Text).Error())
			}
		}
		if entries := entriesOf(req.Object.Raw); entries > maxEntries && entries > entriesOf(req.OldObject.Raw) {
			return admission.Denied(fmt.Sprintf("all lists in the spec have %d entries together, and chorister takes at most %d", entries, maxEntries))
		}
	}
	answer := c.next.Handle(ctx, req)
	if c.mutates {
		return keepGenerateName(sent, req.Object.Raw, answer)
	}
	return answer
}
