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
	"maps"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The API server applies the patch as a whole or not at all: one that takes out what isn't there, or that
// adds the map of annotations twice, loses a note, or keeps anybody from saving anything.
func TestPatchAnnotations(t *testing.T) {
	for name, test := range map[string]struct {
		have, want map[string]string
		// after is what the object has then.
		after map[string]string
	}{
		"first notes":            {nil, map[string]string{"x/a": "1", "x/b": "2"}, map[string]string{"x/a": "1", "x/b": "2"}},
		"notes beside others":    {map[string]string{"o": "0"}, map[string]string{"x/a": "1", "x/b": "2"}, map[string]string{"o": "0", "x/a": "1", "x/b": "2"}},
		"sent by somebody":       {map[string]string{"x/a": "mine"}, map[string]string{"x/a": "1"}, map[string]string{"x/a": "1"}},
		"sent, but there's none": {map[string]string{"x/a": "mine", "o": "0"}, map[string]string{"x/a": ""}, map[string]string{"o": "0"}},
		"sent empty":             {map[string]string{"x/a": "", "o": "0"}, map[string]string{"x/a": ""}, map[string]string{"o": "0"}},
		"none, and nothing sent": {map[string]string{"o": "0"}, map[string]string{"x/a": ""}, map[string]string{"o": "0"}},
		"nothing at all":         {nil, map[string]string{"x/a": ""}, nil},
		"one of two":             {nil, map[string]string{"x/a": "", "x/b": "2"}, map[string]string{"x/b": "2"}},
		"as it was":              {map[string]string{"x/a": "1"}, map[string]string{"x/a": "1"}, map[string]string{"x/a": "1"}},
	} {
		t.Run(name, func(t *testing.T) {
			response := patchAnnotations(&metav1.ObjectMeta{Annotations: test.have}, test.want)
			if !response.Allowed {
				t.Fatalf("refused: %v", response.Result)
			}
			// The fake client applies a patch with the same code as the API server.
			object := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "x", Annotations: test.have}}
			c := fake.NewClientBuilder().WithObjects(object).Build()
			text, err := json.Marshal(response.Patches)
			if err != nil {
				t.Fatal(err)
			}
			if len(response.Patches) > 0 {
				if err := c.Patch(context.Background(), object, client.RawPatch(types.JSONPatchType, text)); err != nil {
					t.Fatalf("the API server can't apply %s: %v", text, err)
				}
			}
			after := &corev1.ConfigMap{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(object), after); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(after.Annotations, test.after) {
				t.Errorf("annotations %v, want %v (patch %s)", after.Annotations, test.after, text)
			}
		})
	}
}

// Somebody saves an application without changing it, with an old note in it. That one was good once and
// says that more is in force, so the one that is there has to stay.
func TestNoteSentWithoutAChange(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	raw := func(note string) runtime.RawExtension {
		data, err := json.Marshal(&choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Annotations: map[string]string{opening.Annotation: note}}})
		if err != nil {
			t.Fatal(err)
		}
		return runtime.RawExtension{Raw: data}
	}
	var req admission.Request
	req.OldObject, req.Object = raw("the last one"), raw("an old one")
	if note, err := sinceApproval(req, false, 2, "ann"); err != nil || note != "the last one" {
		t.Errorf("the note is %q, %v", note, err)
	}
}
