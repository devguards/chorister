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
	"fmt"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Whoever may read the status of a component, but not its Deployment, tries what the password in that is until the hash in status.written fits.
func TestTheRecordOfADeploymentGivesNoPasswordAway(t *testing.T) {
	vouch.Use([]byte("made up for this test, 32 bytes long"))
	t.Cleanup(func() { vouch.Use([]byte("the key of the tests")) })
	deployment := func(password string, generation int64) *appsv1.Deployment {
		d := &appsv1.Deployment{ObjectMeta: named("web"), Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))}}
		d.UID, d.Generation = "one", generation
		container := corev1.Container{Name: "web", Image: "example.com/web:1"}
		if password != "" {
			container.Env = []corev1.EnvVar{{Name: "DATABASE_PASSWORD", Value: password}}
		}
		d.Spec.Template.Spec.Containers = []corev1.Container{container}
		return d
	}
	plain := func(d *appsv1.Deployment) string { // as an earlier version of chorister made it
		content, err := contentOf(d)
		if err != nil {
			t.Fatal(err)
		}
		unstructured.RemoveNestedField(content, "spec", "replicas")
		return shortHash(content)
	}
	keep := func(d *appsv1.Deployment) *choristerv1alpha1.WrittenObject {
		m := &maker{seen: map[string]bool{}}
		if err := m.keep(schema.GroupVersionKind{Kind: "Deployment"}, deployment("", 1), d, "hash"); err != nil {
			t.Fatal(err)
		}
		return m.record("Deployment", "web")
	}
	isAsLeft := func(record *choristerv1alpha1.WrittenObject, d *appsv1.Deployment, want bool, why string) {
		t.Helper()
		if left, err := (&maker{}).asLeft(record, d); err != nil || left != want {
			t.Errorf("%s: as chorister left it: %v, %v", why, left, err)
		}
	}

	secret := deployment("made-up", 1)
	record := keep(secret)
	if guess := plain(secret); strings.Contains(fmt.Sprint(*record), guess) {
		t.Errorf("the record %+v has the hash %s, which anybody can make", *record, guess)
	}
	isAsLeft(record, deployment("made-up", 2), true, "the same content")
	isAsLeft(record, deployment("another", 2), false, "another password")
	isAsLeft(record, deployment("", 2), false, "no password")
	if without := keep(deployment("", 1)); without.Content != plain(deployment("", 1))+".2" {
		t.Errorf("the record %+v needs the key, although all of the Deployment may be in the log", *without)
	}

	older := *record
	older.Content = plain(secret) + ".2"
	isAsLeft(&older, deployment("made-up", 2), true, "a record of an earlier version")
	isAsLeft(&older, deployment("another", 2), false, "a record of an earlier version, and another password")

	vouch.Use([]byte("and one more for this, 32 bytes long"))
	isAsLeft(record, deployment("made-up", 2), true, "another key, which accuses nobody")
	if now := keep(secret); now.Content == record.Content {
		t.Error("the record is still with the key from before")
	}
}
