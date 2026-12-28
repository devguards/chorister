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

// Whoever may read the application, but not what somebody made for StackGres in production, tries the same with status.rules.
func TestTheStateOfWhatOthersMadeGivesNoPasswordAway(t *testing.T) {
	vouch.Use([]byte("made up for this test, 32 bytes long"))
	t.Cleanup(func() { vouch.Use([]byte("the key of the tests")) })
	cluster := func(password string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"instances": int64(1)}}}
		o.SetGroupVersionKind(sgClusterGVK)
		o.SetUID("one")
		if password != "" {
			env := []any{map[string]any{"name": "DATABASE_PASSWORD", "value": password}}
			o.Object["spec"].(map[string]any)["pods"] = map[string]any{"customContainers": []any{map[string]any{"name": "x", "env": env}}}
		}
		return o
	}
	limit := func(password string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"metrics": []any{map[string]any{"external": map[string]any{"password": password}}}}}}
		o.SetGroupVersionKind(hpaKind)
		o.SetUID("one")
		return o
	}
	for name, c := range map[string]struct {
		of   func(password string) *unstructured.Unstructured
		part int    // of the state, which has the spec in it
		old  string // that part as an earlier version of chorister made it
	}{
		"an SGCluster":  {cluster, 1, shortHash(cluster("").GetUID(), cluster("made-up").Object["spec"])},
		"an autoscaler": {limit, 2, shortHash(limit("").GetLabels(), limit("").GetOwnerReferences(), limit("").Object["subjects"], limit("made-up").Object["spec"])},
	} {
		t.Run(name, func(t *testing.T) {
			state := ruleState(c.of("made-up"))
			if strings.Contains(state, c.old) {
				t.Errorf("the state %s has the hash %s, which anybody can make", state, c.old)
			}
			parts := strings.Split(state, ".")
			parts[c.part] = c.old
			older := strings.Join(parts, ".")
			for _, recorded := range []string{state, older} {
				if !sameState(recorded, state) || sameState(recorded, ruleState(c.of("another"))) {
					t.Errorf("with %s on record, the same has to be the same, and another password a change", recorded)
				}
			}
			vouch.Use([]byte("and one more for this, 32 bytes long"))
			defer vouch.Use([]byte("made up for this test, 32 bytes long"))
			if now := ruleState(c.of("made-up")); now == state || !sameState(state, now) {
				t.Errorf("another key accuses nobody: %s, and before %s", now, state)
			}
		})
	}
	if state := ruleState(cluster("")); !strings.Contains(state, "."+shortHash(cluster("").GetUID(), cluster("").Object["spec"])+".") {
		t.Errorf("the state %s needs the key, although all of the SGCluster may be in the log", state)
	}
}

// Nobody can tell after that whether somebody changed what others made. The log says so once, and what changes later is found.
func TestAnotherKeyLeavesADoubtAboutWhatOthersMade(t *testing.T) {
	vouch.Use([]byte("made up for this test, 32 bytes long"))
	t.Cleanup(func() { vouch.Use([]byte("the key of the tests")) })
	cluster := func(password string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"env": []any{map[string]any{"name": "DATABASE_PASSWORD", "value": password}}}}}
		o.SetGroupVersionKind(sgClusterGVK)
		o.SetNamespace("shop")
		o.SetName("theirs")
		o.SetUID("one")
		return o
	}
	plain := cluster("")
	plain.Object["spec"] = map[string]any{"instances": int64(1)}
	plain.SetName("plain")
	k := &ruleKeeper{obj: &choristerv1alpha1.ChoApplication{}}
	rules := &choristerv1alpha1.NetworkRules{}
	look := func(password string) (doubts, changed int) {
		t.Helper()
		found := map[string]*unstructured.Unstructured{}
		for _, o := range []*unstructured.Unstructured{cluster(password), plain} {
			found[ruleKey(o)] = o
		}
		for _, event := range k.foreignEvents(rules, found, nil) {
			if event.Details[doubtDetail] != "" {
				doubts++
			}
			if event.Details["changed"] != "" {
				changed++
			}
		}
		return doubts, changed
	}
	expect := func(password string, doubts, changed int, when string) {
		t.Helper()
		if d, c := look(password); d != doubts || c != changed {
			t.Errorf("%s: %d doubts and %d changes, want %d and %d", when, d, c, doubts, changed)
		}
	}
	expect("made-up", 0, 0, "at first")
	expect("made-up", 0, 0, "again")
	vouch.Use([]byte("and one more for this, 32 bytes long"))
	expect("another", 1, 0, "with another key")
	expect("another", 0, 0, "and again")
	expect("a third", 0, 1, "changed since")
}

// An earlier version of chorister put hashes without a key on record. The same says the same with one, whichever of the two has it.
func TestAHashWithoutTheKeyIsTheSameAsOneWithIt(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	keyed := func(hash string) string { return strings.ReplaceAll(withKey(hash), ".", contentKey) }
	one, another := shortHash("made-up"), shortHash("another")
	for _, noted := range []string{one, keyed(one)} {
		for _, now := range []string{one, keyed(one)} {
			if !isSameHash(noted, now) {
				t.Errorf("%s isn't the same as %s", noted, now)
			}
		}
		for _, now := range []string{another, keyed(another)} {
			if isSameHash(noted, now) {
				t.Errorf("%s is the same as %s", noted, now)
			}
		}
	}
}
