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

package edits

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
	"github.com/chorister-dev/chorister/internal/vouch/vouchtest"
)

// What earlier versions of chorister sealed stays good, see vouchtest.
func TestSealsFromBefore(t *testing.T) {
	t.Cleanup(func() { vouch.Use(nil) })
	vouchtest.Keeps(t, "edit", v1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{Annotation: "[{}]"}}},
		func(q *v1.ChoQueue) string {
			var e Edit
			if q.Name != "" {
				vouchtest.Fill(t, &e)
			}
			e.Seal = ""
			q.Annotations = map[string]string{Annotation: Encode(q, []Edit{e})}
			return OfNotes(q.Annotations[Annotation])[0].Seal
		},
		func(q *v1.ChoQueue) bool { return len(Of(q)) == 1 })
	vouchtest.Keeps(t, "component-deletion", v1.ChoSandbox{Status: v1.ChoSandboxStatus{Deletions: make([]v1.ComponentDeletion, 1)}},
		func(s *v1.ChoSandbox) string {
			SealDeletion(s, &s.Status.Deletions[0])
			return s.Status.Deletions[0].Seal
		},
		func(s *v1.ChoSandbox) bool { return DeletionSealed(s, s.Status.Deletions[0]) })
	vouchtest.Keeps(t, "production-deletion", v1.ChoApplication{Status: v1.ChoApplicationStatus{Deletions: make([]v1.ProductionDeletion, 1)}},
		func(app *v1.ChoApplication) string {
			SealProduction(app, &app.Status.Deletions[0])
			return app.Status.Deletions[0].Seal
		},
		func(app *v1.ChoApplication) bool { return len(InProduction(app)) == 1 })
}

func TestANoteIsForOneObject(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	t.Cleanup(func() { vouch.Use(nil) })
	now := time.Now()
	queue := func(change func(*v1.ChoQueue)) *v1.ChoQueue {
		q := &v1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-api-sandbox-dev", Name: "jobs"}}
		if change != nil {
			change(q)
		}
		return q
	}
	made := func(ago time.Duration) func(*v1.ChoQueue) {
		return func(q *v1.ChoQueue) { q.UID, q.CreationTimestamp = "one", metav1.NewTime(now.Add(-ago)) }
	}
	for name, tt := range map[string]struct {
		noted *v1.ChoQueue
		on    metav1.Object
		good  bool
	}{
		"made just now":             {queue(nil), queue(made(0)), true},
		"changed later":             {queue(made(time.Hour)), queue(made(time.Hour)), true},
		"one of that name later":    {queue(nil), queue(made(-time.Hour)), false},
		"one of that name before":   {queue(func(q *v1.ChoQueue) { q.UID = "before" }), queue(made(0)), false},
		"another name":              {queue(nil), queue(func(q *v1.ChoQueue) { q.Name = "more" }), false},
		"another namespace":         {queue(nil), queue(func(q *v1.ChoQueue) { q.Namespace = "bank-api-sandbox-dev" }), false},
		"another kind":              {queue(nil), &v1.ChoCache{ObjectMeta: queue(nil).ObjectMeta}, false},
		"a name from the server":    {queue(func(q *v1.ChoQueue) { q.Name, q.GenerateName = "", "jobs-" }), queue(func(q *v1.ChoQueue) { q.Name, q.GenerateName = "jobs-x7", "jobs-" }), true},
		"the name as the beginning": {queue(nil), queue(func(q *v1.ChoQueue) { q.Name, q.GenerateName = "more", "jobs" }), false},
	} {
		list, err := Add(nil, 0, Edit{User: "ada", What: Creation, At: now})
		if err != nil {
			t.Fatal(err)
		}
		text := Encode(tt.noted, list)
		tt.on.SetAnnotations(map[string]string{Annotation: text})
		refused, why := Refused(tt.on)
		if good := len(Of(tt.on)) == 1; good != tt.good || good == (len(refused) == 1) || good == (why != "") {
			t.Errorf("%s: good is %v, want %v; refused %v: %s", name, good, tt.good, refused, why)
		}
	}

	// Another note by the same person makes one of both, and that is a new one.
	q := queue(made(0))
	list, _ := Add(nil, 0, Edit{User: "ada", What: Spec, At: now})
	q.Annotations = map[string]string{Annotation: Encode(q, list)}
	if list, _ = Add(Of(q), 0, Edit{User: "ada", What: Spec, At: now}); len(list) != 1 || list[0].Seal != "" || Merge(Of(q))[0].Seal != "" {
		t.Errorf("a note keeps the seal of another one: %v", list)
	}
}
