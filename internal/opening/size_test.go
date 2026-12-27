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

package opening

import (
	"testing"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening/openingtest"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The webhook lets an application grow only as long as CanKeep fits, and refuses what makes it bigger beyond that. So one
// that takes something back must never make it bigger, not by a byte, and what is kept then must fit too.
func TestCanKeepNeverGrowsWhenSomethingIsTakenBack(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for _, long := range openingtest.All() {
		for _, approved := range []bool{true, false} {
			before, after := long.App(20, false), long.App(20, true)
			for _, app := range []*choristerv1alpha1.ChoApplication{before, after} {
				for i := range app.Spec.Domains { // The longest name of all, and it stays when the domain goes.
					app.Spec.Domains[i].Sensitivity = longest
				}
			}
			before.Annotations = map[string]string{Annotation: Note(nil, before, "ann")}
			if approved {
				others := map[string]string{}
				in := &choristerv1alpha1.InForce{Generation: 1}
				for _, name := range Wanted(before).names() {
					others[name] = "11111111-2222-3333-4444-555555555555"
					in.Others = append(in.Others, choristerv1alpha1.OtherApplication{Name: name, UID: others[name]})
				}
				content := AllOf(before)
				content.approve(others)
				in.Spec = content.Text()
				if err := Seal(before, in); err != nil {
					t.Fatal(err)
				}
				before.Status.InForce, after.Status.InForce = in, in
			}
			room := CanKeep(before)
			after.Generation = 2
			after.Annotations = map[string]string{Annotation: Note(before, after, "bob")}
			noted, good := trailOf(after, true)
			if !good {
				t.Fatalf("%s: no good note", long.Name)
			}
			if kept := len(noted.Kept.Text()); kept > room {
				t.Errorf("%s, approved %t: %d bytes are kept, and there was to be room for %d", long.Name, approved, kept, room)
			}
			if now := CanKeep(after); now > room {
				t.Errorf("%s, approved %t: takes %d bytes after something was taken back, and %d before", long.Name, approved, now, room)
			}
			if size := People(after); size < len(`"authors":["ann","bob"]`) || size > 400 {
				t.Errorf("%s: %d bytes about people", long.Name, size)
			}
			if NotedGeneration(after.Annotations[Annotation]) != 2 {
				t.Errorf("%s: a note about another generation", long.Name)
			}
		}
	}
}
