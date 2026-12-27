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
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestAdd_FullListStillTakesWhatCannotWait(t *testing.T) {
	var full []Edit
	for i := range maxNotes {
		var err error
		if full, err = Add(full, 0, Edit{User: fmt.Sprintf("user-%d", i), What: Spec}); err != nil {
			t.Fatalf("note %d: %v", i, err)
		}
	}
	for what, want := range map[string]error{
		Spec:             ErrTooMany,
		Restored + "pay": ErrTooMany,
		Isolated + "pay": nil,
		Deletion:         nil,
	} {
		if _, err := Add(full, 0, Edit{User: "somebody-else", What: what}); !errors.Is(err, want) {
			t.Errorf("%q with a full list: got %v, want %v", what, err, want)
		}
	}
	// Whoever closes something comes in too, and a hundred domains that somebody took out at once keep nobody else waiting.
	if list, err := Add(full, 0, Edit{User: "somebody-else", What: Spec, Closes: true}); err != nil || Last(list) != maxNotes+1 {
		t.Errorf("one who closes a way with a full list: %v", err)
	}
	var gone []Edit
	for i := range 2 * maxNotes {
		var err error
		if gone, err = Add(gone, 0, Edit{User: "admin", What: fmt.Sprintf("%spay-%d", RemovedDomain, i), Webhooks: []string{"mesh", "sizes"}}); err != nil {
			t.Fatalf("domain %d: %v", i, err)
		}
	}
	if first, last := gone[0].Webhooks, gone[len(gone)-1].Webhooks; !slices.Equal(first, []string{"mesh", "sizes"}) || !slices.Equal(last, []string{"mesh", "and 1 more"}) {
		t.Errorf("webhooks of many domains: got %v and %v", first, last)
	}
	if _, err := Add(gone, 0, Edit{User: "somebody-else", What: Spec}); err != nil {
		t.Errorf("after many domains are gone: %v", err)
	}
	// The names of the webhooks stay when two edits become one note.
	both, err := Add([]Edit{{Seq: 1, User: "a", What: Spec, Count: 1, Webhooks: []string{"mesh"}}}, 0, Edit{User: "a", What: Spec, Webhooks: []string{"sizes", "mesh"}})
	if err != nil || len(both) != 1 || !slices.Equal(both[0].Webhooks, []string{"mesh", "sizes"}) || !slices.Equal(Merge(append(both, Edit{User: "a", What: Spec}))[0].Webhooks, both[0].Webhooks) {
		t.Errorf("webhooks of both edits: got %v, %v", both, err)
	}
	// Somebody who is on the list already goes on.
	if _, err := Add(full, 0, Edit{User: "user-7", What: Spec}); err != nil {
		t.Errorf("another change by the same person: %v", err)
	}
}

// Kubernetes takes 256 KiB of annotations. When the notes are long, one that can't wait says less, but always who.
func TestAdd_ClosingTakesLittleRoomWhenThereIsLittle(t *testing.T) {
	long := func(i int) Edit {
		e := Edit{User: fmt.Sprintf("person-%d", i), What: Spec, Closes: true}
		for n := range maxClosed {
			e.Closed = append(e.Closed, fmt.Sprintf("%d %s", n, strings.Repeat("way ", maxClosedLen/4-1)))
		}
		return e
	}
	var list []Edit
	for i := range 50 {
		var err error
		if list, err = Add(list, 0, long(i)); err != nil {
			t.Fatal(err)
		}
	}
	if whole := len(list[0].Closed); whole != maxClosed {
		t.Errorf("the first has %d of %d", whole, maxClosed)
	}
	if last := list[49]; last.User != "person-49" || len(last.Closed) != 2 || last.Closed[1] != "and 9 more" {
		t.Errorf("the last one: %+v", last)
	}
	if size := Size(list); size > maxWhole+50*700 {
		t.Errorf("they take %d bytes", size)
	}
	if len(long(0).Closed) != maxClosed {
		t.Error("what somebody else has was changed")
	}
}

// An edit of many fields says how many and in which part of the object, and an image isn't pushed out of the note by variables.
func TestAdd_ManyFieldsAreCounted(t *testing.T) {
	var fields []string
	for i := range 30 {
		fields = append(fields, fmt.Sprintf("env[V%02d].value", i))
	}
	fields = append(fields, "command (order)", "image", "resources.limits.cpu", "volumes[a].name")
	list, err := Add(nil, 0, Edit{User: "ann", What: Spec, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	got := list[0].Fields
	if want := []string{"command (order)", "image", "resources.limits.cpu", "env[V00].value"}; !slices.Equal(got[:4], want) {
		t.Errorf("want the fields of the object first, got %v", got)
	}
	if n := len(got); n != maxFields+2 || !slices.Equal(got[n-2:], []string{"13 more in env", "1 more in volumes"}) {
		t.Errorf("want to know how many more there are and where, got %v", got[maxFields:])
	}

	// The next edits can be of the same fields or of others: nobody knows.
	if list, err = Add(list, 0, Edit{User: "ann", What: Spec, Fields: []string{"env[V29].value", "env[V28].value", "replicas"}}); err != nil {
		t.Fatal(err)
	}
	got = list[0].Fields
	if !slices.Contains(got, "replicas") || !slices.Contains(got, "at least 13 more in env") || !slices.Contains(got, "at least 1 more in volumes") {
		t.Errorf("got %v", got)
	}
	merged := Merge([]Edit{{User: "ann", What: Spec, Fields: []string{"image", moreFields}}, {User: "ann", What: Spec, Fields: got}})[0].Fields
	if len(merged) > maxFields+3 || !slices.Contains(merged, "and at least 1 more") || !slices.Contains(merged, "at least 13 more in env") {
		t.Errorf("a note of an older version doesn't say how many, got %v", merged)
	}
	if fields := (Edit{Fields: got}).brief().Fields; fields[0] != "command (order)" || !slices.Contains(fields, "and 19 more") && !slices.Contains(fields, "and at least 19 more") {
		t.Errorf("got %v", fields)
	}
}
