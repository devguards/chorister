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
