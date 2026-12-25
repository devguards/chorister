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

// Package edits keeps, on an object itself, who changed it. The webhook writes the
// notes at admission, where the API server says who is asking, and the controller
// turns them into audit events.
package edits

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Annotation holds the notes as JSON. The webhook lets nobody else write it.
const Annotation = "chorister.dev/edits"

// What was changed. Isolated and RemovedDomain are followed by the name of a domain, and
// WithoutBackup by that of a database that may be deleted without a last backup.
const (
	Spec          = "spec"
	Deletion      = "deletion"
	Isolated      = "isolated:"
	Restored      = "restored:"
	RemovedDomain = "removed-domain:"
	WithoutBackup = "without-backup:"
)

// Controller is the name for what the controller does by itself.
const Controller = "system:chorister-controller"

// maxNotes limits the notes that no audit event tells of yet. One is one person
// and one kind of change, so this only matters when the controller can't write
// events for long.
const maxNotes = 100

// ErrTooMany refuses a change, because dropping a name isn't an option.
var ErrTooMany = errors.New("too many changes by different people are not in the audit log yet, " +
	"see condition AuditReady of the object: try again when the log can be written")

// Edit is a note about one or more changes of the same kind by the same person.
type Edit struct {
	// Seq grows with every change. status.audited.edits says up to which one the
	// changes are on record.
	Seq  int64  `json:"seq"`
	User string `json:"user"`
	What string `json:"what"`
	// At and Generation are those of the last of the changes.
	At         time.Time `json:"at"`
	Generation int64     `json:"generation,omitempty"`
	Count      int       `json:"count"`
}

// Of returns the notes on obj, oldest first.
func Of(obj metav1.Object) []Edit {
	var list []Edit
	// Only the webhook writes this. If it can't be read after all, the controller
	// says that it doesn't know who it was.
	_ = json.Unmarshal([]byte(obj.GetAnnotations()[Annotation]), &list)
	return list
}

// Encode returns the notes as the value of the annotation.
func Encode(list []Edit) string {
	data, _ := json.Marshal(list) // plain values can't fail
	return string(data)
}

// Last returns the sequence number of the last note, or 0.
func Last(list []Edit) int64 {
	if len(list) == 0 {
		return 0
	}
	return list[len(list)-1].Seq
}

// Add notes another change. recorded is status.audited.edits.
func Add(list []Edit, recorded int64, edit Edit) ([]Edit, error) {
	edit.Seq = max(Last(list), recorded) + 1
	edit.At = edit.At.UTC().Truncate(time.Second)
	edit.Count = 1
	list = slices.Clone(list)
	if i := slices.IndexFunc(list, func(e Edit) bool {
		return e.Seq > recorded && e.User == edit.User && e.What == edit.What
	}); i >= 0 {
		edit.Count += list[i].Count
		list = slices.Delete(list, i, i+1)
	}
	// A deletion always gets through: it is the last thing that can happen here.
	// Isolating a domain does too: an emergency can't wait for the log.
	if len(list) >= maxNotes && edit.What != Deletion && !strings.HasPrefix(edit.What, Isolated) {
		return nil, ErrTooMany
	}
	return append(list, edit), nil
}
