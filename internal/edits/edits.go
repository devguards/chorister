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
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Annotation holds the notes as JSON. The webhook lets nobody else write it.
const Annotation = "chorister.dev/edits"

// What was changed. Isolated and RemovedDomain are followed by the name of a domain, and
// WithoutBackup and NewPassword by that of a database: one that may be deleted without a last
// backup, and one that gets a new password.
const (
	Spec          = "spec"
	Creation      = "creation" // of a component in a sandbox
	Deletion      = "deletion"
	Isolated      = "isolated:"
	Restored      = "restored:"
	RemovedDomain = "removed-domain:"
	WithoutBackup = "without-backup:"
	NewPassword   = "new-password:"
)

// Controller is the name for what the controller does by itself.
const Controller = "system:chorister-controller"

// OwnAccount is in the detail "account" of an event about something that has Controller as its
// author and that chorister never does by itself: somebody used the token of its pod.
const OwnAccount = "chorister never does this by itself: somebody used its account"

// WebhooksDetail is the detail of an event that has the Webhooks of a note.
const WebhooksDetail = "mutatingWebhooks"

// maxNotes limits the notes that no audit event tells of yet. One is one person
// and one kind of change, so this only matters when the controller can't write
// events for long.
const maxNotes = 100

// maxFields and maxFieldLen limit the names of fields and webhooks in a note: all annotations of an
// object have to fit into 256 KiB. After them comes moreFields.
const (
	maxFields   = 20
	maxFieldLen = 100
	moreFields  = "and more"
)

// maxClosed and maxClosedLen are the same for what the changes took back.
const (
	maxClosed    = 10
	maxClosedLen = 300
)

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
	// At and Generation are those of the last of the changes, First is the time of the first.
	At         time.Time `json:"at"`
	First      time.Time `json:"first"`
	Generation int64     `json:"generation,omitempty"`
	Count      int       `json:"count"`
	// Fields are the names of what the changes of a component in a sandbox touched.
	Fields []string `json:"fields,omitempty"`
	// Closed is what the changes took back, each with its time before it, see Closing: a way that was open, or a right
	// that somebody had. If somebody declares it again before chorister looks, nothing else tells of it.
	Closed []string `json:"closed,omitempty"`
	// Webhooks are the mutating webhooks of others that the API server asks about such an object, and
	// the MutatingAdmissionPolicies that it applies.
	// They can have made something else of what the person sent. Nothing tells chorister whether
	// they did: some are asked before it, and it doesn't know what the object was before them.
	Webhooks []string `json:"webhooks,omitempty"`
	// UIDs are of the ChoDatabase that WithoutBackup is about, of its SGCluster and of its volume claims.
	// Another database that gets its name later isn't given up.
	UIDs []string `json:"uids,omitempty"`
}

// Closing returns what to put into Closed when somebody takes this back at a time.
func Closing(at time.Time, what string) string {
	return at.UTC().Format(time.RFC3339) + " " + strings.ReplaceAll(what, "; ", ", ")
}

// Access is what a membership gives, as Closing and the evidence say it.
func Access(identity, role, application, domain string) string {
	return fmt.Sprintf("%s as %s in domain %s/%s", identity, role, application, domain)
}

// Ownership is the same for the owner of a sandbox.
func Ownership(owner, sandbox, application, domain string) string {
	return fmt.Sprintf("%s as owner of sandbox %s in domain %s/%s", owner, sandbox, application, domain)
}

// maxSingly is how many notes about a component there can be before those of one person
// become one.
const maxSingly = 20

// Of returns the notes on obj, oldest first.
func Of(obj metav1.Object) []Edit { return OfNotes(obj.GetAnnotations()[Annotation]) }

// OfNotes reads the value of the annotation.
func OfNotes(notes string) []Edit {
	var list []Edit
	// Only the webhook writes this. If it can't be read after all, the controller
	// says that it doesn't know who it was.
	_ = json.Unmarshal([]byte(notes), &list)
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
	edit.First, edit.Count = edit.At, 1
	list = slices.Clone(list)
	if i := slices.IndexFunc(list, func(e Edit) bool {
		return e.Seq > recorded && e.User == edit.User && e.What == edit.What
	}); i >= 0 {
		edit.First = list[i].First
		edit.Count += list[i].Count
		edit.Fields = append(slices.Clone(list[i].Fields), edit.Fields...)
		edit.Webhooks = append(slices.Clone(list[i].Webhooks), edit.Webhooks...)
		edit.Closed = append(slices.Clone(list[i].Closed), edit.Closed...)
		list = slices.Delete(list, i, i+1)
	}
	edit.Fields, edit.Webhooks = shortNames(edit.Fields), shortNames(edit.Webhooks)
	edit.Closed = short(edit.Closed, maxClosed, maxClosedLen)
	// A deletion always gets through: it is the last thing that can happen here.
	// Isolating a domain does too: an emergency can't wait for the log.
	if len(list) >= maxNotes && edit.What != Deletion && !strings.HasPrefix(edit.What, Isolated) {
		return nil, ErrTooMany
	}
	return append(list, edit), nil
}

// AddSingly notes another change with a note of its own, as long as there are not too many. So
// it does no harm if recorded is out of date, and an event tells only of changes since the last one.
func AddSingly(list []Edit, recorded int64, edit Edit) ([]Edit, error) {
	if len(list) >= maxSingly {
		return Add(list, recorded, edit)
	}
	added, err := Add(nil, max(Last(list), recorded), edit)
	return append(slices.Clone(list), added...), err
}

// Merge makes one note of those about the same kind of change by the same person, in the
// place of the last of them.
func Merge(list []Edit) []Edit {
	var merged []Edit
	for _, e := range list {
		if i := slices.IndexFunc(merged, func(m Edit) bool { return m.User == e.User && m.What == e.What }); i >= 0 {
			e.First = merged[i].First
			e.Count += merged[i].Count
			e.Fields = shortNames(append(slices.Clone(merged[i].Fields), e.Fields...))
			e.Webhooks = shortNames(append(slices.Clone(merged[i].Webhooks), e.Webhooks...))
			e.Closed = short(append(slices.Clone(merged[i].Closed), e.Closed...), maxClosed, maxClosedLen)
			merged = slices.Delete(merged, i, i+1)
		}
		merged = append(merged, e)
	}
	return merged
}

// shortNames returns the names once each, as many and as long as a note has room for.
func shortNames(names []string) []string { return short(names, maxFields, maxFieldLen) }

func short(names []string, most, length int) []string {
	var short []string
	more := false
	for _, name := range names {
		if runes := []rune(name); len(runes) > length {
			name = string(runes[:length]) + "..."
		}
		switch {
		case name == moreFields, len(short) == most && !slices.Contains(short, name):
			more = true
		case !slices.Contains(short, name):
			short = append(short, name)
		}
	}
	if more {
		short = append(short, moreFields)
	}
	return short
}
