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
	"encoding/json"
	"reflect"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AuditedState is what the audit log says about an object, or is about to. The
// controller compares it with the object to write one event per change, also
// after a restart.
type AuditedState struct {
	// revision counts the recorded changes. It keeps the IDs of two events apart
	// when the same change happens twice, such as isolating a domain again.
	Revision int64 `json:"revision"`

	// generation is the metadata.generation the last event was written for.
	// +optional
	Generation int64 `json:"generation,omitempty"`

	// edits is up to which note of the webhook in the annotation chorister.dev/edits
	// the changes are on record, so that every editor is named once.
	// +optional
	Edits int64 `json:"edits,omitempty"`

	// facts are the recorded values that later events are compared with.
	// +listType=atomic
	// +optional
	Facts []string `json:"facts,omitempty"`

	// specParts are the hashes of the parts of the recorded spec, by name such as
	// policy or domains[payments], each with those of its fields after it, and of all of it
	// as "whole spec". They tell which parts a later edit changed, and whether something
	// changed without one. An object that is being deleted and has no room for them goes without.
	// +optional
	SpecParts map[string]string `json:"specParts,omitempty"`

	// specKind is a hash of the kind that specParts were made with. With another version of
	// the kind, the same object can read differently although nobody changed it.
	// +optional
	SpecKind string `json:"specKind,omitempty"`

	// unedited are the parts of the spec that changed although nobody edited the object,
	// with the hash of what they are now. specParts keeps what somebody made of them last.
	// +optional
	Unedited map[string]string `json:"unedited,omitempty"`

	// written are parts of the spec as somebody wrote them last, as JSON. Only the ChoCluster
	// has them, with what paths, logs and backups go by.
	// +optional
	Written map[string]string `json:"written,omitempty"`

	// repeated is what others did to the rules, webhooks and kinds of chorister, or to the RoleBindings of a
	// membership, more than once in the last ten minutes. Only the ChoCluster and memberships have it.
	// +optional
	Repeated map[string]RepeatedChange `json:"repeated,omitempty"`

	// objects are the namespaces, quotas, roles and Secrets that chorister wrote for this object, by
	// kind, namespace and name. Each has a hash of what was declared (of a Secret only of the names of its
	// entries), and one of what the API server noted about who wrote it last. Another note
	// is a write by somebody else. "writing" after it says that chorister was about to write, "removing"
	// that it was about to delete.
	// +optional
	Objects map[string]string `json:"objects,omitempty"`

	// pending are events, as JSON, that the log may not have yet. They are saved
	// here before they are written, so that a change can't get lost even if it is
	// undone before the log has taken it.
	// +listType=atomic
	// +optional
	Pending []string `json:"pending,omitempty"`

	// pendingSeals show, one for each of pending, that chorister itself wrote the event.
	// One without a seal doesn't get into the log.
	// +listType=atomic
	// +optional
	PendingSeals []string `json:"pendingSeals,omitempty"`
}

// Reasons of the condition Ready of an object that waits for the audit log.
const (
	// ReasonAuditWriteFailed says that the latest change of the object can't be recorded.
	ReasonAuditWriteFailed = "AuditWriteFailed"
	// ReasonWaitingForAuditLog says that something waits until the audit log has the change
	// that it comes from.
	ReasonWaitingForAuditLog = "WaitingForAuditLog"
	// ReasonChangedWithoutEdit says that the content of the object changed although nobody
	// edited it, so nothing opens or starts because of it.
	ReasonChangedWithoutEdit = "ChangedWithoutEdit"
)

// Covers tells whether the audit log has every change of an object up to generation.
func (a *AuditedState) Covers(generation int64) bool {
	return a != nil && a.Generation == generation && len(a.Pending) == 0
}

// writtenParts returns where the parts are that status.audited.written has.
func (s *ChoClusterSpec) writtenParts() map[string]any {
	return map[string]any{"dns": &s.DNS, "observability": &s.Observability, "databaseBackups": &s.DatabaseBackups,
		"withoutAuditLog": &s.WithoutAuditLog}
}

// WrittenParts returns the parts of the spec that chorister keeps as they are now, as JSON.
func (c *ChoCluster) WrittenParts() map[string]string {
	parts := map[string]string{}
	for name, part := range c.Spec.writtenParts() {
		text, _ := json.Marshal(part) // plain values can't fail
		parts[name] = string(text)
	}
	return parts
}

// Written returns the spec to go by. The API server can put something into the ChoCluster, or
// leave something out, although nobody edited it, if somebody changed the kind. In the parts
// that decide about paths, logs and backups, that doesn't count: they are as
// on record, unless somebody edited the ChoCluster since.
func (c *ChoCluster) Written() ChoClusterSpec {
	spec := *c.Spec.DeepCopy()
	audited := c.Status.Audited
	if audited == nil {
		return spec
	}
	for name, part := range spec.writtenParts() {
		text, known := audited.Written[name]
		if _, held := audited.Unedited[name]; known && (held || audited.Generation == c.Generation) {
			// What isn't there stays as it was, so it has to be empty first.
			reflect.ValueOf(part).Elem().SetZero()
			_ = json.Unmarshal([]byte(text), part) // chorister wrote it, and the record has a seal
		}
	}
	return spec
}

// NetworkRules is what a controller remembers about the network policies and routes in
// the namespaces of an object, to notice what others do to them. The keys are
// kind/namespace/name.
type NetworkRules struct {
	// written are the rules chorister wrote. The value is a hash of what was declared, a
	// slash, and a hash of the state the API server gave it. While chorister changes a
	// rule the value is empty.
	// +optional
	Written map[string]string `json:"written,omitempty"`

	// foreign are the policies of others that the audit log knows about, with a hash of
	// the state they were in.
	// +optional
	Foreign map[string]string `json:"foreign,omitempty"`

	// tried are the rules that say something else than chorister wrote, because something
	// changes them on their way in. The value is a hash of what was declared, a slash, and
	// when chorister wrote it last. It writes the same again after a minute.
	// +optional
	Tried map[string]string `json:"tried,omitempty"`

	// repeated are the changes by others that came more than once in the last ten minutes.
	// After five times the log has them at most every ten minutes, with how often it was.
	// +optional
	Repeated map[string]RepeatedChange `json:"repeated,omitempty"`
}

// RepeatedChange is what others do to the same thing again and again.
type RepeatedChange struct {
	// times is how often something came that had been there before.
	// +optional
	Times int64 `json:"times,omitempty"`

	// last is when the last event about it was for the log.
	Last metav1.Time `json:"last"`

	// gone says that according to that event it is over.
	// +optional
	Gone bool `json:"gone,omitempty"`

	// seen are hashes of what the events said. Anything else is new and never waits.
	// +listType=atomic
	// +optional
	Seen []string `json:"seen,omitempty"`

	// held is the latest event, as JSON, if it waits, and heldTimes how often it came since last.
	// +optional
	Held string `json:"held,omitempty"`
	// +optional
	HeldTimes int64 `json:"heldTimes,omitempty"`

	// seal shows that chorister itself wrote held.
	// +optional
	Seal string `json:"seal,omitempty"`
}
