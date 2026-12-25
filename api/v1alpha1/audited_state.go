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
	// policy or domains[payments], of the fields of those, such as domains[payments]/consumes,
	// and of all of it as "whole spec". They tell which parts a later edit changed, and
	// whether something changed without one.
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
}
