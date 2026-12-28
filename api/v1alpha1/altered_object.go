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

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// AlteredObject is something that chorister made for a component, like a Deployment, and
// that came out differently or was changed by somebody else.
type AlteredObject struct {
	Kind string `json:"kind"`
	Name string `json:"name"`

	// fields are the names of all that differs, those first that decide what runs and what it may do.
	// If they have no room here, the last entry says how many more there are, and of what.
	Fields []string `json:"fields"`

	// values are what these fields said and say now, in the same order. Those of variables, labels and
	// annotations are left out.
	// +optional
	Values []AlteredValue `json:"values,omitempty"`

	// by says who changed it, as far as chorister can tell.
	By string `json:"by"`

	// from is when somebody else wrote it, if Kubernetes says that. chorister may have seen it later.
	// +optional
	From *metav1.Time `json:"from,omitempty"`

	// since is when chorister first saw it.
	Since metav1.Time `json:"since"`

	// written is when chorister last tried to put it right.
	Written metav1.Time `json:"written"`

	// putBack says that it is right again. It stays here for a while, in case it comes back.
	// +optional
	PutBack bool `json:"putBack,omitempty"`

	// kept says that chorister can't put it right, because StackGres made it and not chorister.
	// +optional
	Kept bool `json:"kept,omitempty"`

	// left are the pods that still run what it said before it was right again.
	// +optional
	Left string `json:"left,omitempty"`

	// earlier are changes of the same object from before this one that weren't on record for the audit log yet when this one came, the oldest
	// first, or the one before if this one says the same. The event about this one has them too. If there are more than chorister has room
	// for, the last entry says so.
	// +optional
	Earlier []EarlierChange `json:"earlier,omitempty"`

	// content and version are what the object was when chorister found this, as in status.written, while chorister changes nothing of it. For what
	// StackGres runs there is only version. Then another change is another finding, also if it only takes something away: Kubernetes keeps
	// nobody and no field for that. Without them, chorister doesn't know whether it was changed again.
	// +optional
	Content string `json:"content,omitempty"`
	// +optional
	Version string `json:"version,omitempty"`
}

// EarlierChange is what somebody else changed before the change that an AlteredObject is about, with the same fields as there. What is long is
// shortened, and says so.
type EarlierChange struct {
	Fields []string `json:"fields"`

	// +optional
	Values []AlteredValue `json:"values,omitempty"`

	By string `json:"by"`

	// +optional
	From *metav1.Time `json:"from,omitempty"`

	Since metav1.Time `json:"since"`
}

// AlteredValue is what one field said and says now. Both are JSON. What may be a secret is hidden, and
// a long value says how much of it is missing.
type AlteredValue struct {
	Field string `json:"field"`

	// was is what chorister wrote, or "not there" without quotation marks. It is missing if
	// chorister doesn't know.
	// +optional
	Was string `json:"was,omitempty"`

	// is is what somebody else made of it, or "not there" without quotation marks.
	Is string `json:"is"`
}

// WrittenObject is something that chorister made for a component, as it was when chorister last
// wrote it. It is here and not only on the object, because others may write that.
type WrittenObject struct {
	Kind string `json:"kind"`
	Name string `json:"name"`

	// declared is a hash of what chorister meant to write.
	Declared string `json:"declared"`

	// uid is the UID of the object. Another one says that somebody deleted it.
	UID string `json:"uid,omitempty"`

	// version is the generation of the object, or its resourceVersion if its kind has none.
	Version string `json:"version,omitempty"`

	// content is a hash of what the API server made of it. After a dot it says how many pods there should
	// be, unless an autoscaler decides that.
	Content string `json:"content,omitempty"`

	// repaired is the version that somebody else had made of it when chorister last put it right. What
	// reads it only once has to start again after that.
	// +optional
	Repaired string `json:"repaired,omitempty"`

	// run is which run of a job a Job is for.
	// +optional
	Run string `json:"run,omitempty"`

	// writing says that chorister was about to write what declared says. The other fields say what
	// was there before.
	// +optional
	Writing bool `json:"writing,omitempty"`

	// next is a hash like content, of what the API server would make of what chorister was about to
	// write. Without it, chorister couldn't tell what it wrote itself from what somebody else wrote right after
	// it, if it can't save that it did. It is there only while writing is, and not if a webhook of others
	// refuses to be asked.
	// +optional
	Next string `json:"next,omitempty"`

	// labels are those of the object that chorister gave it, as they were when chorister last wrote it.
	// Nothing else shows that somebody changed one: a label is no part of content, and doesn't raise the
	// generation. While writing is, those that chorister was about to change aren't here.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// at is when chorister last wrote all of it, by the clock of the API server. Whoever has changed it since then
	// did that later, whatever the object says. Without it, chorister doesn't doubt what the object says.
	// +optional
	At *metav1.Time `json:"at,omitempty"`

	// notCompared is when chorister found that the object isn't the version any more that it was, while content had a hash that takes a key which
	// chorister doesn't have any more. So nobody knows whether it still says what it should, and the other fields say what was there then. It is
	// there until chorister compares the object with what is declared.
	// +optional
	NotCompared *metav1.Time `json:"notCompared,omitempty"`
}
