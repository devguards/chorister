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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// ChoSandboxSpec defines the desired state of ChoSandbox.
type ChoSandboxSpec struct {
	// application is the parent application name.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="the namespace of a sandbox is named after it and can't be renamed: create a new sandbox instead"
	Application string `json:"application"`

	// domain is the domain this sandbox belongs to.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="the namespace of a sandbox is named after it and can't be renamed: create a new sandbox instead"
	Domain string `json:"domain"`

	// name is the sandbox name (e.g. developer name or feature name).
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]*$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="the namespace of a sandbox is named after it and can't be renamed: create a new sandbox instead"
	Name string `json:"name"`

	// owner is the identity of the sandbox owner.
	Owner string `json:"owner"`
}

// ChoSandboxStatus defines the observed state of ChoSandbox.
type ChoSandboxStatus struct {
	// conditions represent the current state of the sandbox.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// audited is what the audit log already says about this object.
	// +optional
	Audited *AuditedState `json:"audited,omitempty"`

	// components are those in the sandbox that the audit log tells of, by kind and name such
	// as ChoCompute/web. chorister compares them with what is there. A ChoNetwork has its record in its
	// own status, and here is up to where its editors are in editors.
	// +optional
	Components map[string]AuditedComponent `json:"components,omitempty"`

	// editors are those who changed or deleted something in the sandbox that the last promotion from
	// it didn't bring into production, by user. They can't approve its next promotion. "unknown" stands
	// for whoever did while chorister's webhook was off, or while nobody knows who did.
	// +optional
	Editors map[string]SandboxEditor `json:"editors,omitempty"`

	// editorsSeal shows that chorister wrote editors and components. Without it, chorister takes it that
	// somebody it doesn't know changed the sandbox too.
	// +optional
	EditorsSeal string `json:"editorsSeal,omitempty"`

	// deletions are the notes of chorister's webhook about who deletes components in the
	// sandbox, until the audit log has them. The components themselves can't tell it.
	// +listType=atomic
	// +optional
	Deletions []ComponentDeletion `json:"deletions,omitempty"`

	// rules is what chorister knows about the network rules it looks after here.
	// +optional
	Rules *NetworkRules `json:"rules,omitempty"`

	// phase is the sandbox lifecycle state.
	// +optional
	Phase string `json:"phase,omitempty"`

	// namespace is the created sandbox namespace name.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// namespaceUID is the UID of that namespace. Somebody who deletes it, and everything in
	// it, can't hide that by making another one.
	// +optional
	NamespaceUID string `json:"namespaceUID,omitempty"`

	// lastApplyTime is when somebody last made, changed or deleted a component in the
	// sandbox, with whatever tool. chorister's webhook writes it, to the minute.
	// +optional
	LastApplyTime *metav1.Time `json:"lastApplyTime,omitempty"`

	// estimatedMonthlyCost is the estimated monthly cost of sandbox resources.
	// +optional
	EstimatedMonthlyCost string `json:"estimatedMonthlyCost,omitempty"`

	// cluster is the name of the registered cluster where this sandbox was created.
	// Empty means the sandbox runs on the home cluster (single-cluster mode).
	// +optional
	Cluster string `json:"cluster,omitempty"`
}

// SandboxEditor says when somebody changed a sandbox.
type SandboxEditor struct {
	// since is when they first did, of what isn't in production yet.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[.][0-9]{6}Z$`
	Since metav1.MicroTime `json:"since"`

	// last is when chorister last saw a change of theirs.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[.][0-9]{6}Z$`
	Last metav1.MicroTime `json:"last"`
}

// AuditedComponent is how the audit log knows a component in a sandbox.
type AuditedComponent struct {
	// uid tells it from another one with the same name.
	UID types.UID `json:"uid"`

	// generation is the metadata.generation the last event was written for.
	Generation int64 `json:"generation"`

	// edits is up to which note of the webhook in the annotation chorister.dev/edits of the
	// component the changes are on record.
	// +optional
	Edits int64 `json:"edits,omitempty"`

	// at is when the last event was made.
	At metav1.Time `json:"at"`
}

// ComponentDeletion is a note about somebody who deletes a component in a sandbox.
type ComponentDeletion struct {
	// component is its kind and name, such as ChoCompute/web.
	Component string `json:"component"`

	// uid is that of the component.
	UID types.UID `json:"uid"`

	// user is who deletes it.
	User string `json:"user"`

	// at is when.
	At metav1.Time `json:"at"`

	// generation is what its metadata.generation was then.
	Generation int64 `json:"generation"`

	// notes are those of the webhook about who edited it, as JSON. They go together with
	// the component, and not all may be on record.
	// +optional
	Notes string `json:"notes,omitempty"`

	// earlier counts deletions of others with this name by the same user that this note stands
	// for too, because the audit log couldn't be written for long.
	// +optional
	Earlier int32 `json:"earlier,omitempty"`

	// earlierEditors are the people who made or edited those.
	// +listType=set
	// +optional
	EarlierEditors []string `json:"earlierEditors,omitempty"`

	// seal shows that the webhook of chorister wrote this. A note without a good one names nobody.
	// +optional
	Seal string `json:"seal,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Application",type=string,JSONPath=`.spec.application`
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domain`
// +kubebuilder:printcolumn:name="Name",type=string,JSONPath=`.spec.name`
// +kubebuilder:printcolumn:name="Owner",type=string,JSONPath=`.spec.owner`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoSandbox is the Schema for the chosandboxes API.
type ChoSandbox struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoSandboxSpec   `json:"spec,omitempty"`
	Status ChoSandboxStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ChoSandboxList contains a list of ChoSandbox.
type ChoSandboxList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoSandbox `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoSandbox{}, &ChoSandboxList{})
}
