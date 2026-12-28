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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ChoQueueSpec defines the desired state of ChoQueue.
// +kubebuilder:validation:XValidation:rule="self.application == oldSelf.application && self.domain == oldSelf.domain",message="application and domain can't be changed, because what runs is named after them: delete it, and create it where it belongs"
type ChoQueueSpec struct {
	// application is the parent application name.
	Application string `json:"application"`

	// domain is the domain this queue belongs to.
	Domain string `json:"domain"`

	// type is the queue type. chorister can't run "streaming" yet.
	// +kubebuilder:validation:Enum=nats;streaming
	// +kubebuilder:default=nats
	Type string `json:"type"`

	// size is small, medium or large. Any other is small.
	// +optional
	Size string `json:"size,omitempty"`

	// resources defines explicit CPU/memory/storage (instead of the size).
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// storageSize is the PVC size for NATS JetStream data durability (e.g. "5Gi").
	// Defaults to "1Gi" if not specified.
	// +optional
	StorageSize string `json:"storageSize,omitempty"`

	// jetStream configures NATS JetStream stream settings.
	// +optional
	JetStream *JetStreamConfig `json:"jetStream,omitempty"`
}

// JetStreamConfig defines NATS JetStream stream configuration.
type JetStreamConfig struct {
	// maxBytes limits the streams in memory (e.g. "512Mi", "1Gi"), not yet those on disk.
	// It can only be lower than what they get without it, 60% of the memory limit.
	// +optional
	MaxBytes string `json:"maxBytes,omitempty"`

	// retention is the JetStream retention policy: limits, interest, or workqueue.
	// Not enforced yet: whoever creates a stream decides.
	// +kubebuilder:validation:Enum=limits;interest;workqueue
	// +kubebuilder:default=limits
	// +optional
	Retention string `json:"retention,omitempty"`

	// maxAge is the maximum age of messages (e.g. "24h", "7d"). Empty means no limit.
	// Not enforced yet: whoever creates a stream decides.
	// +optional
	MaxAge string `json:"maxAge,omitempty"`
}

// ChoQueueStatus defines the observed state of ChoQueue.
type ChoQueueStatus struct {
	// conditions represent the current state of the ChoQueue resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// audited is what the spec was after its last edit. What differs from that without
	// another edit can't be promoted.
	// +optional
	Audited *AuditedState `json:"audited,omitempty"`

	// altered is what chorister made for this and what doesn't say what it should.
	// +optional
	Altered []AlteredObject `json:"altered,omitempty"`

	// written is what chorister made for this, as it was when chorister last wrote it. A difference
	// is from somebody else.
	// +listType=atomic
	// +optional
	Written []WrittenObject `json:"written,omitempty"`

	// ready indicates whether the queue is fully available.
	// +optional
	Ready bool `json:"ready,omitempty"`

	// credentialsSecretRef is the name of the Secret containing connection credentials.
	// +optional
	CredentialsSecretRef string `json:"credentialsSecretRef,omitempty"`

	// lifecycle is the stateful resource lifecycle state.
	// +kubebuilder:validation:Enum=Active;Archived;Deletable
	// +optional
	Lifecycle string `json:"lifecycle,omitempty"`

	// archivedAt is when the resource was archived.
	// +optional
	ArchivedAt *metav1.Time `json:"archivedAt,omitempty"`

	// deletableAfter is when the resource becomes eligible for explicit deletion.
	// +optional
	DeletableAfter *metav1.Time `json:"deletableAfter,omitempty"`

	// compiledWithRevision is the controller revision that compiled this resource.
	// +optional
	CompiledWithRevision string `json:"compiledWithRevision,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.type`
// +kubebuilder:printcolumn:name="Size",type=string,JSONPath=`.spec.size`
// +kubebuilder:printcolumn:name="Ready",type=boolean,JSONPath=`.status.ready`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoQueue is the Schema for the choqueues API.
type ChoQueue struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoQueueSpec   `json:"spec,omitempty"`
	Status ChoQueueStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ChoQueueList contains a list of ChoQueue.
type ChoQueueList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoQueue `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoQueue{}, &ChoQueueList{})
}
