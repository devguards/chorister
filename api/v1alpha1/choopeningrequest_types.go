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
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ChoOpeningRequestSpec says what an application wants to open and nobody has approved yet.
// chorister writes it, and it can't change: approvers approve exactly what they read.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="an opening request cannot be changed, change the application and chorister makes a new one"
type ChoOpeningRequestSpec struct {
	// application is the name of the ChoApplication.
	Application string `json:"application"`

	// opens lists what opens, or makes approving easier, once this is approved.
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	Opens []Opening `json:"opens"`

	// checksum is the same as long as the application wants the same, also in what is hidden in
	// wanted. chorister makes it with its key.
	Checksum string `json:"checksum"`

	// wanted is the part of the spec of the application that this is about, as JSON. What
	// may be a secret is hidden, like a login in an address.
	Wanted string `json:"wanted"`
}

// Opening is one thing that opens.
type Opening struct {
	// domain is the domain whose approvers decide about it. Without one it is about the whole
	// application, and those of any of its domains do.
	// +optional
	Domain string `json:"domain,omitempty"`

	// text says what opens.
	Text string `json:"text"`
}

// Domains returns the domains whose approvers decide, "" for the whole application.
func (s *ChoOpeningRequestSpec) Domains() []string {
	domains := make([]string, 0, len(s.Opens))
	for _, o := range s.Opens {
		domains = append(domains, o.Domain)
	}
	slices.Sort(domains)
	return slices.Compact(domains)
}

// Phases of an opening request. An empty one is the same as pending.
const (
	OpeningPending = "Pending"
	// OpeningInForce is for one that enough people approved.
	OpeningInForce  = "InForce"
	OpeningRejected = "Rejected"
	// OpeningReplaced is for one whose application wants something else now, or nothing.
	OpeningReplaced = "Replaced"
)

// OpeningFinalizer keeps a deleted request until its deletion is in the audit log.
const OpeningFinalizer = "chorister.dev/opening-audit"

// ChoOpeningRequestStatus says who decided what.
type ChoOpeningRequestStatus struct {
	// phase is Pending, InForce, Rejected or Replaced.
	// +optional
	Phase string `json:"phase,omitempty"`

	// waitsFor says what is missing until it is in force.
	// +optional
	WaitsFor string `json:"waitsFor,omitempty"`

	// writtenBy are those who changed the application since the last approval. Their own approvals
	// don't count. Nor do those of whoever made another application that it has a link with: remarks names them.
	// +listType=atomic
	// +optional
	WrittenBy []string `json:"writtenBy,omitempty"`

	// remarks says what else approvers should know, such as that a service account wrote it.
	// +optional
	Remarks string `json:"remarks,omitempty"`

	// approvals are the approvals so far. chorister's webhook seals them, and no other counts.
	// +listType=atomic
	// +optional
	Approvals []PromotionApproval `json:"approvals,omitempty"`

	// rejection says who turned this down.
	// +optional
	Rejection *PromotionRejection `json:"rejection,omitempty"`

	// recorded is how many of the approvals are in the audit log.
	// +optional
	Recorded int `json:"recorded,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Application",type=string,JSONPath=`.spec.application`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Opens",type=string,JSONPath=`.spec.opens[*].text`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoOpeningRequest asks a second person to approve what an application opens in production.
// chorister makes it as soon as the spec of the application asks for more than is in force.
type ChoOpeningRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoOpeningRequestSpec   `json:"spec"`
	Status ChoOpeningRequestStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ChoOpeningRequestList contains a list of ChoOpeningRequest.
type ChoOpeningRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoOpeningRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoOpeningRequest{}, &ChoOpeningRequestList{})
}
