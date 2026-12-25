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
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ChoPromotionRequestSpec defines the desired state of ChoPromotionRequest.
// It can't change once created: approvers approve exactly what they read.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a promotion request cannot be changed, create a new one"
type ChoPromotionRequestSpec struct {
	// application is the parent application name.
	Application string `json:"application"`

	// domain is the domain to promote.
	Domain string `json:"domain"`

	// sandbox is the source sandbox name.
	Sandbox string `json:"sandbox"`

	// requestedBy is the identity of the requester. It has to be the user who
	// creates the request.
	RequestedBy string `json:"requestedBy"`

	// diff is a human-readable summary of the changes.
	// +optional
	Diff string `json:"diff,omitempty"`

	// externalRef is an optional external ticket reference.
	// +optional
	ExternalRef string `json:"externalRef,omitempty"`

	// compiledWithRevision is the controller revision that compiled the sandbox contents.
	// +optional
	CompiledWithRevision string `json:"compiledWithRevision,omitempty"`
}

// Phases of a promotion request.
const (
	PromotionPending   = "Pending"
	PromotionApproved  = "Approved"
	PromotionExecuting = "Executing"
	PromotionCompleted = "Completed"
	PromotionRejected  = "Rejected"
	PromotionFailed    = "Failed"
)

// Conditions of a promotion request that is executing.
const (
	// PromotionCopied is true once production has all the approved resources.
	PromotionCopied = "Copied"
	// PromotionRolledOut is true once they run there.
	PromotionRolledOut = "RolledOut"
)

// PromotionFinalizer keeps a deleted request until its deletion is in the audit log.
const PromotionFinalizer = "chorister.dev/promotion-audit"

// PromotionApproval represents a single approval for a promotion request.
type PromotionApproval struct {
	// approver is the identity of the approver.
	Approver string `json:"approver"`

	// role is the role of the approver.
	Role string `json:"role"`

	// approvedAt is when the approval was granted.
	ApprovedAt metav1.Time `json:"approvedAt"`

	// applicationGeneration is the generation of the application whose rules let the
	// approver decide. The webhook fills it in.
	// +optional
	ApplicationGeneration int64 `json:"applicationGeneration,omitempty"`

	// seal shows that chorister's webhook admitted this approval, for this request and
	// its content. The webhook makes it with a key that only chorister has. An approval
	// without it doesn't count.
	// +optional
	Seal string `json:"seal,omitempty"`
}

// PromotionRejection records who turned a promotion request down.
type PromotionRejection struct {
	// rejectedBy is the identity of the person who rejected the request.
	RejectedBy string `json:"rejectedBy"`

	// role is the membership role that allowed the rejection. Empty when
	// requesters withdraw their own request.
	// +optional
	Role string `json:"role,omitempty"`

	// rejectedAt is when the request was rejected.
	RejectedAt metav1.Time `json:"rejectedAt"`

	// seal shows that chorister's webhook admitted this rejection, like that of an approval.
	// +optional
	Seal string `json:"seal,omitempty"`
}

// PromotionContent says what a promotion request covers.
type PromotionContent struct {
	// hash is the SHA-256 over kind, name, labels and spec of all resources.
	Hash string `json:"hash"`

	// archives lists the databases, queues, caches and storage in production that the sandbox
	// doesn't have. The promotion archives them: they keep their data, at least until the
	// time given here. Nothing else gets archived.
	// +listType=atomic
	// +optional
	Archives []ArchivedResource `json:"archives,omitempty"`

	// resources lists what the promotion copies.
	// +listType=atomic
	// +optional
	Resources []PromotedResource `json:"resources,omitempty"`

	// removes lists the computes and networks in production that the sandbox doesn't have.
	// The promotion deletes them. What holds data is under archives.
	// +listType=atomic
	// +optional
	Removes []PromotedResource `json:"removes,omitempty"`

	// leaves lists the volume claims in production that a component doesn't use any more after
	// the promotion, because it has fewer instances or keeps nothing on a disk. They keep
	// their data, at least until the time given here.
	// +listType=atomic
	// +optional
	Leaves []LeftClaim `json:"leaves,omitempty"`

	// startsWith lists the volume claims that are in production already and that a component
	// uses only from this promotion on: it finds the data there that is on them. The promotion
	// fails if they aren't the same any more when it starts.
	// +listType=atomic
	// +optional
	StartsWith []FoundClaim `json:"startsWith,omitempty"`

	// archived lists what was archived in production when the controller first saw the
	// request. It only stops a promotion with a compute that still uses one of them.
	// +listType=atomic
	// +optional
	Archived []ArchivedResource `json:"archived,omitempty"`
}

// WillArchive returns the entry of a resource in Archives, or nil.
func (c *PromotionContent) WillArchive(kind, name string) *ArchivedResource {
	for i := range c.Archives {
		if c.Archives[i].Kind == kind && c.Archives[i].Name == name {
			return &c.Archives[i]
		}
	}
	return nil
}

// WillRemove tells whether a resource is in Removes.
func (c *PromotionContent) WillRemove(kind, name string) bool {
	return slices.ContainsFunc(c.Removes, func(r PromotedResource) bool { return r.Kind == kind && r.Name == name })
}

// Details returns the content as the events about the request have it. What is empty is left out,
// but for the resources.
func (c *PromotionContent) Details() map[string]string {
	details := map[string]string{"contentHash": c.Hash, "resources": texts(c.Resources, ", ")}
	for name, text := range map[string]string{
		"archives":   texts(c.Archives, "; "),
		"removes":    texts(c.Removes, ", "),
		"leaves":     texts(c.Leaves, "; "),
		"startsWith": texts(c.StartsWith, "; "),
	} {
		if text != "" {
			details[name] = text
		}
	}
	return details
}

func texts[T fmt.Stringer](all []T, separator string) string {
	out := make([]string, 0, len(all))
	for _, one := range all {
		out = append(out, one.String())
	}
	return strings.Join(out, separator)
}

// ArchivedResource is a resource in production that a promotion archives, or that an earlier one archived.
type ArchivedResource struct {
	// kind is the kind of the resource.
	Kind string `json:"kind"`

	// name is the name of the resource.
	Name string `json:"name"`

	// deletableAfter is when somebody may delete it, with its data.
	// +optional
	DeletableAfter *metav1.Time `json:"deletableAfter,omitempty"`
}

// String returns the resource as "Kind/name, kept at least until 2027-01-23".
func (r ArchivedResource) String() string {
	if r.DeletableAfter == nil {
		return r.Kind + "/" + r.Name
	}
	return r.Kind + "/" + r.Name + ", kept at least until " + r.DeletableAfter.UTC().Format(time.DateOnly)
}

// LeftClaim is a volume claim in production that a promotion leaves behind.
type LeftClaim struct {
	// component is the one that used it, as "Kind/name".
	Component string `json:"component"`

	// claim is the name of the volume claim.
	Claim string `json:"claim"`

	// deletableAfter is when somebody may delete it, with its data.
	DeletableAfter metav1.Time `json:"deletableAfter"`
}

// String returns the claim as "ChoCache/x: volume claim data-x-1, kept at least until 2027-01-23".
func (l LeftClaim) String() string {
	return l.Component + ": volume claim " + l.Claim + ", kept at least until " + l.DeletableAfter.UTC().Format(time.DateOnly)
}

// FoundClaim is a volume claim in production that a component starts to use with a promotion.
type FoundClaim struct {
	// component is the one that starts to use it, as "Kind/name".
	Component string `json:"component"`

	// claim is the name of the volume claim.
	Claim string `json:"claim"`

	// uid is the UID of the claim.
	UID string `json:"uid"`

	// createdAt is when the claim was made.
	CreatedAt metav1.Time `json:"createdAt"`

	// dataOf is the component whose data is on it, as "Kind/name". It is empty if chorister has
	// no record of that.
	// +optional
	DataOf string `json:"dataOf,omitempty"`
}

// Same tells whether both are about the same component and the same claim.
func (f FoundClaim) Same(other FoundClaim) bool {
	return f.Component == other.Component && f.Claim == other.Claim && f.UID == other.UID
}

// String returns the claim as "ChoCache/x starts with the data of ChoCache/x on volume claim data-x-1 of 2027-01-23".
func (f FoundClaim) String() string {
	of := "what is on volume claim " + f.Claim
	if f.DataOf != "" {
		of = "the data of " + f.DataOf + " on volume claim " + f.Claim
	}
	of = f.Component + " starts with " + of + " of " + f.CreatedAt.UTC().Format(time.DateOnly)
	if f.DataOf == "" {
		of += " (chorister has no record of whose data that is)"
	}
	return of
}

// PromotedResource is one resource that a promotion copies.
type PromotedResource struct {
	// kind is the kind of the resource.
	Kind string `json:"kind"`

	// name is the name of the resource.
	Name string `json:"name"`

	// image is the container image, if the resource names one.
	// +optional
	Image string `json:"image,omitempty"`

	// hash is the SHA-256 over kind, name, labels and spec.
	// +optional
	Hash string `json:"hash,omitempty"`
}

// String returns the resource as "Kind/name image".
func (r PromotedResource) String() string {
	if r.Image == "" {
		return r.Kind + "/" + r.Name
	}
	return r.Kind + "/" + r.Name + " " + r.Image
}

// ChoPromotionRequestStatus defines the observed state of ChoPromotionRequest.
type ChoPromotionRequestStatus struct {
	// conditions represent the current state of the promotion request.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// audited is what the audit log already says about this object.
	// +optional
	Audited *AuditedState `json:"audited,omitempty"`

	// phase is the promotion lifecycle state.
	// +kubebuilder:validation:Enum=Pending;Approved;Executing;Completed;Rejected;Failed
	// +optional
	Phase string `json:"phase,omitempty"`

	// content is what the sandbox held when the controller first saw the request.
	// Approvals are for this, and nothing else gets copied.
	// +optional
	Content *PromotionContent `json:"content,omitempty"`

	// approvals lists the approvals received.
	// +optional
	Approvals []PromotionApproval `json:"approvals,omitempty"`

	// rejection says who rejected the request. Empty when the controller did,
	// because of the security scan.
	// +optional
	Rejection *PromotionRejection `json:"rejection,omitempty"`

	// compiledWithRevision is the controller revision used during execution.
	// +optional
	CompiledWithRevision string `json:"compiledWithRevision,omitempty"`

	// targetCluster is the name of the registered cluster that production was in when the
	// controller first saw the request. The approvals are for that cluster only. Empty means
	// the home cluster.
	// +optional
	TargetCluster string `json:"targetCluster,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domain`
// +kubebuilder:printcolumn:name="Sandbox",type=string,JSONPath=`.spec.sandbox`
// +kubebuilder:printcolumn:name="RequestedBy",type=string,JSONPath=`.spec.requestedBy`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoPromotionRequest is the Schema for the chopromotionrequests API.
type ChoPromotionRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoPromotionRequestSpec   `json:"spec,omitempty"`
	Status ChoPromotionRequestStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ChoPromotionRequestList contains a list of ChoPromotionRequest.
type ChoPromotionRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoPromotionRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoPromotionRequest{}, &ChoPromotionRequestList{})
}
