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
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/chorister-dev/chorister/internal/redact"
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
	// PromotionReplaced is for one that a later one overtook: that one put its own content into
	// production before everything of this one was seen to run.
	PromotionReplaced = "Replaced"
)

// Conditions of a promotion request that is executing.
const (
	// PromotionCopied is true once production has all the approved resources.
	PromotionCopied = "Copied"
	// PromotionRolledOut is true once they run there.
	PromotionRolledOut = "RolledOut"
)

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

	// remark is what others should know about the approver, such as that an author of the change made
	// them one, or whoever asked. The webhook fills it in.
	// +optional
	Remark string `json:"remark,omitempty"`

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

const (
	// UnknownEditor stands for whoever changed something while chorister's webhook was off.
	UnknownEditor = "unknown"

	// EditorsDetail has the editors in the events about a request. An event without it is from before chorister looked at them.
	EditorsDetail = "editors"

	// noEditors is there if it looked and there were none.
	noEditors = "nobody"
)

// ContentEditor is somebody who changed what a promotion copies.
type ContentEditor struct {
	// user is their name for Kubernetes.
	User string `json:"user"`

	// since is when they first did, of what isn't in production yet.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[.][0-9]{6}Z$`
	Since metav1.MicroTime `json:"since"`
}

// EditorsText returns the names of the editors.
func (c *PromotionContent) EditorsText() string {
	names := make([]string, 0, len(c.Editors))
	for _, e := range c.Editors {
		names = append(names, e.User)
	}
	return redact.Join(names, ", ")
}

// PromotionContent says what a promotion request covers.
type PromotionContent struct {
	// hash is the SHA-256 over kind, name, labels and spec of all resources.
	Hash string `json:"hash"`

	// readAt is when chorister read the sandbox for this request. The audit log had all events
	// about what is in the sandbox by then: a later one is about something that isn't in here.
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[.][0-9]{6}Z$`
	ReadAt *metav1.MicroTime `json:"readAt,omitempty"`

	// editors are those who changed or deleted something in the sandbox since the last promotion from it
	// that was completed. They can't approve this one. "unknown" stands for whoever did while chorister's webhook was off.
	// +listType=map
	// +listMapKey=user
	// +optional
	Editors []ContentEditor `json:"editors,omitempty"`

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

	// changes says for each of the resources what the promotion changes in production, field by
	// field. A resource that is the same there already isn't in it.
	// +listType=atomic
	// +optional
	Changes []ComponentChange `json:"changes,omitempty"`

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

	// restorePoints says for each database that begins as it was at a certain time which backup is for that. A later
	// backup changes nothing about it.
	// +listType=atomic
	// +optional
	RestorePoints []RestorePoint `json:"restorePoints,omitempty"`

	// warnings are what else somebody who approves should know, for example that a database in
	// production gets no backups.
	// +listType=atomic
	// +optional
	Warnings []string `json:"warnings,omitempty"`

	// ways lists what the application lets the programs of the domain reach in other domains,
	// and which programs. The promotion doesn't change that, but what it copies gets it.
	// +listType=atomic
	// +optional
	Ways []string `json:"ways,omitempty"`

	// archived lists what was archived in production when the controller first saw the
	// request. It only stops a promotion with a compute that still uses one of them.
	// +listType=atomic
	// +optional
	Archived []ArchivedResource `json:"archived,omitempty"`
}

// RestorePoint is how a database gets back to a certain time.
type RestorePoint struct {
	// database is the name of the ChoDatabase.
	Database string `json:"database"`

	// path and time are its spec.restoreFrom and spec.restoreTime.
	Path string      `json:"path"`
	Time metav1.Time `json:"time"`

	// backup is the name in the bucket of the newest one that was complete by then, and completedAt since when it is. The changes
	// from then on come after it. They are missing if chorister couldn't look into the bucket. A warning says so.
	// +optional
	Backup string `json:"backup,omitempty"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
}

// String says it to those who decide.
func (p RestorePoint) String() string {
	from := "from the newest backup that was complete by then"
	if p.Backup != "" && p.CompletedAt != nil {
		from = fmt.Sprintf("from %s, complete since %s", p.Backup, p.CompletedAt.UTC().Format(time.RFC3339))
	}
	// The time comes first, because a table can have no room for what is after the path.
	return fmt.Sprintf("ChoDatabase/%s begins as it was at %s with the backup %s (%s)", p.Database, p.Time.UTC().Format(time.RFC3339), p.Path, from)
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

// Unchanged returns how many of the resources are in production already as they are.
func (c *PromotionContent) Unchanged() int { return len(c.Resources) - len(c.Changes) }

// Details returns the content as the events about the request have it. What is empty is left out,
// but for the resources.
func (c *PromotionContent) Details() map[string]string {
	details := map[string]string{"contentHash": c.Hash, "resources": texts(c.Resources, ", ")}
	for name, text := range map[string]string{
		"restores":   redact.Join(c.Restores(), "; "),
		"changes":    c.changesText(),
		"archives":   texts(c.Archives, "; "),
		"removes":    texts(c.Removes, ", "),
		"leaves":     texts(c.Leaves, "; "),
		"startsWith": texts(c.StartsWith, "; "),
		"warnings":   redact.Join(c.Warnings, "; "),
		"ways":       redact.Join(c.Ways, "; "),
	} {
		if text != "" {
			details[name] = text
		}
	}
	if c.ReadAt != nil {
		details["readAt"] = c.ReadAt.UTC().Format(metav1.RFC3339Micro)
		details[EditorsDetail] = cmp.Or(c.EditorsText(), noEditors)
	}
	return details
}

// RestoreFromPath and RestoreTimePath are the paths of spec.restoreFrom and spec.restoreTime of a ChoDatabase in a FieldChange.
const (
	RestoreFromPath = "restoreFrom"
	RestoreTimePath = "restoreTime"
)

// Restores names the databases that begin with a backup, apart from the other changes, among which nobody would find them.
func (c *PromotionContent) Restores() []string {
	var all []string
	toTime := map[string]bool{}
	for _, point := range c.RestorePoints {
		all, toTime[point.Database] = append(all, point.String()), true
	}
	for i := range c.Changes {
		if toTime[c.Changes[i].Name] {
			continue
		}
		from, at := "", ""
		for _, f := range c.Changes[i].Fields {
			switch {
			case c.Changes[i].Kind != "ChoDatabase" || f.To == "":
			case f.Path == RestoreFromPath:
				from = strings.Trim(f.To, `"`)
			case f.Path == RestoreTimePath: // A request that fails before chorister looked for the backup.
				at = " as it was at " + strings.Trim(f.To, `"`)
			}
		}
		if from != "" {
			all = append(all, "ChoDatabase/"+c.Changes[i].Name+" begins"+at+" with the backup "+from)
		}
	}
	return all
}

// changesText returns the changes as an event has them: all, so that nobody can hide one among many.
func (c *PromotionContent) changesText() string {
	var b strings.Builder
	for i := range c.Changes {
		change := &c.Changes[i]
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(change.What())
		if len(change.Fields) > 0 {
			b.WriteString(": " + redact.Join(change.Logged(), ", "))
		}
		if change.NotShown > 0 { // Such a promotion is refused.
			fmt.Fprintf(&b, ", and %d more fields for which the request has no room", change.NotShown)
		}
	}
	return b.String()
}

// ComponentChange is what a promotion changes about one component in production.
type ComponentChange struct {
	// kind is the kind of the component.
	Kind string `json:"kind"`

	// name is the name of the component.
	Name string `json:"name"`

	// replaces is the hash of the one in production, made like that of a resource. It is
	// empty if there is none.
	// +optional
	Replaces string `json:"replaces,omitempty"`

	// archived is true if the one in production is archived, and the promotion brings it back.
	// +optional
	Archived bool `json:"archived,omitempty"`

	// fields are the fields that change, or all fields of a new component.
	// +listType=atomic
	// +optional
	Fields []FieldChange `json:"fields,omitempty"`

	// notShown is how many more fields change. There was no room for them in fields.
	// +optional
	NotShown int32 `json:"notShown,omitempty"`
}

// What says what happens to the component, as "changes ChoCompute/web".
func (c *ComponentChange) What() string {
	switch {
	case c.Replaces == "":
		return "adds " + c.Kind + "/" + c.Name
	case c.Archived:
		return "brings back from the archive " + c.Kind + "/" + c.Name
	}
	return "changes " + c.Kind + "/" + c.Name
}

// Lines returns the fields for approvers, each as one line of text.
func (c *ComponentChange) Lines() []string { return c.lines(false) }

// Logged returns the fields for the audit log and the evidence, where nobody can take a
// secret out again: without the values of variables, commands and labels.
func (c *ComponentChange) Logged() []string { return c.lines(true) }

func (c *ComponentChange) lines(logged bool) []string {
	lines := make([]string, 0, len(c.Fields))
	for _, f := range c.Fields {
		if logged && f.Private {
			what := "another value"
			if f.From == "" {
				what = "set"
			} else if f.To == "" {
				what = "not set any more"
			}
			lines = append(lines, redact.Path(f.Path)+": "+what)
		} else if c.Replaces == "" {
			lines = append(lines, redact.Path(f.Path)+": "+redact.Item(f.To))
		} else {
			lines = append(lines, f.String())
		}
	}
	return lines
}

// FieldChange is one field that a promotion changes. The values are JSON. What looks like a
// secret is hidden, and a long value is cut and says how much is missing.
type FieldChange struct {
	// path names the field, such as resources.limits.cpu or env[LOG_LEVEL].
	Path string `json:"path"`

	// from is the value in production. It is empty if the field isn't set there.
	// +optional
	From string `json:"from,omitempty"`

	// to is the value after the promotion. It is empty if the field isn't set any more.
	// +optional
	To string `json:"to,omitempty"`

	// private is true for the values of variables, commands and labels. The audit log and the
	// evidence say only that they change.
	// +optional
	Private bool `json:"private,omitempty"`
}

// String returns the change as `env[LOG_LEVEL]: "info" -> "debug"`.
func (f FieldChange) String() string {
	from, to := f.From, f.To
	if from == "" {
		from = "not set"
	}
	if to == "" {
		to = "not set"
	}
	return redact.Path(f.Path) + ": " + redact.Item(from) + " -> " + redact.Item(to)
}

func texts[T fmt.Stringer](all []T, separator string) string {
	out := make([]string, 0, len(all))
	for _, one := range all {
		out = append(out, one.String())
	}
	return redact.Join(out, separator)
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

// PromotionRemovals says what chorister deletes in production for a promotion.
type PromotionRemovals struct {
	// items are noted before chorister deletes them, each once. If somebody makes one again, that
	// is another one, and stays.
	// +listType=atomic
	// +optional
	Items []PromotionRemoval `json:"items,omitempty"`

	// refusedAt is since when the cluster refuses to delete one of them.
	// +optional
	RefusedAt *metav1.Time `json:"refusedAt,omitempty"`
}

// PromotionRemoval is something in production that chorister deletes for a promotion.
type PromotionRemoval struct {
	// kind is its kind.
	Kind string `json:"kind"`

	// name is its name.
	Name string `json:"name"`

	// uid is its UID. It is empty if an earlier version of chorister may have deleted it.
	// +optional
	UID types.UID `json:"uid,omitempty"`
}

// Of returns the note about the resource with this kind and name, or nil.
func (r *PromotionRemovals) Of(kind, name string) *PromotionRemoval {
	if r == nil {
		return nil
	}
	i := slices.IndexFunc(r.Items, func(one PromotionRemoval) bool { return one.Kind == kind && one.Name == name })
	if i < 0 {
		return nil
	}
	return &r.Items[i]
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
	// +kubebuilder:validation:Enum=Pending;Approved;Executing;Completed;Rejected;Failed;Replaced
	// +optional
	Phase string `json:"phase,omitempty"`

	// content is what the sandbox held when the controller first saw the request.
	// Approvals are for this, and nothing else gets copied.
	// +optional
	Content *PromotionContent `json:"content,omitempty"`

	// contentSeal shows that chorister wrote the content, for this request. Without a good one nobody can approve, and
	// the request fails.
	// +optional
	ContentSeal string `json:"contentSeal,omitempty"`

	// approvals lists the approvals received.
	// +optional
	Approvals []PromotionApproval `json:"approvals,omitempty"`

	// rejection says who rejected the request. Empty when the controller did,
	// because of the security scan.
	// +optional
	Rejection *PromotionRejection `json:"rejection,omitempty"`

	// removals says what chorister itself deletes in production for this request. Without it, an earlier version of
	// chorister began to copy, and nobody knows what that deleted.
	// +optional
	Removals *PromotionRemovals `json:"removals,omitempty"`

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
