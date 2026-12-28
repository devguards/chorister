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
	"strings"
	"unicode"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// ChoApplicationSpec defines the desired state of ChoApplication.
type ChoApplicationSpec struct {
	// owners is a list of email addresses for application owners.
	// +kubebuilder:validation:MinItems=1
	Owners []string `json:"owners"`

	// policy defines the application-level policy boundary.
	Policy ApplicationPolicy `json:"policy"`

	// domains are the parts of this application, each with a wall around it. See docs/domains.md for where to draw the lines.
	// +kubebuilder:validation:MinItems=1
	Domains []DomainSpec `json:"domains"`

	// links defines connections to other applications. A link opens only when the
	// target application names this one in supplies.consumers.
	// +optional
	Links []LinkSpec `json:"links,omitempty"`
}

// The names in a spec have a pattern, because people approve what they read: a line break or a control
// code of the terminal in one could hide the name beside it.

// ApplicationPolicy defines compliance, HA, promotion, quota, and network policy.
type ApplicationPolicy struct {
	// compliance is the compliance profile for this application.
	// +kubebuilder:validation:Enum=essential;standard;regulated
	// +kubebuilder:default=essential
	Compliance string `json:"compliance"`

	// auditRetention says how long to keep the audit log (e.g. "3y"). There is one log for all applications:
	// the longest period counts, and it is never less than two years, also if this is shorter.
	// +optional
	AuditRetention string `json:"auditRetention,omitempty"`

	// ha defines the high-availability strategy.
	// Not enforced yet: everything runs in one cluster, without failover.
	// +optional
	HA *HAPolicy `json:"ha,omitempty"`

	// promotion defines the promotion approval policy.
	Promotion PromotionPolicy `json:"promotion"`

	// quotas defines resource quota configuration.
	// +optional
	Quotas *QuotaPolicy `json:"quotas,omitempty"`

	// network defines application-level network policy (egress/ingress ceilings).
	// +optional
	Network *AppNetworkPolicy `json:"network,omitempty"`

	// archiveRetention is the minimum archive retention period for stateful resources.
	// Must be >= 30d. Defaults to 30d.
	// +optional
	ArchiveRetention string `json:"archiveRetention,omitempty"`

	// sandbox defines sandbox lifecycle policy.
	// +optional
	Sandbox *SandboxPolicy `json:"sandbox,omitempty"`
}

// HAPolicy defines high-availability settings.
type HAPolicy struct {
	// strategy is the HA strategy.
	// +kubebuilder:validation:Enum=single-cluster;hot-cold;active-active
	// +kubebuilder:default=single-cluster
	Strategy string `json:"strategy"`

	// clusters defines the primary and failover clusters (for multi-cluster).
	// +optional
	Clusters *HAClusters `json:"clusters,omitempty"`
}

// HAClusters names the primary and failover clusters.
type HAClusters struct {
	// primary is the cluster where everything runs as long as it is there.
	Primary string `json:"primary"`

	// failover is the cluster that would take over.
	Failover string `json:"failover,omitempty"`
}

// PromotionPolicy defines who can approve promotions.
type PromotionPolicy struct {
	// requiredApprovers is the number of approvals needed.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=1
	RequiredApprovers int `json:"requiredApprovers"`

	// allowedRoles lists roles that can approve promotions.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9][-_.:A-Za-z0-9]*$`
	AllowedRoles []string `json:"allowedRoles"`

	// requireSecurityScan gates promotion on image scan results.
	// +optional
	RequireSecurityScan bool `json:"requireSecurityScan,omitempty"`

	// requireTicketRef requires an external ticket reference.
	// Not enforced yet: promotions without one go through.
	// +optional
	RequireTicketRef bool `json:"requireTicketRef,omitempty"`
}

// QuotaPolicy defines resource quota defaults.
type QuotaPolicy struct {
	// defaultPerDomain sets the default resource quotas for each domain namespace.
	// +optional
	DefaultPerDomain *DomainQuota `json:"defaultPerDomain,omitempty"`
}

// DomainQuota is what all pods and volumes of a domain may take together. Kubernetes counts their limits. A component that says none
// gets a quarter of the quota for each of its pods. A database needs its size (small 1 CPU and 2Gi, medium 2 and 4Gi, large 4 and
// 8Gi) and 1 CPU and 1Gi more for what StackGres puts beside it, twice with ha, and each of its backups 50m and 128Mi while it runs.
type DomainQuota struct {
	// cpu is how much CPU all pods of a domain may ask for together, for example 4 or 500m.
	// +optional
	CPU resource.Quantity `json:"cpu,omitempty"`

	// memory is how much memory all pods of a domain may ask for together, for example 8Gi.
	// +optional
	Memory resource.Quantity `json:"memory,omitempty"`

	// storage is how much room on disks a domain may ask for, for example 100Gi.
	// +optional
	Storage resource.Quantity `json:"storage,omitempty"`
}

// AppNetworkPolicy defines application-level network boundaries.
type AppNetworkPolicy struct {
	// egress defines the application-level egress allowlist.
	// +optional
	Egress *EgressPolicy `json:"egress,omitempty"`

	// ingress defines the application-level ingress policy.
	// +optional
	Ingress *IngressPolicy `json:"ingress,omitempty"`
}

// EgressPolicy defines allowed external destinations.
type EgressPolicy struct {
	// allowlist is the set of approved external destinations.
	// +optional
	Allowlist []EgressTarget `json:"allowlist,omitempty"`
}

// EgressTarget is an approved external destination.
type EgressTarget struct {
	// host is one full name, like "api.example.com". It can't be an address or have a wildcard.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?\.)*[a-z]([-a-z0-9]*[a-z0-9])?$`
	Host string `json:"host"`
	// port is the only TCP port that is opened. A host with several ports has several entries.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int `json:"port"`
	// Not enforced yet: nobody measures the host.
	// +optional
	Criticality string `json:"criticality,omitempty"`
	// Not enforced yet: nobody measures the host.
	// +optional
	ExpectedLatency string `json:"expectedLatency,omitempty"`
	// Not enforced yet: nobody measures the host.
	// +optional
	AlertOnErrorRate string `json:"alertOnErrorRate,omitempty"`
}

// IngressPolicy defines ingress identity requirements.
type IngressPolicy struct {
	// allowedIdPs lists approved identity providers. A ChoNetwork can name no other, so
	// without any it can't ask for a login, and only paths with auth "none" are possible.
	// Not enforced yet: nobody checks a login.
	// +optional
	AllowedIdPs []IdPReference `json:"allowedIdPs,omitempty"`

	// allowAnonymousRoutes permits routes with auth "none", which need no login. Without
	// it a ChoNetwork with such a route is refused, and one that is already there closes.
	// +optional
	AllowAnonymousRoutes bool `json:"allowAnonymousRoutes,omitempty"`
}

// IdPReference is a reference to an OIDC identity provider.
type IdPReference struct {
	// issuer is the address of the identity provider, as its tokens name it.
	// +kubebuilder:validation:Pattern=`^https?://[!-~]+$`
	Issuer string `json:"issuer"`

	// jwksUri is where the keys are that its tokens are signed with.
	// +kubebuilder:validation:Pattern=`^(https?://[!-~]+)?$`
	JWKSUri string `json:"jwksUri"`
}

// SandboxPolicy defines sandbox lifecycle rules.
type SandboxPolicy struct {
	// maxIdleDays is the maximum number of days a sandbox can be idle before auto-destroy.
	// +optional
	MaxIdleDays *int `json:"maxIdleDays,omitempty"`

	// defaultBudgetPerDomain is the default monthly cost budget per domain (e.g. 500 = $500/month).
	// +optional
	DefaultBudgetPerDomain *int64 `json:"defaultBudgetPerDomain,omitempty"`

	// budgetAlertThreshold is the percentage of budget usage that triggers an alert (e.g. 80).
	// Not enforced yet: nobody raises an alert.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	// +optional
	BudgetAlertThreshold *int `json:"budgetAlertThreshold,omitempty"`
}

// DomainSpec defines a bounded context within an application.
type DomainSpec struct {
	// name is the domain name (e.g. "payments", "auth").
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]*$`
	Name string `json:"name"`

	// owners is a list of email addresses for domain owners.
	// +optional
	Owners []string `json:"owners,omitempty"`

	// sensitivity is the data sensitivity level. Other domains can only speak HTTP to
	// a restricted domain, with any method and path, and nothing comes in from the internet. chorister doesn't
	// encrypt: with a confidential or restricted domain the application is Ready only
	// while Cilium encrypts between all nodes, and gets volumes only from a StorageClass
	// that is known to encrypt.
	// +kubebuilder:validation:Enum=public;internal;confidential;restricted
	// +kubebuilder:default=internal
	// +optional
	Sensitivity string `json:"sensitivity,omitempty"`

	// consumes declares dependencies on other domains.
	// +optional
	Consumes []ConsumeRef `json:"consumes,omitempty"`

	// supplies declares what this domain exposes to others.
	// +optional
	Supplies *SupplySpec `json:"supplies,omitempty"`

	// sandbox defines domain-level sandbox policy overrides.
	// +optional
	Sandbox *DomainSandboxPolicy `json:"sandbox,omitempty"`
}

// DomainSandboxPolicy overrides application-level sandbox policy for a domain.
type DomainSandboxPolicy struct {
	// budget is the monthly cost budget for this domain's sandboxes (e.g. 1000 = $1000/month).
	// Not enforced yet: the budget of the application applies.
	// +optional
	Budget *int64 `json:"budget,omitempty"`

	// maxIdleDays overrides the max idle days for this domain.
	// Not enforced yet: the limit of the application applies.
	// +optional
	MaxIdleDays *int `json:"maxIdleDays,omitempty"`
}

// ConsumeRef declares a dependency on another domain's service.
type ConsumeRef struct {
	// domain is the domain of this application that is used. It has to offer it in its supplies.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]*$`
	Domain string `json:"domain"`

	// services are what is used there: names of a ChoCompute, ChoDatabase, ChoQueue or ChoCache.
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Services []string `json:"services"`

	// port is the one that supplies names for a ChoCompute, 5432 for a database, 6379 for a cache and 4222 for a queue.
	Port int `json:"port"`

	// computes are the names of the ChoComputes of this domain that need it. The way is closed for
	// everything else in the domain. Without names, everything in the domain gets in.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	// +listType=set
	// +optional
	Computes []string `json:"computes,omitempty"`
}

// SupplySpec declares what a domain exposes.
type SupplySpec struct {
	// services are the names of what others may use: a ChoCompute, ChoDatabase, ChoCache or ChoQueue.
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Services []string `json:"services"`

	// port is the port of the services that are a ChoCompute. The others always have their own,
	// which a consumer names: 5432 for a ChoDatabase, 6379 for a ChoCache, 4222 for a ChoQueue.
	Port int `json:"port"`

	// databases says what consumers may do in a ChoDatabase of services. In one that isn't here
	// they can only read.
	// +listType=map
	// +listMapKey=name
	// +optional
	Databases []SuppliedDatabase `json:"databases,omitempty"`

	// consumers lists the domains of other applications that may use these
	// services. Without an entry here, a link from another application stays
	// closed. Domains of the same application don't need one.
	// +optional
	Consumers []SupplyConsumer `json:"consumers,omitempty"`
}

// The rights that a consumer can have in a database of another domain.
const (
	AccessRead  = "read"
	AccessWrite = "write"
)

// SuppliedDatabase says what the login of each consumer may do in a database. The supplier decides that.
type SuppliedDatabase struct {
	// name is that of the ChoDatabase. It has to be in services too.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Name string `json:"name"`

	// access is read, or write: then consumers can also add, change and delete rows, but
	// make, change or drop no table.
	// +kubebuilder:validation:Enum=read;write
	// +kubebuilder:default=read
	// +optional
	Access string `json:"access,omitempty"`
}

// SupplyConsumer names a domain of another application.
type SupplyConsumer struct {
	// application is the name of a ChoApplication in the same namespace.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Application string `json:"application"`

	// domain is the domain of that application the traffic comes from.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]*$`
	Domain string `json:"domain"`
}

// LinkSpec asks for access to the services another application supplies. The
// target is looked up in the namespace of this application.
type LinkSpec struct {
	// name is what this link is called, for messages and the audit log.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][-_.:A-Za-z0-9]*$`
	Name string `json:"name"`

	// target is the other application. It has to name this one in supplies.consumers of its domain.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Target string `json:"target"`

	// targetDomain is the domain of the other application that is used.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]*$`
	TargetDomain string `json:"targetDomain"`

	// port is the one of what is used there: that of its supplies for a ChoCompute, 5432 for a database, 6379 for a
	// cache and 4222 for a queue.
	Port int `json:"port"`

	// consumers are the domains of this application that use it.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^[a-z][a-z0-9-]*$`
	Consumers []string `json:"consumers"`
	// computes are the names of the ChoComputes of the consumer that need the link. It is closed for
	// everything else in that domain. Without names, everything in the consumers gets in. A link
	// with names has one consumer.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	// +listType=set
	// +optional
	Computes []string `json:"computes,omitempty"`
}

// ChoApplicationStatus defines the observed state of ChoApplication.
type ChoApplicationStatus struct {
	// inForce is what of the spec somebody approved. The ways that chorister opens are those that
	// are in here and that the spec still wants.
	// +optional
	InForce *InForce `json:"inForce,omitempty"`

	// inForceOfLater is what was in inForce when this chorister refused it because its seal, or that of the note about
	// the last changes, names a later version. It opens nothing. A chorister that finds the seals good takes it back.
	// +optional
	InForceOfLater *InForce `json:"inForceOfLater,omitempty"`

	// conditions represent the current state of the ChoApplication.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// audited is what the audit log already says about this object.
	// +optional
	Audited *AuditedState `json:"audited,omitempty"`

	// rules is what chorister knows about the network rules it looks after here.
	// +optional
	Rules *NetworkRules `json:"rules,omitempty"`

	// access compares who can reach whom with what is declared. It is missing until
	// chorister has compared them.
	// +optional
	Access *AccessStatus `json:"access,omitempty"`

	// phase is the high-level phase of the application.
	// +optional
	Phase string `json:"phase,omitempty"`

	// domainNamespaces maps domain names to their namespace names.
	// +optional
	DomainNamespaces map[string]string `json:"domainNamespaces,omitempty"`

	// promoted says for each domain what its promotions put into production and nobody took
	// away with another one. It stays when somebody deletes the requests.
	// +optional
	Promoted map[string]LastPromotion `json:"promoted,omitempty"`

	// missing says what is wrong with components in promoted that aren't in production as the
	// promotion left them, by "Kind/namespace/name". The audit log has an event about each.
	// +optional
	Missing map[string]string `json:"missing,omitempty"`

	// volumes says which volumes the components in promoted have their data on, by
	// "PersistentVolumeClaim/namespace/name". Kubernetes makes an empty one under the same
	// name for a claim that somebody deletes.
	// +optional
	Volumes map[string]PromotedVolume `json:"volumes,omitempty"`

	// deletions are notes of a webhook about who deletes a component or a volume claim in
	// production, until the event about that has the name.
	// +listType=atomic
	// +optional
	Deletions []ProductionDeletion `json:"deletions,omitempty"`

	// databases says which instance of each database in production takes writes, by "domain/name", from when
	// one first did. The audit log has an event about each time when none did, and about each other one.
	// +optional
	Databases map[string]DatabaseState `json:"databases,omitempty"`

	// goneDatabases are the archived databases that were deleted after their time, and whose backups are
	// still there. What StackGres made for them doesn't stop at the same moment.
	// +listType=atomic
	// +optional
	GoneDatabases []GoneDatabase `json:"goneDatabases,omitempty"`

	// namespaceUIDs maps domain names to the UID of their namespace. Somebody who deletes a
	// namespace can make another one with the same name, but not with the same UID.
	// +optional
	NamespaceUIDs map[string]string `json:"namespaceUIDs,omitempty"`

	// deletedNamespaces maps domain names to the UID of the namespace that chorister deleted, until that is gone. The
	// network rules in there go with it. Another namespace with the same name never had them.
	// +optional
	DeletedNamespaces map[string]string `json:"deletedNamespaces,omitempty"`

	// namespaceSeals show that chorister itself noted these UIDs, at a look at which the namespace said whose it is. Only
	// then chorister puts that back on it when somebody took it off.
	// +optional
	NamespaceSeals map[string]string `json:"namespaceSeals,omitempty"`

	// completeAt is when chorister last looked whether all of that is still there. It saves
	// the time about once an hour.
	// +optional
	CompleteAt *metav1.Time `json:"completeAt,omitempty"`

	// egressHealth summarizes per-FQDN egress health. Nobody measures it yet, so all are Unknown.
	// +optional
	EgressHealth map[string]EgressHealthStatus `json:"egressHealth,omitempty"`

	// sandboxSummary contains domain-level sandbox budget aggregation.
	// Nobody fills it in yet.
	// +optional
	SandboxSummary map[string]DomainSandboxSummary `json:"sandboxSummary,omitempty"`
}

// InForce is what of an application counts. The seal shows that chorister wrote it.
type InForce struct {
	// spec is the part of the spec of the application that opens ways or says who approves, as
	// JSON. It is a text so that a new version of the kind can't change what the seal is for.
	Spec string `json:"spec"`

	// generation is the one of the application when nothing waited for approval the last time, or 0.
	// For a later one, the annotation chorister.dev/since-approval says what is left of this and
	// who changed the application.
	Generation int64 `json:"generation"`

	// refused is the generation at which chorister found something here that it hadn't written. All
	// that was in force until then is closed.
	// +optional
	Refused int64 `json:"refused,omitempty"`

	// request is the ChoOpeningRequest that was approved last.
	// +optional
	Request string `json:"request,omitempty"`

	// approvedBy are those who approved it.
	// +listType=atomic
	// +optional
	ApprovedBy []string `json:"approvedBy,omitempty"`

	// since is when that came in force.
	// +optional
	Since *metav1.Time `json:"since,omitempty"`

	// others are the applications that this one names as the other end of a way, as chorister saw them
	// last. An approval is for one of these, and not for whatever has its name later.
	// +listType=map
	// +listMapKey=name
	// +optional
	Others []OtherApplication `json:"others,omitempty"`

	// seal is chorister's own.
	Seal string `json:"seal"`
}

// OtherApplication is the one that has a name now, or had it last.
type OtherApplication struct {
	// name of the ChoApplication, in the same namespace.
	Name string `json:"name"`

	// uid is the UID of the ChoApplication. Another one with its name has another.
	UID string `json:"uid"`

	// writtenBy are whoever made it, and those who had changed it since its own last approval when chorister saw it first.
	// +listType=atomic
	// +optional
	WrittenBy []string `json:"writtenBy,omitempty"`

	// unknown says that somebody else had written it, too, or that chorister doesn't know who made it.
	// +optional
	Unknown bool `json:"unknown,omitempty"`

	// since is when it was made.
	Since metav1.Time `json:"since"`
}

// DatabaseState is which instance of a database takes writes, or since when none does.
type DatabaseState struct {
	// uid is the UID of the ChoDatabase. Another one with its name begins anew.
	UID string `json:"uid"`

	// primary is the instance that takes writes, or did last.
	Primary string `json:"primary"`

	// primarySince is since when it does, as it says itself.
	// +optional
	PrimarySince *metav1.Time `json:"primarySince,omitempty"`

	// awaySince is there while nobody can use the database. It is when the primary instance last said that it is one.
	// +optional
	AwaySince *metav1.Time `json:"awaySince,omitempty"`

	// problem is why nobody can use it, as chorister saw it first, or that PostgreSQL doesn't start.
	// +optional
	Problem string `json:"problem,omitempty"`

	// restart is why chorister has it start again, while it does.
	// +optional
	Restart string `json:"restart,omitempty"`
}

// LastPromotion is what was promoted in a domain, as the last promotion left it.
type LastPromotion struct {
	// request is the name of the promotion request.
	Request string `json:"request"`

	// cluster is the cluster that production is in, empty for the one of the application.
	// +optional
	Cluster string `json:"cluster,omitempty"`

	// resources lists what it copied, and what earlier ones copied or archived that it left alone.
	// +listType=atomic
	// +optional
	Resources []PromotedComponent `json:"resources,omitempty"`
}

// PromotedComponent is a component that a promotion put into production.
type PromotedComponent struct {
	PromotedResource `json:",inline"`

	// uid is the UID of the component. One with the same name and another UID isn't the same,
	// and doesn't have the data.
	// +optional
	UID string `json:"uid,omitempty"`

	// request is the name of the promotion request that last copied it.
	// +optional
	Request string `json:"request,omitempty"`

	// seenAt is when chorister saw it in production right after that promotion, so it can't
	// have gone before.
	// +optional
	SeenAt *metav1.Time `json:"seenAt,omitempty"`

	// deletableAfter is there if it is archived, and says until when chorister keeps it.
	// +optional
	DeletableAfter *metav1.Time `json:"deletableAfter,omitempty"`

	// deletedAt is there if somebody has deleted it and it isn't gone yet, and says since when.
	// An archived database stays until it has its last backup.
	// +optional
	DeletedAt *metav1.Time `json:"deletedAt,omitempty"`
}

// ProductionDeletion is a note about somebody who deletes something in production.
type ProductionDeletion struct {
	// uid is that of what was deleted.
	UID types.UID `json:"uid"`

	// object is its kind, namespace and name, such as ChoQueue/shop-web/jobs.
	Object string `json:"object"`

	// user is who deletes it.
	User string `json:"user"`

	// at is when.
	At metav1.Time `json:"at"`

	// seal shows that the webhook of chorister wrote this. A note without a good one names nobody.
	// +optional
	Seal string `json:"seal,omitempty"`
}

// GoneDatabase is a database whose deletion is on record.
type GoneDatabase struct {
	// database is what was deleted, as "ChoDatabase/namespace/name".
	Database string `json:"database"`

	// at is when chorister saw that it was gone.
	At metav1.Time `json:"at"`

	// uids are its own, those of the SGBackups that it had then, and, if its time in the archive was over,
	// that of its SGCluster.
	// +listType=atomic
	// +optional
	UIDs []types.UID `json:"uids,omitempty"`
}

// PromotedVolume is what has the data of a component in production: a volume, or the SGCluster
// of a database.
type PromotedVolume struct {
	// component is the one with its data there, as "Kind/namespace/name".
	Component string `json:"component"`

	// uid is that of the volume claim or the SGCluster.
	UID string `json:"uid"`

	// volume is the PersistentVolume behind a claim, and volumeUID its UID.
	// +optional
	Volume string `json:"volume,omitempty"`
	// +optional
	VolumeUID string `json:"volumeUID,omitempty"`

	// seenAt is when chorister first saw it there, so it can't have gone before.
	// +optional
	SeenAt *metav1.Time `json:"seenAt,omitempty"`

	// request is the promotion request that had last copied the component when this was
	// written, or when the volume was found missing. A later one settles that.
	// +optional
	Request string `json:"request,omitempty"`

	// deletableAfter is there if a promotion left the claim behind: the component is in
	// production, but doesn't use the claim any more, because it has fewer instances or keeps
	// nothing on a disk. It says until when chorister keeps the claim. If it is used again
	// before somebody deletes it, this is gone.
	// +optional
	DeletableAfter *metav1.Time `json:"deletableAfter,omitempty"`

	// deletedAt is there for an SGCluster that chorister itself deletes, because somebody deleted its
	// database: when that began. Also for a volume claim of an archived database whose time is over. One that anybody else had deleted before doesn't get it.
	// +optional
	DeletedAt *metav1.Time `json:"deletedAt,omitempty"`

	// last is the UID of what has this name since the one with uid was lost. If that goes too, it is another
	// loss. It is missing if nothing came in its place, or if chorister deleted that itself.
	// +optional
	Last string `json:"last,omitempty"`
}

// Same tells whether other is the same object.
func (c PromotedComponent) Same(other PromotedComponent) bool {
	return c.Kind == other.Kind && c.Name == other.Name && c.UID == other.UID
}

// AccessStatus is what a comparison of declared and actual access found.
type AccessStatus struct {
	// checkedAt is when chorister last compared them. It does so about once a minute, and saves
	// the time when something changed or an hour has passed.
	CheckedAt metav1.Time `json:"checkedAt"`

	// declaredAndOpen is the number of paths that are open as declared.
	DeclaredAndOpen int `json:"declaredAndOpen"`

	// differences are the reasons why access isn't as declared, the worst first. A new one
	// is listed when two comparisons in a row found it, and goes in the same way.
	// "chorister admin access" shows every path.
	// +listType=atomic
	// +optional
	Differences []AccessDifference `json:"differences,omitempty"`

	// format says which words the differences use, to not take other words for a change.
	Format int `json:"format"`
}

// AccessDifference is one reason why access isn't as declared.
type AccessDifference struct {
	// verdict is OPEN-BUT-NOT-DECLARED, declared-but-closed or unknown.
	Verdict string `json:"verdict"`

	// cause is the network policy that opens the paths, the declaration that doesn't work,
	// or what couldn't be checked.
	Cause string `json:"cause"`

	// paths are the first paths, nodes or pods that this is about, and how many more there are.
	// +listType=atomic
	// +optional
	Paths []string `json:"paths,omitempty"`

	// since is when a comparison first found it.
	Since metav1.Time `json:"since"`
}

// EgressHealthStatus reports health of an egress destination.
type EgressHealthStatus struct {
	// status is the health state (Unknown, Healthy, Degraded, Unreachable).
	// Unknown means no runtime measurement has been taken yet.
	Status string `json:"status"`

	// lastChecked is when the health was last evaluated.
	// +optional
	LastChecked *metav1.Time `json:"lastChecked,omitempty"`

	// errorRate is the observed error rate percentage.
	// +optional
	ErrorRate string `json:"errorRate,omitempty"`
}

// DomainSandboxSummary contains aggregated sandbox budget info for a domain.
type DomainSandboxSummary struct {
	// activeSandboxes is the number of active sandboxes.
	ActiveSandboxes int `json:"activeSandboxes"`

	// estimatedMonthlyCost is the total estimated monthly cost of all sandboxes.
	EstimatedMonthlyCost string `json:"estimatedMonthlyCost"`

	// budget is the sandbox budget for this domain.
	Budget string `json:"budget"`

	// budgetUsagePercent is the percentage of budget used.
	BudgetUsagePercent int `json:"budgetUsagePercent"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Compliance",type=string,JSONPath=`.spec.policy.compliance`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoApplication is the Schema for the choapplications API.
// It represents a product and policy boundary containing one or more domains.
type ChoApplication struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoApplicationSpec   `json:"spec,omitempty"`
	Status ChoApplicationStatus `json:"status,omitempty"`
}

// IsolateAnnotationPrefix and the name of a domain make the annotation that isolates it.
const IsolateAnnotationPrefix = "chorister.dev/isolate-"

// IsIsolated tells whether a domain is cut off from everything outside its namespace.
func (a *ChoApplication) IsIsolated(domain string) bool {
	return a.Annotations[IsolateAnnotationPrefix+domain] == "true"
}

// WithoutBackupAnnotation names the databases in production that may be deleted although there
// is no last backup of them, as "domain/name", with commas between them. Whoever writes a name there
// gives up what is in the database that has it at that moment, and not in a later one. chorister puts
// on record who did it, and takes the name off when the database is gone.
const WithoutBackupAnnotation = "chorister.dev/delete-without-backup"

// WithoutBackup returns the names in the WithoutBackupAnnotation, sorted.
func (a *ChoApplication) WithoutBackup() []string {
	return DatabaseNames(a.Annotations[WithoutBackupAnnotation])
}

// NewPasswordAnnotation names the databases in production that get a new password, as "domain/name",
// with commas between them. "domain/name/user" is the login that a consumer has there. chorister puts on record who asked, and takes the name off when it has made one.
const NewPasswordAnnotation = "chorister.dev/new-password"

// DatabaseNames reads the value of an annotation that names databases.
func DatabaseNames(value string) []string {
	names := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	slices.Sort(names)
	return slices.Compact(names)
}

// +kubebuilder:object:root=true

// ChoApplicationList contains a list of ChoApplication.
type ChoApplicationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoApplication `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoApplication{}, &ChoApplicationList{})
}
