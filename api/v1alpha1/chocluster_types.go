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
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ChoClusterSpec defines the desired state of ChoCluster.
type ChoClusterSpec struct {
	// finops defines cost estimation configuration.
	// +optional
	FinOps *FinOpsSpec `json:"finops,omitempty"`

	// gatewayClassName is the GatewayClass of the gateways that chorister makes for what a
	// ChoNetwork publishes. Its controller has to be Cilium: the network policies let nobody
	// else in. Without it, "cilium".
	// +optional
	GatewayClassName string `json:"gatewayClassName,omitempty"`

	// dns says who answers when a pod looks up a name, and what names of this cluster end in.
	// The network policies let domains ask only these servers, and only for such names. It
	// counts for the clusters under clusters too. Without it, the usual setup: port 53 of
	// the pods k8s-app=kube-dns in kube-system, and cluster.local.
	// +optional
	DNS *DNSSpec `json:"dns,omitempty"`

	// controllerRevision is the current stable controller revision name.
	// +optional
	ControllerRevision string `json:"controllerRevision,omitempty"`

	// revisions defines the blue-green controller revisions for upgrades.
	// Not enforced yet: nobody starts another controller.
	// +optional
	Revisions []ControllerRevisionEntry `json:"revisions,omitempty"`

	// observability defines the observability stack configuration.
	// +optional
	Observability *ObservabilitySpec `json:"observability,omitempty"`

	// externalSecretBackend configures the external secret backend for production environments.
	// Not enforced yet: passwords are kept in Kubernetes Secrets.
	// +optional
	ExternalSecretBackend *ExternalSecretBackendSpec `json:"externalSecretBackend,omitempty"`

	// cloudProvider says where the monitoring stack finds its buckets for logs and
	// metrics. chorister doesn't make them. Without it the data is on disks of the cluster.
	// +optional
	CloudProvider *CloudProviderSpec `json:"cloudProvider,omitempty"`

	// databaseBackups says where the databases in production are backed up to. Without it, they have
	// no backups. A sandbox never has any: its members could read the key of the bucket there.
	// +optional
	DatabaseBackups *DatabaseBackupsSpec `json:"databaseBackups,omitempty"`

	// clusters defines remote clusters for multi-cluster deployments.
	// Each entry registers a cluster with a role and a kubeconfig Secret reference.
	// When empty, the controller operates in single-cluster mode (all resources on the home cluster).
	// +listType=map
	// +listMapKey=name
	// +optional
	Clusters []ClusterRegistryEntry `json:"clusters,omitempty"`

	// withoutAuditLog lets chorister go on without the audit log that it had. Otherwise a
	// chorister that is started with --audit-sink=none, or with another Loki that doesn't have the
	// events so far, goes on as if the log were down: it closes what has to be closed, and
	// everything else waits. The time without a log gets on record as soon as there is one again.
	// +optional
	WithoutAuditLog bool `json:"withoutAuditLog,omitempty"`
}

// DNSSpec says how a cluster looks up names.
type DNSSpec struct {
	// clusterDomain is what the names of services end in. Every domain may look up all names
	// that end in it, so it must belong to nobody outside. Without it, cluster.local.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +optional
	ClusterDomain string `json:"clusterDomain,omitempty"`

	// servers are the pods that answer. More than one entry is for a cache in front of the
	// DNS servers. A cache on the network of the nodes can't be named here: for the network
	// policies it is the node itself, with everything that runs there.
	// +kubebuilder:validation:MaxItems=5
	// +listType=atomic
	// +optional
	Servers []DNSServer `json:"servers,omitempty"`
}

// DNSServer names pods that answer questions about names.
type DNSServer struct {
	// namespace is the one of the pods.
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`

	// podLabels are labels that these pods have, and no others in the namespace.
	// +kubebuilder:validation:MinProperties=1
	PodLabels map[string]string `json:"podLabels"`

	// port is the one that the pods listen on, for UDP and TCP. The port of their Service
	// can be another one.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=53
	// +optional
	Port int32 `json:"port,omitempty"`
}

// ClusterRegistryEntry defines a registered remote cluster for multi-cluster deployments.
type ClusterRegistryEntry struct {
	// name is the cluster identifier (e.g. "sandbox-pool", "prod-cell-1").
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// role is the cluster's purpose.
	// +kubebuilder:validation:Enum=sandbox;production
	Role string `json:"role"`

	// secretRef is the name of a Secret in cho-system containing a 'kubeconfig' key
	// with the kubeconfig for the remote cluster.
	SecretRef string `json:"secretRef"`
}

// ControllerRevisionEntry defines a named controller revision with a tag.
type ControllerRevisionEntry struct {
	// name is the revision identifier (e.g. "1-4", "1-5").
	Name string `json:"name"`

	// tag is the revision tag (e.g. "stable", "canary").
	Tag string `json:"tag"`
}

// ExternalSecretBackendSpec configures external secret management.
type ExternalSecretBackendSpec struct {
	// provider is the external secret backend provider.
	// +kubebuilder:validation:Enum=gcp;aws;azure
	Provider string `json:"provider"`

	// secretStoreRef is the name of the ClusterSecretStore or SecretStore to use.
	SecretStoreRef string `json:"secretStoreRef"`
}

// DatabaseBackupsSpec is a bucket in a storage that speaks the protocol of Amazon S3. chorister
// doesn't make it. Each database is backed up there once a day, and its changes in between go
// there all the time. As many days are kept as the application keeps an archived database.
type DatabaseBackupsSpec struct {
	// bucket is its name.
	// +kubebuilder:validation:Pattern=`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`
	Bucket string `json:"bucket"`

	// endpoint is the address of the storage, such as https://s3.eu-central-1.amazonaws.com. Of the
	// applications, only the databases in production may connect to it. chorister looks which files are there. For a Service in this cluster it is
	// http://<service>.<namespace>.svc:<port>. Outside, the backups travel only over https.
	// +kubebuilder:validation:Pattern=`^https?://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`
	// +kubebuilder:validation:MaxLength=300
	Endpoint string `json:"endpoint"`

	// region of the bucket, if the storage has regions.
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+$`
	// +optional
	Region string `json:"region,omitempty"`

	// credentialsSecret is the name of a Secret in the namespace of chorister, with the keys
	// accessKeyId and secretAccessKey. They have to be allowed to read, write, list and delete in the
	// bucket. chorister copies them next to each database in production.
	// +kubebuilder:validation:MinLength=1
	CredentialsSecret string `json:"credentialsSecret"`
}

// CloudProviderSpec says in which cloud the buckets of the monitoring stack are.
type CloudProviderSpec struct {
	// provider is the cloud provider.
	// +kubebuilder:validation:Enum=aws;gcp;azure
	Provider string `json:"provider"`

	// region is the one of the buckets. It becomes part of the address of the storage.
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+$`
	// +optional
	Region string `json:"region,omitempty"`
}

// FinOpsSpec defines cost estimation rates.
type FinOpsSpec struct {
	// rates defines per-unit cost rates.
	// +optional
	Rates *CostRates `json:"rates,omitempty"`
}

// CostRates defines cost per resource unit.
type CostRates struct {
	// cpuPerHour is the cost per CPU core per hour.
	// +optional
	CPUPerHour *resource.Quantity `json:"cpuPerHour,omitempty"`
	// memoryPerGBHour is the cost per GB memory per hour.
	// +optional
	MemoryPerGBHour *resource.Quantity `json:"memoryPerGBHour,omitempty"`
	// storagePerGBMonth is the cost per GB storage per month.
	// +optional
	StoragePerGBMonth *resource.Quantity `json:"storagePerGBMonth,omitempty"`
	// postgresSmall is the flat monthly rate for a small PostgreSQL instance.
	// Not enforced yet: a database costs what its cpu, memory and storage cost.
	// +optional
	PostgresSmall *resource.Quantity `json:"postgresSmall,omitempty"`
	// postgresMedium is the flat monthly rate for a medium PostgreSQL instance.
	// Not enforced yet: a database costs what its cpu, memory and storage cost.
	// +optional
	PostgresMedium *resource.Quantity `json:"postgresMedium,omitempty"`
	// postgresLarge is the flat monthly rate for a large PostgreSQL instance.
	// Not enforced yet: a database costs what its cpu, memory and storage cost.
	// +optional
	PostgresLarge *resource.Quantity `json:"postgresLarge,omitempty"`
}

// ObservabilitySpec configures the cluster-wide observability stack (Grafana LGTM).
type ObservabilitySpec struct {
	// enabled controls whether the observability stack is deployed. Defaults to true.
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// monitoringNamespace is the namespace where observability components are deployed.
	// +kubebuilder:default="cho-monitoring"
	// +optional
	MonitoringNamespace string `json:"monitoringNamespace,omitempty"`

	// versions specifies component versions for the observability stack. Without one,
	// the version runs that chorister was tested with, held by its digest. Another
	// version has none, unless it is written with it: "3.5.5@sha256:...".
	// +optional
	Versions *ObservabilityVersions `json:"versions,omitempty"`

	// retention defines data retention policies.
	// +optional
	Retention *RetentionSpec `json:"retention,omitempty"`
}

// ObservabilityVersions specifies the version of each observability component.
type ObservabilityVersions struct {
	// alloy is the version of Alloy, which collects logs and metrics.
	// +optional
	Alloy string `json:"alloy,omitempty"`

	// mimir is the version of Mimir, which keeps the metrics.
	// +optional
	Mimir string `json:"mimir,omitempty"`

	// loki is the version of Loki, which keeps the logs and the audit log.
	// +optional
	Loki string `json:"loki,omitempty"`

	// grafana is the version of Grafana, which shows them.
	// +optional
	Grafana string `json:"grafana,omitempty"`
}

// RetentionSpec defines retention periods for observability data.
type RetentionSpec struct {
	// metrics retention period (e.g. "30d"), at least a day. Defaults to 30d.
	// +optional
	Metrics string `json:"metrics,omitempty"`
	// logs retention period (e.g. "14d"), at least a day. Defaults to 14d.
	// +optional
	Logs string `json:"logs,omitempty"`
}

// Conditions of a ChoCluster that others read, too: whether the volumes of the monitoring stack have
// room. False means that somebody has to enlarge one before it is full.
const (
	AuditLogHasRoom = "AuditLogHasRoom"
	MetricsHaveRoom = "MetricsHaveRoom"
)

// ChoClusterStatus defines the observed state of ChoCluster.
type ChoClusterStatus struct {
	// conditions represent the current state of the ChoCluster.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// audited is what the audit log already says about this object.
	// +optional
	Audited *AuditedState `json:"audited,omitempty"`

	// rules is what chorister knows about the network policies that close the monitoring stack.
	// +optional
	Rules *NetworkRules `json:"rules,omitempty"`

	// auditLogSince is when chorister began to write into an audit log in this cluster. From then
	// on it doesn't go on without one, unless withoutAuditLog says so.
	// +optional
	AuditLogSince *metav1.Time `json:"auditLogSince,omitempty"`

	// seal shows that chorister itself wrote audited, auditLogSince, written, altered and monitoring.
	// Without it, chorister doesn't go by them.
	// +optional
	Seal string `json:"seal,omitempty"`

	// written is what chorister wrote last of the monitoring stack. Whatever differs from that is
	// from somebody else.
	// +listType=atomic
	// +optional
	Written []WrittenObject `json:"written,omitempty"`

	// altered is what somebody else changed of the monitoring stack, through which the audit log is stored.
	// +listType=atomic
	// +optional
	Altered []AlteredObject `json:"altered,omitempty"`

	// monitoring is what chorister has to remember about the monitoring stack.
	// +optional
	Monitoring *MonitoringRecord `json:"monitoring,omitempty"`

	// phase is the cluster lifecycle state.
	// +optional
	Phase string `json:"phase,omitempty"`

	// requirements is what chorister uses and doesn't install itself, and whether it is
	// there and works.
	// +listType=map
	// +listMapKey=name
	// +optional
	Requirements []RequirementStatus `json:"requirements,omitempty"`

	// cisBenchmark says when kube-bench runs. Nobody collects its results yet.
	// +optional
	CISBenchmark string `json:"cisBenchmark,omitempty"`

	// observabilityReady indicates whether the monitoring stack is operational.
	// +optional
	ObservabilityReady bool `json:"observabilityReady,omitempty"`

	// clusterConnectivity tracks the status of each registered remote cluster.
	// Key is the cluster name, value is "Registered" (nobody has called it) or "Unreachable" with the reason.
	// +optional
	ClusterConnectivity map[string]string `json:"clusterConnectivity,omitempty"`

	// cilium is what the agents of Cilium said about their settings when they started. They
	// say so only at the beginning of their logs, and that is gone after a while.
	// +optional
	Cilium *CiliumStatus `json:"cilium,omitempty"`
}

// MonitoringRecord is what chorister remembers about the monitoring stack.
type MonitoringRecord struct {
	// namespace is where it is. What written says is about the objects there.
	Namespace string `json:"namespace"`

	// auditRetention is how long Loki keeps audit events, for example 730d. It never goes down by itself.
	// +optional
	AuditRetention string `json:"auditRetention,omitempty"`

	// logsOnDisk says that Loki began on its own disk. It stays there, also if there is a bucket later.
	// +optional
	LogsOnDisk bool `json:"logsOnDisk,omitempty"`
}

// CiliumStatus is what chorister remembers about the agents of Cilium that run now.
type CiliumStatus struct {
	// agents are the agents, those with the same settings together.
	// +listType=atomic
	// +optional
	Agents []CiliumAgents `json:"agents,omitempty"`

	// seal shows that chorister itself wrote this. Without it, chorister doesn't go by it.
	// +optional
	Seal string `json:"seal,omitempty"`
}

// CiliumAgents are agents of Cilium that started with the same settings.
type CiliumAgents struct {
	// settings are those that decide what a network policy does. One that an agent didn't
	// list isn't here either.
	Settings map[string]string `json:"settings"`

	// containers says when the container of each agent started, by the beginning of its ID.
	Containers map[string]metav1.Time `json:"containers"`
}

// What Requirements can say about something.
const (
	RequirementWorks      = "Works"
	RequirementMissing    = "Missing"
	RequirementNotWorking = "NotWorking"
	RequirementUnknown    = "Unknown"
)

// RequirementStatus is about one thing that chorister uses and doesn't install itself.
type RequirementStatus struct {
	// name says what it is, for example "stackgres".
	Name string `json:"name"`

	// required says that chorister can't do its work without it. Otherwise only the part
	// doesn't work that the message names.
	// +optional
	Required bool `json:"required,omitempty"`

	// state is what a look at the cluster showed.
	// +kubebuilder:validation:Enum=Works;Missing;NotWorking;Unknown
	State string `json:"state"`

	// message says what is wrong, and what doesn't work because of it.
	// +optional
	Message string `json:"message,omitempty"`

	// commands help to install or repair it, in a version that chorister was built against.
	// +optional
	Commands []string `json:"commands,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoCluster is the Schema for the choclusters API.
// It runs the monitoring stack and has the settings for the whole cluster.
type ChoCluster struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoClusterSpec   `json:"spec,omitempty"`
	Status ChoClusterStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ChoClusterList contains a list of ChoCluster.
type ChoClusterList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoCluster `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoCluster{}, &ChoClusterList{})
}
