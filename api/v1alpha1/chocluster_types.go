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
	// sizingTemplates defines named resource sizing templates.
	// Not enforced yet: the sizes small, medium and large are fixed in chorister, with other values.
	// +optional
	SizingTemplates map[string]SizingTemplateSet `json:"sizingTemplates,omitempty"`

	// finops defines cost estimation configuration.
	// +optional
	FinOps *FinOpsSpec `json:"finops,omitempty"`

	// gatewayClassName is the GatewayClass of the gateways that chorister makes for what a
	// ChoNetwork publishes. Its controller has to be Cilium: the network policies let nobody
	// else in. Without it, "cilium".
	// +optional
	GatewayClassName string `json:"gatewayClassName,omitempty"`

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

	// cloudProvider says where the monitoring stack finds its buckets for logs, metrics and
	// traces. chorister doesn't make them. Without it the data is on disks of the cluster.
	// +optional
	CloudProvider *CloudProviderSpec `json:"cloudProvider,omitempty"`

	// clusters defines remote clusters for multi-cluster deployments.
	// Each entry registers a cluster with a role and a kubeconfig Secret reference.
	// When empty, the controller operates in single-cluster mode (all resources on the home cluster).
	// +optional
	Clusters []ClusterRegistryEntry `json:"clusters,omitempty"`
}

// ClusterRegistryEntry defines a registered remote cluster for multi-cluster deployments.
type ClusterRegistryEntry struct {
	// name is the cluster identifier (e.g. "sandbox-pool", "prod-cell-1").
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

// CloudProviderSpec says in which cloud the buckets of the monitoring stack are.
type CloudProviderSpec struct {
	// provider is the cloud provider.
	// +kubebuilder:validation:Enum=aws;gcp;azure
	Provider string `json:"provider"`

	// region is the one of the buckets.
	// +optional
	Region string `json:"region,omitempty"`
}

// SizingTemplateSet defines named sizing templates for a resource type.
type SizingTemplateSet struct {
	// templates maps size names (e.g. "small", "medium", "large") to resource definitions.
	Templates map[string]SizingTemplate `json:"templates"`
}

// SizingTemplate defines resource allocations for a named size.
type SizingTemplate struct {
	// +optional
	CPU resource.Quantity `json:"cpu,omitempty"`
	// +optional
	Memory resource.Quantity `json:"memory,omitempty"`
	// +optional
	Storage resource.Quantity `json:"storage,omitempty"`
	// instances is the number of database instances (e.g. 1 for single, 2+ for HA).
	// +optional
	Instances *int32 `json:"instances,omitempty"`
	// replicas is the number of queue/cache replicas.
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`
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

	// versions specifies component versions for the observability stack.
	// +optional
	Versions *ObservabilityVersions `json:"versions,omitempty"`

	// retention defines data retention policies.
	// +optional
	Retention *RetentionSpec `json:"retention,omitempty"`
}

// ObservabilityVersions specifies the version of each observability component.
type ObservabilityVersions struct {
	// +optional
	Alloy string `json:"alloy,omitempty"`
	// +optional
	Mimir string `json:"mimir,omitempty"`
	// +optional
	Loki string `json:"loki,omitempty"`
	// +optional
	Tempo string `json:"tempo,omitempty"`
	// +optional
	Grafana string `json:"grafana,omitempty"`
}

// RetentionSpec defines retention periods for observability data.
type RetentionSpec struct {
	// metrics retention period (e.g. "30d"). Defaults to 30d.
	// +optional
	Metrics string `json:"metrics,omitempty"`
	// logs retention period (e.g. "14d"). Defaults to 14d.
	// +optional
	Logs string `json:"logs,omitempty"`
	// traces retention period (e.g. "7d"). Defaults to 7d.
	// +optional
	Traces string `json:"traces,omitempty"`
}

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
