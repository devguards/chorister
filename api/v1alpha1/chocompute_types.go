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
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ChoComputeSpec defines the desired state of ChoCompute.
// +kubebuilder:validation:XValidation:rule="self.application == oldSelf.application && self.domain == oldSelf.domain",message="application and domain can't be changed, because what runs is named after them: delete it, and create it where it belongs"
type ChoComputeSpec struct {
	// application is the parent application name.
	Application string `json:"application"`

	// domain is the domain this compute belongs to.
	Domain string `json:"domain"`

	// image is the container image reference.
	Image string `json:"image"`

	// variant is the workload type.
	// +kubebuilder:validation:Enum=long-running;job;cronjob;gpu
	// +kubebuilder:default=long-running
	// +optional
	Variant string `json:"variant,omitempty"`

	// replicas is the desired replica count (for long-running variant).
	// +kubebuilder:default=1
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// port is the primary container port.
	// +optional
	Port *int32 `json:"port,omitempty"`

	// metrics says where the component answers with its metrics, in the format of Prometheus.
	// In production, the collector of chorister's monitoring stack then may ask for that path on
	// that port, and nobody else gets in through this. Without it, nothing opens. Sandboxes stay
	// closed. Only for long-running and gpu.
	// +optional
	Metrics *MetricsSpec `json:"metrics,omitempty"`

	// schedule is the cron schedule (required when variant=cronjob).
	// +optional
	Schedule string `json:"schedule,omitempty"`

	// resources defines explicit CPU/memory requests and limits.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// size has no meaning for a compute yet.
	// Not enforced yet: only resources counts.
	// +optional
	Size string `json:"size,omitempty"`

	// autoscaling defines HPA configuration.
	// Not enforced yet: chorister sets the number of pods back to replicas.
	// +optional
	Autoscaling *AutoscalingSpec `json:"autoscaling,omitempty"`

	// gpu defines GPU resource requirements (for gpu variant).
	// +optional
	GPU *GPUSpec `json:"gpu,omitempty"`

	// env defines environment variables for the container.
	// +optional
	Env []corev1.EnvVar `json:"env,omitempty"`

	// command overrides the container entrypoint.
	// +optional
	Command []string `json:"command,omitempty"`

	// args overrides the container arguments.
	// +optional
	Args []string `json:"args,omitempty"`

	// runAsUser is the user ID the container runs as. Set it for an image that would
	// start as root or that names its user: domains and sandboxes run neither.
	// +kubebuilder:validation:Minimum=1
	// +optional
	RunAsUser *int64 `json:"runAsUser,omitempty"`
}

// MetricsSpec says where a component answers with its metrics.
type MetricsSpec struct {
	// port is the TCP port. It can be the one of the component itself: only requests for path get
	// through to the collector.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`

	// path is what the collector asks for.
	// +kubebuilder:validation:Pattern=`^/[A-Za-z0-9._~/-]*$`
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:default="/metrics"
	// +optional
	Path string `json:"path,omitempty"`
}

// AutoscalingSpec defines horizontal pod autoscaling configuration.
type AutoscalingSpec struct {
	// minReplicas is the lower bound for autoscaling.
	// +kubebuilder:validation:Minimum=1
	MinReplicas int32 `json:"minReplicas"`

	// maxReplicas is the upper bound for autoscaling.
	MaxReplicas int32 `json:"maxReplicas"`

	// targetCPUPercent is the target CPU utilization percentage.
	// +optional
	TargetCPUPercent *int32 `json:"targetCPUPercent,omitempty"`

	// targetMemoryPercent is the target memory utilization percentage.
	// +optional
	TargetMemoryPercent *int32 `json:"targetMemoryPercent,omitempty"`
}

// GPUSpec defines GPU resource requirements.
type GPUSpec struct {
	// count is the number of GPUs required.
	// +kubebuilder:validation:Minimum=1
	Count int `json:"count"`

	// type is the GPU resource name (e.g. "nvidia.com/gpu").
	// +kubebuilder:default="nvidia.com/gpu"
	// +optional
	Type string `json:"type,omitempty"`

	// memory is the minimum GPU memory required.
	// Not enforced yet: any GPU of the type will do.
	// +optional
	Memory *resource.Quantity `json:"memory,omitempty"`
}

// ChoComputeStatus defines the observed state of ChoCompute.
type ChoComputeStatus struct {
	// conditions represent the current state of the ChoCompute resource.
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

	// ready indicates whether the compute resource is fully available.
	// +optional
	Ready bool `json:"ready,omitempty"`

	// readyReplicas is the number of ready replicas.
	// +optional
	ReadyReplicas int32 `json:"readyReplicas,omitempty"`

	// compiledWithRevision is the controller revision that compiled this resource.
	// +optional
	CompiledWithRevision string `json:"compiledWithRevision,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Image",type=string,JSONPath=`.spec.image`
// +kubebuilder:printcolumn:name="Variant",type=string,JSONPath=`.spec.variant`
// +kubebuilder:printcolumn:name="Replicas",type=integer,JSONPath=`.spec.replicas`
// +kubebuilder:printcolumn:name="Ready",type=boolean,JSONPath=`.status.ready`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoCompute is the Schema for the chocomputes API.
type ChoCompute struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoComputeSpec   `json:"spec,omitempty"`
	Status ChoComputeStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ChoComputeList contains a list of ChoCompute.
type ChoComputeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoCompute `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoCompute{}, &ChoComputeList{})
}
