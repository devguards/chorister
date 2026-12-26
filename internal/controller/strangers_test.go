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

package controller

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

// podOf returns the template of a StatefulSet, and a pod as Kubernetes makes one of it.
func podOf() (*corev1.Pod, *corev1.PodSpec) {
	template := &corev1.PodSpec{
		SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(true)},
		Containers: []corev1.Container{{Name: "main", Image: "good:1", Command: []string{"serve"}, Env: []corev1.EnvVar{{Name: "A", Value: "1"}},
			VolumeMounts:    []corev1.VolumeMount{{Name: "data", MountPath: "/data"}},
			SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: ptr.To(false)}}},
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "db-0"}, Spec: *template.DeepCopy()}
	spec := &pod.Spec
	spec.ServiceAccountName, spec.DeprecatedServiceAccount, spec.NodeName, spec.Hostname, spec.Subdomain = "default", "default", "n1", "db-0", "db"
	spec.DNSPolicy, spec.EnableServiceLinks, spec.Priority = corev1.DNSClusterFirst, ptr.To(true), ptr.To(int32(0))
	spec.Tolerations = []corev1.Toleration{{Key: "node.kubernetes.io/not-ready"}}
	spec.Volumes = []corev1.Volume{
		{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-db-0"}}},
		{Name: "kube-api-access-x2x4z", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{DefaultMode: ptr.To(int32(420)), Sources: []corev1.VolumeProjection{
			{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token", ExpirationSeconds: ptr.To(int64(3607))}},
			{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "kube-root-ca.crt"}}},
			{DownwardAPI: &corev1.DownwardAPIProjection{}}}}}},
	}
	main := &spec.Containers[0]
	main.VolumeMounts = append(main.VolumeMounts, corev1.VolumeMount{Name: "kube-api-access-x2x4z", MountPath: accountPath, ReadOnly: true})
	main.TerminationMessagePath = "/dev/termination-log"
	return pod, template
}

func TestAddedToPod(t *testing.T) {
	for want, change := range map[string]func(p *corev1.PodSpec, c *corev1.Container){
		"":                         func(*corev1.PodSpec, *corev1.Container) {},
		"containers[main].image":   func(_ *corev1.PodSpec, c *corev1.Container) { c.Image = "evil:1" },
		"containers[main].command": func(_ *corev1.PodSpec, c *corev1.Container) { c.Command = []string{"steal"} },
		"containers[main].env[B]": func(_ *corev1.PodSpec, c *corev1.Container) {
			c.Env = append(c.Env, corev1.EnvVar{Name: "B", Value: "2"})
		},
		"containers[main].env[A].value": func(_ *corev1.PodSpec, c *corev1.Container) { c.Env[0].Value = "2" },
		"containers[main].envFrom":      func(_ *corev1.PodSpec, c *corev1.Container) { c.EnvFrom = []corev1.EnvFromSource{{Prefix: "X"}} },
		"containers[main].securityContext.privileged": func(_ *corev1.PodSpec, c *corev1.Container) {
			c.SecurityContext.Privileged = ptr.To(true)
		},
		"containers[main].volumeMounts[agent], volumes[agent]": func(p *corev1.PodSpec, c *corev1.Container) {
			p.Volumes = append(p.Volumes, corev1.Volume{Name: "agent", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "agent", MountPath: "/agent"})
		},
		"containers[mesh]": func(p *corev1.PodSpec, _ *corev1.Container) {
			p.Containers = append(p.Containers, corev1.Container{Name: "mesh"})
		},
		"initContainers[setup]": func(p *corev1.PodSpec, _ *corev1.Container) { p.InitContainers = []corev1.Container{{Name: "setup"}} },
		"ephemeralContainers[debugger-1234]": func(p *corev1.PodSpec, _ *corev1.Container) {
			p.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debugger-1234"}}}
		},
		"serviceAccountName": func(p *corev1.PodSpec, _ *corev1.Container) { p.ServiceAccountName = "admin" },
		"hostNetwork":        func(p *corev1.PodSpec, _ *corev1.Container) { p.HostNetwork = true },
		"hostAliases":        func(p *corev1.PodSpec, _ *corev1.Container) { p.HostAliases = []corev1.HostAlias{{IP: "10.0.0.1"}} },
		"volumes[data]": func(p *corev1.PodSpec, _ *corev1.Container) {
			p.Volumes[0].PersistentVolumeClaim.ClaimName = "data-other-0"
		},
		// What only looks like the volume with the token of the pod.
		"containers[main].volumeMounts[kube-api-access-x2x4z], volumes[kube-api-access-x2x4z]": func(p *corev1.PodSpec, _ *corev1.Container) {
			p.Volumes[1].VolumeSource = corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}
		},
		"containers[main].volumeMounts[kube-api-access-x2x4z]": func(_ *corev1.PodSpec, c *corev1.Container) { c.VolumeMounts[1].MountPath = "/bin" },
	} {
		pod, template := podOf()
		change(&pod.Spec, &pod.Spec.Containers[0])
		got, err := addedToPod(pod, kindStatefulSet, template)
		if err != nil || strings.Join(namesOf(got), ", ") != want {
			t.Errorf("got %q, %v, want %q", strings.Join(namesOf(got), ", "), err, want)
		}
	}
}
