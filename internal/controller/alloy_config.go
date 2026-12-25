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
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const (
	alloyConfigMap  = "alloy-config" // The admission rule "monitoring" knows this name.
	alloyConfigFile = "config.alloy"
	alloyConfigDir  = "/etc/alloy"
)

// alloyConfig returns what the collector does: it asks each component for its metrics once a minute
// and sends them to Mimir. It finds the pods by the DNS name of a Service without an address of its
// own, so it needs nothing from the Kubernetes API.
//
// The labels say where the metrics come from. If a component sends labels with the same names,
// they get the prefix "exported_", so it can't pass for another one. Alloy follows no redirect: a
// component could send it to an address that only the collector reaches.
func alloyConfig(computes []choristerv1alpha1.ChoCompute, clusterDomain string) string {
	// Their order in a list means nothing, and any other text restarts the collector.
	slices.SortFunc(computes, func(a, b choristerv1alpha1.ChoCompute) int {
		return cmp.Or(strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Name, b.Name))
	})
	var config strings.Builder
	config.WriteString(`prometheus.remote_write "mimir" {
	endpoint {
		url = "http://mimir:9009/api/v1/push"
	}
}
`)
	for i := range computes {
		compute := &computes[i]
		fmt.Fprintf(&config, `
discovery.dns "component_%[1]d" {
	names = [%[2]q]
	type  = "A"
	port  = %[3]d
}

discovery.relabel "component_%[1]d" {
	targets = discovery.dns.component_%[1]d.targets
	rule {
		target_label = "application"
		replacement  = %[4]q
	}
	rule {
		target_label = "domain"
		replacement  = %[5]q
	}
	rule {
		target_label = "component"
		replacement  = %[6]q
	}
}

prometheus.scrape "component_%[1]d" {
	targets          = discovery.relabel.component_%[1]d.output
	forward_to       = [prometheus.remote_write.mimir.receiver]
	job_name         = %[7]q
	metrics_path     = %[8]q
	follow_redirects = false
}
`, i, compiler.MetricsService(compute.Name)+"."+compute.Namespace+".svc."+clusterDomain, compute.Spec.Metrics.Port,
			compute.Spec.Application, compute.Spec.Domain, compute.Name, compute.Namespace+"/"+compute.Name, compute.Spec.Metrics.Path)
	}
	return config.String()
}

// collected returns the components that let the collector in, those of an isolated domain not.
func (r *ChoClusterReconciler) collected(ctx context.Context, collector string) ([]choristerv1alpha1.ChoCompute, error) {
	metrics, err := compiler.ReadMetrics(ctx, r.Client)
	if err != nil || len(metrics.Computes) == 0 {
		return nil, err
	}
	metrics.Collector = collector // The cache may not have the namespace yet.
	owners, err := ownership.ListOwners(ctx, r.Client)
	if err != nil {
		return nil, err
	}
	apps := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, apps); err != nil {
		return nil, fmt.Errorf("find the components with metrics: %w", err)
	}
	var computes []choristerv1alpha1.ChoCompute
	for i := range apps.Items {
		app := &apps.Items[i]
		for _, domain := range app.Spec.Domains {
			if owners.HasDomain(app, domain.Name) && !app.IsIsolated(domain.Name) {
				computes = append(computes, metrics.Of(app, domain.Name)...)
			}
		}
	}
	return computes, nil
}

// metricsChanged lets events through that change who has metrics, or where.
var metricsChanged = predicate.Funcs{
	CreateFunc: func(e event.CreateEvent) bool { return metricsOf(e.Object) != nil },
	DeleteFunc: func(e event.DeleteEvent) bool { return metricsOf(e.Object) != nil },
	UpdateFunc: func(e event.UpdateEvent) bool {
		return !equality.Semantic.DeepEqual(metricsOf(e.ObjectOld), metricsOf(e.ObjectNew))
	},
	GenericFunc: func(event.GenericEvent) bool { return false },
}

func metricsOf(object client.Object) *choristerv1alpha1.MetricsSpec {
	compute, ok := object.(*choristerv1alpha1.ChoCompute)
	if !ok {
		return nil
	}
	return compute.Spec.Metrics
}

// reconcileAlloyConfig writes the configuration of the collector to its ConfigMap and returns it.
func (r *ChoClusterReconciler) reconcileAlloyConfig(ctx context.Context, namespace string) (string, error) {
	computes, err := r.collected(ctx, namespace)
	if err != nil {
		return "", err
	}
	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return "", err
	}
	config := alloyConfig(computes, dns.ClusterDomain)
	return config, r.ensureConfigMap(ctx, namespace, alloyConfigMap, "alloy", map[string]string{alloyConfigFile: config})
}

// ensureConfigMap writes a ConfigMap for a part of the monitoring stack.
func (r *ChoClusterReconciler) ensureConfigMap(ctx context.Context, namespace, name, component string, files map[string]string) error {
	return ensureUnstructured(ctx, r.Client, toUnstructured(&corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace,
			Labels: map[string]string{clusterLabelManagedBy: "chocluster", clusterLabelComponent: component}},
		Data: files,
	}))
}

// alloyPod returns the pod that collects the metrics. It gets no token for the Kubernetes API.
func alloyPod(image string) corev1.PodSpec {
	// The image's own arguments, plus an address others can reach.
	pod := componentPod("alloy", image, "run", alloyConfigDir+"/"+alloyConfigFile, "--storage.path=/var/lib/alloy/data",
		"--server.http.listen-addr=0.0.0.0:12345", "--disable-reporting")
	pod.AutomountServiceAccountToken = ptr.To(false)
	mountConfig(&pod, alloyConfigMap, alloyConfigDir)
	return pod
}

// mountConfig puts the files of a ConfigMap into a directory of the only container.
func mountConfig(pod *corev1.PodSpec, name, dir string) {
	pod.Volumes = append(pod.Volumes, corev1.Volume{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
		LocalObjectReference: corev1.LocalObjectReference{Name: name}}}})
	pod.Containers[0].VolumeMounts = append(pod.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "config", MountPath: dir, ReadOnly: true})
}
