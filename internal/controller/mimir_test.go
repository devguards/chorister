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
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Mimir writes below its working directory. If that isn't the volume, all metrics go with the pod:
// without a bucket for good, and with one those of the last hours, which aren't in it yet.
func TestMimirWritesToItsVolume(t *testing.T) {
	for _, provider := range []string{"", "aws"} {
		spec := choristerv1alpha1.ChoClusterSpec{}
		if provider != "" {
			spec.CloudProvider = &choristerv1alpha1.CloudProviderSpec{Provider: provider}
		}
		pod := deployment(t, deployStack(t, spec), "mimir").Spec.Template.Spec
		mounts := map[string]string{}
		for _, m := range pod.Containers[0].VolumeMounts {
			mounts[m.MountPath] = m.Name
		}
		volume, dir := mounts[pod.Containers[0].WorkingDir], pod.Containers[0].WorkingDir
		kept := false
		for _, v := range pod.Volumes {
			kept = kept || v.Name == volume && v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == "mimir-data"
		}
		if !kept {
			t.Errorf("provider %q: Mimir writes to %q, which isn't on a volume that stays", provider, dir)
		}
	}
}

// While the audit log doesn't work, chorister makes only what the log needs.
func TestMimirGetsNoVolumeBeforeTheAuditLogWorks(t *testing.T) {
	ctx := context.Background()
	r := newLokiReconciler(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "test"}})
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
	claim := func(name string) error {
		return r.Get(ctx, types.NamespacedName{Name: name, Namespace: monitoringNS}, &corev1.PersistentVolumeClaim{})
	}
	if err := r.reconcileObservability(ctx, cluster, true); err != nil {
		t.Fatal(err)
	}
	if err := claim("loki-data"); err != nil {
		t.Error(err)
	}
	if err := claim("mimir-data"); !errors.IsNotFound(err) {
		t.Errorf("mimir-data before the audit log works: %v", err)
	}
	if err := r.reconcileObservability(ctx, cluster, false); err != nil {
		t.Fatal(err)
	}
	if err := claim("mimir-data"); err != nil {
		t.Error(err)
	}
}
