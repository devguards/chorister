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
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// The image's own login is admin/admin, for whoever gets to Grafana.
func TestGrafanaGetsItsOwnPassword(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	ctx := context.Background()
	again := func() {
		t.Helper()
		if err := r.reconcileObservability(ctx, &choristerv1alpha1.ChoCluster{}, false); err != nil {
			t.Fatal(err)
		}
	}
	login := func() *corev1.Secret {
		t.Helper()
		secret := &corev1.Secret{}
		if err := r.Get(ctx, types.NamespacedName{Name: "grafana-login", Namespace: monitoringNS}, secret); err != nil {
			t.Fatal(err)
		}
		return secret
	}
	hash := func() string { return deployment(t, r, "grafana").Spec.Template.Annotations[podHashAnnotation] }

	first, firstHash := login(), hash()
	password := string(first.Data["password"])
	if len(password) < 24 || string(first.Data["username"]) != "admin" {
		t.Fatalf("a password of %d characters for %q", len(password), first.Data["username"])
	}
	if deploy := deployment(t, r, "grafana"); strings.Contains(deploy.String(), password) {
		t.Error("the password stands in the Deployment, which more people may read than the Secret")
	}
	again()
	if string(login().Data["password"]) != password || hash() != firstHash {
		t.Error("the second look made a new password or restarted Grafana")
	}

	// Grafana reads the password only when it starts.
	if err := r.Delete(ctx, first, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	again()
	if string(login().Data["password"]) == password {
		t.Error("a Secret that was deleted came back with the same password")
	}
	if hash() == firstHash {
		t.Error("Grafana goes on with the old password")
	}
}
