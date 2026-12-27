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
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
		if err := reconcileStack(ctx, r, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}, false); err != nil {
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

type shownDashboard struct {
	Panels []struct {
		Title      string `json:"title"`
		Type       string `json:"type"`
		Datasource struct {
			UID string `json:"uid"`
		} `json:"datasource"`
		Targets []struct {
			Expr string `json:"expr"`
		} `json:"targets"`
	} `json:"panels"`
	Templating struct {
		List []struct {
			Name  string `json:"name"`
			Query string `json:"query"`
		} `json:"list"`
	} `json:"templating"`
}

// grafanaFiles returns what the ConfigMap of Grafana holds, and its dashboard.
func grafanaFiles(t *testing.T, r *ChoClusterReconciler) (map[string]string, shownDashboard) {
	t.Helper()
	config := &corev1.ConfigMap{}
	if err := r.Get(context.Background(), types.NamespacedName{Name: "grafana-config", Namespace: monitoringNS}, config); err != nil {
		t.Fatal(err)
	}
	var dashboard shownDashboard
	if err := json.Unmarshal([]byte(config.Data["components.json"]), &dashboard); err != nil {
		t.Fatal(err)
	}
	return config.Data, dashboard
}

// A panel without a query shows nothing, and looks as if there were nothing to show.
func TestGrafanaAsksMimirForEachPanel(t *testing.T) {
	files, dashboard := grafanaFiles(t, deployStack(t, choristerv1alpha1.ChoClusterSpec{}))
	source := files["datasources.yaml"]
	if !strings.Contains(source, "uid: mimir") || !strings.Contains(source, "http://mimir:9009/prometheus") || strings.Contains(source, "loki") {
		t.Errorf("Grafana needs Mimir and nothing else, has:\n%s", source)
	}
	charts := 0
	for _, panel := range dashboard.Panels {
		if panel.Type == "text" {
			continue
		}
		charts++
		if panel.Datasource.UID != "mimir" || len(panel.Targets) == 0 {
			t.Errorf("%s: asks %q %d questions", panel.Title, panel.Datasource.UID, len(panel.Targets))
		}
		for _, target := range panel.Targets {
			// Otherwise it adds up what belongs to different applications.
			for _, label := range []string{`application="$application"`, `domain="$domain"`, `component=~"$component"`} {
				if !strings.Contains(target.Expr, label) {
					t.Errorf("%s: %s lacks %s", panel.Title, target.Expr, label)
				}
			}
		}
	}
	if charts == 0 {
		t.Error("no charts")
	}
}
