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
	"fmt"
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

const (
	grafanaLoginSecret = "grafana-login" // The admission rule "monitoring" knows this name.
	grafanaLoginDir    = "/etc/grafana-login"
	grafanaConfigMap   = "grafana-config" // The admission rule "monitoring" knows this name too.
	grafanaConfigDir   = "/etc/grafana-config"
	// grafanaDashboardsDir has all files of the ConfigMap, whatever their names, so a dashboard comes and goes without a
	// new start. Grafana takes only *.json there.
	grafanaDashboardsDir = "/etc/grafana-dashboards"
)

// grafanaPaths says where Grafana looks for its files below grafanaConfigDir.
var grafanaPaths = map[string]string{
	"datasources.yaml": "datasources/chorister.yaml",
	"dashboards.yaml":  "dashboards/chorister.yaml",
}

// The audit log is no data source: whoever may use Grafana could read it.
const grafanaDataSources = `apiVersion: 1
datasources:
- name: Mimir
  uid: mimir
  type: prometheus
  access: proxy
  url: http://mimir:9009/prometheus
  isDefault: true
  editable: false
  jsonData:
    prometheusType: Mimir
    httpMethod: POST
    timeInterval: 60s # how often the collector asks
`

const grafanaDashboards = `apiVersion: 1
providers:
- name: chorister
  type: file
  allowUiUpdates: false
  options:
    path: ` + grafanaDashboardsDir + `
`

const dashboardNote = `Metrics that the components in production report themselves, asked for once a minute. Whoever can log in here sees those of **all** applications and domains.

Not here: components without ` + "`metrics`" + ` in their ChoCompute, isolated domains, and sandboxes. A component without a running pod has no line, not a zero. Nobody collects CPU, memory or network traffic.`

// componentsDashboard returns the only dashboard of chorister. It asks Mimir which applications, domains,
// components and metrics there are, so it stays the same when those change.
func componentsDashboard() (string, error) {
	const (
		domain = `application="$application", domain="$domain"`
		chosen = `application="$application",domain="$domain",component=~"$component"`
	)
	mimir := map[string]any{"type": "prometheus", "uid": "mimir"}
	variable := func(name, label, query string, more map[string]any) map[string]any {
		v := map[string]any{"name": name, "label": label, "type": "query", "datasource": mimir,
			"query": query, "definition": query, "refresh": 2, "sort": 1} // 2: also when the time changes
		maps.Copy(v, more)
		return v
	}
	chart := func(id, x, y int, title, description, query string, fields map[string]any) map[string]any {
		defaults := map[string]any{"color": map[string]any{"mode": "palette-classic-by-name"},
			"custom": map[string]any{"lineWidth": 2, "fillOpacity": 0, "showPoints": "auto"}}
		maps.Copy(defaults, fields)
		return map[string]any{
			"id": id, "type": "timeseries", "title": title, "description": description, "datasource": mimir,
			"gridPos":     map[string]any{"x": x, "y": y, "w": 12, "h": 9},
			"targets":     []any{map[string]any{"refId": "A", "datasource": mimir, "expr": query, "legendFormat": "__auto", "range": true}},
			"fieldConfig": map[string]any{"defaults": defaults, "overrides": []any{}},
			"options": map[string]any{"legend": map[string]any{"showLegend": true, "displayMode": "table", "placement": "bottom", "calcs": []string{"lastNotNull"}},
				"tooltip": map[string]any{"mode": "multi", "sort": "desc"}},
		}
	}
	pods := map[string]any{"min": 0, "decimals": 0}
	dashboard, err := json.MarshalIndent(map[string]any{
		"uid": "chorister-components", "title": "Components", "tags": []string{"chorister"},
		"schemaVersion": 39, "editable": false, "refresh": "1m",
		"time": map[string]any{"from": "now-6h", "to": "now"},
		"templating": map[string]any{"list": []any{
			variable("application", "Application", `label_values(up, application)`, nil),
			variable("domain", "Domain", `label_values(up{application="$application"}, domain)`, nil),
			variable("component", "Component", `label_values(up{`+domain+`}, component)`,
				map[string]any{"multi": true, "includeAll": true, "current": map[string]any{"text": "All", "value": "$__all"}}),
			// The collector itself adds "up" and "scrape_...".
			variable("metric", "Metric", `label_values({`+chosen+`}, __name__)`, map[string]any{"regex": `/^(?!up$|scrape_)/`}),
		}},
		"panels": []any{
			chart(1, 0, 0, "Pods that answer", "Pods that gave the collector their metrics.",
				`sum by (component) (up{`+chosen+`})`, pods),
			chart(2, 12, 0, "Pods that don't answer", "Pods that run, but didn't give the collector their metrics. The reason can be the pod, or a wrong port or path in metrics.",
				`count by (component) (up{`+chosen+`}) - sum by (component) (up{`+chosen+`})`, pods),
			chart(3, 0, 9, "$metric, as reported", "What each pod says, unchanged. A counter only goes up, until the pod starts again.",
				`{__name__="$metric",`+chosen+`}`, nil),
			chart(4, 12, 9, "$metric, increase per second", "Only for counters, by their name: it ends with _total, _count, _sum or _bucket.",
				`rate({__name__="$metric",__name__=~".+_(total|count|sum|bucket)",`+chosen+`}[$__rate_interval])`, map[string]any{"noValue": "Not a counter, or no data"}),
			map[string]any{"id": 5, "type": "text", "title": "What this shows", "gridPos": map[string]any{"x": 0, "y": 18, "w": 24, "h": 5},
				"options": map[string]any{"mode": "markdown", "content": dashboardNote}},
		},
	}, "", "  ")
	return string(dashboard), err
}

// reconcileGrafanaConfig writes the data source and the dashboards of Grafana to their ConfigMap, and returns what
// Grafana reads only at its start. It looks for dashboards again every few seconds.
func (r *ChoClusterReconciler) reconcileGrafanaConfig(ctx context.Context, m *maker, cluster *choristerv1alpha1.ChoCluster, namespace string) (string, error) {
	dashboard, err := componentsDashboard()
	if err != nil {
		return "", err
	}
	files := map[string]string{"datasources.yaml": grafanaDataSources, "dashboards.yaml": grafanaDashboards, "components.json": dashboard}
	if err := r.addDashboards(ctx, &cluster.Status.Conditions, cluster.Generation, files); err != nil {
		return "", err
	}
	return m.putConfig(ctx, grafanaDataSources+grafanaDashboards, stackConfigMap(namespace, grafanaConfigMap, "grafana", files))
}

// ensureGrafanaLogin makes the Secret with the login of Grafana's administrator, and returns which
// one it is. That gets into the status of the ChoCluster as a hash, so it is nothing of the password. The image's own login is admin/admin.
//
// Grafana reads it only at its start, and has no volume. So an administrator gets a new password by
// deleting the Secret: chorister makes another one and starts Grafana again.
func (r *ChoClusterReconciler) ensureGrafanaLogin(ctx context.Context, namespace string) (string, error) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: grafanaLoginSecret, Namespace: namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		metav1.SetMetaDataLabel(&secret.ObjectMeta, clusterLabelManagedBy, "chocluster")
		metav1.SetMetaDataLabel(&secret.ObjectMeta, clusterLabelComponent, "grafana")
		if len(secret.Data["password"]) > 0 {
			return nil
		}
		password, err := generatePassword(24)
		if err != nil {
			return err
		}
		secret.Data = map[string][]byte{"username": []byte("admin"), "password": []byte(password)}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("make the login of Grafana: %w", err)
	}
	return string(secret.UID) + "." + secret.ResourceVersion, nil
}

// grafanaPod returns the pod that shows the metrics. It gets no token for the Kubernetes API.
func grafanaPod(image string) corev1.PodSpec {
	pod := componentPod("grafana", image)
	pod.AutomountServiceAccountToken = ptr.To(false)
	pod.Containers[0].Env = []corev1.EnvVar{
		{Name: "GF_SECURITY_ADMIN_USER__FILE", Value: grafanaLoginDir + "/username"},
		{Name: "GF_SECURITY_ADMIN_PASSWORD__FILE", Value: grafanaLoginDir + "/password"},
		{Name: "GF_AUTH_ANONYMOUS_ENABLED", Value: "false"},
		{Name: "GF_USERS_ALLOW_SIGN_UP", Value: "false"},
		{Name: "GF_PATHS_PROVISIONING", Value: grafanaConfigDir},
		// Otherwise each start fetches the newest version of some plugins from grafana.com and runs them.
		{Name: "GF_PLUGINS_PREINSTALL_DISABLED", Value: "true"},
		// The same for what Grafana sends there or asks there by itself: counters of its use, new
		// versions, news, and keys for plugins that nobody has here.
		{Name: "GF_ANALYTICS_REPORTING_ENABLED", Value: "false"},
		{Name: "GF_ANALYTICS_CHECK_FOR_UPDATES", Value: "false"},
		{Name: "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES", Value: "false"},
		{Name: "GF_NEWS_NEWS_FEED_ENABLED", Value: "false"},
		{Name: "GF_PLUGINS_PUBLIC_KEY_RETRIEVAL_DISABLED", Value: "true"},
		// Otherwise a hash of each person's address goes to gravatar.com, for a picture.
		{Name: "GF_SECURITY_DISABLE_GRAVATAR", Value: "true"},
	}
	mountConfig(&pod, grafanaConfigMap, grafanaConfigDir)
	for _, file := range slices.Sorted(maps.Keys(grafanaPaths)) {
		files := pod.Volumes[0].ConfigMap
		files.Items = append(files.Items, corev1.KeyToPath{Key: file, Path: grafanaPaths[file]})
	}
	pod.Volumes = append(pod.Volumes, corev1.Volume{Name: "dashboards", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
		LocalObjectReference: corev1.LocalObjectReference{Name: grafanaConfigMap}}}})
	pod.Containers[0].VolumeMounts = append(pod.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "dashboards", MountPath: grafanaDashboardsDir, ReadOnly: true})
	pod.Volumes = append(pod.Volumes, corev1.Volume{Name: "login", VolumeSource: corev1.VolumeSource{
		Secret: &corev1.SecretVolumeSource{SecretName: grafanaLoginSecret}}})
	pod.Containers[0].VolumeMounts = append(pod.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "login", MountPath: grafanaLoginDir, ReadOnly: true})
	return pod
}
