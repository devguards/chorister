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

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

const monitoringNS = "cho-monitoring"

// newLokiReconciler returns a reconciler on a stand-in for the API server.
func newLokiReconciler(t *testing.T, objects ...client.Object) *ChoClusterReconciler {
	t.Helper()
	scheme := clientgoscheme.Scheme
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return &ChoClusterReconciler{
		Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithStatusSubresource(&choristerv1alpha1.ChoCluster{}, &choristerv1alpha1.ChoCache{}, &choristerv1alpha1.ChoQueue{}).
			WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
				o.SetUID(uuid.NewUUID()) // as the API server does it
				return c.Create(ctx, o, opts...)
			}}).Build(),
		Scheme:      scheme,
		AuditLogger: audit.NewNoopLogger(),
	}
}

// reconcileStack runs the observability part for a cluster, which chorister saves the status of.
func reconcileStack(ctx context.Context, r *ChoClusterReconciler, cluster *choristerv1alpha1.ChoCluster, onlyLoki bool) error {
	there := &choristerv1alpha1.ChoCluster{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(cluster), there); errors.IsNotFound(err) {
		there = cluster.DeepCopy()
		there.ResourceVersion, there.Status = "", choristerv1alpha1.ChoClusterStatus{}
		if err := r.Create(ctx, there); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if cluster.UID != there.UID {
		cluster.UID, cluster.Status = there.UID, there.Status
	}
	cluster.ResourceVersion = there.ResourceVersion
	if err := r.reconcileObservability(ctx, cluster, onlyLoki); err != nil {
		return err
	}
	return r.Status().Update(ctx, cluster)
}

func deployStack(t *testing.T, spec choristerv1alpha1.ChoClusterSpec) *ChoClusterReconciler {
	t.Helper()
	r := newLokiReconciler(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "test"}})
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}, Spec: spec}
	if err := reconcileStack(context.Background(), r, cluster, false); err != nil {
		t.Fatal(err)
	}
	return r
}

func appKeeping(name, auditRetention string) *choristerv1alpha1.ChoApplication {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}}
	app.Spec.Policy.AuditRetention = auditRetention
	return app
}

type lokiSettings struct {
	Server struct {
		Receives int `json:"grpc_server_max_recv_msg_size"`
		Sends    int `json:"grpc_server_max_send_msg_size"`
	} `json:"server"`
	Ingester struct {
		WAL struct {
			CheckpointDuration string `json:"checkpoint_duration"`
		} `json:"wal"`
	} `json:"ingester"`
	Schema struct {
		Configs []struct {
			ObjectStore string `json:"object_store"`
		} `json:"configs"`
	} `json:"schema_config"`
	Compactor struct {
		RetentionEnabled bool `json:"retention_enabled"`
	} `json:"compactor"`
	Limits struct {
		SplitQueries    string `json:"split_queries_by_interval"`
		RetentionPeriod string `json:"retention_period"`
		RetentionStream []struct {
			Selector string `json:"selector"`
			Period   string `json:"period"`
		} `json:"retention_stream"`
	} `json:"limits_config"`
}

// reconcileLoki runs the observability part and returns what Loki is told, and
// the hash that restarts it.
func reconcileLoki(t *testing.T, r *ChoClusterReconciler, cluster *choristerv1alpha1.ChoCluster) (lokiSettings, string) {
	t.Helper()
	ctx := context.Background()
	if err := reconcileStack(ctx, r, cluster, false); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{Name: lokiConfigMap, Namespace: monitoringNS}, cm); err != nil {
		t.Fatal(err)
	}
	var settings lokiSettings
	if err := yaml.Unmarshal([]byte(cm.Data[lokiConfigFile]), &settings); err != nil {
		t.Fatal(err)
	}
	if len(settings.Limits.RetentionStream) != 1 || len(settings.Schema.Configs) != 1 {
		t.Fatalf("want one stream rule and one schema, got:\n%s", cm.Data[lokiConfigFile])
	}
	return settings, lokiDeployment(t, r).Spec.Template.Annotations[podHashAnnotation]
}

func lokiDeployment(t *testing.T, r *ChoClusterReconciler) *appsv1.Deployment {
	t.Helper()
	return deployment(t, r, "loki")
}

func deployment(t *testing.T, r *ChoClusterReconciler, name string) *appsv1.Deployment {
	t.Helper()
	deploy := &appsv1.Deployment{}
	if err := r.Get(context.Background(), types.NamespacedName{Name: name, Namespace: monitoringNS}, deploy); err != nil {
		t.Fatal(err)
	}
	return deploy
}

func TestLokiKeepsAuditEventsAsLongAsAnyApplicationAsks(t *testing.T) {
	long := appKeeping("bank", "7y")
	r := newLokiReconciler(t, appKeeping("shop", "90d"), appKeeping("typo", "9 years"))
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
	cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Retention: &choristerv1alpha1.RetentionSpec{Logs: "3d"}}

	got, hash := reconcileLoki(t, r, cluster)
	if !got.Compactor.RetentionEnabled || got.Limits.RetentionPeriod != "3d" {
		t.Errorf("logs: got %+v, want retention switched on and 3d", got)
	}
	if got.Ingester.WAL.CheckpointDuration != "1m" {
		t.Errorf("after its disk was full, chorister waits for two checkpoints of Loki, and they are %q apart", got.Ingester.WAL.CheckpointDuration)
	}
	if got.Limits.SplitQueries != "24h" {
		t.Errorf("Loki reads periods of %q, want days: by the hour, a quarter of audit log takes ten times as long", got.Limits.SplitQueries)
	}
	rule := got.Limits.RetentionStream[0]
	if rule.Selector != `{job="chorister-audit"}` || rule.Period != "730d" {
		t.Errorf("audit rule %+v, want two years for the audit stream", rule)
	}

	if err := r.Create(context.Background(), long); err != nil {
		t.Fatal(err)
	}
	got, longHash := reconcileLoki(t, r, cluster)
	if p := got.Limits.RetentionStream[0].Period; p != "2555d" {
		t.Errorf("audit retention %s, want 2555d", p)
	}
	if longHash == hash {
		t.Error("a running Loki doesn't get the new configuration")
	}

	// The evidence about an application outlives the application.
	if err := r.Delete(context.Background(), long); err != nil {
		t.Fatal(err)
	}
	got, afterHash := reconcileLoki(t, r, cluster)
	if p := got.Limits.RetentionStream[0].Period; p != "2555d" {
		t.Errorf("audit retention %s after the application was deleted, want 2555d", p)
	}
	if afterHash != longHash {
		t.Error("Loki restarts although nothing changed")
	}

	// Never shorter than the other logs.
	cluster.Spec.Observability.Retention.Logs = "10y"
	if got, _ = reconcileLoki(t, r, cluster); got.Limits.RetentionStream[0].Period != "3650d" {
		t.Errorf("audit rule %+v, want 3650d like the logs", got.Limits.RetentionStream[0])
	}
}

// Somebody who changes the kind of the applications can put a value into them, or take one out,
// without an edit.
func TestLokiGoesByNoRetentionThatNobodyWrote(t *testing.T) {
	ctx := context.Background()
	without := func(wrote, reads string) *choristerv1alpha1.ChoApplication {
		app := appKeeping("bank", wrote)
		app.Status.Audited = &choristerv1alpha1.AuditedState{SpecKind: kindOf(app).version, SpecParts: specHashes(app)}
		app.Spec.Policy.AuditRetention = reads
		return app
	}
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
	for name, tt := range map[string]struct{ wrote, reads, want string }{
		"put in":        {"", "90y", "2555d"},
		"taken out":     {"7y", "", "2555d"},
		"another field": {"8y", "8y", "2920d"},
	} {
		r := newLokiReconciler(t, appKeeping("other", "7y"))
		reconcileLoki(t, r, cluster)
		app := without(tt.wrote, tt.reads)
		app.Spec.Policy.ArchiveRetention = "1y"
		if err := r.Create(ctx, app); err != nil {
			t.Fatal(err)
		}
		if got, _ := reconcileLoki(t, r, cluster); got.Limits.RetentionStream[0].Period != tt.want {
			t.Errorf("%s: Loki keeps the audit log for %s, want %s", name, got.Limits.RetentionStream[0].Period, tt.want)
		}
	}

	r := newLokiReconciler(t, without("7y", ""))
	if err := reconcileStack(ctx, r, cluster, false); err == nil || !strings.Contains(err.Error(), "nobody knows how long") {
		t.Errorf("with nothing that says what it was: %v", err)
	}
	if err := r.Get(ctx, types.NamespacedName{Name: lokiConfigMap, Namespace: monitoringNS}, &corev1.ConfigMap{}); !errors.IsNotFound(err) {
		t.Errorf("Loki got a configuration that deletes too early: %v", err)
	}
}

func TestLokiRefusesRetentionItCannotStartWith(t *testing.T) {
	for _, logs := range []string{"two weeks", "0", "12h", "-3d"} {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Retention: &choristerv1alpha1.RetentionSpec{Logs: logs}}
		if err := reconcileStack(context.Background(), newLokiReconciler(t), cluster, false); err == nil {
			t.Errorf("retention.logs %q was accepted", logs)
		}
	}
}

// On a busy node a pod without a request for CPU stands still, and chorister with it.
// A page of the audit log can have 1000 lines of 64 KB.
func TestLokiSendsLongEvents(t *testing.T) {
	config, err := lokiConfig(objectStorage{}, day, day)
	if err != nil {
		t.Fatal(err)
	}
	var settings lokiSettings
	if err := yaml.Unmarshal([]byte(config), &settings); err != nil {
		t.Fatal(err)
	}
	if page := 1000 * 64 << 10; settings.Server.Receives < page || settings.Server.Sends < page {
		t.Errorf("a page has no room: %+v", settings.Server)
	}
}

func TestLokiHasAShareOfTheNode(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	requests := lokiDeployment(t, r).Spec.Template.Spec.Containers[0].Resources.Requests
	if requests.Cpu().IsZero() || requests.Memory().IsZero() {
		t.Errorf("Loki asks for %v, want CPU and memory", requests)
	}
}

func TestLokiStorage(t *testing.T) {
	for provider, want := range map[string]string{"": "filesystem", "aws": "s3", "gcp": "gcs", "azure": "filesystem"} {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
		if provider != "" {
			cluster.Spec.CloudProvider = &choristerv1alpha1.CloudProviderSpec{Provider: provider}
		}
		got, _ := reconcileLoki(t, newLokiReconciler(t), cluster)
		if store := got.Schema.Configs[0].ObjectStore; store != want {
			t.Errorf("provider %q: %s, want %s", provider, store, want)
		}
	}
}

func TestLokiStaysOnItsDiskWhenABucketComesLater(t *testing.T) {
	r := newLokiReconciler(t)
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
	reconcileLoki(t, r, cluster)
	cluster.Spec.CloudProvider = &choristerv1alpha1.CloudProviderSpec{Provider: "aws"}
	if got, _ := reconcileLoki(t, r, cluster); got.Schema.Configs[0].ObjectStore != "filesystem" {
		t.Error("Loki moved to an empty bucket and lost sight of the audit log on its disk")
	}
}

// Installs from before the configuration file have a Loki that can't start.
func TestLokiOfAnOlderInstallIsRepaired(t *testing.T) {
	old := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "loki", Namespace: monitoringNS}}
	old.Spec.Template.Spec.Containers = []corev1.Container{{
		Name: "loki", Image: "grafana/loki:3.5.5", Args: []string{"-config.expand-env=true", "-limits.retention-period=14d"},
	}}
	r := newLokiReconciler(t, old)
	reconcileLoki(t, r, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}})
	args := lokiDeployment(t, r).Spec.Template.Spec.Containers[0].Args
	if len(args) != 1 || args[0] != "-config.file=/etc/loki/loki.yaml" {
		t.Errorf("args %v, want only the configuration file", args)
	}
}

func TestAuditRetentionOfAnApplicationReachesTheCluster(t *testing.T) {
	r := newLokiReconciler(t, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}})
	if got := r.allClusters(context.Background(), nil); len(got) != 1 || got[0].Name != "c" {
		t.Errorf("requests %v, want the one cluster", got)
	}
	update := func(before, after string) bool {
		return auditRetentionChanged.Update(event.UpdateEvent{ObjectOld: appKeeping("a", before), ObjectNew: appKeeping("a", after)})
	}
	if !update("90d", "7y") || update("90d", "90d") {
		t.Error("only a changed audit retention should reconcile the cluster")
	}
}
