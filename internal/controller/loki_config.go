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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	lokiConfigMap  = "loki-config"
	lokiConfigFile = "loki.yaml"
	lokiConfigDir  = "/etc/loki"
	lokiDataDir    = "/loki"

	// lokiVolumeSize is the size of the volume Loki writes to. With a bucket it still needs one:
	// events stay on the disk for up to two hours before they go there. So do Mimir's metrics.
	lokiVolumeSize = "10Gi"

	// mimirVolumeSize holds 30 days of the most that Mimir takes with its default limit: 150000
	// series, a value a minute, one to two bytes each (Prometheus' documentation), so up to 13 GB.
	// The rest is for what it hasn't packed yet, and for old and new files while it packs.
	mimirVolumeSize = "20Gi"
	mimirDataDir    = "/data"

	lokiMessageSize = 100 << 20

	// monitoringUser is the user and group of Loki's image. Mimir's has none of its own.
	monitoringUser = int64(10001)

	// auditRetentionAnnotation, on Loki's ConfigMap, says how long audit events are kept. An administrator
	// who wants another period writes it there, and that is on record, see askedRetention.
	auditRetentionAnnotation = "chorister.dev/audit-retention"

	// minAuditRetention applies when no application asks for more.
	minAuditRetention = 2 * 365 * 24 * time.Hour

	day = 24 * time.Hour

	providerAWS = "aws"
	providerGCP = "gcp"
)

// objectStorage says where Loki or Mimir keeps its data. The zero value
// is its own disk.
type objectStorage struct {
	provider, bucket, region string
}

// objectStorageFor returns the cluster's bucket for logs or metrics. On
// Azure that needs a storage account, which the ChoCluster doesn't name, so
// there they use their disk.
func objectStorageFor(cluster *choristerv1alpha1.ChoCluster, data string) objectStorage {
	cp := cluster.Spec.CloudProvider
	if cp == nil || cp.Provider == "azure" {
		return objectStorage{}
	}
	return objectStorage{
		provider: cp.Provider,
		bucket:   fmt.Sprintf("cho-observability-%s-%s", cluster.Name, data),
		region:   cp.Region,
	}
}

// s3Endpoint returns the address of Amazon S3. Mimir has no default.
func (s objectStorage) s3Endpoint() string {
	if s.region == "" {
		return "s3.amazonaws.com"
	}
	return "s3." + s.region + ".amazonaws.com"
}

// lokiConfig renders Loki's configuration file for a single replica.
func lokiConfig(storage objectStorage, logs, auditEvents time.Duration) (string, error) {
	store := "filesystem"
	common := map[string]any{"filesystem": map[string]any{
		"chunks_directory": lokiDataDir + "/chunks",
		"rules_directory":  lokiDataDir + "/rules",
	}}
	switch storage.provider {
	case providerAWS:
		store = "s3"
		common = map[string]any{"s3": map[string]any{"bucketnames": storage.bucket, "region": storage.region}}
	case providerGCP:
		store = "gcs"
		common = map[string]any{"gcs": map[string]any{"bucket_name": storage.bucket}}
	}

	out, err := yaml.Marshal(map[string]any{
		"auth_enabled": false,
		// The parts of Loki talk to each other in messages of 4 MiB at most by default. An event with
		// a lot in it has lines of 64 KB, and Loki reads 128 of them at once. This is what the asking
		// side of Loki takes by default (max_recv_msg_size).
		"server": map[string]any{"grpc_server_max_recv_msg_size": lokiMessageSize, "grpc_server_max_send_msg_size": lokiMessageSize},
		"common": map[string]any{
			"path_prefix":        lokiDataDir,
			"replication_factor": 1,
			"instance_addr":      "127.0.0.1",
			"ring":               map[string]any{"kvstore": map[string]any{"store": "inmemory"}},
			"storage":            common,
		},
		"schema_config": map[string]any{"configs": []any{map[string]any{
			"from":         "2024-01-01",
			"store":        "tsdb",
			"object_store": store,
			"schema":       "v13",
			"index":        map[string]any{"prefix": "index_", "period": "24h"},
		}}},
		// Every minute, instead of every five, Loki writes its own log anew. After its disk was full that is
		// what chorister waits for.
		"ingester": map[string]any{"wal": map[string]any{"checkpoint_duration": "1m"}},
		"compactor": map[string]any{
			// Without this, the retention periods below are ignored.
			"retention_enabled":    true,
			"delete_request_store": store,
		},
		"limits_config": map[string]any{
			"retention_period": lokiDays(logs),
			"retention_stream": []any{map[string]any{
				"selector": fmt.Sprintf("{job=%q}", audit.LokiJob),
				"priority": 1,
				"period":   lokiDays(auditEvents),
			}},
			// Loki cuts a question into periods of this length and works them off one by one.
			// With its default of an hour, 90 days of audit log are 2160 of them, nearly all
			// for a few lines or none. A day is also what one file of the index holds.
			"split_queries_by_interval": "24h",
			// Loki has no login. This closes the API that deletes log lines on
			// request, and leaves the retention alone.
			"deletion_mode": "disabled",
		},
		"analytics": map[string]any{"reporting_enabled": false},
	})
	return string(out), err
}

// lokiDays writes a period the way Loki and Mimir read it, in whole days, rounded up.
func lokiDays(d time.Duration) string {
	return fmt.Sprintf("%dd", (d+day-1)/day)
}

// auditRetention returns how long Loki has to keep audit events: the longest of
// what the applications ask for, the log retention, the minimum, and what
// was promised before: deleting an application must not delete the evidence about it.
func (r *ChoClusterReconciler) auditRetention(ctx context.Context, logs time.Duration, before string) (time.Duration, error) {
	longest := max(logs, minAuditRetention)
	if before != "" {
		d, err := validation.ParseRetentionDuration(before)
		if err != nil {
			return 0, fmt.Errorf("how long the audit log was kept until now: %w", err)
		}
		longest = max(longest, d)
	}

	apps := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, apps); err != nil {
		return 0, fmt.Errorf("list applications for the audit retention: %w", err)
	}
	for i := range apps.Items {
		app := &apps.Items[i]
		if _, changed := unedited(app)["policy"]; changed &&
			slices.Contains(diff.ChangedFields(auditedOf(app).SpecParts, specHashes(app)), "policy/auditRetention") {
			// Nobody wrote what is there now. What was there before is in before. Without that,
			// nobody knows it, and Loki would delete what it should keep.
			if before == "" {
				return 0, fmt.Errorf("nobody knows how long to keep the audit log: auditRetention of ChoApplication %s/%s changed although nobody edited it, "+
					"and ConfigMap %s, which had the longest one, is gone. Set auditRetention again with an edit", app.Namespace, app.Name, lokiConfigMap)
			}
			continue
		}
		if errs := validation.ValidateAuditRetention(app); len(errs) > 0 {
			// The webhook refuses these. One that got in must not stop the cluster.
			logf.FromContext(ctx).Info("Ignored the audit retention of ChoApplication",
				"namespace", app.Namespace, "name", app.Name, "problem", redact.Join(errs, "; "))
			continue
		}
		if app.Spec.Policy.AuditRetention != "" {
			d, _ := validation.ParseRetentionDuration(app.Spec.Policy.AuditRetention)
			longest = max(longest, d)
		}
	}
	return longest, nil
}

// reconcileLokiConfig writes Loki's configuration to its ConfigMap and returns it.
func (r *ChoClusterReconciler) reconcileLokiConfig(ctx context.Context, m *maker, cluster *choristerv1alpha1.ChoCluster, storage objectStorage, logsRetention string) (string, error) {
	logs, err := validation.ParseStackRetention(logsRetention)
	if err != nil {
		return "", fmt.Errorf("observability.retention.logs %w", err)
	}

	known := cluster.Status.Monitoring
	if known.AuditRetention == "" {
		cm := &corev1.ConfigMap{}
		if err := r.Get(ctx, types.NamespacedName{Name: lokiConfigMap, Namespace: known.Namespace}, cm); client.IgnoreNotFound(err) != nil {
			return "", err
		}
		// After a restore from a backup, only the ConfigMap still says it.
		known.AuditRetention, known.LogsOnDisk = auditRetentionIn(cm.Data[lokiConfigFile]), strings.Contains(cm.Data[lokiConfigFile], "object_store: filesystem")
	}
	// Loki doesn't move its data. A cluster that gets a bucket later would lose
	// sight of the audit log on the disk, so Loki stays there.
	if known.LogsOnDisk {
		storage = objectStorage{}
	}

	asked, by, err := askedRetention(ctx, m, known)
	if err != nil {
		return "", err
	}
	before := *known
	keep, err := r.auditRetention(ctx, logs, cmp.Or(asked, known.AuditRetention))
	if err != nil {
		return "", err
	}
	config, err := lokiConfig(storage, logs, keep)
	if err != nil {
		return "", err
	}
	known.AuditRetention, known.LogsOnDisk = lokiDays(keep), storage.provider == ""
	if by != "" {
		var next choristerv1alpha1.AuditedState
		if cluster.Status.Audited != nil {
			next = *cluster.Status.Audited.DeepCopy()
		}
		sealRecord(cluster)
		if err := saveChange(ctx, r.Client, cluster, next, newAuditEvent(cluster, "AuditRetentionAsked", auditActorUnknown, auditResultSuccess, map[string]string{
			"asked": cmp.Or(asked, notThere), "was": before.AuditRetention, "now": known.AuditRetention, "by": by, actorUnknownDetail: actorNotSeenReason,
		}, by, asked, before.AuditRetention)); err != nil {
			*known = before
			return "", err
		}
	}
	saved := cluster.ResourceVersion
	declared := stackConfigMap(known.Namespace, lokiConfigMap, "loki", map[string]string{lokiConfigFile: config})
	declared.Annotations = map[string]string{auditRetentionAnnotation: known.AuditRetention}
	reads, err := m.putConfig(ctx, config, declared)
	if err == nil && by != "" { // Nothing else has to differ.
		patch := fmt.Appendf(nil, `{"metadata":{"annotations":{%q:%q}}}`, auditRetentionAnnotation, known.AuditRetention)
		err = r.Patch(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: lokiConfigMap, Namespace: known.Namespace}}, client.RawPatch(types.MergePatchType, patch))
	}
	if err != nil && by == "" && cluster.ResourceVersion == saved {
		*known = before // Otherwise the annotation of now would look like a wish of somebody.
	}
	return reads, err
}

// askedRetention returns the period that somebody else wrote into auditRetentionAnnotation, and who did, or
// nothing. What nobody can read as a period, or an annotation that was taken away, has a writer and no period.
func askedRetention(ctx context.Context, m *maker, known *choristerv1alpha1.MonitoringRecord) (asked, by string, err error) {
	record := m.record("ConfigMap", lokiConfigMap)
	if record == nil || record.Writing || known.AuditRetention == "" {
		return "", "", nil
	}
	config := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: lokiConfigMap, Namespace: known.Namespace}}
	if err := m.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
		return "", "", client.IgnoreNotFound(err)
	}
	if string(config.UID) != record.UID || config.Annotations[auditRetentionAnnotation] == known.AuditRetention {
		return "", "", nil
	}
	now, err := m.live(ctx, corev1.SchemeGroupVersion.WithKind("ConfigMap"), config) // The cache may be behind chorister itself.
	if err != nil || now == nil || string(now.GetUID()) != record.UID {
		return "", "", err
	}
	asked = now.GetAnnotations()[auditRetentionAnnotation]
	if asked == known.AuditRetention {
		return "", "", nil
	}
	if _, err := validation.ParseRetentionDuration(asked); err != nil {
		asked = ""
	}
	return asked, authorsOf(now, []changedField{{path: "metadata.annotations" + itemName(auditRetentionAnnotation)}}).text("nobody knows who", false), nil
}

// auditRetentionIn returns how long a configuration of Loki keeps audit events, or nothing if it doesn't say so.
func auditRetentionIn(config string) string {
	var says struct {
		Limits struct {
			Streams []struct {
				Period string `json:"period"`
			} `json:"retention_stream"`
		} `json:"limits_config"`
	}
	if err := yaml.Unmarshal([]byte(config), &says); err != nil || len(says.Limits.Streams) == 0 {
		return ""
	}
	return says.Limits.Streams[0].Period
}

// ensureVolume creates the volume of Loki or Mimir. It is never deleted here: it holds the audit log,
// or the metrics. Whoever enlarges it does what the condition about its room says.
func ensureVolume(ctx context.Context, m *maker, namespace, component, size string) error {
	return m.put(ctx, &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      dataClaim(component),
			Namespace: namespace,
			Labels:    map[string]string{clusterLabelManagedBy: "chocluster", clusterLabelComponent: component},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(size)},
			},
		},
	})
}

// dataClaim is the name of the volume of Loki or Mimir.
func dataClaim(component string) string { return component + "-data" }

// storingPod returns a pod of Loki or Mimir that keeps its data on its volume, in dir. It meets
// the Pod Security level "restricted".
func storingPod(name, image, dir string, args ...string) corev1.PodSpec {
	pod := componentPod(name, image, args...)
	pod.SecurityContext = &corev1.PodSecurityContext{
		RunAsNonRoot:   ptr.To(true),
		RunAsUser:      ptr.To(monitoringUser),
		RunAsGroup:     ptr.To(monitoringUser),
		FSGroup:        ptr.To(monitoringUser), // or it can't write to its volume
		SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
	pod.Containers[0].SecurityContext = &corev1.SecurityContext{
		AllowPrivilegeEscalation: ptr.To(false),
		ReadOnlyRootFilesystem:   ptr.To(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
	pod.Containers[0].VolumeMounts = []corev1.VolumeMount{
		{Name: "data", MountPath: dir},
		// Without it Loki deletes nothing, and only a warning says so.
		{Name: "tmp", MountPath: "/tmp"},
	}
	pod.Volumes = []corev1.Volume{
		{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
			ClaimName: dataClaim(name),
		}}},
		{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}
	pod.Containers = append(pod.Containers, diskContainer(dir, pod.Containers[0].SecurityContext))
	return pod
}

// lokiPod returns the pod that runs Loki with the file from its ConfigMap.
func lokiPod(image string) corev1.PodSpec {
	pod := storingPod("loki", image, lokiDataDir, "-config.file="+lokiConfigDir+"/"+lokiConfigFile)
	// Without a request a pod gets the CPU that nobody else on the node wants, which on a
	// busy one is next to nothing. Loki then takes no events, and chorister stops.
	pod.Containers[0].Resources = corev1.ResourceRequirements{Requests: corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse("100m"),
		corev1.ResourceMemory: resource.MustParse("256Mi"),
	}}
	// Running is not enough: Loki takes events only once it is ready.
	pod.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
		HTTPGet: &corev1.HTTPGetAction{Path: "/ready", Port: intstr.FromInt32(3100)},
	}}
	mountConfig(&pod, lokiConfigMap, lokiConfigDir)
	return pod
}

// mimirPod returns the pod that runs Mimir. All its directories are below the working directory,
// so everything it writes is on the volume.
func mimirPod(image string, args []string) corev1.PodSpec {
	pod := storingPod("mimir", image, mimirDataDir, args...)
	pod.Containers[0].WorkingDir = mimirDataDir
	return pod
}
