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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/requirements"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	clusterLabelManagedBy = "chorister.dev/managed-by"
	clusterLabelComponent = compiler.LabelMonitoring

	clusterFinalizerName = choristerv1alpha1.ClusterFinalizer
)

// ChoClusterReconciler reconciles a ChoCluster object.
type ChoClusterReconciler struct {
	client.Client
	Scheme         *runtime.Scheme
	AuditLogger    audit.Logger
	ClusterClients multicluster.ClientFactory
	AgentLogs      *access.AgentLogs

	// APIReader reads the rules past the cache, which can be behind the event that
	// somebody changed them. Without it Client does.
	APIReader client.Reader
	// Webhooks puts back the configurations of the webhooks. WebhooksOff says that this
	// controller doesn't answer them. Without either nobody looks at them.
	Webhooks    *WebhookGuard
	WebhooksOff bool
	// Schemas puts back the kinds of chorister. Without it nobody looks at them.
	Schemas *SchemaGuard
	// Lease knows when a controller looked last. Without it nobody says when none did.
	Lease *WatchLease
	// Policies puts back the admission policies that were changed.
	Policies *PolicyGuard

	// Rights knows whether chorister has all of its own rights. Without it nobody looks at them.
	Rights *RightsMonitor
	// Service puts back the Service of the webhooks. Without it nobody looks at that.
	Service *ServiceGuard

	// DiskDial connects to the pods that say how full their volume is. Without it the network does.
	DiskDial func(ctx context.Context, address string) (net.Conn, error)

	// woken is when something first happened to the rules since the last look, in Unix
	// nanoseconds. seen is what this process saw of them, by cluster and condition.
	woken atomic.Int64
	seen  map[string]rulesSeen
	// leftOver are pods from something that is gone, by namespace, with when this process first saw them so, see addForeignPods.
	leftOver map[string]map[types.UID]time.Time
	// noLonger are pods of the stack that new ones no longer become like, by namespace, with when this process first saw that, see comesNoLonger.
	noLonger map[string]map[types.UID]time.Time

	// now is the clock of checkEncryption, or nil for that of the machine.
	now func() time.Time
}

// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch
// chorister makes no pod by itself. It asks what would become of one, see monitoring_pods.go.
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,verbs=get;list;watch
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations;validatingwebhookconfigurations,verbs=list;watch;create
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingadmissionpolicies;mutatingadmissionpolicybindings,verbs=list

// Reconcile moves the cluster state to match the desired ChoCluster spec.
func (r *ChoClusterReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	cluster := &choristerv1alpha1.ChoCluster{}
	if err := r.Get(ctx, req.NamespacedName, cluster); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if r.AuditLogger == nil {
		return ctrl.Result{}, errNoAuditLogger
	}
	deleting := !cluster.DeletionTimestamp.IsZero()
	if deleting && !controllerutil.ContainsFinalizer(cluster, clusterFinalizerName) {
		return ctrl.Result{}, nil
	}
	if !deleting {
		if err := patchFinalizer(ctx, r.Client, cluster, clusterFinalizerName, controllerutil.AddFinalizer); err != nil {
			return ctrl.Result{}, err
		}
	}
	if r.Schemas != nil {
		if err := r.Schemas.putBack(ctx); err != nil {
			log.Error(err, "Failed to put right the kinds of chorister")
		}
		if gate := r.Schemas.Gate; gate != nil {
			// SchemaGate has waited long enough for the other kinds. Without this one, the record would lose its seal.
			if field := gate.Lacks("ChoCluster"); field != "" {
				return ctrl.Result{}, fmt.Errorf("the API server does not serve %s, so chorister can't say anything about the ChoCluster", field)
			}
		}
	}
	if err := r.checkRecord(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}
	if !deleting {
		if err := r.recordUnwatched(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
	}
	record := func() error {
		if deleting {
			return auditEnd(ctx, r.Client, r.AuditLogger, cluster, "ClusterDeleted", map[string]string{})
		}
		return auditSpec(ctx, r.Client, r.AuditLogger, cluster, cluster.Spec)
	}
	// The first thing on record is that the cluster was created.
	isNew := cluster.Status.Audited == nil
	settling := false
	var closeErr error
	if !deleting {
		if closeErr = r.closeMonitoring(ctx, cluster); errors.IsConflict(closeErr) {
			return ctrl.Result{}, closeErr
		}
	}
	if !deleting && !isNew {
		if err := freeDeclared(ctx, r.Client, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.freeOwnParts(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		var err error
		if settling, err = r.checkSelf(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		more, err := r.checkRules(ctx, cluster)
		if err != nil {
			return ctrl.Result{}, err
		}
		settling = settling || more
		if err := r.checkNodePods(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.checkEncryption(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if more, err = r.checkGuests(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		settling = settling || more
		if err := r.checkGrafanaLogin(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.checkStack(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
	}
	// Nothing is acted on before it is on record, with one exception: this
	// controller is what deploys and repairs Loki, so that has to go on without an
	// audit log. It follows a spec that isn't on record, because what breaks Loki can be in
	// the one that is, such as a version that doesn't exist.
	if err := record(); err != nil {
		// Read again: the failure is already reported in the stored status.
		if getErr := r.Get(ctx, req.NamespacedName, cluster); getErr != nil {
			return ctrl.Result{}, fmt.Errorf("%w; Loki could not be repaired either: %w", err, getErr)
		}
		obsErr := closeErr
		if obsErr == nil {
			obsErr = r.reconcileObservability(ctx, cluster, true)
		}
		if obsErr != nil {
			err = fmt.Errorf("%w; Loki could not be repaired either: %w", err, obsErr)
		}
		if statusErr := r.Status().Update(ctx, cluster); statusErr != nil {
			log.Error(statusErr, "Failed to report the state of the observability stack")
		}
		return ctrl.Result{}, err
	}

	if deleting {
		return ctrl.Result{}, patchFinalizer(ctx, r.Client, cluster, clusterFinalizerName, controllerutil.RemoveFinalizer)
	}

	if isNew {
		var err error
		if settling, err = r.checkSelf(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		more, err := r.checkRules(ctx, cluster)
		if err != nil {
			return ctrl.Result{}, err
		}
		settling = settling || more
		if err := r.checkNodePods(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.checkEncryption(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if more, err = r.checkGuests(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		settling = settling || more
		if err := deliverAudit(ctx, r.Client, r.AuditLogger, cluster); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Phase 11.1: Reconcile observability stack
	if closeErr != nil {
		return ctrl.Result{}, closeErr
	}
	if err := r.reconcileObservability(ctx, cluster, false); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.checkStack(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	// Phase 12.3: Validate StorageClass for encryption
	r.validateStorageClass(ctx, cluster)

	if err := r.reconcileKubeBench(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	// Phase 18: Reconcile multi-cluster connectivity (non-fatal, updates status only)
	r.reconcileClusterConnectivity(ctx, cluster)

	if err := r.checkRequirements(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	// Update status
	ready := clusterReady(cluster)
	setCondition(&cluster.Status.Conditions, ready)
	cluster.Status.Phase = "Ready"
	if ready.Status != metav1.ConditionTrue {
		cluster.Status.Phase = "NotReady"
	}
	reportNotEnforced(cluster, &cluster.Status.Conditions)
	setCondition(&cluster.Status.Conditions, auditCondition(ctx, r.AuditLogger, auditCheckInterval))
	if err := r.noteAuditLog(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.Status().Update(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciliation completed", "cluster", cluster.Name)

	if settling {
		return ctrl.Result{RequeueAfter: settlingTime / 3}, nil
	}
	again := requirementsInterval // Nothing tells the controller when somebody removes Cilium, or installs StackGres.
	if next := nextRelease(cluster.Status.Audited.Repeated); next > 0 {
		again = min(again, next)
	}
	if len(cluster.Status.Altered) > 0 || len(r.noLonger[audit.MonitoringNamespace(cluster)]) > 0 {
		again = min(again, uneditedInterval)
	}
	again = lookAgain(cluster, ctrl.Result{RequeueAfter: again}).RequeueAfter
	// Components whose availability has not been observed yet keep the
	// cluster requeueing until statuses converge to their real state.
	if ready.Status != metav1.ConditionTrue || !cluster.Status.ObservabilityReady || rulesUnknown(cluster) {
		return ctrl.Result{RequeueAfter: min(again, 30*time.Second)}, nil
	}
	return ctrl.Result{RequeueAfter: again}, nil
}

const (
	// conditionMonitoringRunning names the parts of the monitoring stack that don't run, and why.
	// Without Loki chorister opens nothing, and a node without room for it doesn't say so by itself.
	conditionMonitoringRunning = "MonitoringRunning"

	conditionRequirements = "RequirementsMet"
	requirementsInterval  = 5 * time.Minute
)

// checkRequirements says in the status whether what chorister uses and doesn't install is
// there and works.
func (r *ChoClusterReconciler) checkRequirements(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	found, err := requirements.Check(ctx, r.Client, r.AgentLogs, cluster.Spec.GatewayClassName)
	if err != nil {
		return fmt.Errorf("check what chorister needs: %w", err)
	}
	cluster.Status.Requirements = found
	setCondition(&cluster.Status.Conditions, requirementsCondition(found))
	return nil
}

func requirementsCondition(found []choristerv1alpha1.RequirementStatus) metav1.Condition {
	condition := metav1.Condition{Type: conditionRequirements, Status: metav1.ConditionTrue, Reason: "Met",
		Message: "Everything chorister uses is there"}
	var needed, optional []string
	for _, r := range found {
		switch {
		case r.State == choristerv1alpha1.RequirementWorks:
		case !r.Required:
			optional = append(optional, r.Message)
		default:
			needed = append(needed, r.Message)
			if r.State != choristerv1alpha1.RequirementUnknown {
				condition.Status, condition.Reason = metav1.ConditionFalse, "Missing"
			} else if condition.Status == metav1.ConditionTrue {
				condition.Status, condition.Reason = metav1.ConditionUnknown, "Unclear"
			}
		}
	}
	switch {
	case len(needed) > 0:
		condition.Message = joinMessages(needed)
	case len(optional) > 0:
		condition.Reason = "OptionalMissing"
		condition.Message = "What chorister needs is there. Not everything it can use: " + joinMessages(optional)
	}
	return condition
}

// Namespace is where this controller runs. The admission rules know it by that.
func Namespace() string {
	if data, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
		return strings.TrimSpace(string(data))
	}
	return query.ControlPlaneNamespace
}

// clusterReady sums up. What is optional and missing doesn't count, but the message of
// RequirementsMet names it.
func clusterReady(cluster *choristerv1alpha1.ChoCluster) metav1.Condition {
	ready := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled",
		Message: "What chorister has for this cluster is applied"}
	if !cluster.Status.ObservabilityReady {
		ready.Message += ". Not running: the monitoring stack"
		if running := meta.FindStatusCondition(cluster.Status.Conditions, conditionMonitoringRunning); running != nil {
			ready.Message += " (" + running.Message + ")"
		}
	}
	for _, v := range monitoringVolumes {
		if room := meta.FindStatusCondition(cluster.Status.Conditions, v.condition); room != nil && room.Status == metav1.ConditionFalse {
			ready.Message += ". " + room.Message
		}
	}
	if met := meta.FindStatusCondition(cluster.Status.Conditions, conditionRequirements); met.Status != metav1.ConditionTrue {
		ready.Status, ready.Reason, ready.Message = met.Status, "Requirement"+met.Reason, met.Message
	}
	return ready
}

func (r *ChoClusterReconciler) reconcileKubeBench(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	if err := r.ensureClusterNamespace(ctx, "cho-system", map[string]string{clusterLabelManagedBy: "chocluster", clusterLabelComponent: "security"}); err != nil {
		return err
	}

	cronJob := &batchv1.CronJob{}
	key := types.NamespacedName{Name: "kube-bench", Namespace: "cho-system"}
	err := r.Get(ctx, key, cronJob)
	if errors.IsNotFound(err) {
		cronJob = &batchv1.CronJob{
			ObjectMeta: metav1.ObjectMeta{
				Name:      key.Name,
				Namespace: key.Namespace,
				Labels: map[string]string{
					clusterLabelManagedBy: "chocluster",
					clusterLabelComponent: "kube-bench",
				},
			},
			Spec: batchv1.CronJobSpec{
				Schedule: "0 4 * * 0",
				JobTemplate: batchv1.JobTemplateSpec{
					Spec: batchv1.JobSpec{
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								RestartPolicy: corev1.RestartPolicyNever,
								Containers: []corev1.Container{{
									Name:  "kube-bench",
									Image: kubeBenchImage,
									Args:  []string{"run", "--targets=node,master"},
								}},
							},
						},
					},
				},
			},
		}
		if err := r.Create(ctx, cronJob); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	cluster.Status.CISBenchmark = "kube-bench scheduled weekly, results not collected"
	return nil
}

// ---------------------------------------------------------------------------
// Phase 11.1: Observability stack (Grafana LGTM)
// ---------------------------------------------------------------------------

// reconcileObservability deploys the monitoring stack, or with onlyLoki what the audit log
// needs of it. Then it still looks whether the rest runs. closeMonitoring comes first.
func (r *ChoClusterReconciler) reconcileObservability(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, onlyLoki bool) error {
	monNs := audit.MonitoringNamespace(cluster)
	if monNs == "" { // switched off
		cluster.Status.ObservabilityReady = false
		meta.RemoveStatusCondition(&cluster.Status.Conditions, conditionMonitoringRunning)
		meta.RemoveStatusCondition(&cluster.Status.Conditions, conditionDashboards)
		meta.RemoveStatusCondition(&cluster.Status.Conditions, conditionAsWritten)
		if !isOurRecord(cluster) {
			return errNotOurRecord
		}
		// Whoever takes it away now does nothing wrong. How long the audit log is kept stays.
		cluster.Status.Written, cluster.Status.Altered = nil, nil
		sealRecord(cluster)
		noVolumes(cluster)
		return nil
	}

	written := cluster.Written().Observability
	versions := choristerv1alpha1.ObservabilityVersions{}
	if written != nil && written.Versions != nil {
		versions = *written.Versions
	}

	// Resolve retention defaults
	retention := resolvedRetention{
		Metrics: "30d",
		Logs:    "14d",
	}
	if written != nil && written.Retention != nil {
		ret := written.Retention
		if ret.Metrics != "" {
			retention.Metrics = ret.Metrics
		}
		if ret.Logs != "" {
			retention.Logs = ret.Logs
		}
	}

	metricsRetention, err := validation.ParseStackRetention(retention.Metrics)
	if err != nil {
		return fmt.Errorf("observability.retention.metrics %w", err)
	}

	m, err := r.stackMaker(cluster, monNs)
	if err != nil {
		return err
	}
	defer sealRecord(cluster) // Whatever comes of it, the caller saves the status.
	lokiConf, err := r.reconcileLokiConfig(ctx, m, cluster, objectStorageFor(cluster, "logs"), retention.Logs)
	if err != nil {
		return err
	}

	if err := ensureVolume(ctx, m, monNs, "loki", lokiVolumeSize); err != nil {
		return err
	}
	if !onlyLoki {
		if err := ensureVolume(ctx, m, monNs, "mimir", mimirVolumeSize); err != nil {
			return err
		}
	}

	alloyConf, err := r.reconcileAlloyConfig(ctx, m, monNs)
	if err != nil {
		return err
	}

	grafanaConf, err := r.reconcileGrafanaConfig(ctx, m, cluster, monNs)
	if err != nil {
		return err
	}
	grafanaLogin, err := r.ensureGrafanaLogin(ctx, monNs)
	if err != nil {
		return err
	}

	// Stop the old pod first: two can't use the volume at the same time.
	oneByOne := appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}
	components := []observabilityComponent{
		{name: "loki", port: 3100, config: lokiConf, pod: lokiPod(inVersion(lokiImage, versions.Loki)), strategy: oneByOne},
		{name: "mimir", port: 9009, strategy: oneByOne,
			pod: mimirPod(inVersion(mimirImage, versions.Mimir), mimirArgs(objectStorageFor(cluster, "metrics"), metricsRetention))},
		{name: "alloy", port: 12345, config: alloyConf, pod: alloyPod(inVersion(alloyImage, versions.Alloy))},
		{name: "grafana", port: 3000, config: grafanaConf + grafanaLogin, pod: grafanaPod(inVersion(grafanaImage, versions.Grafana))},
	}

	var problems []string
	for _, comp := range components {
		if !onlyLoki || comp.name == "loki" {
			if err := ensureComponentDeployment(ctx, m, monNs, comp); err != nil {
				return err
			}
			if err := ensureComponentService(ctx, m, monNs, comp.name, comp.port); err != nil {
				return err
			}
		}

		problem, err := workloadProblem(ctx, r.Client, types.NamespacedName{Name: comp.name, Namespace: monNs}, &appsv1.Deployment{})
		if err != nil {
			return err
		}
		if problem != "" {
			problems = append(problems, comp.name+": "+redact.Item(problem))
		}
	}

	if onlyLoki {
		m.keepOthers()
	}
	known, _ := stackKnown(cluster)
	pods, _, err := r.alteredPods(ctx, cluster, known) // checkStack ends them.
	if err != nil {
		return err
	}
	before := slices.Clone(cluster.Status.Conditions)
	m.finish(ctx, cluster, &cluster.Status.Conditions, ctrl.Result{}) // Reconcile looks again after a minute.
	addPodsToCondition(cluster, pods, before)

	// Seen to run in the version that was applied, not merely applied.
	cluster.Status.ObservabilityReady = len(problems) == 0
	running := metav1.Condition{Type: conditionMonitoringRunning, Status: metav1.ConditionTrue, Reason: "Running",
		Message: "Every part of the monitoring stack runs", ObservedGeneration: cluster.Generation}
	if len(problems) > 0 {
		running.Status, running.Reason, running.Message = metav1.ConditionFalse, reasonNotRunning, joinMessages(problems)
	}
	setCondition(&cluster.Status.Conditions, running)
	r.checkVolumes(ctx, cluster, monNs)
	return nil
}

type resolvedRetention struct {
	Metrics, Logs string
}

func mimirArgs(storage objectStorage, metricsRetention time.Duration) []string {
	args := []string{
		"-server.http-listen-port=9009", // the port of its Service
		"-auth.multitenancy-enabled=false",
		// The default, 3, refuses every write as long as there is one replica.
		"-ingester.ring.replication-factor=1",
		"-compactor.blocks-retention-period=" + lokiDays(metricsRetention),
		// Otherwise it reports to its maker how it is used and how much it holds.
		"-usage-stats.enabled=false",
	}
	switch storage.provider {
	case providerAWS:
		args = append(args,
			"-blocks-storage.backend=s3",
			"-blocks-storage.s3.bucket-name="+storage.bucket,
			"-blocks-storage.s3.endpoint="+storage.s3Endpoint(),
		)
	case providerGCP:
		args = append(args,
			"-blocks-storage.backend=gcs",
			"-blocks-storage.gcs.bucket-name="+storage.bucket,
		)
	}
	return args
}

// observabilityComponent is one Deployment of the monitoring stack.
type observabilityComponent struct {
	name string
	port int32
	pod  corev1.PodSpec
	// config is the content of the files the pod reads. A change restarts it.
	config string
	// strategy is how a changed pod replaces the old one. Empty is the default.
	strategy appsv1.DeploymentStrategy
}

func componentPod(name, image string, args ...string) corev1.PodSpec {
	return corev1.PodSpec{Containers: []corev1.Container{{Name: name, Image: image, Args: args}}}
}

// podHashAnnotation, on the pod template, is a hash of what the pod reads only when it starts, so
// that another one starts when that changes.
const podHashAnnotation = "chorister.dev/pod-hash"

func ensureComponentDeployment(ctx context.Context, m *maker, namespace string, comp observabilityComponent) error {
	comp.pod.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: comp.port, Protocol: corev1.ProtocolTCP}}

	podJSON, err := json.Marshal(comp.pod)
	if err != nil {
		return err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(append(podJSON, comp.config...)))

	replicas := int32(1)
	labels := map[string]string{"app": comp.name}
	template := corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: map[string]string{podHashAnnotation: hash}},
		Spec:       comp.pod,
	}

	return m.put(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      comp.name,
			Namespace: namespace,
			Labels: map[string]string{
				clusterLabelManagedBy: "chocluster",
				clusterLabelComponent: comp.name,
				"app":                 comp.name,
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Strategy: comp.strategy,
			Template: template,
		},
	})
}

func ensureComponentService(ctx context.Context, m *maker, namespace, name string, port int32) error {
	return m.put(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				clusterLabelManagedBy: "chocluster",
				clusterLabelComponent: name,
			},
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: map[string]string{"app": name},
			Ports: []corev1.ServicePort{
				{Port: port, TargetPort: intstr.FromInt32(port), Protocol: corev1.ProtocolTCP},
			},
		},
	})
}

// ---------------------------------------------------------------------------
// Phase 12.3: StorageClass validation
// ---------------------------------------------------------------------------

func (r *ChoClusterReconciler) validateStorageClass(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) {
	log := logf.FromContext(ctx)

	scList := &storagev1.StorageClassList{}
	if err := r.List(ctx, scList); err != nil {
		log.Info("Could not list StorageClasses for encryption validation", "error", err)
		setCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:    "EncryptedStorageAvailable",
			Status:  metav1.ConditionUnknown,
			Reason:  "ListFailed",
			Message: "Could not list StorageClasses",
		})
		return
	}

	for _, sc := range scList.Items {
		if isEncryptedStorageClass(sc) {
			setCondition(&cluster.Status.Conditions, metav1.Condition{
				Type:    "EncryptedStorageAvailable",
				Status:  metav1.ConditionTrue,
				Reason:  "Found",
				Message: fmt.Sprintf("Encrypted StorageClass found: %s", sc.Name),
			})
			return
		}
	}

	log.Info("No encrypted StorageClass found; recommended for production use")
	setCondition(&cluster.Status.Conditions, metav1.Condition{
		Type:    "EncryptedStorageAvailable",
		Status:  metav1.ConditionFalse,
		Reason:  "NotFound",
		Message: "No StorageClass is known to encrypt its volumes. Confidential and restricted domains get no databases, caches, queues or storage until one is",
	})
}

func isEncryptedStorageClass(sc storagev1.StorageClass) bool {
	return validation.StorageClassEncryption(&sc) == validation.EncryptionOn
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// ensureMonitoringNamespace creates the namespace of the monitoring stack, or gives an existing one
// the labels that the admission rule "monitoring" and the ways to the metrics go by. It refuses the
// namespace of a domain or a sandbox: an application "cho" can have a domain "monitoring", and its
// pods would pass for the collector, so it isn't ours. The log says who took a label off or put another one there.
func (r *ChoClusterReconciler) ensureMonitoringNamespace(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, name string) (isOurs bool, err error) {
	declared := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name,
		Labels: map[string]string{clusterLabelManagedBy: "chocluster", clusterLabelComponent: compiler.MonitoringComponent}}}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: name}, ns); client.IgnoreNotFound(err) != nil {
		return false, err
	}
	if owner := ns.Annotations[ownership.Annotation]; owner != "" {
		return false, redact.Errorf("the monitoring stack can't run in namespace %s, because that belongs to %s", name, owner)
	}
	forgetObjects(cluster, func(kind, _, other string) bool { return kind == kindNamespace && other != name })
	if cluster.Status.Audited != nil && ns.UID != "" && !hasLabels(ns, declared.Labels) {
		if _, known := recordedObject(cluster, objectKey(kindNamespace, declared)); !known {
			// Whoever made it for chorister couldn't know the labels.
			before := ns.DeepCopy()
			if ns.Labels == nil {
				ns.Labels = map[string]string{}
			}
			maps.Copy(ns.Labels, declared.Labels)
			if err := r.Patch(ctx, ns, client.MergeFrom(before)); err != nil {
				return true, err
			}
		}
	}
	return true, putRight(ctx, r.Client, r.Client, cluster, declared)
}

func (r *ChoClusterReconciler) ensureClusterNamespace(ctx context.Context, name string, labels map[string]string) error {
	ns := &corev1.Namespace{}
	err := r.Get(ctx, types.NamespacedName{Name: name}, ns)
	if errors.IsNotFound(err) {
		ns = &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   name,
				Labels: labels,
			},
		}
		return r.Create(ctx, ns)
	}
	return err
}

// reconcileClusterConnectivity refreshes the multi-cluster factory and updates
// the ClusterConnectivity status map. Each registered cluster gets a status of
// "Registered" (its kubeconfig can be read; nobody has called it) or "Unreachable" (with
// reason).
func (r *ChoClusterReconciler) reconcileClusterConnectivity(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) {
	if len(cluster.Spec.Clusters) == 0 {
		// Single-cluster mode: clear connectivity map, and drop the clients there were.
		cluster.Status.ClusterConnectivity = nil
		meta.RemoveStatusCondition(&cluster.Status.Conditions, "ClustersReady")
		if r.ClusterClients != nil {
			if err := r.ClusterClients.Refresh(ctx); err != nil {
				logf.FromContext(ctx).Error(err, "Could not drop the clients of clusters that aren't registered any more")
			}
		}
		return
	}

	if r.ClusterClients == nil {
		// Factory not injected — report all as Unknown.
		connectivity := make(map[string]string, len(cluster.Spec.Clusters))
		for _, entry := range cluster.Spec.Clusters {
			connectivity[entry.Name] = "Unknown"
		}
		cluster.Status.ClusterConnectivity = connectivity
		return
	}

	err := r.ClusterClients.Refresh(ctx)

	connectivity := make(map[string]string, len(cluster.Spec.Clusters))
	for _, entry := range cluster.Spec.Clusters {
		if _, cErr := r.ClusterClients.ClientFor(ctx, entry.Name); cErr != nil {
			connectivity[entry.Name] = fmt.Sprintf("Unreachable: %v", cErr)
		} else {
			connectivity[entry.Name] = "Registered"
		}
	}
	cluster.Status.ClusterConnectivity = connectivity
	if err != nil {
		setCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:    "ClustersReady",
			Status:  metav1.ConditionFalse,
			Reason:  "RefreshFailed",
			Message: fmt.Sprintf("Could not refresh cluster clients: %v", err),
		})
		return
	}
	setCondition(&cluster.Status.Conditions, metav1.Condition{
		Type:    "ClustersReady",
		Status:  metav1.ConditionUnknown,
		Reason:  "NotChecked",
		Message: fmt.Sprintf("%d cluster(s) registered. Whether they answer isn't checked", len(cluster.Spec.Clusters)),
	})
}

var auditRetentionChanged = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		before, ok := e.ObjectOld.(*choristerv1alpha1.ChoApplication)
		after, ok2 := e.ObjectNew.(*choristerv1alpha1.ChoApplication)
		return ok && ok2 && before.Spec.Policy.AuditRetention != after.Spec.Policy.AuditRetention
	},
	DeleteFunc: func(event.DeleteEvent) bool { return false },
}

func (r *ChoClusterReconciler) allClusters(ctx context.Context, _ client.Object) []reconcile.Request {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := r.List(ctx, clusters); err != nil {
		logf.FromContext(ctx).Error(err, "Could not list ChoClusters")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(clusters.Items))
	for i := range clusters.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&clusters.Items[i])})
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoClusterReconciler) SetupWithManager(mgr ctrl.Manager) error {
	c, err := ctrl.NewControllerManagedBy(mgr).
		WithEventFilter(seesDeletions).
		For(&choristerv1alpha1.ChoCluster{}).
		// Loki has to keep audit events as long as the applications ask for.
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.allClusters),
			builder.WithPredicates(auditRetentionChanged)).
		// The collector has to know who has metrics.
		Watches(&choristerv1alpha1.ChoCompute{}, handler.EnqueueRequestsFromMapFunc(r.allClusters), builder.WithPredicates(metricsChanged)).
		// Those on the network of their node are put on record.
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.allClusters), builder.WithPredicates(nodePodChanges)).
		// Kubernetes leaves it at that if somebody changes one that runs.
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.clustersOfGuest), builder.WithPredicates(stackPodChanges)).
		// The admission rules go by its labels.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, ns client.Object) []reconcile.Request {
			return r.clustersOfGuest(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns.GetName()}})
		}), builder.WithPredicates(predicate.LabelChangedPredicate{})).
		// Whoever deletes it waits for the next one, and what others write there counts at once.
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.clustersOfGuest),
			builder.WithPredicates(grafanaLoginChanges)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.allClusters), builder.WithPredicates(dashboardsChanged)).
		// Kubernetes could delete them for an owner that somebody wrote there.
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.allClusters), builder.WithPredicates(ownPartsTrapped)).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.allClusters), builder.WithPredicates(ownPartsTrapped)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.clustersOfGuest), builder.WithPredicates(stackChanges)).
		// What others change of the monitoring stack is put right at once.
		Watches(&appsv1.Deployment{}, handler.EnqueueRequestsFromMapFunc(r.clustersOfGuest), builder.WithPredicates(stackChanges)).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(r.clustersOfGuest), builder.WithPredicates(stackChanges)).
		Watches(&corev1.PersistentVolumeClaim{}, handler.EnqueueRequestsFromMapFunc(r.clustersOfGuest), builder.WithPredicates(stackChanges)).
		Watches(&discoveryv1.EndpointSlice{}, handler.EnqueueRequestsFromMapFunc(r.clustersOfGuest), builder.WithPredicates(sliceChanges)).
		// For the condition EncryptedStorageAvailable.
		Watches(&storagev1.StorageClass{}, handler.EnqueueRequestsFromMapFunc(r.allClusters)).
		Named("chocluster").
		Build(r)
	if err != nil {
		return err
	}
	// Repairs the policies that close the monitoring stack, and says what others put there.
	if err := watchRules(mgr, c, r.clustersOfGuest, append([]schema.GroupVersionKind{clusterPolicyKind, roleBindingKind, roleKind}, pathKinds...)...); err != nil {
		return err
	}
	wake := func(ctx context.Context, obj client.Object) []reconcile.Request {
		r.woken.CompareAndSwap(0, time.Now().UnixNano())
		return r.allClusters(ctx, obj)
	}
	var own []*selfWatch
	if r.Rights != nil {
		own = append(own, &r.Rights.watch)
	}
	if r.Service != nil {
		own = append(own, &r.Service.watch)
	}
	for _, watch := range own {
		if err := c.Watch(source.Channel(watch.changed, handler.EnqueueRequestsFromMapFunc(r.allClusters))); err != nil {
			return err
		}
	}
	return watchRules(mgr, c, wake, append(slices.Concat(admission.Kinds, admission.WebhookKinds), admission.SchemaKind)...)
}
