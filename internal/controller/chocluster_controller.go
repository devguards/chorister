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
	"os"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	clusterLabelManagedBy = "chorister.dev/managed-by"
	clusterLabelComponent = "chorister.dev/component"

	clusterFinalizerName = "chorister.dev/cluster-audit"
)

// ChoClusterReconciler reconciles a ChoCluster object.
type ChoClusterReconciler struct {
	client.Client
	Scheme         *runtime.Scheme
	AuditLogger    audit.Logger
	ClusterClients multicluster.ClientFactory
}

// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,verbs=get;list;watch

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
	if !deleting && controllerutil.AddFinalizer(cluster, clusterFinalizerName) {
		if err := r.Update(ctx, cluster); err != nil {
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
	if !deleting && !isNew {
		if err := r.checkAdmissionRules(ctx, cluster); err != nil {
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
		if obsErr := r.reconcileObservability(ctx, cluster, true); obsErr != nil {
			err = fmt.Errorf("%w; Loki could not be repaired either: %w", err, obsErr)
		}
		if statusErr := r.Status().Update(ctx, cluster); statusErr != nil {
			log.Error(statusErr, "Failed to report the state of the observability stack")
		}
		return ctrl.Result{}, err
	}

	if deleting {
		controllerutil.RemoveFinalizer(cluster, clusterFinalizerName)
		return ctrl.Result{}, r.Update(ctx, cluster)
	}

	if isNew {
		if err := r.checkAdmissionRules(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if err := deliverAudit(ctx, r.Client, r.AuditLogger, cluster); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Initialize status maps
	if cluster.Status.OperatorStatus == nil {
		cluster.Status.OperatorStatus = make(map[string]string)
	}

	// Phase 21.1: Ensure default sizing templates are installed (before status accumulates)
	if err := r.reconcileDefaultSizingTemplates(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	// Phase 12.1: Reconcile operators
	operatorsReady := true
	if cluster.Spec.Operators != nil {
		var err error
		operatorsReady, err = r.reconcileOperators(ctx, cluster)
		if err != nil {
			return ctrl.Result{}, err
		}
	}

	// Phase P3.4: Reconcile cloud provider plugin for object storage
	if cluster.Spec.CloudProvider != nil {
		if err := r.reconcileCloudProvider(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Phase 11.1: Reconcile observability stack
	if err := r.reconcileObservability(ctx, cluster, false); err != nil {
		return ctrl.Result{}, err
	}

	// Phase 12.3: Validate StorageClass for encryption
	r.validateStorageClass(ctx, cluster)

	// Phase 11.3: Reconcile Grafana dashboards
	if err := r.reconcileGrafanaDashboards(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	if err := r.reconcileKubeBench(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	// Phase 16.1: Reconcile cert-manager ClusterIssuer
	if err := r.reconcileCertManager(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	// Phase 18: Reconcile multi-cluster connectivity (non-fatal, updates status only)
	r.reconcileClusterConnectivity(ctx, cluster)

	// Update status
	cluster.Status.Phase = "Ready"
	setCondition(&cluster.Status.Conditions, metav1.Condition{
		Type:    "Ready",
		Status:  metav1.ConditionTrue,
		Reason:  "Reconciled",
		Message: clusterReadyMessage(cluster),
	})
	reportNotEnforced(cluster, &cluster.Status.Conditions)
	setCondition(&cluster.Status.Conditions, auditCondition(ctx, r.AuditLogger, auditCheckInterval))
	if err := r.Status().Update(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciliation completed", "cluster", cluster.Name)

	// Components whose availability has not been observed yet keep the
	// cluster requeueing until statuses converge to their real state.
	if !operatorsReady || !cluster.Status.ObservabilityReady || meta.IsStatusConditionPresentAndEqual(cluster.Status.Conditions, conditionAdmissionRules, metav1.ConditionUnknown) {
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}
	return ctrl.Result{}, nil
}

const (
	conditionAdmissionRules = "AdmissionRulesInstalled"
	// admissionFact marks what is wrong with the admission rules in status.audited.
	admissionFact = "admission="
)

// checkAdmissionRules says in the status whether the rules are there that keep everybody
// else from changing network policies. It doesn't put them back: an administrator may
// have taken them away on purpose, see "Break-glass" in SECURITY_COMPLIANCE.md. Events
// about a change are saved for the next deliverAudit.
func (r *ChoClusterReconciler) checkAdmissionRules(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	problems, err := admission.Problems(ctx, r.Client, controllerNamespace())
	condition := metav1.Condition{
		Type: conditionAdmissionRules, Status: metav1.ConditionTrue, Reason: "Installed",
		Message: "The API server refuses changes to network policies, role bindings and components by anybody but chorister",
	}
	switch {
	case err != nil:
		condition.Status, condition.Reason = metav1.ConditionUnknown, "NotChecked"
		condition.Message = "The admission rules could not be read: " + stableText(err)
	case len(problems) > 0:
		condition.Status, condition.Reason = metav1.ConditionFalse, "Missing"
		condition.Message = "Others may be able to open network paths now. Run \"chorister setup\" or apply config/admission again: " + joinMessages(problems)
	}
	before := cluster.Status.DeepCopy()
	setCondition(&cluster.Status.Conditions, condition)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to read the admission rules")
		if equality.Semantic.DeepEqual(before.Conditions, cluster.Status.Conditions) {
			return nil
		}
		return r.Status().Update(ctx, cluster)
	}

	var facts, recorded []string
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		if problem, ok := strings.CutPrefix(fact, admissionFact); ok {
			recorded = append(recorded, problem)
		} else {
			facts = append(facts, fact)
		}
	}
	if slices.Equal(recorded, problems) {
		if equality.Semantic.DeepEqual(before.Conditions, cluster.Status.Conditions) {
			return nil
		}
		return r.Status().Update(ctx, cluster)
	}
	for _, problem := range problems {
		facts = append(facts, admissionFact+problem)
	}
	details := map[string]string{actorUnknownDetail: actorNotSeenReason}
	action := "AdmissionRulesRestored"
	if len(problems) > 0 {
		action = "AdmissionRulesMissing"
		details["problems"] = strings.Join(problems, "; ")
	}
	if len(recorded) > 0 {
		details["previous.problems"] = strings.Join(recorded, "; ")
	}
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = facts
	return saveChange(ctx, r.Client, cluster, next, newAuditEvent(cluster, action, auditActorUnknown, auditResultSuccess, details))
}

// controllerNamespace is where this controller runs. The admission rules know it by that.
func controllerNamespace() string {
	if data, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
		return strings.TrimSpace(string(data))
	}
	return query.ControlPlaneNamespace
}

// clusterReadyMessage says what Ready doesn't cover: chorister applies what it has for
// an operator, but that lacks what most of them need to start.
func clusterReadyMessage(cluster *choristerv1alpha1.ChoCluster) string {
	var down []string
	for _, name := range slices.Sorted(maps.Keys(cluster.Status.OperatorStatus)) {
		if cluster.Status.OperatorStatus[name] != operatorState(true) {
			down = append(down, name)
		}
	}
	if !cluster.Status.ObservabilityReady {
		down = append(down, "the monitoring stack")
	}
	message := "What chorister has for this cluster is applied"
	if len(down) > 0 {
		message += ". Not running: " + strings.Join(down, ", ")
	}
	return message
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
									Image: "docker.io/aquasec/kube-bench:latest",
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
// Phase 12.1: Operator lifecycle
// ---------------------------------------------------------------------------

type operatorDef struct {
	name      string
	namespace string
	image     string
}

func operatorDefs(ops *choristerv1alpha1.OperatorVersions) []operatorDef {
	var defs []operatorDef
	if ops.Kro != "" {
		defs = append(defs, operatorDef{"kro", "cho-kro-system", "ghcr.io/awslabs/kro:" + ops.Kro})
	}
	if ops.StackGres != "" {
		defs = append(defs, operatorDef{"stackgres", "cho-stackgres-system", "stackgres/operator:" + ops.StackGres})
	}
	if ops.NATS != "" {
		defs = append(defs, operatorDef{"nats", "cho-nats-system", "natsio/nats-server:" + ops.NATS})
	}
	if ops.Dragonfly != "" {
		defs = append(defs, operatorDef{"dragonfly", "cho-dragonfly-system", "docker.dragonflydb.io/dragonflydb/operator:" + ops.Dragonfly})
	}
	if ops.CertManager != "" {
		defs = append(defs, operatorDef{"cert-manager", "cho-cert-manager-system", "quay.io/jetstack/cert-manager-controller:" + ops.CertManager})
	}
	if ops.Gatekeeper != "" {
		defs = append(defs, operatorDef{"gatekeeper", "cho-gatekeeper-system", "openpolicyagent/gatekeeper:" + ops.Gatekeeper})
	}
	if ops.Tetragon != "" {
		defs = append(defs, operatorDef{"tetragon", "cho-tetragon-system", "quay.io/cilium/tetragon:" + ops.Tetragon})
	}
	return defs
}

// reconcileOperators ensures operator Deployments exist and reports per-operator
// status honestly: "Deployed" means the manifest was applied, "Ready" means the
// Deployment's Available condition was actually observed true. It returns
// whether every operator is Ready so the caller can requeue until convergence.
func (r *ChoClusterReconciler) reconcileOperators(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) (bool, error) {
	log := logf.FromContext(ctx)

	allReady := true
	for _, def := range operatorDefs(cluster.Spec.Operators) {
		if err := r.ensureClusterNamespace(ctx, def.namespace, map[string]string{
			clusterLabelManagedBy: "chocluster",
			clusterLabelComponent: "operator-" + def.name,
		}); err != nil {
			return false, err
		}

		ready, err := r.ensureOperatorDeployment(ctx, def)
		if err != nil {
			return false, err
		}

		status := operatorState(ready)
		allReady = allReady && ready
		cluster.Status.OperatorStatus[def.name] = status
		log.Info("Operator reconciled", "operator", def.name, "status", status)
	}

	return allReady, nil
}

func operatorState(ready bool) string {
	if ready {
		return "Ready"
	}
	return "Deployed"
}

// defaultCloudProviderImages maps provider to default controller image.
var defaultCloudProviderImages = map[string]string{
	"aws":   "public.ecr.aws/aws-controllers-k8s/s3-controller:v1.0.17",
	"gcp":   "gcr.io/config-connector/operator:latest",
	"azure": "mcr.microsoft.com/aks/aso/controller:v2.10.0",
}

// reconcileCloudProvider deploys the cloud provider controller for object storage.
func (r *ChoClusterReconciler) reconcileCloudProvider(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	log := logf.FromContext(ctx)
	cp := cluster.Spec.CloudProvider

	image := cp.Image
	if image == "" {
		var ok bool
		image, ok = defaultCloudProviderImages[cp.Provider]
		if !ok {
			return fmt.Errorf("unsupported cloud provider: %s", cp.Provider)
		}
	}

	nsName := "cho-cloud-provider-system"
	if err := r.ensureClusterNamespace(ctx, nsName, map[string]string{
		clusterLabelManagedBy: "chocluster",
		clusterLabelComponent: "cloud-provider-" + cp.Provider,
	}); err != nil {
		return err
	}

	def := operatorDef{
		name:      "cloud-provider-" + cp.Provider,
		namespace: nsName,
		image:     image,
	}
	ready, err := r.ensureOperatorDeployment(ctx, def)
	if err != nil {
		return err
	}

	cluster.Status.OperatorStatus["cloud-provider"] = operatorState(ready)
	log.Info("Cloud provider reconciled", "provider", cp.Provider)
	return nil
}

// deploymentAvailable reports whether the Deployment has an Available
// condition observed true. Status claims must reflect verified state, never
// just the fact that a manifest was applied.
func deploymentAvailable(d *appsv1.Deployment) bool {
	for _, c := range d.Status.Conditions {
		if c.Type == appsv1.DeploymentAvailable && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// ensureOperatorDeployment ensures the operator Deployment exists and returns
// whether it is actually available.
func (r *ChoClusterReconciler) ensureOperatorDeployment(ctx context.Context, def operatorDef) (bool, error) {
	deployName := def.name + "-operator"
	replicas := int32(1)

	deploy := &appsv1.Deployment{}
	err := r.Get(ctx, types.NamespacedName{Name: deployName, Namespace: def.namespace}, deploy)
	if err == nil {
		return deploymentAvailable(deploy), nil
	}
	if errors.IsNotFound(err) {
		deploy = &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      deployName,
				Namespace: def.namespace,
				Labels: map[string]string{
					clusterLabelManagedBy: "chocluster",
					clusterLabelComponent: "operator-" + def.name,
					"app":                 def.name,
				},
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas,
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": def.name},
				},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels: map[string]string{"app": def.name},
					},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{
							{
								Name:  def.name,
								Image: def.image,
								Resources: corev1.ResourceRequirements{
									Requests: corev1.ResourceList{
										corev1.ResourceCPU:    resource.MustParse("100m"),
										corev1.ResourceMemory: resource.MustParse("128Mi"),
									},
								},
							},
						},
					},
				},
			},
		}
		// Freshly created — availability has not been observed yet.
		return false, r.Create(ctx, deploy)
	}
	return false, err
}

// ---------------------------------------------------------------------------
// Phase 11.1: Observability stack (Grafana LGTM)
// ---------------------------------------------------------------------------

type resolvedVersions struct {
	Alloy, Mimir, Loki, Tempo, Grafana string
}

// defaultVersions are the ones observability_docker_test.go ran with these
// settings. Tempo has renamed settings between versions and then doesn't start.
func defaultVersions() resolvedVersions {
	return resolvedVersions{
		Alloy:   "v1.23.0",
		Mimir:   "3.2.7",
		Loki:    "3.5.5",
		Tempo:   "3.0.0",
		Grafana: "13.4.1",
	}
}

// reconcileObservability deploys the monitoring stack, or with onlyLoki what the audit log
// needs of it. Then it still looks whether the rest runs.
func (r *ChoClusterReconciler) reconcileObservability(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, onlyLoki bool) error {
	monNs := audit.MonitoringNamespace(cluster)
	if monNs == "" { // switched off
		cluster.Status.ObservabilityReady = false
		return nil
	}

	if err := r.ensureClusterNamespace(ctx, monNs, map[string]string{
		clusterLabelManagedBy: "chocluster",
		clusterLabelComponent: "monitoring",
	}); err != nil {
		return err
	}

	// Before the pods, so that they are never open.
	for _, policy := range compiler.CompileMonitoringPolicies(monNs, map[string]string{
		clusterLabelManagedBy: "chocluster", clusterLabelComponent: "monitoring",
	}) {
		if err := ensureUnstructured(ctx, r.Client, toUnstructured(policy)); err != nil {
			return fmt.Errorf("close the monitoring stack: %w", err)
		}
	}

	versions := defaultVersions()
	if cluster.Spec.Observability != nil && cluster.Spec.Observability.Versions != nil {
		v := cluster.Spec.Observability.Versions
		if v.Alloy != "" {
			versions.Alloy = v.Alloy
		}
		if v.Mimir != "" {
			versions.Mimir = v.Mimir
		}
		if v.Loki != "" {
			versions.Loki = v.Loki
		}
		if v.Tempo != "" {
			versions.Tempo = v.Tempo
		}
		if v.Grafana != "" {
			versions.Grafana = v.Grafana
		}
	}

	// Resolve retention defaults
	retention := resolvedRetention{
		Metrics: "30d",
		Logs:    "14d",
		Traces:  "7d",
	}
	if cluster.Spec.Observability != nil && cluster.Spec.Observability.Retention != nil {
		ret := cluster.Spec.Observability.Retention
		if ret.Metrics != "" {
			retention.Metrics = ret.Metrics
		}
		if ret.Logs != "" {
			retention.Logs = ret.Logs
		}
		if ret.Traces != "" {
			retention.Traces = ret.Traces
		}
	}

	tracesRetention, err := validation.ParseRetentionDuration(retention.Traces)
	if err != nil {
		return fmt.Errorf("observability.retention.traces %q: %w", retention.Traces, err)
	}

	lokiConf, err := r.reconcileLokiConfig(ctx, monNs, objectStorageFor(cluster, "logs"), retention.Logs)
	if err != nil {
		return err
	}

	if err := r.ensureLokiVolume(ctx, monNs); err != nil {
		return err
	}

	components := []observabilityComponent{
		// Stop the old pod first: two can't use the volume at the same time.
		{name: "loki", port: 3100, config: lokiConf, pod: lokiPod("grafana/loki:" + versions.Loki),
			strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}},
		{name: "mimir", port: 9009, pod: componentPod("mimir", "grafana/mimir:"+versions.Mimir,
			mimirArgs(objectStorageFor(cluster, "metrics"), retention.Metrics)...)},
		{name: "tempo", port: 3200, pod: componentPod("tempo", "grafana/tempo:"+versions.Tempo,
			tempoArgs(objectStorageFor(cluster, "traces"), tracesRetention)...)},
		{name: "alloy", port: 12345, pod: componentPod("alloy", "grafana/alloy:"+versions.Alloy,
			// The image's own arguments, plus an address others can reach.
			"run", "/etc/alloy/config.alloy", "--storage.path=/var/lib/alloy/data",
			"--server.http.listen-addr=0.0.0.0:12345")},
		{name: "grafana", port: 3000, pod: componentPod("grafana", "grafana/grafana:"+versions.Grafana)},
	}

	allAvailable := true
	for _, comp := range components {
		if !onlyLoki || comp.name == "loki" {
			if err := r.ensureComponentDeployment(ctx, monNs, comp); err != nil {
				return err
			}
			if err := r.ensureComponentService(ctx, monNs, comp.name, comp.port); err != nil {
				return err
			}
		}

		d := &appsv1.Deployment{}
		if err := r.Get(ctx, types.NamespacedName{Name: comp.name, Namespace: monNs}, d); err != nil || !deploymentAvailable(d) {
			allAvailable = false
		}
	}

	// ObservabilityReady means the LGTM components were observed available —
	// not merely that their manifests were applied.
	cluster.Status.ObservabilityReady = allAvailable
	return nil
}

type resolvedRetention struct {
	Metrics, Logs, Traces string
}

func mimirArgs(storage objectStorage, metricsRetention string) []string {
	args := []string{
		"-server.http-listen-port=9009", // the port of its Service
		"-auth.multitenancy-enabled=false",
		// The default, 3, refuses every write as long as there is one replica.
		"-ingester.ring.replication-factor=1",
		"-compactor.blocks-retention-period=" + metricsRetention,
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

func tempoArgs(storage objectStorage, tracesRetention time.Duration) []string {
	args := []string{"-backend-scheduler.provider.work.compaction.block-retention=" + tracesRetention.String()}
	switch storage.provider {
	case providerAWS:
		return append(args,
			"-storage.trace.backend=s3",
			"-storage.trace.s3.bucket="+storage.bucket,
			"-storage.trace.s3.endpoint="+storage.s3Endpoint(),
		)
	case providerGCP:
		return append(args,
			"-storage.trace.backend=gcs",
			"-storage.trace.gcs.bucket="+storage.bucket,
		)
	}
	return append(args, "-storage.trace.backend=local", "-storage.trace.local.path=/var/tempo/blocks")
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

// podHashAnnotation, on the pod template, is a hash of what the controller asked
// for. Kubernetes fills in defaults, so the template itself can't be compared.
const podHashAnnotation = "chorister.dev/pod-hash"

func (r *ChoClusterReconciler) ensureComponentDeployment(ctx context.Context, namespace string, comp observabilityComponent) error {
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

	deploy := &appsv1.Deployment{}
	err = r.Get(ctx, types.NamespacedName{Name: comp.name, Namespace: namespace}, deploy)
	if errors.IsNotFound(err) {
		deploy = &appsv1.Deployment{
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
		}
		return r.Create(ctx, deploy)
	}
	if err != nil {
		return err
	}

	current := deploy.Spec.Template
	if current.Annotations[podHashAnnotation] == hash &&
		len(current.Spec.Containers) > 0 && current.Spec.Containers[0].Image == comp.pod.Containers[0].Image {
		return nil
	}
	deploy.Spec.Strategy = comp.strategy
	deploy.Spec.Template = template
	return r.Update(ctx, deploy)
}

func (r *ChoClusterReconciler) ensureComponentService(ctx context.Context, namespace, name string, port int32) error {
	svc := &corev1.Service{}
	err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, svc)
	if errors.IsNotFound(err) {
		svc = &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: namespace,
				Labels: map[string]string{
					clusterLabelManagedBy: "chocluster",
					clusterLabelComponent: name,
				},
			},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app": name},
				Ports: []corev1.ServicePort{
					{Port: port, TargetPort: intstr.FromInt32(port), Protocol: corev1.ProtocolTCP},
				},
			},
		}
		return r.Create(ctx, svc)
	}
	return err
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
// Phase 11.3: Grafana dashboards
// ---------------------------------------------------------------------------

func (r *ChoClusterReconciler) reconcileGrafanaDashboards(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	monNs := audit.MonitoringNamespace(cluster)
	if monNs == "" {
		return nil
	}

	appList := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, appList); err != nil {
		return fmt.Errorf("list ChoApplications for dashboards: %w", err)
	}

	for i := range appList.Items {
		app := &appList.Items[i]
		for _, domain := range app.Spec.Domains {
			dashboardName := fmt.Sprintf("dashboard-%s-%s", app.Name, domain.Name)
			dashboardJSON := generateDashboardJSON(app.Name, domain.Name)

			cm := &corev1.ConfigMap{}
			err := r.Get(ctx, types.NamespacedName{Name: dashboardName, Namespace: monNs}, cm)
			if errors.IsNotFound(err) {
				cm = &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      dashboardName,
						Namespace: monNs,
						Labels: map[string]string{
							clusterLabelManagedBy: "chocluster",
							"grafana_dashboard":   "1",
						},
					},
					Data: map[string]string{
						dashboardName + ".json": dashboardJSON,
					},
				}
				if err := r.Create(ctx, cm); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
		}
	}

	return nil
}

func generateDashboardJSON(appName, domainName string) string {
	dashboard := map[string]any{
		"editable":      true,
		"schemaVersion": 39,
		"tags":          []string{"chorister", appName, domainName},
		"title":         fmt.Sprintf("%s / %s", appName, domainName),
		"uid":           fmt.Sprintf("cho-%s-%s", appName, domainName),
		"version":       1,
		"time":          map[string]string{"from": "now-6h", "to": "now"},
		"panels": []map[string]any{
			{
				"title":       "Pod Status",
				"type":        "stat",
				"datasource":  map[string]string{"type": "prometheus", "uid": "mimir"},
				"description": fmt.Sprintf("Pod status for %s/%s", appName, domainName),
			},
			{
				"title":       "Resource Usage",
				"type":        "timeseries",
				"datasource":  map[string]string{"type": "prometheus", "uid": "mimir"},
				"description": fmt.Sprintf("Resource usage for %s/%s", appName, domainName),
			},
			{
				"title":       "Network Flows",
				"type":        "timeseries",
				"datasource":  map[string]string{"type": "prometheus", "uid": "mimir"},
				"description": fmt.Sprintf("Network flows for %s/%s", appName, domainName),
			},
		},
	}
	b, _ := json.MarshalIndent(dashboard, "", "  ")
	return string(b)
}

// ---------------------------------------------------------------------------
// Phase 16.1: cert-manager ClusterIssuer
// ---------------------------------------------------------------------------

func (r *ChoClusterReconciler) reconcileCertManager(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	// Only set up ClusterIssuer if cert-manager operator is configured
	if cluster.Spec.Operators == nil || cluster.Spec.Operators.CertManager == "" {
		return nil
	}

	issuer := &unstructured.Unstructured{}
	issuer.SetGroupVersionKind(certManagerClusterIssuerGVK)
	issuer.SetName("chorister-cluster-issuer")
	issuer.Object["spec"] = map[string]any{
		"selfSigned": map[string]any{},
	}

	return ensureUnstructured(ctx, r.Client, issuer)
}

var certManagerClusterIssuerGVK = schema.GroupVersionKind{
	Group:   "cert-manager.io",
	Version: "v1",
	Kind:    "ClusterIssuer",
}

// ---------------------------------------------------------------------------
// Phase 21.1: Default sizing templates
// ---------------------------------------------------------------------------

// reconcileDefaultSizingTemplates fills in the templates. No other controller reads
// them yet, and the condition SpecEnforced says so.
func (r *ChoClusterReconciler) reconcileDefaultSizingTemplates(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	if len(cluster.Spec.SizingTemplates) > 0 {
		return nil // the user's own
	}

	// Install default templates
	cluster.Spec.SizingTemplates = compiler.DefaultSizingTemplates()
	if err := r.Update(ctx, cluster); err != nil {
		return fmt.Errorf("install default sizing templates: %w", err)
	}

	// Re-fetch to get the server version (Update returns server state which may
	// not include locally accumulated status changes).
	if err := r.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster); err != nil {
		return fmt.Errorf("re-fetch cluster after sizing template install: %w", err)
	}

	// Re-initialize status maps after re-fetch
	if cluster.Status.OperatorStatus == nil {
		cluster.Status.OperatorStatus = make(map[string]string)
	}

	return nil
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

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
		// Single-cluster mode: clear connectivity map.
		cluster.Status.ClusterConnectivity = nil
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
	if err != nil {
		// Refresh failed — mark all as Unreachable with the error.
		for _, entry := range cluster.Spec.Clusters {
			connectivity[entry.Name] = fmt.Sprintf("Unreachable: %v", err)
		}
		cluster.Status.ClusterConnectivity = connectivity
		setCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:    "ClustersReady",
			Status:  metav1.ConditionFalse,
			Reason:  "RefreshFailed",
			Message: fmt.Sprintf("Could not refresh cluster clients: %v", err),
		})
		return
	}

	for _, entry := range cluster.Spec.Clusters {
		if _, cErr := r.ClusterClients.ClientFor(ctx, entry.Name); cErr != nil {
			connectivity[entry.Name] = fmt.Sprintf("Unreachable: %v", cErr)
		} else {
			connectivity[entry.Name] = "Registered"
		}
	}
	cluster.Status.ClusterConnectivity = connectivity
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
		For(&choristerv1alpha1.ChoCluster{}).
		// Loki has to keep audit events as long as the applications ask for.
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.allClusters),
			builder.WithPredicates(auditRetentionChanged)).
		// Repairs the policies that close the monitoring stack when somebody changes them.
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(r.allClusters),
			builder.WithPredicates(predicate.NewPredicateFuncs(func(o client.Object) bool {
				return o.GetLabels()[clusterLabelManagedBy] == "chocluster"
			}))).
		// For the condition EncryptedStorageAvailable.
		Watches(&storagev1.StorageClass{}, handler.EnqueueRequestsFromMapFunc(r.allClusters)).
		Named("chocluster").
		Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, r.allClusters, admission.Kinds...)
}
