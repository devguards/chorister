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
	"maps"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/validation"
)

// ChoComputeReconciler reconciles a ChoCompute object
type ChoComputeReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	// ControllerRevision is the revision name of this controller instance.
	// When set, the controller only reconciles resources in namespaces
	// that match this revision via the chorister.dev/rev label, or
	// in unlabeled namespaces when this matches the stable revision in ChoCluster.
	ControllerRevision string
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chocomputes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chocomputes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chocomputes/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=autoscaling,resources=horizontalpodautoscalers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete

// Reconcile moves the cluster state to match the desired ChoCompute spec.
func (r *ChoComputeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	compute := &choristerv1alpha1.ChoCompute{}
	if err := r.Get(ctx, req.NamespacedName, compute); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Phase 19.1: Controller revision labeling — skip if namespace revision doesn't match
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, compute.Namespace); err != nil {
			return ctrl.Result{}, err
		} else if skip {
			log.Info("Skipping reconciliation: revision mismatch", "namespace", compute.Namespace, "controllerRevision", r.ControllerRevision)
			return ctrl.Result{}, nil
		}
	}

	if wait, err := holdUnpromoted(ctx, r.Client, compute); err != nil || !wait.IsZero() {
		return wait, err
	}

	if refused, err := r.refusedSecrets(ctx, compute); err != nil {
		return ctrl.Result{}, err
	} else if refused != "" {
		compute.Status.Ready = false
		setCondition(&compute.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "SecretRefused",
			Message: "chorister starts and changes nothing because of this. What ran before goes on running. " + refused, ObservedGeneration: compute.Generation})
		return ctrl.Result{RequeueAfter: uneditedInterval}, r.Status().Update(ctx, compute)
	}

	variant := compute.Spec.Variant
	if variant == "" {
		variant = "long-running"
	}

	switch variant {
	case "long-running", "gpu":
		if err := r.reconcileDeployment(ctx, compute); err != nil {
			return ctrl.Result{}, err
		}
		if compute.Spec.Port != nil {
			if err := r.reconcileService(ctx, compute); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.reconcileHPA(ctx, compute); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.reconcilePDB(ctx, compute); err != nil {
			return ctrl.Result{}, err
		}
	case "job":
		if err := r.reconcileJob(ctx, compute); err != nil {
			return ctrl.Result{}, err
		}
	case "cronjob":
		if err := r.reconcileCronJob(ctx, compute); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Update status
	res, err := r.updateStatus(ctx, compute, variant)
	if err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoCompute", "name", compute.Name, "variant", variant)
	return res, nil
}

// refusedSecrets says which Secrets compute may not have. The webhook knows only the names,
// and somebody can switch it off.
func (r *ChoComputeReconciler) refusedSecrets(ctx context.Context, compute *choristerv1alpha1.ChoCompute) (string, error) {
	secrets := validation.SecretsOf(compute)
	if len(secrets) == 0 {
		return "", nil
	}
	// Whoever switches the webhooks off can also write any domain into a component.
	domains := map[string]bool{compute.Spec.Domain: true}
	databases := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.List(ctx, databases, client.InNamespace(compute.Namespace)); err != nil {
		return "", err
	}
	for _, db := range databases.Items {
		domains[db.Spec.Domain] = true
	}
	var refused []string
	for _, name := range slices.Sorted(maps.Keys(secrets)) {
		var problem error
		for _, domain := range slices.Sorted(maps.Keys(domains)) {
			problem = cmp.Or(problem, validation.CheckSecretName(domain, name))
		}
		if problem == nil {
			secret := &corev1.Secret{}
			err := r.Get(ctx, client.ObjectKey{Namespace: compute.Namespace, Name: name}, secret)
			if client.IgnoreNotFound(err) != nil {
				return "", err
			}
			if err == nil {
				problem = validation.CheckSecret(compute.Spec.Domain, secret)
			}
		}
		if problem != nil {
			refused = append(refused, fmt.Sprintf("Variable %s: %s", secrets[name], problem))
		}
	}
	return joinMessages(refused), nil
}

func (r *ChoComputeReconciler) reconcileDeployment(ctx context.Context, compute *choristerv1alpha1.ChoCompute) error {
	labels := computeLabels(compute)
	replicas := int32(1)
	if compute.Spec.Replicas != nil {
		replicas = *compute.Spec.Replicas
	}

	container := corev1.Container{
		Name:      compute.Name,
		Image:     compute.Spec.Image,
		Env:       compute.Spec.Env,
		Command:   compute.Spec.Command,
		Args:      compute.Spec.Args,
		Resources: computeResources(compute),
	}

	if compute.Spec.Port != nil {
		container.Ports = []corev1.ContainerPort{{
			ContainerPort: *compute.Spec.Port,
			Protocol:      corev1.ProtocolTCP,
		}}
	}

	// GPU support
	if compute.Spec.GPU != nil {
		gpuType := compute.Spec.GPU.Type
		if gpuType == "" {
			gpuType = "nvidia.com/gpu"
		}
		if container.Resources.Limits == nil {
			container.Resources.Limits = corev1.ResourceList{}
		}
		gpuQty := *resource.NewQuantity(int64(compute.Spec.GPU.Count), resource.DecimalSI)
		container.Resources.Limits[corev1.ResourceName(gpuType)] = gpuQty
	}

	desired := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      compute.Name,
			Namespace: compute.Namespace,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{
				MatchLabels: labels,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{container},
				},
			},
		},
	}
	restrictPod(&desired.Spec.Template.Spec, compute.Spec.RunAsUser)
	if err := controllerutil.SetControllerReference(compute, desired, r.Scheme); err != nil {
		return err
	}

	existing := &appsv1.Deployment{}
	err := r.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	// The autoscaler decides how many run, once there is one. It leaves a Deployment
	// with none alone.
	if compute.Spec.Autoscaling != nil && ptr.Deref(existing.Spec.Replicas, 0) > 0 {
		desired.Spec.Replicas = existing.Spec.Replicas
	}

	// Update if spec changed
	if !equality.Semantic.DeepEqual(existing.Spec.Template, desired.Spec.Template) ||
		!equality.Semantic.DeepEqual(existing.Spec.Replicas, desired.Spec.Replicas) {
		existing.Spec.Template = desired.Spec.Template
		existing.Spec.Replicas = desired.Spec.Replicas
		return r.Update(ctx, existing)
	}
	return nil
}

func (r *ChoComputeReconciler) reconcileService(ctx context.Context, compute *choristerv1alpha1.ChoCompute) error {
	labels := computeLabels(compute)
	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      compute.Name,
			Namespace: compute.Namespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: labels,
			Ports: []corev1.ServicePort{{
				Port:       *compute.Spec.Port,
				TargetPort: intstr.FromInt32(*compute.Spec.Port),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
	}
	if err := controllerutil.SetControllerReference(compute, desired, r.Scheme); err != nil {
		return err
	}

	existing := &corev1.Service{}
	err := r.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	// Update ports if changed
	if !equality.Semantic.DeepEqual(existing.Spec.Ports, desired.Spec.Ports) ||
		!equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) {
		existing.Spec.Ports = desired.Spec.Ports
		existing.Spec.Selector = desired.Spec.Selector
		return r.Update(ctx, existing)
	}
	return nil
}

// jobRunAnnotation is on a Job and tells what it was made for.
const jobRunAnnotation = "chorister.dev/job-run"

// jobRun changes when a job is edited, and so has to run again. It is about what the
// ChoCompute says and not about the Job made from it, because a new version of chorister
// that makes it a little differently is no reason to run a migration twice.
func jobRun(compute *choristerv1alpha1.ChoCompute) string {
	s := compute.Spec
	return shortHash(s.Image, s.Command, s.Args, s.Env, s.Resources, s.RunAsUser)
}

// reconcileJob makes the Job. One that was made for an earlier version of the ChoCompute
// is stopped, if it still runs, and replaced once its pods are gone: two versions never
// run at the same time.
func (r *ChoComputeReconciler) reconcileJob(ctx context.Context, compute *choristerv1alpha1.ChoCompute) error {
	labels := computeLabels(compute)
	container := corev1.Container{
		Name:      compute.Name,
		Image:     compute.Spec.Image,
		Env:       compute.Spec.Env,
		Command:   compute.Spec.Command,
		Args:      compute.Spec.Args,
		Resources: computeResources(compute),
	}

	desired := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:        compute.Name,
			Namespace:   compute.Namespace,
			Labels:      labels,
			Annotations: map[string]string{jobRunAnnotation: jobRun(compute)},
		},
		Spec: batchv1.JobSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					Containers:    []corev1.Container{container},
					RestartPolicy: corev1.RestartPolicyNever,
				},
			},
		},
	}
	restrictPod(&desired.Spec.Template.Spec, compute.Spec.RunAsUser)
	if err := controllerutil.SetControllerReference(compute, desired, r.Scheme); err != nil {
		return err
	}

	existing := &batchv1.Job{}
	err := r.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil || existing.Annotations[jobRunAnnotation] == jobRun(compute) ||
		!metav1.IsControlledBy(existing, compute) || existing.DeletionTimestamp != nil {
		return err
	}
	// Kubernetes can't change the pods of a Job. The UID, because the cache may still have
	// the old Job when the new one is there.
	return client.IgnoreNotFound(r.Delete(ctx, existing, client.PropagationPolicy(metav1.DeletePropagationForeground),
		client.Preconditions{UID: &existing.UID}))
}

func (r *ChoComputeReconciler) reconcileCronJob(ctx context.Context, compute *choristerv1alpha1.ChoCompute) error {
	labels := computeLabels(compute)
	container := corev1.Container{
		Name:      compute.Name,
		Image:     compute.Spec.Image,
		Env:       compute.Spec.Env,
		Command:   compute.Spec.Command,
		Args:      compute.Spec.Args,
		Resources: computeResources(compute),
	}

	desired := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{
			Name:      compute.Name,
			Namespace: compute.Namespace,
			Labels:    labels,
		},
		Spec: batchv1.CronJobSpec{
			Schedule: compute.Spec.Schedule,
			JobTemplate: batchv1.JobTemplateSpec{
				Spec: batchv1.JobSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: labels},
						Spec: corev1.PodSpec{
							Containers:    []corev1.Container{container},
							RestartPolicy: corev1.RestartPolicyNever,
						},
					},
				},
			},
		},
	}
	restrictPod(&desired.Spec.JobTemplate.Spec.Template.Spec, compute.Spec.RunAsUser)
	if err := controllerutil.SetControllerReference(compute, desired, r.Scheme); err != nil {
		return err
	}

	existing := &batchv1.CronJob{}
	err := r.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec, desired.Spec) {
		existing.Spec = desired.Spec
		return r.Update(ctx, existing)
	}
	return nil
}

func (r *ChoComputeReconciler) reconcileHPA(ctx context.Context, compute *choristerv1alpha1.ChoCompute) error {
	hpaName := fmt.Sprintf("%s-hpa", compute.Name)
	if compute.Spec.Autoscaling == nil {
		return r.deleteOwned(ctx, compute, hpaName, &autoscalingv2.HorizontalPodAutoscaler{})
	}

	as := compute.Spec.Autoscaling
	labels := computeLabels(compute)

	metrics := []autoscalingv2.MetricSpec{}
	if as.TargetCPUPercent != nil {
		metrics = append(metrics, autoscalingv2.MetricSpec{
			Type: autoscalingv2.ResourceMetricSourceType,
			Resource: &autoscalingv2.ResourceMetricSource{
				Name: corev1.ResourceCPU,
				Target: autoscalingv2.MetricTarget{
					Type:               autoscalingv2.UtilizationMetricType,
					AverageUtilization: as.TargetCPUPercent,
				},
			},
		})
	}
	if as.TargetMemoryPercent != nil {
		metrics = append(metrics, autoscalingv2.MetricSpec{
			Type: autoscalingv2.ResourceMetricSourceType,
			Resource: &autoscalingv2.ResourceMetricSource{
				Name: corev1.ResourceMemory,
				Target: autoscalingv2.MetricTarget{
					Type:               autoscalingv2.UtilizationMetricType,
					AverageUtilization: as.TargetMemoryPercent,
				},
			},
		})
	}

	desired := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{
			Name:      hpaName,
			Namespace: compute.Namespace,
			Labels:    labels,
		},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       compute.Name,
			},
			MinReplicas: &as.MinReplicas,
			MaxReplicas: as.MaxReplicas,
			Metrics:     metrics,
		},
	}
	if err := controllerutil.SetControllerReference(compute, desired, r.Scheme); err != nil {
		return err
	}

	existing := &autoscalingv2.HorizontalPodAutoscaler{}
	err := r.Get(ctx, types.NamespacedName{Name: hpaName, Namespace: compute.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec, desired.Spec) {
		existing.Spec = desired.Spec
		return r.Update(ctx, existing)
	}
	return nil
}

// deleteOwned deletes what compute no longer asks for, if it made it.
func (r *ChoComputeReconciler) deleteOwned(ctx context.Context, compute *choristerv1alpha1.ChoCompute, name string, obj client.Object) error {
	err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: compute.Namespace}, obj)
	if err != nil || !metav1.IsControlledBy(obj, compute) {
		return client.IgnoreNotFound(err)
	}
	return client.IgnoreNotFound(r.Delete(ctx, obj))
}

func (r *ChoComputeReconciler) reconcilePDB(ctx context.Context, compute *choristerv1alpha1.ChoCompute) error {
	replicas := int32(1)
	if compute.Spec.Replicas != nil {
		replicas = *compute.Spec.Replicas
	}
	if compute.Spec.Autoscaling != nil {
		replicas = compute.Spec.Autoscaling.MinReplicas // Asking for more would keep nodes from being emptied.
	}

	// Only create PDB when replicas > 1
	pdbName := fmt.Sprintf("%s-pdb", compute.Name)
	if replicas <= 1 {
		return r.deleteOwned(ctx, compute, pdbName, &policyv1.PodDisruptionBudget{})
	}

	labels := computeLabels(compute)
	minAvailable := intstr.FromInt32(replicas - 1)

	desired := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pdbName,
			Namespace: compute.Namespace,
			Labels:    labels,
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: &minAvailable,
			Selector:     &metav1.LabelSelector{MatchLabels: labels},
		},
	}
	if err := controllerutil.SetControllerReference(compute, desired, r.Scheme); err != nil {
		return err
	}

	existing := &policyv1.PodDisruptionBudget{}
	err := r.Get(ctx, types.NamespacedName{Name: pdbName, Namespace: compute.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec.MinAvailable, desired.Spec.MinAvailable) {
		existing.Spec.MinAvailable = desired.Spec.MinAvailable
		return r.Update(ctx, existing)
	}
	return nil
}

func (r *ChoComputeReconciler) updateStatus(ctx context.Context, compute *choristerv1alpha1.ChoCompute, variant string) (ctrl.Result, error) {
	// Re-fetch to avoid conflicts
	key := client.ObjectKeyFromObject(compute)
	if err := r.Get(ctx, key, compute); err != nil {
		return ctrl.Result{}, err
	}

	var problem string
	var err error
	switch variant {
	case "long-running", "gpu":
		deploy := &appsv1.Deployment{}
		problem, err = workloadProblem(ctx, r.Client, key, deploy)
		compute.Status.ReadyReplicas = deploy.Status.ReadyReplicas
	case "job":
		job := &batchv1.Job{}
		problem, err = workloadProblem(ctx, r.Client, key, job)
		switch {
		case job.UID == "": // It isn't there yet.
		case !metav1.IsControlledBy(job, compute):
			problem = "there is a Job with this name that chorister didn't make: delete or rename it"
		case job.Annotations[jobRunAnnotation] != jobRun(compute):
			problem = "the Job of the version before is stopping"
		}
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	// Phase 19.3: Record the controller revision that compiled this resource
	if r.ControllerRevision != "" {
		compute.Status.CompiledWithRevision = r.ControllerRevision
	}

	cond, res := workloadCondition(compute, problem)
	switch {
	case variant == "job" && problem == "":
		cond.Message = "Runs or has finished"
	case variant == "cronjob":
		cond.Reason, cond.Message = "Scheduled", "Scheduled. Whether its runs work isn't checked"
	}
	compute.Status.Ready = problem == ""
	setCondition(&compute.Status.Conditions, cond)
	reportNotEnforced(compute, &compute.Status.Conditions)
	return res, r.Status().Update(ctx, compute)
}

func computeLabels(compute *choristerv1alpha1.ChoCompute) map[string]string {
	return map[string]string{
		labelApplication: compute.Spec.Application,
		labelDomain:      compute.Spec.Domain,
		"app":            compute.Name,
	}
}

func computeResources(compute *choristerv1alpha1.ChoCompute) corev1.ResourceRequirements {
	if compute.Spec.Resources != nil {
		return *compute.Spec.Resources
	}
	return corev1.ResourceRequirements{}
}

func conditionStatus(ready bool) metav1.ConditionStatus {
	if ready {
		return metav1.ConditionTrue
	}
	return metav1.ConditionFalse
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoComputeReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoCompute{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&batchv1.Job{}).
		Owns(&batchv1.CronJob{}).
		Owns(&autoscalingv2.HorizontalPodAutoscaler{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		Named("chocompute").
		Complete(r)
}
