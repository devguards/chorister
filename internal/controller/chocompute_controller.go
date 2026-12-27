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
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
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
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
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
func (r *ChoComputeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) {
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

	var next time.Duration
	defer comeBack(&next, &result, &err)
	if err := goOn(ctx, takeOwnersOff(ctx, r.Client, compute), &next); err != nil {
		return ctrl.Result{}, err
	}
	if wait, err := holdUnpromoted(ctx, r.Client, compute); err != nil || !wait.IsZero() {
		return wait, err
	}

	if refused, err := r.refusedSecrets(ctx, compute); err != nil {
		return ctrl.Result{}, err
	} else if refused != "" {
		again, err := lookHeld(ctx, r.Client, compute)
		if err != nil {
			return ctrl.Result{}, err
		}
		compute.Status.Ready = false
		setCondition(&compute.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "SecretRefused",
			Message: "chorister starts and changes nothing because of this. What ran before goes on running. " + refused, ObservedGeneration: compute.Generation})
		return ctrl.Result{RequeueAfter: again}, r.Status().Update(ctx, compute)
	}

	variant := compute.Spec.Variant
	if variant == "" {
		variant = "long-running"
	}

	made := newMaker(r.Client, compute)
	defer func() { err = made.giveUp(ctx, err) }()
	switch variant {
	case "long-running", "gpu":
		if err := r.reconcileDeployment(ctx, made, compute); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.reconcileService(ctx, made, compute); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.reconcileMetricsService(ctx, made, compute); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.reconcileHPA(ctx, made, compute); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.reconcilePDB(ctx, made, compute); err != nil {
			return ctrl.Result{}, err
		}
	case "job":
		if err := r.reconcileJob(ctx, made, compute); err != nil {
			return ctrl.Result{}, err
		}
	case "cronjob":
		if err := r.reconcileCronJob(ctx, made, compute); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Update status
	res, err := r.updateStatus(ctx, made, compute, variant)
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

// passwordsAnnotation is on the pods of a Deployment and says of which time the passwords are that they
// started with. A pod reads its Secrets only when it starts, so a new time starts new pods.
const passwordsAnnotation = "chorister.dev/passwords"

// passwordTimes returns the passwordsAnnotation for compute. has is the one that its Deployment has. The
// time of a Secret there stays until the database takes the new password: a pod that starts
// before that couldn't log in.
func (r *ChoComputeReconciler) passwordTimes(ctx context.Context, compute *choristerv1alpha1.ChoCompute, has string) (string, error) {
	before := map[string]string{}
	for entry := range strings.SplitSeq(has, ",") {
		name, at, _ := strings.Cut(entry, "=")
		before[name] = at
	}
	var times []string
	for _, name := range slices.Sorted(maps.Keys(validation.SecretsOf(compute))) {
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: compute.Namespace, Name: name}, secret); client.IgnoreNotFound(err) != nil {
			return "", err
		}
		at := secret.Annotations[passwordChangedAnnotation]
		if had := before[name]; had != "" && (at == "" || at != secret.Annotations[passwordWorksAnnotation]) {
			at = had
		}
		if at != "" {
			times = append(times, name+"="+at)
		}
	}
	return strings.Join(times, ","), nil
}

// usersOf maps a Secret to the computes that name it.
func (r *ChoComputeReconciler) usersOf(ctx context.Context, secret client.Object) (requests []reconcile.Request) {
	list := &choristerv1alpha1.ChoComputeList{}
	if err := r.List(ctx, list, client.InNamespace(secret.GetNamespace())); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list the computes that name a Secret")
		return nil
	}
	for i := range list.Items {
		if _, ok := validation.SecretsOf(&list.Items[i])[secret.GetName()]; ok {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}

func (r *ChoComputeReconciler) reconcileDeployment(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute) error {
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
	if err := r.Get(ctx, client.ObjectKeyFromObject(desired), existing); client.IgnoreNotFound(err) != nil {
		return err
	}
	times, err := r.passwordTimes(ctx, compute, existing.Spec.Template.Annotations[passwordsAnnotation])
	if err != nil {
		return err
	}
	if times != "" {
		desired.Spec.Template.Annotations = map[string]string{passwordsAnnotation: times}
		// A quarter at a time, as Kubernetes does it, and never fewer than there should be.
		desired.Spec.Strategy = appsv1.DeploymentStrategy{Type: appsv1.RollingUpdateDeploymentStrategyType,
			RollingUpdate: &appsv1.RollingUpdateDeployment{MaxSurge: ptr.To(intstr.FromString("25%")), MaxUnavailable: ptr.To(intstr.FromInt32(0))}}
	}

	// The autoscaler decides how many run, once there is one. It leaves a Deployment
	// with none alone.
	if compute.Spec.Autoscaling != nil {
		if ptr.Deref(existing.Spec.Replicas, 0) > 0 {
			desired.Spec.Replicas = existing.Spec.Replicas
		}
		made.scaled = true
		defer func() { made.scaled = false }()
	}
	return made.put(ctx, desired)
}

func (r *ChoComputeReconciler) reconcileService(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute) error {
	if compute.Spec.Port == nil {
		return r.deleteOwned(ctx, made, compute, compute.Name, &corev1.Service{})
	}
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

	return made.put(ctx, desired)
}

// reconcileMetricsService makes a Service without an address of its own, whose name leads to every
// pod: the collector has to ask each of them, also those that aren't ready.
func (r *ChoComputeReconciler) reconcileMetricsService(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute) error {
	name := compiler.MetricsService(compute.Name)
	if compute.Spec.Metrics == nil {
		return r.deleteOwned(ctx, made, compute, name, &corev1.Service{})
	}
	labels := computeLabels(compute)
	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: compute.Namespace, Labels: labels},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeClusterIP,
			ClusterIP:                corev1.ClusterIPNone,
			Selector:                 labels,
			PublishNotReadyAddresses: true,
			Ports: []corev1.ServicePort{{
				Port:       compute.Spec.Metrics.Port,
				TargetPort: intstr.FromInt32(compute.Spec.Metrics.Port),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
	}
	if err := controllerutil.SetControllerReference(compute, desired, r.Scheme); err != nil {
		return err
	}
	return made.put(ctx, desired)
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
func (r *ChoComputeReconciler) reconcileJob(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute) error {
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
	if errors.IsNotFound(err) || err == nil && existing.Annotations[jobRunAnnotation] == jobRun(compute) && metav1.IsControlledBy(existing, compute) {
		return made.put(ctx, desired)
	}
	// What the record says counts more than what is on the Job. Otherwise whoever changes the note there
	// makes a migration run twice, and whoever takes the owner away has a Job that nobody looks at.
	if record := made.record("Job", compute.Name); err == nil {
		switch {
		case record == nil && !metav1.IsControlledBy(existing, compute): // It was there before the component.
			return made.notOurs(ctx, desired, existing, nil)
		case record == nil:
		case record.UID == string(existing.UID) && record.Run == jobRun(compute):
			return made.put(ctx, desired)
		case record.UID != string(existing.UID) && !metav1.IsControlledBy(existing, compute):
			return made.notOurs(ctx, desired, existing, record)
		}
	}
	if err != nil || !metav1.IsControlledBy(existing, compute) {
		return err
	}
	if existing.DeletionTimestamp != nil { // The next one starts when nothing of this one runs any more.
		kind := batchv1.SchemeGroupVersion.WithKind("Job")
		if kept, err := made.isKept(ctx, kind, existing); err != nil || !kept || !isHeld(existing) {
			return err
		}
		made.noteHeld(ctx, kind, existing, made.record("Job", compute.Name))
		return nil
	}
	// Kubernetes can't change the pods of a Job. The UID, because the cache may still have
	// the old Job when the new one is there.
	return made.drop(ctx, existing, client.PropagationPolicy(metav1.DeletePropagationForeground), client.Preconditions{UID: &existing.UID})
}

func (r *ChoComputeReconciler) reconcileCronJob(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute) error {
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

	return made.put(ctx, desired)
}

func (r *ChoComputeReconciler) reconcileHPA(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute) error {
	hpaName := compute.Name + hpaSuffix
	if compute.Spec.Autoscaling == nil {
		return r.deleteOwned(ctx, made, compute, hpaName, &autoscalingv2.HorizontalPodAutoscaler{})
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

	return made.put(ctx, desired)
}

// deleteOwned deletes what compute no longer asks for, if it made it.
func (r *ChoComputeReconciler) deleteOwned(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute, name string, obj client.Object) error {
	err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: compute.Namespace}, obj)
	if err != nil || !metav1.IsControlledBy(obj, compute) {
		return client.IgnoreNotFound(err)
	}
	return made.drop(ctx, obj)
}

// podsToKeep returns how many pods of compute have to run while nodes are emptied. With none, it has no PodDisruptionBudget.
func podsToKeep(compute *choristerv1alpha1.ChoCompute) int32 {
	replicas := int32(1)
	if compute.Spec.Replicas != nil {
		replicas = *compute.Spec.Replicas
	}
	if compute.Spec.Autoscaling != nil {
		replicas = compute.Spec.Autoscaling.MinReplicas // Asking for more would keep nodes from being emptied.
	}

	return max(replicas-1, 0)
}

func (r *ChoComputeReconciler) reconcilePDB(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute) error {
	pdbName := compute.Name + pdbSuffix
	keep := podsToKeep(compute)
	if keep == 0 {
		return r.deleteOwned(ctx, made, compute, pdbName, &policyv1.PodDisruptionBudget{})
	}

	labels := computeLabels(compute)
	minAvailable := intstr.FromInt32(keep)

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

	return made.put(ctx, desired)
}

func (r *ChoComputeReconciler) updateStatus(ctx context.Context, made *maker, compute *choristerv1alpha1.ChoCompute, variant string) (ctrl.Result, error) {
	// Not read again: what made found counts only for the status that it went by.
	key := client.ObjectKeyFromObject(compute)
	var problem string
	var err error
	var workload client.Object
	switch variant {
	case "long-running", "gpu":
		deploy := &appsv1.Deployment{}
		workload = deploy
		problem, err = workloadProblem(ctx, r.Client, key, deploy)
		compute.Status.ReadyReplicas = deploy.Status.ReadyReplicas
	case "job":
		job := &batchv1.Job{}
		workload = job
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

	cond, res := workloadCondition(compute, problem, workload)
	switch {
	case variant == "job" && problem == "":
		cond.Message += " or has finished"
	case variant == "cronjob":
		cond.Reason, cond.Message = "Scheduled", "Scheduled. Whether its runs work isn't checked"
	}
	compute.Status.Ready = problem == ""
	setCondition(&compute.Status.Conditions, cond)
	reportNotEnforced(compute, &compute.Status.Conditions)
	res = made.finish(ctx, compute, &compute.Status.Conditions, res)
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
		WithEventFilter(seesDeletions).
		For(&choristerv1alpha1.ChoCompute{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&batchv1.Job{}).
		Owns(&batchv1.CronJob{}).
		Owns(&autoscalingv2.HorizontalPodAutoscaler{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.usersOf)). // It can have a new password.
		Named("chocompute").
		Complete(r)
}
