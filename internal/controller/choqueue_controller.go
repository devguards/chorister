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
	"crypto/sha256"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/validation"
)

const queueFinalizerName = "chorister.dev/queue-archive"

// queueSizeMap maps size names to resource requirements for NATS.
var queueSizeMap = map[string]corev1.ResourceRequirements{
	"small": {
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("250m"),
			corev1.ResourceMemory: resource.MustParse("256Mi"),
		},
	},
	"medium": {
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("250m"),
			corev1.ResourceMemory: resource.MustParse("512Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("500m"),
			corev1.ResourceMemory: resource.MustParse("1Gi"),
		},
	},
	"large": {
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("500m"),
			corev1.ResourceMemory: resource.MustParse("1Gi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("1"),
			corev1.ResourceMemory: resource.MustParse("2Gi"),
		},
	},
}

// natsUser runs NATS. The image names no user, so it would start as root, and the
// namespace refuses that.
const natsUser = int64(1000)

// ChoQueueReconciler reconciles a ChoQueue object
type ChoQueueReconciler struct {
	client.Client
	Scheme             *runtime.Scheme
	ControllerRevision string
}

// +kubebuilder:rbac:groups=chorister.dev,resources=choqueues,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=choqueues/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=choqueues/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile moves the cluster state to match the desired ChoQueue spec.
func (r *ChoQueueReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	queue := &choristerv1alpha1.ChoQueue{}
	if err := r.Get(ctx, req.NamespacedName, queue); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Controller revision labeling — skip if namespace revision doesn't match
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, queue.Namespace); err != nil {
			return ctrl.Result{}, err
		} else if skip {
			log.Info("Skipping reconciliation: revision mismatch", "namespace", queue.Namespace, "controllerRevision", r.ControllerRevision)
			return ctrl.Result{}, nil
		}
	}

	if err := markVolumes(ctx, r.Client, queue); err != nil {
		return ctrl.Result{}, err
	}

	// Handle deletion via finalizer
	if !queue.DeletionTimestamp.IsZero() {
		return r.handleQueueDeletion(ctx, queue)
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(queue, queueFinalizerName) {
		controllerutil.AddFinalizer(queue, queueFinalizerName)
		if err := r.Update(ctx, queue); err != nil {
			return ctrl.Result{}, err
		}
	}

	if lifecycleOf(queue).archived() {
		return reconcileArchived(ctx, r.Client, queue)
	}

	// ---- Normal Active reconciliation ----

	// Branch on queue type: streaming variant uses a different backing system
	if queue.Spec.Type == "streaming" {
		return r.reconcileStreamingQueue(ctx, queue)
	}

	size, err := queueVolumeSize(queue)
	if err != nil {
		queue.Status.Ready = false
		setCondition(&queue.Status.Conditions, invalidSize(queue, "storageSize", err))
		return ctrl.Result{}, r.Status().Update(ctx, queue)
	}
	jsConfig, err := buildJetStreamConfig(queue.Spec.JetStream)
	if err != nil {
		queue.Status.Ready = false
		setCondition(&queue.Status.Conditions, invalidSize(queue, "jetStream.maxBytes", err))
		return ctrl.Result{}, r.Status().Update(ctx, queue)
	}
	where, err := chooseDisk(ctx, r.Client, queue, "", false, validation.ClaimOfStatefulSet(queue.Name))
	if err != nil {
		return ctrl.Result{}, err
	}
	if where.refused {
		queue.Status.Ready = false
		setCondition(&queue.Status.Conditions, where.condition)
		setCondition(&queue.Status.Conditions, where.ready())
		return ctrl.Result{RequeueAfter: diskCheckInterval}, r.Status().Update(ctx, queue)
	}

	// Reconcile the NATS StatefulSet
	if err := r.reconcileStatefulSet(ctx, queue, size, jsConfig, where.class); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile the headless Service for the StatefulSet
	if err := r.reconcileService(ctx, queue); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile the client Service
	if err := r.reconcileClientService(ctx, queue); err != nil {
		return ctrl.Result{}, err
	}

	// Ensure credential secret
	secretName := fmt.Sprintf("%s--queue--%s-credentials", queue.Spec.Domain, queue.Name)
	if err := r.ensureCredentialSecret(ctx, queue, secretName); err != nil {
		return ctrl.Result{}, err
	}

	// Update status
	if err := r.Get(ctx, req.NamespacedName, queue); err != nil {
		return ctrl.Result{}, err
	}
	queue.Status.CredentialsSecretRef = secretName
	problem, err := workloadProblem(ctx, r.Client, req.NamespacedName, &appsv1.StatefulSet{})
	if err != nil {
		return ctrl.Result{}, err
	}
	cond, res := workloadCondition(queue, problem)
	queue.Status.Ready = problem == ""
	if queue.Status.Lifecycle == "" {
		queue.Status.Lifecycle = "Active"
	}

	setCondition(&queue.Status.Conditions, cond)
	reportNotEnforced(queue, &queue.Status.Conditions)
	setCondition(&queue.Status.Conditions, where.condition)

	if err := r.Status().Update(ctx, queue); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoQueue", "name", queue.Name, "type", queue.Spec.Type)
	return res, nil
}

// reconcileStreamingQueue says that there is no streaming queue. Installing an operator
// for one (AutoMQ, Strimzi) wouldn't help: chorister has nothing that would ask it.
func (r *ChoQueueReconciler) reconcileStreamingQueue(ctx context.Context, queue *choristerv1alpha1.ChoQueue) (ctrl.Result, error) {
	if err := r.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, queue); err != nil {
		return ctrl.Result{}, err
	}
	setCondition(&queue.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reasonNotEnforced,
		Message:            "There is no queue: chorister can't run streaming queues yet",
		ObservedGeneration: queue.Generation,
	})
	queue.Status.Ready = false
	reportNotEnforced(queue, &queue.Status.Conditions)
	// Lifecycle stays empty: nothing was created.
	if err := r.Status().Update(ctx, queue); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, fmt.Errorf("streaming queue variant not supported")
}

// handleQueueDeletion processes the finalizer on deletion.
func (r *ChoQueueReconciler) handleQueueDeletion(ctx context.Context, queue *choristerv1alpha1.ChoQueue) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	if !controllerutil.ContainsFinalizer(queue, queueFinalizerName) {
		return ctrl.Result{}, nil
	}

	// Check if in sandbox namespace — immediate deletion
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: queue.Namespace}, ns); err == nil {
		if _, ok := ns.Labels[labelSandbox]; ok {
			log.Info("Deleting sandbox ChoQueue immediately", "name", queue.Name)
			controllerutil.RemoveFinalizer(queue, queueFinalizerName)
			return ctrl.Result{}, r.Update(ctx, queue)
		}
	}

	// Production: remove finalizer to allow deletion
	controllerutil.RemoveFinalizer(queue, queueFinalizerName)
	return ctrl.Result{}, r.Update(ctx, queue)
}

// configHashAnnotation, on the pod template, is a hash of the file that NATS reads.
const configHashAnnotation = "chorister.dev/config-hash"

func (r *ChoQueueReconciler) reconcileStatefulSet(ctx context.Context, queue *choristerv1alpha1.ChoQueue, size resource.Quantity, jsConfig, storageClass string) error {
	labels := queueLabels(queue)
	resources := queueResources(queue)
	replicas := int32(1)

	// Build NATS args: enable JetStream with persistent data directory.
	natsArgs := []string{"-js"}

	// Build JetStream config file content if custom settings are provided.
	var configVolumeSource *corev1.VolumeSource
	var configVolumeMount *corev1.VolumeMount
	var annotations map[string]string
	if jsConfig == "" {
		natsArgs = append(natsArgs, "-sd", "/data")
	} else {
		// The file says it too, and NATS doesn't start when it is told twice.
		natsArgs = append(natsArgs, "-c", "/etc/nats/jetstream.conf")
		configVolumeSource = &corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{
					Name: queue.Name + "-js-config",
				},
			},
		}
		configVolumeMount = &corev1.VolumeMount{
			Name: "js-config", MountPath: "/etc/nats",
		}
		// NATS reads the file only when it starts. Another hash makes another pod.
		annotations = map[string]string{configHashAnnotation: fmt.Sprintf("%x", sha256.Sum256([]byte(jsConfig)))}
		// Ensure the ConfigMap exists.
		if err := r.ensureJetStreamConfigMap(ctx, queue, jsConfig); err != nil {
			return err
		}
	}

	volumeMounts := []corev1.VolumeMount{
		{Name: "data", MountPath: "/data"},
	}
	if configVolumeMount != nil {
		volumeMounts = append(volumeMounts, *configVolumeMount)
	}

	volumes := []corev1.Volume{}
	if configVolumeSource != nil {
		volumes = append(volumes, corev1.Volume{
			Name:         "js-config",
			VolumeSource: *configVolumeSource,
		})
	}

	desired := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      queue.Name,
			Namespace: queue.Namespace,
			Labels:    labels,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    &replicas,
			ServiceName: queue.Name + "-headless",
			Selector: &metav1.LabelSelector{
				MatchLabels: labels,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: annotations},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:      "nats",
							Image:     "nats:2-alpine",
							Args:      natsArgs,
							Resources: resources,
							Ports: []corev1.ContainerPort{
								{Name: "client", ContainerPort: 4222, Protocol: corev1.ProtocolTCP},
								{Name: "cluster", ContainerPort: 6222, Protocol: corev1.ProtocolTCP},
								{Name: "monitor", ContainerPort: 8222, Protocol: corev1.ProtocolTCP},
							},
							VolumeMounts: volumeMounts,
						},
					},
					Volumes: volumes,
				},
			},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:   "data",
						Labels: labels,
					},
					Spec: corev1.PersistentVolumeClaimSpec{
						AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
						Resources: corev1.VolumeResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceStorage: size,
							},
						},
					},
				},
			},
		},
	}
	if storageClass != "" {
		desired.Spec.VolumeClaimTemplates[0].Spec.StorageClassName = &storageClass
	}
	restrictPod(&desired.Spec.Template.Spec, ptr.To(natsUser))
	if err := controllerutil.SetControllerReference(queue, desired, r.Scheme); err != nil {
		return err
	}

	existing := &appsv1.StatefulSet{}
	err := r.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec.Template, desired.Spec.Template) ||
		!equality.Semantic.DeepEqual(existing.Spec.Replicas, desired.Spec.Replicas) {
		existing.Spec.Template = desired.Spec.Template
		existing.Spec.Replicas = desired.Spec.Replicas
		return r.Update(ctx, existing)
	}
	return nil
}

// buildJetStreamConfig generates a NATS JetStream configuration snippet. NATS reads a line of
// it as a setting, so no text of the user may get in.
func buildJetStreamConfig(js *choristerv1alpha1.JetStreamConfig) (string, error) {
	if js == nil {
		return "", nil
	}
	lines := []string{"jetstream {", "  store_dir: /data"}
	if js.MaxBytes != "" {
		limit, err := validation.ParseVolumeSize(js.MaxBytes)
		if err != nil {
			return "", err
		}
		lines = append(lines, fmt.Sprintf("  max_mem_store: %d", limit.Value()))
	}
	lines = append(lines, "}")
	return strings.Join(lines, "\n"), nil
}

// ensureJetStreamConfigMap creates or updates the ConfigMap for JetStream configuration.
func (r *ChoQueueReconciler) ensureJetStreamConfigMap(ctx context.Context, queue *choristerv1alpha1.ChoQueue, config string) error {
	cmName := queue.Name + "-js-config"
	existing := &corev1.ConfigMap{}
	err := r.Get(ctx, types.NamespacedName{Name: cmName, Namespace: queue.Namespace}, existing)
	if errors.IsNotFound(err) {
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      cmName,
				Namespace: queue.Namespace,
				Labels:    queueLabels(queue),
			},
			Data: map[string]string{
				"jetstream.conf": config,
			},
		}
		if setErr := controllerutil.SetControllerReference(queue, cm, r.Scheme); setErr != nil {
			return setErr
		}
		return r.Create(ctx, cm)
	}
	if err != nil {
		return err
	}
	if existing.Data["jetstream.conf"] != config || !hasOwnerRef(existing, queue) {
		// Without the owner the rule "parts" would leave it to whoever had put it there.
		if err := controllerutil.SetControllerReference(queue, existing, r.Scheme); err != nil {
			return err
		}
		existing.Data = map[string]string{"jetstream.conf": config}
		return r.Update(ctx, existing)
	}
	return nil
}

func (r *ChoQueueReconciler) reconcileService(ctx context.Context, queue *choristerv1alpha1.ChoQueue) error {
	labels := queueLabels(queue)
	svcName := queue.Name + "-headless"
	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      svcName,
			Namespace: queue.Namespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "None",
			Selector:  labels,
			Ports: []corev1.ServicePort{
				{Name: "client", Port: 4222, TargetPort: intstr.FromInt32(4222), Protocol: corev1.ProtocolTCP},
				{Name: "cluster", Port: 6222, TargetPort: intstr.FromInt32(6222), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	if err := controllerutil.SetControllerReference(queue, desired, r.Scheme); err != nil {
		return err
	}

	existing := &corev1.Service{}
	err := r.Get(ctx, types.NamespacedName{Name: svcName, Namespace: queue.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec.Ports, desired.Spec.Ports) ||
		!equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) {
		existing.Spec.Ports = desired.Spec.Ports
		existing.Spec.Selector = desired.Spec.Selector
		return r.Update(ctx, existing)
	}
	return nil
}

func (r *ChoQueueReconciler) reconcileClientService(ctx context.Context, queue *choristerv1alpha1.ChoQueue) error {
	labels := queueLabels(queue)
	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      queue.Name,
			Namespace: queue.Namespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: labels,
			Ports: []corev1.ServicePort{
				{Name: "client", Port: 4222, TargetPort: intstr.FromInt32(4222), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	if err := controllerutil.SetControllerReference(queue, desired, r.Scheme); err != nil {
		return err
	}

	existing := &corev1.Service{}
	err := r.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec.Ports, desired.Spec.Ports) ||
		!equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) {
		existing.Spec.Ports = desired.Spec.Ports
		existing.Spec.Selector = desired.Spec.Selector
		return r.Update(ctx, existing)
	}
	return nil
}

func (r *ChoQueueReconciler) ensureCredentialSecret(ctx context.Context, queue *choristerv1alpha1.ChoQueue, secretName string) error {
	existing := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: queue.Namespace}, existing)
	if err == nil {
		if !hasOwnerRef(existing, queue) {
			if err := controllerutil.SetControllerReference(queue, existing, r.Scheme); err != nil {
				return err
			}
			return r.Update(ctx, existing)
		}
		return nil
	}
	if !errors.IsNotFound(err) {
		return err
	}

	host := fmt.Sprintf("%s.%s.svc", queue.Name, queue.Namespace)
	port := "4222"
	uri := fmt.Sprintf("nats://%s:%s", host, port)

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: queue.Namespace,
			Labels: map[string]string{
				labelApplication: queue.Spec.Application,
				labelDomain:      queue.Spec.Domain,
			},
		},
		Data: map[string][]byte{
			"host": []byte(host),
			"port": []byte(port),
			"uri":  []byte(uri),
		},
	}
	if err := controllerutil.SetControllerReference(queue, secret, r.Scheme); err != nil {
		return err
	}

	return r.Create(ctx, secret)
}

func queueLabels(queue *choristerv1alpha1.ChoQueue) map[string]string {
	return map[string]string{
		labelApplication: queue.Spec.Application,
		labelDomain:      queue.Spec.Domain,
		"app":            queue.Name,
	}
}

// queueVolumeSize returns the size of the volume of a queue.
func queueVolumeSize(queue *choristerv1alpha1.ChoQueue) (resource.Quantity, error) {
	return validation.ParseVolumeSize(cmp.Or(queue.Spec.StorageSize, "1Gi"))
}

func queueResources(queue *choristerv1alpha1.ChoQueue) corev1.ResourceRequirements {
	if queue.Spec.Resources != nil {
		return *queue.Spec.Resources
	}
	if r, ok := queueSizeMap[queue.Spec.Size]; ok {
		return r
	}
	return queueSizeMap["small"]
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoQueueReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoQueue{}).
		Owns(&appsv1.StatefulSet{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.Secret{}).
		Owns(&corev1.ConfigMap{}).
		Watches(&storagev1.StorageClass{}, enqueueAll(r.Client, &choristerv1alpha1.ChoQueueList{})).
		Watches(&choristerv1alpha1.ChoApplication{}, enqueueAll(r.Client, &choristerv1alpha1.ChoQueueList{}),
			builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, getsOnRecord))).
		Named("choqueue").
		Complete(r)
}
