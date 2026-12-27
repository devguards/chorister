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
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/validation"
)

const cacheFinalizerName = "chorister.dev/cache-archive"

// dragonflyUser is the user "dfly" of the image. As root, the image starts and then
// switches to it, but the namespace refuses root.
const dragonflyUser = int64(999)

// cacheSizeMap maps size names to resource requirements for Dragonfly.
var cacheSizeMap = map[string]corev1.ResourceRequirements{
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

// ChoCacheReconciler reconciles a ChoCache object
type ChoCacheReconciler struct {
	client.Client
	Scheme             *runtime.Scheme
	ControllerRevision string
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chocaches,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chocaches/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chocaches/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile moves the cluster state to match the desired ChoCache spec.
func (r *ChoCacheReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) { //nolint:gocyclo // It was this long before.
	log := logf.FromContext(ctx)

	cache := &choristerv1alpha1.ChoCache{}
	if err := r.Get(ctx, req.NamespacedName, cache); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Controller revision labeling — skip if namespace revision doesn't match
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, cache.Namespace); err != nil {
			return ctrl.Result{}, err
		} else if skip {
			log.Info("Skipping reconciliation: revision mismatch", "namespace", cache.Namespace, "controllerRevision", r.ControllerRevision)
			return ctrl.Result{}, nil
		}
	}

	if err := markVolumes(ctx, r.Client, cache); err != nil {
		return ctrl.Result{}, err
	}

	if !cache.DeletionTimestamp.IsZero() {
		return lookWhileItGoes(ctx, r.Client, cache, cacheFinalizerName)
	}
	if err := patchFinalizer(ctx, r.Client, cache, cacheFinalizerName, controllerutil.AddFinalizer); err != nil {
		return ctrl.Result{}, err
	}

	var next time.Duration
	defer comeBack(&next, &result, &err)
	if err := goOn(ctx, takeOwnersOff(ctx, r.Client, cache), &next); err != nil {
		return ctrl.Result{}, err
	}
	if lifecycleOf(cache).archived() {
		return reconcileArchived(ctx, r.Client, cache)
	}
	if wait, err := holdUnpromoted(ctx, r.Client, cache); err != nil || !wait.IsZero() {
		return wait, err
	}

	var where *disk
	var size resource.Quantity
	if cachePersists(cache) {
		var err error
		if size, err = cacheVolumeSize(cache); err != nil {
			again, failed := lookHeld(ctx, r.Client, cache)
			if failed != nil {
				return ctrl.Result{}, failed
			}
			cache.Status.Ready = false
			ready := invalidSize(cache, "persistence.size", err)
			if err := sayLost(ctx, r.Client, cache, &ready, &next); err != nil {
				return ctrl.Result{}, err
			}
			setCondition(&cache.Status.Conditions, ready)
			return ctrl.Result{RequeueAfter: again}, r.Status().Update(ctx, cache)
		}
		chosen, err := chooseDisk(ctx, r.Client, cache, cache.Spec.Persistence.StorageClass, false, validation.ClaimOfStatefulSet(cache.Name))
		if err != nil {
			return ctrl.Result{}, err
		}
		if chosen.refused {
			if _, err := keepClaims(ctx, r.Client, cache); err != nil {
				return ctrl.Result{}, err
			}
			again, err := lookHeld(ctx, r.Client, cache)
			if err != nil {
				return ctrl.Result{}, err
			}
			cache.Status.Ready = false
			setCondition(&cache.Status.Conditions, chosen.condition)
			ready := chosen.ready()
			if err := sayLost(ctx, r.Client, cache, &ready, &next); err != nil {
				return ctrl.Result{}, err
			}
			setCondition(&cache.Status.Conditions, ready)
			return ctrl.Result{RequeueAfter: min(again, diskCheckInterval)}, r.Status().Update(ctx, cache)
		}
		where = &chosen
		cache.Spec.Persistence.StorageClass = chosen.class // In memory only, for the volume.
	}

	made := newMaker(r.Client, cache)
	defer func() { err = made.giveUp(ctx, err) }()
	// Reconcile the Dragonfly workload (Deployment or StatefulSet)
	if cacheNeedsStatefulSet(cache) {
		if err := r.reconcileStatefulSet(ctx, made, cache, size); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.dropWorkload(ctx, made, cache, &appsv1.Deployment{}); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		if err := r.reconcileDeployment(ctx, made, cache); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.dropWorkload(ctx, made, cache, &appsv1.StatefulSet{}); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Reconcile the Service
	if err := r.reconcileService(ctx, made, cache); err != nil {
		return ctrl.Result{}, err
	}

	// Ensure credential secret
	secretName := cacheSecret(cache)
	if err := r.ensureCredentialSecret(ctx, made, cache, secretName); err != nil {
		return ctrl.Result{}, err
	}

	// Not read again before it is saved: if this look began with an old state, saving has to fail, or it would overwrite what was
	// found since then and take what chorister wrote since then for somebody else's.
	cache.Status.CredentialsSecretRef = secretName

	var workload client.Object = &appsv1.Deployment{}
	if cacheNeedsStatefulSet(cache) {
		workload = &appsv1.StatefulSet{}
	}
	problem, err := workloadProblem(ctx, r.Client, req.NamespacedName, workload)
	if err != nil {
		return ctrl.Result{}, err
	}
	cond, res := workloadCondition(cache, problem, workload)
	if err := sayLost(ctx, r.Client, cache, &cond, &next); err != nil {
		return ctrl.Result{}, err
	}
	cache.Status.Ready = cond.Status == metav1.ConditionTrue
	if cache.Status.Lifecycle == "" {
		cache.Status.Lifecycle = lifecycleActive
	}
	setCondition(&cache.Status.Conditions, cond)
	reportNotEnforced(cache, &cache.Status.Conditions)
	res = made.finish(ctx, cache, &cache.Status.Conditions, res)
	if where != nil {
		setCondition(&cache.Status.Conditions, where.condition)
	} else {
		meta.RemoveStatusCondition(&cache.Status.Conditions, conditionDiskEncrypted)
	}

	if err := r.Status().Update(ctx, cache); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoCache", "name", cache.Name, "size", cache.Spec.Size)
	return res, nil
}

// dropWorkload deletes what ran the cache before its spec asked for the other kind. Left alone,
// it would go on answering under the name of the cache, with the old data.
func (r *ChoCacheReconciler) dropWorkload(ctx context.Context, made *maker, cache *choristerv1alpha1.ChoCache, old client.Object) error {
	if err := r.Get(ctx, client.ObjectKeyFromObject(cache), old); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(old, cache) {
		return nil
	}
	return made.drop(ctx, old)
}

// dragonflyQuiet keeps Dragonfly from telling its maker once a day that it runs, and in which version.
const dragonflyQuiet = "--version_check=false"

// dragonflyThreadMemory is what Dragonfly wants for each of its threads. With less it doesn't start.
const dragonflyThreadMemory = int64(256 << 20)

// limitDragonfly tells Dragonfly how much memory its pod has and how many threads to run. On its own it takes
// 80% of the memory it finds and a thread for each CPU. For a small cache that is less than it wants for one
// thread, so it doesn't start, and where it can't read the limits of its pod it goes by those of the machine.
//
// Its data gets 80% of the limit. The rest is for itself, its connections and a snapshot, and for memory that is
// free but in pieces: at 90%, all of that counted, it refuses to write too.
//
// It loads a snapshot only if that held no more than its maximum, and a cache that was full held a little more.
// So it starts with all of the limit, and gets its maximum when it has loaded. Until then the pod isn't ready.
func limitDragonfly(c *corev1.Container) {
	limit := c.Resources.Limits.Memory().Value()
	if limit <= 0 {
		return // It has what the machine has, and finds that by itself.
	}
	cpu := c.Resources.Limits.Cpu()
	if cpu.Sign() <= 0 {
		cpu = c.Resources.Requests.Cpu()
	}
	threads := max(1, min(cpu.Value(), limit/dragonflyThreadMemory)) // Value rounds up.
	c.Args = append(c.Args,
		fmt.Sprintf("--maxmemory=%dB", max(limit, dragonflyThreadMemory)),
		"--rss_oom_deny_ratio=1.125", // of the maximum below, so 90% of the limit
		fmt.Sprintf("--proactor_threads=%d", threads))
	c.Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sh", "-c",
		fmt.Sprintf("until redis-cli config set maxmemory %dB | grep -q OK; do sleep 1; done", limit/5*4)}}}}
}

func (r *ChoCacheReconciler) reconcileDeployment(ctx context.Context, made *maker, cache *choristerv1alpha1.ChoCache) error {
	labels := cacheLabels(cache)
	resources := cacheResources(cache)
	replicas := cacheReplicas(cache)

	container := corev1.Container{
		Name:      "dragonfly",
		Image:     dragonflyImage,
		Args:      []string{dragonflyQuiet},
		Resources: resources,
		Ports: []corev1.ContainerPort{
			{Name: "redis", ContainerPort: 6379, Protocol: corev1.ProtocolTCP},
		},
	}

	// Add persistence volume mount if enabled (non-HA with persistence)
	volumes, volumeMounts := cachePersistenceVolumes(cache)
	if len(volumeMounts) > 0 {
		container.VolumeMounts = volumeMounts
		container.Args = append(container.Args, "--dir", "/data", "--dbfilename", "dump")
	}
	limitDragonfly(&container)

	desired := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cache.Name,
			Namespace: cache.Namespace,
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
					Volumes:    volumes,
				},
			},
		},
	}
	restrictPod(&desired.Spec.Template.Spec, ptr.To(dragonflyUser))
	if err := controllerutil.SetControllerReference(cache, desired, r.Scheme); err != nil {
		return err
	}

	return made.put(ctx, desired)
}

func (r *ChoCacheReconciler) reconcileService(ctx context.Context, made *maker, cache *choristerv1alpha1.ChoCache) error {
	labels := cacheLabels(cache)
	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cache.Name,
			Namespace: cache.Namespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: labels,
			Ports: []corev1.ServicePort{
				{Name: "redis", Port: 6379, TargetPort: intstr.FromInt32(6379), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	if err := controllerutil.SetControllerReference(cache, desired, r.Scheme); err != nil {
		return err
	}

	return made.put(ctx, desired)
}

// ensureCredentialSecret writes the Secret that says where the cache is. There is no password in it.
func (r *ChoCacheReconciler) ensureCredentialSecret(ctx context.Context, made *maker, cache *choristerv1alpha1.ChoCache, secretName string) error {
	const port = "6379"
	host := fmt.Sprintf("%s.%s.svc", cache.Name, cache.Namespace)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: cache.Namespace,
			Labels: map[string]string{
				labelApplication: cache.Spec.Application,
				labelDomain:      cache.Spec.Domain,
			},
		},
		Data: map[string][]byte{
			"host": []byte(host),
			"port": []byte(port),
			"uri":  fmt.Appendf(nil, "redis://%s:%s", host, port),
		},
	}
	if err := controllerutil.SetControllerReference(cache, secret, r.Scheme); err != nil {
		return err
	}
	return made.put(ctx, secret)
}

func cacheLabels(cache *choristerv1alpha1.ChoCache) map[string]string {
	return map[string]string{
		labelApplication: cache.Spec.Application,
		labelDomain:      cache.Spec.Domain,
		"app":            cache.Name,
	}
}

func cacheResources(cache *choristerv1alpha1.ChoCache) corev1.ResourceRequirements {
	if cache.Spec.Resources != nil {
		return *cache.Spec.Resources
	}
	if r, ok := cacheSizeMap[cache.Spec.Size]; ok {
		return r
	}
	return cacheSizeMap["small"]
}

// cacheReplicas returns the desired replica count.
func cacheReplicas(cache *choristerv1alpha1.ChoCache) int32 {
	if cache.Spec.Replicas != nil {
		return *cache.Spec.Replicas
	}
	if cache.Spec.HA {
		return 2
	}
	return 1
}

// cacheNeedsStatefulSet returns true when persistence or HA requires a StatefulSet.
func cacheNeedsStatefulSet(cache *choristerv1alpha1.ChoCache) bool {
	return cache.Spec.HA || cachePersists(cache)
}

// cachePersists tells whether the cache keeps its data on a volume.
func cachePersists(cache *choristerv1alpha1.ChoCache) bool {
	return cache.Spec.Persistence != nil && cache.Spec.Persistence.Enabled
}

// cacheVolumeSize returns the size of the volume of a cache that keeps its data on one.
func cacheVolumeSize(cache *choristerv1alpha1.ChoCache) (resource.Quantity, error) {
	return validation.ParseVolumeSize(cmp.Or(cache.Spec.Persistence.Size, "1Gi"))
}

// cachePersistenceVolumes returns emptyDir-based volumes/mounts when persistence
// is requested but we are using a Deployment (non-HA, persistence without PVC templates).
func cachePersistenceVolumes(cache *choristerv1alpha1.ChoCache) ([]corev1.Volume, []corev1.VolumeMount) {
	if cache.Spec.Persistence == nil || !cache.Spec.Persistence.Enabled {
		return nil, nil
	}
	// For Deployment, use emptyDir as a fallback (real PVC is in StatefulSet path).
	volumes := []corev1.Volume{
		{
			Name: "data",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
		},
	}
	mounts := []corev1.VolumeMount{
		{Name: "data", MountPath: "/data"},
	}
	return volumes, mounts
}

// cachePVCTemplates returns VolumeClaimTemplates for StatefulSet-based caches.
func cachePVCTemplates(cache *choristerv1alpha1.ChoCache, size resource.Quantity) []corev1.PersistentVolumeClaim {
	if cache.Spec.Persistence == nil || !cache.Spec.Persistence.Enabled {
		return nil
	}

	pvc := corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name: "data",
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: size,
				},
			},
		},
	}

	if cache.Spec.Persistence.StorageClass != "" {
		pvc.Spec.StorageClassName = &cache.Spec.Persistence.StorageClass
	}

	return []corev1.PersistentVolumeClaim{pvc}
}

func (r *ChoCacheReconciler) reconcileStatefulSet(ctx context.Context, made *maker, cache *choristerv1alpha1.ChoCache, size resource.Quantity) error {
	labels := cacheLabels(cache)
	resources := cacheResources(cache)
	replicas := cacheReplicas(cache)

	container := corev1.Container{
		Name:      "dragonfly",
		Image:     dragonflyImage,
		Args:      []string{dragonflyQuiet},
		Resources: resources,
		Ports: []corev1.ContainerPort{
			{Name: "redis", ContainerPort: 6379, Protocol: corev1.ProtocolTCP},
		},
	}

	if cache.Spec.Persistence != nil && cache.Spec.Persistence.Enabled {
		container.VolumeMounts = []corev1.VolumeMount{
			{Name: "data", MountPath: "/data"},
		}
		container.Args = append(container.Args, "--dir", "/data", "--dbfilename", "dump")
	}

	if cache.Spec.HA && replicas > 1 {
		container.Args = append(container.Args, "--cluster_mode", "emulated")
	}
	limitDragonfly(&container)

	desired := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cache.Name,
			Namespace: cache.Namespace,
			Labels:    labels,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    &replicas,
			ServiceName: cache.Name + "-headless",
			Selector: &metav1.LabelSelector{
				MatchLabels: labels,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{container},
				},
			},
			VolumeClaimTemplates: cachePVCTemplates(cache, size),
		},
	}

	restrictPod(&desired.Spec.Template.Spec, ptr.To(dragonflyUser))
	if err := controllerutil.SetControllerReference(cache, desired, r.Scheme); err != nil {
		return err
	}

	if err := r.reconcileHeadlessService(ctx, made, cache); err != nil {
		return err
	}
	existing := &appsv1.StatefulSet{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(desired), existing); client.IgnoreNotFound(err) != nil {
		return err
	}
	// Kubernetes lets nobody change that. The claims stay, and the deletion wakes us to make the
	// new one. If somebody else added one on the way in, that would go on without end.
	if existing.UID != "" && len(existing.Spec.VolumeClaimTemplates) != len(desired.Spec.VolumeClaimTemplates) {
		if unchanged, err := made.wroteFor(desired, existing); err != nil || !unchanged {
			if err != nil {
				return err
			}
			return r.dropWorkload(ctx, made, cache, existing)
		}
	}
	return made.put(ctx, desired)
}

func (r *ChoCacheReconciler) reconcileHeadlessService(ctx context.Context, made *maker, cache *choristerv1alpha1.ChoCache) error {
	labels := cacheLabels(cache)
	name := cache.Name + "-headless"

	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: cache.Namespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "None",
			Selector:  labels,
			Ports: []corev1.ServicePort{
				{Name: "redis", Port: 6379, TargetPort: intstr.FromInt32(6379), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	if err := controllerutil.SetControllerReference(cache, desired, r.Scheme); err != nil {
		return err
	}

	return made.put(ctx, desired)
}

// cacheSecret is the name of the Secret with the address of a cache.
func cacheSecret(cache *choristerv1alpha1.ChoCache) string {
	return fmt.Sprintf("%s--cache--%s-credentials", cache.Spec.Domain, cache.Name)
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoCacheReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		WithEventFilter(seesDeletions).
		For(&choristerv1alpha1.ChoCache{}).
		Owns(&appsv1.Deployment{}).
		Owns(&appsv1.StatefulSet{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.Secret{}).
		Watches(&corev1.PersistentVolumeClaim{}, claimHolder(r.Client, &choristerv1alpha1.ChoCacheList{}), builder.WithPredicates(ownersChanged)).
		Watches(&storagev1.StorageClass{}, enqueueAll(r.Client, &choristerv1alpha1.ChoCacheList{})).
		Watches(&choristerv1alpha1.ChoApplication{}, enqueueAll(r.Client, &choristerv1alpha1.ChoCacheList{}), componentWakers).
		Named("chocache").
		Complete(r)
}
