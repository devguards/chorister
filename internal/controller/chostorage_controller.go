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
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/validation"
)

const storageFinalizerName = "chorister.dev/storage-archive"

// ChoStorageReconciler reconciles a ChoStorage object
type ChoStorageReconciler struct {
	client.Client
	Scheme             *runtime.Scheme
	ControllerRevision string
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chostorages,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chostorages/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chostorages/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile moves the cluster state to match the desired ChoStorage spec.
func (r *ChoStorageReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) {
	log := logf.FromContext(ctx)

	storage := &choristerv1alpha1.ChoStorage{}
	if err := r.Get(ctx, req.NamespacedName, storage); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Controller revision labeling — skip if namespace revision doesn't match
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, storage.Namespace); err != nil {
			return ctrl.Result{}, err
		} else if skip {
			log.Info("Skipping reconciliation: revision mismatch", "namespace", storage.Namespace, "controllerRevision", r.ControllerRevision)
			return ctrl.Result{}, nil
		}
	}

	if err := markVolumes(ctx, r.Client, storage); err != nil {
		return ctrl.Result{}, err
	}

	// Handle deletion via finalizer
	if !storage.DeletionTimestamp.IsZero() {
		return lookWhileItGoes(ctx, r.Client, storage, storageFinalizerName)
	}

	// Add finalizer if not present
	if err := patchFinalizer(ctx, r.Client, storage, storageFinalizerName, controllerutil.AddFinalizer); err != nil {
		return ctrl.Result{}, err
	}

	var next time.Duration
	defer comeBack(&next, &result, &err)
	if err := goOn(ctx, takeOwnersOff(ctx, r.Client, storage), &next); err != nil {
		return ctrl.Result{}, err
	}
	if lifecycleOf(storage).archived() {
		return reconcileArchived(ctx, r.Client, storage)
	}
	if wait, err := holdUnpromoted(ctx, r.Client, storage); err != nil || !wait.IsZero() {
		return wait, err
	}

	// ---- Normal Active reconciliation ----

	// Reconcile PVC for block/file variants
	made := newMaker(r.Client, storage)
	defer func() { err = made.giveUp(ctx, err) }()
	var where *disk
	if storage.Spec.Variant == "block" || storage.Spec.Variant == "file" {
		size := ptr.Deref(storage.Spec.Size, resource.Quantity{})
		if _, invalid := validation.ParseVolumeSize(size.String()); invalid != nil {
			again, err := lookHeld(ctx, r.Client, storage)
			if err != nil {
				return ctrl.Result{}, err
			}
			storage.Status.Ready = false
			ready := invalidSize(storage, "size", invalid)
			if err := sayLost(ctx, r.Client, storage, &ready, &next); err != nil {
				return ctrl.Result{}, err
			}
			setCondition(&storage.Status.Conditions, ready)
			return ctrl.Result{RequeueAfter: again}, r.Status().Update(ctx, storage)
		}
		chosen, err := chooseDisk(ctx, r.Client, storage, storage.Spec.StorageClass, false, validation.ClaimOfStorage(storage))
		if err != nil {
			return ctrl.Result{}, err
		}
		if chosen.refused {
			again, err := lookHeld(ctx, r.Client, storage)
			if err != nil {
				return ctrl.Result{}, err
			}
			storage.Status.Ready = false
			setCondition(&storage.Status.Conditions, chosen.condition)
			ready := chosen.ready()
			if err := sayLost(ctx, r.Client, storage, &ready, &next); err != nil {
				return ctrl.Result{}, err
			}
			setCondition(&storage.Status.Conditions, ready)
			return ctrl.Result{RequeueAfter: min(again, diskCheckInterval)}, r.Status().Update(ctx, storage)
		}
		where = &chosen
		if err := r.reconcilePVC(ctx, made, storage, chosen.class); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Not read again before it is saved: if this look began with an old state, saving has to fail, or it would overwrite what was
	// found since then and take what chorister wrote since then for somebody else's.
	if storage.Status.Lifecycle == "" {
		storage.Status.Lifecycle = "Active"
	}

	ready := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            "Kubernetes was asked for the volume. Whether it exists isn't checked",
		ObservedGeneration: storage.Generation,
	}
	if storage.Spec.Variant == "object" {
		ready.Status, ready.Reason = metav1.ConditionFalse, reasonNotEnforced
		ready.Message = "There is no bucket: chorister can't make one yet"
	}
	if err := sayLost(ctx, r.Client, storage, &ready, &next); err != nil {
		return ctrl.Result{}, err
	}
	storage.Status.Ready = ready.Status == metav1.ConditionTrue
	setCondition(&storage.Status.Conditions, ready)
	reportNotEnforced(storage, &storage.Status.Conditions)
	if where != nil {
		setCondition(&storage.Status.Conditions, where.condition)
	}

	res := made.finish(ctx, storage, &storage.Status.Conditions, ctrl.Result{})

	if err := r.Status().Update(ctx, storage); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoStorage", "name", storage.Name, "variant", storage.Spec.Variant)
	return res, nil
}

func (r *ChoStorageReconciler) reconcilePVC(ctx context.Context, made *maker, storage *choristerv1alpha1.ChoStorage, storageClass string) error {
	pvcName := storage.Name
	accessMode := corev1.ReadWriteOnce
	switch storage.Spec.AccessMode {
	case "ReadWriteMany":
		accessMode = corev1.ReadWriteMany
	case "ReadOnlyMany":
		accessMode = corev1.ReadOnlyMany
	}

	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pvcName,
			Namespace: storage.Namespace,
			Labels: map[string]string{
				labelApplication: storage.Spec.Application,
				labelDomain:      storage.Spec.Domain,
			},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{accessMode},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{},
			},
		},
	}
	if storage.Spec.Size != nil {
		pvc.Spec.Resources.Requests[corev1.ResourceStorage] = *storage.Spec.Size
	}
	if storageClass != "" {
		pvc.Spec.StorageClassName = &storageClass
	}
	if err := controllerutil.SetControllerReference(storage, pvc, r.Scheme); err != nil {
		return err
	}
	return made.put(ctx, pvc)
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoStorageReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		WithEventFilter(seesDeletions).
		For(&choristerv1alpha1.ChoStorage{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Watches(&storagev1.StorageClass{}, enqueueAll(r.Client, &choristerv1alpha1.ChoStorageList{})).
		Watches(&choristerv1alpha1.ChoApplication{}, enqueueAll(r.Client, &choristerv1alpha1.ChoStorageList{}), componentWakers).
		Named("chostorage").
		Complete(r)
}
