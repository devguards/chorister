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
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	conditionDiskEncrypted = "DiskEncrypted"

	// annotationTrue is how Kubernetes writes yes in the annotations of a StorageClass.
	annotationTrue = "true"

	// diskCheckInterval is how soon to look again whether a refused disk is fine now.
	// Nothing wakes the controller when somebody moves the data away.
	diskCheckInterval = time.Minute
)

// disk is where a resource puts its data.
type disk struct {
	// class is the StorageClass to ask for. Empty when the cluster has to choose.
	class string
	// condition says whether that class encrypts.
	condition metav1.Condition
	// refused is set when the domain is confidential or restricted and the class
	// isn't known to encrypt, or if the audit log doesn't know yet that the domain is
	// neither. Then nothing may be created on it.
	refused bool
	waits   bool // refused for the second reason
}

// invalidSize says that obj gets no volume, because nobody can tell from its spec how big.
// The webhook refuses that, so it was written while the webhook was off.
func invalidSize(obj client.Object, field string, err error) metav1.Condition {
	return metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             "InvalidSize",
		Message:            fmt.Sprintf("Nothing was changed, because spec.%s %s", field, err),
		ObservedGeneration: obj.GetGeneration(),
	}
}

// ready is the condition Ready of a resource whose disk is refused.
func (d disk) ready() metav1.Condition {
	c := d.condition
	c.Type, c.Status, c.Reason = "Ready", metav1.ConditionFalse, "DiskNotEncrypted"
	if d.waits {
		c.Reason = reasonWaitingForAuditLog
	}
	return c
}

// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get;list;watch

// chooseDisk decides which StorageClass a resource uses, and whether it may. asked is
// the class in its spec. isOwn recognizes the volume claims that the resource has already:
// a volume can't change its class, so then those count and not what the spec says now.
//
// Without a class in the spec, sensitive domains get an encrypted one if the cluster has
// any, and so does everybody who sets preferEncrypted. Others get the default class.
func chooseDisk(ctx context.Context, c client.Client, obj client.Object, asked string, preferEncrypted bool, isOwn func(*corev1.PersistentVolumeClaim) bool) (disk, error) {
	sensitivity, recorded, err := sensitivityOf(ctx, c, obj.GetNamespace())
	if err != nil {
		return disk{}, err
	}
	list := &storagev1.StorageClassList{}
	if err := c.List(ctx, list); err != nil {
		return disk{}, fmt.Errorf("list StorageClasses: %w", err)
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(obj.GetNamespace())); err != nil {
		return disk{}, fmt.Errorf("list volume claims: %w", err)
	}
	classes := list.Items
	slices.SortFunc(classes, func(a, b storagev1.StorageClass) int { return cmp.Compare(a.Name, b.Name) })

	name, existing := asked, ""
	if name == "" {
		name = pickClass(classes, preferEncrypted || sensitivity != "")
	}
	for i := range claims.Items {
		claim := &claims.Items[i]
		if !isOwn(claim) {
			continue
		}
		used := ptr.Deref(claim.Spec.StorageClassName, "")
		// The worst one speaks for all.
		if existing == "" || encryptionOf(classes, name) == validation.EncryptionOn {
			name, existing = used, claim.Name
		}
	}

	d := disk{class: name, condition: metav1.Condition{Type: conditionDiskEncrypted, ObservedGeneration: obj.GetGeneration()}}
	condition := &d.condition
	switch encryptionOf(classes, name) {
	case validation.EncryptionOn:
		condition.Status, condition.Reason = metav1.ConditionTrue, "Encrypted"
		condition.Message = fmt.Sprintf("StorageClass %s says that its volumes are encrypted. The disks themselves weren't looked at", name)
		return d, nil
	case validation.EncryptionOff:
		condition.Status, condition.Reason = metav1.ConditionFalse, "NotEncrypted"
		condition.Message = fmt.Sprintf("StorageClass %s doesn't encrypt its volumes", name)
	default:
		condition.Status, condition.Reason = metav1.ConditionUnknown, "NotDeclared"
		condition.Message = fmt.Sprintf("StorageClass %s doesn't say whether its volumes are encrypted. "+
			"If its provider always encrypts, set the annotation %s=true on it", name, validation.EncryptedAnnotation)
		if name == "" {
			condition.Message = "No StorageClass is named, and there is no default one"
		} else if !slices.ContainsFunc(classes, func(sc storagev1.StorageClass) bool { return sc.Name == name }) {
			condition.Message = fmt.Sprintf("StorageClass %s doesn't exist", name)
		}
	}
	if sensitivity == "" {
		// What has data on a plain disk already is left as it is. A new disk would stay a
		// plain one for good, and nothing on record might say why that was allowed.
		if d.waits = !recorded && existing == ""; d.waits {
			d.refused = true
			condition.Message += ". Nothing is created on it until the audit log has the latest change of the application, " +
				"because the domain may have been a sensitive one before"
		}
		return d, nil
	}
	d.refused = true
	if existing == "" {
		condition.Message += fmt.Sprintf(". This domain is %s, so nothing is created until its volumes are known to be encrypted", sensitivity)
	} else {
		condition.Message += fmt.Sprintf(". This domain is %s, and volume claim %s has data on it already. "+
			"What runs was left alone, and changes wait. Move the data to an encrypted volume", sensitivity, existing)
	}
	return d, nil
}

// pickClass returns the class for a volume that doesn't name one: the default, or an
// encrypted one if that is wanted and the default isn't.
func pickClass(classes []storagev1.StorageClass, encrypted bool) string {
	var standard string
	var newest time.Time
	for i := range classes {
		sc := &classes[i]
		// Kubernetes takes the newest when several claim to be the default.
		if sc.Annotations["storageclass.kubernetes.io/is-default-class"] == annotationTrue && (standard == "" || sc.CreationTimestamp.After(newest)) {
			standard, newest = sc.Name, sc.CreationTimestamp.Time
		}
	}
	if !encrypted || encryptionOf(classes, standard) == validation.EncryptionOn {
		return standard
	}
	for i := range classes {
		if isEncryptedStorageClass(classes[i]) {
			return classes[i].Name
		}
	}
	return standard
}

func encryptionOf(classes []storagev1.StorageClass, name string) validation.Encryption {
	for i := range classes {
		if classes[i].Name == name {
			return validation.StorageClassEncryption(&classes[i])
		}
	}
	return validation.EncryptionUnknown
}

// sensitivityOf returns "confidential" or "restricted" for the namespace of such a
// domain or of a sandbox of it, where people test with data too, and "" for any other. For
// that one it also returns whether the audit log has what the application says now.
func sensitivityOf(ctx context.Context, c client.Client, namespace string) (sensitivity string, recorded bool, err error) {
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return "", false, err
	}
	owner := strings.Split(ns.Annotations[ownership.Annotation], "/")
	if len(owner) != 3 {
		return "", true, nil // Not a namespace of chorister.
	}
	const unknown = "of unknown sensitivity (its application or sandbox isn't in this cluster)"
	kind, key := owner[0], client.ObjectKey{Namespace: owner[1], Name: owner[2]}
	var domain string
	if kind == "ChoSandbox" {
		sandbox := &choristerv1alpha1.ChoSandbox{}
		if err := c.Get(ctx, key, sandbox); errors.IsNotFound(err) {
			return unknown, true, nil
		} else if err != nil {
			return "", false, err
		}
		key.Name, domain = sandbox.Spec.Application, sandbox.Spec.Domain
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := c.Get(ctx, key, app); errors.IsNotFound(err) {
		return unknown, true, nil
	} else if err != nil {
		return "", false, err
	}
	for _, d := range app.Spec.Domains {
		if (d.Name == domain || app.Name+"-"+d.Name == namespace) && isSensitive(d) {
			return d.Sensitivity, true, nil
		}
	}
	return "", onRecord(app), nil
}

// claimOfStatefulSet recognizes the claims that a StatefulSet makes from its template "data".
func claimOfStatefulSet(name string) func(*corev1.PersistentVolumeClaim) bool {
	return func(claim *corev1.PersistentVolumeClaim) bool {
		number, ok := strings.CutPrefix(claim.Name, "data-"+name+"-")
		_, err := strconv.Atoi(number)
		return ok && err == nil
	}
}

func claimOfDatabase(db *choristerv1alpha1.ChoDatabase) func(*corev1.PersistentVolumeClaim) bool {
	return func(claim *corev1.PersistentVolumeClaim) bool {
		return claim.Labels["stackgres.io/cluster-name"] == db.Spec.Domain+"-"+db.Name
	}
}

func claimOfStorage(storage *choristerv1alpha1.ChoStorage) func(*corev1.PersistentVolumeClaim) bool {
	return func(claim *corev1.PersistentVolumeClaim) bool { return claim.Name == storage.Name }
}

// enqueueAll reconciles everything of one kind. It is for changes that can make any
// disk right or wrong: to a StorageClass, or to the sensitivity of a domain.
func enqueueAll(c client.Client, kind client.ObjectList) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		list := kind.DeepCopyObject().(client.ObjectList)
		if err := c.List(ctx, list); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list what depends on a changed object")
			return nil
		}
		var requests []reconcile.Request
		_ = meta.EachListItem(list, func(obj runtime.Object) error {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj.(client.Object))})
			return nil
		})
		return requests
	})
}
