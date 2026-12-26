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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

var _ = Describe("Encryption at rest", Ordered, func() {
	// Two domains, and a sandbox of the confidential one.
	const (
		open, secret = "disks-open", "disks-secret"
		sandbox      = "disks-secret-sandbox-alice"
	)
	domains := map[string]string{open: "open", secret: "secret", sandbox: "secret"}
	class := func(name string, isDefault bool, encrypted string) *storagev1.StorageClass {
		sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: map[string]string{}}, Provisioner: "example.com/disk"}
		if isDefault {
			sc.Annotations["storageclass.kubernetes.io/is-default-class"] = annotationTrue
		}
		if encrypted != "" {
			sc.Annotations[validation.EncryptedAnnotation] = encrypted
		}
		Expect(k8sClient.Create(ctx, sc)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sc))).To(Succeed()) })
		return sc
	}
	database := func(namespace, name string) client.Object {
		return &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "disks", Domain: domains[namespace], Engine: "postgres", Size: "small"}}
	}
	cache := func(namespace, class string) *choristerv1alpha1.ChoCache {
		return &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: namespace},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: "disks", Domain: domains[namespace], Size: "small",
				Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true, StorageClass: class}}}
	}
	queue := func(namespace, name string) client.Object {
		return &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: "disks", Domain: domains[namespace], Type: "nats", Size: "small"}}
	}
	storage := func(namespace, name, class string) client.Object {
		return &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: choristerv1alpha1.ChoStorageSpec{Application: "disks", Domain: domains[namespace], Variant: "block",
				Size: ptr.To(resource.MustParse("1Gi")), StorageClass: class}}
	}
	create := func(obj client.Object) {
		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			obj.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, obj)).To(Succeed())
			Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
			// Nothing collects garbage here.
			for _, kind := range []client.Object{&corev1.PersistentVolumeClaim{}, &appsv1.StatefulSet{}, &corev1.Secret{}, &corev1.Service{}} {
				Expect(k8sClient.DeleteAllOf(ctx, kind, client.InNamespace(obj.GetNamespace()))).To(Succeed())
			}
		})
	}
	// reconcileIt returns the conditions Ready and DiskEncrypted afterwards.
	reconcileIt := func(obj client.Object) (ready, encrypted *metav1.Condition) {
		GinkgoHelper()
		var r reconcile.Reconciler
		var conditions *[]metav1.Condition
		switch o := obj.(type) {
		case *choristerv1alpha1.ChoDatabase:
			r, conditions = &ChoDatabaseReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme()}, &o.Status.Conditions
		case *choristerv1alpha1.ChoCache:
			r, conditions = &ChoCacheReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme()}, &o.Status.Conditions
		case *choristerv1alpha1.ChoQueue:
			r, conditions = &ChoQueueReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme()}, &o.Status.Conditions
		case *choristerv1alpha1.ChoStorage:
			r, conditions = &ChoStorageReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme()}, &o.Status.Conditions
		}
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		return meta.FindStatusCondition(*conditions, "Ready"), meta.FindStatusCondition(*conditions, conditionDiskEncrypted)
	}
	// made returns the StorageClass that what was made for obj asks for.
	made := func(obj client.Object) (string, error) {
		switch obj.(type) {
		case *choristerv1alpha1.ChoDatabase: // Without StackGres, all it leaves is its Secret.
			return "", k8sClient.Get(ctx, client.ObjectKey{Namespace: obj.GetNamespace(), Name: domains[obj.GetNamespace()] + "--database--" + obj.GetName() + "-credentials"}, &corev1.Secret{})
		case *choristerv1alpha1.ChoStorage:
			claim := &corev1.PersistentVolumeClaim{}
			err := k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), claim)
			return ptr.Deref(claim.Spec.StorageClassName, ""), err
		default:
			sts := &appsv1.StatefulSet{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), sts); err != nil {
				return "", err
			}
			return ptr.Deref(sts.Spec.VolumeClaimTemplates[0].Spec.StorageClassName, ""), nil
		}
	}

	BeforeAll(func() {
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "disks", Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"owner@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "open", Sensitivity: "internal"}, {Name: "secret", Sensitivity: "confidential"}},
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		putOnRecord(app)
		alice := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "disks-alice", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "disks", Domain: "secret", Name: "alice", Owner: "alice"}}
		Expect(k8sClient.Create(ctx, alice)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, alice)).To(Succeed())
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		})
		labels := map[string]map[string]string{ownership.ForSandbox(alice).Owner: ownership.ForSandbox(alice).Labels}
		for name, owner := range map[string]string{open: ownership.ApplicationOwner(app), secret: ownership.ApplicationOwner(app), sandbox: ownership.ForSandbox(alice).Owner} {
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name,
				Annotations: map[string]string{ownership.Annotation: owner}, Labels: labels[owner]}})).To(Succeed())
		}
	})

	It("creates nothing for a confidential domain until its disk is known to be encrypted", func() {
		plain := class("disks-plain", true, "")
		objects := []client.Object{database(secret, "db"), cache(secret, ""), queue(secret, "queue"),
			storage(secret, "files", ""), cache(sandbox, "")}
		for _, obj := range objects {
			create(obj)
			ready, encrypted := reconcileIt(obj)
			Expect(ready).To(HaveField("Status", metav1.ConditionFalse), "%T", obj)
			Expect(ready.Reason).To(Equal("DiskNotEncrypted"))
			Expect(ready.Message).To(And(ContainSubstring("disks-plain"), ContainSubstring("confidential"), ContainSubstring(validation.EncryptedAnnotation)))
			Expect(encrypted).To(HaveField("Status", metav1.ConditionUnknown))
			_, err := made(obj)
			Expect(errors.IsNotFound(err)).To(BeTrue(), "%T: %v", obj, err)
		}

		plain.Annotations[validation.EncryptedAnnotation] = annotationTrue
		Expect(k8sClient.Update(ctx, plain)).To(Succeed())
		for _, obj := range objects {
			ready, encrypted := reconcileIt(obj)
			Expect(ready.Reason).NotTo(Equal("DiskNotEncrypted"))
			Expect(encrypted).To(HaveField("Status", metav1.ConditionTrue), "%T", obj)
			used, err := made(obj)
			Expect(err).NotTo(HaveOccurred(), "%T", obj)
			if _, isDatabase := obj.(*choristerv1alpha1.ChoDatabase); !isDatabase {
				Expect(used).To(Equal("disks-plain"))
			}
		}
	})

	It("only warns in the other domains", func() {
		class("disks-plain", true, "false")
		class("disks-safe", false, annotationTrue)
		for _, obj := range []client.Object{cache(open, ""), queue(open, "queue"), storage(open, "files", "")} {
			create(obj)
			ready, encrypted := reconcileIt(obj)
			Expect(ready.Reason).NotTo(Equal("DiskNotEncrypted"))
			Expect(encrypted).To(HaveField("Status", metav1.ConditionFalse), "%T", obj)
			Expect(made(obj)).To(Equal("disks-plain"))
		}
	})

	It("makes no plain disk for a domain that is less sensitive now, until the log has that", func() {
		class("disks-plain", true, "false")
		app := &choristerv1alpha1.ChoApplication{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "disks", Namespace: "default"}, app)).To(Succeed())
		before := app.Spec.DeepCopy()
		had := queue(open, "had")
		create(had)
		_, err := func() (string, error) { reconcileIt(had); return made(had) }()
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Create(ctx, &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "data-had-0", Namespace: open},
			Spec: corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("disks-plain"),
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}},
		})).To(Succeed())

		app.Spec.Domains[1].Sensitivity = "internal"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app) // Without that, it is as sensitive as before.
		DeferCleanup(func() {
			app.Spec = *before
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
		})
		objects := []client.Object{cache(secret, ""), queue(secret, "less"), storage(secret, "less", ""), cache(sandbox, "disks-plain")}
		for _, obj := range objects {
			create(obj)
			ready, encrypted := reconcileIt(obj)
			Expect(ready).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "WaitingForAuditLog")), "%T", obj)
			Expect(encrypted).To(HaveField("Status", metav1.ConditionFalse))
			_, err := made(obj)
			Expect(errors.IsNotFound(err)).To(BeTrue(), "%T: %v", obj, err)
		}
		ready, _ := reconcileIt(had)
		Expect(ready.Reason).NotTo(Equal("WaitingForAuditLog"), "it has its disk already")

		putOnRecord(app)
		for _, obj := range objects {
			reconcileIt(obj)
			Expect(made(obj)).To(Equal("disks-plain"), "%T", obj)
		}
	})

	It("takes an encrypted class for a sensitive domain, but not against its spec", func() {
		class("disks-plain", true, "")
		class("disks-safe", false, annotationTrue)
		unnamed := storage(secret, "unnamed", "")
		create(unnamed)
		_, encrypted := reconcileIt(unnamed)
		Expect(encrypted).To(HaveField("Status", metav1.ConditionTrue))
		Expect(made(unnamed)).To(Equal("disks-safe"))

		for name, asked := range map[string]string{"named": "disks-plain", "typo": "disks-saef"} {
			obj := storage(secret, name, asked)
			create(obj)
			ready, _ := reconcileIt(obj)
			Expect(ready).To(HaveField("Reason", "DiskNotEncrypted"))
			_, err := made(obj)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		}
	})

	It("says so when data is on a plain disk already, whatever the spec says now", func() {
		class("disks-plain", true, "")
		class("disks-safe", false, annotationTrue)
		obj := cache(secret, "disks-safe")
		create(obj)
		// Of a cache whose domain was internal when it was made.
		for name, class := range map[string]string{"data-cache-0": "disks-plain", "data-cache-1": "disks-safe"} {
			Expect(k8sClient.Create(ctx, &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: secret},
				Spec: corev1.PersistentVolumeClaimSpec{StorageClassName: &class,
					AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}},
			})).To(Succeed())
		}
		ready, _ := reconcileIt(obj)
		Expect(ready).To(HaveField("Reason", "DiskNotEncrypted"))
		Expect(ready.Message).To(And(ContainSubstring("data-cache-0"), ContainSubstring("left alone")))
	})
})
