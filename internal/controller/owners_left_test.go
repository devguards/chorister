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
	"errors"
	"fmt"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// wouldBeCollected says what the garbage collector of Kubernetes would do with an object now, as none runs beside these tests: it deletes one whose
// owners are all gone or, if they are deleted in the foreground, going. One that is going otherwise is gone in a moment.
func wouldBeCollected(c client.Client, o client.Object) bool {
	for _, owner := range o.GetOwnerReferences() {
		there := &unstructured.Unstructured{}
		there.SetGroupVersionKind(schema.FromAPIVersionAndKind(owner.APIVersion, owner.Kind))
		if c.Get(ctx, client.ObjectKey{Namespace: o.GetNamespace(), Name: owner.Name}, there) == nil && there.GetUID() == owner.UID && there.GetDeletionTimestamp().IsZero() {
			return false
		}
	}
	return len(o.GetOwnerReferences()) > 0
}

// watchedOwners notes after each patch of an object with one of these names whether it would be collected, and refuses two controllers,
// which the fake client doesn't.
func watchedOwners(inner client.WithWatch, collected *[]string, names ...string) client.WithWatch {
	return interceptor.NewClient(inner, interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
		if !slices.Contains(names, o.GetName()) {
			return c.Patch(ctx, o, patch, opts...)
		}
		before := o.DeepCopyObject().(client.Object)
		if err := c.Get(ctx, client.ObjectKeyFromObject(o), before); err != nil {
			return err
		}
		if err := c.Patch(ctx, o, patch, opts...); err != nil {
			return err
		}
		controllers := 0
		for _, owner := range o.GetOwnerReferences() {
			if ptr.Deref(owner.Controller, false) {
				controllers++
			}
		}
		if controllers > 1 {
			before.SetResourceVersion("")
			Expect(c.Update(ctx, before)).To(Succeed())
			return fmt.Errorf("%s is invalid: metadata.ownerReferences: Only one reference can have Controller set to true", o.GetName())
		}
		if wouldBeCollected(c, o) {
			*collected = append(*collected, fmt.Sprintf("%s with %v", o.GetName(), shownOwners(o.GetOwnerReferences())))
		}
		return nil
	}})
}

var _ = Describe("What is left when a foreign owner is off", func() {
	keeper := metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "keeper", UID: "keeper"}

	Context("of a database", func() {
		var c client.Client
		var db *choristerv1alpha1.ChoDatabase
		var claim *corev1.PersistentVolumeClaim
		var pooling *unstructured.Unstructured
		var collected []string
		var cluster string
		owned := func(version, kind string, uid types.UID) metav1.OwnerReference {
			return metav1.OwnerReference{APIVersion: version, Kind: kind, Name: cluster, UID: uid, Controller: ptr.To(true)}
		}
		var next time.Duration
		look := func() error {
			result, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			next = result.RequeueAfter
			return err
		}
		write := func(o client.Object, owners ...metav1.OwnerReference) {
			GinkgoHelper()
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			o.SetOwnerReferences(owners)
			Expect(c.Update(ctx, o, client.FieldOwner("eve"))).To(Succeed())
		}
		read := func(o client.Object) client.Object {
			GinkgoHelper()
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			return o
		}
		theCluster := func() *unstructured.Unstructured {
			o := &unstructured.Unstructured{}
			o.SetGroupVersionKind(sgClusterGVK)
			o.SetNamespace(db.Namespace)
			o.SetName(cluster)
			return o
		}
		BeforeEach(func() {
			namespace, d := databaseAtWork()
			db, collected = d, nil
			cluster = sgClusterName(db)
			writes := 0
			set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace, UID: "the-set"}}
			set.Spec.PersistentVolumeClaimRetentionPolicy = &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType}
			claim = &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + "-data-0", Namespace: db.Namespace, UID: "claim-0",
				Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: []metav1.OwnerReference{owned("apps/v1", kindStatefulSet, "the-set")}}}
			pooling = &unstructured.Unstructured{}
			pooling.SetGroupVersionKind(sgPoolingConfigGVK)
			pooling.SetNamespace(db.Namespace)
			pooling.SetName(cluster + "-default")
			pooling.SetUID("the-pooling")
			c = watchedOwners(withStackGres(&writes, namespace, db, set, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "keeper", Namespace: db.Namespace, UID: "keeper"}}).(client.WithWatch),
				&collected, claim.Name, pooling.GetName())
			Expect(c.Create(ctx, claim)).To(Succeed()) // The fake client notes who writes to an object only if it was made this way.
			Expect(c.Create(ctx, pooling)).To(Succeed())
			Expect(look()).To(Succeed())
			// The fake client gives no UID, and StackGres would write the owner of what it makes.
			made := theCluster()
			read(made)
			Expect(c.Delete(ctx, made)).To(Succeed())
			made.SetUID("the-cluster")
			made.SetResourceVersion("")
			Expect(c.Create(ctx, made)).To(Succeed())
			write(pooling, owned("stackgres.io/v1", sgClusterGVK.Kind, "the-cluster"))
			Expect(look()).To(Succeed())
			Expect(look()).To(Succeed())
			Expect(db.Status.Owners).To(And(HaveKeyWithValue(ownersKey(kindClaim, claim), []string{"the-set controller"}),
				HaveKeyWithValue(ownersKey(sgPoolingConfigGVK.Kind, pooling), []string{"the-cluster controller"})))
		})

		DescribeTable("isn't only one that is gone or going, because Kubernetes would delete it for that", func(prepare func()) {
			// The one before is lost: the StatefulSet is gone, and somebody is deleting the SGCluster.
			Expect(c.Delete(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace}})).To(Succeed())
			prepare()
			going := theCluster()
			read(going)
			going.SetFinalizers([]string{"foregroundDeletion"})
			Expect(c.Update(ctx, going)).To(Succeed())
			Expect(c.Delete(ctx, going)).To(Succeed())
			Expect(read(going).GetDeletionTimestamp().IsZero()).To(BeFalse())
			write(claim, owned("apps/v1", kindStatefulSet, "the-set"), keeper)
			write(pooling, owned("stackgres.io/v1", sgClusterGVK.Kind, "the-cluster"), keeper)

			_ = look() // An SGCluster that is going isn't written.
			Expect(collected).To(BeEmpty())
			for _, o := range []client.Object{claim, pooling} {
				Expect(read(o).GetOwnerReferences()).To(BeEmpty())
				if o == client.Object(claim) { // The fake client doesn't say it for an owner of what isn't in the scheme.
					Expect(db.Status.Altered).To(ContainElement(And(HaveField("Kind", kindClaim), HaveField("By", HavePrefix(`who calls itself "eve"`)))))
				}
				Expect(db.Status.Altered).To(ContainElement(And(HaveField("Kind", kindNameOf(o)), HaveField("Fields", []string{ownersPath}), HaveField("PutBack", true),
					HaveField("Values", ConsistOf(HaveField("Was", And(ContainSubstring("the-"), Not(ContainSubstring("keeper")))))))))
			}
		},
			Entry("while it runs", func() {}),
			Entry("while it waits for its promotion", func() {
				c = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if requests, ok := list.(*choristerv1alpha1.ChoPromotionRequestList); ok {
						requests.Items = nil
						return nil
					}
					return c.List(ctx, list, opts...)
				}})
			}),
			Entry("in the archive", func() {
				db.Status.Lifecycle, db.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now().Add(time.Hour)}
				Expect(c.Status().Update(ctx, db)).To(Succeed())
			}),
			Entry("when its time in the archive is over", func() {
				db.Status.Lifecycle = lifecycleDeletable
				Expect(c.Status().Update(ctx, db)).To(Succeed())
			}),
		)

		found := func() []choristerv1alpha1.AlteredObject {
			return slices.DeleteFunc(slices.Clone(db.Status.Altered), func(o choristerv1alpha1.AlteredObject) bool { return o.Kind != kindClaim })
		}

		It("isn't two controllers, which no API server takes", func() {
			write(claim, owned("stackgres.io/v1", sgClusterGVK.Kind, "the-cluster")) // It belongs there as well, so nothing is foreign.
			Expect(look()).To(Succeed())
			controls := func(kind string, want any) any { return And(HaveField("Kind", kind), HaveField("Controller", want)) }
			Expect(read(claim).GetOwnerReferences()).To(ConsistOf(controls(sgClusterGVK.Kind, HaveValue(BeTrue())), controls(kindStatefulSet, BeNil())))
			Expect(found()).To(ConsistOf(And(HaveField("PutBack", true), HaveField("Values", ConsistOf(And(
				HaveField("Was", And(ContainSubstring(`"controller":true,"kind":"StatefulSet"`), Not(ContainSubstring("SGCluster")))), HaveField("Is", Not(ContainSubstring("StatefulSet")))))))))
			Expect(db.Status.Owners[ownersKey(kindClaim, claim)]).To(ConsistOf("the-cluster controller", "the-set"))
			before, was := db.Status.DeepCopy(), claim.ResourceVersion // The fake client gives a new version for each write, also if nothing is new.
			nextSecond()
			Expect(look()).To(Succeed())
			Expect(&db.Status).To(Equal(before))
			Expect(read(claim).GetResourceVersion()).To(Equal(was))

			By("the one that was no controller stands there alone, as one")
			write(claim, owned("apps/v1", kindStatefulSet, "the-set"), keeper)
			Expect(look()).To(Succeed())
			Expect(read(claim).GetOwnerReferences()).To(ConsistOf(controls(kindStatefulSet, HaveValue(BeTrue())), controls(sgClusterGVK.Kind, BeNil())))
			Expect(found()[0].Values).To(ContainElement(HaveField("Was", And(MatchRegexp(`"controller":true,"kind":"SGCluster"`), Not(MatchRegexp(`"controller":true,"kind":"StatefulSet"`)), ContainSubstring("StatefulSet")))))
		})

		It("isn't put right while the API server refuses that, and all the rest is looked at", func() {
			free, refused := c, true
			c = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if refused && o.GetName() == claim.Name {
					return errors.New("refused")
				}
				return c.Patch(ctx, o, patch, opts...)
			}})
			login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: loginSecret(db), Namespace: db.Namespace}}
			for _, again := range []string{"it is let through", "whoever wrote it takes it off"} {
				refused = true
				write(claim, owned("apps/v1", kindStatefulSet, "the-set"), keeper)
				Expect(free.Delete(ctx, login.DeepCopy())).To(Succeed())
				Expect(look()).To(Succeed())
				Expect(free.Get(ctx, client.ObjectKeyFromObject(login), login)).To(Succeed(), "the login is made again")
				Expect(next).To(And(BeNumerically(">", 0), BeNumerically("<=", uneditedInterval)))
				Expect(found()).To(ConsistOf(And(HaveField("PutBack", false), HaveField("By", HavePrefix(`who calls itself "eve"`)))))
				Expect(meta.FindStatusCondition(db.Status.Conditions, conditionAsWritten).Message).To(ContainSubstring("That isn't put right yet"))
				nextSecond()
				Expect(look()).To(Succeed()) // The login that is made anew is noted once.
				before := db.Status.DeepCopy()
				nextSecond()
				Expect(look()).To(Succeed())
				Expect(&db.Status).To(Equal(before))

				By(again)
				if refused = false; again != "it is let through" {
					write(claim, owned("apps/v1", kindStatefulSet, "the-set"))
				}
				Expect(look()).To(Succeed())
				Expect(read(claim).GetOwnerReferences()).To(ConsistOf(HaveField("UID", types.UID("the-set"))))
				Expect(found()).To(ConsistOf(And(HaveField("PutBack", true), HaveField("Written.Time", BeTemporally("~", time.Now(), 2*time.Second)))))
			}
		})

		It("isn't written while chorister has an older version of the database", func() {
			write(claim, owned("apps/v1", kindStatefulSet, "the-set"), keeper)
			old := db.DeepCopy()
			db.Status.PasswordNotes = nil
			Expect(c.Update(ctx, db.DeepCopy())).To(Succeed())
			old.ResourceVersion = "1"
			err := takeOwnersOff(ctx, c, old)
			Expect(apierrors.IsConflict(err)).To(BeTrue(), "%v", err)
			var next time.Duration
			Expect(goOn(ctx, err, &next)).To(HaveOccurred(), "the look ends")
			Expect(read(claim).GetOwnerReferences()).To(HaveLen(2))
		})
	})

	It("is the gone one of an earlier database whose time is over, as Kubernetes never collects its data without it", func() {
		for _, isOver := range []bool{true, false} {
			namespace, db := databaseAtWork()
			db.UID, db.CreationTimestamp = "the-next", metav1.Now()
			cluster := sgClusterName(db)
			dead := metav1.OwnerReference{APIVersion: "apps/v1", Kind: kindStatefulSet, Name: cluster, UID: "dead"}
			claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + "-data-0", Namespace: db.Namespace, UID: "claim-0", CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour)),
				Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: []metav1.OwnerReference{dead, keeper}}}
			if isOver {
				claim.Annotations = map[string]string{expiredAnnotation: annotationTrue}
			} else { // Somebody deleted that database past the rules, and the next one gets its data back. So chorister knew its owner.
				db.Status.Owners = map[string][]string{ownersKey(kindClaim, claim): {"dead"}}
			}
			writes := 0
			c := withStackGres(&writes, namespace, db, claim)
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			Expect(takeOwnersOff(ctx, c, db)).To(Succeed())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			if isOver {
				Expect(claim.OwnerReferences).To(ConsistOf(dead))
			} else {
				Expect(claim.OwnerReferences).To(BeEmpty())
			}
		}
	})

	It("isn't the storage that had this name before, or a StatefulSet that is going", func() {
		namespace := homeOf("owners-left", "pay")
		var collected []string
		c := watchedOwners(noWatch{k8sClient}, &collected, "files", "data-events-0", "data-hot-0")
		put := func(o client.Object) {
			GinkgoHelper()
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
			DeferCleanup(func() {
				o.SetFinalizers(nil)
				_ = k8sClient.Patch(ctx, o, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`)))
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, o))).To(Succeed())
			})
		}
		other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "keeper", Namespace: namespace}}
		put(other)
		foreign := metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: other.Name, UID: other.UID}
		size := resource.MustParse("1Gi")
		called := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: namespace} }
		storage := &choristerv1alpha1.ChoStorage{ObjectMeta: called("files"), Spec: choristerv1alpha1.ChoStorageSpec{Application: "owners-left", Domain: "pay", Variant: "block", Size: &size, StorageClass: "plain"}}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: called("events"), Spec: choristerv1alpha1.ChoQueueSpec{Application: "owners-left", Domain: "pay", Type: "nats"}}
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: called("hot"), Spec: choristerv1alpha1.ChoCacheSpec{Application: "owners-left", Domain: "pay", Size: "small", Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true, Size: "1Gi", StorageClass: "plain"}}}
		look := func(o client.Object) {
			GinkgoHelper()
			var r reconcile.Reconciler
			switch o.(type) {
			case *choristerv1alpha1.ChoStorage:
				r = &ChoStorageReconciler{Client: c, Scheme: k8sClient.Scheme()}
			case *choristerv1alpha1.ChoQueue:
				r = &ChoQueueReconciler{Client: c, Scheme: k8sClient.Scheme()}
			default:
				r = &ChoCacheReconciler{Client: c, Scheme: k8sClient.Scheme()}
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(o)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
		}
		for _, o := range []client.Object{storage, queue, cache} {
			put(o)
			look(o)
			look(o)
		}
		claims := map[client.Object]*corev1.PersistentVolumeClaim{storage: {ObjectMeta: called("files")}, queue: {ObjectMeta: called("data-events-0")}, cache: {ObjectMeta: called("data-hot-0")}}
		sets := map[client.Object]*appsv1.StatefulSet{queue: {ObjectMeta: called("events")}, cache: {ObjectMeta: called("hot")}}
		for of, set := range sets { // No StatefulSet controller runs here. Somebody has them delete their claims, and deletes them.
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(set), set)).To(Succeed())
			claims[of].Spec = set.Spec.VolumeClaimTemplates[0].Spec
			put(claims[of])
			set.Finalizers = []string{"example.com/keeps"}
			set.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
			Expect(k8sClient.Update(ctx, set)).To(Succeed())
			Expect(k8sClient.Delete(ctx, set)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Patch(ctx, set, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))))).To(Succeed())
			})
		}
		right := map[client.Object]metav1.OwnerReference{
			storage: {APIVersion: "chorister.dev/v1alpha1", Kind: kindStorage, Name: "files", UID: "the-one-before"},
			queue:   {APIVersion: "apps/v1", Kind: kindStatefulSet, Name: "events", UID: sets[queue].UID},
			cache:   {APIVersion: "apps/v1", Kind: kindStatefulSet, Name: "hot", UID: sets[cache].UID},
		}
		storage.Status.Written = nil // The claim is from before.
		Expect(k8sClient.Status().Update(ctx, storage)).To(Succeed())
		for _, state := range []string{lifecycleArchived, lifecycleDeletable} {
			for of, claim := range claims {
				l := lifecycleOf(of)
				*l.state, *alteredIn(of) = state, nil
				Expect(k8sClient.Status().Update(ctx, of)).To(Succeed())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
				claim.OwnerReferences = []metav1.OwnerReference{right[of], foreign}
				Expect(k8sClient.Update(ctx, claim, client.FieldOwner("eve"))).To(Succeed())
				look(of)
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
				Expect(claim.OwnerReferences).To(BeEmpty(), claim.Name)
				Expect(*alteredIn(of)).To(ContainElement(And(HaveField("Kind", kindClaim), HaveField("By", HavePrefix(`who calls itself "eve"`)), HaveField("PutBack", true))))
			}
		}
		Expect(collected).To(BeEmpty())
	})
})

// noWatch lets interceptor.NewClient take the client of the suite, which has no Watch.
type noWatch struct{ client.Client }

func (noWatch) Watch(context.Context, client.ObjectList, ...client.ListOption) (watch.Interface, error) {
	return nil, errors.New("nothing watches here")
}
