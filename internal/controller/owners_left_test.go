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
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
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

		DescribeTable("isn't an owner that was lost in the archive, and the data stays", func(state string, until time.Duration, change func()) {
			Expect(c.Delete(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace}})).To(Succeed())
			Expect(c.Delete(ctx, theCluster())).To(Succeed())
			db.Status.Lifecycle, db.Status.DeletableAfter = state, &metav1.Time{Time: time.Now().Add(until)}
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			change()
			Expect(look()).To(Succeed())
			Expect(read(claim).GetOwnerReferences()).To(BeEmpty())
			Expect(claim.DeletionTimestamp).To(BeNil())
			Expect(found()).To(BeEmpty(), "nobody wrote that owner")
			Expect(collected).To(BeEmpty(), "not for a moment either: with the mark that its time is over the rules allow it")
			was := claim.ResourceVersion
			nextSecond()
			Expect(look()).To(Succeed())
			Expect(read(claim).GetResourceVersion()).To(Equal(was))
		},
			Entry("before its time", lifecycleArchived, time.Hour, func() {}),
			Entry("after it, until somebody deletes the database", lifecycleDeletable, -time.Hour, func() {}),
			Entry("while somebody deletes the database, and it waits for its last backup", lifecycleDeletable, -time.Hour, func() {
				Expect(c.Create(ctx, theCluster())).To(Succeed()) // Another one, without a backup.
				Expect(c.Delete(ctx, db)).To(Succeed())
			}),
			Entry("with StackGres gone too", lifecycleArchived, time.Hour, func() {
				write(claim, owned("stackgres.io/v1", sgClusterGVK.Kind, "the-cluster"))
				c = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
					if gvk := o.GetObjectKind().GroupVersionKind(); gvk.Group == sgClusterGVK.Group {
						return &meta.NoKindMatchError{GroupKind: gvk.GroupKind(), SearchedVersions: []string{gvk.Version}}
					}
					return c.Get(ctx, key, o, opts...)
				}})
			}),
		)

		DescribeTable("goes with its archived database, once chorister took the lost one off", func(goes bool, state string, until time.Duration, change func(app *choristerv1alpha1.ChoApplication, theirs *choristerv1alpha1.PromotedVolume)) {
			left := func(name string, uid types.UID, of string) *corev1.PersistentVolumeClaim {
				return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: db.Namespace, UID: uid, Labels: map[string]string{"stackgres.io/cluster-name": of}}}
			}
			disk := left(cluster+"-data-"+cluster+"-0", "disk", cluster)
			others := []client.Object{left("notes", "notes", cluster), left("other-data-other-0", "other", "other")}
			// The label is what puts one on record as the volume of a database, and anybody can write that. So each of these is on record.
			byLabel := []client.Object{left("notes-1", "notes-1", cluster), left("data-"+cluster+"-copy", "copy", cluster), left(cluster+"-data-"+cluster+"-7", "relabelled", "other")}
			others = append(others, byLabel...)
			for _, one := range append(others, disk) {
				Expect(c.Create(ctx, one)).To(Succeed())
			}
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "default"}}
			read(app)
			over := &metav1.Time{Time: time.Now().Add(-time.Hour)}
			mine := kindDatabase + "/" + db.Namespace + "/" + db.Name
			theirs := choristerv1alpha1.PromotedVolume{Component: mine, UID: "disk"}
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Request: "first", Resources: []choristerv1alpha1.PromotedComponent{
				{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: db.Name}, UID: string(db.UID), DeletableAfter: over}}}}
			app.Finalizers, app.Status.DomainNamespaces = []string{"test/keep"}, map[string]string{"pay": db.Namespace}
			change(app, &theirs)
			key := kindClaim + "/" + db.Namespace + "/"
			app.Status.Volumes = map[string]choristerv1alpha1.PromotedVolume{key + disk.Name: theirs, key + "notes": {Component: mine, UID: "notes"},
				key + "other-data-other-0": {Component: mine + "2", UID: "other"}}
			for _, one := range byLabel {
				app.Status.Volumes[key+one.GetName()] = choristerv1alpha1.PromotedVolume{Component: mine, UID: string(one.GetUID())}
			}
			Expect(c.Update(ctx, app)).To(Succeed())
			if slices.Contains(app.Finalizers, "test/goes") {
				Expect(c.Delete(ctx, app)).To(Succeed())
			}
			Expect(c.Delete(ctx, theCluster())).To(Succeed())
			db.Status.Lifecycle, db.Status.DeletableAfter = state, &metav1.Time{Time: time.Now().Add(until)}
			db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{Path: "s3://safe/last", StartedAt: metav1.NewTime(time.Now().Add(time.Minute))}
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			Expect(c.Delete(ctx, db)).To(Succeed())
			for range 3 { // One look can end because it wrote the application.
				_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(apierrors.IsNotFound(c.Get(ctx, client.ObjectKeyFromObject(db), db))).To(BeTrue())
			for _, one := range others {
				Expect(read(one).GetDeletionTimestamp()).To(BeNil())
			}
			Expect(apierrors.IsNotFound(c.Get(ctx, client.ObjectKeyFromObject(disk), disk))).To(Equal(goes))
			read(app)
			Expect(app.Status.Volumes[key+disk.Name].DeletedAt != nil).To(Equal(goes && theirs.UID == "disk"), "chorister says before that it does")
			Expect(app.Status.Volumes[key+"notes"].DeletedAt).To(BeNil())
		},
			Entry("when its time is over", true, lifecycleDeletable, -time.Hour, func(*choristerv1alpha1.ChoApplication, *choristerv1alpha1.PromotedVolume) {}),
			Entry("and nobody has marked that yet", true, lifecycleArchived, -time.Hour, func(*choristerv1alpha1.ChoApplication, *choristerv1alpha1.PromotedVolume) {}),
			Entry("but not before", false, lifecycleArchived, time.Hour, func(*choristerv1alpha1.ChoApplication, *choristerv1alpha1.PromotedVolume) {}),
			Entry("but not if it is in use", false, lifecycleActive, -time.Hour, func(*choristerv1alpha1.ChoApplication, *choristerv1alpha1.PromotedVolume) {}),
			Entry("but not if the application has another time on record", false, lifecycleDeletable, -time.Hour, func(app *choristerv1alpha1.ChoApplication, _ *choristerv1alpha1.PromotedVolume) {
				app.Status.Promoted["pay"].Resources[0].DeletableAfter = &metav1.Time{Time: time.Now().Add(time.Hour)}
			}),
			Entry("but not if the application has another database with this name on record", false, lifecycleDeletable, -time.Hour, func(app *choristerv1alpha1.ChoApplication, _ *choristerv1alpha1.PromotedVolume) {
				app.Status.Promoted["pay"].Resources[0].UID = "another"
			}),
			Entry("but not if the application doesn't know it", false, lifecycleDeletable, -time.Hour, func(app *choristerv1alpha1.ChoApplication, _ *choristerv1alpha1.PromotedVolume) {
				app.Status.Promoted = nil
			}),
			Entry("but not if the application goes too, and its namespaces next", false, lifecycleDeletable, -time.Hour, func(app *choristerv1alpha1.ChoApplication, _ *choristerv1alpha1.PromotedVolume) {
				app.Finalizers = append(app.Finalizers, "test/goes")
			}),
			Entry("but not if the namespace goes already", false, lifecycleDeletable, -time.Hour, func(*choristerv1alpha1.ChoApplication, *choristerv1alpha1.PromotedVolume) {
				ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: db.Namespace}}
				read(ns)
				ns.Finalizers = []string{"test/keep"}
				Expect(c.Update(ctx, ns)).To(Succeed())
				Expect(c.Delete(ctx, ns)).To(Succeed())
			}),
			Entry("but not if it is on record as the volume of something else", false, lifecycleDeletable, -time.Hour, func(_ *choristerv1alpha1.ChoApplication, theirs *choristerv1alpha1.PromotedVolume) {
				theirs.Component = "ChoQueue/bank-pay/main"
			}),
			Entry("but not if another component uses it", false, lifecycleDeletable, -time.Hour, func(*choristerv1alpha1.ChoApplication, *choristerv1alpha1.PromotedVolume) {
				Expect(c.Create(ctx, &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "pay-main-data-pay-main-0", Namespace: db.Namespace},
					Spec: choristerv1alpha1.ChoStorageSpec{Variant: "block"}})).To(Succeed())
			}),
			Entry("but not if it was left behind before, and its own time isn't over", false, lifecycleDeletable, -time.Hour, func(_ *choristerv1alpha1.ChoApplication, theirs *choristerv1alpha1.PromotedVolume) {
				theirs.DeletableAfter = &metav1.Time{Time: time.Now().Add(time.Hour)}
			}),
			Entry("also if it was left behind before, and that is over too", true, lifecycleDeletable, -time.Hour, func(_ *choristerv1alpha1.ChoApplication, theirs *choristerv1alpha1.PromotedVolume) {
				theirs.DeletableAfter = &metav1.Time{Time: time.Now().Add(-time.Hour)}
			}),
			Entry("but not if nobody has it on record: another one was there with that name", false, lifecycleDeletable, -time.Hour, func(_ *choristerv1alpha1.ChoApplication, theirs *choristerv1alpha1.PromotedVolume) {
				theirs.UID = "before"
			}),
			Entry("also if only the database itself has it on record", true, lifecycleDeletable, -time.Hour, func(_ *choristerv1alpha1.ChoApplication, theirs *choristerv1alpha1.PromotedVolume) {
				theirs.UID = "before"
				db.Status.Owners = map[string][]string{kindClaim + "/pay-main-data-pay-main-0/disk": {}}
			}),
		)

		It("isn't a new claim that a pod gets while its database is being deleted, as nobody knows what is on it", func() {
			over := &metav1.Time{Time: time.Now().Add(-time.Hour)}
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "default"}}
			read(app)
			app.Status.DomainNamespaces = map[string]string{"pay": db.Namespace}
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Request: "first", Resources: []choristerv1alpha1.PromotedComponent{
				{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: db.Name}, UID: string(db.UID), DeletableAfter: over}}}}
			Expect(c.Update(ctx, app)).To(Succeed())
			name := cluster + "-data-" + cluster + "-0"
			disk := func(uid types.UID) *corev1.PersistentVolumeClaim {
				return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: db.Namespace, UID: uid, Labels: map[string]string{"stackgres.io/cluster-name": cluster}}}
			}
			Expect(c.Create(ctx, disk("disk"))).To(Succeed())
			db.Status.Owners[ownersKey(kindClaim, disk("disk"))] = []string{}
			db.Status.Lifecycle, db.Status.DeletableAfter = lifecycleDeletable, over
			db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{Path: "s3://safe/last", StartedAt: metav1.NewTime(time.Now().Add(time.Minute))}
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			Expect(c.Delete(ctx, db)).To(Succeed())
			made := false
			c = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
				if o.GetObjectKind().GroupVersionKind() == sgClusterGVK && !made { // This test plays the node that restarts the pod, and the StatefulSet.
					made = true
					Expect(c.Delete(ctx, disk(""))).To(Succeed())
					Expect(c.Create(ctx, disk("new"))).To(Succeed())
				}
				there, asked := disk(""), (&client.DeleteOptions{}).ApplyOptions(opts) // The fake client doesn't compare the UID, as an API server does.
				if want := asked.Preconditions; want != nil && want.UID != nil && o.GetName() == name && c.Get(ctx, client.ObjectKeyFromObject(there), there) == nil && there.UID != *want.UID {
					return apierrors.NewConflict(corev1.Resource("persistentvolumeclaims"), name, errors.New("another UID"))
				}
				return c.Delete(ctx, o, opts...)
			}})
			for range 4 {
				_, _ = (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			}
			Expect(made).To(BeTrue())
			Expect(apierrors.IsNotFound(c.Get(ctx, client.ObjectKeyFromObject(db), db))).To(BeTrue(), "it doesn't keep the database")
			Expect(read(disk("")).GetUID()).To(BeEquivalentTo("new"))
			Expect(collected).To(BeEmpty())
		})

		It("stays on what is being deleted already, because it can be why", func() {
			owner := owned("v1", "ConfigMap", "trap")
			Expect(c.Get(ctx, client.ObjectKeyFromObject(pooling), pooling)).To(Succeed())
			pooling.SetFinalizers([]string{"example.com/backup"})
			Expect(c.Update(ctx, pooling)).To(Succeed())
			write(pooling, owner)
			Expect(c.Delete(ctx, pooling)).To(Succeed())
			Expect(look()).To(Succeed())
			Expect(read(pooling).GetOwnerReferences()).To(ConsistOf(owner))
		})

		It("isn't off a volume as long as chorister can't read it, or if it came just then", func() {
			dead := owned("apps/v1", kindStatefulSet, "dead")
			write(claim, dead)
			unread := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				if o.GetObjectKind().GroupVersionKind().Kind == kindStatefulSet {
					return errors.New("overloaded")
				}
				return c.Get(ctx, key, o, options...)
			}})
			Expect(dropDeadOwners(ctx, unread, db, false)).To(MatchError(And(ContainSubstring("read the owner of volume claim"), ContainSubstring("overloaded"))))
			Expect(read(claim).GetOwnerReferences()).To(ConsistOf(dead))

			next := owned("apps/v1", kindStatefulSet, "the-set")
			overtaken := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, options ...client.PatchOption) error {
				write(claim.DeepCopy(), next) // Kubernetes, for the new StatefulSet
				return c.Patch(ctx, o, patch, options...)
			}})
			Expect(apierrors.IsConflict(errors.Unwrap(dropDeadOwners(ctx, overtaken, db, false)))).To(BeTrue())
			Expect(read(claim).GetOwnerReferences()).To(ConsistOf(next))
		})

		It("is all that Kubernetes goes by for a volume with the mark that its time is over, so that mark is there only then", func() {
			marked := func() bool {
				GinkgoHelper()
				Expect(look()).To(Succeed())
				_, is := read(claim).GetAnnotations()[expiredAnnotation]
				return is
			}
			Expect(marked()).To(BeFalse())
			db.Status.Lifecycle, db.Status.DeletableAfter = lifecycleDeletable, &metav1.Time{Time: time.Now().Add(-time.Hour)}
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			Expect(marked()).To(BeTrue())
			db.Status.Lifecycle, db.Status.DeletableAfter = lifecycleActive, nil // It is promoted again.
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			Expect(marked()).To(BeFalse())
		})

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

	It("isn't off a request of an earlier application with the same name, which Kubernetes deletes for that one", func() {
		now := time.Now().Truncate(time.Second)
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "home", UID: "this-one", CreationTimestamp: metav1.NewTime(now.Add(-time.Hour))}}
		app.Status.Audited = &choristerv1alpha1.AuditedState{}
		owner := func(name string, uid types.UID) metav1.OwnerReference {
			return metav1.OwnerReference{APIVersion: choristerv1alpha1.GroupVersion.String(), Kind: "ChoApplication", Name: name, UID: uid}
		}
		request := func(name string, ago time.Duration, owner metav1.OwnerReference) *choristerv1alpha1.ChoOpeningRequest {
			return &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "home", CreationTimestamp: metav1.NewTime(now.Add(-ago)),
				OwnerReferences: []metav1.OwnerReference{owner}}, Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "shop"}}
		}
		earlier, right := request("earlier", 2*time.Hour, owner("shop", "the-one-before")), request("right", 0, owner("shop", app.UID))
		// Kubernetes looks for an application with the name beside the UID, and takes it for gone.
		renamed := request("renamed", 0, owner("shops", app.UID))
		c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithStatusSubresource(app).WithObjects(app, earlier, right, renamed).Build()
		Expect((&ChoApplicationReconciler{Client: c, Scheme: scheme.Scheme}).freeOpenings(ctx, app)).To(Succeed())
		for req, owners := range map[*choristerv1alpha1.ChoOpeningRequest]int{earlier: 1, right: 1, renamed: 0} {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(req), req)).To(Succeed())
			Expect(req.OwnerReferences).To(HaveLen(owners), req.Name)
		}
	})

	// The rule "parts" doesn't let Kubernetes delete the address for an owner, as in the tests of the rules, and here no garbage collector runs either.
	It("is on no address of a queue or a cache that is gone: chorister deletes that itself, and no other Secret", func() {
		namespace := homeOf("addresses", "pay")
		called := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: namespace} }
		for name, r := range map[string]reconcile.Reconciler{"queue": &ChoQueueReconciler{Client: k8sClient, Scheme: scheme.Scheme}, "cache": &ChoCacheReconciler{Client: k8sClient, Scheme: scheme.Scheme}} {
			declare := func() client.Object {
				if name == "queue" {
					return &choristerv1alpha1.ChoQueue{ObjectMeta: called("one"), Spec: choristerv1alpha1.ChoQueueSpec{Application: "addresses", Domain: "pay", Type: "nats"}}
				}
				return &choristerv1alpha1.ChoCache{ObjectMeta: called("one"), Spec: choristerv1alpha1.ChoCacheSpec{Application: "addresses", Domain: "pay", Size: "small"}}
			}
			look := func(o client.Object) {
				GinkgoHelper()
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(o)})
				Expect(err).NotTo(HaveOccurred())
			}
			address := &corev1.Secret{ObjectMeta: called("pay--" + name + "--one-credentials")}
			read := func(o client.Object) client.Object {
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
				return o
			}
			again := func(expected OmegaMatcher) { // reads the address
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(address), address)).To(expected)
			}
			elsewhere := func(o client.Object) { // as somebody can write it while the webhooks are off
				GinkgoHelper()
				switch one := read(o).(type) {
				case *choristerv1alpha1.ChoQueue:
					one.Spec.Domain = "books"
				case *choristerv1alpha1.ChoCache:
					one.Spec.Domain = "books"
				}
				Expect(k8sClient.Update(ctx, o)).To(Succeed())
				look(o)
				again(Succeed())
				Expect(meta.FindStatusCondition(*conditionsIn(read(o)), "Ready").Reason).To(Equal(ownership.ReasonWrongNamespace))
			}
			gone := WithTransform(apierrors.IsNotFound, BeTrue())
			for what, change := range map[string]func(client.Object){
				"as chorister made it": func(client.Object) {},
				"with the owner of somebody": func(client.Object) {
					address.OwnerReferences = []metav1.OwnerReference{keeper}
					Expect(k8sClient.Update(ctx, address)).To(Succeed())
				},
				"with another domain in the spec now": func(o client.Object) { elsewhere(o) },
				"with another domain in the spec, and the owner of somebody": func(o client.Object) {
					elsewhere(o)
					address.OwnerReferences = []metav1.OwnerReference{keeper}
					Expect(k8sClient.Update(ctx, address)).To(Succeed())
				},
				"gone already": func(client.Object) { Expect(k8sClient.Delete(ctx, address)).To(Succeed()) },
				"from somebody else": func(client.Object) {
					Expect(k8sClient.Delete(ctx, address)).To(Succeed())
					address.ObjectMeta = called(address.Name)
					Expect(k8sClient.Create(ctx, address)).To(Succeed())
				},
			} {
				By(name + ": " + what)
				o := declare()
				Expect(k8sClient.Create(ctx, o)).To(Succeed())
				look(o)
				again(Succeed())
				Expect(metav1.IsControlledBy(address, read(o))).To(BeTrue())
				change(o)
				Expect(k8sClient.Delete(ctx, o)).To(Succeed())
				look(o)
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(gone)
				if what != "from somebody else" {
					again(gone)
					continue
				}
				again(Succeed())
				Expect(k8sClient.Delete(ctx, address)).To(Succeed())
			}

			By(name + ": somebody took chorister's finalizer off, so the address stayed, and the next one with this name has it")
			before, next := declare(), declare()
			Expect(k8sClient.Create(ctx, before)).To(Succeed())
			look(before)
			Expect(k8sClient.Patch(ctx, before, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
			Expect(k8sClient.Delete(ctx, before)).To(Succeed())
			set := &appsv1.StatefulSet{ObjectMeta: called("one")}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, set))).To(Succeed()) // The rules let Kubernetes do that.
			Expect(k8sClient.Create(ctx, next)).To(Succeed())
			look(next)
			again(Succeed())
			Expect(metav1.IsControlledBy(address, read(next))).To(BeTrue())
			Expect(*alteredIn(next)).To(ContainElement(And(HaveField("Kind", kindSecret), HaveField("By", earlierOrNot))), "nobody did anything to it")
			Expect(k8sClient.Delete(ctx, next)).To(Succeed())
			look(next)
			again(gone)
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
