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
	"maps"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// foreignOwner is what somebody writes on an object so that Kubernetes deletes it.
var foreignOwner = metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "trap-uid", BlockOwnerDeletion: ptr.To(true)}

// trap has somebody write that owner on an object, and somebody else a label afterwards.
func trap(c client.Client, o client.Object) {
	GinkgoHelper()
	Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
	o.SetOwnerReferences(append(o.GetOwnerReferences(), foreignOwner))
	Expect(c.Update(ctx, o, client.FieldOwner("kubectl-edit"))).To(Succeed())
	before := o.DeepCopyObject().(client.Object)
	labels := map[string]string{"seen": "x"}
	maps.Copy(labels, before.GetLabels())
	o.SetLabels(labels)
	Expect(c.Patch(ctx, o, client.MergeFrom(before), client.FieldOwner("innocent"))).To(Succeed())
}

// withoutCreate is an API server that takes nothing new.
type withoutCreate struct{ client.Client }

func (withoutCreate) Create(context.Context, client.Object, ...client.CreateOption) error {
	return errors.New("no room")
}

// putAlteredOnRecord does what the controller of the application does with status.altered of a component, but for the event: without that, an entry stays.
func putAlteredOnRecord(c client.Client, component client.Object) {
	GinkgoHelper()
	apps := &choristerv1alpha1.ChoApplicationList{}
	Expect(c.List(ctx, apps)).To(Succeed())
	for i := range apps.Items {
		app := &apps.Items[i]
		if !strings.HasPrefix(component.GetNamespace(), app.Name+"-") {
			continue
		}
		foreign := map[string]string{}
		for _, one := range *alteredIn(component) {
			object := alteredOf("", component, one)
			foreign[ruleKey(object)] = ruleState(object)
		}
		networkRulesOf(app).Foreign = foreign
		Expect(c.Status().Update(ctx, app)).To(Succeed())
	}
}

var _ = Describe("An owner that doesn't belong there", func() {
	It("is taken off all that a database would be lost with, and who wrote it is named", func() {
		namespace, db := databaseAtWork()
		writes := 0
		c := withStackGres(&writes, namespace, db)
		look := func() {
			GinkgoHelper()
			_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		}
		look()
		cluster := sgClusterName(db)
		own := &unstructured.Unstructured{}
		own.SetGroupVersionKind(sgClusterGVK)
		Expect(c.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: cluster}, own)).To(Succeed())
		own.SetUID("right")
		Expect(c.Update(ctx, own)).To(Succeed())
		owner := func(apiVersion, kind, name string) []metav1.OwnerReference {
			return []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: name, UID: "right", Controller: ptr.To(true)}}
		}
		ofStackGres := func(kind schema.GroupVersionKind, name string, spec map[string]any, owners []metav1.OwnerReference) client.Object {
			o := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
			o.SetGroupVersionKind(kind)
			o.SetName(name)
			o.SetNamespace(db.Namespace)
			o.SetOwnerReferences(owners)
			return o
		}
		bySGCluster := owner("stackgres.io/v1", "SGCluster", cluster)
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace, UID: "right", OwnerReferences: bySGCluster}}
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + "-data-0", Namespace: db.Namespace,
			Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: owner("apps/v1", "StatefulSet", cluster)}}
		things := []client.Object{set, claim, ofStackGres(sgScriptGVK, cluster+"-default", map[string]any{}, bySGCluster),
			ofStackGres(sgBackupGVK, "nightly", map[string]any{"sgCluster": cluster}, nil)}
		for _, o := range things {
			Expect(c.Create(ctx, o)).To(Succeed())
		}
		look()
		Expect(db.Status.Altered).To(BeEmpty(), "the owners that belong there accuse nobody")

		for _, kind := range madeForDatabases {
			there := ofStackGres(kind, cluster, nil, nil)
			if c.Get(ctx, client.ObjectKeyFromObject(there), there) == nil {
				things = append(things, there)
			}
		}
		Expect(things).To(HaveLen(7), "without a bucket there is no SGObjectStorage and no SGPostgresConfig")
		things = append(things, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: loginSecret(db), Namespace: db.Namespace}}, db)
		want, before := make([]string, 0, len(things)), map[client.Object][]metav1.OwnerReference{}
		for _, o := range things {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			before[o] = o.GetOwnerReferences()
			trap(c, o)
			want = append(want, o.GetObjectKind().GroupVersionKind().Kind+o.GetName())
		}
		look()
		for i, o := range things {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			Expect(o.GetOwnerReferences()).To(HaveLen(len(before[o])), "%T %s", o, o.GetName())
			Expect(o.GetOwnerReferences()).NotTo(ContainElement(HaveField("Name", "trap")), "%T %s", o, o.GetName())
			found := 0
			for _, one := range db.Status.Altered {
				if one.Name != o.GetName() || !strings.HasSuffix(fmt.Sprintf("%T", o), one.Kind) && o.GetObjectKind().GroupVersionKind().Kind != one.Kind {
					continue
				}
				found++
				Expect(one.Fields).To(Equal([]string{"metadata.ownerReferences"}))
				Expect(one.PutBack).To(BeTrue())
				Expect(one.Values).To(HaveLen(1))
				Expect(one.Values[0].Is).To(ContainSubstring(`"kind":"ConfigMap","name":"trap"`))
			}
			Expect(found).To(Equal(1), want[i])
		}
		Expect(db.Status.Conditions).To(ContainElement(And(HaveField("Type", conditionAsWritten), HaveField("Status", metav1.ConditionFalse))))
	})

	It("counts only while it is there with that very UID, and accuses nobody if it was there and has just gone", func() {
		namespace, db := databaseAtWork()
		writes := 0
		c := withStackGres(&writes, namespace, db)
		look := func() map[string]choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			for range 2 { // The second one sees what the first one left.
				_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			found := map[string]choristerv1alpha1.AlteredObject{}
			for _, one := range db.Status.Altered {
				found[one.Kind] = one
			}
			return found
		}
		look()
		cluster := sgClusterName(db)
		owner := func(apiVersion, kind, name string, uid types.UID) []metav1.OwnerReference {
			return []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: name, UID: uid}}
		}
		sgCluster := func(uid types.UID) {
			o := &unstructured.Unstructured{Object: map[string]any{}}
			o.SetGroupVersionKind(sgClusterGVK)
			o.SetNamespace(db.Namespace)
			o.SetName(cluster)
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			Expect(c.Delete(ctx, o)).To(Succeed())
			o.SetUID(uid)
			o.SetResourceVersion("")
			Expect(unstructured.SetNestedSlice(o.Object, []any{map[string]any{"sgScript": cluster}}, "spec", "managedSql", "scripts")).To(Succeed()) // StackGres adds its own.
			Expect(c.Create(ctx, o)).To(Succeed())
		}
		sgCluster("first")
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace, UID: "set-1", OwnerReferences: owner("stackgres.io/v1", "SGCluster", cluster, "first")}}
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + "-data-0", Namespace: db.Namespace,
			Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: owner("apps/v1", "StatefulSet", cluster, "set-1")}}
		backup := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"sgCluster": cluster}}}
		backup.SetGroupVersionKind(sgBackupGVK)
		backup.SetName("nightly")
		backup.SetNamespace(db.Namespace)
		script := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{}}}
		script.SetGroupVersionKind(sgScriptGVK)
		script.SetName(cluster + "-default")
		script.SetNamespace(db.Namespace)
		script.SetOwnerReferences(owner("stackgres.io/v1", "SGCluster", cluster, "first"))
		for _, o := range []client.Object{set, claim, backup, script} {
			Expect(c.Create(ctx, o)).To(Succeed())
		}
		Expect(look()).To(BeEmpty())

		By("as when the SGCluster and its StatefulSet are made anew, and Kubernetes hasn't collected all of the old ones yet")
		sgCluster("second")
		Expect(look()).To(BeEmpty())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(set), set)).To(Succeed())
		Expect(set.OwnerReferences).To(HaveLen(1), "it goes with the SGCluster that it was from, and StackGres makes another one")
		Expect(c.Delete(ctx, set)).To(Succeed())
		set = &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace, UID: "set-2", OwnerReferences: owner("stackgres.io/v1", "SGCluster", cluster, "second")}}
		Expect(c.Create(ctx, set)).To(Succeed())
		Expect(look()).To(BeEmpty())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		Expect(claim.OwnerReferences).To(BeEmpty(), "the next one can't have the volume otherwise")

		By("but not if it never was, or is written again after that")
		forged := map[string]client.Object{"StatefulSet": set, "PersistentVolumeClaim": claim, "SGBackup": backup, "SGScript": script}
		write := func(o client.Object, owners []metav1.OwnerReference) {
			GinkgoHelper()
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			o.SetOwnerReferences(owners)
			Expect(c.Update(ctx, o, client.FieldOwner("kubectl-edit"))).To(Succeed())
		}
		for _, bogus := range []types.UID{"never-was", "first", "set-1"} {
			db.Status.Altered = nil
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			write(set, owner("stackgres.io/v1", "SGCluster", cluster, bogus))
			write(script, owner("stackgres.io/v1", "SGCluster", cluster, bogus+"-too"))
			write(claim, owner("apps/v1", "StatefulSet", cluster, bogus))
			write(backup, owner("batch/v1", "Job", "nightly", bogus))
			found := look()
			for kind, o := range forged {
				by := `^who calls itself "kubectl-edit"`
				if strings.HasPrefix(kind, "SG") || bogus != "never-was" {
					by = "^(who calls itself|" + nameless + ")" // The fake API server doesn't note who wrote one entry there, and forgets it all with a patch.
				}
				Expect(found).To(HaveKeyWithValue(kind, And(HaveField("By", MatchRegexp(by)), HaveField("PutBack", true),
					HaveField("Fields", []string{ownersPath}))), "%s %s", kind, bogus)
				Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
				if o == client.Object(set) {
					Expect(o.GetOwnerReferences()).To(Equal(owner("stackgres.io/v1", "SGCluster", cluster, "second")), "the one that somebody replaced is still there")
				} else {
					Expect(o.GetOwnerReferences()).To(BeEmpty(), "%s %s", kind, bogus)
				}
			}
			Expect(found["StatefulSet"].By).To(ContainSubstring("isn't there with that UID, and didn't own it when chorister last looked"))
		}

		By("and not if only its UID is right")
		db.Status.Altered = nil
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		write(claim, owner("apps/v1", "StatefulSet", "other", "set-2"))
		login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: loginSecret(db), Namespace: db.Namespace}}
		write(login, owner("v1", "ConfigMap", "none", db.UID))
		Expect(look()).To(And(HaveKey("PersistentVolumeClaim"), HaveKey("Secret")))
	})

	It("is taken off the login of a consumer, which is in another namespace than its database", func() {
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("lent", "pay"), Name: "main"},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "lent", Domain: "pay", Engine: "postgres", Size: "small"}}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, db)).To(Succeed()) })
		db.Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{Application: "lent", Domain: "web", User: "lent.web", Access: "read", Since: metav1.Now().Rfc3339Copy()}}
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "lent-web"}}))).To(Succeed())
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lent-web", Name: compiler.LoginSecretName("web", db.Namespace, "main"),
			Annotations: map[string]string{loginOfAnnotation: db.Namespace + "/main"}}}
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, secret)).To(Succeed()) })
		Expect(takeOwnersOff(ctx, k8sClient, db)).To(Succeed())
		Expect(db.Status.Altered).To(BeEmpty())
		trap(k8sClient, secret)
		Expect(takeOwnersOff(ctx, k8sClient, db)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)).To(Succeed())
		Expect(secret.OwnerReferences).To(BeEmpty())
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "Secret"), HaveField("Name", secret.Name+" (in lent-web)"), HaveField("PutBack", true),
			HaveField("By", HavePrefix(`who calls itself "kubectl-edit"`)))))
	})

	It("is on record with who wrote it when Kubernetes was faster with a part of a database", func() {
		namespace, db := databaseAtWork()
		writes := 0
		cluster := sgClusterName(db)
		c := withStackGres(&writes, namespace, db)
		db.Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{Application: "lent", Domain: "web", User: "lent.web", Access: "read", Since: metav1.Now().Rfc3339Copy()}}
		db.Status.Owners = map[string][]string{ownersKey("StatefulSet", &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: cluster, UID: "set-1"}}): {"cluster-1"}}
		Expect(c.Status().Update(ctx, db)).To(Succeed())

		written := metav1.NewTime(time.Now().Add(-time.Minute))
		gone := func(kind, namespace, name, uid string, owners ...metav1.OwnerReference) {
			o := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{Kind: kind}, ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID(uid), OwnerReferences: owners}}
			for _, owner := range owners {
				o.ManagedFields = append(o.ManagedFields, metav1.ManagedFieldsEntry{Manager: "kubectl-edit", Operation: metav1.ManagedFieldsOperationUpdate, Time: &written,
					FieldsV1: &metav1.FieldsV1{Raw: fmt.Appendf(nil, `{"f:metadata":{"f:ownerReferences":{".":{},"k:{\"uid\":\"%s\"}":{}}}}`, owner.UID)}})
			}
			Expect(seesDeletions.Delete(event.DeleteEvent{Object: o})).To(BeTrue())
		}
		run := fmt.Sprint(time.Now().UnixNano())
		mine := metav1.OwnerReference{APIVersion: sgClusterGVK.GroupVersion().String(), Kind: "SGCluster", Name: cluster, UID: "cluster-1"}
		look := func() map[string]choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			Expect(takeOwnersOff(ctx, c, db)).To(Succeed())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			found := map[string]choristerv1alpha1.AlteredObject{}
			for _, one := range db.Status.Altered {
				found[one.Kind+"/"+one.Name] = one
			}
			return found
		}

		By("what goes with its own owner, or without one, or was of another database")
		gone("StatefulSet", db.Namespace, cluster, "set-1", mine)
		gone("SGCluster", db.Namespace, cluster, "cluster-0-"+run)
		gone("SGCluster", db.Namespace, "other", "other-"+run, foreignOwner)
		gone("Secret", db.Namespace, "of-somebody", "secret-"+run, foreignOwner)
		Expect(look()).To(BeEmpty())

		By("what goes for an owner that somebody wrote there")
		login := compiler.LoginSecretName("web", db.Namespace, db.Name)
		forged := mine
		forged.UID = "never-there"
		gone("SGCluster", db.Namespace, cluster, "cluster-1-"+run, foreignOwner)
		gone("StatefulSet", db.Namespace, cluster, "set-2-"+run, forged)
		gone("SGBackup", db.Namespace, cluster+"-2026-01-01", "backup-"+run, foreignOwner)
		gone("Secret", "lent-web", login, "login-"+run, foreignOwner)
		found := look()
		Expect(found).To(HaveLen(4))
		for _, name := range []string{"SGCluster/" + cluster, "StatefulSet/" + cluster, "SGBackup/" + cluster + "-2026-01-01", "Secret/" + login + " (in lent-web)"} {
			Expect(found).To(HaveKeyWithValue(name, And(HaveField("Fields", []string{ownersPath}),
				HaveField("By", And(HavePrefix(`who calls itself "kubectl-edit", at `), HaveSuffix(". Kubernetes has deleted it for that owner"))))), name)
			Expect(describeOne(found[name], "here")).NotTo(ContainSubstring("put right"), "nobody can put a backup right")
		}

		By("once, and it stays until somebody had the time to read it")
		version := db.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		Expect(look()).To(Equal(found))
		Expect(db.ResourceVersion).To(Equal(version))
		for i := range db.Status.Altered {
			db.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-uneditedInterval))
		}
		putAlteredOnRecord(c, db)
		Expect(look()).To(BeEmpty())

		By("a backup whose name says nothing of its database")
		gone("SGBackup", db.Namespace, "by-hand", "by-hand-"+run, foreignOwner)
		Expect(look()).To(HaveKey("SGBackup/by-hand"))
	})

	It("is on record when Kubernetes was faster with what chorister makes for a component", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "owners-again"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })
		declare := func() *corev1.ConfigMap {
			return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "owners-again", Namespace: "default", Labels: map[string]string{clusterLabelManagedBy: "chocluster"}}, Data: map[string]string{"a": "b"}}
		}
		first := newMaker(k8sClient, cluster)
		Expect(first.put(ctx, declare())).To(Succeed())
		cluster.Status.Written = first.records
		made := declare()
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, declare())).To(Succeed()) })
		trap(k8sClient, made)
		Expect(k8sClient.Delete(ctx, made)).To(Succeed())
		seesDeletions.Delete(event.DeleteEvent{Object: made})
		next := newMaker(k8sClient, cluster)
		Expect(next.put(ctx, declare())).To(Succeed())
		Expect(next.found).To(ConsistOf(And(HaveField("Kind", "ConfigMap"), HaveField("PutBack", true),
			HaveField("By", And(HavePrefix(`who calls itself "kubectl-edit", at `), HaveSuffix(". Kubernetes has deleted it for that owner. chorister made it again"))))))
	})

	It("isn't what the login of a database goes by when the database is deleted", func() {
		namespace, db := databaseAtWork()
		db.UID, db.Finalizers = "of-db", []string{dbFinalizerName, "example.com/later"}
		namespace.Labels[labelSandbox] = "al" // Without a last backup.
		writes := 0
		others := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: compiler.BackupSecretName(db)}}
		login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: loginSecret(db), OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(db, choristerv1alpha1.GroupVersion.WithKind("ChoDatabase"))}}}
		c := withStackGres(&writes, namespace, db, login, others)
		Expect(c.Delete(ctx, db)).To(Succeed())
		_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(login), login)).To(MatchError(ContainSubstring("not found")), "Kubernetes' garbage collector may not do it")
		Expect(c.Get(ctx, client.ObjectKeyFromObject(others), others)).To(Succeed(), "chorister didn't make this one")
	})

	It("accuses nobody of the owner that a volume had before chorister first looked at it", func() {
		namespace, db := databaseAtWork()
		writes := 0
		cluster := sgClusterName(db)
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + "-data-0", Namespace: db.Namespace, Labels: map[string]string{"stackgres.io/cluster-name": cluster},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "StatefulSet", Name: cluster, UID: "of-before"}}}}
		c := withStackGres(&writes, namespace, db, claim)
		_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		Expect(claim.OwnerReferences).To(BeEmpty())
		Expect(db.Status.Altered).To(HaveLen(1))
		Expect(db.Status.Altered[0].By).To(HavePrefix("nobody knows whom, and whether anybody did wrong"))
	})

	It("is on record with the owners that were there before, also if somebody replaced those", func() {
		namespace, db := databaseAtWork()
		writes := 0
		cluster := sgClusterName(db)
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace, UID: "the-set"}}
		claim := func(name string, owners ...metav1.OwnerReference) *corev1.PersistentVolumeClaim {
			return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + name, Namespace: db.Namespace, UID: types.UID("claim" + name),
				Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: owners}}
		}
		known := claim("-data-0", metav1.OwnerReference{APIVersion: "apps/v1", Kind: "StatefulSet", Name: cluster, UID: "the-set"})
		c := withStackGres(&writes, namespace, db, set, known)
		look := func() {
			GinkgoHelper()
			_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		}
		look()
		Expect(db.Status.Altered).To(BeEmpty())

		login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: loginSecret(db), Namespace: db.Namespace}}
		for _, o := range []client.Object{known, login} {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			o.SetOwnerReferences([]metav1.OwnerReference{foreignOwner})
			Expect(c.Update(ctx, o, client.FieldOwner("kubectl-patch"))).To(Succeed())
		}
		Expect(c.Create(ctx, claim("-data-1", foreignOwner))).To(Succeed())
		// Kubernetes was faster with this one.
		gone := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{Kind: "SGScript"}, ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: cluster + "-default",
			UID: "script-" + db.UID, OwnerReferences: []metav1.OwnerReference{foreignOwner}}}
		db.Status.Owners[ownersKey("SGScript", gone)] = []string{"the-cluster"}
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		Expect(seesDeletions.Delete(event.DeleteEvent{Object: gone})).To(BeTrue())
		look()

		was := map[string]string{}
		for _, one := range db.Status.Altered {
			Expect(one.Values).To(HaveLen(1), one.Name)
			Expect(one.Values[0].Is).To(And(ContainSubstring("trap-uid"), Not(ContainSubstring(cluster))), one.Name)
			was[one.Name] = one.Values[0].Was
		}
		Expect(was).To(And(HaveLen(4),
			HaveKeyWithValue(known.Name, And(ContainSubstring(`"kind":"StatefulSet"`), ContainSubstring(`"uid":"the-set"`))),
			HaveKeyWithValue(login.Name, ContainSubstring(`"kind":"ChoDatabase","name":"`+db.Name+`"`)),
			HaveKeyWithValue(gone.Name, And(ContainSubstring(`"kind":"SGCluster"`), ContainSubstring(`"uid":"the-cluster"`))),
			HaveKeyWithValue(cluster+"-data-1", BeEmpty())), "chorister hadn't looked at the last one before, so it doesn't know")
	})

	It("leaves the right one in its place, although somebody wrote the whole list anew", func() {
		namespace, db := databaseAtWork()
		writes := 0
		cluster := sgClusterName(db)
		owned := func(kind, name string, uid types.UID, controls *bool) metav1.OwnerReference {
			version := map[string]string{"StatefulSet": "apps/v1", "SGCluster": "stackgres.io/v1"}[kind]
			return metav1.OwnerReference{APIVersion: version, Kind: kind, Name: name, UID: uid, Controller: controls}
		}
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace, UID: "the-set"}}
		claim := func(name string, owner metav1.OwnerReference) *corev1.PersistentVolumeClaim {
			return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + name, Namespace: db.Namespace, UID: types.UID("claim" + name),
				Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: []metav1.OwnerReference{owner}}}
		}
		bySet, byOldSet := claim("-data-0", owned("StatefulSet", cluster, "the-set", ptr.To(true))), claim("-data-1", owned("StatefulSet", cluster, "the-set", nil))
		refuse := false
		c := interceptor.NewClient(withStackGres(&writes, namespace, db, set, bySet, byOldSet).(client.WithWatch), interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, options ...client.PatchOption) error {
				if refuse && patch.Type() == types.JSONPatchType {
					return errors.New("not now")
				}
				return c.Patch(ctx, o, patch, options...)
			},
		})
		look := func() {
			GinkgoHelper()
			_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			if !refuse {
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		}
		look()
		made := &unstructured.Unstructured{}
		made.SetGroupVersionKind(sgClusterGVK)
		Expect(c.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: cluster}, made)).To(Succeed())
		made.SetUID("the-cluster")
		Expect(c.Update(ctx, made)).To(Succeed())
		script := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{}}}
		script.SetGroupVersionKind(sgScriptGVK)
		script.SetNamespace(db.Namespace)
		script.SetName(cluster + "-default")
		script.SetUID("script-" + db.UID)
		script.SetOwnerReferences([]metav1.OwnerReference{owned("SGCluster", cluster, "the-cluster", ptr.To(true))})
		Expect(c.Create(ctx, script)).To(Succeed())
		look()
		Expect(db.Status.Altered).To(BeEmpty())

		By("taking the StatefulSet of one claim away, as if it was from the one before")
		key := ownersKey(kindClaim, byOldSet)
		Expect(db.Status.Owners).To(HaveKeyWithValue(key, []string{"the-set"}))
		db.Status.Owners[key] = []string{"the-old-set"}
		Expect(c.Status().Update(ctx, db)).To(Succeed())

		before := map[client.Object][]metav1.OwnerReference{bySet: bySet.OwnerReferences, script: script.GetOwnerReferences(), byOldSet: nil}
		for o := range before {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			o.SetOwnerReferences([]metav1.OwnerReference{foreignOwner})
			Expect(c.Update(ctx, o, client.FieldOwner("kubectl-patch"))).To(Succeed())
		}
		refuse = true
		look()
		refuse = false
		look()
		for o, owners := range before {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			Expect(o.GetOwnerReferences()).To(Equal(owners), o.GetName())
		}
		Expect(db.Status.Altered).To(HaveLen(3))
		for _, one := range db.Status.Altered {
			Expect(one.PutBack).To(BeTrue(), one.Name)
			Expect(describeOne(one, "")).To(And(ContainSubstring("That owner is off again, and those from before are back if chorister knew them and they are still there"), Not(ContainSubstring("put right"))))
		}
		owners := db.Status.Owners
		look()
		Expect(db.Status.Owners).To(Equal(owners))
	})
	It("isn't needed to do harm: a right one that somebody only takes off is put back too, and on record", func() {
		namespace, db := databaseAtWork()
		writes := 0
		cluster := sgClusterName(db)
		owned := func(version, kind string, uid types.UID) []metav1.OwnerReference {
			return []metav1.OwnerReference{{APIVersion: version, Kind: kind, Name: cluster, UID: uid, Controller: ptr.To(true)}}
		}
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: cluster, Namespace: db.Namespace, UID: "the-set"}}
		set.Spec.PersistentVolumeClaimRetentionPolicy = &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType}
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: cluster + "-data-0", Namespace: db.Namespace, UID: "claim-0",
			Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: owned("apps/v1", "StatefulSet", "the-set")}}
		c := withStackGres(&writes, namespace, db, set, claim)
		look := func() {
			GinkgoHelper()
			_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		}
		look()
		made := &unstructured.Unstructured{}
		made.SetGroupVersionKind(sgClusterGVK)
		get := func(o client.Object) {
			GinkgoHelper()
			Expect(c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
		}
		made.SetNamespace(db.Namespace)
		made.SetName(cluster)
		get(made)
		made.SetUID("the-cluster")
		Expect(c.Update(ctx, made)).To(Succeed())
		get(set)
		set.OwnerReferences = owned("stackgres.io/v1", "SGCluster", "the-cluster")
		Expect(c.Update(ctx, set)).To(Succeed())
		login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: loginSecret(db), Namespace: db.Namespace}}
		look()
		Expect(db.Status.Altered).To(BeEmpty())

		before := map[client.Object][]metav1.OwnerReference{}
		takeOff := func(objects ...client.Object) {
			GinkgoHelper()
			for _, o := range objects {
				get(o)
				before[o] = o.GetOwnerReferences()
				o.SetOwnerReferences(nil)
				Expect(c.Update(ctx, o, client.FieldOwner("kubectl-edit"))).To(Succeed())
			}
		}
		takeOff(set, claim, login)
		look()
		Expect(db.Status.Altered).To(HaveLen(3))
		found := map[string]choristerv1alpha1.AlteredObject{}
		for o, owners := range before {
			get(o)
			Expect(owners).To(HaveLen(1))
			Expect(o.GetOwnerReferences()).To(Equal(owners), o.GetName())
		}
		for _, one := range db.Status.Altered {
			found[one.Kind] = one
			Expect(one.Fields).To(Equal([]string{ownersPath}))
			Expect(one.PutBack).To(BeTrue())
			Expect(one.From).To(BeNil(), "nothing says when it was")
			Expect(one.Values).To(ConsistOf(And(HaveField("Is", "not there"), HaveField("Was", ContainSubstring(string(before[map[string]client.Object{
				kindStatefulSet: set, kindClaim: claim, kindSecret: login}[one.Kind]][0].UID))))))
			if one.Kind == kindSecret { // Whoever writes the login says that.
				Expect(one.By).To(Equal(nameless))
				continue
			}
			Expect(one.By).To(Equal(ownerTakenOff))
			Expect(describeOne(one, "")).To(And(ContainSubstring("chorister puts it back"), Not(ContainSubstring("is off again"))))
		}

		By("looking again changes nothing")
		first := db.DeepCopy().Status // This API server gives a new version also to what is the same.
		aPast()
		look()
		Expect(db.Status).To(Equal(first))

		By("something takes it off again and again: once a minute")
		takeOff(set)
		look()
		get(set)
		Expect(set.OwnerReferences).To(BeEmpty())
		Expect(db.Status.Altered).To(Equal(first.Altered))
		Expect(db.Status.Owners).To(HaveKeyWithValue(ownersKey(kindStatefulSet, set), []string{"the-cluster controller"}))
		earlier := func() {
			GinkgoHelper()
			for i := range db.Status.Altered {
				db.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			}
			sealRecord(db)
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			putAlteredOnRecord(c, db)
		}
		earlier()
		look()
		get(set)
		Expect(set.OwnerReferences).To(Equal(before[set]))
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", kindStatefulSet), HaveField("Since", found[kindStatefulSet].Since), HaveField("Values", found[kindStatefulSet].Values))))

		By("somebody writes a foreign one right after that, and both stay on record")
		get(set)
		set.OwnerReferences = []metav1.OwnerReference{foreignOwner}
		Expect(c.Update(ctx, set, client.FieldOwner("kubectl-patch"))).To(Succeed())
		look()
		get(set)
		Expect(set.OwnerReferences).To(Equal(before[set]))
		Expect(db.Status.Altered).To(HaveLen(1))
		Expect(db.Status.Altered[0].Values).To(HaveLen(2))
		Expect(db.Status.Altered[0].By).To(MatchRegexp("^" + ownerTakenOff + ".*; (who calls itself|" + nameless + ")"))
		Expect(describeOne(db.Status.Altered[0], "")).To(ContainSubstring("Foreign owners are off again"))
		earlier()
		look()
		Expect(db.Status.Altered).To(BeEmpty())

		By("Kubernetes takes the StatefulSet off its volume claims itself when they shall outlive it")
		get(set)
		set.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted = appsv1.RetainPersistentVolumeClaimRetentionPolicyType
		Expect(c.Update(ctx, set)).To(Succeed())
		takeOff(claim)
		look()
		get(claim)
		Expect(claim.OwnerReferences).To(BeEmpty())
		Expect(db.Status.Altered).To(BeEmpty())
		Expect(db.Status.Owners).To(HaveKeyWithValue(ownersKey(kindClaim, claim), []string{}))

		By("somebody deletes the SGCluster and wants to keep the rest: Kubernetes takes it off them first, and putting it back would delete them")
		get(made)
		made.SetFinalizers(append(made.GetFinalizers(), "orphan"))
		Expect(c.Update(ctx, made)).To(Succeed())
		Expect(c.Delete(ctx, made)).To(Succeed())
		takeOff(set)
		look()
		get(set)
		Expect(set.OwnerReferences).To(BeEmpty())
		Expect(db.Status.Altered).NotTo(ContainElement(HaveField("Kind", kindStatefulSet)))
	})

	It("isn't mixed up with a missing one by the real API server, where an empty list isn't there at all", func() {
		right := metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "right", UID: "right-uid"}
		there := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{GenerateName: "off-", Namespace: "default"}}
		Expect(k8sClient.Create(ctx, there)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, there))).To(Succeed()) })
		between := func() {}
		own := func(_ context.Context, o client.Object) ([]metav1.OwnerReference, error) {
			if len(o.GetOwnerReferences()) > 0 {
				return nil, nil
			}
			return []metav1.OwnerReference{right}, nil
		}
		guard := &ownerGuard{Client: k8sClient, own: own, missing: own, save: func(string, client.Object, []metav1.OwnerReference, []metav1.OwnerReference) error {
			between()
			return nil
		}}
		isRight := func(o metav1.OwnerReference) bool { return o.UID == right.UID }
		between = func() { // Somebody else writes one just then, and that one isn't lost unseen.
			other := there.DeepCopy()
			other.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "trap-uid"}}
			Expect(k8sClient.Update(ctx, other)).To(Succeed())
		}
		_, err := guard.check(ctx, there, isRight)
		Expect(err).To(HaveOccurred())
		between = func() {}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
		there.OwnerReferences = nil
		Expect(k8sClient.Update(ctx, there)).To(Succeed())
		changed, err := guard.check(ctx, there, isRight)
		Expect(err).NotTo(HaveOccurred())
		Expect(changed).To(BeTrue())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
		Expect(there.OwnerReferences).To(Equal([]metav1.OwnerReference{right}))
	})

	It("is in the log beside the one that chorister had written, if Kubernetes deleted the object for it", func() {
		right := metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "right", UID: "right"}
		declared := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "was-there", Name: "binding", OwnerReferences: []metav1.OwnerReference{right}}}
		gone := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{Kind: "RoleBinding"}, ObjectMeta: metav1.ObjectMeta{Namespace: "was-there", Name: "binding", UID: "gone",
			OwnerReferences: []metav1.OwnerReference{foreignOwner}}}
		Expect(seesDeletions.Delete(event.DeleteEvent{Object: gone})).To(BeTrue())
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
		e := putRightEvent(cluster, declared, nil, schema.GroupVersionKind{Kind: "RoleBinding"}, lookedAt{did: wasDeleted}, "chorister made it anew")
		Expect(e.Details["values.RoleBinding.binding"]).To(MatchRegexp(`trap.*"was":.*right`), "it had an owner before somebody replaced that")
	})
	It("is taken off the volume also while StackGres takes no change of the SGCluster", func() {
		namespace, db := databaseAtWork()
		writes := 0
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: db.Namespace, Labels: map[string]string{"stackgres.io/cluster-name": sgClusterName(db)}}}
		c := withStackGres(&writes, namespace, db, claim)
		locked := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if o.GetObjectKind().GroupVersionKind().Kind == sgClusterGVK.Kind {
				return errors.New("the cluster is locked")
			}
			return c.Patch(ctx, o, patch, opts...)
		}})
		_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(sgClusterGVK)
		cluster.SetName(sgClusterName(db))
		cluster.SetNamespace(db.Namespace)
		trap(c, cluster)
		trap(c, claim)
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(takeOwnersOff(ctx, locked, db)).To(MatchError(ContainSubstring("the cluster is locked")))
		Expect(c.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		Expect(claim.OwnerReferences).To(BeEmpty())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGCluster"), HaveField("PutBack", false)), And(HaveField("Kind", "PersistentVolumeClaim"), HaveField("PutBack", true))))
	})

	It("is still named when somebody changed something else of the same object", func() {
		namespace, db := databaseAtWork()
		writes := 0
		c := withStackGres(&writes, namespace, db)
		r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}
		for range 2 {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			if len(db.Status.Altered) > 0 {
				break
			}
			cluster := &unstructured.Unstructured{}
			cluster.SetGroupVersionKind(sgClusterGVK)
			cluster.SetName(sgClusterName(db))
			cluster.SetNamespace(db.Namespace)
			trap(c, cluster)
			Expect(unstructured.SetNestedField(cluster.Object, int64(7), "spec", "instances")).To(Succeed())
			Expect(c.Update(ctx, cluster)).To(Succeed())
		}
		Expect(db.Status.Altered).To(HaveLen(1))
		Expect(db.Status.Altered[0].Fields).To(Equal([]string{"metadata.ownerReferences", "spec.instances"}))
		Expect(db.Status.Altered[0].Values).To(HaveLen(2))
	})

	It("is taken off a queue in production, its volume and what chorister made for it", func() {
		name := homeOf("owners", "pay")
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "owned-jobs", Namespace: name},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: "owners", Domain: "pay", Type: "nats"}}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, queue))).To(Succeed()) })
		look := func() map[string]choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			_, err := (&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(queue)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), queue)).To(Succeed())
			found := map[string]choristerv1alpha1.AlteredObject{}
			for _, one := range queue.Status.Altered {
				found[one.Kind] = one
			}
			return found
		}
		Expect(look()).To(BeEmpty())
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "owned-jobs", Namespace: name}}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(set), set)).To(Succeed())
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data-owned-jobs-0", Namespace: name}, Spec: set.Spec.VolumeClaimTemplates[0].Spec}
		Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		Expect(look()).To(BeEmpty())

		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: queueSecret(queue), Namespace: name}}
		things := map[string]client.Object{"StatefulSet": set, "PersistentVolumeClaim": claim, "Secret": secret}
		check := func(found map[string]choristerv1alpha1.AlteredObject) {
			GinkgoHelper()
			for kind, o := range things {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
				if kind == "ChoQueue" || kind == kindClaim {
					Expect(o.GetOwnerReferences()).To(BeEmpty())
				} else {
					Expect(o.GetOwnerReferences()).To(ConsistOf(HaveField("Name", "owned-jobs")), kind)
				}
				one := found[kind]
				Expect(one.Fields).To(Equal([]string{"metadata.ownerReferences"}), kind)
				Expect(one.By).To(And(ContainSubstring("kubectl-edit"), Not(ContainSubstring("innocent"))), kind)
				Expect(one.From).NotTo(BeNil(), kind)
				Expect(one.PutBack).To(BeTrue(), kind)
				Expect(one.Values).To(ConsistOf(HaveField("Is", ContainSubstring(`"kind":"ConfigMap","name":"trap"`))), kind)
			}
			Expect(found).To(HaveLen(len(things)))
		}
		for _, o := range things {
			trap(k8sClient, o)
		}
		check(look())
		check(look()) // It stays in the status for a while.

		By("production, where the queue itself has no owner")
		const production = "owners-pay"
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: production, Labels: map[string]string{labelApplication: "owners"}}})).To(Succeed())
		queue = &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "owned-jobs", Namespace: production}, Spec: queue.Spec}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		trap(k8sClient, queue)
		things = map[string]client.Object{"ChoQueue": queue}
		check(look())
	})

	It("is also the queue or its StatefulSet on a volume claim that has to outlive both", func() {
		// What the StatefulSet controller of Kubernetes does is written here by the test: nothing of that runs beside this API server.
		namespace := homeOf("owners", "pay")
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "outlived", Namespace: namespace},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: "owners", Domain: "pay", Type: "nats"}}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, queue))).To(Succeed()) })
		look := func() []choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			_, err := (&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(queue)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), queue)).To(Succeed())
			return slices.DeleteFunc(slices.Clone(queue.Status.Altered), func(o choristerv1alpha1.AlteredObject) bool { return o.Kind != kindClaim })
		}
		Expect(look()).To(BeEmpty())
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "outlived", Namespace: namespace}}
		read := func(o client.Object) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
		}
		read(set)
		Expect(set.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted).To(Equal(appsv1.RetainPersistentVolumeClaimRetentionPolicyType))
		write := func(claim *corev1.PersistentVolumeClaim, by string, owner metav1.OwnerReference) {
			GinkgoHelper()
			read(claim)
			claim.OwnerReferences = []metav1.OwnerReference{owner}
			Expect(k8sClient.Update(ctx, claim, client.FieldOwner(by))).To(Succeed())
		}
		claims := make([]*corev1.PersistentVolumeClaim, 2)
		for i := range claims {
			claims[i] = &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("data-outlived-%d", i), Namespace: namespace}, Spec: set.Spec.VolumeClaimTemplates[0].Spec}
			Expect(k8sClient.Create(ctx, claims[i])).To(Succeed())
		}
		ofSet := metav1.OwnerReference{APIVersion: "apps/v1", Kind: kindStatefulSet, Name: set.Name, UID: set.UID, Controller: ptr.To(true)}
		write(claims[0], "kube-controller-manager", ofSet)
		write(claims[1], "kubectl-edit", metav1.OwnerReference{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoQueue", Name: queue.Name, UID: queue.UID})
		found := look()
		Expect(found).To(HaveLen(2))
		for i, claim := range claims {
			read(claim)
			Expect(claim.OwnerReferences).To(BeEmpty())
			Expect(found[i]).To(And(HaveField("Name", claim.Name), HaveField("Fields", []string{ownersPath}), HaveField("PutBack", true), HaveField("From", Not(BeNil()))))
		}
		Expect(found[0].By).To(And(HavePrefix(`who calls itself "kube-controller-manager"`), ContainSubstring("persistentVolumeClaimRetentionPolicy")))
		Expect(found[1].By).To(And(HavePrefix(`who calls itself "kubectl-edit"`), Not(ContainSubstring("persistentVolumeClaimRetentionPolicy"))))
		version := queue.ResourceVersion
		aPast()
		Expect(look()).To(Equal(found))
		Expect(queue.ResourceVersion).To(Equal(version))

		By("while the StatefulSet itself says that they shall go with it, Kubernetes would write it again and again")
		read(set)
		set.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
		Expect(k8sClient.Update(ctx, set, client.FieldOwner("kubectl-edit"))).To(Succeed())
		write(claims[0], "kube-controller-manager", ofSet)
		look()
		read(claims[0])
		Expect(claims[0].OwnerReferences).To(HaveLen(1))
		Expect(queue.Status.Altered).To(ContainElement(And(HaveField("Kind", kindStatefulSet), HaveField("By", ContainSubstring("kubectl-edit")))))
		read(set)
		Expect(set.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted).To(Equal(appsv1.RetainPersistentVolumeClaimRetentionPolicyType), "chorister puts that right in the same look")
		look()
		read(claims[0])
		Expect(claims[0].OwnerReferences).To(BeEmpty())

		By("in the archive too, where nothing else of it is put right")
		inArchive := func(state string) {
			GinkgoHelper()
			queue.Status.Lifecycle, queue.Status.DeletableAfter, queue.Status.Altered = state, &metav1.Time{Time: time.Now().Add(time.Hour)}, nil
			Expect(k8sClient.Status().Update(ctx, queue)).To(Succeed())
			read(set)
			set.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
			set.Spec.Template.Spec.Containers[0].Image = "example.com/nats:other"
			Expect(k8sClient.Update(ctx, set, client.FieldOwner("kubectl-edit"))).To(Succeed())
			set.Labels["seen"] = state
			Expect(k8sClient.Update(ctx, set, client.FieldOwner("innocent"))).To(Succeed())
			write(claims[0], "kube-controller-manager", ofSet)
		}
		sensitive := func(level string) {
			GinkgoHelper()
			app := &choristerv1alpha1.ChoApplication{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "homes", Name: "owners"}, app)).To(Succeed())
			app.Spec.Domains[0].Sensitivity = level
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
		}
		sensitive("confidential") // Its disk may not be used any more, so chorister changes nothing of it.
		inArchive(lifecycleActive)
		look()
		look()
		Expect(meta.FindStatusCondition(queue.Status.Conditions, conditionDiskEncrypted).Message).To(ContainSubstring("What runs was left alone"))
		read(set)
		Expect(set.Spec.PersistentVolumeClaimRetentionPolicy).To(Equal(keptClaims()))
		read(claims[0])
		Expect(claims[0].OwnerReferences).To(BeEmpty())
		sensitive("")
		for _, state := range []string{lifecycleArchived, lifecycleDeletable} {
			inArchive(state)
			look() // In the next one the StatefulSet doesn't delete them any more. Its change wakes chorister.
			look()
			read(set)
			Expect(set.Spec.PersistentVolumeClaimRetentionPolicy).To(Equal(keptClaims()), state)
			Expect(set.Spec.Template.Spec.Containers[0].Image).To(Equal("example.com/nats:other"), state)
			read(claims[0])
			Expect(claims[0].OwnerReferences).To(BeEmpty(), state)
			ofStatefulSet := And(HaveField("Kind", kindStatefulSet), HaveField("Name", "outlived"),
				HaveField("Fields", []string{"spec.template.spec.containers[nats].image", "spec.persistentVolumeClaimRetentionPolicy.whenDeleted"}),
				HaveField("By", And(HavePrefix(`who calls itself "kubectl-edit", at `), Not(ContainSubstring("innocent")))), HaveField("PutBack", false), HaveField("From", Not(BeNil())),
				HaveField("Values", ConsistOf(HaveField("Is", `"example.com/nats:other"`), And(HaveField("Was", `"Retain"`), HaveField("Is", `"Delete"`)))))
			Expect(queue.Status.Altered).To(ConsistOf(ofStatefulSet, HaveField("Kind", kindClaim)), state)
			version, was := queue.ResourceVersion, set.ResourceVersion
			nextSecond()
			look()
			Expect(queue.ResourceVersion).To(Equal(version), state)

			By("something writes it again at once")
			set.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
			Expect(k8sClient.Update(ctx, set, client.FieldOwner("kubectl-edit"))).To(Succeed())
			Expect(set.ResourceVersion).NotTo(Equal(was))
			version, was = queue.ResourceVersion, set.ResourceVersion
			look()
			Expect(queue.ResourceVersion).NotTo(Equal(version), "it is on record")
			version = queue.ResourceVersion
			nextSecond()
			look()
			Expect(queue.ResourceVersion).To(Equal(version), state)
			read(set)
			Expect(set.ResourceVersion).To(Equal(was), "chorister waits a minute")
			Expect(queue.Status.Altered).To(ContainElement(And(HaveField("Kind", kindStatefulSet), HaveField("PutBack", false))))
			for i := range queue.Status.Altered {
				queue.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-uneditedInterval))
			}
			Expect(k8sClient.Status().Update(ctx, queue)).To(Succeed())
			look()
			read(set)
			Expect(set.Spec.PersistentVolumeClaimRetentionPolicy).To(Equal(keptClaims()), state)
			Expect(queue.Status.Altered).To(ConsistOf(ofStatefulSet), state)
		}
	})

	It("is taken off the volume of a storage also while chorister changes nothing there, and the right one comes back", func() {
		namespace := homeOf("trapped-files", "pay")
		size := resource.MustParse("1Gi")
		storage := &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: namespace},
			Spec: choristerv1alpha1.ChoStorageSpec{Application: "trapped-files", Domain: "pay", Variant: "block", Size: &size, StorageClass: "plain"}}
		Expect(k8sClient.Create(ctx, storage)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, storage))).To(Succeed()) })
		look := func() []choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			_, err := (&ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(storage)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(storage), storage)).To(Succeed())
			return storage.Status.Altered
		}
		Expect(look()).To(BeEmpty())
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: namespace}}
		owners := func(by string, are ...metav1.OwnerReference) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			claim.OwnerReferences = are
			Expect(k8sClient.Update(ctx, claim, client.FieldOwner(by))).To(Succeed())
		}
		isOwned := func() {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			Expect(claim.OwnerReferences).To(ConsistOf(And(HaveField("UID", storage.UID), HaveField("Kind", "ChoStorage"), HaveField("Controller", HaveValue(BeTrue())))))
		}
		later := func() { // when what was found is no longer shown
			GinkgoHelper()
			for i := range storage.Status.Altered {
				storage.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			}
			Expect(k8sClient.Status().Update(ctx, storage)).To(Succeed())
			Expect(look()).To(BeEmpty())
		}
		same := func() {
			GinkgoHelper()
			version := storage.ResourceVersion
			aPast()
			look()
			Expect(storage.ResourceVersion).To(Equal(version))
		}
		isOwned()
		try := func() {
			GinkgoHelper()
			owners("kubectl-edit", foreignOwner)
			Expect(look()).To(ConsistOf(And(HaveField("Kind", kindClaim), HaveField("By", HavePrefix(`who calls itself "kubectl-edit"`)), HaveField("PutBack", true),
				HaveField("Values", ConsistOf(And(HaveField("Was", ContainSubstring(string(storage.UID))), HaveField("Is", ContainSubstring("trap-uid"))))))))
			isOwned()
			freed, foreign := deleted.freedLate(string(claim.UID), time.Now(), only(k8sClient.Scheme(), storage))
			Expect(foreign).To(ConsistOf(HaveField("Name", "trap")), "for the event about a volume that Kubernetes was deleting already")
			Expect(ownerWriter(freed.meta, foreign).Manager).To(Equal("kubectl-edit"))
			same()
			later()

			owners("kubectl-edit")
			found := look()
			Expect(found).To(ConsistOf(And(HaveField("Kind", kindClaim), HaveField("PutBack", true), HaveField("From", BeNil()),
				HaveField("Values", ConsistOf(And(HaveField("Was", ContainSubstring(string(storage.UID))), HaveField("Is", "not there")))))))
			Expect(found[0].By).NotTo(Or(ContainSubstring("StackGres"), ContainSubstring("kubectl")))
			Expect(found[0].By).To(HavePrefix(tookOwnerOff), "and no webhook: what chorister had written was right")
			isOwned()
			same()
			later()
		}
		By("where chorister may write")
		try()

		By("where it may not: volumes have to be encrypted now, and nobody says that this one is")
		app := &choristerv1alpha1.ChoApplication{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "homes", Name: "trapped-files"}, app)).To(Succeed())
		app.Spec.Domains[0].Sensitivity = "confidential"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		look()
		Expect(meta.FindStatusCondition(storage.Status.Conditions, conditionDiskEncrypted).Message).To(ContainSubstring("What runs was left alone"))
		try()

		By("in the archive")
		storage.Status.Lifecycle, storage.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now().Add(time.Hour)}
		Expect(k8sClient.Status().Update(ctx, storage)).To(Succeed())
		try()

		By("a claim that chorister has no record of is left as it is: it can be from a storage that had this name before")
		storage.Status.Written = nil
		Expect(k8sClient.Status().Update(ctx, storage)).To(Succeed())
		owners("kubectl-edit")
		Expect(look()).To(BeEmpty())
		before := metav1.OwnerReference{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoStorage", Name: "files", UID: "the-one-before"}
		owners("manager", before)
		Expect(look()).To(BeEmpty())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		Expect(claim.OwnerReferences).To(ConsistOf(before))
	})

	It("is taken off a namespace, which would go with all that is in it", func() {
		declared := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "owners-trapped", Labels: map[string]string{labelApplication: "owners"}}}
		there := declared.DeepCopy()
		there.OwnerReferences = []metav1.OwnerReference{{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "trap", UID: "trap-uid"}}
		Expect(k8sClient.Create(ctx, there)).To(Succeed())
		look, err := lookAtObject(declared, there, objectRecord{state: "another"}, true, "")
		Expect(err).NotTo(HaveOccurred())
		Expect(look.did).To(Equal("was changed"))
		Expect(look.write).To(BeTrue())
		Expect(valuesText(look.fields)).To(And(ContainSubstring("metadata.ownerReferences"), ContainSubstring("trap")))
		_, err = writeObject(ctx, k8sClient, declared, there)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
		Expect(there.OwnerReferences).To(BeEmpty())
	})

	It("is taken off the volume of Loki, and wakes chorister there", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "owners"}}
		labels := map[string]string{clusterLabelManagedBy: "chocluster"}
		declare := func() *corev1.PersistentVolumeClaim {
			return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: dataClaim("loki"), Namespace: "default", Labels: labels},
				Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
		}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })
		first := newMaker(k8sClient, cluster)
		Expect(first.put(ctx, declare())).To(Succeed())
		Expect(first.found).To(BeEmpty())
		cluster.Status.Written = first.records
		before, claim := declare(), declare()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(before), before)).To(Succeed())
		trap(k8sClient, claim)
		after := before.DeepCopy()
		after.OwnerReferences = claim.OwnerReferences
		Expect(stackChanges.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: after})).To(BeTrue())
		set := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "loki", Labels: labels}}
		owned := set.DeepCopy()
		owned.OwnerReferences = claim.OwnerReferences
		Expect(stackChanges.Update(event.UpdateEvent{ObjectOld: set, ObjectNew: owned})).To(BeTrue())

		next := newMaker(k8sClient, cluster)
		Expect(next.put(ctx, declare())).To(Succeed())
		Expect(next.found).To(ConsistOf(And(HaveField("Kind", "PersistentVolumeClaim"), HaveField("Fields", []string{"metadata.ownerReferences"}),
			HaveField("By", ContainSubstring("kubectl-edit")), HaveField("PutBack", true))))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		Expect(claim.OwnerReferences).To(BeEmpty())
	})

	It("is taken off the end of the audit log and the key of the seals, which nothing goes on without", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "owners-home"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })
		cluster.Status.Audited = &choristerv1alpha1.AuditedState{}
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		_ = k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: Namespace()}}) // Another test may have made it.
		head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: audit.HeadName}, Data: map[string]string{"head": "x"}}
		key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: vouch.SecretName}, Data: map[string][]byte{"key": []byte("made-up-for-this-test, 32 bytes long")}, Immutable: ptr.To(true)}
		r := &ChoClusterReconciler{Client: k8sClient}
		for _, o := range []client.Object{head, key} {
			_ = k8sClient.Delete(ctx, o.DeepCopyObject().(client.Object))
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, o)).To(Succeed()) })
		}
		Expect(r.freeOwnParts(ctx, cluster)).To(Succeed())
		Expect(cluster.Status.Audited.Pending).To(BeEmpty(), "nobody did anything")

		for i, o := range []client.Object{head, key} {
			before := o.DeepCopyObject().(client.Object)
			trap(k8sClient, o)
			Expect(ownPartsTrapped.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: o})).To(BeTrue())
			elsewhere := o.DeepCopyObject().(client.Object)
			elsewhere.SetNamespace("shop")
			Expect(ownPartsTrapped.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: elsewhere})).To(BeFalse())
			Expect(r.freeOwnParts(ctx, cluster)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			Expect(o.GetOwnerReferences()).To(BeEmpty())
			Expect(o.GetLabels()).To(HaveKey("seen"))

			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			Expect(cluster.Status.Audited.Pending).To(HaveLen(i + 1))
			e := eventIn(cluster.Status.Audited.Pending[i])
			what := []string{"ConfigMap", "Secret"}[i]
			Expect(e.Action).To(Equal("MadeByChoristerChanged"))
			Expect(e.Details["changed"]).To(HavePrefix(what + " " + Namespace() + "/" + o.GetName() + " was changed"))
			Expect(e.Details["altered."+what+"."+o.GetName()]).To(Equal("metadata.ownerReferences"))
			Expect(e.Details["values."+what+"."+o.GetName()]).To(ContainSubstring(`\"name\":\"trap\"`))
			Expect(e.Details["client"]).To(HavePrefix("kubectl-edit at "), "not who wrote a label later")
			Expect(cluster.Status.Audited.Pending[i]).NotTo(ContainSubstring("made-up"))
		}
		Expect(r.freeOwnParts(ctx, cluster)).To(Succeed())
		Expect(cluster.Status.Audited.Pending).To(HaveLen(2), "one event for each")
	})

	It("is on record with who wrote it when Kubernetes was faster with the key of the seals and the end of the log, and the same key is put back", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "owners-gone"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })
		cluster.Status.Audited = &choristerv1alpha1.AuditedState{}
		_ = k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: Namespace()}}) // Another test may have made it.
		head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: audit.HeadName}, Data: map[string]string{"head": "x"}}
		key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: vouch.SecretName}}
		drop := func() {
			for _, o := range []client.Object{head, key} {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, o.DeepCopyObject().(client.Object)))).To(Succeed())
			}
		}
		drop()
		DeferCleanup(drop)
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		Expect(k8sClient.Create(ctx, head.DeepCopy())).To(Succeed())
		_, err := vouch.PutBack(ctx, k8sClient, Namespace())
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(key), key)).To(Succeed())
		seal := vouch.Seal(vouch.Parts{{"x"}})
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())

		By("a watch as the controllers have it")
		watched, err := cache.New(cfg, cache.Options{DefaultNamespaces: map[string]cache.Config{Namespace(): {}}})
		Expect(err).NotTo(HaveOccurred())
		running, stop := context.WithCancel(ctx)
		defer stop()
		for _, o := range []client.Object{head, key} {
			informer, err := watched.GetInformer(ctx, o, cache.BlockUntilSynced(false))
			Expect(err).NotTo(HaveOccurred())
			_, err = informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{DeleteFunc: func(o any) {
				seesDeletions.Delete(event.DeleteEvent{Object: o.(client.Object)})
			}})
			Expect(err).NotTo(HaveOccurred())
			Expect(ownPartsTrapped.Delete(event.DeleteEvent{Object: o})).To(BeTrue())
		}
		go func() { _ = watched.Start(running) }()
		Expect(watched.WaitForCacheSync(ctx)).To(BeTrue())

		r := &ChoClusterReconciler{Client: k8sClient}
		pending := func() (events []audit.Event) {
			GinkgoHelper()
			Expect(r.freeOwnParts(ctx, cluster)).To(Succeed())
			Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			for _, line := range cluster.Status.Audited.Pending {
				events = append(events, eventIn(line))
			}
			return events
		}
		Expect(pending()).To(BeEmpty(), "nobody did anything")
		Expect(meta.FindStatusCondition(cluster.Status.Conditions, "SealKeyKept")).To(BeNil())

		for i, o := range []client.Object{head, key} {
			trap(k8sClient, o)
			Expect(k8sClient.Delete(ctx, o)).To(Succeed()) // as the garbage collector does
			events := pending()
			Expect(events).To(HaveLen(i + 1))
			e, what := events[i], []string{"ConfigMap", "Secret"}[i]
			Expect(e.Action).To(Equal("MadeByChoristerChanged"))
			Expect(e.Details["changed"]).To(HavePrefix(what + " " + Namespace() + "/" + o.GetName() + " was deleted. It had an owner that somebody wrote there"))
			Expect(e.Details["values."+what+"."+o.GetName()]).To(ContainSubstring(`\"name\":\"trap\"`))
			Expect(e.Details["client"]).To(HavePrefix("kubectl-edit at "), "not who wrote a label later")
		}
		back := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(key), back)).To(Succeed())
		Expect(back.UID).NotTo(Equal(key.UID))
		Expect(vouch.IsKey(back)).To(BeTrue())
		Expect(vouch.Load(ctx, k8sClient, Namespace())).To(Succeed()) // as at a start
		Expect(vouch.Good(seal, vouch.Parts{{"x"}})).To(BeTrue(), "what was approved would count as forged")
		Expect(meta.IsStatusConditionTrue(cluster.Status.Conditions, "SealKeyKept")).To(BeTrue())

		time.Sleep(1100 * time.Millisecond)
		Expect(pending()).To(HaveLen(2), "one event for each")
		Expect(meta.IsStatusConditionTrue(cluster.Status.Conditions, "SealKeyKept")).To(BeTrue())
		version := cluster.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		Expect(pending()).To(HaveLen(2))
		Expect(cluster.ResourceVersion).To(Equal(version))

		By("somebody who deletes it by themselves")
		Expect(k8sClient.Delete(ctx, back)).To(Succeed())
		events := pending()
		Expect(events).To(HaveLen(3))
		Expect(events[2].Details["changed"]).To(ContainSubstring("It had no owner that Kubernetes would have deleted it for"))
		Expect(events[2].Details).NotTo(HaveKey("client"))

		By("while it can't be put back")
		Expect(k8sClient.Delete(ctx, back)).To(Succeed())
		Expect((&ChoClusterReconciler{Client: withoutCreate{k8sClient}}).freeOwnParts(ctx, cluster)).To(MatchError(ContainSubstring("no room")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		Expect(cluster.Status.Audited.Pending).To(HaveLen(4), "the event comes first")
		Expect(meta.FindStatusCondition(cluster.Status.Conditions, "SealKeyKept")).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "Deleted")))
		Expect(pending()).To(HaveLen(4))
		Expect(meta.IsStatusConditionTrue(cluster.Status.Conditions, "SealKeyKept")).To(BeTrue())

		By("another key in its place")
		Expect(pending()).To(HaveLen(4))
		Expect(k8sClient.Delete(ctx, back)).To(Succeed())
		other := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: vouch.SecretName}, Data: map[string][]byte{"key": []byte("another one, made up for this test")}}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		events = pending()
		Expect(events).To(HaveLen(5))
		Expect(events[4].Details["changed"]).To(ContainSubstring("Another key is there"))
		Expect(meta.FindStatusCondition(cluster.Status.Conditions, "SealKeyKept")).To(HaveField("Reason", "AnotherKey"))
		vouch.Use(other.Data["key"]) // It starts again.
		sealRecord(cluster)
		Expect(r.freeOwnParts(ctx, cluster)).To(Succeed())
		Expect(meta.FindStatusCondition(cluster.Status.Conditions, "SealKeyKept")).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "AnotherKey")), "or it would say that this is the same key")
	})

	It("is taken off what people declare beside components, and the log says who wrote it", func() {
		log := &switchLogger{}
		name := fmt.Sprintf("trapped%d", time.Now().UnixNano())
		meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "default"} }
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: meta(name), Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"olga@example.com"},
			Policy:  choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}}}}
		membership := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta(name + "-al"), Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: name, Domain: "web", Identity: "al@example.com", Role: "developer"}}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: meta(name + "-box"), Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "web", Name: "al", Owner: "al@example.com"}}
		promotion := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta(name + "-up"), Spec: choristerv1alpha1.ChoPromotionRequestSpec{
			Application: name, Domain: "web", Sandbox: "al", RequestedBy: "al@example.com"}}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: name + "-web"}, Spec: choristerv1alpha1.ChoNetworkSpec{Application: name, Domain: "web"}}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: name}}
		report := &choristerv1alpha1.ChoVulnerabilityReport{ObjectMeta: meta(name + "-scan"), Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{
			Application: name, Domain: "web", Trigger: "Promotion", TargetRef: name + "-up"}}
		of := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		all := []struct {
			object client.Object
			by     reconcile.Reconciler
		}{
			{app, of},
			{membership, &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}},
			{sandbox, &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}},
			{promotion, &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}},
			{network, &ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}},
			{cluster, &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}},
			{report, &ChoVulnerabilityReportReconciler{Client: k8sClient, AuditLogger: log}},
		}
		look := func(o client.Object, by reconcile.Reconciler) {
			GinkgoHelper()
			_, err := by.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(o)})
			Expect(err).NotTo(HaveOccurred(), "%T", o)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
		}
		found := func() (all []audit.Event) {
			for _, e := range log.GetEvents() {
				if e.Action == "ForeignOwnerFound" || e.Action == actionPutRight {
					all = append(all, e)
				}
			}
			log.Events = nil
			return all
		}
		for _, one := range all {
			Expect(k8sClient.Create(ctx, one.object)).To(Succeed())
			DeferCleanup(func() {
				one.object.SetFinalizers(nil)
				_ = k8sClient.Update(ctx, one.object)
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, one.object))).To(Succeed())
			})
			look(one.object, one.by)
			look(one.object, one.by)
			if one.object != report { // It has no record.
				Expect(*auditSubjectOf(one.object).audited).NotTo(BeNil(), "%T", one.object)
			}
			Expect(found()).To(BeEmpty(), "%T", one.object)

			trap(k8sClient, one.object)
			look(one.object, one.by)
			Expect(one.object.GetOwnerReferences()).To(BeEmpty(), "%T", one.object)
			events := found()
			Expect(events).To(HaveLen(1), "%T", one.object)
			kind, domain := auditSubjectOf(one.object).kind, auditSubjectOf(one.object).domain
			Expect(events[0].Action).To(Equal("ForeignOwnerFound"))
			Expect(events[0].Actor).To(Equal(auditActorUnknown))
			Expect(events[0].Domain).To(Equal(domain))
			Expect(events[0].Details["changed"]).To(HavePrefix(kind + " " + strings.TrimPrefix(one.object.GetNamespace()+"/", "/") + one.object.GetName() + " was changed. "))
			Expect(events[0].Details["client"]).To(HavePrefix("kubectl-edit at "))
			Expect(events[0].Details["values."+kind+"."+one.object.GetName()]).To(ContainSubstring("trap-uid"))
			look(one.object, one.by)
			Expect(found()).To(BeEmpty(), "%T: once is enough", one.object)
		}

		By("a request to open something, which the application owns")
		ask := func(name string, owner types.UID) *choristerv1alpha1.ChoOpeningRequest {
			req := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: meta(name), Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: app.Name, Checksum: "x",
				Opens: []choristerv1alpha1.Opening{{Text: "x"}}, Wanted: "{}"}}
			req.OwnerReferences = []metav1.OwnerReference{{APIVersion: choristerv1alpha1.GroupVersion.String(), Kind: "ChoApplication", Name: app.Name, UID: owner}}
			Expect(k8sClient.Create(ctx, req, client.FieldOwner("kubectl-create"))).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, req)).To(Succeed()) })
			return req
		}
		right, forged := ask(name+"-right", app.UID), ask(name+"-forged", "of-nobody")
		trap(k8sClient, right)
		look(app, of)
		for _, req := range []*choristerv1alpha1.ChoOpeningRequest{right, forged} {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(req), req)).To(Succeed())
		}
		Expect(right.OwnerReferences).To(ConsistOf(HaveField("UID", app.UID)))
		Expect(forged.OwnerReferences).To(BeEmpty(), "the right name alone is not enough")
		events := found()
		Expect(events).To(ConsistOf(HaveField("Details", HaveKeyWithValue("client", HavePrefix("kubectl-edit at "))),
			HaveField("Details", HaveKeyWithValue("client", HavePrefix("kubectl-create at ")))))
		for _, e := range events {
			Expect(fmt.Sprint(e.Details)).NotTo(ContainSubstring("not there"), "somebody can have written that list anew, and chorister doesn't know what was in it")
		}
	})
})
