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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// losesAnswer is an API server that does what it is asked, or doesn't, while the connection breaks.
type losesAnswer struct {
	client.Client
	does bool
}

// nonePromoted takes back what everythingPromoted says.
type nonePromoted struct{ client.Client }

func (c nonePromoted) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := c.Client.List(ctx, list, opts...)
	if requests, ok := list.(*choristerv1alpha1.ChoPromotionRequestList); ok {
		requests.Items = nil // See everythingPromoted.
	}
	return err
}

// refusesBackups answers each request for an SGBackup with an error that has its name.
type refusesBackups struct{ client.Client }

func (c refusesBackups) Create(ctx context.Context, o client.Object, opts ...client.CreateOption) error {
	if u, ok := o.(*unstructured.Unstructured); ok && u.GetKind() == sgBackupGVK.Kind {
		return apierrors.NewForbidden(schema.GroupResource{Group: "stackgres.io", Resource: "sgbackups"}, u.GetName(), errors.New("exceeded quota"))
	}
	return c.Client.Create(ctx, o, opts...)
}

// refusesUpdate answers each Update of an SGCluster with an error, and does nothing.
type refusesUpdate struct {
	client.Client
	err error
}

func (c refusesUpdate) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if obj.GetObjectKind().GroupVersionKind() == sgClusterGVK {
		return c.err
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c losesAnswer) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if c.does {
		if err := c.Client.Update(ctx, obj, opts...); err != nil {
			return err
		}
	}
	return errors.New("connection reset by peer")
}

// saves counts how often the status of a ChoDatabase is saved and says something else than before. Each of these wakes chorister.
type saves struct {
	client.Client
	last  choristerv1alpha1.ChoDatabaseStatus
	times int
}

func (c *saves) Status() client.SubResourceWriter { return savesStatus{c.Client.Status(), c} }

type savesStatus struct {
	client.SubResourceWriter
	to *saves
}

func (w savesStatus) Update(ctx context.Context, o client.Object, opts ...client.SubResourceUpdateOption) error {
	if db, is := o.(*choristerv1alpha1.ChoDatabase); is && !equality.Semantic.DeepEqual(w.to.last, db.Status) {
		w.to.last, w.to.times = *db.Status.DeepCopy(), w.to.times+1
	}
	return w.SubResourceWriter.Update(ctx, o, opts...)
}

// deletes answers the deletion of an SGObjectStorage with an error, after it did what then says.
type deletes struct {
	client.Client
	then func(client.Object)
	err  error
}

func (c deletes) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if obj.GetObjectKind().GroupVersionKind() == sgObjectStorageGVK {
		c.then(obj)
		return c.err
	}
	return c.Client.Delete(ctx, obj, opts...)
}

// noBackups can't list the SGBackups.
type noBackups struct{ client.Client }

func (c noBackups) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if kind := list.GetObjectKind().GroupVersionKind().Kind; strings.HasPrefix(kind, sgBackupGVK.Kind) {
		return errors.New("conversion webhook for stackgres.io/v1, Kind=SGBackup failed")
	}
	return c.Client.List(ctx, list, opts...)
}

// nobodyListens is the endpoint of a bucket that doesn't answer.
const nobodyListens = "http://127.0.0.1:1"

// StackGres is a fake client here: it takes objects of its kinds and changes nothing in them.
var _ = Describe("What chorister itself writes for a database of which it changes nothing else", func() {
	var db *choristerv1alpha1.ChoDatabase
	var c client.Client
	var cluster *choristerv1alpha1.ChoCluster
	var r *ChoDatabaseReconciler
	look := func() *metav1.Condition {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		return meta.FindStatusCondition(db.Status.Conditions, conditionAsWritten)
	}
	read := func(kind schema.GroupVersionKind) (*unstructured.Unstructured, error) {
		object := ofStackGres(db, kind, nil)
		return object, c.Get(ctx, client.ObjectKeyFromObject(object), object)
	}
	edit := func(who string, kind schema.GroupVersionKind, change func(spec map[string]any)) {
		GinkgoHelper()
		object, err := read(kind)
		Expect(err).NotTo(HaveOccurred())
		change(object.Object["spec"].(map[string]any))
		Expect(c.Update(ctx, object, client.FieldOwner(who))).To(Succeed())
	}
	gives := func(c client.Client, timeout int64) error {
		return (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).writeSettings(ctx, db, ofStackGres(db, sgClusterGVK, map[string]any{"configurations": map[string]any{
			"backups": []any{map[string]any{"timeout": timeout}}}}), keepBackupSettings)
	}
	noBucket := func() {
		GinkgoHelper()
		Expect(c.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		cluster.Spec.DatabaseBackups = nil
		Expect(c.Update(ctx, cluster)).To(Succeed())
	}
	BeforeEach(func() {
		var ns *corev1.Namespace
		ns, db = databaseAtWork()
		db.CreationTimestamp, db.UID = metav1.Now(), "db-uid"
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}, Spec: choristerv1alpha1.ChoClusterSpec{
			DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: "https://s3.example.com", CredentialsSecret: "bucket"}}}
		writes := 0
		c = withStackGres(&writes, ns, db, cluster, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: "bucket"},
			Data: map[string][]byte{"accessKeyId": []byte("id"), "secretAccessKey": []byte("made-up")}})
		app := &choristerv1alpha1.ChoApplication{}
		Expect(c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "bank"}, app)).To(Succeed())
		app.Status.DomainNamespaces = map[string]string{"pay": "bank-pay"}
		Expect(c.Update(ctx, app)).To(Succeed())
		r = &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}
		for range 4 {
			look()
		}
		db.Status.Altered = nil // The fake one gave the SGCluster settings of its own at first, and that is right again.
		db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now()}, &metav1.Time{Time: time.Now().Add(1000 * time.Hour)}
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		Expect(look()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", reasonAsLeft)), "%v", db.Status.Altered)
	})

	It("accuses nobody when the ChoCluster names no bucket any more", func() {
		noBucket()
		for range 2 {
			Expect(look()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", reasonAsLeft)))
			Expect(db.Status.Altered).To(BeEmpty())
			aPast()
		}
		_, err := read(sgObjectStorageGVK)
		Expect(client.IgnoreNotFound(err)).To(Succeed())
		Expect(err).To(HaveOccurred())
		sg, err := read(sgClusterGVK)
		Expect(err).NotTo(HaveOccurred())
		_, has, _ := unstructured.NestedSlice(sg.Object, "spec", "configurations", "backups")
		Expect(has).To(BeFalse())
	})

	It("says who told StackGres to leave a database alone, and which labels are gone, but accuses nobody for what an earlier version didn't keep", func() {
		touch := func(who string, kind schema.GroupVersionKind, change func(*unstructured.Unstructured)) {
			GinkgoHelper()
			object, err := read(kind)
			Expect(err).NotTo(HaveOccurred())
			change(object)
			Expect(c.Update(ctx, object, client.FieldOwner(who))).To(Succeed())
		}
		pause := func(value string) func(*unstructured.Unstructured) {
			return func(o *unstructured.Unstructured) {
				o.SetAnnotations(map[string]string{pauseAnnotation: value, "example.com/note": value})
			}
		}
		const isOff = "It is over"
		paused := func(putBack bool) OmegaMatcher {
			return And(HaveField("Kind", "SGCluster"), HaveField("Name", sgClusterName(db)+pausedKey), HaveField("Fields", ConsistOf(ContainSubstring(pauseAnnotation))),
				HaveField("Values", ConsistOf(HaveField("Is", `"true"`))), HaveField("By", ContainSubstring(`"dora"`)), HaveField("PutBack", putBack))
		}
		isSame := func() { // Nothing is written at the next look.
			GinkgoHelper()
			before := db.Status.DeepCopy()
			aPast()
			look()
			Expect(&db.Status).To(Equal(before))
		}

		By("in the archive")
		touch("dora", sgClusterGVK, pause("true"))
		Expect(look()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", And(ContainSubstring("dora"), ContainSubstring("Take it off when that is done")))))
		Expect(db.Status.Altered).To(ConsistOf(paused(false)))
		isSame()
		touch("dora", sgClusterGVK, func(o *unstructured.Unstructured) { o.SetAnnotations(map[string]string{pauseAnnotation: "true"}) })
		isSame()
		touch("emil", sgClusterGVK, func(o *unstructured.Unstructured) { o.SetLabels(map[string]string{"example.com/mine": "x"}) })
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
		labels := func() choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			one := alteredEntry(db, "SGCluster", sgClusterName(db))
			Expect(one).NotTo(BeNil())
			return *one
		}
		Expect(labels()).To(And(HaveField("Fields", And(ContainElement(ContainSubstring(labelDomain)), HaveEach(HavePrefix(labelsPath)), Not(ContainElement(ContainSubstring("mine"))))),
			HaveField("By", nameless), HaveField("PutBack", false)), "nobody is noted for what is taken away")
		isSame()
		touch("frida", sgClusterGVK, pause("false"))
		Expect(look().Message).To(ContainSubstring(isOff))
		Expect(db.Status.Altered).To(ConsistOf(paused(true), labels()))
		touch("frida", sgInstanceProfileGVK, pause("true")) // StackGres doesn't look for it there.
		look()
		Expect(db.Status.Altered).To(HaveLen(2))

		By("with a status from an earlier version, which kept no labels")
		for key := range db.Status.StackGresFields {
			if strings.HasSuffix(key, labelsKey) {
				delete(db.Status.StackGresFields, key)
			}
		}
		db.Status.Altered = nil
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(db.Status.Altered).To(BeEmpty())

		By("while chorister runs the database")
		db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		look()
		db.Status.Altered = nil // the labels
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		touch("dora", sgClusterGVK, func(o *unstructured.Unstructured) {
			pause("true")(o)
			Expect(unstructured.SetNestedField(o.Object, int64(7), "spec", "instances")).To(Succeed())
		})
		for range 2 {
			look()
			Expect(db.Status.Altered).To(ConsistOf(paused(false), And(HaveField("Name", sgClusterName(db)), HaveField("Fields", ConsistOf("spec.instances")), HaveField("PutBack", true))))
			aPast()
		}
		there, err := read(sgClusterGVK)
		Expect(err).NotTo(HaveOccurred())
		Expect(there.GetAnnotations()).To(HaveKeyWithValue(pauseAnnotation, "true"), "somebody may be repairing the database")
		touch("dora", sgClusterGVK, pause("no"))
		Expect(look().Message).To(ContainSubstring(isOff))
	})

	It("keeps what somebody else changed there before", func() {
		edit("anna", sgObjectStorageGVK, func(spec map[string]any) { spec["type"] = "elsewhere" })
		edit("bert", sgClusterGVK, func(spec map[string]any) { spec["instances"] = int64(7) })
		noBucket()
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
		found := ConsistOf(And(HaveField("Kind", "SGObjectStorage"), HaveField("Fields", ConsistOf("spec.type")), HaveField("PutBack", true)),
			And(HaveField("Kind", "SGCluster"), HaveField("Fields", ConsistOf("spec.instances")), HaveField("PutBack", false)))
		Expect(db.Status.Altered).To(found)
		aPast()
		look()
		Expect(db.Status.Altered).To(found, "the settings that chorister took away are no change of somebody else")
	})

	through := func(c client.Client) error {
		_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		return err
	}
	set := func(field string, value any) func(map[string]any) {
		return func(spec map[string]any) { spec[field] = value }
	}
	changedIt := func(who string, putBack bool, fields ...any) OmegaMatcher {
		return And(HaveField("Kind", "SGCluster"), HaveField("Fields", ConsistOf(fields...)), HaveField("By", ContainSubstring(who)), HaveField("PutBack", putBack))
	}
	sgClusters := schema.GroupResource{Group: sgClusterGVK.Group, Resource: "sgclusters"}

	DescribeTable("goes on comparing when chorister's own write fails after somebody changed the object", func(fails func(client.Client) client.Client) {
		edit("anna", sgClusterGVK, set("instances", int64(7)))
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
		noBucket()
		counts := &saves{Client: c}
		bad := fails(counts)
		Expect(through(bad)).NotTo(Succeed())
		aPast()
		if _, isWritten := bad.(losesAnswer); !isWritten {
			Expect(through(bad)).NotTo(Succeed())
			counts.times = 0
			aPast()
			Expect(through(bad)).NotTo(Succeed())
			Expect(counts.times).To(BeZero(), "each look would have the next one come at once")
		}
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(db.Status.Altered).To(ConsistOf(changedIt("anna", false, "spec.instances")))
		for range 2 {
			look()
			Expect(db.Status.Altered).To(ConsistOf(changedIt("anna", false, "spec.instances")), "chorister took the bucket away itself")
			Expect(db.Status.Altered[0].By).NotTo(ContainSubstring(changedAgain))
			aPast()
		}
		edit("bert", sgClusterGVK, set("sgInstanceProfile", "huge"))
		look()
		Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", false, "spec.instances", "spec.sgInstanceProfile")))
		edit("bert", sgClusterGVK, func(spec map[string]any) { spec["sgInstanceProfile"], spec["instances"] = sgClusterName(db), int64(1) })
		Expect(look().Message).To(ContainSubstring("right"))
		Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", true, "spec.instances", "spec.sgInstanceProfile")))
		edit("carl", sgClusterGVK, func(spec map[string]any) {
			spec["configurations"].(map[string]any)["backups"] = []any{map[string]any{"sgObjectStorage": "elsewhere"}}
		})
		Expect(r.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		_, err := lookHeld(ctx, c, db)
		Expect(err).NotTo(HaveOccurred())
		Expect(db.Status.Altered).To(ConsistOf(changedIt("carl", false, "spec.configurations.backups")))
	},
		Entry("with a conflict", func(c client.Client) client.Client {
			return refusesUpdate{c, apierrors.NewConflict(sgClusters, "pay-main", errors.New("somebody wrote it"))}
		}),
		Entry("because a webhook refuses it", func(c client.Client) client.Client {
			return refusesUpdate{c, apierrors.NewForbidden(sgClusters, "pay-main", errors.New("no"))}
		}),
		Entry("without an answer, and it wasn't written", func(c client.Client) client.Client {
			return refusesUpdate{c, errors.New("connection reset by peer")}
		}),
		Entry("without an answer, and it was written", func(c client.Client) client.Client { return losesAnswer{c, true} }),
	)

	It("puts on record what somebody did to the storage while chorister deleted it", func() {
		noBucket()
		elsewhere := And(HaveField("Kind", "SGObjectStorage"), HaveField("Fields", ConsistOf("spec.type")), HaveField("By", ContainSubstring("anna")))
		// The API server refuses it by the precondition. The fake one doesn't look at that.
		Expect(through(deletes{c, func(client.Object) { edit("anna", sgObjectStorageGVK, set("type", "elsewhere")) },
			apierrors.NewConflict(sgClusters, "pay-main", errors.New("the object has been modified"))})).NotTo(Succeed())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(db.Status.Altered).To(ConsistOf(And(elsewhere, HaveField("PutBack", false))))
		look()
		_, err := read(sgObjectStorageGVK)
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
		Expect(db.Status.Altered).To(ConsistOf(And(elsewhere, HaveField("PutBack", true))))
		for key := range db.Status.StackGres {
			Expect(key).NotTo(HavePrefix("SGObjectStorage/"))
		}
		aPast()
		look()
		Expect(db.Status.Altered).To(ConsistOf(And(elsewhere, HaveField("PutBack", true))))
	})

	It("compares the storage for as long as a finalizer keeps it", func() {
		storage, err := read(sgObjectStorageGVK)
		Expect(err).NotTo(HaveOccurred())
		storage.SetFinalizers([]string{"example.com/mine"})
		Expect(c.Update(ctx, storage)).To(Succeed())
		noBucket()
		look()
		before := db.Status.DeepCopy()
		aPast()
		look()
		Expect(&db.Status).To(Equal(before))
		edit("anna", sgObjectStorageGVK, set("type", "elsewhere"))
		look()
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGObjectStorage"), HaveField("PutBack", false))))
		storage, err = read(sgObjectStorageGVK)
		Expect(err).NotTo(HaveOccurred())
		storage.SetFinalizers(nil)
		Expect(c.Update(ctx, storage)).To(Succeed())
		look()
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGObjectStorage"), HaveField("Fields", ConsistOf("spec.type")), HaveField("PutBack", true))))
	})

	DescribeTable("accuses nobody of the deletion of the storage when chorister doesn't hear that it did that", func(comesBack bool) {
		bucket := cluster.Spec.DatabaseBackups.DeepCopy()
		edit("anna", sgObjectStorageGVK, set("type", "elsewhere"))
		look()
		noBucket()
		// As if chorister were stopped then: what the caller would save is lost.
		_, _, err := (&ChoDatabaseReconciler{Client: deletes{c, func(o client.Object) { Expect(c.Delete(ctx, o)).To(Succeed()) }, errors.New("connection reset by peer")},
			Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}).backUpAsItIs(ctx, db)
		Expect(err).To(HaveOccurred())
		if comesBack {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			cluster.Spec.DatabaseBackups = bucket
			Expect(c.Update(ctx, cluster)).To(Succeed())
		}
		look()
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGObjectStorage"), HaveField("Fields", ConsistOf("spec.type")), HaveField("PutBack", true))))
		Expect(db.Status.StackGres).NotTo(HaveKey("SGObjectStorage/" + sgClusterName(db) + goesKey))
	},
		Entry("in the archive", false),
		Entry("when the ChoCluster names a bucket again", true),
	)

	backupsIn := func() []any {
		GinkgoHelper()
		sg, err := read(sgClusterGVK)
		Expect(err).NotTo(HaveOccurred())
		backups, _, err := unstructured.NestedSlice(sg.Object, "spec", "configurations", "backups")
		Expect(err).NotTo(HaveOccurred())
		return backups
	}
	condition := func(name string) *metav1.Condition { return meta.FindStatusCondition(db.Status.Conditions, name) }

	It("gives an archived database its bucket back when the ChoCluster names one again", func() {
		bucket, before := cluster.Spec.DatabaseBackups.DeepCopy(), backupsIn()
		Expect(before).To(HaveLen(1))
		aPast()
		noBucket()
		look()
		Expect(backupsIn()).To(BeEmpty())
		Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNoBackups)))
		aPast()

		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		look() // It makes the SGObjectStorage. The status that this look saves wakes the next one, which can compare that too.
		for range 2 {
			Expect(look()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", reasonAsLeft)))
			Expect(db.Status.Altered).To(BeEmpty())
			Expect(backupsIn()).To(Equal(before), "the same storage, for as many days as before")
			Expect(condition(conditionBackedUp).Message).To(HaveSuffix("It is archived, so chorister makes the next one when somebody deletes it"))
			Expect(condition(conditionChangesSaved)).To(HaveField("Reason", lifecycleArchived))
		}
		was := *db.Status.DeepCopy()
		aPast()
		look()
		Expect(db.Status).To(Equal(was))
	})

	backUps := func() int {
		GinkgoHelper()
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(sgBackupGVK)
		Expect(c.List(ctx, list)).To(Succeed())
		return len(list.Items)
	}
	// active has the database be one that nobody archived.
	active := func() {
		GinkgoHelper()
		db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		look()
	}

	DescribeTable("gives a database that is being deleted its bucket back, so that it can get its last backup", func(archived, before bool) {
		if !archived {
			active()
		}
		bucket, backups := cluster.Spec.DatabaseBackups.DeepCopy(), backupsIn()
		noBucket()
		look()
		deletes := func() {
			Expect(c.Delete(ctx, db)).To(Succeed())
			look()
			Expect(backupsIn()).To(BeEmpty())
			Expect(condition("Ready").Message).To(ContainSubstring("no last backup"))
			aPast()
			was := *db.Status.DeepCopy()
			look()
			Expect(db.Status).To(Equal(was))
		}
		if before {
			deletes()
		}
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		if !before { // chorister looks only after that.
			Expect(c.Delete(ctx, db)).To(Succeed())
		}
		edit("bert", sgClusterGVK, set("instances", int64(7)))
		look()
		look()
		Expect(backupsIn()).To(HaveLen(1))
		Expect(backupsIn()[0]).To(HaveKeyWithValue("sgObjectStorage", backups[0].(map[string]any)["sgObjectStorage"]))
		Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", false, "spec.instances")), "chorister changes nothing else there")
		Expect(condition("Ready").Message).To(ContainSubstring("has to be complete first, and chorister makes it"))
	},
		Entry("archived, and the bucket comes back later", true, true),
		Entry("archived, and the bucket was back already", true, false),
		Entry("active, and the bucket comes back later", false, true),
		Entry("active, and the bucket was back already", false, false),
	)

	It("says what an administrator can do about a database that is being deleted also while StackGres doesn't let chorister write the bucket", func() {
		bucket := cluster.Spec.DatabaseBackups.DeepCopy()
		noBucket()
		look()
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		Expect(c.Delete(ctx, db)).To(Succeed())
		for _, err := range []error{apierrors.NewInvalid(sgClusterGVK.GroupKind(), sgClusterName(db), nil), errors.New("connection refused")} {
			_, err = (&ChoDatabaseReconciler{Client: refusesUpdate{c, err}, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			Expect(condition("Ready").Message).To(ContainSubstring("without-backup"))
			Expect(backUps()).To(BeZero(), "it would have no bucket")
		}
	})

	It("gives a database whose disk isn't allowed any more its bucket back", func() {
		active()
		app := &choristerv1alpha1.ChoApplication{}
		Expect(c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "bank"}, app)).To(Succeed())
		app.Spec.Domains[0].Sensitivity = "confidential"
		Expect(c.Update(ctx, app)).To(Succeed())
		look()
		Expect(condition("Ready").Reason).NotTo(Equal("Ready"))
		bucket, before := cluster.Spec.DatabaseBackups.DeepCopy(), backupsIn()
		noBucket()
		look()
		Expect(backupsIn()).To(BeEmpty())
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())

		By("StackGres refuses it")
		refuses := &ChoDatabaseReconciler{Client: refusesUpdate{c, apierrors.NewInvalid(sgClusterGVK.GroupKind(), sgClusterName(db), nil)}, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}
		_, err := refuses.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("StackGres doesn't let chorister write it there again: "))))

		By("it takes it")
		look()
		look()
		Expect(backupsIn()).To(Equal(before))
		Expect(db.Status.Altered).To(BeEmpty())
		aPast()
		was := *db.Status.DeepCopy()
		look()
		Expect(db.Status).To(Equal(was))
	})

	It("gives an archived database its bucket back, and says what somebody else changed in its SGCluster", func() {
		bucket, before := cluster.Spec.DatabaseBackups.DeepCopy(), backupsIn()
		noBucket()
		look()
		edit("bert", sgClusterGVK, set("instances", int64(7)))
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		for range 2 {
			Expect(look().Status).To(Equal(metav1.ConditionFalse))
			Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", false, "spec.instances")))
			Expect(backupsIn()).To(Equal(before))
			aPast()
		}

		By("somebody takes the bucket out")
		edit("carl", sgClusterGVK, func(spec map[string]any) {
			spec["instances"] = int64(1)
			delete(spec["configurations"].(map[string]any), "backups")
		})
		look()
		Expect(backupsIn()).To(Equal(before))
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Fields", ContainElement("spec.configurations.backups")), HaveField("PutBack", true))))
	})

	// StackGres makes the backup here as it did, and nobody deletes it in the bucket.
	It("says that the last backup of an archived database is still one once its bucket is back", func() {
		complete := ofStackGres(db, sgBackupGVK, map[string]any{"sgCluster": sgClusterName(db)})
		complete.SetName("pay-main-1")
		complete.SetLabels(map[string]string{labelManagedBy: databaseManager, labelDatabaseUID: string(db.UID)})
		began := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		complete.Object["status"] = map[string]any{"backupPath": "of/pay-main/2026", "process": map[string]any{"status": "Completed", "timing": map[string]any{"start": began, "stored": began}},
			"sgBackupConfig": map[string]any{"storage": map[string]any{"s3Compatible": map[string]any{"bucket": "safe"}}}}
		Expect(c.Create(ctx, complete)).To(Succeed())
		look()
		Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", lifecycleArchived)))
		bucket := cluster.Spec.DatabaseBackups.DeepCopy()
		names := func(bucket *choristerv1alpha1.DatabaseBackupsSpec) *metav1.Condition {
			GinkgoHelper()
			aPast()
			cluster.Spec.DatabaseBackups = bucket
			Expect(c.Update(ctx, cluster)).To(Succeed())
			look()
			return condition(conditionBackedUp)
		}
		Expect(names(nil)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNoBackups)))
		Expect(names(bucket)).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", lifecycleArchived)))
		Expect(db.Status.Altered).To(BeEmpty())

		By("it was archived when there was no bucket already, so it can lack what came between")
		names(nil)
		db.Status.ArchivedAt = &metav1.Time{Time: time.Now().Add(time.Second)}
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		Expect(names(bucket)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNoLastBackup), HaveField("Message", ContainSubstring("Its last backup is of "))))
	})

	Context("when its SGCluster goes", func() {
		// The fake API server counts no versions, so this does.
		version := func(who string, n int64, change func(sg *unstructured.Unstructured)) {
			GinkgoHelper()
			sg, err := read(sgClusterGVK)
			Expect(err).NotTo(HaveOccurred())
			sg.SetGeneration(n)
			change(sg)
			Expect(c.Update(ctx, sg, client.FieldOwner(who))).To(Succeed())
		}
		goes := func(n int64) {
			GinkgoHelper()
			version("api-server", n-1, func(sg *unstructured.Unstructured) { sg.SetFinalizers([]string{"example.com/keeps"}) })
			sg, err := read(sgClusterGVK)
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Delete(ctx, sg)).To(Succeed())
			version("api-server", n, func(*unstructured.Unstructured) {})
		}
		isGone := func() { version("api-server", 9, func(sg *unstructured.Unstructured) { sg.SetFinalizers(nil) }) }

		It("doesn't say that it is as chorister left it", func() {
			goes(3)
			Expect(look()).To(HaveField("Reason", reasonAsLeft), "%v", db.Status.Altered)
			isGone()
			Expect(look()).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", reasonGone),
				HaveField("Message", HavePrefix("Of what chorister made for this, these are gone: SGCluster "+sgClusterName(db)+". The rest is as chorister left it"))))
			Expect(db.Status.Altered).To(BeEmpty(), "ProductionDatabaseLost says who did it, if anybody knows")
			was := *db.Status.DeepCopy()
			aPast()
			look()
			Expect(db.Status).To(Equal(was))
		})

		It("doesn't go on about a change that was right again before", func() {
			instances := func(who string, generation int64, n int64) {
				version(who, generation, func(sg *unstructured.Unstructured) { sg.Object["spec"].(map[string]any)["instances"] = n })
			}
			instances("bert", 2, 7)
			look()
			instances("bert", 3, 1)
			look()
			Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", true, "spec.instances")))
			goes(5)
			isGone()
			look()
			Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", true, "spec.instances")), "the audit log may not have it yet")
			putAlteredOnRecord(c, db)
			db.Status.Altered[0].Written = metav1.NewTime(time.Now().Add(-3 * uneditedInterval))
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			Expect(look()).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", reasonGone)), "%v", db.Status.Altered)
			Expect(db.Status.Altered).To(BeEmpty())
			was := *db.Status.DeepCopy()
			aPast()
			look()
			Expect(db.Status).To(Equal(was))
		})

		It("is named also when something else is gone that has a finding", func() {
			profile, err := read(sgInstanceProfileGVK)
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Delete(ctx, profile)).To(Succeed())
			goes(3)
			isGone()
			asWritten := look()
			Expect(asWritten).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", And(ContainSubstring(sgInstanceProfileGVK.Kind+" "+profile.GetName()),
				HaveSuffix(". Of what chorister made for this, these are gone too: SGCluster "+sgClusterName(db))))))
			was := *db.Status.DeepCopy()
			aPast()
			look()
			Expect(db.Status).To(Equal(was))
		})

		It("tells nobody to put right what is gone, and takes the deletion for no change", func() {
			version("bert", 2, func(sg *unstructured.Unstructured) { sg.Object["spec"].(map[string]any)["instances"] = int64(7) })
			look()
			found := db.Status.Altered
			Expect(found).To(ConsistOf(changedIt("bert", false, "spec.instances")))
			goes(3)
			look()
			Expect(db.Status.Altered).To(HaveLen(1))
			Expect(db.Status.Altered[0]).To(And(HaveField("Fields", found[0].Fields), HaveField("By", found[0].By), HaveField("Earlier", BeEmpty())))
			was := *db.Status.DeepCopy()
			aPast()
			look()
			Expect(db.Status).To(Equal(was))

			By("somebody takes something away while it is being deleted")
			version("api-server", 4, func(*unstructured.Unstructured) {})
			look()
			Expect(db.Status.Altered[0]).To(And(HaveField("Fields", ContainElement(generationPath)), HaveField("By", ContainSubstring(changedAgain))))
			Expect(db.Status.Altered[0].Values).To(ContainElement(And(HaveField("Was", ContainSubstring("3")), HaveField("Is", Not(ContainSubstring("deleted"))))))

			isGone()
			asWritten := look()
			Expect(asWritten).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", And(HavePrefix(heldGoneMessage), ContainSubstring("spec.instances"), Not(ContainSubstring("by hand"))))))
		})
	})

	// The state in the last event is what the evidence says of a problem that lasts.
	It("puts on record why an archived database still has a problem when it isn't the bucket any more", func() {
		log := r.AuditLogger.(*switchLogger)
		bucket := cluster.Spec.DatabaseBackups.DeepCopy()
		noBucket()
		look()
		sg, err := read(sgClusterGVK)
		Expect(err).NotTo(HaveOccurred())
		sg.SetFinalizers(nil)
		Expect(c.Update(ctx, sg)).To(Succeed())
		Expect(c.Delete(ctx, sg)).To(Succeed())
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		for range 3 {
			aPast()
			look()
		}
		Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNoLastBackup), HaveField("Message", ContainSubstring("it has no SGCluster"))))
		var states []string
		for _, e := range log.GetEvents() {
			if e.Action == actionNotBackedUp {
				states = append(states, e.Details["state"])
			}
			Expect(e.Action).NotTo(Equal(actionBackedUpAgain))
		}
		Expect(states).To(HaveExactElements(ContainSubstring("doesn't say where to"), ContainSubstring("it has no SGCluster")))
	})

	// completes makes a backup as StackGres does. Without the name that wal-g gave it, chorister can't look for it in the bucket and goes by what StackGres says.
	completes := func(name string, ago time.Duration, internal string) {
		GinkgoHelper()
		complete := ofStackGres(db, sgBackupGVK, map[string]any{"sgCluster": sgClusterName(db)})
		complete.SetName(name)
		complete.SetLabels(map[string]string{labelManagedBy: databaseManager, labelDatabaseUID: string(db.UID)})
		began := time.Now().Add(-ago).UTC().Format(time.RFC3339)
		complete.Object["status"] = map[string]any{"backupPath": "of/pay-main/2026", "internalName": internal,
			"process":        map[string]any{"status": "Completed", "timing": map[string]any{"start": began, "stored": began}},
			"sgBackupConfig": map[string]any{"storage": map[string]any{"s3Compatible": map[string]any{"bucket": "safe"}}}}
		Expect(c.Create(ctx, complete)).To(Succeed())
	}

	DescribeTable("doesn't say that an archived database is backed up again when its last backup went, once its bucket is back", func(first bool) {
		completes("pay-main-1", 26*time.Hour, "")
		completes("pay-main-2", 2*time.Hour, "")
		look()
		Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue))
		loses := func() {
			newest := ofStackGres(db, sgBackupGVK, nil)
			newest.SetName("pay-main-2")
			Expect(c.Delete(ctx, newest)).To(Succeed())
		}
		aPast()
		bucket := cluster.Spec.DatabaseBackups.DeepCopy()
		if first {
			loses()
			look()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonBackupMissing)))
			aPast()
		}
		noBucket()
		for range 2 {
			look()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNoBackups)))
			Expect(db.Status.LastBackup).To(BeNil())
		}
		if !first {
			loses()
		}
		aPast()
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		for range 2 {
			look()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonBackupMissing)))
			Expect(db.Status.LostBackup).To(HaveField("Name", "pay-main-2"))
			Expect(db.Status.LastBackup).To(HaveField("Name", "pay-main-1"))
		}
	},
		Entry("before the bucket went", true),
		Entry("while there was no bucket", false),
	)

	It("says neither that the last backup is there nor that it went while the bucket doesn't answer after it is back", func() {
		cluster.Spec.DatabaseBackups.Endpoint = nobodyListens
		Expect(c.Update(ctx, cluster)).To(Succeed())
		completes("pay-main-1", 2*time.Hour, "") // It has its name in the bucket only later, so this one counts as seen.
		look()
		Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue))
		one := ofStackGres(db, sgBackupGVK, nil)
		one.SetName("pay-main-1")
		Expect(c.Get(ctx, client.ObjectKeyFromObject(one), one)).To(Succeed())
		Expect(unstructured.SetNestedField(one.Object, "base_1", "status", "internalName")).To(Succeed())
		Expect(c.Update(ctx, one)).To(Succeed())
		bucket := cluster.Spec.DatabaseBackups.DeepCopy()
		aPast()
		noBucket()
		look()
		aPast()
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		for range 2 {
			look()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("chorister couldn't look whether it is still there"))))
			Expect(db.Status.LostBackup).To(BeNil())
			Expect(db.Status.LastBackup).To(BeNil(), "a deletion would go by it")
			Expect(db.Status.Unseen.LastBackup).To(HaveField("Name", "pay-main-1"))
		}
	})

	Context("when the bucket went and doesn't answer once it is back", func() {
		var log *switchLogger
		// answers has the bucket be one that answers with what is in it, or nowhere if that is nil. Somebody deleted what isn't in it.
		answers := func(there func() bool) {
			GinkgoHelper()
			url := nobodyListens
			if there != nil {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
					w.Header().Set("Content-Type", "application/xml")
					files := ""
					if base := q.URL.Query().Get("prefix"); there() && strings.Contains(base, "/basebackups_005/") {
						files = "<Contents><Key>" + base + backupNote + "</Key><Size>10</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents>"
					}
					_, _ = fmt.Fprint(w, "<ListBucketResult><IsTruncated>false</IsTruncated>"+files+"</ListBucketResult>")
				}))
				DeferCleanup(server.Close)
				url = server.URL
			}
			Expect(c.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			cluster.Spec.DatabaseBackups = &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: url, CredentialsSecret: "bucket"}
			Expect(c.Update(ctx, cluster)).To(Succeed())
		}
		yes, no := func() bool { return true }, func() bool { return false }
		// fresh is a chorister that has just started, and time for it to look into the bucket.
		fresh := func() {
			GinkgoHelper()
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			if db.Status.Changes != nil {
				db.Status.Changes.CheckedAt = metav1.NewTime(time.Now().Add(-time.Hour))
				Expect(c.Status().Update(ctx, db)).To(Succeed())
			}
			_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			if err := c.Get(ctx, client.ObjectKeyFromObject(db), db); !apierrors.IsNotFound(err) {
				Expect(err).NotTo(HaveOccurred())
			}
		}
		events := func(action string) (all []audit.Event) {
			for _, e := range log.GetEvents() {
				if e.Action == action {
					all = append(all, e)
				}
			}
			return all
		}

		BeforeEach(func() {
			log = &switchLogger{}
			db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
			Expect(c.Status().Update(ctx, db)).To(Succeed())
		})

		DescribeTable("has a backup that was lost stay lost", func(older bool) {
			answers(no)
			completes("pay-main-1", 2*time.Hour, "base_1")
			fresh()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonBackupMissing)))
			noBucket()
			fresh()
			Expect(db.Status.LostBackup).To(HaveField("Name", "pay-main-1"))
			if older { // It had only one of the two notes, whether the backup was lost or not.
				db.Status.Unseen = nil
				Expect(c.Status().Update(ctx, db)).To(Succeed())
			}
			answers(nil)
			for range 3 {
				fresh()
				Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionFalse))
				Expect(condition(conditionChangesSaved).Status).NotTo(Equal(metav1.ConditionTrue))
				Expect(db.Status.LastBackup).To(BeNil())
				if older {
					Expect(condition(conditionBackedUp).Message).To(And(ContainSubstring("couldn't look whether it is still there"), Not(ContainSubstring("Somebody"))))
				} else {
					Expect(condition(conditionBackedUp).Reason).To(Equal(reasonBackupMissing))
				}
			}
			Expect(events(actionBackedUpAgain)).To(BeEmpty())

			By("a later one, which nobody has seen either")
			completes("pay-main-2", time.Minute, "base_2")
			many := func() int {
				list := &unstructured.UnstructuredList{}
				list.SetGroupVersionKind(sgBackupGVK)
				Expect(c.List(ctx, list)).To(Succeed())
				return len(list.Items)
			}
			there := many()
			fresh()
			said := condition(conditionBackedUp)
			Expect(said).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("couldn't look whether it is still there"))))
			was := db.Status.DeepCopy()
			time.Sleep(1100 * time.Millisecond)
			fresh()
			Expect(db.Status).To(Equal(*was))
			Expect(many()).To(Equal(there), "one backup is enough until somebody can look")

			By("the bucket answers")
			answers(yes)
			fresh()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", "Recent")))
			Expect(db.Status.LastBackup).To(HaveField("Name", "pay-main-2"))
			Expect(db.Status.Unseen).To(BeNil())
			Expect(events(actionBackedUpAgain)).To(HaveLen(1))
		},
			Entry("as this version notes it", false),
			Entry("or says that it couldn't look, if an older version noted it", true),
		)

		DescribeTable("deletes no database in production for a backup that nobody saw since", func(lost, away, older bool) {
			answers(func() bool { return !lost })
			fresh()
			Expect(c.Delete(ctx, db)).To(Succeed())
			fresh()
			time.Sleep(1100 * time.Millisecond)
			if away && !lost { // It got complete when there was no bucket already.
				noBucket()
				fresh()
			}
			completes("pay-main-1", 0, "base_1")
			fresh()
			if lost {
				Expect(db.Status.LostBackup).To(HaveField("Name", "pay-main-1"))
			}
			if away && lost {
				noBucket()
				fresh()
			}
			if older {
				db.Status.Unseen = nil
				Expect(c.Status().Update(ctx, db)).To(Succeed())
			}
			answers(nil)
			if lost && !away {
				time.Sleep(1100 * time.Millisecond)
				completes("pay-main-2", 0, "base_2")
			}
			for range 4 {
				fresh()
				_, err := read(sgClusterGVK)
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(db.DeletionTimestamp).NotTo(BeNil())
			Expect(condition("Ready")).To(And(HaveField("Reason", reasonNoLastBackup), HaveField("Message", ContainSubstring("To give it up, an administrator says so on record"))))
			Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionFalse))

			By("the bucket answers, and it is there")
			answers(yes)
			fresh()
			for range 2 {
				if _, err := read(sgClusterGVK); err == nil {
					fresh()
				}
			}
			_, err := read(sgClusterGVK)
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "a deletion doesn't hang for good")
		},
			Entry("if it was lost before there was no bucket", true, true, false),
			Entry("if it was lost before that, with the status of an older version", true, true, true),
			Entry("if it got complete while there was none", false, true, false),
			Entry("if one was lost, and the bucket doesn't answer about the next one", true, false, false),
		)

		// For what is in the bucket, it is all the same whether chorister was told of no bucket or of another one for a while, or whether the bucket only
		// didn't answer when the backup got complete.
		DescribeTable("goes by no backup that chorister never saw in the bucket", func(lost, elsewhere, deleted bool) {
			answers(func() bool { return !lost })
			fresh()
			if deleted {
				Expect(c.Delete(ctx, db)).To(Succeed())
				fresh()
				time.Sleep(1100 * time.Millisecond)
			}
			other := func() {
				if elsewhere {
					Expect(c.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
					cluster.Spec.DatabaseBackups.Bucket, cluster.Spec.DatabaseBackups.Endpoint = "for-a-while", nobodyListens
					Expect(c.Update(ctx, cluster)).To(Succeed())
				} else {
					answers(nil)
				}
				fresh()
			}
			if lost {
				completes("pay-main-1", 0, "base_1")
				fresh()
				Expect(db.Status.LostBackup).To(HaveField("Name", "pay-main-1"))
				other()
			} else {
				other()
				completes("pay-main-1", 0, "base_1")
				fresh()
			}
			answers(nil)
			for range 4 {
				fresh()
				_, err := read(sgClusterGVK)
				Expect(err).NotTo(HaveOccurred())
				Expect(db.Status.LastBackup).To(BeNil())
				Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("couldn't look whether it is still there"))))
			}
			was := db.Status.DeepCopy()
			time.Sleep(1100 * time.Millisecond)
			fresh()
			Expect(db.Status).To(Equal(*was))

			answers(yes)
			for range 3 {
				if _, err := read(sgClusterGVK); err == nil {
					fresh()
				}
			}
			_, err := read(sgClusterGVK)
			Expect(apierrors.IsNotFound(err)).To(Equal(deleted), "a deletion doesn't hang for good")
			if !deleted {
				Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", "Recent")))
			}
		},
			Entry("if it was lost before the ChoCluster named another bucket for a while", true, true, false),
			Entry("if it was lost before that, and the database is being deleted", true, true, true),
			Entry("if it got complete while there was another bucket", false, true, false),
			Entry("if it got complete while there was another bucket, and the database is being deleted", false, true, true),
			Entry("if the bucket never answered about it", false, false, false),
			Entry("if the bucket never answered about it, and the database is being deleted", false, false, true),
		)

		DescribeTable("doesn't go by what it saw in another bucket", func(lost bool) {
			answers(func() bool { return !lost })
			completes("pay-main-1", 3*time.Hour, "base_1")
			if lost {
				fresh()
				Expect(db.Status.LostBackup).To(HaveField("Name", "pay-main-1"))
			}
			answers(yes)
			cluster.Spec.DatabaseBackups.Bucket = "for-a-while"
			Expect(c.Update(ctx, cluster)).To(Succeed())
			completes("pay-main-2", time.Hour, "base_2")
			there := ofStackGres(db, sgBackupGVK, nil)
			there.SetName("pay-main-2")
			Expect(c.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
			Expect(unstructured.SetNestedField(there.Object, "for-a-while", "status", "sgBackupConfig", "storage", "s3Compatible", "bucket")).To(Succeed())
			Expect(c.Update(ctx, there)).To(Succeed())
			fresh()
			Expect(db.Status.LastBackup).To(HaveField("Name", "pay-main-2"))
			answers(nil)
			for range 3 {
				fresh()
				Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNotSeen)))
				Expect(db.Status.LastBackup).To(BeNil())
			}
		},
			Entry("about one that was lost", true),
			Entry("about one that nobody saw", false),
		)

		It("says that an archived database is backed up once the bucket answers about its last one", func() {
			answers(nil)
			fresh()
			completes("pay-main-1", time.Minute, "base_1")
			fresh()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNotSeen)))
			aPast()
			db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleArchived, ptr.To(metav1.Now()), ptr.To(metav1.NewTime(time.Now().Add(time.Hour)))
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			fresh()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNotSeen)))
			answers(yes)
			for range 2 {
				fresh()
				Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue))
			}
			Expect(events(actionNotBackedUp)).To(HaveLen(1))
			Expect(events(actionBackedUpAgain)).To(HaveLen(1))
		})

		DescribeTable("doesn't say so of one that lost its bucket before somebody archived it", func(waits bool) {
			answers(yes)
			completes("pay-main-1", 20*time.Hour, "base_1")
			fresh()
			noBucket()
			aPast()
			fresh()
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNoBackups)))
			db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleArchived, ptr.To(metav1.NewTime(time.Now().Add(time.Second))), ptr.To(metav1.NewTime(time.Now().Add(time.Hour)))
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			fresh()
			if waits {
				answers(nil)
				for range 2 {
					fresh()
					Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("couldn't look whether it is still there"))))
				}
			}
			answers(yes)
			for range 2 {
				fresh()
				Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", reasonNoLastBackup)), "what came after the bucket went is in no backup")
			}
			Expect(events(actionBackedUpAgain)).To(BeEmpty())
		},
			Entry("and the bucket answers at once when it is back", false),
			Entry("and the bucket doesn't answer at first when it is back", true),
		)

		It("still goes by the last one that it saw while the bucket doesn't answer about the next one", func() {
			answers(yes)
			completes("pay-main-1", 26*time.Hour, "base_1")
			fresh()
			Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue))
			answers(nil)
			completes("pay-main-2", time.Hour, "base_2")
			fresh()
			Expect(db.Status.LastBackup).To(HaveField("Name", "pay-main-1"))
			Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", ContainSubstring("couldn't look whether it is still there"))))
			answers(yes)
			fresh()
			Expect(db.Status.LastBackup).To(HaveField("Name", "pay-main-2"))
			Expect(events(actionNotBackedUp)).To(BeEmpty())
		})

		Context("and no promotion put the database there like this", func() {
			var before map[string]any
			var size string
			withoutBackups := func() map[string]any {
				GinkgoHelper()
				sg, err := read(sgClusterGVK)
				Expect(err).NotTo(HaveOccurred())
				unstructured.RemoveNestedField(sg.Object, "spec", "configurations", "backups")
				return sg.Object["spec"].(map[string]any)
			}
			// The fake StackGres runs nothing, so what it and Patroni write about a database that takes logins is written here.
			BeforeEach(func() {
				works := metav1.ObjectMeta{Namespace: db.Namespace, Name: sgClusterName(db)}
				Expect(c.Create(ctx, &appsv1.StatefulSet{ObjectMeta: works, Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1))}, Status: appsv1.StatefulSetStatus{ReadyReplicas: 1}})).To(Succeed())
				Expect(c.Create(ctx, &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: works.Namespace, Name: works.Name, Annotations: map[string]string{ //nolint:staticcheck // Patroni writes to this kind.
					"leader": works.Name + "-0", "ttl": "45", "renewTime": time.Now().Add(-10 * time.Second).UTC().Format("2006-01-02T15:04:05.000000+00:00")}}})).To(Succeed())
				sg, err := read(sgClusterGVK)
				Expect(err).NotTo(HaveOccurred())
				ran := func(id int64) any {
					scripts := []any{map[string]any{"id": int64(0), "version": int64(0)}, map[string]any{"id": int64(1), "version": int64(0)}}
					return map[string]any{"id": id, "completedAt": "2026-12-25T01:39:55Z", "scripts": scripts}
				}
				Expect(unstructured.SetNestedSlice(sg.Object, []any{ran(0), ran(1)}, "status", "managedSql", "scripts")).To(Succeed())
				Expect(c.Update(ctx, sg)).To(Succeed())
				answers(yes)
				completes("pay-main-1", 2*time.Hour, "base_1")
				fresh()
				Expect(condition("Ready").Status).To(Equal(metav1.ConditionTrue), condition("Ready").Message)
				Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue), condition(conditionBackedUp).Message)
				before, size = withoutBackups(), db.Spec.Size
				db.Spec.Size, db.Spec.HA = "large", true // Nobody approved that.
				Expect(c.Update(ctx, db)).To(Succeed())
				c = nonePromoted{c}
			})
			settled := func() {
				GinkgoHelper()
				time.Sleep(1100 * time.Millisecond)
				was := db.DeepCopy()
				fresh()
				was.Status.Changes, db.Status.Changes = nil, nil // Its time is of the last look into the bucket.
				Expect(db.Status).To(Equal(was.Status))
			}

			DescribeTable("backs it up all the same, and writes nothing else of it", func(away, removed, goes bool) {
				if away {
					noBucket()
					fresh()
					Expect(backupsIn()).To(BeEmpty())
					Expect(condition(conditionBackedUp).Reason).To(Equal(reasonNoBackups))
					answers(yes)
				}
				app := &choristerv1alpha1.ChoApplication{}
				Expect(c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "bank"}, app)).To(Succeed())
				switch {
				case goes:
					Expect(patchFinalizer(ctx, c, app, applicationFinalizerName, controllerutil.AddFinalizer)).To(Succeed())
					Expect(c.Delete(ctx, app)).To(Succeed())
					Expect(c.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				case removed:
					app.Spec.Domains = nil
					Expect(c.Update(ctx, app)).To(Succeed())
				case !away:
					old := ofStackGres(db, sgBackupGVK, nil)
					old.SetName("pay-main-1")
					Expect(c.Delete(ctx, old)).To(Succeed())
					completes("pay-main-1", 25*time.Hour, "base_1") // so the one of today is due
				}
				for range 3 {
					fresh()
				}
				Expect(condition("Ready")).To(HaveField("Reason", onlyPromoted.reason))
				Expect(backupsIn()).To(HaveLen(1))
				Expect(withoutBackups()).To(Equal(before))
				if away && !removed {
					Expect(backUps()).To(Equal(1), "the next one is due tomorrow")
					Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue))
					settled()
					return
				}
				Expect(backUps()).To(Equal(2))
				asked := &unstructured.Unstructured{}
				list := &unstructured.UnstructuredList{}
				list.SetGroupVersionKind(sgBackupGVK)
				Expect(c.List(ctx, list)).To(Succeed())
				for i := range list.Items {
					if list.Items[i].GetName() != "pay-main-1" {
						asked = &list.Items[i]
					}
				}
				timeout, _, _ := unstructured.NestedInt64(asked.Object, "spec", "timeout")
				Expect(time.Duration(timeout)*time.Second).To(Equal(backupTimeout(resource.MustParse(validation.DatabaseVolume(size)))), "it goes by the volume that there is")
				settled()
				if !removed {
					return
				}
				why := "no promotion puts that right"
				if goes {
					why = "Its application is being deleted"
				}
				Expect(condition("Ready").Message).To(And(ContainSubstring(why), Not(ContainSubstring("The next promotion"))))
				Expect(condition(conditionBackedUp).Message).To(ContainSubstring("StackGres was asked for a last one"))
				_, err := lastbackup.Of(ctx, c, app, "pay")
				Expect(err).To(HaveOccurred(), "the removal of the domain waits for it")

				Expect(c.Delete(ctx, asked)).To(Succeed())
				completes(asked.GetName(), 0, "base_2")
				fresh()
				there, err := lastbackup.Of(ctx, c, app, "pay")
				Expect(err).NotTo(HaveOccurred(), "the removal goes on")
				Expect(there).To(ConsistOf(HaveField("Saved", true)))
				Expect(withoutBackups()).To(Equal(before))
			},
				Entry("while it runs on", false, false, false),
				Entry("once there is a bucket again", true, false, false),
				Entry("when its domain was taken out of the application", false, true, false),
				Entry("when its domain was taken out, and there was no bucket for a while", true, true, false),
				Entry("when its application is deleted", false, true, true),
				Entry("when its application is deleted, and there was no bucket for a while", true, true, true),
			)

			It("says what is wrong when StackGres doesn't let chorister write the bucket, and doesn't write that again and again", func() {
				noBucket()
				fresh()
				answers(yes)
				lets := c
				c = refusesUpdate{c, apierrors.NewForbidden(schema.GroupResource{Group: "stackgres.io", Resource: "sgclusters"}, "pay-main", errors.New("not now"))}
				for range 3 {
					fresh()
				}
				Expect(condition("Ready").Reason).To(Equal(onlyPromoted.reason))
				Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("not now"))))
				settled()
				c = lets
				fresh()
				Expect(backupsIn()).To(HaveLen(1))
				Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue))
			})

			DescribeTable("says that a backup is due that nobody lets chorister ask for", func(promoted bool) {
				if promoted {
					c = c.(nonePromoted).Client
				}
				old := ofStackGres(db, sgBackupGVK, nil)
				old.SetName("pay-main-1")
				Expect(c.Delete(ctx, old)).To(Succeed())
				completes("pay-main-1", 25*time.Hour, "base_1")
				lets := c
				c = refusesBackups{c}
				for range 3 {
					fresh()
				}
				Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "NotAsked"),
					HaveField("Message", And(ContainSubstring("Its last backup is of "), ContainSubstring(`"pay-main" is forbidden: exceeded quota`)))))
				settled()
				Expect(events(actionNotBackedUp)).To(HaveLen(1))
				c = lets
				fresh()
				Expect(backUps()).To(Equal(2))
				Expect(condition(conditionBackedUp).Status).To(Equal(metav1.ConditionTrue))
			},
				Entry("while it is as a promotion put it there", true),
				Entry("while it isn't", false),
			)

			It("writes nothing for it when it names another domain than its namespace", func() {
				noBucket()
				fresh()
				answers(yes)
				was := db.Spec.Domain
				db.Spec.Domain = "loans"
				Expect(c.Update(ctx, db)).To(Succeed())
				fresh()
				Expect(condition("Ready").Reason).To(Equal(ownership.ReasonWrongNamespace))
				db.Spec.Domain = was
				Expect(backupsIn()).To(BeEmpty())
			})
		})
	})

	It("tries again to give an archived database its bucket back while StackGres doesn't let it", func() {
		bucket, before := cluster.Spec.DatabaseBackups.DeepCopy(), backupsIn()
		noBucket()
		look()
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		locked := &ChoDatabaseReconciler{Client: refusesUpdate{c, errors.New("cluster is locked by some SGBackup")}, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}
		result, err := locked.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", lastBackupCheck)))

		By("its webhook refuses it")
		counts := &saves{Client: c}
		refuses := &ChoDatabaseReconciler{Client: refusesUpdate{counts, apierrors.NewInvalid(sgClusterGVK.GroupKind(), sgClusterName(db), nil)}, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}
		for range 3 {
			counts.times = 0
			aPast()
			result, err = refuses.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", lastBackupRetry)))
		}
		Expect(counts.times).To(BeZero(), "each look would have the next one come at once")
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(condition(conditionBackedUp)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("StackGres doesn't let chorister write it there again: "))))

		By("it lets it")
		look()
		Expect(look().Status).To(Equal(metav1.ConditionTrue), "%v", db.Status.Altered)
		Expect(db.Status.Altered).To(BeEmpty())
		Expect(backupsIn()).To(Equal(before))
	})

	It("doesn't take what chorister took away itself for a change of somebody else when the database is wanted again", func() {
		bucket := cluster.Spec.DatabaseBackups.DeepCopy()
		noBucket()
		look()
		edit("bert", sgClusterGVK, set("instances", int64(7)))
		db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		cluster.Spec.DatabaseBackups = bucket
		Expect(c.Update(ctx, cluster)).To(Succeed())
		look()
		Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", true, "spec.instances")))
		sg, err := read(sgClusterGVK)
		Expect(err).NotTo(HaveOccurred())
		_, has, _ := unstructured.NestedSlice(sg.Object, "spec", "configurations", "backups")
		Expect(has).To(BeTrue())
	})

	It("keeps nothing in the status from which a password could be guessed that somebody wrote into such an object", func() {
		const password = "Winter26"
		containers := func(password string) []any {
			return []any{map[string]any{"name": "sidecar", "image": "example.com/sidecar", "env": []any{map[string]any{"name": "PGPASSWORD", "value": password}}}}
		}
		content := func(sg *unstructured.Unstructured) map[string]any { return map[string]any{"spec": sg.Object["spec"]} }
		// Whoever tries passwords may know all else that is there.
		cantBeGuessed := func() {
			GinkgoHelper()
			sg, err := read(sgClusterGVK)
			Expect(err).NotTo(HaveOccurred())
			tries := append(make([]string, 0, 7), password, shortHash(password), shortHash(containers(password)))
			for _, c := range []map[string]any{content(sg), filledIn(sg, map[string]any{"spec": ofStackGres(db, sgClusterGVK, map[string]any{}).Object["spec"]})} {
				tries = append(tries, shortHash(c), shortHash(c, string(sg.GetUID())))
			}
			status, err := json.Marshal(db.Status)
			Expect(err).NotTo(HaveOccurred())
			for _, one := range tries {
				Expect(string(status)).NotTo(ContainSubstring(one))
			}
		}
		withPassword := func(password string) func(map[string]any) {
			return func(spec map[string]any) { spec["pods"].(map[string]any)["customContainers"] = containers(password) }
		}
		change := HaveField("Fields", ConsistOf(ContainSubstring("spec.pods.customContainers")))
		live := func(is bool) {
			GinkgoHelper()
			db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
			if !is {
				db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now()}, &metav1.Time{Time: time.Now().Add(1000 * time.Hour)}
			}
			Expect(c.Status().Update(ctx, db)).To(Succeed())
		}

		By("which chorister leaves there, because it doesn't declare this field")
		live(true)
		edit("anna", sgClusterGVK, withPassword(password))
		look()
		Expect(db.Status.Altered).To(ContainElement(HaveField("Kind", "SGCluster")))
		cantBeGuessed()
		db.Status.Altered = nil
		delete(db.Status.StackGres, "SGCluster/"+sgClusterName(db)+filledInKey) // As if chorister saw it for the first time.
		live(true)
		look()
		live(false)
		Expect(look().Status).To(Equal(metav1.ConditionTrue), "%v", db.Status.Altered)
		cantBeGuessed()

		By("and sees another one")
		edit("bert", sgClusterGVK, withPassword("Summer27"))
		look()
		Expect(db.Status.Altered).To(ConsistOf(And(change, HaveField("By", ContainSubstring("bert")))))
		cantBeGuessed()
		edit("bert", sgClusterGVK, withPassword(password))
		look()
		Expect(db.Status.Altered).To(HaveEach(HaveField("PutBack", true)))

		By("with the status of an earlier version")
		db.Status.Altered = nil
		sg, err := read(sgClusterGVK)
		Expect(err).NotTo(HaveOccurred())
		key := "SGCluster/" + sgClusterName(db)
		db.Status.StackGres[key+leftKey] = shortHash(content(sg), string(sg.GetUID()))
		db.Status.StackGresFields[key+leftKey]["spec.pods.customContainers"] = shortHash(containers(password))
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(db.Status.Altered).To(BeEmpty())
		cantBeGuessed()
		field, old := "spec.pods.customContainers", map[string]any{"spec": map[string]any{"pods": map[string]any{"customContainers": containers(password)}}}
		db.Status.StackGres["SGCluster/x"], db.Status.StackGresFields["SGCluster/x"] = shortHash(old)+" 1", map[string]string{field: shortHash(containers(password))}
		r.compareMade(ctx, db, sg, "x", "1", old, nil)
		Expect(db.Status.Altered).To(BeEmpty())
		Expect(db.Status.StackGres["SGCluster/x"]).To(HaveSuffix(" 1"))
		cantBeGuessed()
		Expect(db.Status.StackGres["SGCluster/x"]).NotTo(ContainSubstring(shortHash(old)))
		delete(db.Status.StackGres, "SGCluster/x")

		By("with another key")
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		look()
		Expect(db.Status.Altered).To(BeEmpty())
		vouch.Use([]byte("and one more for this, 32 bytes long"))
		edit("carl", sgClusterGVK, set("instances", int64(7)))
		look()
		Expect(db.Status.Altered).To(ConsistOf(changedIt("carl", false, "spec.instances")))
	})

	It("says that whoever changes something after chorister got another key may have put it right", func() {
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		Expect(look()).To(HaveField("Status", metav1.ConditionTrue))
		edit("anna", sgScriptGVK, func(spec map[string]any) { spec["continueOnError"] = true })
		look()
		Expect(db.Status.Altered).To(ConsistOf(HaveField("By", And(ContainSubstring("anna"), Not(ContainSubstring(perhapsRight))))))
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		look()

		By("carl putting right what anna did")
		edit("carl", sgScriptGVK, func(spec map[string]any) { delete(spec, "continueOnError") })
		for range 2 {
			look()
			Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGScript"), HaveField("PutBack", false), HaveField("By", ContainSubstring(perhapsRight)))))
		}
		was := db.Status.DeepCopy()
		aPast()
		look()
		Expect(&db.Status).To(Equal(was))
	})

	DescribeTable("says of what StackGres filled in, too, that whoever changes it after another key may have put it right", func(isFound, isNew bool) {
		version := "1"
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "main"}}
		look := func(by, password string, instances int64) {
			sg := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"instances": instances, "pods": map[string]any{
				"customContainers": []any{map[string]any{"name": "x", "env": []any{map[string]any{"name": "DATABASE_PASSWORD", "value": password}}}}}}}}
			sg.SetGroupVersionKind(sgClusterGVK)
			sg.SetName("pay-main")
			sg.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: by, Time: ptr.To(metav1.Unix(1700000000, 0)), FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:instances":{},"f:pods":{"f:customContainers":{}}}}`)}}})
			r.compareMade(ctx, db, sg, sg.GetName()+filledInKey, version, map[string]any{"spec": sg.Object["spec"]}, nil)
		}
		about := func(by string, doubt bool) {
			GinkgoHelper()
			Expect(db.Status.Altered).To(ConsistOf(And(HaveField("PutBack", false), HaveField("By", And(ContainSubstring(`"`+by+`"`), WithTransform(func(by string) bool { return strings.HasSuffix(by, perhapsRight) }, Equal(doubt)))))))
		}
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		look("stackgres", "made-up-1", 1)
		Expect(db.Status.Altered).To(BeEmpty())
		if isFound {
			look("anna", "made-up-2", 1)
			about("anna", false)
		}
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		look("anna", "made-up-2", 1)
		look("anna", "made-up-2", 1)
		if isFound {
			about("anna", true)
		} else {
			Expect(db.Status.Altered).To(BeEmpty())
			look("bert", "made-up-2", 2)
			about("bert", false) // Nothing has to be a secret for that.
			look("anna", "made-up-2", 1)
			Expect(db.Status.Altered).To(ConsistOf(HaveField("PutBack", true)))
		}
		if isNew {
			version = "2"
			look("stackgres", "made-up-2", 3)
			about("stackgres", false)
			look("stackgres", "made-up-2", 3)
			Expect(db.Status.Altered).To(ConsistOf(HaveField("PutBack", true)))
			look("dora", "made-up-1", 3)
			about("dora", false) // What the new version made is right since then.
			return
		}
		look("carl", "made-up-1", 1)
		about("carl", true)
		was := db.Status.DeepCopy()
		aPast()
		look("carl", "made-up-1", 1)
		Expect(&db.Status).To(Equal(was))
		forgetMade(db, sgClusterGVK.Kind+"/pay-main")
		Expect(db.Status.StackGresFields).To(BeEmpty())
		db.Status.Altered = nil
		look("stackgres", "made-up-4", 1)
		look("dora", "made-up-1", 1)
		about("dora", false)
	},
		Entry("when it was found before, until chorister makes another one", true, false),
		Entry("when chorister had not looked yet, until it makes another one", false, false),
		Entry("when chorister had not looked yet, until there is another version of StackGres", false, true),
	)

	It("says that nobody knows what somebody changed in a field that can be a secret before chorister looked with another key", func() {
		containers := func(password string) func(map[string]any) {
			return func(spec map[string]any) {
				spec["pods"].(map[string]any)["customContainers"] = []any{map[string]any{"name": "x", "env": []any{map[string]any{"name": "DATABASE_PASSWORD", "value": password}}}}
			}
		}
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		about := func(kind string) string { return "Nobody knows whether these still say what they should: " + kind }
		Expect(look()).To(HaveField("Status", metav1.ConditionTrue))
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		edit("anna", sgScriptGVK, func(spec map[string]any) { spec["continueOnError"] = true })
		says := look()
		Expect(db.Status.Altered).To(BeEmpty())
		Expect(says).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", reasonNotCompared), HaveField("Message", ContainSubstring(about("SGScript ")))))
		began, _ := notComparedSince(db)
		Expect(began).NotTo(BeNil())
		look()
		was := db.Status.DeepCopy()
		aPast()
		Expect(look()).To(Equal(says))
		Expect(&db.Status).To(Equal(was))

		By("and finds it from then on")
		edit("bert", sgScriptGVK, func(spec map[string]any) { spec["continueOnError"] = false })
		edit("bert", sgClusterGVK, containers("made-up-1"))
		look()
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGScript"), HaveField("By", ContainSubstring("bert"))), And(HaveField("Kind", "SGCluster"), HaveField("By", ContainSubstring("bert")))))
		Expect(meta.FindStatusCondition(db.Status.Conditions, conditionAsWritten).Message).To(ContainSubstring(about("SGScript ")))

		By("and doesn't call that right because of one more key")
		vouch.Use([]byte("and one more for this, 32 bytes long"))
		for range 3 {
			Expect(look()).To(HaveField("Status", metav1.ConditionFalse))
			Expect(db.Status.Altered).To(ConsistOf(
				And(HaveField("Kind", "SGScript"), HaveField("PutBack", false), HaveField("By", HaveSuffix(perhapsRight))),
				And(HaveField("Kind", "SGCluster"), HaveField("PutBack", false), HaveField("By", Not(ContainSubstring(perhapsRight)))))) // What chorister left has no secret in it.
		}
		edit("carl", sgClusterGVK, containers("made-up-2"))
		look()
		Expect(db.Status.Altered).To(ContainElement(And(HaveField("Kind", "SGCluster"), HaveField("PutBack", false), HaveField("By", ContainSubstring("carl")))))

		By("until chorister goes on")
		db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		look()
		now, _ := notComparedSince(db)
		Expect(now).To(BeNil())
	})

	It("isn't confused by another key while chorister runs the database", func() {
		db.Status.Lifecycle, db.Status.ArchivedAt, db.Status.DeletableAfter = lifecycleActive, nil, nil
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		look()
		Expect(db.Status.Altered).To(BeEmpty())
		vouch.Use([]byte("and one more for this, 32 bytes long"))
		script, err := read(sgScriptGVK)
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Delete(ctx, script)).To(Succeed())
		look()
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGScript"), HaveField("Fields", ConsistOf(allDeleted)))))
	})

	DescribeTable("says of what somebody took away whether it can have been chorister", func(err error, by string) {
		noBucket()
		counts := &saves{Client: c}
		no := refusesUpdate{counts, err}
		Expect(through(no)).NotTo(Succeed())
		aPast()
		counts.times = 0
		Expect(through(no)).NotTo(Succeed())
		Expect(counts.times).To(BeZero(), "each look would have the next one come at once")
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		Expect(db.Status.Altered).To(BeEmpty())
		edit("bert", sgClusterGVK, func(spec map[string]any) { delete(spec, "instances") })
		for range 2 {
			Expect(through(no)).NotTo(Succeed())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			Expect(db.Status.Altered).To(ConsistOf(And(changedIt("", false, "spec.instances"), HaveField("By", by), HaveField("Earlier", BeEmpty()))))
			aPast()
		}
	},
		Entry("when what it wanted to write was refused", apierrors.NewForbidden(sgClusters, "pay-main", errors.New("no")), nameless),
		Entry("when it got no answer", errors.New("connection reset by peer"), writtenOrNot),
	)

	DescribeTable("is compared also as long as something else fails", func(begin func(), fails func() client.Client) {
		begin()
		bad := fails()
		Expect(through(bad)).NotTo(Succeed())
		edit("bert", sgInstanceProfileGVK, set("cpu", "64"))
		edit("bert", sgClusterGVK, set("sgInstanceProfile", "huge"))
		Expect(through(bad)).To(MatchError(ContainSubstring("webhook")))
		edit("carl", sgClusterGVK, set("instances", int64(7)))
		for range 2 {
			Expect(through(bad)).To(MatchError(ContainSubstring("webhook")))
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGInstanceProfile"), HaveField("Fields", ConsistOf("spec.cpu")), HaveField("By", ContainSubstring("bert"))),
				And(changedIt("carl", false, "spec.sgInstanceProfile", "spec.instances"), HaveField("By", ContainSubstring("bert")))))
			Expect(meta.FindStatusCondition(db.Status.Conditions, conditionAsWritten)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("carl"))))
			aPast()
		}
	},
		Entry("in the archive, when a webhook of StackGres is away", noBucket, func() client.Client {
			return refusesUpdate{c, apierrors.NewInternalError(errors.New("failed calling webhook"))}
		}),
		Entry("when it is being deleted", func() { Expect(c.Delete(ctx, db)).To(Succeed()) }, func() client.Client { return noBackups{c} }),
	)

	It("doesn't take what chorister writes for another change of an object whose labels are gone", func() {
		object, err := read(sgClusterGVK)
		Expect(err).NotTo(HaveOccurred())
		object.SetLabels(nil)
		Expect(c.Update(ctx, object, client.FieldOwner("emil"))).To(Succeed())
		look()
		found := slices.Clone(db.Status.Altered)
		Expect(found).To(ConsistOf(HaveField("Fields", HaveEach(HavePrefix(labelsPath)))))
		noBucket()
		look()
		Expect(db.Status.Altered).To(HaveLen(1))
		db.Status.Altered[0].Version = found[0].Version
		Expect(db.Status.Altered).To(Equal(found))
	})

	It("doesn't take what chorister wrote without an answer for a change of who comes next", func() {
		Expect(gives(losesAnswer{c, true}, 4242)).NotTo(Succeed())
		edit("bert", sgClusterGVK, set("instances", int64(7)))
		look()
		Expect(db.Status.Altered).To(ConsistOf(changedIt("bert", false, "spec.instances")))
	})

	It("accuses nobody when chorister doesn't get the answer to what it wrote", func() {
		Expect(gives(losesAnswer{c, true}, 4242)).To(MatchError(ContainSubstring("reset by peer")))
		Expect(look()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", reasonAsLeft)))
		Expect(gives(losesAnswer{c, false}, 4243)).To(MatchError(ContainSubstring("reset by peer")))
		Expect(look()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", reasonAsLeft)))
		Expect(db.Status.Altered).To(BeEmpty())
		edit("anna", sgClusterGVK, func(spec map[string]any) { spec["instances"] = int64(7) })
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
		Expect(gives(c, 4244)).To(Succeed())
		Expect(c.Status().Update(ctx, db)).To(Succeed())
		look()
		Expect(db.Status.Altered).To(ConsistOf(HaveField("Fields", ConsistOf("spec.instances"))))
	})

	// longAgo has chorister's last attempt to write the SGCluster be so long ago that it isn't on its way any more.
	longAgo := func() {
		GinkgoHelper()
		key := "SGCluster/pay-main" + leftKey
		pair, _, is := strings.Cut(db.Status.StackGres[key], unanswered)
		if !is {
			return // It knows already what became of it.
		}
		db.Status.StackGres[key] = pair + unanswered + strconv.FormatInt(time.Now().Add(-askedFor-time.Minute).Unix(), 10)
		Expect(c.Status().Update(ctx, db)).To(Succeed())
	}
	bucketBack := func() {
		GinkgoHelper()
		Expect(c.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		cluster.Spec.DatabaseBackups = &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: "https://s3.example.com", CredentialsSecret: "bucket"}
		Expect(c.Update(ctx, cluster)).To(Succeed())
	}
	takesBackups := func(spec map[string]any) { delete(spec["configurations"].(map[string]any), "backups") }

	DescribeTable("says that somebody took the backups away after chorister failed to and doesn't want to any more", func(err error, changed, isUnknown bool) {
		if changed {
			edit("anna", sgClusterGVK, set("instances", int64(7)))
			look()
		}
		noBucket()
		Expect(through(refusesUpdate{c, err})).NotTo(Succeed())
		bucketBack()
		look()
		if isUnknown {
			longAgo()
		}
		look()
		before := db.Status.DeepCopy() // The fake client gives each write another version.
		aPast()
		look()
		Expect(db.Status).To(Equal(*before))
		for _, noted := range db.Status.StackGresFields["SGCluster/pay-main"+leftKey] {
			Expect(noted).NotTo(ContainSubstring(orLeft))
		}
		if changed {
			Expect(db.Status.Altered).To(ConsistOf(changedIt("anna", false, "spec.instances")))
			edit("bert", sgClusterGVK, takesBackups)
			_, err := lookHeld(ctx, c, db)
			Expect(err).NotTo(HaveOccurred())
			Expect(db.Status.Altered).To(ConsistOf(changedIt("", false, "spec.instances", "spec.configurations.backups")))
			return
		}
		Expect(db.Status.Altered).To(BeEmpty())
		edit("bert", sgClusterGVK, takesBackups)
		_, err = lookHeld(ctx, c, db)
		Expect(err).NotTo(HaveOccurred())
		Expect(db.Status.Altered).To(ConsistOf(And(changedIt("", false, "spec.configurations.backups"), HaveField("By", nameless))))
	},
		Entry("after a conflict", apierrors.NewConflict(sgClusters, "pay-main", errors.New("somebody wrote it")), false, false),
		Entry("after a webhook refused it", apierrors.NewForbidden(sgClusters, "pay-main", errors.New("no")), false, false),
		Entry("without an answer", errors.New("connection reset by peer"), false, true),
		Entry("after a webhook refused it, with another change before", apierrors.NewForbidden(sgClusters, "pay-main", errors.New("no")), true, false),
		Entry("without an answer, with another change before", errors.New("connection reset by peer"), true, true),
	)

	DescribeTable("accuses nobody for what it wrote without an answer, whenever it hears of that", func(before bool) {
		if before {
			edit("anna", sgClusterGVK, set("instances", int64(7)))
			look()
		}
		noBucket()
		Expect(through(losesAnswer{c, true})).NotTo(Succeed())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		longAgo()
		bucketBack()
		for range 2 {
			look()
			if before {
				Expect(db.Status.Altered).To(ConsistOf(changedIt("anna", false, "spec.instances")))
			} else {
				Expect(db.Status.Altered).To(BeEmpty())
			}
		}
	}, Entry("alone", false), Entry("with a change of somebody else before", true))

	It("counts an earlier write without an answer when the next one is refused", func() {
		noBucket()
		Expect(through(refusesUpdate{c, errors.New("connection reset by peer")})).NotTo(Succeed())
		Expect(through(refusesUpdate{c, apierrors.NewConflict(sgClusters, "pay-main", errors.New("somebody wrote it"))})).NotTo(Succeed())
		bucketBack()
		edit(ourName(), sgClusterGVK, takesBackups) // Now it arrives.
		look()
		Expect(db.Status.Altered).To(BeEmpty())
	})

	It("doesn't keep an attempt of an earlier version of chorister, which has no time", func() {
		noBucket()
		Expect(through(refusesUpdate{c, apierrors.NewForbidden(sgClusters, "pay-main", errors.New("no"))})).NotTo(Succeed())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		key := "SGCluster/pay-main" + leftKey
		pair := partsOf(db.Status.StackGres[key]).hashes
		for _, old := range []string{pair, pair + ",refused"} {
			db.Status.StackGres[key] = old
			there, err := read(sgClusterGVK)
			Expect(err).NotTo(HaveOccurred())
			Expect(isLeft(db, "SGCluster/pay-main", there)).To(BeTrue())
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			bucketBack()
			look()
			Expect(db.Status.Altered).To(BeEmpty())
			Expect(db.Status.StackGres[key]).NotTo(ContainSubstring(orLeft))
		}
	})

	It("says that somebody deleted the storage after chorister failed to and doesn't want to any more, also if the key of the bucket is gone", func() {
		noBucket()
		Expect(through(deletes{c, func(client.Object) {}, apierrors.NewForbidden(sgClusters, "pay-main", errors.New("no"))})).NotTo(Succeed())
		bucketBack()
		Expect(c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: "bucket"}})).To(Succeed())
		look()
		Expect(db.Status.StackGres).NotTo(HaveKey("SGObjectStorage/pay-main" + goesKey))
		storage, err := read(sgObjectStorageGVK)
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Delete(ctx, storage)).To(Succeed())
		look()
		Expect(db.Status.Altered).To(ContainElement(And(HaveField("Kind", "SGObjectStorage"), HaveField("PutBack", false), HaveField("Fields", ConsistOf(allDeleted)))))
	})
})
