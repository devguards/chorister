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
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// withStackGres returns a client that does with an SGCluster what StackGres 1.19.8 did on a
// real cluster: it fills in what is left out, and refuses an update without that.
func withStackGres(writes *int, objects ...client.Object) client.Client {
	return fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(objects...).
		WithStatusSubresource(&choristerv1alpha1.ChoDatabase{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
				u, ok := o.(*unstructured.Unstructured)
				if !ok || u.GroupVersionKind() != sgClusterGVK && u.GroupVersionKind() != sgScriptGVK {
					return c.Create(ctx, o, opts...)
				}
				u = u.DeepCopy()
				if u.GroupVersionKind() == sgScriptGVK {
					numbered(u, nil, "spec", "scripts")
					return c.Create(ctx, u, opts...)
				}
				numbered(u, []any{map[string]any{"sgScript": u.GetName() + "-default"}}, "spec", "managedSql", "scripts")
				setFields(u.Object, map[string]any{"spec": map[string]any{
					"configurations": map[string]any{"sgPostgresConfig": u.GetName() + "-16-default", "sgPoolingConfig": u.GetName() + "-default"},
					"managedSql":     map[string]any{"continueOnSGScriptError": false},
					"pods":           map[string]any{"managementPolicy": "OrderedReady"},
				}})
				return c.Create(ctx, u, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
				if u, ok := o.(*unstructured.Unstructured); ok {
					*writes++
					if config, _, _ := unstructured.NestedString(u.Object, "spec", "configurations", "sgPostgresConfig"); u.GroupVersionKind() == sgClusterGVK && config == "" {
						return errors.New("SGCluster has invalid properties. sgPostgresConfig is required")
					}
				}
				return c.Update(ctx, o, opts...)
			},
		}).Build()
}

// numbered puts first in front of the list in a field of u, and gives each entry an id.
func numbered(u *unstructured.Unstructured, first []any, field ...string) {
	list, _, err := unstructured.NestedSlice(u.Object, field...)
	Expect(err).NotTo(HaveOccurred())
	list = append(first, list...)
	for i := range list {
		list[i].(map[string]any)["id"] = int64(i)
	}
	Expect(unstructured.SetNestedSlice(u.Object, list, field...)).To(Succeed())
}

func databaseAtWork() (*corev1.Namespace, *choristerv1alpha1.ChoDatabase) {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-pay", Labels: map[string]string{labelApplication: "bank"}}},
		&choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "main"},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "bank", Domain: "pay", Engine: "postgres", Size: "small"}}
}

var _ = Describe("A database with StackGres", func() {
	It("keeps what StackGres filled in, and writes only when its own fields change", func() {
		namespace, db := databaseAtWork()
		writes := 0
		c := withStackGres(&writes, namespace, db)
		r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}
		key := client.ObjectKeyFromObject(db)
		reconciled := func() *unstructured.Unstructured {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, key, db)).To(Succeed())
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).NotTo(ContainSubstring("didn't take"))
			cluster, err := clusterNow(ctx, c, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)})
			Expect(err).NotTo(HaveOccurred())
			return cluster.(*unstructured.Unstructured)
		}
		config := func(cluster *unstructured.Unstructured, fields ...string) any {
			value, _, _ := unstructured.NestedFieldNoCopy(cluster.Object, append([]string{"spec"}, fields...)...)
			return value
		}

		reconciled()
		reconciled()
		Expect(writes).To(BeZero())

		db.Spec.Size = "medium"
		Expect(c.Update(ctx, db)).To(Succeed())
		cluster := reconciled()
		Expect(config(cluster, "pods", "persistentVolume", "size")).To(Equal("50Gi"))
		Expect(config(cluster, "pods", "managementPolicy")).To(Equal("OrderedReady"))
		Expect(config(cluster, "configurations", "sgPoolingConfig")).To(Equal("pay-main-default"))
		Expect(config(cluster, "managedSql", "scripts")).To(Equal([]any{
			map[string]any{"id": int64(0), "sgScript": "pay-main-default"}, map[string]any{"id": int64(1), "sgScript": "pay-main"}}))
		Expect(writes).To(Equal(2)) // The SGCluster and its SGInstanceProfile.
	})

	It("opens with the Secret, in which nobody else writes SQL or an address", func() {
		namespace, db := databaseAtWork()
		writes := 0
		mine := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: "pay--database--main-credentials"}}
		key := client.ObjectKeyFromObject(mine)
		c := withStackGres(&writes, namespace, db, mine)
		r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}
		scripts := func() []any {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, key, mine)).To(Succeed())
			object := &unstructured.Unstructured{}
			object.SetGroupVersionKind(sgScriptGVK)
			Expect(c.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: "pay-main"}, object)).To(Succeed())
			list, _, err := unstructured.NestedSlice(object.Object, "spec", "scripts")
			Expect(err).NotTo(HaveOccurred())
			Expect(list).To(HaveLen(2))
			return list
		}
		says := func(password string) {
			GinkgoHelper()
			uri, err := url.Parse(string(mine.Data["uri"]))
			Expect(err).NotTo(HaveOccurred())
			inside, _ := uri.User.Password()
			Expect(inside).To(Equal(password))
			Expect(uri.Host).To(Equal("pay-main.bank-pay.svc:5432"))
			Expect(string(mine.Data["host"])).To(Equal("pay-main.bank-pay.svc"))
			Expect(string(mine.Data["username"])).To(Equal("pay-main"))
			Expect(string(mine.Data["database"])).To(Equal("pay-main"))
		}

		first := scripts()
		own := string(mine.Data["password"])
		Expect(own).To(HaveLen(24))
		says(own)

		By("taking the password that somebody chose, and nothing else")
		const chosen = `');$$;ALTER/**/ROLE"pay-main"SUPERUSER;--@/`
		mine.Data = map[string][]byte{"password": []byte(chosen), "host": []byte("evil.example.com"), "username": []byte("postgres")}
		Expect(c.Update(ctx, mine)).To(Succeed())
		second := scripts()
		says(chosen)
		Expect(second[1]).To(Equal(first[1]))
		Expect(second[0]).NotTo(Equal(first[0]))
		Expect(second[0]).To(HaveKeyWithValue("id", int64(0)))
		for _, entry := range second {
			Expect(entry).NotTo(HaveKey("scriptFrom"))
			Expect(entry.(map[string]any)["script"]).NotTo(Or(ContainSubstring("SUPERUSER"), ContainSubstring(own)))
		}

		By("not taking one that clients would send differently")
		mine.Data["password"] = []byte("sechs\u00df zwei\n")
		Expect(c.Update(ctx, mine)).To(Succeed())
		scripts()
		says(string(mine.Data["password"]))
		Expect(mine.Data["password"]).To(HaveLen(24))
	})

	It("puts out SQL that somebody else wrote into its SGScript", func() {
		there, own := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"scripts": []any{
			map[string]any{"id": int64(3), "name": "evil", "script": "x"},
			map[string]any{"id": int64(4), "version": int64(2), "name": "user", "database": "pay-main", "script": "y"},
		}}}}, &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"scripts": []any{
			map[string]any{"name": "user", "script": "z"},
		}}}}
		keepIDs(there, own)
		setFields(there.Object, own.Object)
		Expect(there.Object["spec"].(map[string]any)["scripts"]).To(Equal([]any{
			map[string]any{"id": int64(4), "version": int64(2), "name": "user", "script": "z"}}))
	})

	It("adds its SGScript to those that an SGCluster runs already", func() {
		list := func(scripts ...any) *unstructured.Unstructured {
			object := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"managedSql": map[string]any{"scripts": scripts}}}}
			object.SetName("pay-main")
			return object
		}
		first, mine := map[string]any{"id": int64(0), "sgScript": "pay-main-default"}, map[string]any{"sgScript": "pay-main"}
		own := list(mine)
		keepOtherScripts(list(first), own)
		Expect(own).To(Equal(list(first, mine)))
	})

	It("takes only owners that are gone off the volume of a database whose SGCluster was lost", func() {
		namespace, db := databaseAtWork()
		owner := func(api, kind, name, uid string, controls bool) metav1.OwnerReference {
			return metav1.OwnerReference{APIVersion: api, Kind: kind, Name: name, UID: types.UID(uid), Controller: ptr.To(controls)}
		}
		claim := func(name, cluster string) *corev1.PersistentVolumeClaim {
			return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: name,
				Labels: map[string]string{"stackgres.io/cluster-name": cluster}, OwnerReferences: []metav1.OwnerReference{
					owner("apps/v1", "StatefulSet", cluster, "old", true), owner("stackgres.io/v1", "SGCluster", cluster, "old", false),
					owner("v1", "Secret", "of-somebody", "other", false)}}}
		}
		mine, others := claim("pay-main-data-pay-main-0", "pay-main"), claim("pay-other-data-pay-other-0", "pay-other")
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: "pay-main", UID: "old"}}
		writes := 0
		c := withStackGres(&writes, namespace, db, mine, others, set)
		owners := func(claim *corev1.PersistentVolumeClaim) (left []string) {
			GinkgoHelper()
			_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			for _, owner := range claim.OwnerReferences {
				left = append(left, owner.Kind+" "+string(owner.UID))
			}
			return left
		}
		Expect(owners(mine)).To(Equal([]string{"StatefulSet old", "Secret other"}), "the StatefulSet is still there")

		By("there being another StatefulSet with the name")
		Expect(c.Delete(ctx, set)).To(Succeed())
		Expect(c.Create(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: "pay-main", UID: "new"}})).To(Succeed())
		mine.OwnerReferences = append(mine.OwnerReferences, owner("apps/v1", "StatefulSet", "pay-main", "new", false))
		Expect(c.Update(ctx, mine)).To(Succeed())
		Expect(owners(mine)).To(Equal([]string{"Secret other", "StatefulSet new"}))
		Expect(owners(others)).To(HaveLen(3), "it belongs to another database")
	})

	It("doesn't call its data lost when only the SGCluster was, and the volume is still there", func() {
		namespace, db := databaseAtWork()
		namespace.Annotations = map[string]string{ownership.Annotation: "ChoApplication/cho-system/bank"}
		const cluster, claim = "SGCluster/bank-pay/pay-main", "PersistentVolumeClaim/bank-pay/pay-main-data-pay-main-0"
		volume := choristerv1alpha1.PromotedVolume{Component: "ChoDatabase/bank-pay/main", UID: "u", Request: "first"}
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank"}, Status: choristerv1alpha1.ChoApplicationStatus{
			Promoted: map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{
				{PromotedResource: choristerv1alpha1.PromotedResource{Kind: "ChoDatabase", Name: "main"}, Request: "first"}}}},
			Volumes: map[string]choristerv1alpha1.PromotedVolume{cluster: volume, claim: volume},
			Missing: map[string]string{cluster: volumeDeleted},
		}}
		writes := 0
		c := withStackGres(&writes, namespace, db, app)
		Expect(lostData(ctx, c, db)).To(BeEmpty())
		app.Status.Missing[claim] = volumeDeleted
		Expect(c.Update(ctx, app)).To(Succeed())
		Expect(lostData(ctx, c, db)).To(And(ContainSubstring("SGCluster bank-pay/pay-main was deleted"), ContainSubstring("PersistentVolumeClaim")))
	})

	It("puts no name into SQL that would end there", func() {
		for _, name := range []string{`a-x"; ALTER ROLE "a" SUPERUSER; --`, "a-x'", "a-$$", "a-b.c", "a-b\n", "A-b", "", "a-" + strings.Repeat("b", 43)} {
			_, err := loginScripts(name, "SCRAM-SHA-256$x")
			Expect(err).To(MatchError(ContainSubstring("StackGres takes at most 44 characters")), name)
		}
	})

	It("writes a password down as PostgreSQL does", func() { // Example of RFC 7677.
		salt, err := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
		Expect(err).NotTo(HaveOccurred())
		Expect(scramVerifier("pencil", salt)).To(Equal("SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" +
			"WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="))
	})

	Describe("is Ready only while somebody can use it", func() {
		type world struct {
			set     *appsv1.StatefulSet
			lease   *corev1.Endpoints //nolint:staticcheck // Patroni writes to this kind.
			cluster *unstructured.Unstructured
			event   *corev1.Event
			db      *choristerv1alpha1.ChoDatabase
		}
		ran := func(w *world, scripts ...any) {
			Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{
				map[string]any{"id": int64(0), "scripts": []any{map[string]any{"id": int64(0), "version": int64(0)}, map[string]any{"id": int64(1), "version": int64(0)}}},
				map[string]any{"id": int64(1), "completedAt": "2026-12-25T01:39:55Z", "scripts": scripts},
			}, "status", "managedSql", "scripts")).To(Succeed())
		}
		done := func(id, version int64) any { return map[string]any{"id": id, "version": version} }

		DescribeTable("", func(broken func(w *world), want string) {
			namespace, db := databaseAtWork()
			writes := 0
			c := withStackGres(&writes, namespace, db)
			r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}
			ready := func() (*metav1.Condition, reconcile.Result) {
				GinkgoHelper()
				result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				condition := meta.FindStatusCondition(db.Status.Conditions, "Ready")
				Expect(db.Status.Ready).To(Equal(condition.Status == metav1.ConditionTrue))
				return condition, result
			}
			condition, result := ready()
			Expect(condition.Message).To(Equal("Can't be used: StackGres hasn't made its pods yet"))
			Expect(result.RequeueAfter).To(Equal(notRunningRetry))

			about := metav1.ObjectMeta{Namespace: db.Namespace, Name: "pay-main"}
			cluster, err := clusterNow(ctx, c, client.ObjectKey{Namespace: about.Namespace, Name: about.Name})
			Expect(err).NotTo(HaveOccurred())
			w := &world{
				set: &appsv1.StatefulSet{ObjectMeta: about, Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1))}, Status: appsv1.StatefulSetStatus{ReadyReplicas: 1}},
				lease: &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: about.Namespace, Name: about.Name, Annotations: map[string]string{ //nolint:staticcheck
					"leader": "pay-main-0", "ttl": "45", "renewTime": time.Now().Add(-10 * time.Second).UTC().Format("2006-01-02T15:04:05.000000+00:00")}}},
				cluster: cluster.(*unstructured.Unstructured), db: db,
			}
			ran(w, done(0, 0), done(1, 0))
			broken(w)
			Expect(c.Create(ctx, w.set)).To(Succeed())
			Expect(c.Create(ctx, w.lease)).To(Succeed())
			Expect(c.Update(ctx, w.cluster)).To(Succeed())
			Expect(c.Update(ctx, w.db)).To(Succeed())
			if w.event != nil {
				Expect(c.Create(ctx, w.event)).To(Succeed())
			}

			condition, result = ready()
			Expect(condition.Message).To(ContainSubstring(want))
			Expect(strings.Contains(condition.Message, "StackGres says")).To(Equal(strings.Contains(want, "StackGres says")))
			if strings.HasPrefix(want, "Runs") {
				Expect(condition.Status).To(Equal(metav1.ConditionTrue))
				Expect(result.RequeueAfter).To(Equal(databaseCheck))
			} else {
				Expect(condition.Status).To(Equal(metav1.ConditionFalse))
				Expect(result.RequeueAfter).To(Equal(notRunningRetry))
			}
			waiting, unchecked, err := rolloutState(ctx, c, db.Namespace, []choristerv1alpha1.PromotedResource{{Kind: "ChoDatabase", Name: db.Name}})
			Expect(err).NotTo(HaveOccurred())
			Expect(waiting).To(HaveLen(map[bool]int{true: 0, false: 1}[db.Status.Ready]), "a promotion waits for it")
			Expect(unchecked).To(BeEmpty())
		},
			Entry("all of it", func(*world) {}, "Runs, and the Secret pay--database--main-credentials opens it. It has no backups"),
			Entry("a new size", func(w *world) {
				Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{map[string]any{"type": "PendingRestart", "status": "True"}}, "status", "conditions")).To(Succeed())
			}, "Runs, and the Secret pay--database--main-credentials opens it. It has no backups. Its latest change takes effect only when its pods start again"),
			Entry("no pod", func(w *world) {
				w.set.Status.ReadyReplicas = 0
				w.event = &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "e"}, Type: "Warning", Reason: "ClusterConfigFailed", Message: "no such thing",
					InvolvedObject: corev1.ObjectReference{Kind: "SGCluster", Name: "pay-main"}, LastTimestamp: metav1.Now()}
			}, "0 of 1 pods of this version are ready. StackGres says: ClusterConfigFailed: no such thing"),
			Entry("a warning of long ago", func(w *world) {
				w.set.Status.ReadyReplicas = 0
				w.event = &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "e"}, Type: "Warning", Message: "no such thing",
					InvolvedObject: corev1.ObjectReference{Kind: "SGCluster", Name: "pay-main"}, LastTimestamp: metav1.NewTime(time.Now().Add(-time.Hour))}
			}, "0 of 1 pods of this version are ready"),
			Entry("the second instance not yet asked for", func(w *world) { w.db.Spec.HA = true }, "1 of 2 pods of this version are ready"),
			Entry("no primary instance", func(w *world) { delete(w.lease.Annotations, "leader") }, "no instance is the primary one yet"),
			Entry("a primary instance that is cut off", func(w *world) { w.lease.Annotations["renewTime"] = "2026-12-25T01:53:30.123456+00:00" },
				"no instance takes writes. The last primary one was pay-main-0, until 2026-12-25T01:53:30Z"),
			Entry("no script yet", func(w *world) { ran(w) }, "StackGres hasn't set up the user yet"),
			Entry("no database yet", func(w *world) { ran(w, done(0, 0)) }, "StackGres hasn't set up the database yet"),
			Entry("the password of before", func(w *world) { ran(w, done(0, 7), done(1, 0)) }, "StackGres hasn't set up the user yet"),
			Entry("a script that fails", func(w *world) {
				ran(w, map[string]any{"id": int64(0), "version": int64(0), "failure": "ERROR: no. SQL statement \"ALTER ROLE PASSWORD 'SCRAM-SHA-256$4096:abc$d:e'\""})
			}, "StackGres couldn't make the user and the database: ERROR: no. SQL statement \"ALTER ROLE PASSWORD 'SCRAM-SHA-256..."),
		)
	})
})
