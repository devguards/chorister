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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// withStackGres returns a client that does with an SGCluster what StackGres 1.19.8 did on a
// real cluster: it fills in what is left out, and refuses an update without that.
func withStackGres(writes *int, objects ...client.Object) client.Client {
	if ns, ok := objects[0].(*corev1.Namespace); ok && ns.Annotations[ownership.Annotation] == "ChoApplication/default/bank" {
		// That of databaseAtWork. What a promotion put there isn't what these tests are about.
		objects = append(objects, &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "pay", Sensitivity: "internal"}}}, Status: choristerv1alpha1.ChoApplicationStatus{Audited: &choristerv1alpha1.AuditedState{}}})
		c := withStackGres(writes, append(objects[1:], ns.DeepCopy())...).(client.WithWatch)
		return interceptor.NewClient(c, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			return everythingPromoted{c}.List(ctx, list, opts...)
		}})
	}
	return fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(objects...).
		WithStatusSubresource(&choristerv1alpha1.ChoDatabase{}, &choristerv1alpha1.ChoCompute{}).
		WithReturnManagedFields().
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
				return c.Patch(ctx, o, patch, append([]client.PatchOption{client.FieldOwner(ourName())}, opts...)...)
			},
			// The tests save the status of the application with the rest of it.
			SubResourceUpdate: func(ctx context.Context, c client.Client, name string, o client.Object, opts ...client.SubResourceUpdateOption) error {
				if _, ok := o.(*choristerv1alpha1.ChoApplication); ok {
					return c.Update(ctx, o)
				}
				return c.SubResource(name).Update(ctx, o, opts...)
			},
			SubResourcePatch: func(ctx context.Context, c client.Client, name string, o client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if _, ok := o.(*choristerv1alpha1.ChoApplication); ok {
					return c.Patch(ctx, o, patch)
				}
				return c.SubResource(name).Patch(ctx, o, patch, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
				opts = append([]client.CreateOption{client.FieldOwner(ourName())}, opts...)
				u, ok := o.(*unstructured.Unstructured)
				if ok && u.GetCreationTimestamp() == (metav1.Time{}) {
					u.SetCreationTimestamp(metav1.Now()) // as an API server does
				}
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
				opts = append([]client.UpdateOption{client.FieldOwner(ourName())}, opts...)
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

// notedAt has the API server say that all that anybody wrote into the SGCluster is of then.
type notedAt struct {
	client.Client
	at time.Time
}

func (c notedAt) Get(ctx context.Context, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
	err := c.Client.Get(ctx, key, object, options...)
	if err == nil && object.GetObjectKind().GroupVersionKind() == sgClusterGVK {
		notes := object.GetManagedFields()
		for i := range notes {
			notes[i].Time = &metav1.Time{Time: c.at}
		}
		object.SetManagedFields(notes)
	}
	return err
}

func databaseAtWork() (*corev1.Namespace, *choristerv1alpha1.ChoDatabase) {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-pay", Labels: map[string]string{labelApplication: "bank"}, Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/bank"}}},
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

	// No webhook and no rule of the CRD is here: the names can be changed, as by somebody who took those away.
	It("goes by what is on record for a database whose spec names another domain since, and leaves the database alone that has the name which that gives", func() {
		production, _ := databaseAtWork()
		sandbox := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-pay-sandbox-al", Labels: map[string]string{labelApplication: "bank", labelDomain: "pay", labelSandbox: "al"},
			Annotations: map[string]string{ownership.Annotation: "ChoSandbox/default/al"}}}
		writes := 0
		c := withStackGres(&writes, production, sandbox, &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "al"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "bank", Domain: "pay", Name: "al"}})
		for _, ns := range []*corev1.Namespace{production, sandbox} {
			By("in " + ns.Name)
			r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}
			look := func(name string) (*choristerv1alpha1.ChoDatabase, error) {
				GinkgoHelper()
				key := client.ObjectKey{Namespace: ns.Name, Name: name}
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				Expect(err).NotTo(HaveOccurred())
				db := &choristerv1alpha1.ChoDatabase{}
				return db, c.Get(ctx, key, db)
			}
			makes := func(name, domain string) *choristerv1alpha1.ChoDatabase {
				GinkgoHelper()
				db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: name, UID: types.UID(name + "-" + domain)},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "bank", Domain: domain, Engine: "postgres", Size: "small"}}
				Expect(c.Create(ctx, db)).To(Succeed())
				_, err := look(name)
				Expect(err).NotTo(HaveOccurred())
				db, err = look(name)
				Expect(err).NotTo(HaveOccurred())
				return db
			}
			parts := func(name string) (there []string) {
				GinkgoHelper()
				for _, kind := range madeForDatabases {
					object := &unstructured.Unstructured{}
					object.SetGroupVersionKind(kind)
					if err := c.Get(ctx, client.ObjectKey{Namespace: ns.Name, Name: "pay-" + name}, object); err == nil {
						there = append(there, kind.Kind)
					} else {
						Expect(client.IgnoreNotFound(err)).To(Succeed())
					}
				}
				if err := c.Get(ctx, client.ObjectKey{Namespace: ns.Name, Name: "pay--database--" + name + "-credentials"}, &corev1.Secret{}); err == nil {
					there = append(there, kindSecret)
				}
				return there
			}
			makes("late-main", "pay") // Its SGCluster is pay-late-main, which "main" of the domain "pay-late" would get too.
			all := parts("late-main")
			Expect(all).To(ContainElements(sgClusterGVK.Kind, kindSecret))

			db := makes("main", "pay-late")
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready")).To(HaveField("Reason", ownership.ReasonWrongNamespace))
			Expect(lastbackup.OfDatabase(ctx, c, db, sgClusterName(db))).To(Succeed(), "nothing was made for it")
			Expect(c.Delete(ctx, db)).To(Succeed())
			_, err := look("main")
			Expect(apierrors.IsNotFound(err)).To(BeTrue())
			Expect(parts("late-main")).To(Equal(all))

			db = makes("main", "pay")
			Expect(parts("main")).To(Equal(all))
			db.Spec.Domain = "pay-late"
			Expect(c.Update(ctx, db)).To(Succeed())
			db, err = look("main")
			Expect(err).NotTo(HaveOccurred())
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready")).To(HaveField("Reason", ownership.ReasonWrongNamespace))
			Expect(sgClusterName(db)).To(Equal("pay-main"))
			Expect(c.Delete(ctx, db)).To(Succeed())
			db, err = look("main")
			Expect(parts("late-main")).To(Equal(all))
			if ns == sandbox {
				Expect(apierrors.IsNotFound(err)).To(BeTrue())
				Expect(parts("main")).To(BeEmpty())
				continue
			}
			Expect(err).NotTo(HaveOccurred())
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready")).To(And(HaveField("Reason", reasonNoLastBackup), HaveField("Message", ContainSubstring("pay/main"))))
			Expect(parts("main")).To(Equal(all))
		}
	})

	It("says when somebody else changed what it runs from, and puts right what chorister made", func() {
		namespace, db := databaseAtWork()
		writes := 0
		c := withStackGres(&writes, namespace, db)
		get := func(kind schema.GroupVersionKind, name string) *unstructured.Unstructured {
			GinkgoHelper()
			one := &unstructured.Unstructured{}
			one.SetGroupVersionKind(kind)
			Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: name}, one)).To(Succeed())
			return one
		}
		// altered reconciles twice and returns what the status says the first time.
		altered := func() []string {
			GinkgoHelper()
			out := []string{}
			for i := range 2 {
				_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				for j := range db.Status.Altered {
					one := &db.Status.Altered[j]
					if i == 0 {
						out = append(out, fmt.Sprintf("%s %s: %s, right again: %t", one.Kind, one.Name, strings.Join(one.Fields, " "), one.PutBack))
					}
					one.Written = metav1.NewTime(time.Now().Add(-uneditedInterval))
				}
				if i == 0 {
					putAlteredOnRecord(c, db)
					Expect(c.Status().Update(ctx, db)).To(Succeed())
				}
			}
			return out
		}
		change := func(one *unstructured.Unstructured, value any, field ...string) {
			GinkgoHelper()
			Expect(unstructured.SetNestedField(one.Object, value, field...)).To(Succeed())
			Expect(c.Update(ctx, one)).To(Succeed())
		}

		Expect(altered()).To(BeEmpty())
		pooler := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"mode": "session"}}}
		pooler.SetGroupVersionKind(sgPoolingConfigGVK)
		pooler.SetNamespace("bank-pay")
		pooler.SetName("pay-main-default")
		pooler.SetAnnotations(map[string]string{"stackgres.io/operatorVersion": "1.19.8"})
		Expect(c.Create(ctx, pooler)).To(Succeed())
		Expect(altered()).To(BeEmpty(), "that is how StackGres made it")

		By("what chorister made")
		change(get(sgInstanceProfileGVK, "pay-main"), "7", "spec", "cpu")
		Expect(altered()).To(Equal([]string{"SGInstanceProfile pay-main: spec.cpu, right again: true"}))
		Expect(get(sgInstanceProfileGVK, "pay-main").Object["spec"]).To(HaveKeyWithValue("cpu", "1"))
		Expect(altered()).To(BeEmpty())
		change(get(sgInstanceProfileGVK, "pay-main"), "2048Mi", "spec", "memory")
		Expect(altered()).To(BeEmpty(), "that is as much as 2Gi")
		Expect(c.Delete(ctx, get(sgInstanceProfileGVK, "pay-main"))).To(Succeed())
		Expect(altered()).To(Equal([]string{"SGInstanceProfile pay-main: all of it, it was deleted, right again: true"}))
		db.Spec.Size = "medium"
		Expect(c.Update(ctx, db)).To(Succeed())
		Expect(altered()).To(BeEmpty(), "chorister changed it itself")

		By("what StackGres filled in or made")
		cluster := get(sgClusterGVK, "pay-main")
		change(cluster, "x", "spec", "replicateFrom", "users")
		const filled = "SGCluster pay-main (what StackGres filled in): "
		Expect(altered()).To(Equal([]string{filled + "spec.replicateFrom.users, right again: false"}))
		Expect(meta.FindStatusCondition(db.Status.Conditions, conditionAsWritten).Message).To(ContainSubstring("chorister can't put it right"))
		cluster = get(sgClusterGVK, "pay-main")
		unstructured.RemoveNestedField(cluster.Object, "spec", "replicateFrom")
		Expect(c.Update(ctx, cluster)).To(Succeed())
		altered()
		Expect(altered()).To(BeEmpty())

		change(get(sgPoolingConfigGVK, "pay-main-default"), "transaction", "spec", "mode")
		Expect(altered()).To(Equal([]string{"SGPoolingConfig pay-main-default: spec.mode, right again: false"}))
		Expect(altered()).To(HaveLen(1), "it still is")
		change(get(sgPoolingConfigGVK, "pay-main-default"), "session", "spec", "mode")
		altered()
		Expect(altered()).To(BeEmpty())

		By("what the pods of the database may do")
		role, binding := &rbacv1.Role{}, &rbacv1.RoleBinding{}
		role.Namespace, role.Name = "bank-pay", "pay-main-patroni"
		role.Rules = []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"list"}}}
		binding.Namespace, binding.Name, binding.RoleRef = role.Namespace, role.Name, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name}
		binding.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: role.Namespace, Name: role.Name}}
		cluster = get(sgClusterGVK, "pay-main")
		cluster.SetUID("of-the-cluster")
		cluster.SetAnnotations(map[string]string{"stackgres.io/operatorVersion": "1.19.8"})
		Expect(c.Update(ctx, cluster)).To(Succeed())
		binding.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(cluster, sgClusterGVK)}
		Expect(c.Create(ctx, role)).To(Succeed())
		Expect(c.Create(ctx, binding)).To(Succeed())
		Expect(altered()).To(BeEmpty(), "that is how StackGres made it")
		Expect(db.Status.StackGres).To(HaveKey("Role/pay-main-patroni"))
		rights := role.Rules
		widen := func() {
			GinkgoHelper()
			role.Rules = append(slices.Clone(rights), rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}})
			Expect(c.Update(ctx, role)).To(Succeed())
		}
		widen()
		Expect(altered()).To(Equal([]string{"Role pay-main-patroni: rules, right again: false"}))
		Expect(db.Status.Altered[0].Values).To(ConsistOf(HaveField("Is", ContainSubstring(`{"apiGroups":[""],"resources":["secrets"],"verbs":["get","list"]}`))))
		role.Rules = rights
		Expect(c.Update(ctx, role)).To(Succeed())
		altered()
		Expect(altered()).To(BeEmpty())
		Expect(c.Delete(ctx, role)).To(Succeed())
		role.ResourceVersion = ""
		Expect(altered()).To(BeEmpty(), "without the Role the pods may do less, and StackGres makes it again")
		role.Rules = nil
		Expect(c.Create(ctx, role)).To(Succeed())
		widen()
		Expect(altered()).To(Equal([]string{"Role pay-main-patroni: rules, right again: false"}), "it doesn't matter who made it again")
		Expect(c.Delete(ctx, binding)).To(Succeed())
		Expect(altered()).To(Equal([]string{"Role pay-main-patroni: rules, right again: true"}), "nobody has these rights any more")
		altered()

		By("a new version of StackGres, which may change it")
		pooler = get(sgPoolingConfigGVK, "pay-main-default")
		pooler.SetAnnotations(map[string]string{"stackgres.io/operatorVersion": "1.20.0"})
		change(pooler, "statement", "spec", "mode")
		Expect(altered()).To(HaveLen(1), "it is on record all the same")
		altered()
		Expect(altered()).To(BeEmpty())
	})

	Describe("when somebody changes what StackGres made", func() {
		entry := func(manager string, after time.Duration, fields string) metav1.ManagedFieldsEntry {
			return metav1.ManagedFieldsEntry{Manager: manager, Time: ptr.To(metav1.NewTime(time.Unix(0, 0).Add(after))), FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(fields)}}
		}
		config := func(spec map[string]any, written ...metav1.ManagedFieldsEntry) *unstructured.Unstructured {
			one := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
			one.SetGroupVersionKind(sgPoolingConfigGVK)
			one.SetName("pay-main-default")
			one.SetManagedFields(written)
			return one
		}
		compare := func(db *choristerv1alpha1.ChoDatabase, one *unstructured.Unstructured) {
			(&ChoDatabaseReconciler{Client: fake.NewClientBuilder().WithScheme(scheme.Scheme).Build()}).compareMade(ctx, db, one, one.GetName(), one.GetAnnotations()[versionAnnotation], map[string]any{"spec": one.Object["spec"]}, nil)
		}
		made := func() map[string]any {
			return map[string]any{"mode": "session", "size": "1", "ini": map[string]any{"max_client_conn": "100", "auth_type": "md5"}, "users": []any{"a"}}
		}

		It("accuses nobody for what a new version of chorister declares itself, and still says what somebody else did", func() {
			said := func(resources any, more ...string) *unstructured.Unstructured {
				pods := map[string]any{"managementPolicy": "OrderedReady"}
				if resources != nil {
					pods["resources"] = resources
				}
				for _, field := range more {
					pods[field] = "x"
				}
				one := config(map[string]any{"pods": pods, "instances": int64(1)})
				one.SetGroupVersionKind(sgClusterGVK)
				return one
			}
			declared := func(pods map[string]any) map[string]any {
				return map[string]any{"spec": map[string]any{"instances": int64(1), "pods": pods}}
			}
			limits := map[string]any{"enableClusterLimitsRequirements": true}
			before, now := declared(map[string]any{}), declared(map[string]any{"resources": limits})
			for what, was := range map[string]any{
				"nothing there": nil, "something empty there": map[string]any{}, "StackGres had filled it in": map[string]any{"enableClusterLimitsRequirements": false},
			} {
				db := &choristerv1alpha1.ChoDatabase{}
				look := func(one *unstructured.Unstructured, declared map[string]any) {
					(&ChoDatabaseReconciler{Client: fake.NewClientBuilder().WithScheme(scheme.Scheme).Build()}).compareMade(ctx, db, one, one.GetName(), "1.19.8", filledIn(one, declared), declared)
				}
				look(said(was), before)
				look(said(limits), now)
				look(said(limits), now)
				Expect(db.Status.Altered).To(BeEmpty(), what)

				look(said(limits, "eve"), now)
				Expect(db.Status.Altered).To(HaveLen(1), what)
				Expect(db.Status.Altered[0].Fields).To(Equal([]string{"spec.pods.eve"}), what)
			}
		})

		It("names every field and who wrote it, also if StackGres wrote after that", func() {
			db := &choristerv1alpha1.ChoDatabase{}
			compare(db, config(made(), entry("SGCluster", 0, `{"f:spec":{"f:mode":{},"f:size":{},"f:ini":{"f:max_client_conn":{},"f:auth_type":{}},"f:users":{}}}`)))
			Expect(db.Status.Altered).To(BeEmpty())
			now := made()
			now["mode"], now["users"], now["extra"] = "transaction", []any{"a", "eve"}, "x"
			delete(now["ini"].(map[string]any), "auth_type")
			later := config(now,
				entry("kubectl-edit", time.Hour, `{"f:spec":{"f:mode":{}}}`),
				entry("curl", 2*time.Hour, `{"f:spec":{"f:extra":{},"f:users":{".":{},"v:\"eve\"":{}}}}`),
				entry("SGCluster", 3*time.Hour, `{"f:spec":{"f:size":{},"f:ini":{"f:max_client_conn":{}}}}`))
			compare(db, later)
			Expect(db.Status.Altered).To(HaveLen(1))
			one := db.Status.Altered[0]
			Expect(one.Fields).To(ConsistOf("spec.mode", "spec.users", "spec.extra", "spec.ini.auth_type"))
			Expect(one.Values).To(ConsistOf(
				choristerv1alpha1.AlteredValue{Field: "spec.mode", Is: `"transaction"`},
				choristerv1alpha1.AlteredValue{Field: "spec.users", Is: `["a","eve"]`},
				choristerv1alpha1.AlteredValue{Field: "spec.extra", Was: notThere, Is: `"x"`},
				choristerv1alpha1.AlteredValue{Field: "spec.ini.auth_type", Is: notThere}))
			Expect(one.By).To(Equal(`who calls itself "kubectl-edit", at 1970-01-01T01:00:00Z (spec.mode); ` +
				`who calls itself "curl", at 1970-01-01T02:00:00Z (spec.extra, spec.users); somebody who left no name (spec.ini.auth_type)`))

			By("the same is no news, and one more field is")
			compare(db, later)
			Expect(db.Status.Altered).To(Equal([]choristerv1alpha1.AlteredObject{one}))
			now["size"] = "9"
			compare(db, later)
			Expect(db.Status.Altered[0].Fields).To(ContainElement("spec.size"))
			Expect(db.Status.Altered[0].By).To(ContainSubstring(`who calls itself "SGCluster", at 1970-01-01T03:00:00Z (spec.size)`))
		})

		It("names the fields of all who wrote, if it doesn't know what the object said", func() {
			db := &choristerv1alpha1.ChoDatabase{}
			large := made()
			for i := range 2000 {
				large[fmt.Sprint("field-", i)] = "x"
			}
			compare(db, config(large))
			Expect(db.Status.StackGresFields).To(BeEmpty(), "that has no room in the status")
			compare(db, config(made(), entry("kubectl-edit", time.Hour, `{"f:spec":{"f:mode":{}}}`), entry("SGCluster", 2*time.Hour, `{"f:spec":{"f:size":{}}}`)))
			Expect(db.Status.Altered[0].Fields).To(Equal([]string{"spec.mode", "spec.size"}))
			db.Status.Altered = nil
			compare(db, config(made()))
			Expect(db.Status.Altered[0]).To(And(HaveField("Fields", []string{"spec"}), HaveField("By", nameless)))
		})
	})

	It("names who wrote the fields of an object, without chorister itself", func() {
		entry := func(manager string, after time.Duration, fields string) metav1.ManagedFieldsEntry {
			return metav1.ManagedFieldsEntry{Manager: manager, Time: ptr.To(metav1.NewTime(time.Unix(0, 0).Add(after))), FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(fields)}}
		}
		one := &unstructured.Unstructured{Object: map[string]any{}}
		Expect(writersOf(one)).To(BeEmpty())
		one.SetManagedFields([]metav1.ManagedFieldsEntry{
			entry("kubectl-edit", time.Hour, `{"f:spec":{"f:replicateFrom":{".":{},"f:users":{}},"f:list":{"k:{\"id\":0}":{".":{},"f:script":{}}}}}`),
			entry("SGCluster", 0, `{"f:spec":{"f:x":{}}}`),
			entry(filepath.Base(os.Args[0]), 2*time.Hour, `{"f:spec":{"f:y":{}}}`),
			entry("operator", 3*time.Hour, `{"f:metadata":{"f:annotations":{}}}`),
			entry("kubectl-label", 4*time.Hour, `{"f:metadata":{"f:labels":{"f:app":{}}}}`)})
		writers := writersOf(one)
		said := make([]string, 0, len(writers))
		for _, w := range writers {
			said = append(said, w.by+": "+strings.Join(namesOf(inOrder(w.fields)), " "))
		}
		Expect(said).To(Equal([]string{`who calls itself "SGCluster", at 1970-01-01T00:00:00Z: spec.x`,
			`who calls itself "kubectl-edit", at 1970-01-01T01:00:00Z: spec.list[k:{"id":0}] spec.replicateFrom.users`,
			`who calls itself "kubectl-label", at 1970-01-01T04:00:00Z: metadata.labels[app]`}))
		Expect(whoWrote(one, []changedField{{path: "spec.list[main].script"}})).To(Equal(`who calls itself "kubectl-edit", at 1970-01-01T01:00:00Z`))
		Expect(whoWrote(one, []changedField{{path: "metadata.labels[app]"}})).To(Equal(`who calls itself "kubectl-label", at 1970-01-01T04:00:00Z`))
		Expect(whoWrote(one, []changedField{{path: "spec.xy"}})).To(Equal(nameless))
	})

	It("is copied, restarted and changed only by chorister and StackGres, and anything else is named", func() {
		namespace, db := databaseAtWork()
		mapper := meta.NewDefaultRESTMapper(nil)
		var objects []client.Object
		for _, kind := range stackGresKinds {
			mapper.Add(kind, meta.RESTScopeNamespace)
		}
		uids := 0
		add := func(kind, name string, labels map[string]string, owners ...metav1.OwnerReference) {
			i := slices.IndexFunc(stackGresKinds, func(k schema.GroupVersionKind) bool { return k.Kind == kind })
			one := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"x": "y"}}}
			one.SetGroupVersionKind(stackGresKinds[i])
			one.SetNamespace("bank-pay")
			one.SetName(name)
			one.SetLabels(labels)
			one.SetOwnerReferences(owners)
			uids++
			one.SetUID(types.UID(fmt.Sprint("uid-", uids)))
			objects = append(objects, one)
		}
		of := func(name string, uid types.UID) metav1.OwnerReference {
			return metav1.OwnerReference{APIVersion: "stackgres.io/v1", Kind: "SGCluster", Name: name, UID: uid, Controller: ptr.To(true)}
		}
		add("SGCluster", "pay-main", nil)
		add("SGCluster", "other", nil)
		for _, kind := range []string{"SGInstanceProfile", "SGScript", "SGObjectStorage"} {
			add(kind, "pay-main", nil)
			add(kind, "mine", map[string]string{labelManagedBy: databaseManager})
		}
		add("SGPoolingConfig", "pay-main-default", nil, of("pay-main", "uid-1"))
		add("SGPostgresConfig", "pay-main-16-default", nil, of("pay-main", "uid-1"))
		add("SGScript", "pay-main-default", nil, of("pay-main", "uid-1"))
		add("SGPoolingConfig", "gone-default", nil, of("gone", "old"))
		add("SGPoolingConfig", "mine", nil, of("pay-main", "uid-1"))
		add("SGPoolingConfig", "other-default", nil, of("other", "uid-2"))
		add("SGStream", "pay-main", map[string]string{"stackgres.io/cluster-name": "pay-main"}, of("pay-main", "uid-1"))
		add("SGDbOps", "restart", nil)
		add("SGBackup", "pay-main-2612251400", map[string]string{labelManagedBy: databaseManager})
		add("SGBackup", "mine", nil)

		c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithRESTMapper(mapper).WithObjects(namespace, db).WithObjects(objects...).Build()
		found, err := (&ruleKeeper{target: c}).foreignDatabaseParts(ctx, []string{"bank-pay"})
		Expect(err).NotTo(HaveOccurred())
		names := make([]string, 0, len(found))
		for _, o := range found {
			Expect(foreignOf(ruleKey(o))).To(Equal(onlyOurDatabases))
			names = append(names, o.GetKind()+" "+o.GetName())
		}
		Expect(names).To(ConsistOf("SGCluster other", "SGInstanceProfile mine", "SGScript mine", "SGObjectStorage mine", "SGPoolingConfig mine",
			"SGPoolingConfig other-default", "SGStream pay-main", "SGDbOps restart", "SGBackup mine"))

		By("one event for a restart, however often StackGres writes how far it is")
		restart := found[slices.Index(names, "SGDbOps restart")]
		state := ruleState(restart)
		restart.SetGeneration(5)
		restart.Object["status"] = map[string]any{"opRetries": int64(0)}
		Expect(ruleState(restart)).To(Equal(state))
		restart.Object["spec"] = map[string]any{"x": "z"}
		Expect(ruleState(restart)).NotTo(Equal(state))
	})

	DescribeTable("has what StackGres made for it for as long as Kubernetes takes its SGCluster away in the foreground", func(uid types.UID, deleted, made time.Duration, foreign []string) {
		namespace, _ := databaseAtWork() // Its ChoDatabase is gone.
		mapper := meta.NewDefaultRESTMapper(nil)
		for _, kind := range stackGresKinds {
			mapper.Add(kind, meta.RESTScopeNamespace)
		}
		now := time.Now()
		cluster := &unstructured.Unstructured{Object: map[string]any{}}
		cluster.SetGroupVersionKind(sgClusterGVK)
		cluster.SetNamespace("bank-pay")
		cluster.SetName("pay-main")
		cluster.SetUID("cluster")
		cluster.SetFinalizers([]string{"foregroundDeletion"})
		cluster.SetDeletionTimestamp(ptr.To(metav1.NewTime(now.Add(-deleted))))
		objects := append(make([]client.Object, 0, 5), namespace, cluster)
		for _, kind := range []schema.GroupVersionKind{sgPoolingConfigGVK, sgPostgresConfigGVK, sgScriptGVK} {
			one := &unstructured.Unstructured{Object: map[string]any{}}
			one.SetGroupVersionKind(kind)
			one.SetNamespace("bank-pay")
			one.SetName("pay-main-default")
			if kind == sgPostgresConfigGVK {
				one.SetName(defaultPostgresConfig("pay-main"))
			}
			one.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "stackgres.io/v1", Kind: "SGCluster", Name: "pay-main", UID: "cluster", Controller: ptr.To(true)}})
			one.SetCreationTimestamp(metav1.NewTime(now.Add(-made)))
			objects = append(objects, one)
		}
		app := &choristerv1alpha1.ChoApplication{Status: choristerv1alpha1.ChoApplicationStatus{
			Volumes: map[string]choristerv1alpha1.PromotedVolume{"SGCluster/bank-pay/pay-main": {UID: string(uid), Component: "ChoDatabase/bank-pay/main"}}}}
		if uid == "" { // The deletion of the database is on record already.
			app.Status = choristerv1alpha1.ChoApplicationStatus{GoneDatabases: []choristerv1alpha1.GoneDatabase{{Database: "ChoDatabase/bank-pay/main", UIDs: []types.UID{"cluster"}}}}
		}
		c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithRESTMapper(mapper).WithObjects(objects...).Build()
		found, err := (&ruleKeeper{target: c, obj: app}).foreignDatabaseParts(ctx, []string{"bank-pay"})
		Expect(err).NotTo(HaveOccurred())
		kinds := make([]string, 0, len(found))
		for _, o := range found {
			kinds = append(kinds, o.GetKind())
		}
		Expect(kinds).To(ConsistOf(foreign))
	},
		Entry("that of the database", types.UID("cluster"), time.Minute, time.Hour, nil),
		Entry("that of a database whose deletion is on record", types.UID(""), time.Minute, time.Hour, nil),
		Entry("another one that has its name", types.UID("other"), time.Minute, time.Hour, []string{"SGCluster", "SGPoolingConfig", "SGPostgresConfig", "SGScript"}),
		Entry("that of the database, which stays", types.UID("cluster"), 2*leftOverTime, time.Hour, []string{"SGCluster", "SGPoolingConfig", "SGPostgresConfig", "SGScript"}),
		Entry("what is made after that", types.UID("cluster"), time.Minute, time.Second, []string{"SGPoolingConfig", "SGPostgresConfig", "SGScript"}),
	)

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
			Expect(list).To(HaveLen(3)) // The last one is for other domains.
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
			map[string]any{"id": int64(4), "version": int64(3), "name": "user", "script": "z"}}))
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

	It("takes owners that are gone or foreign off the volume of a database whose SGCluster was lost", func() {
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
		Expect(owners(mine)).To(Equal([]string{"StatefulSet old"}), "the StatefulSet is still there, and the Secret of somebody would have Kubernetes delete the volume")

		By("there being another StatefulSet with the name")
		Expect(c.Delete(ctx, set)).To(Succeed())
		Expect(c.Create(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: "pay-main", UID: "new"}})).To(Succeed())
		mine.OwnerReferences = append(mine.OwnerReferences, owner("apps/v1", "StatefulSet", "pay-main", "new", false))
		Expect(c.Update(ctx, mine)).To(Succeed())
		Expect(owners(mine)).To(Equal([]string{"StatefulSet new"}))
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

	Describe("in production", func() {
		type world struct {
			client client.Client
			db     *choristerv1alpha1.ChoDatabase
		}
		bucket := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}, Spec: choristerv1alpha1.ChoClusterSpec{
			DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: "https://s3.example.com", CredentialsSecret: "bucket"}}}
		key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: "bucket"},
			Data: map[string][]byte{"accessKeyId": []byte("id"), "secretAccessKey": []byte("secret"), "other": []byte("x")}}
		var domains []choristerv1alpha1.DomainSpec
		BeforeEach(func() { domains = []choristerv1alpha1.DomainSpec{{Name: "pay"}} })
		start := func(change func(ns *corev1.Namespace), more ...client.Object) world {
			GinkgoHelper()
			namespace, db := databaseAtWork()
			db.CreationTimestamp = metav1.Now()
			namespace.Annotations = map[string]string{ownership.Annotation: "ChoApplication/cho-system/bank"}
			change(namespace)
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank"},
				Spec: choristerv1alpha1.ChoApplicationSpec{Domains: domains,
					Policy: choristerv1alpha1.ApplicationPolicy{ArchiveRetention: "40d"}},
				Status: choristerv1alpha1.ChoApplicationStatus{DomainNamespaces: map[string]string{"pay": "bank-pay"}}}
			writes := 0
			another := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "shop"}}
			return world{withStackGres(&writes, append(more, namespace, db, app, another)...), db}
		}
		same := func(*corev1.Namespace) {}
		var log *switchLogger
		BeforeEach(func() { log = &switchLogger{} })
		// round is what a reconcile does about the backups of a database that runs.
		round := func(w world) (string, *metav1.Condition) {
			GinkgoHelper()
			r := &ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}
			plan, err := r.planBackups(ctx, w.db)
			Expect(err).NotTo(HaveOccurred())
			Expect(r.ensureSGCluster(ctx, w.db, "pay-main", "pay-main", 1, "", plan)).To(Succeed())
			said, err := r.backUp(ctx, w.db, plan, true)
			Expect(err).NotTo(HaveOccurred())
			return said, meta.FindStatusCondition(w.db.Status.Conditions, conditionBackedUp)
		}
		list := func(w world, gvk schema.GroupVersionKind) []unstructured.Unstructured {
			GinkgoHelper()
			found := &unstructured.UnstructuredList{}
			found.SetGroupVersionKind(gvk)
			Expect(w.client.List(ctx, found, client.InNamespace("bank-pay"))).To(Succeed())
			return found.Items
		}
		settings := func(w world) []any {
			GinkgoHelper()
			backups, _, err := unstructured.NestedSlice(list(w, sgClusterGVK)[0].Object, "spec", "configurations", "backups")
			Expect(err).NotTo(HaveOccurred())
			return backups
		}
		// backup is an SGBackup that began so long ago.
		backup := func(name string, ago time.Duration, process map[string]any, change ...func(*unstructured.Unstructured)) *unstructured.Unstructured {
			_, db := databaseAtWork()
			at := metav1.NewTime(time.Now().Add(-ago).Truncate(time.Second))
			process["timing"] = map[string]any{"start": at.UTC().Format(time.RFC3339), "stored": at.UTC().Format(time.RFC3339)}
			b := ofStackGres(db, sgBackupGVK, map[string]any{"sgCluster": "pay-main"})
			b.SetName(name)
			b.SetCreationTimestamp(at)
			b.Object["status"] = map[string]any{"backupPath": "folder/" + name, "process": process,
				"sgBackupConfig": map[string]any{"storage": map[string]any{"s3Compatible": map[string]any{"bucket": "safe"}}}}
			for _, c := range change {
				c(b)
			}
			return b
		}
		running := func() map[string]any { return map[string]any{"status": "Running"} }
		done, failed := func() map[string]any { return map[string]any{"status": "Completed"} }, func() map[string]any { return map[string]any{"status": "Failed", "failure": "no way\n"} }

		It("isn't taken for right as somebody changed it when the cache doesn't have what chorister saw before, and the first look is on record", func() {
			w := start(same)
			app := &choristerv1alpha1.ChoApplication{}
			Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "cho-system", Name: "bank"}, app)).To(Succeed())
			app.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1}
			promoted, err := promotionContent{{kindDatabase, w.db}}.summary()
			Expect(err).NotTo(HaveOccurred())
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{{PromotedResource: promoted.Resources[0], Request: "req-7"}}}}
			sealRecord(app)
			Expect(w.client.Update(ctx, app)).To(Succeed())
			pooler := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"mode": "session"}}}
			pooler.SetGroupVersionKind(sgPoolingConfigGVK)
			pooler.SetNamespace("bank-pay")
			pooler.SetName("pay-main-default")
			pooler.SetCreationTimestamp(metav1.Now())
			Expect(w.client.Create(ctx, pooler)).To(Succeed())
			behind := interceptor.NewClient(w.client.(client.WithWatch), interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				err := c.Get(ctx, key, o, options...)
				if db, ok := o.(*choristerv1alpha1.ChoDatabase); ok {
					db.Status.StackGres = nil // as while the watch leaves out a new field
				}
				if one, ok := o.(*unstructured.Unstructured); ok && one.GetKind() != kindSecret { // of what StackGres makes
					at := metav1.Now()
					one.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "kubectl-edit", Time: &at, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:cpu":{}}}`)}}})
				}
				return err
			}})
			look := func() *metav1.Condition {
				GinkgoHelper()
				r := &ChoDatabaseReconciler{Client: behind, APIReader: w.client, Scheme: scheme.Scheme, AuditLogger: log}
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
				return meta.FindStatusCondition(w.db.Status.Conditions, conditionAsWritten)
			}
			firsts := func() (objects []string) {
				for _, e := range log.GetEvents() {
					if e.Action == "DatabaseFirstSeen" {
						objects = append(objects, e.Domain+" "+e.Details["objects"])
					}
				}
				return objects
			}
			look()
			Expect(look().Status).To(Equal(metav1.ConditionTrue))
			seen := firsts()
			Expect(strings.Join(seen, "\n")).To(ContainSubstring("pay SGPoolingConfig/pay-main-default, made at 20"))

			pooler = &list(w, sgPoolingConfigGVK)[0]
			Expect(unstructured.SetNestedField(pooler.Object, "transaction", "spec", "mode")).To(Succeed())
			Expect(w.client.Update(ctx, pooler)).To(Succeed())
			Expect(look().Message).To(ContainSubstring("SGPoolingConfig pay-main-default"))
			Expect(firsts()).To(Equal(seen))

			By("a record that was lost: what counts from then on is on record, and what chorister made still counts")
			profile := &list(w, sgInstanceProfileGVK)[0]
			Expect(unstructured.SetNestedField(profile.Object, "7", "spec", "cpu")).To(Succeed())
			Expect(w.client.Update(ctx, profile)).To(Succeed())
			w.db.Status.StackGres, w.db.Status.Altered = nil, nil
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			Expect(look().Message).To(ContainSubstring(`SGInstanceProfile pay-main (since `))
			Expect(firsts()).To(HaveLen(len(seen) + 1))

			By("a Role for the pods of the database that chorister sees for the first time")
			cluster := &list(w, sgClusterGVK)[0]
			cluster.SetUID("of-the-cluster")
			Expect(w.client.Update(ctx, cluster)).To(Succeed())
			Expect(w.client.Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-patroni", CreationTimestamp: metav1.Now()}})).To(Succeed())
			Expect(w.client.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-patroni",
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(cluster, sgClusterGVK)}}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "pay-main-patroni"}})).To(Succeed())
			look()
			Expect(firsts()).To(HaveLen(len(seen) + 2))
			Expect(firsts()[len(seen)+1]).To(HavePrefix("pay Role/pay-main-patroni, made at 20"))

			By("a field that can be a secret, changed right before chorister gets another key: nobody can compare that, and that is on record once")
			DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
			says := func(password string) {
				GinkgoHelper()
				cluster := &list(w, sgClusterGVK)[0]
				cluster.Object["spec"].(map[string]any)["pods"].(map[string]any)["customContainers"] = []any{map[string]any{"name": "x", "env": []any{map[string]any{"name": "DATABASE_PASSWORD", "value": password}}}}
				Expect(w.client.Update(ctx, cluster)).To(Succeed())
			}
			says("made-up-1")
			forgetMade(w.db, "SGCluster/pay-main") // as if StackGres had filled that in
			w.db.Status.Altered = nil
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			look()
			Expect(w.db.Status.Altered).NotTo(ContainElement(HaveField("Kind", "SGCluster")))
			unsure := func() (all []map[string]string) {
				for _, e := range log.GetEvents() {
					if e.Action == "DatabaseNotCompared" {
						Expect(e.Actor).To(Equal(auditActorController), "nobody is accused")
						all = append(all, e.Details)
					}
				}
				return all
			}
			Expect(unsure()).To(BeEmpty())
			for i, key := range []string{"made up for this test, 32 bytes long", "another one made up for it, 32 bytes"} {
				says(fmt.Sprint("made-up-again-", i))
				vouch.Use([]byte(key))
				log.broken = i == 1
				if log.broken {
					r := &ChoDatabaseReconciler{Client: behind, APIReader: w.client, Scheme: scheme.Scheme, AuditLogger: log}
					_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
					Expect(err).To(MatchError(ContainSubstring("loki is down")))
					log.broken = false
				}
				look()
				Expect(unsure()).To(HaveLen(i + 1))
				Expect(unsure()[i]).To(And(HaveKeyWithValue("database", "pay/main"), HaveKeyWithValue("state", ContainSubstring("another key")),
					HaveKeyWithValue("objects", And(HavePrefix("SGCluster/pay-main"), ContainSubstring("spec.pods.customContainers"), Not(ContainSubstring("made-up"))))))
				was := w.db.Status.DeepCopy()
				time.Sleep(1100 * time.Millisecond)
				look()
				Expect(&w.db.Status).To(Equal(was))
				Expect(unsure()).To(HaveLen(i + 1))
			}

			By("the same while the database is archived and chorister changes nothing of it")
			setPassword := func(password string) {
				GinkgoHelper()
				one := &list(w, sgPoolingConfigGVK)[0]
				Expect(unstructured.SetNestedField(one.Object, password, "spec", "password")).To(Succeed())
				Expect(w.client.Update(ctx, one)).To(Succeed())
			}
			setPassword("made-up-3")
			w.db.Status.Lifecycle = "Archived"
			forgetMade(w.db, "SGPoolingConfig/pay-main-default")
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			look()
			Expect(unsure()).To(HaveLen(2))
			setPassword("made-up-4")
			vouch.Use([]byte("a third one made up for it, 32 bytes"))
			look()
			look()
			Expect(unsure()).To(HaveLen(3))
			Expect(unsure()[2]).To(HaveKeyWithValue("objects", And(HavePrefix("SGPoolingConfig/pay-main-default: spec.password"), Not(ContainSubstring("made-up")))))
		})

		It("doesn't count the backup of a database that had its name before", func() {
			w := start(same, bucket, key, backup("old", time.Hour, done(), func(b *unstructured.Unstructured) {
				b.SetLabels(map[string]string{labelManagedBy: databaseManager, labelDatabaseUID: "before"})
			}))
			w.db.UID = "now"
			said, condition := round(w)
			Expect(said).To(Equal("It has no backup yet"))
			Expect(condition.Status).NotTo(Equal(metav1.ConditionTrue))
			Expect(w.db.Status.LastBackup).To(BeNil())
			Expect(list(w, sgBackupGVK)).To(ConsistOf(HaveField("GetName()", "old"), WithTransform(func(b unstructured.Unstructured) string { return b.GetLabels()[labelDatabaseUID] }, Equal("now"))))
		})

		Describe("whose last backup somebody deleted in the bucket", func() {
			const note = "_backup_stop_sentinel.json"
			var (
				sizes map[string]int64 // of what is in the bucket
				away  bool
				real  *choristerv1alpha1.ChoCluster
			)
			BeforeEach(func() {
				away, sizes = false, map[string]int64{}
				for _, name := range []string{"base_000000010000000000000002", "base_000000010000000000000009"} {
					name = "folder/basebackups_005/" + name
					maps.Copy(sizes, map[string]int64{name + "/metadata.json": 300, name + "/tar_partitions/part_001.tar.lz4": 5000, name + "/tar_partitions/pg_control.tar.lz4": 400, name + note: 500})
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
					if away {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					_, _ = fmt.Fprint(w, "<ListBucketResult>")
					for _, name := range slices.Sorted(maps.Keys(sizes)) {
						if strings.HasPrefix(name, q.URL.Query().Get("prefix")) {
							_, _ = fmt.Fprintf(w, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", name, sizes[name])
						}
					}
					_, _ = fmt.Fprint(w, "</ListBucketResult>")
				}))
				DeferCleanup(server.Close)
				real = bucket.DeepCopy()
				real.Spec.DatabaseBackups.Endpoint = server.URL
			})
			// two has a database with two backups, of which the last is so old.
			two := func(old time.Duration) world {
				in := func(segment string) func(*unstructured.Unstructured) {
					return func(b *unstructured.Unstructured) {
						// StackGres notes parts of a second, and the status of a ChoDatabase has none.
						at, _, _ := unstructured.NestedString(b.Object, "status", "process", "timing", "start")
						Expect(unstructured.SetNestedField(b.Object, strings.Replace(at, "Z", ".917092Z", 1), "status", "process", "timing", "start")).To(Succeed())
						maps.Copy(b.Object["status"].(map[string]any), map[string]any{"backupPath": "folder", "internalName": "base_" + segment,
							"backupInformation": map[string]any{"startWalFile": segment, "size": map[string]any{"compressed": int64(5400)}}})
					}
				}
				return start(same, real, key, backup("one", 23*time.Hour, done(), in("000000010000000000000002")), backup("two", old, done(), in("000000010000000000000009")))
			}
			remove := func(part string) {
				maps.DeleteFunc(sizes, func(name string, _ int64) bool { return strings.Contains(name, part) })
			}
			// later is a round when it is time to look again.
			later := func(w world) (string, *metav1.Condition) {
				GinkgoHelper()
				if w.db.Status.Changes != nil {
					w.db.Status.Changes.CheckedAt.Time = time.Now().Add(-time.Minute)
				}
				return round(w)
			}

			It("counts from the one before, and gets another one at once", func() {
				w := two(2 * time.Hour)
				_, condition := round(w)
				Expect(condition.Status).To(Equal(metav1.ConditionTrue))
				Expect(w.db.Status.LastBackup.Name).To(Equal("two"))
				Expect(list(w, sgBackupGVK)).To(HaveLen(2))

				remove("0009")
				said, condition := later(w)
				Expect([]any{condition.Status, condition.Reason}).To(Equal([]any{metav1.ConditionFalse, "BackupMissing"}))
				Expect(said).To(ContainSubstring("isn't there any more. Somebody or something deleted it"))
				Expect(w.db.Status.LastBackup.Name).To(Equal("one"))
				Expect(w.db.Status.LostBackup.Name).To(Equal("two"))
				Expect(w.db.Status.Changes.File).To(Equal("folder/wal_005/000000010000000000000001"), "from that one on")
				Expect(list(w, sgBackupGVK)).To(HaveLen(3))
				Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "DatabaseNotBackedUp"), HaveField("Details", HaveKeyWithValue("reason", "BackupMissing")))))

				By("which it knows until it looks again, and while it can't")
				Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
				Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
				_, condition = round(w)
				Expect(condition.Reason).To(Equal("BackupMissing"))
				away = true
				_, condition = later(w)
				Expect(condition.Reason).To(Equal("BackupMissing"))
				Expect(w.db.Status.LastBackup.Name).To(Equal("one"))
				Expect(list(w, sgBackupGVK)).To(HaveLen(3), "one at a time")
			})

			It("stays on record when somebody deletes its SGBackup, also if there is no other one", func() {
				w := two(2 * time.Hour)
				_, condition := round(w)
				Expect(condition.Status).To(Equal(metav1.ConditionTrue))
				forget := func(name string) {
					GinkgoHelper()
					b := &unstructured.Unstructured{}
					b.SetGroupVersionKind(sgBackupGVK)
					Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: name}, b)).To(Succeed())
					Expect(w.client.Delete(ctx, b)).To(Succeed())
				}
				at := w.db.Status.LastBackup.StartedAt.UTC().Format(time.RFC3339)
				forget("two")
				said, condition := round(w)
				Expect([]any{condition.Status, condition.Reason}).To(Equal([]any{metav1.ConditionFalse, "BackupMissing"}))
				Expect(said).To(And(HavePrefix("Its last backup is of "), ContainSubstring(". The one of "+at+" isn't there any more")))
				Expect(w.db.Status.LastBackup.Name).To(Equal("one"))
				Expect(w.db.Status.LostBackup.Name).To(Equal("two"))

				forget("one")
				for _, b := range list(w, sgBackupGVK) { // The one that chorister asked for because of that isn't complete.
					Expect(b.GetName()).To(HavePrefix("pay-main-"))
				}
				for range 2 {
					said, condition = round(w)
					Expect(condition.Reason).To(Equal("BackupMissing"))
					Expect(said).To(HavePrefix("Nobody can restore it: SGBackup two, its last backup, of " + at + ", was deleted, and StackGres can't restore one without that. Its files may still be in s3://safe/folder"))
					Expect(w.db.Status.LastBackup).To(BeNil())
					Expect(w.db.Status.LostBackup.Name).To(Equal("two"))
					// As it is after a restart.
					Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
					Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
				}

				By("a new one, which ends that")
				b := backup("three", time.Minute, done())
				Expect(w.client.Create(ctx, b)).To(Succeed())
				said, condition = round(w)
				Expect(condition.Status).To(Equal(metav1.ConditionTrue), said)
				Expect(w.db.Status.LostBackup).To(BeNil())

				By("one in a bucket that it doesn't use any more")
				w.db.Status.LastBackup.Path = "s3://before/folder/three"
				Expect(w.client.Delete(ctx, b)).To(Succeed())
				said, _ = round(w)
				Expect(said).To(HavePrefix("It has no backup yet"))
			})

			DescribeTable("can't be restored", func(gone string) {
				w := two(2 * time.Hour)
				remove(gone)
				said, condition := later(w)
				Expect(condition.Reason).To(Equal("BackupMissing"))
				Expect(said).To(HavePrefix("Nobody can restore it"))
				Expect(w.db.Status.LastBackup).To(BeNil(), "a restored database takes the last one that is listed")
				Expect(meta.FindStatusCondition(w.db.Status.Conditions, conditionChangesSaved)).To(And(
					HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "BackupMissing")))
				Expect(list(w, sgBackupGVK)).To(HaveLen(3))
			},
				Entry("when none is left", "base_"),
				Entry("when only the data of the last one is gone", "0009/tar_partitions/part"),
			)

			It("gets at most one an hour because of that", func() {
				w := two(30 * time.Minute)
				remove("0009")
				_, condition := later(w)
				Expect(condition.Reason).To(Equal("BackupMissing"))
				Expect(list(w, sgBackupGVK)).To(HaveLen(2))
			})
		})

		It("has it on record when somebody changes the Secret of its login or of its backups, and what a new password means", func() {
			w := start(same, bucket, key)
			app := &choristerv1alpha1.ChoApplication{}
			Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "cho-system", Name: "bank"}, app)).To(Succeed())
			app.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1}
			promoted, err := promotionContent{{kindDatabase, w.db}}.summary()
			Expect(err).NotTo(HaveOccurred())
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{{PromotedResource: promoted.Resources[0], Request: "req-7"}}}}
			sealRecord(app)
			Expect(w.client.Update(ctx, app)).To(Succeed())
			again := func() {
				GinkgoHelper()
				_, err := (&ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
				Expect(err).NotTo(HaveOccurred())
			}
			change := func(name string, change func(*corev1.Secret)) {
				GinkgoHelper()
				secret := &corev1.Secret{}
				Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: name}, secret)).To(Succeed())
				change(secret)
				Expect(w.client.Update(ctx, secret, client.FieldOwner("kubectl-edit"))).To(Succeed())
			}
			// secrets returns what the log gets about Secrets, by name, and makes sure that it has nothing out of one.
			secrets := func() map[string]string {
				GinkgoHelper()
				again()
				Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
				found, err := findAltered(ctx, w.client, []string{"bank-pay"})
				Expect(err).NotTo(HaveOccurred())
				all, err := json.Marshal([]any{w.db, found})
				Expect(err).NotTo(HaveOccurred())
				list := &corev1.SecretList{}
				Expect(w.client.List(ctx, list, client.InNamespace("bank-pay"))).To(Succeed())
				values := make([][]byte, 0, 2+3*len(list.Items))
				values = append(values, []byte("madeup-Pa55"), []byte("evil.example.com"))
				for _, secret := range list.Items {
					values = append(values, secret.Data["password"], secret.Data["uri"], secret.Data["secretAccessKey"])
				}
				for _, value := range values {
					if len(value) == 0 || string(value) == "secret" { // The made-up key of the bucket is a word that is there anyway.
						continue
					}
					sum := sha256.Sum256(value)
					for _, form := range []string{string(value), base64.StdEncoding.EncodeToString(value), hex.EncodeToString(sum[:8]), base64.StdEncoding.EncodeToString(sum[:]), shortHash(string(value))} {
						Expect(string(all)).NotTo(ContainSubstring(form))
					}
				}
				says := map[string]string{}
				for _, o := range found {
					if o.GetKind() != kindAltered+kindSecret { // This StackGres names its own configuration whatever chorister asked for.
						continue
					}
					data, err := json.Marshal(o.Object["spec"])
					Expect(err).NotTo(HaveOccurred())
					says[o.GetName()] = string(data)
				}
				return says
			}
			const login, backups = "pay--database--main-credentials", "pay--database--main-backups"
			again()
			Expect(secrets()).To(BeEmpty())

			By("another password and another address")
			change(login, func(s *corev1.Secret) {
				s.Data["password"], s.Data["host"] = []byte("madeup-Pa55"), []byte("evil.example.com")
			})
			Expect(secrets()).To(And(HaveLen(1), HaveKeyWithValue(login, And(ContainSubstring("data[host], data[password]"), ContainSubstring("kubectl-edit"), ContainSubstring(itCounts)))))
			secret := &corev1.Secret{}
			Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: login}, secret)).To(Succeed())
			Expect(secret.Data).To(And(HaveKeyWithValue("password", []byte("madeup-Pa55")), HaveKeyWithValue("host", []byte("pay-main.bank-pay.svc"))))

			By("another key for the bucket, which is put right")
			change(backups, func(s *corev1.Secret) { s.Data["secretAccessKey"] = []byte("madeup-Pa55") })
			Expect(secrets()).To(And(HaveLen(2), HaveKeyWithValue(backups, And(ContainSubstring("data[secretAccessKey]"), ContainSubstring("kubectl-edit")))))
			Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: backups}, secret)).To(Succeed())
			Expect(secret.Data).To(HaveKeyWithValue("secretAccessKey", []byte("secret")))

			By("a new key from the administrator, which is nobody's change")
			for i := range w.db.Status.Altered {
				w.db.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			}
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			putAlteredOnRecord(w.client, w.db)
			Expect(secrets()).To(BeEmpty())
			from := key.DeepCopy()
			Expect(w.client.Get(ctx, client.ObjectKeyFromObject(key), from)).To(Succeed())
			from.Data["accessKeyId"] = []byte("another")
			Expect(w.client.Update(ctx, from)).To(Succeed())
			Expect(secrets()).To(BeEmpty())
			Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: backups}, secret)).To(Succeed())
			Expect(secret.Data).To(HaveKeyWithValue("accessKeyId", []byte("another")))

			By("deleting the login")
			Expect(w.client.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: login}})).To(Succeed())
			Expect(secrets()).To(And(HaveLen(1), HaveKeyWithValue(login, ContainSubstring("it was deleted"))))

			By("no bucket any more, right after somebody changed the key")
			change(backups, func(s *corev1.Secret) { s.Data["accessKeyId"] = []byte("madeup-Pa55") })
			Expect(w.client.Delete(ctx, bucket.DeepCopy())).To(Succeed())
			Expect(secrets()).To(HaveKeyWithValue(backups, And(ContainSubstring("data[accessKeyId]"), ContainSubstring("chorister deletes it"))))
			Expect(client.IgnoreNotFound(w.client.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: backups}, secret))).To(Succeed())
			Expect(secrets()).To(HaveLen(2), "its own deletion is no news")
		})

		It("is backed up to the bucket, at once and only once", func() {
			w := start(same, bucket, key)
			said, condition := round(w)
			Expect(said).To(Equal("It has no backup yet"))
			Expect(condition.Status).To(Equal(metav1.ConditionUnknown))
			Expect(settings(w)).To(Equal([]any{map[string]any{"sgObjectStorage": "pay-main", "retention": int64(40), "timeout": int64(1500)}}))
			copied := &corev1.Secret{}
			Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "pay--database--main-backups"}, copied)).To(Succeed())
			Expect(copied.Data).To(Equal(map[string][]byte{"accessKeyId": []byte("id"), "secretAccessKey": []byte("secret")}))
			Expect(list(w, sgObjectStorageGVK)).To(HaveLen(1))
			Expect(list(w, sgBackupGVK)).To(HaveLen(1))
			Expect(list(w, sgBackupGVK)[0].GetLabels()).To(HaveKey(labelApplication), "the rule on parts protects it")
			round(w)
			Expect(list(w, sgBackupGVK)).To(HaveLen(1), "it still runs")

			By("keeping what StackGres filled in")
			cluster := list(w, sgClusterGVK)[0]
			Expect(unstructured.SetNestedSlice(cluster.Object, []any{map[string]any{"sgObjectStorage": "pay-main", "retention": int64(3), "timeout": int64(3000), "path": "p"}},
				"spec", "configurations", "backups")).To(Succeed())
			Expect(w.client.Update(ctx, &cluster)).To(Succeed())
			round(w)
			Expect(settings(w)).To(Equal([]any{map[string]any{"sgObjectStorage": "pay-main", "retention": int64(40), "timeout": int64(3000), "path": "p"}}))

			By("a key that is gone, which leaves what is there")
			Expect(w.client.Delete(ctx, key.DeepCopy())).To(Succeed())
			said, condition = round(w)
			Expect(condition.Status).To(Equal(metav1.ConditionFalse))
			Expect(said).To(ContainSubstring("Secret " + Namespace() + "/bucket, which the ChoCluster names for the bucket, has no accessKeyId"))
			Expect(settings(w)).To(HaveLen(1))

			By("a ChoCluster that names no bucket any more")
			Expect(w.client.Delete(ctx, bucket.DeepCopy())).To(Succeed())
			said, condition = round(w)
			Expect(condition.Status).To(Equal(metav1.ConditionFalse))
			Expect(said).To(HavePrefix("It has no backups: spec.databaseBackups"))
			Expect(settings(w)).To(BeEmpty())
			Expect(list(w, sgObjectStorageGVK)).To(BeEmpty())
			Expect(apierrors.IsNotFound(w.client.Get(ctx, client.ObjectKeyFromObject(copied), copied))).To(BeTrue(), "the key of the bucket")
			Expect(list(w, sgBackupGVK)).NotTo(BeEmpty(), "they say where the backups are")

			By("no bucket any more for an archived database either")
			w = start(same, bucket, key)
			round(w)
			w.db.Status.Lifecycle, w.db.Finalizers = "Archived", []string{dbFinalizerName}
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			Expect(w.client.Delete(ctx, bucket.DeepCopy())).To(Succeed())
			_, err := (&ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(append(settings(w), list(w, sgObjectStorageGVK), list(w, schema.GroupVersionKind{Version: "v1", Kind: "Secret"}))).To(HaveExactElements(BeEmpty(), BeEmpty()))
		})

		DescribeTable("gets the key of the bucket nowhere else", func(change func(*corev1.Namespace)) {
			w := start(change, bucket, key)
			said, condition := round(w)
			Expect(said).To(Equal("It has no backups, because only production has"))
			Expect(condition).To(BeNil())
			Expect(list(w, schema.GroupVersionKind{Version: "v1", Kind: "Secret"})).To(BeEmpty())
			Expect(list(w, sgBackupGVK)).To(BeEmpty())
			Expect(settings(w)).To(BeEmpty())
		},
			Entry("in a sandbox", func(ns *corev1.Namespace) { ns.Labels[labelSandbox] = "dana" }),
			Entry("in a namespace of nobody", func(ns *corev1.Namespace) { ns.Annotations = nil }),
			Entry("in one that only says it is a domain", func(ns *corev1.Namespace) { ns.Annotations[ownership.Annotation] = "ChoApplication/cho-system/shop" }),
		)

		// The entries are functions, because they are made when the suite begins, and time passes until a test runs.
		DescribeTable("says how its backups are", func(there func() []client.Object, status metav1.ConditionStatus, reason, says string, starts bool) {
			w := start(same, append(there(), bucket, key)...)
			said, condition := round(w)
			Expect(said).To(ContainSubstring(says))
			Expect([]any{condition.Status, condition.Reason, condition.Message}).To(Equal([]any{status, reason, said}))
			isNew := func(b unstructured.Unstructured) bool { return strings.HasPrefix(b.GetName(), "pay-main-") }
			Expect(slices.ContainsFunc(list(w, sgBackupGVK), isNew)).To(Equal(starts))
		},
			Entry("one of today", func() []client.Object { return []client.Object{backup("b", 23*time.Hour, done())} }, metav1.ConditionTrue, "Recent", "in s3://safe/folder/b", false),
			Entry("one of yesterday", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("a", 49*time.Hour, done())}
			}, metav1.ConditionTrue, "Recent", "in s3://safe/folder/b", true),
			Entry("one that is too old", func() []client.Object { return []client.Object{backup("b", 49*time.Hour, done())} }, metav1.ConditionFalse, "BackupTooOld", "in s3://safe/folder/b, although", true),
			Entry("a failed one after it", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("f", time.Minute, failed())}
			}, metav1.ConditionFalse, "BackupFailed", "failed: no way", false),
			Entry("one that failed a while ago", func() []client.Object { return []client.Object{backup("f", 2*time.Hour, failed())} }, metav1.ConditionFalse, "BackupFailed", "It has no backup yet. The one of", true),
			Entry("a failed one before it", func() []client.Object {
				return []client.Object{backup("b", time.Hour, done()), backup("f", 2*time.Hour, failed())}
			}, metav1.ConditionTrue, "Recent", "folder/b", false),
			Entry("one that takes its time", func() []client.Object { return []client.Object{backup("h", 5*time.Minute, running())} }, metav1.ConditionUnknown, "FirstBackup", "no backup yet", false),
			Entry("one that StackGres stopped", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("h", 26*time.Minute, map[string]any{"status": "Failed",
					"failure": "a long log\ncommand terminated with exit code 124\n"})}
			}, metav1.ConditionFalse, "BackupFailed", "failed: it wasn't complete in the time that chorister gives it", false),
			Entry("one whose pod was lost", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("h", 26*time.Minute, map[string]any{"status": "Failed"})}
			},
				metav1.ConditionFalse, "BackupFailed", "failed: StackGres doesn't say why. That happens when its pod is lost", false),
			Entry("one that failed with a long log", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("h", 26*time.Minute, map[string]any{"status": "Failed",
					"failure": "INFO: one\nERROR: two\nERROR: the bucket is away\ncommand terminated with exit code 1\n"})}
			}, metav1.ConditionFalse, "BackupFailed",
				"failed: ERROR: the bucket is away", false),
			// As wal-g 3 writes it, by its source.
			Entry("one that the bucket refused, which wal-g says some lines before its last one", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("h", 26*time.Minute, map[string]any{"status": "Failed",
					"failure": "Backup failed while perfroming backup-push:\nINFO: 2026/12/26 15:10:57.000000 Starting part 1 ...\n" +
						"ERROR: 2026/12/26 15:10:58.100000 failed to upload 'folder/part_001.tar.lz4' to bucket 'safe': AccessDenied: no key\n\tstatus code: 403, request id: 7\n" +
						"ERROR: 2026/12/26 15:10:58.100001 upload: could not upload 'base_1/tar_partitions/part_001.tar.lz4'\n" +
						"ERROR: 2026/12/26 15:10:58.100002 failed to upload 'folder/part_001.tar.lz4' to bucket 'safe': AccessDenied: no key\n\tstatus code: 403, request id: 7\n" +
						"ERROR: 2026/12/26 15:10:58.100003 Unable to continue the backup process because of the loss of a part 1.\n" +
						"ERROR: 2026/12/26 15:10:58.108063 unable to complete uploads\ncommand terminated with exit code 1\n"})}
			}, metav1.ConditionFalse, "BackupFailed",
				"failed: ERROR: 2026/12/26 15:10:58.100002 failed to upload 'folder/part_001.tar.lz4' to bucket 'safe': AccessDenied: no key status code: 403, request id: 7", false),
			Entry("one of which wal-g says only that it failed", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("h", 26*time.Minute, map[string]any{"status": "Failed",
					"failure": "INFO: one\nERROR: unable to complete uploads\ncommand terminated with exit code 1\n"})}
			}, metav1.ConditionFalse, "BackupFailed", "failed: ERROR: unable to complete uploads", false),
			Entry("one that nobody stops, although one failed before", func() []client.Object {
				return []client.Object{backup("b", 25*time.Hour, done()), backup("f", 2*time.Hour, failed()),
					backup("h", 31*time.Minute, running())}
			}, metav1.ConditionFalse, "BackupFailed", "failed: it wasn't complete after 30m0s, so chorister gave it up", false),
			Entry("one that failed soon after it was asked for the first time", func() []client.Object { return []client.Object{backup("f", 6*time.Minute, failed())} }, metav1.ConditionFalse, "BackupFailed", "failed: no way", true),
			Entry("one that somebody else wrote", func() []client.Object {
				return []client.Object{backup("b", time.Hour, done(), func(b *unstructured.Unstructured) { b.SetLabels(nil) })}
			}, metav1.ConditionUnknown, "FirstBackup", "no backup yet", true),
			Entry("one in another bucket", func() []client.Object {
				return []client.Object{backup("b", time.Hour, done(), func(b *unstructured.Unstructured) {
					_ = unstructured.SetNestedField(b.Object, "old", "status", "sgBackupConfig", "storage", "s3Compatible", "bucket")
				})}
			}, metav1.ConditionUnknown, "FirstBackup", "no backup yet", true),
			Entry("one of another database", func() []client.Object {
				return []client.Object{backup("b", time.Hour, done(), func(b *unstructured.Unstructured) {
					_ = unstructured.SetNestedField(b.Object, "pay-other", "spec", "sgCluster")
				})}
			}, metav1.ConditionUnknown, "FirstBackup", "no backup yet", true),
		)

		DescribeTable("gets one when a file with changes was lost, but at most one an hour", func(there func() []client.Object, starts bool) {
			w := start(same, append(there(), bucket, key)...)
			before := len(list(w, sgBackupGVK))
			r := &ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}
			plan, err := r.planBackups(ctx, w.db)
			Expect(err).NotTo(HaveOccurred())
			plan.gap = true
			_, err = r.backUp(ctx, w.db, plan, true)
			Expect(err).NotTo(HaveOccurred())
			Expect(len(list(w, sgBackupGVK)) > before).To(Equal(starts))
		},
			Entry("two hours after the last one", func() []client.Object { return []client.Object{backup("b", 2*time.Hour, done())} }, true),
			Entry("not half an hour after it", func() []client.Object { return []client.Object{backup("b", 30*time.Minute, done())} }, false),
			Entry("not half an hour after one that failed", func() []client.Object {
				return []client.Object{backup("b", 2*time.Hour, done()), backup("f", 30*time.Minute, failed())}
			}, false),
			Entry("not while one runs", func() []client.Object {
				return []client.Object{backup("b", 2*time.Hour, done()), backup("h", 5*time.Minute, running())}
			}, false),
		)

		DescribeTable("gets a last one when its domain is taken out", func(there func() *unstructured.Unstructured, runs, starts bool, says string) {
			domains = nil                          // Nobody noted when it was taken out, so one of the last hour counts.
			w := start(same, there(), bucket, key) // Its times count from now, and not from when the suite began.
			r := &ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}
			plan, err := r.planBackups(ctx, w.db)
			Expect(err).NotTo(HaveOccurred())
			before := len(list(w, sgBackupGVK))
			said, err := r.backUp(ctx, w.db, plan, runs)
			Expect(err).NotTo(HaveOccurred())
			Expect(said).To(ContainSubstring(says))
			Expect(len(list(w, sgBackupGVK)) > before).To(Equal(starts))
		},
			Entry("although there is one of today", func() *unstructured.Unstructured { return backup("b", 2*time.Hour, done()) }, true, true, "in s3://safe/folder/b"),
			Entry("once", func() *unstructured.Unstructured { return backup("b", time.Minute, done()) }, true, false, "in s3://safe/folder/b"),
			Entry("and says that it can't", func() *unstructured.Unstructured { return backup("b", 2*time.Hour, done()) }, false, false, "can't get a last one while it doesn't run"),
			Entry("and says since when it takes", func() *unstructured.Unstructured {
				return backup("h", time.Minute, map[string]any{"status": "Running"})
			}, true, false, "It has no backup yet. StackGres was asked for a last one at 20"),
			Entry("soon after one failed", func() *unstructured.Unstructured { return backup("f", 6*time.Minute, failed()) }, true, true, "failed: no way"),
			Entry("but not at once", func() *unstructured.Unstructured { return backup("f", 4*time.Minute, failed()) }, true, false, "failed: no way"),
		)

		It("ends a backup that hangs before the next one starts", func() {
			job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "h-backup"}}
			w := start(same, bucket, key, job, backup("h", 61*time.Minute, running()))
			round(w)
			Expect(apierrors.IsNotFound(w.client.Get(ctx, client.ObjectKeyFromObject(job), job))).To(BeTrue(), "its pod could still start")
			there := list(w, sgBackupGVK)
			Expect(there).To(HaveLen(2))
			state, _, _ := unstructured.NestedString(there[0].Object, "status", "process", "status")
			Expect([]string{there[0].GetName(), state}).To(Equal([]string{"h", "Failed"}))
			_, condition := round(w)
			Expect(condition.Reason).To(Equal("BackupFailed"), "until one is complete")
			Expect(list(w, sgBackupGVK)).To(HaveLen(2), "one at a time")
		})

		It("gets twice the time after one that ran out of it, an hour later", func() {
			gave := func(minutes int64) func(*unstructured.Unstructured) {
				return func(b *unstructured.Unstructured) {
					_ = unstructured.SetNestedField(b.Object, minutes*60, "spec", "timeout")
				}
			}
			ranOut := func() map[string]any {
				return map[string]any{"status": "Failed", "failure": "a long log\ncommand terminated with exit code 124\n"}
			}
			// next returns how many minutes the next backup and the SGCluster have, or 0 if none starts.
			next := func(w world) []any {
				GinkgoHelper()
				round(w)
				for _, b := range list(w, sgBackupGVK) {
					if strings.HasPrefix(b.GetName(), "pay-main-") {
						seconds, _, _ := unstructured.NestedInt64(b.Object, "spec", "timeout")
						return []any{seconds / 60, settings(w)[0].(map[string]any)["timeout"].(int64) / 60}
					}
				}
				return nil
			}
			both := func(minutes int64) []any { return []any{minutes, minutes} }
			yesterday := func(minutes int64) *unstructured.Unstructured {
				return backup("b", 25*time.Hour, done(), gave(minutes))
			}
			Expect(next(start(same, bucket, key))).To(Equal(both(25)))
			Expect(next(start(same, bucket, key, backup("f", 84*time.Minute, ranOut(), gave(25))))).To(BeNil(), "the hour begins when its time was over")
			Expect(next(start(same, bucket, key, backup("f", 86*time.Minute, ranOut(), gave(25))))).To(Equal(both(50)))
			Expect(next(start(same, bucket, key, backup("f", 111*time.Minute, ranOut(), gave(50)), yesterday(25)))).To(Equal(both(100)))
			Expect(next(start(same, bucket, key, backup("f", 26*time.Hour, ranOut(), gave(20*60))))).To(Equal(both(24 * 60)))
			Expect(next(start(same, bucket, key, yesterday(50)))).To(Equal(both(50)), "less would be too little again")
			Expect(next(start(same, bucket, key, backup("f", 2*time.Hour, failed(), gave(50)), yesterday(25)))).To(Equal(both(50)))

			By("giving up one that StackGres doesn't stop only after the time that it has")
			w := start(same, bucket, key, backup("h", 54*time.Minute, running(), gave(50)))
			round(w)
			_, condition := round(w)
			Expect(condition.Reason).To(Equal("FirstBackup"))

			By("not waiting while a deletion does, but for StackGres, which takes no change just after a backup")
			domains = nil
			w = start(same, bucket, key, backup("f", 26*time.Minute, ranOut(), gave(25)))
			locked := true
			cluster := ofStackGres(w.db, sgClusterGVK, map[string]any{"configurations": map[string]any{
				"sgPostgresConfig": "x", "backups": []any{map[string]any{"sgObjectStorage": "pay-main", "timeout": int64(1500)}}}})
			Expect(w.client.Create(ctx, cluster)).To(Succeed())
			r := &ChoDatabaseReconciler{Scheme: scheme.Scheme, AuditLogger: log, Client: interceptor.NewClient(w.client.(client.WithWatch), interceptor.Funcs{
				Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
					if locked && o.GetObjectKind().GroupVersionKind() == sgClusterGVK {
						return errors.New("SGCluster update is forbidden. It is locked by some SGBackup or SGDbOps that is currently running")
					}
					return c.Update(ctx, o, opts...)
				}})}
			for _, starts := range []bool{false, true} {
				plan, err := r.planBackups(ctx, w.db)
				Expect(err).NotTo(HaveOccurred())
				_, err = r.backUp(ctx, w.db, plan, true)
				Expect(err).NotTo(HaveOccurred())
				Expect(list(w, sgBackupGVK)).To(HaveLen(map[bool]int{false: 1, true: 2}[starts]))
				locked = false
			}
			Expect(settings(w)[0]).To(HaveKeyWithValue("timeout", int64(3000)))
		})

		It("has it in the audit log from when it has no backup until it has one", func() {
			said := func() (all []string) {
				for _, e := range log.GetEvents() {
					Expect([]string{e.Application, e.Domain, e.Details["database"]}).To(Equal([]string{"bank", "pay", "pay/main"}))
					all = append(all, e.Action+" "+e.Details["reason"])
				}
				return all
			}
			w := start(same, key)
			round(w)
			round(w)
			Expect(said()).To(Equal([]string{"DatabaseNotBackedUp NoBackups"}), "once")

			By("a bucket, but no complete backup in it yet")
			named := bucket.DeepCopy()
			named.ResourceVersion = ""
			Expect(w.client.Create(ctx, named)).To(Succeed())
			_, condition := round(w)
			Expect([]any{condition.Status, condition.Reason}).To(Equal([]any{metav1.ConditionFalse, "FirstBackup"}))

			By("a complete one, while the log can't be written")
			Expect(w.client.Create(ctx, backup("b", time.Minute, done()))).To(Succeed())
			r := &ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: &switchLogger{broken: true}}
			plan, err := r.planBackups(ctx, w.db)
			Expect(err).NotTo(HaveOccurred())
			_, err = r.backUp(ctx, w.db, plan, true)
			Expect(err).To(MatchError(ContainSubstring("loki is down")))
			Expect(meta.FindStatusCondition(w.db.Status.Conditions, conditionBackedUp).Reason).To(Equal("FirstBackup"), "the next round tries again")
			round(w)
			Expect(said()).To(Equal([]string{"DatabaseNotBackedUp NoBackups", "DatabaseNotBackedUp FirstBackup", "DatabaseBackedUpAgain Recent"}))
		})

		It("still gets one each day, and a last one, while it is left as it is because its volume isn't encrypted", func() {
			domains[0].Sensitivity = "restricted" // As when chorister doesn't know any more what somebody approved.
			w := start(same, bucket, key, backup("b", 25*time.Hour, done()))
			round(w)
			for _, one := range list(w, sgBackupGVK) {
				if one.GetName() != "b" {
					Expect(w.client.Delete(ctx, &one)).To(Succeed())
				}
			}
			app := &choristerv1alpha1.ChoApplication{}
			Expect(w.client.Get(ctx, client.ObjectKey{Namespace: "cho-system", Name: "bank"}, app)).To(Succeed())
			app.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1}
			promoted, err := promotionContent{{kindDatabase, w.db}}.summary()
			Expect(err).NotTo(HaveOccurred())
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{{PromotedResource: promoted.Resources[0], Request: "req-7"}}}}
			sealRecord(app)
			Expect(w.client.Update(ctx, app)).To(Succeed())
			_, err = (&ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme}).ensureSGScript(ctx, w.db, "secret", nil)
			Expect(err).NotTo(HaveOccurred())
			about := metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}
			Expect(w.client.Create(ctx, &appsv1.StatefulSet{ObjectMeta: about, Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1))}, Status: appsv1.StatefulSetStatus{ReadyReplicas: 1}})).To(Succeed())
			about.Annotations = map[string]string{"leader": "pay-main-0", "ttl": "45", "renewTime": time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")}
			Expect(w.client.Create(ctx, &corev1.Endpoints{ObjectMeta: about})).To(Succeed()) //nolint:staticcheck // Patroni writes to this kind.
			cluster := list(w, sgClusterGVK)[0]
			script := map[string]any{"completedAt": "2026-12-25T01:39:55Z", "scripts": []any{map[string]any{"id": int64(0), "version": int64(0)}, map[string]any{"id": int64(1), "version": int64(0)}}}
			script0, script1 := maps.Clone(script), maps.Clone(script)
			script0["id"], script1["id"] = int64(0), int64(1)
			Expect(unstructured.SetNestedSlice(cluster.Object, []any{script0, script1}, "status", "managedSql", "scripts")).To(Succeed())
			Expect(w.client.Update(ctx, &cluster)).To(Succeed())
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			look := func() (time.Duration, []unstructured.Unstructured) {
				GinkgoHelper()
				r := &ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}
				result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
				Expect(meta.FindStatusCondition(w.db.Status.Conditions, "Ready")).To(HaveField("Reason", "DiskNotEncrypted"))
				return result.RequeueAfter, list(w, sgBackupGVK)
			}
			_, backups := look()
			Expect(backups).To(HaveLen(2))

			By("somebody deleting the application, when the one of today is complete")
			for _, one := range backups {
				Expect(w.client.Delete(ctx, &one)).To(Succeed())
			}
			Expect(w.client.Create(ctx, backup("b", time.Hour, done()))).To(Succeed())
			_, backups = look()
			Expect(backups).To(HaveLen(1))
			Expect(w.client.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Finalizers = []string{"test/keep"}
			Expect(w.client.Update(ctx, app)).To(Succeed())
			Expect(w.client.Delete(ctx, app)).To(Succeed())
			again, backups := look()
			Expect(backups).To(HaveLen(2))
			Expect(again).To(Equal(lastBackupCheck))
		})

		It("says how the one that ran ended when the database was archived meanwhile", func() {
			w := start(same, bucket, key, backup("h", time.Minute, running()))
			_, condition := round(w)
			Expect(condition.Reason).To(Equal("FirstBackup"))
			condition = condition.DeepCopy()
			controllerutil.AddFinalizer(w.db, dbFinalizerName)
			Expect(w.client.Update(ctx, w.db)).To(Succeed())
			setCondition(&w.db.Status.Conditions, *condition)
			w.db.Status.Lifecycle = lifecycleArchived
			w.db.Status.DeletableAfter = &metav1.Time{Time: time.Now().Add(24 * time.Hour)}
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			r := &ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}
			look := func() (time.Duration, *metav1.Condition) {
				GinkgoHelper()
				result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
				return result.RequeueAfter, meta.FindStatusCondition(w.db.Status.Conditions, conditionBackedUp)
			}
			const next = ". It is archived, so chorister makes the next one when somebody deletes it"
			again, condition := look()
			Expect(again).To(Equal(lastBackupCheck), "nothing else tells it when the backup is complete")
			Expect(condition.Status).To(Equal(metav1.ConditionUnknown))
			Expect(condition.Message).To(And(HavePrefix("It has no backup yet. StackGres has been making one since 20"), HaveSuffix(next)))

			Expect(w.client.Delete(ctx, backup("h", 0, running()))).To(Succeed())
			Expect(w.client.Create(ctx, backup("h", time.Minute, done()))).To(Succeed())
			again, condition = look()
			Expect(again).To(Equal(uneditedInterval), "only for what it runs, which is still compared")
			Expect([]any{condition.Status, condition.Reason}).To(Equal([]any{metav1.ConditionTrue, "Archived"}))
			Expect(condition.Message).To(And(HavePrefix("Its last backup is of 20"), HaveSuffix("in s3://safe/folder/h"+next)))
			Expect(w.db.Status.LastBackup.Path).To(Equal("s3://safe/folder/h"))
			Expect(list(w, sgBackupGVK)).To(HaveLen(1), "no other one starts")

			By("not calling a problem over because the database was archived")
			w.db.Status.Conditions = []metav1.Condition{{Type: conditionBackedUp, Status: metav1.ConditionFalse, Reason: "BackupTooOld", LastTransitionTime: metav1.Now(),
				Message: "Its last backup is old, although chorister makes one every day while the database runs"}}
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			_, condition = look()
			Expect([]any{condition.Status, condition.Reason}).To(Equal([]any{metav1.ConditionFalse, "BackupTooOld"}))
			Expect(condition.Message).To(HaveSuffix(next))
			Expect(log.GetEvents()).To(BeEmpty())

			By("saying it of one that may be deleted, too")
			w.db.Status.Lifecycle, w.db.Status.Conditions = lifecycleDeletable, nil
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			_, condition = look()
			Expect(condition).To(HaveField("Reason", "Archived"))
		})

		It("doesn't say that an archived database runs, or gets another backup, when StackGres can't make one any more", func() {
			w := start(same, bucket, key, backup("h", time.Minute, done()))
			round(w)
			controllerutil.AddFinalizer(w.db, dbFinalizerName)
			Expect(w.client.Update(ctx, w.db)).To(Succeed())
			setCondition(&w.db.Status.Conditions, metav1.Condition{Type: conditionApplied, Status: metav1.ConditionTrue, Reason: "AsAsked", Message: "It runs with the size small"})
			w.db.Status.Lifecycle, w.db.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now().Add(24 * time.Hour)}
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			said := func() (says [3]string) {
				GinkgoHelper()
				_, err := (&ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
				for i, name := range []string{conditionApplied, conditionBackedUp, conditionChangesSaved} {
					c := meta.FindStatusCondition(w.db.Status.Conditions, name)
					says[i] = string(c.Status) + " " + c.Reason + ": " + c.Message
				}
				return says
			}
			cluster := func() *unstructured.Unstructured { return &list(w, sgClusterGVK)[0] }
			notLooked := Equal("Unknown Archived: It is archived, and chorister doesn't look any more whether it runs the way its spec says")
			last := "in s3://safe/folder/h. It is archived"
			Expect(said()).To(HaveExactElements(notLooked, HaveSuffix(last+", so chorister makes the next one when somebody deletes it"), HaveSuffix("Before it is deleted, it gets a last backup")))

			By("its SGCluster being deleted, which a finalizer keeps")
			there := cluster()
			there.SetFinalizers([]string{"test/keep"})
			Expect(w.client.Update(ctx, there)).To(Succeed())
			Expect(w.client.Delete(ctx, there)).To(Succeed())
			none := func(why string) []any {
				return []any{And(HavePrefix("True Archived: Its last backup is of 20"), HaveSuffix(last+", and chorister can't make another one: "+why)),
					Equal("Unknown NoLastBackup: It is archived, and chorister doesn't look any more. It gets no last backup before it is deleted: " + why)}
			}
			Expect(said()).To(HaveExactElements(append([]any{notLooked}, none("its SGCluster is being deleted")...)...))

			By("the SGCluster being gone")
			there = cluster()
			there.SetFinalizers(nil)
			Expect(w.client.Update(ctx, there)).To(Succeed())
			Expect(list(w, sgClusterGVK)).To(BeEmpty())
			gone := append([]any{Equal("False NoSGCluster: StackGres doesn't run it, because it has no SGCluster")}, none("it has no SGCluster")...)
			Expect(said()).To(HaveExactElements(gone...))
			Expect(log.GetEvents()).To(BeEmpty(), "it still has its last backup")

			By("its time in the archive being over")
			w.db.Status.Lifecycle = lifecycleDeletable
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			Expect(said()).To(HaveExactElements(gone...))

			By("no backup at all")
			Expect(w.client.Delete(ctx, backup("h", 0, done()))).To(Succeed())
			w.db.Status.LastBackup, w.db.Status.LostBackup = nil, nil
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			for range 2 {
				Expect(said()[1]).To(Equal("False NoLastBackup: It has no backup yet. It is archived, and chorister can't make another one: it has no SGCluster"))
			}
			Expect(log.GetEvents()).To(HaveExactElements(HaveField("Action", actionNotBackedUp)), "once")
		})

		It("says nothing of an archived database that never ran", func() {
			w := start(same, bucket, key)
			controllerutil.AddFinalizer(w.db, dbFinalizerName)
			Expect(w.client.Update(ctx, w.db)).To(Succeed())
			w.db.Status.Lifecycle, w.db.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now().Add(24 * time.Hour)}
			Expect(w.client.Status().Update(ctx, w.db)).To(Succeed())
			_, err := (&ChoDatabaseReconciler{Client: w.client, Scheme: scheme.Scheme, AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(w.client.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
			Expect(meta.FindStatusCondition(w.db.Status.Conditions, conditionApplied)).To(BeNil(), "isEarlier goes by that")
		})

		It("is what approvers see of a database that gets none, or has a problem with them", func() {
			_, db := databaseAtWork()
			content := promotionContent{{kindDatabase, db}}
			failing := db.DeepCopy()
			failing.Status.Conditions = []metav1.Condition{{Type: conditionBackedUp, Status: metav1.ConditionFalse, Message: "The one of today failed"}}
			warned := func(production promotionContent, objects ...client.Object) []string {
				GinkgoHelper()
				says, err := content.withoutBackups(ctx, fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(objects...).Build(), production)
				Expect(err).NotTo(HaveOccurred())
				return says
			}
			Expect(warned(nil)).To(Equal([]string{"ChoDatabase main gets no backups: spec.databaseBackups of the ChoCluster doesn't say where to"}))
			Expect(warned(nil, bucket.DeepCopy())).To(BeEmpty())
			Expect(warned(promotionContent{{kindDatabase, db}}, bucket.DeepCopy())).To(BeEmpty())
			Expect(warned(promotionContent{{kindDatabase, failing}}, bucket.DeepCopy())).To(Equal([]string{"ChoDatabase main has a problem with its backups. The one of today failed"}))
		})

		It("doesn't wait after one that failed before somebody asked for the deletion", func() {
			have := &backups{failed: &sgBackup{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(time.Now().Add(-2 * time.Minute))}}}
			Expect(have.due(time.Now().Add(-time.Minute), lastBackupRetry)).To(BeTrue())
			Expect(have.due(time.Now().Add(-3*time.Minute), lastBackupRetry)).To(BeFalse())
		})

		// On a cluster, StackGres takes a while to tell the pod of the bucket, and a backup before that fails with this. Here the SGBackup and the times are made up.
		It("asks again after a minute for one that began before StackGres had given the database its bucket", func() {
			const noStorage = "INFO: Backup starts\nERROR: 2026/12/28 10:00:00.000000 Failed to find any configured storage\ncommand terminated with exit code 1"
			const waits = "StackGres hadn't given the database its bucket yet"
			after := func(written, tried time.Duration, failure string, leaves bool) (int, *metav1.Condition) {
				GinkgoHelper()
				w := start(same, bucket, key)
				round(w)
				for _, b := range list(w, sgBackupGVK) {
					Expect(w.client.Delete(ctx, &b)).To(Succeed())
				}
				Expect(w.client.Create(ctx, backup("tried", tried, map[string]any{"status": "Failed", "failure": failure}))).To(Succeed())
				if leaves {
					w.db.DeletionTimestamp = &metav1.Time{Time: time.Now().Add(-time.Hour)}
				}
				w.client = notedAt{w.client, time.Now().Add(-written)}
				_, condition := round(w)
				before := condition.DeepCopy()
				_, condition = round(w)
				Expect(condition.Reason).To(Equal(before.Reason))
				return len(slices.DeleteFunc(list(w, sgBackupGVK), func(b unstructured.Unstructured) bool { return b.GetName() == "tried" })), condition
			}
			for _, leaves := range []bool{false, true} {
				started, condition := after(20*time.Second, 10*time.Second, noStorage, leaves)
				Expect(started).To(BeZero(), "it would fail as well")
				Expect(condition).To(And(HaveField("Reason", "FirstBackup"), HaveField("Message", ContainSubstring(waits))))

				started, condition = after(80*time.Second, 70*time.Second, noStorage, leaves)
				Expect(started).To(Equal(1))
				Expect(condition).To(And(HaveField("Reason", "FirstBackup"), HaveField("Message", Not(ContainSubstring(waits)))))

				for _, other := range []func() (int, *metav1.Condition){
					func() (int, *metav1.Condition) { return after(80*time.Second, 70*time.Second, "ERROR: no way", leaves) },
					func() (int, *metav1.Condition) { return after(10*time.Minute, 70*time.Second, noStorage, leaves) },
				} {
					started, condition = other()
					Expect(started).To(BeZero())
					Expect(condition.Reason).To(Equal("BackupFailed"))
				}
			}
		})

		It("forgets failed ones but the last", func() {
			w := start(same, bucket, key, backup("f1", 4*time.Hour, failed()), backup("f2", 3*time.Hour, failed()), backup("f3", 2*time.Hour, failed()))
			round(w)
			name := func(b unstructured.Unstructured) string { return b.GetName() }
			Expect(list(w, sgBackupGVK)).To(ConsistOf(WithTransform(name, Equal("f3")), WithTransform(name, HavePrefix("pay-main-"))))
		})
	})

	Describe("begins with a backup", func() {
		const of = "s3://safe/sgbackups.stackgres.io/bank-pay/pay-main/2026-12-25-04-24-21/16"
		bucket := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}, Spec: choristerv1alpha1.ChoClusterSpec{
			DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: "https://s3.example.com", CredentialsSecret: "bucket"}}}
		plan := &backupPlan{app: &choristerv1alpha1.ChoApplication{}, bucket: bucket.Spec.DatabaseBackups, storage: "pay-main"}
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "data", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}}}
		begin := func(plan *backupPlan, change func(*choristerv1alpha1.ChoDatabase), more ...client.Object) (client.Client, *choristerv1alpha1.ChoDatabase, error) {
			namespace, db := databaseAtWork()
			db.Spec.RestoreFrom = of
			change(db)
			writes := 0
			c := withStackGres(&writes, append(more, namespace, db, ofStackGres(db, sgObjectStorageGVK, map[string]any{"type": "s3Compatible"}))...)
			return c, db, (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", plan)
		}
		same := func(*choristerv1alpha1.ChoDatabase) {}
		beginsWith := func(c client.Client) string {
			GinkgoHelper()
			cluster := &unstructured.Unstructured{}
			cluster.SetGroupVersionKind(sgClusterGVK)
			Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"}, cluster)).To(Succeed())
			name, _, _ := unstructured.NestedString(cluster.Object, "spec", "initialData", "restore", "fromBackup", "name")
			return name
		}
		noNode, log := false, audit.NewMemoryLogger()
		BeforeEach(func() { log = audit.NewMemoryLogger() })
		says := func(c client.Client, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, runs ...metav1.ConditionStatus) metav1.Condition {
			GinkgoHelper()
			ready := metav1.Condition{Status: append(runs, metav1.ConditionTrue)[0], Message: "Runs"}
			Expect((&ChoDatabaseReconciler{Client: c, AuditLogger: log}).sayRestored(ctx, db, plan, noNode, &ready)).To(Succeed())
			return ready
		}

		It("of which only the files in the bucket are left", func() {
			c, db, err := begin(plan, func(db *choristerv1alpha1.ChoDatabase) {
				db.Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{User: "shop.web", Admitted: true}}
				noteBroughtBy(&choristerv1alpha1.ChoDatabase{}, db, &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pay-1"}}, false)
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			Expect(db.Status.Consumers).To(ConsistOf(HaveField("Admitted", false)), "the logins of the backup come back first")
			backup := &unstructured.Unstructured{}
			backup.SetGroupVersionKind(sgBackupGVK)
			Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: beginsWith(c)}, backup)).To(Succeed())
			folder, _, _ := unstructured.NestedString(backup.Object, "status", "backupPath")
			Expect(folder).To(Equal(strings.TrimPrefix(of, "s3://safe/")))
			have, err := readBackups(ctx, c, "bank-pay", "pay-main", "safe", db.UID)
			Expect(err).NotTo(HaveOccurred())
			Expect(have.last).To(BeNil(), "the new database has none of its own yet")

			Expect(says(c, db, plan, metav1.ConditionFalse).Message).To(ContainSubstring("doesn't start if that isn't in the bucket"))
			Expect(db.Status.Restored).To(BeNil(), "it doesn't run yet")
			noNode = true
			Expect(says(c, db, plan, metav1.ConditionFalse).Message).To(Equal("Runs"), "nobody has looked into the bucket")
			noNode = false
			Expect(log.GetEvents()).To(BeEmpty(), "it doesn't run yet")
			asked := *plan
			asked.app = &choristerv1alpha1.ChoApplication{Status: choristerv1alpha1.ChoApplicationStatus{Promoted: map[string]choristerv1alpha1.LastPromotion{
				"pay": {Resources: []choristerv1alpha1.PromotedComponent{{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: "main"}, Request: "pay-2"}}}}}} // which wanted the same
			for range 2 {
				Expect(says(c, db, &asked).Message).To(Equal("Runs. It began with the backup " + of))
			}
			Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", "DatabaseRestored"), HaveField("Domain", "pay"),
				HaveField("Details", Equal(map[string]string{"database": "pay/main", "backup": of, "request": "pay-1"})))))
			Expect(db.Status.Restored.Path).To(Equal(of))
		})

		It("not a second time when its data is lost later, because the backup is old by then", func() {
			c, _, err := begin(plan, func(db *choristerv1alpha1.ChoDatabase) {
				db.Status.Restored = &choristerv1alpha1.RestoredBackup{Path: of}
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(beginsWith(c)).To(BeEmpty())
		})

		It("never over data that is there, and doesn't claim it", func() {
			c, db, err := begin(plan, same, claim.DeepCopy())
			Expect(err).NotTo(HaveOccurred())
			Expect(beginsWith(c)).To(BeEmpty())
			ready := says(c, db, plan)
			Expect([]any{ready.Status, ready.Reason}).To(Equal([]any{metav1.ConditionFalse, "NotRestored"}))
			Expect(db.Status.Restored).To(BeNil())
		})

		It("and never with the data of the database that had its name before", func() {
			now := metav1.NewTime(time.Now().Truncate(time.Second))
			before := metav1.NewTime(now.Add(-time.Hour))
			cluster := func(made metav1.Time, going bool) client.Object {
				one := ofStackGres(&choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "pay"}},
					sgClusterGVK, map[string]any{})
				one.SetCreationTimestamp(made)
				if going {
					one.SetDeletionTimestamp(&now)
					one.SetFinalizers([]string{"stackgres.io/x"})
				}
				return one
			}
			volume := func(made metav1.Time) client.Object {
				one := claim.DeepCopy()
				one.CreationTimestamp = made
				one.Annotations = map[string]string{expiredAnnotation: annotationTrue}
				return one
			}
			left := func() client.Object { // Somebody deleted the database past the rules.
				one := volume(before)
				one.SetAnnotations(nil)
				return one
			}
			isNew := func(db *choristerv1alpha1.ChoDatabase) { db.Spec.RestoreFrom, db.CreationTimestamp = "", now }
			for why, there := range map[string][]client.Object{
				"SGCluster pay-main is still there": {cluster(before, true), volume(before)},
				"volume claim data is still there":  {volume(before)},
				"SGCluster pay-main is":             {cluster(before, true), left()},
				"":                                  {cluster(before, false), volume(before)}, // Somebody only lost its ChoDatabase.
			} {
				_, _, err := begin(plan, isNew, there...)
				if why == "" {
					Expect(err).NotTo(BeAssignableToTypeOf(restoreError("")))
				} else {
					Expect(err).To(And(BeAssignableToTypeOf(restoreError("")), MatchError(ContainSubstring(why))))
				}
			}
			c, _, err := begin(plan, isNew, volume(now)) // Somebody deleted its own SGCluster.
			Expect(err).NotTo(HaveOccurred())
			Expect(beginsWith(c)).To(BeEmpty())
			c, _, err = begin(plan, isNew, left())
			Expect(err).NotTo(HaveOccurred(), "nobody gave that data up")
			Expect(beginsWith(c)).To(BeEmpty())
			took := func(db *choristerv1alpha1.ChoDatabase) { // The same, and it had taken that over.
				isNew(db)
				db.Status.Conditions = []metav1.Condition{{Type: conditionApplied, Status: metav1.ConditionTrue}}
			}
			_, _, err = begin(plan, took, volume(before))
			Expect(err).NotTo(HaveOccurred())

			By("which Kubernetes can only collect while they have their dead owner and the mark that their time is over")
			owned := volume(before)
			owned.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "pay-main", UID: "dead"}})
			for want, change := range map[int]func(*choristerv1alpha1.ChoDatabase){1: isNew, 0: took} {
				_, db := databaseAtWork()
				change(db)
				writes := 0
				c := withStackGres(&writes, owned.DeepCopyObject().(client.Object))
				Expect(dropDeadOwners(ctx, c, db, false)).To(Succeed())
				Expect(markVolumes(ctx, c, db)).To(Succeed())
				kept := &corev1.PersistentVolumeClaim{}
				Expect(c.Get(ctx, client.ObjectKeyFromObject(owned), kept)).To(Succeed())
				Expect(kept.OwnerReferences).To(HaveLen(want))
				Expect(kept.Annotations).To(HaveLen(want))
			}

			By("or without one, if the next database shall have it")
			owned.SetAnnotations(nil)
			for sandbox, want := range map[bool]int{true: 1, false: 0} {
				_, db := databaseAtWork()
				isNew(db)
				writes := 0
				c := withStackGres(&writes, owned.DeepCopyObject().(client.Object))
				Expect(dropDeadOwners(ctx, c, db, sandbox)).To(Succeed())
				kept := &corev1.PersistentVolumeClaim{}
				Expect(c.Get(ctx, client.ObjectKeyFromObject(owned), kept)).To(Succeed())
				Expect(kept.OwnerReferences).To(HaveLen(want))
			}
		})

		It("in production only", func() {
			c, db, err := begin(&backupPlan{}, same)
			Expect(err).NotTo(HaveOccurred())
			Expect(beginsWith(c)).To(BeEmpty())
			Expect(says(c, db, &backupPlan{}).Message).To(ContainSubstring("It began empty"))
		})

		DescribeTable("or isn't made at all", func(plan *backupPlan, from, why string) {
			c, _, err := begin(plan, func(db *choristerv1alpha1.ChoDatabase) { db.Spec.RestoreFrom = from })
			Expect(err).To(BeAssignableToTypeOf(restoreError("")))
			Expect(err).To(MatchError(ContainSubstring(why)))
			clusters := &unstructured.UnstructuredList{}
			clusters.SetGroupVersionKind(sgClusterGVK)
			Expect(c.List(ctx, clusters)).To(Succeed())
			Expect(clusters.Items).To(BeEmpty())
		},
			Entry("without a bucket", &backupPlan{app: plan.app}, of, "names no bucket"),
			Entry("without its key", &backupPlan{app: plan.app, bucket: plan.bucket, problem: "no key"}, of, "no key"),
			Entry("from another bucket", plan, strings.Replace(of, "safe", "other", 1), "has the key of bucket safe"),
			Entry("from another application", plan, strings.Replace(of, "bank-pay", "shop-pay", 1), "isn't a backup of this database"),
		)

		DescribeTable("which a promotion can bring", func(why string, production promotionContent, more ...client.Object) {
			namespace, db := databaseAtWork()
			db.Spec.RestoreFrom = of
			writes := 0
			problem, err := promotionContent{{"ChoDatabase", db}}.cantRestore(ctx, withStackGres(&writes, append(more, namespace)...), "bank-pay", production)
			Expect(err).NotTo(HaveOccurred())
			if why == "" {
				Expect(problem).To(BeEmpty())
			}
			Expect(problem).To(ContainSubstring(why))
		},
			Entry("into an empty place", "", nil, bucket.DeepCopy()),
			Entry("again, when it is there", "", promotionContent{{"ChoDatabase", &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{RestoreFrom: of}}}}, bucket.DeepCopy(), claim.DeepCopy()),
			Entry("but not over data", "has data in production", promotionContent{{"ChoDatabase", &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main"}}}},
				bucket.DeepCopy(), claim.DeepCopy()),
			Entry("nor over what somebody left who deleted the database", "ChoDatabase/main isn't in production any more, but its data is: on PersistentVolumeClaim "+claim.Name+". "+
				"A backup is never put over that. Take spec.restoreFrom out and ask again: the database then starts with the data on that claim", nil, bucket.DeepCopy(), claim.DeepCopy()),
			Entry("but not without a bucket", "names no bucket", nil),
		)

		Describe("as it was at a certain time", func() {
			const folder = "sgbackups.stackgres.io/bank-pay/pay-main/2026-12-25-04-24-21/16"
			clock := func(text string) time.Time {
				GinkgoHelper()
				at, err := time.Parse(time.RFC3339, text)
				Expect(err).NotTo(HaveOccurred())
				return at
			}
			var (
				files map[string]string // when each got into the bucket
				away  bool
				real  *choristerv1alpha1.ChoCluster
				key   client.Object
			)
			backup := func(first, at string) {
				name := folder + "/basebackups_005/base_0000000100000000000000" + first
				files[name+"/tar_partitions/part_001.tar.lz4"], files[name+backupNote] = at, at
			}
			changed := func(name, at string) { files[folder+"/wal_005/"+name+".lz4"] = at }
			BeforeEach(func() {
				away, files = false, map[string]string{}
				backup("02", "2026-11-25T02:00:30Z")
				backup("04", "2026-11-26T02:00:30.500Z") // The rows are deleted between that one and the next.
				backup("07", "2026-11-27T02:00:30Z")
				for name, at := range map[string]string{"02": "2026-11-25T02:00:20Z", "03": "2026-11-25T12:00:00Z", "04": "2026-11-26T02:00:20Z",
					"05": "2026-11-26T14:29:10Z", "06": "2026-11-26T14:33:00Z", "07": "2026-11-27T02:00:20Z", "08": "2026-11-27T08:00:00Z"} {
					changed("0000000100000000000000"+name, at)
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
					if away {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					_, _ = fmt.Fprint(w, "<ListBucketResult>")
					for _, name := range slices.Sorted(maps.Keys(files)) {
						if strings.HasPrefix(name, q.URL.Query().Get("prefix")) && name > q.URL.Query().Get("start-after") {
							_, _ = fmt.Fprintf(w, "<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>9</Size></Contents>", name, files[name])
						}
					}
					_, _ = fmt.Fprint(w, "</ListBucketResult>")
				}))
				DeferCleanup(server.Close)
				real = bucket.DeepCopy()
				real.Spec.DatabaseBackups.Endpoint = server.URL
				key = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: "bucket"},
					Data: map[string][]byte{backupAccessKey: []byte("me"), backupSecretKey: []byte("x")}}
			})
			goesTo := func(at string) func(*choristerv1alpha1.ChoDatabase) {
				return func(db *choristerv1alpha1.ChoDatabase) { db.Spec.RestoreTime = &metav1.Time{Time: clock(at)} }
			}
			opened := func() *backupPlan {
				return &backupPlan{app: plan.app, bucket: real.Spec.DatabaseBackups, storage: "pay-main",
					key: map[string][]byte{backupAccessKey: []byte("me"), backupSecretKey: []byte("x")}}
			}
			ready := says
			// took is what wal-g calls the backup, and the time that StackGres gives PostgreSQL.
			took := func(c client.Client) (string, string) {
				GinkgoHelper()
				cluster, sgBackup := &unstructured.Unstructured{}, &unstructured.Unstructured{}
				cluster.SetGroupVersionKind(sgClusterGVK)
				Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"}, cluster)).To(Succeed())
				at, _, _ := unstructured.NestedString(cluster.Object, "spec", "initialData", "restore", "fromBackup", "pointInTimeRecovery", "restoreToTimestamp")
				sgBackup.SetGroupVersionKind(sgBackupGVK)
				Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: beginsWith(c)}, sgBackup)).To(Succeed())
				name, _, _ := unstructured.NestedString(sgBackup.Object, "status", "internalName")
				return name, at
			}
			// asks is what a request for that time gets: what it says to those who decide, and why it fails.
			asks := func(at string, production promotionContent, more ...client.Object) (*choristerv1alpha1.PromotionContent, string) {
				GinkgoHelper()
				namespace, db := databaseAtWork()
				db.Spec.RestoreFrom = of
				goesTo(at)(db)
				writes := 0
				c := withStackGres(&writes, append(more, namespace, real.DeepCopy(), key)...)
				content, says := promotionContent{{kindDatabase, db}}, &choristerv1alpha1.PromotionContent{}
				var err error
				says.RestorePoints, says.Warnings, err = content.restorePoints(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				problem, err := content.cantRestore(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				return says, problem
			}

			It("with the newest backup that was complete by then, though there is a later one", func() {
				says, problem := asks("2026-11-26T15:30:00+01:00", nil)
				Expect(problem).To(BeEmpty())
				Expect(says.Warnings).To(BeEmpty())
				Expect(says.Restores()).To(Equal([]string{"ChoDatabase/main begins as it was at 2026-11-26T14:30:00Z with the backup " + of +
					" (from base_000000010000000000000004, complete since 2026-11-26T02:00:30Z)"}))

				c, db, err := begin(opened(), goesTo("2026-11-26T15:30:00+01:00"))
				Expect(err).NotTo(HaveOccurred())
				name, at := took(c)
				Expect([]string{name, at}).To(Equal([]string{"base_000000010000000000000004", "2026-11-26T14:30:00Z"}))

				waits := ready(c, db, opened(), metav1.ConditionFalse).Message
				Expect(waits).To(And(ContainSubstring("as it was at 2026-11-26T14:30:00Z"), ContainSubstring("it takes base_000000010000000000000004"),
					ContainSubstring("recovery ended before configured recovery target was reached"), ContainSubstring("without spec.restoreTime")))
				Expect(db.Status.Restored).To(BeNil())
				Expect(ready(c, db, opened()).Message).To(Equal("Runs. It began with the backup " + of + " as it was at 2026-11-26T14:30:00Z"))
				Expect(log.GetEvents()).To(ConsistOf(HaveField("Details", And(HaveKeyWithValue("asItWasAt", "2026-11-26T14:30:00Z"), HaveKeyWithValue("tookBackup", "base_000000010000000000000004")))))
				Expect(db.Status.Restored).To(And(HaveField("Backup", "base_000000010000000000000004"), HaveField("Time.Time", BeTemporally("==", clock("2026-11-26T14:30:00Z")))))

				By("and nothing that gets into the bucket later changes that")
				backup("05", "2026-11-26T14:29:50Z")
				r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", opened())).To(Succeed())
				name, _ = took(c)
				Expect(name).To(Equal("base_000000010000000000000004"))
			})

			DescribeTable("but not at a time that nobody can get to", func(at, why string, change func()) {
				change()
				_, problem := asks(at, nil)
				Expect(problem).To(And(HavePrefix("ChoDatabase/main can't begin with its backup: "), ContainSubstring(why)))
				c, _, err := begin(opened(), goesTo(at))
				Expect(err).To(And(BeAssignableToTypeOf(restoreError("")), MatchError(ContainSubstring(why))))
				clusters := &unstructured.UnstructuredList{}
				clusters.SetGroupVersionKind(sgClusterGVK)
				Expect(c.List(ctx, clusters)).To(Succeed())
				Expect(clusters.Items).To(BeEmpty(), "it would be empty, or have later changes")
			},
				Entry("because it is in the future", "2999-01-01T00:00:00Z", "spec.restoreTime is in the future", func() {}),
				Entry("because no backup was complete by then", "2026-11-25T02:00:29Z", "no backup in "+of+" was complete by 2026-11-25T02:00:29Z, which spec.restoreTime names. The first one was at 2026-11-25T02:00:31Z", func() {}),
				Entry("because it is after the last change in the bucket", "2026-11-27T08:00:01Z",
					"the last changes got into the bucket at 2026-11-27T08:00:00Z, and spec.restoreTime names a later time: 2026-11-27T08:00:01Z. Take spec.restoreTime out", func() {}),
				Entry("because a file before it is missing", "2026-11-26T14:30:00Z", "file 5 with changes is missing in the bucket, and what comes before it got there by 2026-11-26T02:00:30Z",
					func() { delete(files, folder+"/wal_005/000000010000000000000005.lz4") }),
				Entry("because there is only the note of a backup", "2026-11-26T14:30:00Z", "there is no complete backup in "+of,
					func() {
						maps.DeleteFunc(files, func(name, _ string) bool { return strings.Contains(name, "tar_partitions") })
					}),
			)

			It("with the backup before one that has lost its data", func() {
				delete(files, folder+"/basebackups_005/base_000000010000000000000004/tar_partitions/part_001.tar.lz4")
				says, problem := asks("2026-11-26T14:30:00Z", nil)
				Expect(problem).To(BeEmpty())
				Expect(says.RestorePoints).To(ConsistOf(HaveField("Backup", "base_000000010000000000000002")))
			})

			It("also when another instance took over in between", func() {
				delete(files, folder+"/wal_005/000000010000000000000005.lz4")
				changed("00000002.history", "2026-11-26T14:20:00Z")
				changed("000000020000000000000005", "2026-11-26T14:29:10Z")
				changed("000000020000000000000006", "2026-11-26T14:33:00Z")
				_, problem := asks("2026-11-26T14:30:00Z", nil)
				Expect(problem).To(BeEmpty())
			})

			It("which those who decide see also while the bucket is away, and it isn't made before that is back", func() {
				away = true
				says, problem := asks("2026-11-26T14:30:00Z", nil)
				Expect(problem).To(BeEmpty())
				Expect(says.Restores()).To(ConsistOf(And(ContainSubstring("as it was at 2026-11-26T14:30:00Z"), ContainSubstring("the newest backup that was complete by then"))))
				Expect(says.Warnings).To(ConsistOf(And(HavePrefix("Nobody knows yet whether ChoDatabase main can go back to 2026-11-26T14:30:00Z"), ContainSubstring("503"))))
				_, _, err := begin(opened(), goesTo("2026-11-26T14:30:00Z"))
				Expect(err).To(And(BeAssignableToTypeOf(restoreError("")), MatchError(ContainSubstring("503"))))
			})

			It("but never over the data of one that runs, also if that began with the same backup", func() {
				there := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{RestoreFrom: of}}
				_, problem := asks("2026-11-26T14:30:00Z", promotionContent{{kindDatabase, there}}, claim.DeepCopy())
				Expect(problem).To(ContainSubstring("has data in production, and a backup is never put over that"))
				goesTo("2026-11-26T14:30:00Z")(there)
				says, problem := asks("2026-11-26T15:30:00+01:00", promotionContent{{kindDatabase, there}}, claim.DeepCopy())
				Expect(problem).To(BeEmpty(), "an earlier promotion brought it")
				Expect(says.Restores()).To(BeEmpty())

				c, db, err := begin(opened(), func(db *choristerv1alpha1.ChoDatabase) { // Its spec got a time past the promotion.
					goesTo("2026-11-26T14:30:00Z")(db)
					db.Status.Restored = &choristerv1alpha1.RestoredBackup{Path: of}
				}, claim.DeepCopy())
				Expect(err).NotTo(HaveOccurred())
				Expect(ready(c, db, opened())).To(HaveField("Reason", "NotRestored"), "it has what was at the last change")
			})

			It("again, when its data can't come back, and deletes nothing for a time that can't be had", func() {
				namespace, db := databaseAtWork()
				app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank", UID: "a"}}
				db.Spec.RestoreFrom, db.UID = of, "d"
				db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{Path: of, StartedAt: metav1.NewTime(clock("2026-11-27T02:00:00Z"))}
				gone, volume := claim.DeepCopy(), &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv"}}
				gone.UID, gone.Spec.VolumeName, gone.Status.Phase = "u1", "pv", corev1.ClaimBound
				volume.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimRetain
				volume.Spec.NodeAffinity = &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
					MatchExpressions: []corev1.NodeSelectorRequirement{{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"m2"}}}}}}}
				its := ofStackGres(db, sgClusterGVK, map[string]any{})
				its.SetUID("c1")
				writes, log := 0, audit.NewMemoryLogger()
				c := withStackGres(&writes, namespace, db, app, gone, volume, real, key, its,
					&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "m1", Labels: map[string]string{corev1.LabelHostname: "m1"}}})

				wanted := db.DeepCopy()
				goesTo("2026-11-26T14:30:00Z")(wanted)
				content, production := promotionContent{{kindDatabase, wanted}}, promotionContent{{kindDatabase, db}}
				problem, err := content.cantRestore(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				Expect(problem).To(BeEmpty())
				gives, err := content.givesUp(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				Expect(gives["main"].says).To(HavePrefix("ChoDatabase main begins again from its backups as it was at 2026-11-26T14:30:00Z. All others are given up"))

				r, work := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: log}, opened()
				work.app = app
				approved := func(at string) {
					goesTo(at)(db)
					db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1 " + beginsMark + howBegins(db)}
					Expect(c.Update(ctx, db)).To(Succeed())
				}
				approved("2026-11-28T00:00:00Z")
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", work)).To(Succeed())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(its), its)).To(Succeed(), "nothing brings it back")
				Expect(log.GetEvents()).To(BeEmpty())
				approved("2026-11-26T14:30:00Z")
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", work)).To(MatchError(ContainSubstring("begins again with its backup")))
				Expect(apierrors.IsNotFound(c.Get(ctx, client.ObjectKeyFromObject(its), its))).To(BeTrue())
				Expect(log.GetEvents()).To(ConsistOf(HaveField("Details", And(HaveKeyWithValue("asItWasAt", "2026-11-26T14:30:00Z"), Not(HaveKey("backupOf"))))))
			})

			It("in production only", func() {
				c, db, err := begin(&backupPlan{}, goesTo("2026-11-26T14:30:00Z"))
				Expect(err).NotTo(HaveOccurred())
				Expect(beginsWith(c)).To(BeEmpty())
				Expect(ready(c, db, &backupPlan{}).Message).To(ContainSubstring("It began empty"))
			})
		})

		Describe("again, in place of data that can't come back", func() {
			made := metav1.NewTime(time.Date(2026, 12, 25, 21, 40, 0, 0, time.UTC))
			node := func(name string) client.Object {
				return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{corev1.LabelHostname: name}}}
			}
			on := func(name, uid string, machines ...string) []client.Object {
				one := claim.DeepCopy()
				one.Name, one.UID, one.Spec.VolumeName, one.Status.Phase = name, types.UID(uid), "pv-"+name, corev1.ClaimBound
				volume := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv-" + name}}
				volume.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimRetain
				if len(machines) > 0 {
					volume.Spec.NodeAffinity = &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
						MatchExpressions: []corev1.NodeSelectorRequirement{{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: machines}}}}}}
				}
				return []client.Object{one, volume}
			}
			unsafe := func(objects []client.Object) []client.Object {
				objects[1].(*corev1.PersistentVolume).Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimDelete
				return objects
			}
			lost := func() client.Object {
				one := on("data", "u1")[0].(*corev1.PersistentVolumeClaim)
				one.Status.Phase = corev1.ClaimLost
				return one
			}
			with := func(object client.Object, change func(*corev1.PersistentVolumeClaim)) client.Object {
				change(object.(*corev1.PersistentVolumeClaim))
				return object
			}
			cluster := func(uid string) client.Object {
				_, db := databaseAtWork()
				one := buildSGCluster(db, "pay-main", "pay-main", 1, "")
				one.SetUID(types.UID(uid))
				return one
			}
			nameless := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "x"}}
			pod := func(node string, phase corev1.PodPhase) client.Object {
				one := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-0"}, Spec: corev1.PodSpec{NodeName: node}, Status: corev1.PodStatus{Phase: phase}}
				one.Spec.Volumes = []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}}}
				return one
			}
			otherPod := pod("m1", corev1.PodRunning)
			otherPod.SetName("other")
			otherPod.(*corev1.Pod).Spec.Volumes[0].PersistentVolumeClaim.ClaimName = "another"
			patroni := func(at string) client.Object { // The time of an entry is of when the suite began, so the real one comes in withTime.
				return &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main", Annotations: map[string]string{ //nolint:staticcheck // Patroni writes it.
					"leader": "pay-main-0", "ttl": "30", "renewTime": at}}}
			}
			withTime := func(objects []client.Object) []client.Object {
				for _, o := range objects {
					if noted := o.GetAnnotations(); noted["renewTime"] == "now" {
						noted["renewTime"] = time.Now().UTC().Format(time.RFC3339)
					}
				}
				return objects
			}
			inProduction := func(path string) *choristerv1alpha1.ChoDatabase {
				_, db := databaseAtWork()
				db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{Path: path, StartedAt: made}
				return db
			}

			DescribeTable("which the approvers see", func(warns, why string, last string, more []client.Object) {
				namespace, db := databaseAtWork()
				there := inProduction(last)
				if last == "" {
					there.Status.LastBackup = nil
				}
				there.Status.Changes = &choristerv1alpha1.SavedChanges{Until: metav1.Date(2026, 12, 25, 22, 10, 0, 0, time.UTC)}
				db.Spec.RestoreFrom = of
				content, production, writes := promotionContent{{"ChoDatabase", db}}, promotionContent{{"ChoDatabase", there}}, 0
				c := withStackGres(&writes, append(withTime(more), namespace, there, bucket.DeepCopy())...)
				gives, err := content.givesUp(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				problem, err := content.cantRestore(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				if why == "" {
					Expect(problem).To(BeEmpty())
				}
				Expect(problem).To(ContainSubstring(why))
				if warns == "" {
					Expect(gives).To(BeEmpty())
				} else {
					Expect(gives["main"].says).To(And(ContainSubstring("its backup of 2026-12-25T21:40:00Z"), ContainSubstring(warns)))
					Expect(gives["main"].until).To(ContainSubstring("all changes up to 2026-12-25T22:10:00Z are in the bucket"))
				}

				By("and only what they saw is given up")
				for _, saw := range []bool{false, true} {
					Expect(c.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
					there.Spec.RestoreFrom = ""
					Expect(c.Update(ctx, there)).To(Succeed())
					pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pay-1"}}
					pr.Status.Content = &choristerv1alpha1.PromotionContent{}
					if saw {
						pr.Status.Content.Warnings = []string{gives["main"].says}
					}
					Expect(content.copyTo(ctx, c, "bank-pay", pr, func() error { return nil })).To(Succeed())
					Expect(c.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
					if saw && warns != "" {
						want := []string{"pay-1"}
						for _, o := range more {
							if o.GetUID() != "" { // its claims, and its SGCluster if there is one
								want = append(want, string(o.GetUID()))
							}
						}
						Expect(there.Annotations).To(HaveKeyWithValue(givesUpAnnotation, strings.Join(append(want, beginsMark+of), " ")))
					} else {
						Expect(there.Annotations).NotTo(Or(HaveKey(givesUpAnnotation), HaveKey(begunForAnnotation)))
					}
				}
			},
				Entry("when its machine is gone", "machine m2, which isn't in the cluster", "", of, append(on("data", "u1", "m2"), node("m1"))),
				Entry("when Kubernetes doesn't know its volume any more", "Kubernetes doesn't know the volume of claim data any more, and its disk may still have the data", "", of,
					[]client.Object{lost(), node("m1"), pod("", corev1.PodPending), patroni("2026-12-25T22:10:00Z")}),
				Entry("but not while a pod has the volume that Kubernetes doesn't know any more", "", "still has its data in production: pod pay-main-0 uses claim data", of,
					[]client.Object{lost(), node("m1"), pod("m1", corev1.PodRunning)}),
				Entry("but not while an instance takes writes", "", "still has its data in production: pay-main-0 takes writes", of, append(on("data", "u1", "m2"), node("m1"), patroni("now"))),
				Entry("when both machines are gone", "machine m3", "", of, append(append(on("data", "u1", "m2"), on("more", "u2", "m3")...), node("m1"), cluster("c1"))),
				Entry("when a pod that has ended had the volume that Kubernetes doesn't know any more, and another pod has another claim", "its disk may still have the data", "", of,
					[]client.Object{lost(), node("m1"), pod("m1", corev1.PodSucceeded), otherPod}),
				Entry("when a pod that has failed had it", "its disk may still have the data", "", of, []client.Object{lost(), node("m1"), pod("m1", corev1.PodFailed)}),
				Entry("but not when its volume can't be found and Kubernetes doesn't say that it's lost", "", "has data in production", of, []client.Object{on("data", "u1")[0], node("m1")}),
				Entry("but not with a lost claim that never had a volume", "", "has data in production", of,
					[]client.Object{with(lost(), func(c *corev1.PersistentVolumeClaim) { c.Spec.VolumeName = "" }), node("m1")}),
				Entry("but not without a backup", "", "it knows no backup of it", "", append(on("data", "u1", "m2"), node("m1"))),
				Entry("but not with another backup than the last", "", "its last backup is another one", "s3://safe/later", append(on("data", "u1", "m2"), node("m1"))),
				Entry("but not if Kubernetes deletes the data when that machine comes back", "", "kubectl patch pv pv-data -p", of, append(unsafe(on("data", "u1", "m2")), node("m1"))),
				Entry("but not while its machine is there", "", "has data in production", of, append(on("data", "u1", "m2"), node("m1"), node("m2"))),
				Entry("but not while one of its machines is there", "", "has data in production", of, append(append(on("data", "u1", "m2"), on("more", "u2", "m1")...), node("m1"))),
				Entry("but not while another machine has the volume too", "", "has data in production", of, append(on("data", "u1", "m2", "m1"), node("m1"))),
				Entry("but not if a machine doesn't say its name", "", "has data in production", of, append(on("data", "u1", "m2"), nameless)),
				Entry("but not with a volume in the network", "", "has data in production", of, append(on("data", "u1"), node("m1"))),
				Entry("but not with a claim without a volume", "", "has data in production", of, []client.Object{claim.DeepCopy(), node("m1")}),
			)

			It("and needs another approval when there was one, the machine came back, and it is lost again", func() {
				namespace, db := databaseAtWork()
				there := inProduction(of)
				there.Spec.RestoreFrom, db.Spec.RestoreFrom = of, of // since the first approval; the folder is that of the SGCluster
				content, production, writes := promotionContent{{"ChoDatabase", db}}, promotionContent{{"ChoDatabase", there}}, 0
				c := withStackGres(&writes, append(append(on("data", "u1", "m2"), node("m1")), namespace, there, bucket.DeepCopy())...)
				gives, err := content.givesUp(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				problem, err := content.cantRestore(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				Expect(problem).To(BeEmpty())
				Expect(gives).To(HaveKey("main"), "the promotion completes, says nothing, and changes nothing")

				c = withStackGres(&writes, append(append(unsafe(on("data", "u1", "m2")), node("m1")), namespace, there, bucket.DeepCopy())...)
				problem, err = content.cantRestore(ctx, c, "bank-pay", production)
				Expect(err).NotTo(HaveOccurred())
				Expect(problem).To(ContainSubstring("kubectl patch pv pv-data -p"))
			})

			It("and an approval doesn't outlive the return of the machine when the bucket has a problem", func() {
				namespace, db := databaseAtWork()
				db.UID, db.Spec.RestoreFrom, db.Status.LastBackup = "d", of, inProduction(of).Status.LastBackup
				db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1 " + beginsMark + of}
				writes := 0
				app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank", UID: "a"}}
				c := withStackGres(&writes, append(append(on("data", "u1", "m2"), node("m1"), node("m2")), namespace, db, app,
					ofStackGres(db, sgObjectStorageGVK, map[string]any{"type": "s3Compatible"}))...)
				Expect(c.Create(ctx, cluster("c1"))).To(Succeed())
				r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: audit.NewMemoryLogger()}
				broken := &backupPlan{app: app, bucket: plan.bucket, storage: plan.storage, problem: "the Secret has no key"}
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", broken)).To(Succeed()) // m2 is back, the database works for weeks
				Expect(c.Delete(ctx, node("m2"))).To(Succeed())
				fixed := &backupPlan{app: app, bucket: plan.bucket, storage: plan.storage}
				err := r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", fixed)
				Expect(err).NotTo(HaveOccurred(), "it deletes on the approval from weeks ago")

				By("and with one, it is deleted once the backup can be read, and not made again before that")
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 c1 " + beginsMark + of}
				key, there := client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"}, &unstructured.Unstructured{}
				there.SetGroupVersionKind(sgClusterGVK)
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", broken)).To(Succeed())
				Expect(c.Get(ctx, key, there)).To(Succeed())
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", fixed)).To(BeAssignableToTypeOf(restoreError("")))
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", broken)).To(MatchError(ContainSubstring("the Secret has no key")))
				Expect(apierrors.IsNotFound(c.Get(ctx, key, there))).To(BeTrue())

				By("and no other promotion comes in between")
				_, without := databaseAtWork()
				pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pay-3"}, Status: choristerv1alpha1.ChoPromotionRequestStatus{Content: &choristerv1alpha1.PromotionContent{}}}
				err = promotionContent{{kindDatabase, without}}.copyTo(ctx, c, "bank-pay", pr, func() error { return nil })
				Expect(err).To(And(BeAssignableToTypeOf(&notAsRead{}), MatchError(ContainSubstring("approved in request pay-2 that it begins again with the backup "+of))))
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				Expect(db.Spec.RestoreFrom).To(Equal(of))

				By("also when its SGCluster was gone before the approval")
				namespace, db = databaseAtWork()
				db.UID, db.Spec.RestoreFrom, db.Status.LastBackup = "d", of, inProduction(of).Status.LastBackup
				db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 " + beginsMark + of}
				app.ResourceVersion = ""
				c = withStackGres(&writes, append(append(on("data", "u1", "m2"), node("m1")), namespace, db, app, ofStackGres(db, sgObjectStorageGVK, map[string]any{"type": "s3Compatible"}))...)
				r.Client = c
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", fixed)).To(BeAssignableToTypeOf(restoreError("")))
				Expect(apierrors.IsNotFound(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "data"}, &corev1.PersistentVolumeClaim{}))).To(BeTrue())
				err = promotionContent{{kindDatabase, without}}.copyTo(ctx, c, "bank-pay", pr, func() error { return nil })
				Expect(err).To(And(BeAssignableToTypeOf(&notAsRead{}), MatchError(ContainSubstring("approved in request pay-2 that it begins again with the backup "+of))))
			})

			DescribeTable("and deletes only what they gave up", func(gone bool, gaveUp string, more []client.Object) {
				namespace, db := databaseAtWork()
				db.UID, db.Spec.RestoreFrom, db.Status.LastBackup = "d", of, inProduction(of).Status.LastBackup
				if gaveUp != "" {
					db.Annotations = map[string]string{givesUpAnnotation: "pay-1 " + gaveUp + " " + beginsMark + of}
				}
				writes, log, work := 0, audit.NewMemoryLogger(), &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}}
				app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank", UID: "a"}}
				had := ofStackGres(db, sgBackupGVK, map[string]any{"sgCluster": "pay-main"})
				had.SetName("before")
				had.SetLabels(map[string]string{labelManagedBy: databaseManager, labelDatabaseUID: "d"})
				had.Object["status"] = map[string]any{"process": map[string]any{"status": "Completed", "timing": map[string]any{
					"start": made.UTC().Format(time.RFC3339), "stored": made.UTC().Format(time.RFC3339)}}}
				patched := false
				c := interceptor.NewClient(withStackGres(&writes, append(withTime(more), namespace, db, app, work, had,
					ofStackGres(db, sgObjectStorageGVK, map[string]any{"type": "s3Compatible"}))...).(client.WithWatch), interceptor.Funcs{
					Patch: func(ctx context.Context, c client.WithWatch, o client.Object, p client.Patch, opts ...client.PatchOption) error {
						patched = true
						return c.Patch(ctx, o, p, opts...)
					},
					Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
						if o.GetUID() != "" { // One with the same name that was made since then stays.
							Expect((&client.DeleteOptions{}).ApplyOptions(opts).Preconditions).To(HaveField("UID", HaveValue(Equal(o.GetUID()))))
						}
						return c.Delete(ctx, o, opts...)
					},
				})
				its := cluster("c1")
				its.SetFinalizers([]string{"example.com/slow"})
				Expect(c.Create(ctx, its)).To(Succeed())
				r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: log}
				atWork := &backupPlan{app: app, bucket: plan.bucket, storage: plan.storage}
				round := func() error { return r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", atWork) }
				claims := func() []corev1.PersistentVolumeClaim {
					list := &corev1.PersistentVolumeClaimList{}
					Expect(c.List(ctx, list)).To(Succeed())
					return list.Items
				}
				last := func() any {
					have, err := readBackups(ctx, c, "bank-pay", "pay-main", "", "d")
					Expect(err).NotTo(HaveOccurred())
					return have.last
				}
				before := len(claims())
				if !gone {
					Expect(round()).To(Succeed())
					Expect(c.Get(ctx, client.ObjectKeyFromObject(its), its)).To(Succeed())
					Expect(its.GetDeletionTimestamp()).To(BeNil())
					Expect(patched).To(Equal(gaveUp != ""), "without an approval there is nothing to write each minute")
					Expect(claims()).To(HaveLen(before))
					Expect(beginsWith(c)).To(BeEmpty())
					Expect(log.GetEvents()).To(BeEmpty())
					Expect(last()).NotTo(BeNil())
					Expect(db.Annotations).To(BeEmpty(), "if that machine goes later, somebody has to approve it again")
					return
				}
				Expect(round()).To(MatchError(ContainSubstring("as soon as what is left of it is deleted")))
				Expect(c.Delete(ctx, work)).To(Succeed())
				Expect(round()).To(BeAssignableToTypeOf(restoreError("")))
				Expect(claims()).To(HaveLen(before), "StackGres would make the StatefulSet again, and that a new claim")
				Expect(c.Create(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}})).To(Succeed())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(its), its)).To(Succeed())
				its.SetFinalizers(nil)
				Expect(c.Update(ctx, its)).To(Succeed())
				Expect(round()).To(BeAssignableToTypeOf(restoreError("")))
				Expect(claims()).To(HaveLen(before), "its StatefulSet would make a new one")
				Expect(c.Delete(ctx, work)).To(Succeed())
				Expect(round()).To(BeAssignableToTypeOf(restoreError("")))
				Expect(claims()).To(BeEmpty())
				Expect(round()).To(Succeed())
				Expect(beginsWith(c)).To(Equal("pay-main-from-2026-12-25-04-24-21"))
				Expect(last()).To(BeNil(), "it needs one of its own at once")
				Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", "DatabaseBeginsAgain"), HaveField("Domain", "pay"), HaveField("Details", And(
					HaveKeyWithValue("request", "pay-1"), HaveKeyWithValue("backup", of), HaveKeyWithValue("backupOf", "2026-12-25T21:40:00Z"), HaveKeyWithValue("givenUp", ContainSubstring("m2")))))))

				By("but not what it has then, when that machine goes too")
				for _, o := range on("next", "u9", "m4") {
					Expect(c.Create(ctx, o)).To(Succeed())
				}
				Expect(round()).To(Succeed())
				Expect(claims()).To(HaveLen(1))
			},
				Entry("when its machine is gone", true, "u1 c1", append(on("data", "u1", "m2"), node("m1"))),
				Entry("not when its machine is there again", false, "u1 c1", append(on("data", "u1", "m2"), node("m1"), node("m2"))),
				Entry("not when Kubernetes would delete the data too", false, "u1 c1", append(unsafe(on("data", "u1", "m2")), node("m1"))),
				Entry("not when a pod has the volume that Kubernetes doesn't know any more", false, "u1 c1", []client.Object{lost(), node("m1"), pod("m1", corev1.PodRunning)}),
				Entry("not when an instance takes writes", false, "u1 c1", append(on("data", "u1", "m2"), node("m1"), patroni("now"))),
				Entry("not another claim", false, "u1 c1", append(on("data", "u2", "m2"), node("m1"))),
				Entry("not with one more that nobody gave up", false, "u1 c1", append(append(on("data", "u1", "m2"), on("more", "u2", "m2")...), node("m1"))),
				Entry("not an SGCluster that nobody gave up", false, "u1", append(on("data", "u1", "m2"), node("m1"))),
				Entry("nothing without an approval", false, "", append(on("data", "u1", "m2"), node("m1"))),
			)
		})
	})

	It("can still be backed up when its domain was taken out, and nothing else gets a way out", func() {
		_, db := databaseAtWork()
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank"},
			Status: choristerv1alpha1.ChoApplicationStatus{DomainNamespaces: map[string]string{"pay": "bank-pay", "web": "bank-web"}}}
		owners := ownership.Owners{"bank-pay": ownership.ApplicationOwner(app), "bank-web": ownership.ApplicationOwner(app)}
		databases := compiler.Databases{List: []choristerv1alpha1.ChoDatabase{*db}, APIPort: 6443, Bucket: &compiler.BucketAddress{Host: "s3.example.com", Port: 443}}
		rules := leftRules(app, nil, owners, choristerv1alpha1.DNSSpec{}, databases, compiler.Metrics{})
		names := make([]string, len(rules))
		for i, rule := range rules {
			names[i] = rule.GetNamespace() + "/" + rule.GetName()
		}
		Expect(names).To(ConsistOf("bank-pay/default-deny", "bank-pay/allow-same-namespace",
			"bank-web/default-deny", "bank-web/allow-same-namespace", "bank-web/allow-dns", // which it had before, too
			"bank-pay/"+compiler.DatabasePolicy, "bank-pay/"+compiler.BackupPolicy, "bank-pay/allow-dns"))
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
			pod     []client.Object // With its volume claim.
			db      *choristerv1alpha1.ChoDatabase
		}
		ran := func(w *world, scripts ...any) {
			Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{
				map[string]any{"id": int64(0), "scripts": []any{map[string]any{"id": int64(0), "version": int64(0)}, map[string]any{"id": int64(1), "version": int64(0)}}},
				map[string]any{"id": int64(1), "completedAt": "2026-12-25T01:39:55Z", "scripts": scripts},
			}, "status", "managedSql", "scripts")).To(Succeed())
		}
		done := func(id, version int64) any { return map[string]any{"id": id, "version": version} }
		// second has a second instance with the rule that no two run on one machine, and a pod from before that. change changes
		// what the first pod has and what both shall have.
		second := func(change func(w *world, before, after map[string]any)) func(w *world) {
			return func(w *world) {
				Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{map[string]any{"type": "PendingRestart", "status": "True", "reason": "PodRequiresRestart"}}, "status", "conditions")).To(Succeed())
				Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{map[string]any{"name": "pay-main-0", "pendingRestart": false}}, "status", "podStatuses")).To(Succeed())
				before := map[string]any{"affinity": map[string]any{"podAntiAffinity": map[string]any{}}, "containers": []any{map[string]any{"name": "patroni", "image": "one"}}}
				after := runtime.DeepCopyJSON(before)
				after["affinity"] = map[string]any{"podAntiAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": []any{map[string]any{"topologyKey": "kubernetes.io/hostname"}}}}
				if change != nil {
					change(w, before, after)
				}
				w.db.Spec.HA, w.set.Spec.Replicas, w.set.Status.ReadyReplicas, w.set.Status.UpdateRevision = true, ptr.To(int32(2)), 2, "pay-main-new"
				for i, name := range []string{"pay-main-old", "pay-main-new"} {
					data, err := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{"spec": []map[string]any{before, after}[i]}}})
					Expect(err).NotTo(HaveOccurred())
					w.pod = append(w.pod, &appsv1.ControllerRevision{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: name}, Data: runtime.RawExtension{Raw: data}},
						&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: fmt.Sprintf("pay-main-%d", i), Labels: map[string]string{"controller-revision-hash": name}}})
				}
			}
		}
		const doesNotStart = "PostgreSQL in pod pay-main-0 doesn't start. Patroni, which starts it, says: start failed. " +
			"The usual cause is a full volume, which chorister can't see. To look: kubectl logs -n bank-pay pay-main-0 -c patroni | grep \"No space left\". " +
			"If that finds something, give it more room: a bigger spec.size if its StorageClass lets volumes grow, or else a bigger volume from an administrator. " +
			"If the bucket of the backups is away, it has to be back too"
		// patroni has the pod of the primary instance say that about PostgreSQL. All pods stay ready.
		patroni := func(says string) func(w *world) {
			return func(w *world) {
				w.pod = []client.Object{&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-0", Annotations: map[string]string{"status": says}}}}
			}
		}
		// atWork is what there is when StackGres has made db, not yet written.
		atWork := func(c client.Client, db *choristerv1alpha1.ChoDatabase) *world {
			GinkgoHelper()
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
			return w
		}

		It("and says so while its domain is isolated, which stops it", func() {
			namespace, db := databaseAtWork()
			writes := 0
			c := withStackGres(&writes, namespace, db)
			r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}
			app := &choristerv1alpha1.ChoApplication{}
			key := client.ObjectKey{Namespace: "default", Name: "bank"}
			says := func(annotations map[string]string) string {
				GinkgoHelper()
				Expect(c.Get(ctx, key, app)).To(Succeed())
				app.Annotations = annotations
				app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "pay"}}
				app.Status.DomainNamespaces = map[string]string{"pay": namespace.Name}
				app.Status.Audited = &choristerv1alpha1.AuditedState{Generation: app.Generation, Revision: 1, Facts: isolatedDomains(app)}
				sealRecord(app)
				Expect(c.Update(ctx, app)).To(Succeed())
				for range 3 {
					_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
					Expect(err).NotTo(HaveOccurred())
				}
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				return meta.FindStatusCondition(db.Status.Conditions, "Ready").Message
			}
			before := says(nil)
			Expect(before).To(HavePrefix("Can't be used: "))
			Expect(says(map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "pay": "true"})).To(Equal(
				"Its domain is isolated. That stops a database, takes none of its data, and lets it start again when it is over. " + before))
			Expect(says(map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "other": "true"})).To(Equal(before))
			w := atWork(c, db)
			Expect(c.Create(ctx, w.set)).To(Succeed())
			Expect(c.Create(ctx, w.lease)).To(Succeed())
			Expect(c.Update(ctx, w.cluster)).To(Succeed())
			Expect(says(map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "pay": "true"})).NotTo(ContainSubstring("is isolated"), "nothing stopped it yet")
		})

		It("and the audit log has once from when to when nobody could, and which instance took over", func() {
			namespace, db := databaseAtWork()
			db.UID = "db"
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "bank", UID: "app"}}
			app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "pay"}}
			app.Status.DomainNamespaces = map[string]string{"pay": namespace.Name}
			app.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1}
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{
				{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: "main"}, Request: "req-7"}}}}
			sealRecord(app)
			reads, goes := 0, false
			c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(namespace, db, app).WithStatusSubresource(app, db).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
					err := c.Get(ctx, key, o, opts...)
					if o.GetObjectKind().GroupVersionKind().Kind == "Endpoints" {
						if reads++; goes && reads%2 == 0 {
							o.SetAnnotations(map[string]string{"acquireTime": o.GetAnnotations()["acquireTime"], "ttl": "45"})
						}
					}
					return err
				}}).Build()
			about := metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}
			set := &appsv1.StatefulSet{ObjectMeta: about, Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1))}}
			lease := &corev1.Endpoints{ObjectMeta: about} //nolint:staticcheck
			Expect(c.Create(ctx, set)).To(Succeed())
			Expect(c.Create(ctx, lease)).To(Succeed())
			start := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
			at := func(minutes int) string { return start.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339) }
			databases, applications := &ChoDatabaseReconciler{Client: c}, &ChoApplicationReconciler{Client: c}
			told := 0
			// look returns the events of three looks: how many instances are ready, which one leads since when, and when it said so last.
			look := func(ready int32, leader, since, renewed string, restarts bool) (all []string) {
				GinkgoHelper()
				set.Status.ReadyReplicas = ready
				Expect(c.Status().Update(ctx, set)).To(Succeed())
				lease.Annotations = map[string]string{"leader": leader, "ttl": "45", "acquireTime": since, "renewTime": renewed}
				Expect(c.Update(ctx, lease)).To(Succeed())
				for range 3 {
					Expect(c.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
					Expect(databases.recordAway(ctx, app, db, restarts)).To(Succeed())
					Expect(applications.forgetDatabases(ctx, app)).To(Succeed())
				}
				Expect(c.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				for _, line := range app.Status.Audited.Pending[told:] {
					e := eventIn(line)
					Expect([]string{e.Application, e.Domain, e.Details["database"]}).To(Equal([]string{"bank", "pay", "pay/main"}))
					all = append(all, strings.TrimSpace(strings.Join([]string{e.Action, e.Actor, e.Details["since"], e.Details["until"],
						e.Details["previous.primary"], e.Details["primary"], e.Details["reason"], e.Details["ended"]}, " ")))
				}
				told = len(app.Status.Audited.Pending)
				return all
			}
			now := time.Now().UTC().Format(time.RFC3339)
			Expect(look(0, "", "", "", false)).To(BeEmpty(), "it never ran")
			Expect(look(1, "pay-main-0", at(1), now, false)).To(BeEmpty())

			By("saying nothing while chorister itself takes the application or the domain away")
			set.Status.ReadyReplicas = 0
			Expect(c.Status().Update(ctx, set)).To(Succeed())
			deleted, without := app.DeepCopy(), app.DeepCopy()
			deleted.DeletionTimestamp, without.Spec.Domains = &metav1.Time{Time: time.Now()}, nil
			Expect(databases.recordAway(ctx, deleted, db, false)).To(Succeed())
			Expect(deleted.Status.Audited.Pending).To(HaveLen(told))
			terminating := &ChoDatabaseReconciler{Client: interceptor.NewClient(c, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
					err := c.Get(ctx, key, o, opts...)
					if _, ok := o.(*corev1.Namespace); ok {
						o.SetDeletionTimestamp(&metav1.Time{Time: time.Now()})
					}
					return err
				}})}
			Expect(terminating.recordAway(ctx, without, db, false)).To(Succeed())
			Expect(without.Status.Audited.Pending).To(HaveLen(told))

			By("its machine is lost, and another instance takes over")
			Expect(look(1, "pay-main-0", at(1), at(10), false)).To(Equal([]string{"DatabaseAway unknown " + at(10) + "   pay-main-0"}))
			Expect(app.Status.Databases["pay/main"].Problem).To(ContainSubstring("no instance takes writes"))
			Expect(look(1, "pay-main-1", at(14), now, false)).To(Equal([]string{"DatabaseAwayOver unknown " + at(10) + " " + at(14) + " pay-main-0 pay-main-1"}))

			By("another one takes over between two looks")
			Expect(look(1, "pay-main-0", at(20), now, false)).To(Equal([]string{"DatabasePrimaryChanged unknown " + at(20) + "  pay-main-1 pay-main-0"}))

			By("a cache that is behind after a new start of chorister says something else")
			behind := func(ready int32) {
				old := set.DeepCopy()
				old.Status.ReadyReplicas = ready
				databases.Client = &lagging{Client: c, one: old}
			}
			behind(0)
			Expect(look(1, "pay-main-0", at(20), now, false)).To(BeEmpty(), "it runs")
			databases.Client = c
			Expect(look(0, "pay-main-0", at(20), at(21), false)).To(HaveExactElements(HavePrefix("DatabaseAway unknown ")))
			behind(1)
			Expect(look(0, "pay-main-0", at(20), at(21), false)).To(BeEmpty(), "it is still away")
			databases.Client = c
			Expect(look(1, "pay-main-0", at(20), now, false)).To(HaveExactElements(HavePrefix("DatabaseAwayOver unknown ")))

			By("a restart for another size")
			why := "chorister has it start again to get the size small, which promotion req-7 brought"
			Expect(look(1, "pay-main-0", at(20), now, true)).To(BeEmpty())
			Expect(look(0, "pay-main-0", at(20), at(30), false)).To(Equal([]string{"DatabaseAway " + auditActorController + " " + at(30) + "   pay-main-0 " + why}))
			Expect(look(1, "pay-main-0", at(31), now, false)).To(Equal([]string{"DatabaseAwayOver " + auditActorController + " " + at(30) + " " + at(31) + " pay-main-0 pay-main-0 " + why}))

			By("it stops while chorister looks")
			goes = true
			Expect(look(1, "pay-main-0", at(31), now, false)).To(HaveExactElements(And(HavePrefix("DatabaseAway unknown "), HaveSuffix("   pay-main-0"))))
			goes = false
			Expect(look(1, "pay-main-0", at(31), now, false)).To(HaveExactElements(HaveSuffix(" pay-main-0 pay-main-0")))

			By("PostgreSQL stops with a full volume, and the instance goes on saying that it is the primary one")
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-0", Annotations: map[string]string{"status": `{"state":"starting"}`},
				OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "pay-main", Controller: ptr.To(true)}}}}
			before := pod.DeepCopy()
			before.Annotations["status"] = `{"state":"running","xlog_location":1}`
			Expect(postgresGoes.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: pod})).To(BeTrue())
			writes := before.DeepCopy()
			writes.Annotations["status"] = `{"state":"running","xlog_location":2}`
			Expect(postgresGoes.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: writes})).To(BeFalse(), "that changes every ten seconds")
			Expect(databases.databaseOf(ctx, pod)).To(Equal([]reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(db)}}))
			Expect(c.Create(ctx, pod)).To(Succeed())
			Expect(look(1, "pay-main-0", at(31), now, false)).To(HaveExactElements(HavePrefix("DatabaseAway unknown ")))
			Expect(app.Status.Databases["pay/main"].Problem).To(HaveSuffix("says: starting"))
			pod.Annotations["status"] = `{"state":"start failed"}`
			Expect(c.Update(ctx, pod)).To(Succeed())
			Expect(look(1, "pay-main-0", at(31), now, false)).To(BeEmpty(), "that is on record")
			pod.Annotations["status"] = `{"state":"running"}`
			Expect(c.Update(ctx, pod)).To(Succeed())
			Expect(look(1, "pay-main-0", at(31), now, false)).To(HaveExactElements(HavePrefix("DatabaseAwayOver unknown ")))
			Expect(eventIn(app.Status.Audited.Pending[told-1]).Details["state"]).To(HaveSuffix("says: start failed. The usual cause is a full volume, which chorister can't see"), "and not what to do now")

			By("somebody archives it while it is away")
			Expect(look(0, "pay-main-0", at(31), at(40), false)).To(HaveLen(1), "and that restart is over")
			db.Status.Lifecycle = lifecycleArchived
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			Expect(applications.forgetDatabases(ctx, app)).To(Succeed())
			Expect(eventIn(app.Status.Audited.Pending[told]).Details).To(HaveKeyWithValue("ended", "it was archived"))
			Expect(app.Status.Databases).To(BeEmpty())
		})

		It("and Applied only when it runs with its size, for which it starts again", func() {
			namespace, db := databaseAtWork()
			writes, locked := 0, false
			inner := withStackGres(&writes, namespace, db)
			c := interceptor.NewClient(inner.(client.WithWatch), interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
				if locked && o.GetObjectKind().GroupVersionKind() == sgClusterGVK {
					return errors.New("SGCluster update is forbidden. It is locked by some SGBackup or SGDbOps that is currently running")
				}
				return c.Update(ctx, o, opts...)
			}})
			// says returns Ready, the reason of Applied, how StackGres is told to restart, what a promotion waits for and whether it can take hours.
			says := func() []any {
				GinkgoHelper()
				_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				reason := ""
				if applied := meta.FindStatusCondition(db.Status.Conditions, "Applied"); applied != nil {
					reason = applied.Reason
					Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).To(Or(ContainSubstring(applied.Message), HavePrefix("Runs, and the Secret")))
				}
				cluster, err := clusterNow(ctx, c, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"})
				Expect(err).NotTo(HaveOccurred())
				restart, _, _ := unstructured.NestedString(cluster.(*unstructured.Unstructured).Object, "spec", "pods", "updateStrategy", "type")
				waiting, _, _, paused, err := rolloutState(ctx, c, db.Namespace, []choristerv1alpha1.PromotedResource{{Kind: "ChoDatabase", Name: db.Name}})
				Expect(err).NotTo(HaveOccurred())
				return []any{db.Status.Ready, reason, restart, len(waiting) > 0, paused}
			}
			Expect(says()).To(Equal([]any{false, "", "OnlyDbOps", true, false}))
			w := atWork(c, db)
			has := func(cpu, memory string) corev1.ResourceRequirements {
				return corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(memory)}}
			}
			its := metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-0", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}}
			pod := &corev1.Pod{ObjectMeta: its, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "patroni", Resources: has("1", "2Gi")}, {Name: "pgbouncer"}}}}
			claim := &corev1.PersistentVolumeClaim{ObjectMeta: its, Status: corev1.PersistentVolumeClaimStatus{Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}}}
			for _, o := range []client.Object{w.set, w.lease, pod, claim} {
				Expect(c.Create(ctx, o)).To(Succeed())
			}
			Expect(c.Update(ctx, w.cluster)).To(Succeed())
			Expect(says()).To(Equal([]any{true, "AsAsked", "OnlyDbOps", false, false}))

			By("two instances, of which one has no place yet")
			db.Spec.HA = true
			Expect(c.Update(ctx, db)).To(Succeed())
			second := &corev1.Pod{ObjectMeta: *its.DeepCopy(), Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "0/1 nodes are available"}}}}
			second.Name = "pay-main-1"
			w.set.Spec.Template.Labels = its.Labels
			Expect(c.Create(ctx, second)).To(Succeed())
			Expect(c.Update(ctx, w.set)).To(Succeed())
			Expect(says()).To(Equal([]any{true, "InstanceMissing", "OnlyDbOps", true, false}), "it can be used, but the promotion isn't complete")
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).To(ContainSubstring(
				"Only 1 of 2 instances runs, and while that is so, the database stops when this one does: pod pay-main-1 has no node: 0/1 nodes are available"))
			second.Status = corev1.PodStatus{}
			Expect(c.Status().Update(ctx, second)).To(Succeed())
			w.set.Status.ReadyReplicas = 2
			Expect(c.Status().Update(ctx, w.set)).To(Succeed())
			Expect(says()).To(Equal([]any{true, "AsAsked", "OnlyDbOps", false, false}))

			By("a new size while a backup runs")
			db.Spec.Size, locked = "medium", true
			Expect(c.Update(ctx, db)).To(Succeed())
			Expect(says()).To(Equal([]any{true, "WaitsForBackup", "OnlyDbOps", true, true}))

			By("after it")
			locked = false
			Expect(says()).To(Equal([]any{true, "Restarts", "Always", true, false}))

			By("a volume that can't grow")
			pod.Spec.Containers[0].Resources = has("2", "4Gi")
			Expect(c.Update(ctx, pod)).To(Succeed())
			Expect(c.Create(ctx, &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "e"}, Type: "Warning", Reason: "ClusterControllerFailed",
				Message:        "only dynamically provisioned pvc can be resized. Received status: Status(apiVersion=v1, code=403)",
				InvolvedObject: corev1.ObjectReference{Kind: "SGCluster", Name: "pay-main"}, LastTimestamp: metav1.Now()})).To(Succeed())
			Expect(says()).To(Equal([]any{true, "VolumeTooSmall", "OnlyDbOps", true, false}))
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).To(ContainSubstring(
				"Its volume has 10Gi, and the size medium has 50Gi. StackGres says: ClusterControllerFailed: only dynamically provisioned pvc can be resized. It has no backups"))

			By("one that grew")
			claim.Status.Capacity[corev1.ResourceStorage] = resource.MustParse("50Gi")
			Expect(c.Status().Update(ctx, claim)).To(Succeed())
			Expect(says()).To(Equal([]any{true, "AsAsked", "OnlyDbOps", false, false}))
		})

		It("and a new password reaches the programs once it works", func() {
			namespace, db := databaseAtWork()
			namespace.Annotations = map[string]string{ownership.Annotation: "ChoApplication/cho-system/bank"}
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank"}, Status: choristerv1alpha1.ChoApplicationStatus{
				DomainNamespaces: map[string]string{"pay": "bank-pay"}, Audited: &choristerv1alpha1.AuditedState{Edits: 6}}}
			ask := func(notes ...edits.Edit) {
				app.Annotations = map[string]string{choristerv1alpha1.NewPasswordAnnotation: "web/main,pay/main", edits.Annotation: edits.Encode(app, notes)}
			}
			credentials := []corev1.EnvVar{{Name: "DB", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "pay--database--main-credentials"}, Key: "uri"}}}}
			compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "api"},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: "bank", Domain: "pay", Image: "api:1", Replicas: ptr.To(int32(3)), Env: credentials}}
			other := compute.DeepCopy()
			other.Name, other.Spec.Env = "other", nil
			promoted, err := promotionContent{{kindDatabase, db}, {"ChoCompute", compute}, {"ChoCompute", other}}.summary()
			Expect(err).NotTo(HaveOccurred())
			last := choristerv1alpha1.LastPromotion{}
			for _, one := range promoted.Resources {
				last.Resources = append(last.Resources, choristerv1alpha1.PromotedComponent{PromotedResource: one})
			}
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": last}
			writes := 0
			away := false
			inner := withStackGres(&writes, namespace, db, app, compute, other)
			c := interceptor.NewClient(inner.(client.WithWatch), interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
				if away && o.GetObjectKind().GroupVersionKind() == sgScriptGVK {
					return errors.New("failed calling webhook")
				}
				return c.Update(ctx, o, opts...)
			}})
			log := &switchLogger{without: "DatabaseNotBackedUp DatabaseFirstSeen"}
			databases := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: log}
			computes := &ChoComputeReconciler{Client: c, Scheme: scheme.Scheme}

			reconcileBoth := func() {
				GinkgoHelper()
				_, err := databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
				for _, name := range []string{"api", "other"} {
					_, err = computes.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "bank-pay", Name: name}})
					Expect(err).NotTo(HaveOccurred())
				}
			}
			// look returns since when the pods of api have their password, that of the Secret, and whether the database takes that.
			look := func() (pods, password, took string) {
				GinkgoHelper()
				reconcileBoth()
				secret := &corev1.Secret{}
				Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "pay--database--main-credentials"}, secret)).To(Succeed())
				Expect(computes.usersOf(ctx, secret)).To(HaveExactElements(HaveField("Name", "api")))
				deployment := &appsv1.Deployment{}
				Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "other"}, deployment)).To(Succeed())
				Expect(deployment.Spec.Template.Annotations).To(BeEmpty())
				Expect(deployment.Spec.Strategy.RollingUpdate).To(BeNil())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(compute), deployment)).To(Succeed())
				if secret.Annotations[passwordWorksAnnotation] == secret.Annotations[passwordChangedAnnotation] {
					took = "works"
				}
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				rolling := deployment.Spec.Strategy.RollingUpdate
				Expect([]string{rolling.MaxSurge.String(), rolling.MaxUnavailable.String()}).To(Equal([]string{"25%", "0"}))
				return deployment.Spec.Template.Annotations["chorister.dev/passwords"], string(secret.Data["password"]), took
			}
			// earlier lets the password that is there be older, because the times have no fractions of a second.
			earlier := func(by string) {
				GinkgoHelper()
				script := &unstructured.Unstructured{}
				script.SetGroupVersionKind(sgScriptGVK)
				Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"}, script)).To(Succeed())
				script.SetAnnotations(map[string]string{passwordChangedAnnotation: by})
				Expect(c.Update(ctx, script)).To(Succeed())
			}
			const secret = "pay--database--main-credentials="

			By("the first one, with which the programs start before the database does")
			_, err = computes.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(compute)})
			Expect(err).NotTo(HaveOccurred())
			_, err = databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			earlier("2026-01-01T00:00:00Z")
			first, password, _ := look()
			Expect(first).To(Equal(secret + "2026-01-01T00:00:00Z"))
			w := atWork(c, db)
			for _, o := range []client.Object{w.set, w.lease} {
				Expect(c.Create(ctx, o)).To(Succeed())
			}
			Expect(c.Update(ctx, w.cluster)).To(Succeed())
			pods, _, took := look()
			Expect([]string{pods, took}).To(Equal([]string{first, "works"}), "no pod starts twice")

			By("somebody who isn't known yet asks for another")
			for _, notes := range [][]edits.Edit{nil, {{Seq: 7, User: "dana", What: edits.NewPassword + "pay/main"}}} {
				ask(notes...)
				Expect(c.Update(ctx, app)).To(Succeed())
				pods, same, _ := look()
				Expect([]string{pods, same}).To(Equal([]string{first, password}))
				Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).To(ContainSubstring("It gets the new password that somebody asked for "))
			}

			By("that person being on record, but StackGres being away")
			app.Status.Audited.Edits, away = 7, true
			Expect(c.Update(ctx, app)).To(Succeed())
			pods, same, took := look()
			Expect([]string{pods, same, took}).To(Equal([]string{first, password, "works"}))
			Expect(db.Status.Ready).To(BeTrue())
			Expect(app.Annotations).To(HaveKeyWithValue(choristerv1alpha1.NewPasswordAnnotation, "web/main,pay/main"))
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).To(ContainSubstring("when StackGres takes it"))

			By("StackGres being back")
			away = false
			pods, second, took := look()
			Expect([]string{pods, took}).To(Equal([]string{first, ""}), "it doesn't work yet")
			Expect(second).NotTo(Equal(password))
			// The programs that run go on with the one before. Only a promotion waits.
			Expect(db.Status.Ready).To(BeTrue())
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).To(HavePrefix("Runs. " + newPasswordComes))
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Applied").Reason).To(Equal(reasonNewPassword))
			Expect(app.Annotations).To(HaveKeyWithValue(choristerv1alpha1.NewPasswordAnnotation, "web/main"))
			pods, same, _ = look()
			Expect([]string{pods, same}).To(Equal([]string{first, second}))

			By("another one asked for before that")
			app.Annotations[choristerv1alpha1.NewPasswordAnnotation] = "web/main,pay/main"
			Expect(c.Update(ctx, app)).To(Succeed())
			pods, same, took = look()
			Expect([]string{pods, same, took}).To(Equal([]string{first, second, ""}), "one after the other, or nobody could say who asked for which")
			app.Annotations[choristerv1alpha1.NewPasswordAnnotation] = "web/main"
			Expect(c.Update(ctx, app)).To(Succeed())

			By("the database taking it")
			w = atWork(c, db)
			ran(w, done(0, 1), done(1, 0))
			Expect(c.Update(ctx, w.cluster)).To(Succeed())
			Expect(log.GetEvents()).To(BeEmpty())
			log.broken = true
			_, err = databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).To(MatchError(ContainSubstring("loki is down")))
			_, err = computes.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(compute)})
			Expect(err).NotTo(HaveOccurred())
			deployment := &appsv1.Deployment{}
			Expect(c.Get(ctx, client.ObjectKeyFromObject(compute), deployment)).To(Succeed())
			Expect(deployment.Spec.Template.Annotations["chorister.dev/passwords"]).NotTo(Equal(first), "the programs don't wait for the audit log")
			log.broken = false
			pods, same, took = look()
			Expect([]string{same, took}).To(Equal([]string{second, "works"}))
			Expect(pods).To(And(HavePrefix(secret), Not(Equal(first))))
			later, _, _ := look()
			Expect(later).To(Equal(pods))
			Expect(log.GetEvents()).To(HaveExactElements(And(HaveField("Action", "DatabasePasswordWorks"), HaveField("Resource", "ChoApplication/bank"), HaveField("Domain", "pay"),
				HaveField("Details", And(HaveKeyWithValue("requestedBy", "dana"), HaveKeyWithValue("database", "pay/main"))))), "once")

			By("the database being archived before two others are made")
			askFor := func(seq, audited int64) {
				ask(edits.Edit{Seq: seq - 1, User: "erin", What: edits.NewPassword + "pay/main"}, edits.Edit{Seq: seq, User: "frank", What: edits.NewPassword + "pay/main/shop.web"})
				app.Annotations[choristerv1alpha1.NewPasswordAnnotation], app.Status.Audited.Edits = "web/main,pay/main,pay/main/shop.web", audited
				Expect(c.Update(ctx, app)).To(Succeed())
			}
			made := &corev1.Secret{}
			Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: strings.TrimSuffix(secret, "=")}, made)).To(Succeed())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			active := db.DeepCopy()
			// chorister wrote on the Secret who asked for this password, and somebody took that off.
			db.Status.PasswordNotes[made.Name][0].AskedBy = passwordAskedNote(made, made.Annotations[passwordChangedAnnotation], "dana")
			db.Status.Lifecycle, db.Status.DeletableAfter = lifecycleArchived, ptr.To(metav1.NewTime(time.Now().Add(time.Hour)))
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			archived := func() (result reconcile.Result, said []string) {
				GinkgoHelper()
				result, err := databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				for _, e := range log.GetEvents()[1:] {
					said = append(said, e.Action+" "+e.Domain+" "+e.Details["database"]+" by "+e.Details["requestedBy"]+": "+e.Details["reason"])
				}
				return result, said
			}
			askFor(10, 8)
			result, said := archived()
			Expect(result.RequeueAfter).To(Equal(appliedCheck), "the log doesn't have yet that somebody asked for the second one")
			want := []string{"DatabasePasswordRequestEnded pay pay/main by dana: The database was archived before chorister saw that the new password opens it",
				"DatabasePasswordRequestEnded pay pay/main by erin: The database was archived before it got a new password",
				"DatabasePasswordRequestEnded pay pay/main/shop.web by frank: The database was archived before it got a new password"}
			Expect(said).To(Equal(want[:1]))
			ended := &choristerv1alpha1.ChoDatabase{}
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), ended)).To(Succeed())
			Expect(ended.Status.Altered).To(ContainElement(HaveField("Fields", ConsistOf("metadata.annotations["+passwordAskedByAnnotation+"]"))))
			askFor(10, 10)
			_, said = archived()
			Expect(said).To(Equal(want))
			Expect(app.Annotations).To(HaveKeyWithValue(choristerv1alpha1.NewPasswordAnnotation, "web/main"))
			_, said = archived()
			Expect(said).To(Equal(want), "once")
			databases.Client = &lagging{Client: databases.Client, one: made}
			_, said = archived()
			databases.Client = databases.Client.(*lagging).Client
			Expect(said).To(Equal(want), "also when the cache still has the Secret from before, after a new start of chorister")
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			db.Status = active.Status
			Expect(c.Status().Update(ctx, db)).To(Succeed())

			By("the Secret being gone for a moment")
			Expect(c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay--database--main-credentials"}})).To(Succeed())
			Expect(computes.passwordTimes(ctx, compute, pods)).To(Equal(pods))

			By("the database being deleted before another one is made")
			askFor(12, 12)
			app.Annotations[choristerv1alpha1.WithoutBackupAnnotation] = "pay/main"
			app.Annotations[edits.Annotation] = edits.Encode(app, append(edits.Of(app), edits.Edit{Seq: 1, User: "dana", What: edits.WithoutBackup + "pay/main", UIDs: []string{string(db.UID)}}))
			Expect(c.Update(ctx, app)).To(Succeed())
			Expect(c.Delete(ctx, db)).To(Succeed())
			_, err = databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(log.GetEvents()).To(ContainElement(HaveField("Details", HaveKeyWithValue("reason", "The database was deleted before it got a new password"))))
			Expect(apierrors.IsNotFound(c.Get(ctx, client.ObjectKeyFromObject(db), db))).To(BeTrue())
		})

		It("and each consumer gets a login of its own, which ends with its way", func() {
			namespace, db := databaseAtWork()
			owned := func(name, app string) *corev1.Namespace {
				return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: map[string]string{ownership.Annotation: "ChoApplication/cho-system/" + app}}}
			}
			namespace.Annotations = owned("", "bank").Annotations
			bank := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank", Generation: 4}, Spec: choristerv1alpha1.ChoApplicationSpec{
				Domains: []choristerv1alpha1.DomainSpec{
					{Name: "pay", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"main"}, Port: 8080, Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "shop", Domain: "web"}}}},
					{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "pay", Services: []string{"main"}, Port: 5432, Computes: []string{"cart"}}}},
					{Name: "other"}}},
				Status: choristerv1alpha1.ChoApplicationStatus{DomainNamespaces: map[string]string{"pay": "bank-pay", "web": "bank-web"}, Audited: &choristerv1alpha1.AuditedState{Edits: 7, Generation: 4}}}
			shop := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "shop", Generation: 2}, Spec: choristerv1alpha1.ChoApplicationSpec{
				Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}},
				Links:   []choristerv1alpha1.LinkSpec{{Name: "accounts", Target: "bank", TargetDomain: "pay", Port: 5432, Consumers: []string{"web"}, Computes: []string{"cart"}}}}}
			cart := func(namespace string) client.Object { // The names of programs, which are in the namespaces of the consumers.
				return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "cart"}}
			}
			promoted, err := promotionContent{{kindDatabase, db}}.summary()
			Expect(err).NotTo(HaveOccurred())
			bank.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{{PromotedResource: promoted.Resources[0], Request: "bank-pay-x"}}}}
			request := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank-pay-x"}, Spec: choristerv1alpha1.ChoPromotionRequestSpec{RequestedBy: "dana"}}
			request.Annotations = map[string]string{approval.AskedAnnotation: approval.AskedNote(request, "dana")}
			writes := 0
			c := withStackGres(&writes, namespace, owned("bank-web", "bank"), owned("shop-web", "shop"), db, bank, shop, request, cart("bank-web"), cart("shop-web"))
			approvedIn(c, bank)
			approvedIn(c, shop)
			log := &switchLogger{without: "DatabaseNotBackedUp DatabaseFirstSeen"}
			databases := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: log}

			var script string
			scripts := func() []any {
				GinkgoHelper()
				sg := &unstructured.Unstructured{}
				sg.SetGroupVersionKind(sgScriptGVK)
				Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"}, sg)).To(Succeed())
				entries, _, _ := unstructured.NestedSlice(sg.Object, "spec", "scripts")
				Expect(entries).To(HaveLen(3))
				return entries
			}
			// look returns the password that each consumer has, by namespace.
			look := func() map[string]string {
				GinkgoHelper()
				_, err := databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				if !log.broken { // Without it, the event about its backups fails.
					Expect(err).NotTo(HaveOccurred())
				}
				Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
				script = scripts()[2].(map[string]any)["script"].(string)
				has := map[string]string{}
				for ns, user := range map[string]string{"bank-web": "bank.web", "shop-web": "shop.web", "bank-pay": ""} {
					secret := &corev1.Secret{}
					err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "web--from--bank-pay--main-credentials"}, secret)
					if err != nil {
						Expect(client.IgnoreNotFound(err)).To(Succeed())
						continue
					}
					has[ns] = string(secret.Data["password"])
					Expect(validation.CheckSecretName("web", secret.Name)).To(Succeed())
					Expect(validation.CheckSecret("web", secret)).To(Succeed())
					Expect(string(secret.Data["username"])).To(Equal(user))
					Expect(string(secret.Data["uri"])).To(And(HavePrefix("postgresql://"+user+":"), HaveSuffix("@pay-main.bank-pay.svc:5432/pay-main")))
					Expect(script).NotTo(ContainSubstring(has[ns]))
				}
				return has
			}
			// runs lets StackGres run the scripts as they are now.
			runs := func() {
				GinkgoHelper()
				w := atWork(c, db)
				entries := scripts()
				all := make([]any, 0, len(entries))
				for _, entry := range entries {
					entry := entry.(map[string]any)
					version, _ := entry["version"].(int64)
					all = append(all, done(entry["id"].(int64), version))
				}
				ran(w, all...)
				Expect(c.Update(ctx, w.cluster)).To(Succeed())
			}
			events := func() (all []string) {
				for _, e := range log.GetEvents() {
					all = append(all, strings.Join([]string{e.Action, e.Details["user"], e.Details["access"], e.Details["promotedBy"]}, " "))
				}
				return all
			}

			By("the audit log being away")
			log.broken = true
			Expect(look()).To(BeEmpty())
			Expect(script).To(ContainSubstring("ARRAY[]::text[]"))
			log.broken = false

			By("the first ones")
			first := look()
			Expect(first).To(And(HaveLen(2), HaveKey("bank-web"), HaveKey("shop-web")))
			Expect(first["bank-web"]).NotTo(Equal(first["shop-web"]))
			Expect(script).To(And(ContainSubstring("ARRAY['bank.web', 'shop.web']::text[]"), ContainSubstring("ARRAY[false, false]::bool[]")))
			Expect(events()).To(ConsistOf("DatabaseLoginMade bank.web read dana", "DatabaseLoginMade shop.web read dana"))
			w := atWork(c, db)
			for _, o := range []client.Object{w.set, w.lease} {
				Expect(c.Create(ctx, o)).To(Succeed())
			}
			Expect(c.Update(ctx, w.cluster)).To(Succeed())
			Expect(look()).To(Equal(first))
			Expect(db.Status.Ready).To(BeTrue(), "the owner doesn't wait for the others")
			Expect(db.Status.Consumers).To(HaveEach(And(HaveField("Works", false), HaveField("Admitted", false))))
			runs()
			Expect(look()).To(Equal(first))
			Expect(db.Status.Consumers).To(HaveEach(And(HaveField("Works", true), HaveField("Admitted", true), HaveField("Secret", "web--from--bank-pay--main-credentials"))))
			Expect(db.Status.Altered).To(BeEmpty())

			By("somebody changing the Secret of one of them")
			theirs := &corev1.Secret{}
			Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-web", Name: "web--from--bank-pay--main-credentials"}, theirs)).To(Succeed())
			theirs.Data["password"], theirs.Data["uri"] = []byte("madeup-Pa55"), []byte("postgresql://elsewhere")
			delete(theirs.Annotations, loginOfAnnotation)
			Expect(c.Update(ctx, theirs, client.FieldOwner("kubectl-edit"))).To(Succeed())
			first = look()
			Expect(first).To(HaveKeyWithValue("bank-web", "madeup-Pa55"), "it counts from now on")
			Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", kindSecret), HaveField("Name", "web--from--bank-pay--main-credentials (in bank-web)"),
				HaveField("By", ContainSubstring(`"kubectl-edit"`)), HaveField("Fields", ConsistOf("data[password]", "data[uri]", "metadata.annotations["+loginOfAnnotation+"]")))))
			altered, err := json.Marshal(db.Status)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(altered)).NotTo(Or(ContainSubstring("madeup-Pa55"), ContainSubstring("elsewhere")))
			runs()
			Expect(look()).To(Equal(first))
			Expect(db.Status.Consumers).To(HaveEach(HaveField("Works", true)))

			By("a new password for one of them")
			edit := func(change func()) {
				GinkgoHelper()
				Expect(c.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
				change()
				bank.Generation++
				bank.Status.Audited.Generation++
				Expect(c.Update(ctx, bank)).To(Succeed())
				approvedIn(c, bank)
			}
			edit(func() {
				bank.Annotations = map[string]string{choristerv1alpha1.NewPasswordAnnotation: "pay/main/shop.web",
					edits.Annotation: edits.Encode(bank, []edits.Edit{{Seq: 7, User: "olga", What: edits.NewPassword + "pay/main/shop.web"}})}
			})
			second := look()
			Expect(second["bank-web"]).To(Equal(first["bank-web"]))
			Expect(second["shop-web"]).NotTo(Equal(first["shop-web"]))
			Expect(db.Status.Consumers).To(HaveEach(And(HaveField("Works", false), HaveField("Admitted", true))), "nobody loses the way meanwhile")
			runs()
			Expect(look()).To(Equal(second))
			Expect(c.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
			Expect(bank.Annotations).NotTo(HaveKey(choristerv1alpha1.NewPasswordAnnotation))
			Expect(log.GetEvents()[2]).To(And(HaveField("Action", "DatabasePasswordWorks"),
				HaveField("Details", And(HaveKeyWithValue("requestedBy", "olga"), HaveKeyWithValue("database", "pay/main/shop.web")))))

			By("the supplier letting them write")
			edit(func() {
				bank.Spec.Domains[0].Supplies.Databases = []choristerv1alpha1.SuppliedDatabase{{Name: "main", Access: "write"}}
			})
			log.broken = true
			Expect(look()).To(Equal(second))
			Expect(script).To(ContainSubstring("ARRAY[false, false]::bool[]"), "as before, until that is on record")
			log.broken = false
			Expect(look()).To(Equal(second))
			Expect(script).To(ContainSubstring("ARRAY[true, true]::bool[]"))
			runs()
			look()
			Expect(events()[3:]).To(ConsistOf("DatabaseLoginChanged bank.web write dana", "DatabaseLoginChanged shop.web write dana"))

			By("the supplier taking that away")
			edit(func() { bank.Spec.Domains[0].Supplies.Databases[0].Access = "read" })
			log.broken = true
			Expect(look()).To(Equal(second))
			Expect(script).To(ContainSubstring("ARRAY[false, false]::bool[]"), "what closes doesn't wait for the audit log")
			log.broken = false
			runs()
			look()
			Expect(events()[5:]).To(ConsistOf("DatabaseLoginChanged bank.web read dana", "DatabaseLoginChanged shop.web read dana"))
			Expect(db.Status.Consumers).To(HaveEach(And(HaveField("Access", "read"), HaveField("Works", true))))

			By("one way going")
			edit(func() { bank.Spec.Domains[1].Consumes = nil })
			Expect(look()).To(Equal(map[string]string{"shop-web": second["shop-web"]}))
			Expect(script).To(ContainSubstring("ARRAY['shop.web']::text[]"))
			Expect(db.Status.Consumers).To(ContainElement(And(HaveField("User", "bank.web"), HaveField("Gone", true))))
			Expect(events()).To(HaveLen(7), "PostgreSQL still knows it")
			runs()
			log.broken = true
			look()
			dropped := metav1.Now()
			Expect(db.Status.Consumers).To(ContainElement(And(HaveField("User", "bank.web"), HaveField("DroppedAt", Not(BeNil())))))
			nextSecond()
			log.broken = false
			look()
			at, err := time.Parse(time.RFC3339, log.GetEvents()[7].Details["droppedAt"])
			Expect(err).NotTo(HaveOccurred())
			Expect(at).To(BeTemporally("<=", dropped.Time), "not when the audit log came back")
			Expect(db.Status.Consumers).To(HaveExactElements(HaveField("User", "shop.web")))
			Expect(events()[7:]).To(ConsistOf("DatabaseLoginGone bank.web read dana"))

			By("another one going, while the database is left as it is because its volume isn't encrypted")
			consents := bank.Spec.Domains[0].Supplies.Consumers
			edit(func() { bank.Spec.Domains[0].Sensitivity = "confidential" })
			Expect(look()).To(HaveKey("shop-web"))
			Expect(script).To(ContainSubstring("ARRAY['shop.web']::text[]"), "it isn't about the ways that stay")
			Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready")).To(HaveField("Reason", "DiskNotEncrypted"))
			edit(func() { bank.Spec.Domains[0].Supplies.Consumers = nil })
			Expect(look()).To(BeEmpty())
			Expect(script).To(ContainSubstring("ARRAY[]::text[]"))
			runs()
			look()
			Expect(events()[8:]).To(ConsistOf("DatabaseLoginGone shop.web read dana"))
			edit(func() {
				bank.Spec.Domains[0].Sensitivity, bank.Spec.Domains[0].Supplies.Consumers = "internal", consents
			})
			look()
			runs()
			look()
			Expect(events()[9:]).To(ConsistOf("DatabaseLoginMade shop.web read dana"))

			By("archiving the database")
			db.Status.Lifecycle = lifecycleArchived
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			Expect(look()).To(BeEmpty())
			Expect(script).To(ContainSubstring("ARRAY[]::text[]"))
			runs()
			look()
			Expect(db.Status.Consumers).To(BeEmpty())
			Expect(events()[10:]).To(ConsistOf("DatabaseLoginGone shop.web read dana"))

			By("archiving it again, while somebody deletes its SGCluster before that has dropped the user")
			db.Status.Lifecycle = lifecycleActive
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			look()
			runs()
			look()
			Expect(events()[11:]).To(ConsistOf("DatabaseLoginMade shop.web read dana"))
			db.Status.Lifecycle = lifecycleArchived
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			look()
			Expect(c.Delete(ctx, atWork(c, db).cluster)).To(Succeed())
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-0", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "patroni"}}}}
			Expect(c.Create(ctx, pod)).To(Succeed())
			look()
			Expect(db.Status.Consumers).To(HaveExactElements(And(HaveField("Gone", true), HaveField("DroppedAt", BeNil()))), "PostgreSQL still runs and knows it")
			Expect(events()).To(HaveLen(12))
			Expect(c.Delete(ctx, pod)).To(Succeed())
			log.broken = true
			look()
			dropped = metav1.Now()
			nextSecond()
			log.broken = false
			look()
			Expect(events()[12:]).To(ConsistOf("DatabaseLoginGone shop.web read dana"))
			at, err = time.Parse(time.RFC3339, log.GetEvents()[12].Details["droppedAt"])
			Expect(err).NotTo(HaveOccurred())
			Expect(at).To(BeTemporally("<=", dropped.Time), "when the server was gone, and not when somebody deletes the ChoDatabase")
			Expect(db.Status.Consumers).To(BeEmpty())
		})

		It("which approvers of a new size know beforehand, and one that the volume can't have is refused", func() {
			_, there := databaseAtWork()
			wanted := there.DeepCopy()
			wanted.Namespace, wanted.Spec.Size = "bank-pay-sandbox-dana", "medium"
			storage := func(size string) corev1.ResourceList {
				return corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(size)}
			}
			claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "d", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}},
				Spec:   corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("fast"), Resources: corev1.VolumeResourceRequirements{Requests: storage("10Gi")}},
				Status: corev1.PersistentVolumeClaimStatus{Capacity: storage("10Gi")}}
			class := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "fast"}, AllowVolumeExpansion: ptr.To(true)}
			told := func(production promotionContent) ([]string, string) {
				GinkgoHelper()
				c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(claim.DeepCopy(), class.DeepCopy()).Build()
				content := promotionContent{{kindDatabase, wanted}}
				refused, err := content.cantResize(ctx, c, "bank-pay")
				Expect(err).NotTo(HaveOccurred())
				return content.resizes(production), refused
			}
			away := "ChoDatabase main gets the size medium instead of small. The database is away for about half a minute while it starts again"
			says, refused := told(promotionContent{{kindDatabase, there}})
			Expect(says).To(Equal([]string{away}))
			Expect(refused).To(BeEmpty())
			there.Spec.HA = true
			says, _ = told(promotionContent{{kindDatabase, there}})
			Expect(says).To(Equal([]string{"ChoDatabase main gets the size medium instead of small. The database is away for a few seconds while it starts again"}))
			applied, err := appliedCondition(ctx, nil, there, true, false, "Only 1 of 2 instances runs: pod pay-main-1 has no node")
			Expect(err).NotTo(HaveOccurred())
			Expect(applied.Message).To(HaveSuffix("a few seconds. Only 1 of 2 instances runs: pod pay-main-1 has no node"))
			says, _ = told(nil)
			Expect(says).To(BeEmpty(), "it is new")
			content := promotionContent{{kindDatabase, wanted}}
			Expect(content.secondInstances()).To(BeEmpty())
			second := wanted.DeepCopy()
			second.Spec.HA = true
			content = append(content, promotedResource{kindDatabase, second}, promotedResource{kindCache, &choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{HA: true}}})
			Expect(content.secondInstances()).To(Equal([]string{"ChoDatabase main has ha: it asks for a second instance on another node, which takes over by itself if it runs. This is best effort: what was written in the last moment before a crash can be lost"}))
			class.AllowVolumeExpansion = nil
			_, refused = told(promotionContent{{kindDatabase, there}})
			Expect(refused).To(Equal("ChoDatabase/main can't get the size medium: its volume has 10Gi, the size medium has 50Gi, and the StorageClass fast doesn't let volumes grow"))

			claim.Status.Capacity = nil
			_, refused = told(promotionContent{{kindDatabase, there}})
			Expect(refused).To(HavePrefix("ChoDatabase/main can't get the size medium: its volume has 10Gi,"), "it isn't made yet, and that was asked for")
			wanted.Spec.Size = "small"
			_, refused = told(promotionContent{{kindDatabase, there}})
			Expect(refused).To(BeEmpty(), "it isn't made yet, and gets that")
			wanted.Spec.Size = "medium"

			claim.Spec.Resources.Requests = storage("200Gi")
			_, refused = told(promotionContent{{kindDatabase, there}})
			Expect(refused).To(Equal("ChoDatabase/main can't get the size medium: its volume has 200Gi, the size medium has 50Gi, and no volume gets smaller"))
		})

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

			w := atWork(c, db)
			broken(w)
			Expect(c.Create(ctx, w.set)).To(Succeed())
			Expect(c.Create(ctx, w.lease)).To(Succeed())
			Expect(c.Update(ctx, w.cluster)).To(Succeed())
			Expect(c.Update(ctx, w.db)).To(Succeed())
			if w.event != nil {
				Expect(c.Create(ctx, w.event)).To(Succeed())
			}
			for _, o := range w.pod {
				Expect(c.Create(ctx, o)).To(Succeed())
			}

			condition, result = ready()
			Expect(condition.Message).To(ContainSubstring(want))
			if len(w.pod) > 0 && !db.Status.Ready {
				Expect(condition.Message).To(Equal(want), "nothing about the volume, which waits for the pod")
			}
			Expect(strings.Contains(condition.Message, "StackGres says")).To(Equal(strings.Contains(want, "StackGres says")))
			if strings.HasPrefix(want, "Runs") {
				Expect(condition.Status).To(Equal(metav1.ConditionTrue))
				Expect(result.RequeueAfter).To(Equal(databaseCheck))
			} else {
				Expect(condition.Status).To(Equal(metav1.ConditionFalse))
				Expect(result.RequeueAfter).To(Equal(notRunningRetry))
			}
			waiting, unchecked, _, _, err := rolloutState(ctx, c, db.Namespace, []choristerv1alpha1.PromotedResource{{Kind: "ChoDatabase", Name: db.Name}})
			Expect(err).NotTo(HaveOccurred())
			Expect(waiting).To(HaveLen(map[bool]int{true: 0, false: 1}[db.Status.Ready]), "a promotion waits for it")
			Expect(unchecked).To(BeEmpty())
		},
			Entry("all of it", func(*world) {}, "Runs, and the Secret pay--database--main-credentials opens it. It has no backups"),
			Entry("another change that waits for a restart", func(w *world) {
				Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{map[string]any{"type": "PendingRestart", "status": "True"}}, "status", "conditions")).To(Succeed())
			}, "Runs, and the Secret pay--database--main-credentials opens it. Its latest change takes effect only when its pods start again. It has no backups"),
			Entry("ha for one that runs already: only its first pod lacks the rule of one instance on each machine", second(nil), "Runs, and the Secret pay--database--main-credentials opens it. It has no backups"),
			Entry("ha, and another change beside it", second(func(w *world, before, _ map[string]any) {
				before["containers"] = []any{map[string]any{"name": "patroni", "image": "older"}}
			}), "Runs, and the Secret pay--database--main-credentials opens it. Its latest change takes effect only when its pods start again. It has no backups"),
			Entry("ha, and another rule of the scheduler beside it", second(func(w *world, before, _ map[string]any) {
				setFields(before, map[string]any{"affinity": map[string]any{"nodeAffinity": map[string]any{"a": "b"}}})
			}), "Runs, and the Secret pay--database--main-credentials opens it. Its latest change takes effect only when its pods start again. It has no backups"),
			Entry("ha, and a setting of PostgreSQL beside it", second(func(w *world, _, _ map[string]any) {
				Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{map[string]any{"name": "pay-main-0", "pendingRestart": true}}, "status", "podStatuses")).To(Succeed())
			}), "Runs, and the Secret pay--database--main-credentials opens it. Its latest change takes effect only when its pods start again. It has no backups"),
			Entry("no ha any more", second(func(w *world, before, after map[string]any) {
				before["affinity"], after["affinity"] = after["affinity"], before["affinity"]
			}), "Runs, and the Secret pay--database--main-credentials opens it. Its latest change takes effect only when its pods start again. It has no backups"),
			Entry("no pod", func(w *world) {
				w.set.Status.ReadyReplicas = 0
				w.event = &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "e"}, Type: "Warning", Reason: "ClusterConfigFailed", Message: "no such thing",
					InvolvedObject: corev1.ObjectReference{Kind: "SGCluster", Name: "pay-main"}, LastTimestamp: metav1.Now()}
			}, "0 of 1 pods of this version are ready. StackGres says: ClusterConfigFailed: no such thing"),
			Entry("a quota that is too small for its pod", func(w *world) {
				w.set.Status.ReadyReplicas, w.set.UID = 0, "set"
				w.event = &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "e"}, Type: "Warning", Reason: "FailedCreate", LastTimestamp: metav1.Now(),
					InvolvedObject: corev1.ObjectReference{Kind: "StatefulSet", Name: "pay-main", UID: "set"},
					Message:        `create Pod pay-main-0 in StatefulSet pay-main failed error: pods "pay-main-0" is forbidden: exceeded quota: domain-quota, requested: limits.cpu=5, used: limits.cpu=0, limited: limits.cpu=4`}
			}, "Can't be used: 0 of 1 pods of this version are ready. Kubernetes couldn't make one when it tried last: create Pod pay-main-0 in StatefulSet pay-main failed error: "+
				"a pod is forbidden: exceeded quota: domain-quota, requested: limits.cpu=5, used: limits.cpu=0, limited: limits.cpu=4"),
			Entry("a warning of long ago", func(w *world) {
				w.set.Status.ReadyReplicas = 0
				w.event = &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "e"}, Type: "Warning", Message: "no such thing",
					InvolvedObject: corev1.ObjectReference{Kind: "SGCluster", Name: "pay-main"}, LastTimestamp: metav1.NewTime(time.Now().Add(-time.Hour))}
			}, "0 of 1 pods of this version are ready"),
			Entry("no node with room, and so no volume yet", func(w *world) {
				w.set.Status.ReadyReplicas = 0
				w.set.Spec.Template.Labels = map[string]string{"stackgres.io/cluster-name": "pay-main"}
				its := metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-0", Labels: w.set.Spec.Template.Labels}
				w.pod = []client.Object{&corev1.PersistentVolumeClaim{ObjectMeta: its}, &corev1.Pod{ObjectMeta: its,
					Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "patroni", Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("2Gi")}}}}},
					Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "0/1 nodes are available: 1 Insufficient cpu"}}}}}
			}, "Can't be used: pod pay-main-0 has no node: 0/1 nodes are available: 1 Insufficient cpu"),
			Entry("two instances, and none of them ready", func(w *world) { w.db.Spec.HA, w.set.Status.ReadyReplicas = true, 0 }, "Can't be used: 0 of 2 pods of this version are ready"),
			Entry("no primary instance", func(w *world) { delete(w.lease.Annotations, "leader") }, "no instance is the primary one yet"),
			Entry("a primary instance that is cut off", func(w *world) { w.lease.Annotations["renewTime"] = "2026-12-25T01:53:30.123456+00:00" },
				"no instance takes writes. The last primary one was pay-main-0, until 2026-12-25T01:53:30Z"),
			// The states are those of a database whose volume was full.
			Entry("PostgreSQL that runs", patroni(`{"state":"running","role":"primary","xlog_location":1560281416}`), "Runs, and the Secret pay--database--main-credentials opens it. It has no backups"),
			Entry("PostgreSQL that hasn't said anything yet", patroni(""), "Runs, and the Secret pay--database--main-credentials opens it. It has no backups"),
			Entry("PostgreSQL that is starting", patroni(`{"state":"starting","role":"primary"}`), "Can't be used: PostgreSQL in pod pay-main-0 doesn't run. Patroni, which starts it, says: starting"),
			Entry("PostgreSQL that can't start", patroni(`{"state":"start failed","role":"primary"}`), "Can't be used: "+doesNotStart),
			Entry("PostgreSQL that can't start, in an instance that gave up being the primary one", func(w *world) {
				patroni(`{"state":"start failed"}`)(w)
				delete(w.lease.Annotations, "leader")
			}, "Can't be used: no instance is the primary one yet. "+doesNotStart),
			Entry("PostgreSQL that can't start, in a pod that isn't ready any more", func(w *world) {
				patroni(`{"state":"start failed"}`)(w)
				w.set.Status.ReadyReplicas = 0
			}, "Can't be used: 0 of 1 pods of this version are ready. "+doesNotStart),
			Entry("no script yet", func(w *world) { ran(w) }, "StackGres hasn't set up the user yet"),
			Entry("no database yet", func(w *world) { ran(w, done(0, 0)) }, "StackGres hasn't set up the database yet"),
			Entry("the password of before", func(w *world) { ran(w, done(0, 7), done(1, 0)) }, "StackGres hasn't set up the user yet"),
			Entry("a script that fails", func(w *world) {
				ran(w, map[string]any{"id": int64(0), "version": int64(0), "failure": "ERROR: no. SQL statement \"ALTER ROLE PASSWORD 'SCRAM-SHA-256$4096:abc$d:e'\""})
			}, "StackGres couldn't make the user and the database: ERROR: no. SQL statement \"ALTER ROLE PASSWORD 'SCRAM-SHA-256..."),
		)
	})
})

// "main" of the domain "pay-late" would get the SGCluster of "late-main" of the domain "pay". StackGres is a fake client here. The objects that the real
// one makes for each SGCluster (<name>-default) are made by hand, with nothing in them that matters, and so is the volume claim.
var _ = Describe("A database that names another domain than its namespace is for", func() {
	type where struct {
		sandbox, archived, unlabelled, noted, both bool
	}
	DescribeTable("takes, notes and changes nothing of the database that has the names it would get", func(where where) {
		production, _ := databaseAtWork()
		sandbox := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-pay-sandbox-al", Labels: map[string]string{labelApplication: "bank", labelDomain: "pay", labelSandbox: "al"},
			Annotations: map[string]string{ownership.Annotation: "ChoSandbox/default/al"}}}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}, Spec: choristerv1alpha1.ChoClusterSpec{
			DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: "https://s3.example.com", CredentialsSecret: "bucket"}}}
		writes := 0
		c := withStackGres(&writes, production, sandbox, cluster, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: "bucket"},
			Data: map[string][]byte{"accessKeyId": []byte("id"), "secretAccessKey": []byte("made-up")}},
			&choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "al"}, Spec: choristerv1alpha1.ChoSandboxSpec{Application: "bank", Domain: "pay", Name: "al"}})
		app := &choristerv1alpha1.ChoApplication{}
		Expect(c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "bank"}, app)).To(Succeed())
		app.Status.DomainNamespaces = map[string]string{"pay": "bank-pay"}
		Expect(c.Update(ctx, app)).To(Succeed())
		ns := production
		if where.sandbox {
			ns = sandbox
		}
		r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: &switchLogger{}}
		looks := func(db *choristerv1alpha1.ChoDatabase, n int) error {
			GinkgoHelper()
			for range n {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
				Expect(err).NotTo(HaveOccurred())
			}
			return c.Get(ctx, client.ObjectKeyFromObject(db), db)
		}
		makes := func(name, domain string) *choristerv1alpha1.ChoDatabase {
			GinkgoHelper()
			db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: name, UID: types.UID(name + "-uid")},
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "bank", Domain: domain, Engine: "postgres", Size: "small"}}
			Expect(c.Create(ctx, db)).To(Succeed())
			return db
		}
		right := makes("late-main", "pay")
		Expect(looks(right, 3)).To(Succeed())
		others := map[string]string{}
		for name, kind := range map[string]schema.GroupVersionKind{"pay-late-main-default": sgPoolingConfigGVK, defaultPostgresConfig("pay-late-main"): sgPostgresConfigGVK} {
			object := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"size": "small"}}}
			object.SetGroupVersionKind(kind)
			object.SetNamespace(ns.Name)
			object.SetName(name)
			Expect(c.Create(ctx, object)).To(Succeed())
			others[kind.Kind+"/"+name] = "1234 1.18.0"
		}
		Expect(c.Create(ctx, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "pay-late-main-data-pay-late-main-0",
			Labels: map[string]string{"stackgres.io/cluster-name": "pay-late-main"}}})).To(Succeed())
		// there is all that the right one has, with its versions.
		there := func() map[string]string {
			GinkgoHelper()
			all := map[string]string{}
			for _, kind := range append(slices.Clone(madeForDatabases), sgPoolingConfigGVK, sgPostgresConfigGVK, corev1.SchemeGroupVersion.WithKind(kindSecret), corev1.SchemeGroupVersion.WithKind(kindClaim)) {
				list := &unstructured.UnstructuredList{}
				list.SetGroupVersionKind(kind)
				Expect(c.List(ctx, list, client.InNamespace(ns.Name))).To(Succeed())
				for i := range list.Items {
					all[kind.Kind+"/"+list.Items[i].GetName()] = list.Items[i].GetResourceVersion()
				}
			}
			return all
		}
		before := there()
		Expect(before).To(And(HaveKey("SGCluster/pay-late-main"), HaveKey("SGScript/pay-late-main")))
		if where.unlabelled {
			Expect(c.Get(ctx, client.ObjectKeyFromObject(ns), ns)).To(Succeed())
			delete(ns.Labels, labelDomain)
			Expect(c.Update(ctx, ns)).To(Succeed())
		}

		wrong := makes("main", "pay-late")
		if where.noted { // An earlier version of chorister did.
			wrong.Finalizers = []string{dbFinalizerName}
			Expect(c.Update(ctx, wrong)).To(Succeed())
			others["SGObjectStorage/pay-late-main"], others["SGObjectStorage/pay-late-main"+leftKey] = "1234", "1234"
			wrong.Status.StackGres = others
			setCondition(&wrong.Status.Conditions, metav1.Condition{Type: conditionAsWritten, Status: metav1.ConditionTrue, Reason: reasonAsLeft, Message: heldMessage})
			setCondition(&wrong.Status.Conditions, metav1.Condition{Type: conditionBackedUp, Status: metav1.ConditionFalse, Reason: "NoBackup", Message: "It has none"})
		}
		if where.both { // An earlier version of chorister made it for both.
			wrong.Finalizers = []string{dbFinalizerName}
			Expect(c.Update(ctx, wrong)).To(Succeed())
			wrong.Status.StackGres = map[string]string{"SGInstanceProfile/pay-late-main": "1234", "SGCluster/pay-late-main": "1234"}
		}
		if where.archived {
			wrong.Status.Lifecycle, wrong.Status.ArchivedAt, wrong.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now().Add(-time.Hour)}, &metav1.Time{Time: time.Now().Add(-time.Minute)}
		}
		Expect(c.Status().Update(ctx, wrong)).To(Succeed())
		if !where.both {
			does := "delete it"
			if where.unlabelled { // The component can be right, and the namespace wrong.
				does = "If somebody changed or took off that annotation"
			}
			Expect(looks(wrong, 2)).To(Succeed())
			Expect(wrong.Status.Conditions).To(ContainElement(And(HaveField("Type", "Ready"), HaveField("Reason", ownership.ReasonWrongNamespace), HaveField("Message", ContainSubstring(does)))))
			Expect(wrong.Status.Conditions).NotTo(ContainElement(HaveField("Type", BeElementOf(conditionAsWritten, conditionBackedUp, conditionChangesSaved))))
			Expect(wrong.Status.StackGres).To(BeEmpty())
			Expect(wrong.Status.StackGresFields).To(BeEmpty())
			Expect(wrong.Status.Altered).To(BeEmpty())
			Expect(wrong.Status.Audited).NotTo(BeNil(), "who edits it is still on record")
			if where.archived {
				Expect(wrong.Status.Lifecycle).To(Equal(lifecycleDeletable))
			}
			version := wrong.ResourceVersion
			time.Sleep(1100 * time.Millisecond)
			Expect(looks(wrong, 1)).To(Succeed())
			Expect(wrong.ResourceVersion).To(Equal(version), "each look would wake the next one")
			Expect(there()).To(Equal(before))
			Expect(lastbackup.OfDatabase(ctx, c, wrong, sgClusterName(wrong))).To(Succeed(), "nothing was made for it")
		}
		if looks(wrong, 0) == nil && len(wrong.Finalizers) == 0 {
			wrong.Finalizers = []string{dbFinalizerName} // Else the fake client takes it away without a look.
			Expect(c.Update(ctx, wrong)).To(Succeed())
		}
		Expect(c.Delete(ctx, wrong)).To(Succeed())
		Expect(apierrors.IsNotFound(looks(wrong, 1))).To(BeTrue(), "it waits for nothing")
		Expect(there()).To(Equal(before))

		if where.sandbox && !where.unlabelled {
			Expect(c.Delete(ctx, right)).To(Succeed())
			Expect(apierrors.IsNotFound(looks(right, 1))).To(BeTrue())
			Expect(there()).NotTo(HaveKey("SGCluster/pay-late-main"), "its own database goes with it as before")
		}
	},
		Entry("in a sandbox", where{sandbox: true}),
		Entry("in production", where{}),
		Entry("in production, archived", where{archived: true}),
		Entry("in a sandbox of which nobody can tell any more what it is for", where{sandbox: true, unlabelled: true}),
		Entry("in a sandbox, noted by an earlier version", where{sandbox: true, noted: true}),
		Entry("in production, noted by an earlier version", where{noted: true}),
		Entry("in production, archived and noted by an earlier version", where{noted: true, archived: true}),
		Entry("in a sandbox, and an earlier version wrote for both", where{sandbox: true, both: true}),
		Entry("in production, and an earlier version wrote for both", where{both: true}),
	)
})
