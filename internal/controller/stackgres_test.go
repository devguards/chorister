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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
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
})
