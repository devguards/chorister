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
				if !ok || u.GroupVersionKind() != sgClusterGVK {
					return c.Create(ctx, o, opts...)
				}
				u = u.DeepCopy()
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
		Expect(writes).To(Equal(2)) // The SGCluster and its SGInstanceProfile.
	})
})
