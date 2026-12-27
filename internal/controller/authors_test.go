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
	"fmt"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

const (
	miner    = "example.com/miner:1"
	harmless = "harmless"
)

// aPast is a second that is over, so that the notes of two people have different times.
func aPast() { time.Sleep(1100 * time.Millisecond) }

// Anybody can write thousands of fields into an object, and all of them can differ.
func TestWhoWroteThousandsOfFields(t *testing.T) {
	const many = 5000
	names, env, changed := map[string]any{}, make([]any, 0, many), make([]changedField, 0, 2*many)
	labels := map[string]any{}
	for i := range many {
		name := fmt.Sprintf("N%d", i)
		env = append(env, map[string]any{"name": name, "value": "x"})
		names[fmt.Sprintf(`k:{"name":%q}`, name)] = map[string]any{".": map[string]any{}, "f:name": map[string]any{}, "f:value": map[string]any{}}
		labels["f:"+name] = map[string]any{}
		changed = append(changed, changedField{path: "spec.containers[main].env[" + name + "]", is: "x"}, changedField{path: "metadata.labels[" + name + "]", is: "x"})
	}
	note := func(manager string, at int64, fields map[string]any) metav1.ManagedFieldsEntry {
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return metav1.ManagedFieldsEntry{Manager: manager, Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.Unix(at, 0)), FieldsV1: &metav1.FieldsV1{Raw: raw}}
	}
	object := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "main", "env": env}}}}}
	object.SetManagedFields([]metav1.ManagedFieldsEntry{
		note("mallory", 1, map[string]any{"f:spec": map[string]any{"f:containers": map[string]any{`k:{"name":"main"}`: map[string]any{"f:env": names}}}}),
		note("eve", 2, map[string]any{"f:metadata": map[string]any{"f:labels": labels}})})
	began := time.Now()
	wrote := authorsOf(object, changed)
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("it took %s", took)
	}
	if len(wrote.named) != 2 || len(wrote.left) != 0 || len(wrote.named[0].fields) != many || wrote.named[0].entry.Manager != "mallory" || len(wrote.named[1].fields) != many {
		t.Errorf("%d are named, and %d fields are left", len(wrote.named), len(wrote.left))
	}
}

// The API server doesn't keep who only changed the order of a list. Whoever wrote one of its entries didn't have to.
func TestNobodyIsNamedForAnotherOrder(t *testing.T) {
	entry := func(name string) any { return map[string]any{"name": name} }
	object := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"env": []any{entry("B"), entry("A")}}}}
	object.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "innocent", Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.Unix(1, 0)),
		FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:env":{"k:{\"name\":\"A\"}":{".":{},"f:name":{}}}}}`)}}})
	if wrote := authorsOf(object, []changedField{{path: "spec.env", was: anyList([]string{"A", "B"}), is: anyList([]string{"B", "A"})}}); len(wrote.named) != 0 {
		t.Errorf("%s is named", wrote.named[0])
	}
	if wrote := authorsOf(object, []changedField{{path: "spec.env", was: anyList([]string{"B"}), is: anyList([]string{"B", "A"})}}); len(wrote.named) != 1 {
		t.Error("who added one isn't named")
	}
}

var _ = Describe("Who changed something", func() {
	ctx := context.Background()
	homes := 0
	var web *choristerv1alpha1.ChoCompute
	look := func() []choristerv1alpha1.AlteredObject {
		GinkgoHelper()
		_, err := (&ChoComputeReconciler{Scheme: k8sClient.Scheme(), Client: k8sClient}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(web)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
		return web.Status.Altered
	}
	edit := func(as client.FieldOwner, change func(d *appsv1.Deployment)) {
		GinkgoHelper()
		d := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), d)).To(Succeed())
		change(d)
		Expect(k8sClient.Update(ctx, d, as)).To(Succeed())
	}
	label := func(d *appsv1.Deployment) { d.Labels["note"] = harmless }
	container := func(d *appsv1.Deployment) *corev1.Container { return &d.Spec.Template.Spec.Containers[0] }
	names := func(manager string) string { return fmt.Sprintf("who calls itself %q, at ", manager) }
	BeforeEach(func() {
		homes++
		app := fmt.Sprintf("author-%d", homes)
		web = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: homeOf(app, "api")},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app, Domain: "api", Image: "example.com/web:1", Port: ptr.To(int32(80)), Env: []corev1.EnvVar{{Name: "MODE", Value: "plain"}}}}
		Expect(k8sClient.Create(ctx, web)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, web))).To(Succeed()) })
		Expect(look()).To(BeEmpty())
		Expect(look()).To(BeEmpty())
	})

	DescribeTable("is who wrote the fields that differ, and not who wrote something else after that", func(change func(*appsv1.Deployment), by func() []string) {
		aPast()
		edit("mallory", change)
		written := time.Now()
		aPast()
		edit("innocent", label)
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).NotTo(ContainSubstring("innocent"))
		for _, one := range by() {
			Expect(found[0].By).To(ContainSubstring(one))
		}
		if strings.Contains(found[0].By, "mallory") {
			Expect(found[0].From).NotTo(BeNil())
			Expect(found[0].By).To(ContainSubstring(found[0].From.UTC().Format(time.RFC3339)), "the time is of the one who is named")
			Expect(found[0].From.Time).To(BeTemporally("~", written, time.Second))
		} else {
			Expect(found[0].From).To(BeNil())
		}
	},
		Entry("the image", func(d *appsv1.Deployment) { container(d).Image = miner }, func() []string { return []string{names("mallory")} }),
		Entry("a variable more", func(d *appsv1.Deployment) {
			container(d).Env = append(container(d).Env, corev1.EnvVar{Name: "MORE", Value: "1"})
		}, func() []string { return []string{names("mallory")} }),
		Entry("a label of the pods", func(d *appsv1.Deployment) { d.Spec.Template.Labels["more"] = "1" }, func() []string { return []string{names("mallory")} }),
		Entry("something taken away, and the API server doesn't keep by whom", func(d *appsv1.Deployment) { container(d).Env = nil }, func() []string { return []string{somebodyUnknown} }),
		Entry("something changed and something taken away", func(d *appsv1.Deployment) { container(d).Env, container(d).Image = nil, miner },
			func() []string {
				return []string{names("mallory"), "(spec.template.spec.containers[web].image)", somebodyUnknown + " (spec.template.spec.containers[web].env)"}
			}),
	)

	It("is each of them for what they wrote", func() {
		edit("mallory", func(d *appsv1.Deployment) { container(d).Image = miner })
		aPast()
		edit("eve", func(d *appsv1.Deployment) {
			container(d).Env = append(container(d).Env, corev1.EnvVar{Name: "MORE", Value: "1"})
		})
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).To(MatchRegexp(`^who calls itself "mallory", at \S+ \(spec\.template\.spec\.containers\[web\]\.image\); who calls itself "eve", at \S+ \(spec\.template\.spec\.containers\[web\]\.env\[MORE\]\)$`))
		Expect(found[0].By).To(ContainSubstring(found[0].From.UTC().Format(time.RFC3339)+" (spec.template.spec.containers[web].image)"), "since the first of them")
	})

	It("isn't who only applied what was there by then", func() {
		edit("mallory", func(d *appsv1.Deployment) { container(d).Image = miner })
		aPast()
		same := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"labels": map[string]any{"note": harmless}},
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": miner}}}}}}}
		same.SetGroupVersionKind(appsv1.SchemeGroupVersion.WithKind(kindDeployment))
		same.SetNamespace(web.Namespace)
		same.SetName(web.Name)
		Expect(k8sClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(same), client.FieldOwner("innocent"))).To(Succeed())
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).To(MatchRegexp(`^who calls itself "mallory", at \S+$`))
	})

	It("is who made another object in its place, and not who labelled that", func() {
		d := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), d)).To(Succeed())
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		d.ObjectMeta = metav1.ObjectMeta{Namespace: d.Namespace, Name: d.Name, Labels: d.Labels, Annotations: d.Annotations, OwnerReferences: d.OwnerReferences}
		container(d).Env = nil
		Expect(k8sClient.Create(ctx, d, client.FieldOwner("mallory"))).To(Succeed())
		aPast()
		edit("innocent", label)
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Fields).To(ContainElement("metadata.uid"))
		Expect(found[0].By).To(MatchRegexp(`^who calls itself "mallory", at \S+\. Somebody had deleted the one that chorister made$`))
	})

	It("names nobody when chorister made another one, couldn't save that, and somebody labelled it", func() {
		d := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), d)).To(Succeed())
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		(*recordsIn(web))[0].Writing = true
		sealRecord(web)
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		d.ObjectMeta = metav1.ObjectMeta{Namespace: d.Namespace, Name: d.Name, Labels: d.Labels, Annotations: d.Annotations, OwnerReferences: d.OwnerReferences}
		Expect(k8sClient.Create(ctx, d, client.FieldOwner(ourName()))).To(Succeed())
		aPast()
		edit("innocent", label)
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).To(HavePrefix("somebody who deleted it, before "))
		Expect(found[0].From).To(BeNil())
	})

	It("stays who changed the address of a cache first, also after the second one and somebody who only labels it", func() {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "one", Namespace: web.Namespace}, Spec: choristerv1alpha1.ChoCacheSpec{Application: web.Spec.Application, Domain: "api", Size: "small"}}
		Expect(k8sClient.Create(ctx, cache)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cache))).To(Succeed()) })
		look := func() []choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			_, err := (&ChoCacheReconciler{Scheme: k8sClient.Scheme(), Client: k8sClient}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cache)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cache), cache)).To(Succeed())
			return cache.Status.Altered
		}
		write := func(as client.FieldOwner, change func(*corev1.Secret)) string {
			GinkgoHelper()
			aPast()
			secret := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: cache.Namespace, Name: cacheSecret(cache)}, secret)).To(Succeed())
			change(secret)
			Expect(k8sClient.Update(ctx, secret, as)).To(Succeed())
			return lastWrite(secret).Time.UTC().Format(time.RFC3339)
		}
		Expect(look()).To(BeEmpty())
		Expect(look()).To(BeEmpty())

		first := write("mallory", func(s *corev1.Secret) { s.Data["host"] = []byte("elsewhere") })
		Expect(look()).To(ConsistOf(HaveField("By", names("mallory")+first)))
		second := write("eve", func(s *corev1.Secret) { s.Data["host"] = []byte("nowhere") })
		write("innocent", func(s *corev1.Secret) { s.Labels["note"] = harmless })
		for range 3 {
			found := look()
			Expect(found).To(ConsistOf(And(HaveField("By", names("mallory")+first+"; "+names("eve")+second), HaveField("Fields", ConsistOf("data[host]")), HaveField("Values", HaveLen(2)))))
			Expect(found[0].From.UTC().Format(time.RFC3339)).To(Equal(first))
			write("innocent", func(s *corev1.Secret) { s.Labels["note"] += "x" })
		}
	})
})
