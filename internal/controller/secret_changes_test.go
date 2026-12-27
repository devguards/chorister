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
	"slices"
	"strconv"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("The Secret with the address of a cache or a queue", func() {
	const hidden = "madeup-Pa55" // what must get nowhere
	ctx := context.Background()

	DescribeTable("comes back, and who changed it is on record", func(app string, component client.Object, of string, port string, reconciler reconcile.Reconciler) {
		component.SetNamespace(homeOf(app, "pay"))
		Expect(k8sClient.Create(ctx, component)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, component))).To(Succeed()) })
		look := func() []choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			for range 2 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(component)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(component), component)).To(Succeed())
			all, err := json.Marshal(component)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(all)).NotTo(ContainSubstring(hidden))
			return *alteredIn(component)
		}
		// later is after the minute in which chorister looks whether it stays as it is.
		later := func() {
			GinkgoHelper()
			for i := range *alteredIn(component) {
				(*alteredIn(component))[i].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			}
			sealRecord(component)
			Expect(k8sClient.Status().Update(ctx, component)).To(Succeed())
			Expect(look()).To(BeEmpty())
		}
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: component.GetNamespace(), Name: "pay--" + of + "--one-credentials"}}
		read := func() *corev1.Secret {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)).To(Succeed())
			return secret
		}
		host := "one." + component.GetNamespace() + ".svc"
		write := func(as client.FieldOwner, change func(*corev1.Secret)) {
			GinkgoHelper()
			change(read())
			Expect(k8sClient.Update(ctx, secret, as)).To(Succeed())
		}
		right := func() {
			GinkgoHelper()
			Expect(read().Data).To(And(HaveLen(3), HaveKeyWithValue("host", []byte(host)), HaveKeyWithValue("port", []byte(port)), HaveKeyWithValue("uri", HaveSuffix("://"+host+":"+port))))
			Expect(ptr.Deref(secret.Immutable, false)).To(BeFalse())
		}

		Expect(look()).To(BeEmpty())
		right()

		By("another address, with a password in it")
		write("kubectl-edit", func(s *corev1.Secret) {
			s.Data["uri"], s.Data["host"] = []byte("x://me:"+hidden+"@elsewhere:1"), []byte(hidden)
		})
		found := look()
		right()
		Expect(found).To(HaveLen(1))
		Expect(found[0]).To(And(HaveField("Kind", "Secret"), HaveField("Name", secret.Name), HaveField("By", ContainSubstring(`"kubectl-edit"`)),
			HaveField("Fields", ConsistOf("data[host]", "data[uri]")), HaveField("PutBack", true)))
		Expect(found[0].Values).To(HaveEach(HaveField("Is", And(ContainSubstring("another value, but not shown"), ContainSubstring(`"kubectl-edit"`)))))

		By("a second change by somebody else, a moment later")
		write("curl", func(s *corev1.Secret) { delete(s.Data, "port"); s.Data["uri"] = []byte("x://elsewhere") })
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Fields).To(ConsistOf("data[host]", "data[port]", "data[uri]"))
		Expect(found[0].Values).To(ContainElements(HaveField("Is", ContainSubstring(`"kubectl-edit"`)), HaveField("Is", ContainSubstring(`"curl"`)),
			And(HaveField("Field", "data[port]"), HaveField("Is", HavePrefix(notThere)))), "one doesn't take the place of the other")
		(*alteredIn(component))[0].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval)) // It writes the same once a minute.
		sealRecord(component)
		Expect(k8sClient.Status().Update(ctx, component)).To(Succeed())
		look()
		right()
		later()

		By("an entry more, and nobody may change it any more")
		write("kubectl-edit", func(s *corev1.Secret) { s.Data["more"], s.Immutable = []byte(hidden), ptr.To(true) })
		found = look()
		right()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Fields).To(ConsistOf("data[more]", "immutable"))
		Expect(found[0].By).NotTo(ContainSubstring("deleted"), "chorister did that")
		later()

		By("changed and changed back")
		write("kubectl-edit", func(s *corev1.Secret) { s.Data["host"] = []byte("elsewhere") })
		write("kubectl-edit", func(s *corev1.Secret) { s.Data["host"] = []byte(host) })
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Fields).To(ConsistOf("data[host]"))
		Expect(found[0].Values).To(ConsistOf(HaveField("Is", ContainSubstring("changed it back"))))
		later()

		By("the same under the name of chorister's program")
		time.Sleep(1100 * time.Millisecond) // The API server notes seconds.
		write(client.FieldOwner(ourName()), func(s *corev1.Secret) { s.Data["host"] = []byte("elsewhere") })
		write(client.FieldOwner(ourName()), func(s *corev1.Secret) { s.Data["host"] = []byte(host) })
		found = look()
		Expect(found).To(HaveLen(1))
		Expect(found[0]).To(And(HaveField("Fields", ConsistOf("data[host]")), HaveField("By", ContainSubstring("nobody knows who"))))
		later()

		By("a note of somebody's own, by the same program")
		time.Sleep(1100 * time.Millisecond) // The API server notes seconds.
		write("kubectl-edit", func(s *corev1.Secret) { metav1.SetMetaDataAnnotation(&s.ObjectMeta, "cost", "a") })
		Expect(look()).To(BeEmpty())

		By("deleted")
		Expect(k8sClient.Delete(ctx, read())).To(Succeed())
		found = look()
		right()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).To(ContainSubstring("somebody who deleted it"))
	},
		Entry("a cache", "addra", &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "one"}, Spec: choristerv1alpha1.ChoCacheSpec{Application: "addra", Domain: "pay", Size: "small"}},
			"cache", "6379", reconcilerOf(func() reconcile.Reconciler { return &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} })),
		Entry("a queue", "addrb", &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "one"}, Spec: choristerv1alpha1.ChoQueueSpec{Application: "addrb", Domain: "pay", Type: "nats", Size: "small"}},
			"queue", "4222", reconcilerOf(func() reconcile.Reconciler { return &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} })),
	)
})

// reconcilerOf makes a reconciler when it is needed: the suite has no client yet when the table is built.
type reconcilerOf func() reconcile.Reconciler

func (f reconcilerOf) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	return f().Reconcile(ctx, req)
}

// Somebody who writes one more entry each minute must not make the status too big to be saved.
func TestSecretChangesHaveALimit(t *testing.T) {
	var last *choristerv1alpha1.AlteredObject
	for i := range 2000 {
		one := &choristerv1alpha1.AlteredObject{Kind: kindSecret, Fields: []string{fmt.Sprintf("data[entry-%04d]", i)}, Values: []choristerv1alpha1.AlteredValue{{Field: strconv.Itoa(i)}}}
		addSecretChange(one, last)
		last = one
	}
	length := 0
	for _, field := range last.Fields {
		length += len(field)
	}
	if length > maxNames+len(moreBefore) || last.Fields[len(last.Fields)-1] != moreBefore || !slices.Contains(last.Fields, "data[entry-1999]") || len(last.Values) != maxSecretValues {
		t.Errorf("%d fields with %d bytes and %d values, the last one is %s", len(last.Fields), length, len(last.Values), last.Fields[len(last.Fields)-1])
	}
}
