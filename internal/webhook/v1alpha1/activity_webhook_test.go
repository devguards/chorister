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

package v1alpha1

import (
	"encoding/json"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// The API server first asks with a copy from its cache, in which an object that somebody
// deleted a moment ago isn't going yet.
var _ = Describe("Two people who delete the same object at once", func() {
	var (
		scheme *runtime.Scheme
		app    *choristerv1alpha1.ChoApplication
		sb     *choristerv1alpha1.ChoSandbox
	)

	BeforeEach(func() {
		scheme = runtime.NewScheme()
		Expect(corev1.AddToScheme(scheme)).To(Succeed())
		Expect(choristerv1alpha1.AddToScheme(scheme)).To(Succeed())
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "default"}}
		sb = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "a", Domain: "d", Name: "s"}}
	})

	// asked sends the deletions of bob and alice, both with a copy of the object that isn't
	// going, and between them really deletes it if goes is true.
	asked := func(handler func(*activityRecorder) admission.Handler, obj client.Object, kind metav1.GroupVersionKind, goes bool) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: obj.GetNamespace(),
			Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/a"}}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns, app, sb, obj).WithStatusSubresource(app, sb).Build()
		raw, err := json.Marshal(obj)
		Expect(err).NotTo(HaveOccurred())
		for _, user := range []string{"bob", "alice"} {
			answer := handler(&activityRecorder{controllerUser: "chorister", client: c, reader: c}).Handle(ctx, admission.Request{
				AdmissionRequest: admissionv1.AdmissionRequest{Kind: kind, Namespace: obj.GetNamespace(), Operation: admissionv1.Delete,
					UserInfo: authenticationv1.UserInfo{Username: user}, OldObject: runtime.RawExtension{Raw: raw}}})
			Expect(answer.Allowed).To(BeTrue(), "%v", answer.Result)
			if goes && user == "bob" {
				Expect(c.Delete(ctx, obj.DeepCopyObject().(client.Object))).To(Succeed())
			}
		}
		Expect(c.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(sb), sb)).To(Succeed())
	}

	DescribeTable("in a sandbox", func(goes bool, finalizers, users []string) {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: ownership.ForSandbox(sb).Namespace, UID: "1", Finalizers: finalizers}}
		asked(func(r *activityRecorder) admission.Handler { return r }, cache,
			metav1.GroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoCache")), goes)
		noted := make([]string, 0, 2)
		for _, d := range sb.Status.Deletions {
			noted = append(noted, d.User)
		}
		Expect(noted).To(Equal(users))
	},
		Entry("names the first while it goes", true, []string{"chorister.dev/test"}, []string{"bob"}),
		Entry("names the first when it is gone", true, nil, []string{"bob"}),
		Entry("notes both if the first deletion was refused", false, nil, []string{"bob", "alice"}))

	DescribeTable("in production, a volume claim", func(goes bool, users []string) {
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "a-d", UID: "1", Finalizers: []string{"kubernetes.io/pvc-protection"}}}
		asked(func(r *activityRecorder) admission.Handler { return claimRecorder{r} }, claim,
			metav1.GroupVersionKind{Version: "v1", Kind: "PersistentVolumeClaim"}, goes)
		noted := make([]string, 0, 2)
		for _, d := range app.Status.Deletions {
			noted = append(noted, d.User)
		}
		Expect(noted).To(Equal(users))
	},
		Entry("names the first while it goes", true, []string{"bob"}),
		Entry("notes both if the first deletion was refused", false, []string{"bob", "alice"}))
})
