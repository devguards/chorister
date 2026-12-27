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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
)

// Whoever changes something that chorister made can change chorister's note on it in the same step.
var _ = Describe("What chorister wrote last", func() {
	const second = "example.com/web:2"
	const command = "spec.template.spec.containers[web].command"
	homes := 0
	var (
		app        string
		web        *choristerv1alpha1.ChoCompute
		reconciler *ChoComputeReconciler
		statusDown bool // once chorister wrote the Deployment
		wrote      bool
		stale      *appsv1.Deployment // what the cache still says
	)
	look := func() []choristerv1alpha1.AlteredObject {
		GinkgoHelper()
		wrote = false
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(web)})
		if statusDown {
			Expect(err).To(HaveOccurred())
		} else {
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
		return web.Status.Altered
	}
	get := func(o client.Object) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), o)).To(Succeed())
	}
	edit := func(change func(d *appsv1.Deployment)) {
		GinkgoHelper()
		d := &appsv1.Deployment{}
		get(d)
		change(d)
		Expect(k8sClient.Update(ctx, d, client.FieldOwner("mallory"))).To(Succeed())
	}
	start := func(change func(spec *choristerv1alpha1.ChoComputeSpec)) {
		GinkgoHelper()
		web.Spec = choristerv1alpha1.ChoComputeSpec{Application: app, Domain: "api", Image: "example.com/web:1", Port: ptr.To(int32(80))}
		change(&web.Spec)
		Expect(k8sClient.Create(ctx, web)).To(Succeed())
		Expect(look()).To(BeEmpty())
		Expect(look()).To(BeEmpty())
	}
	declare := func(change func(spec *choristerv1alpha1.ChoComputeSpec)) {
		GinkgoHelper()
		change(&web.Spec)
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
	}
	asBefore := func(*choristerv1alpha1.ChoComputeSpec) {}
	BeforeEach(func() {
		statusDown, stale = false, nil
		homes++
		app = fmt.Sprintf("record-%d", homes)
		web = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: homeOf(app, "api")}}
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		reconciler = &ChoComputeReconciler{Scheme: k8sClient.Scheme(), Client: interceptor.NewClient(direct, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				if d, ok := o.(*appsv1.Deployment); ok && stale != nil {
					stale.DeepCopyInto(d)
					return nil
				}
				return c.Get(ctx, key, o, options...)
			},
			Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				if _, ok := o.(*appsv1.Deployment); ok {
					wrote = true
				}
				return c.Update(ctx, o, options...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
				if statusDown && wrote {
					return errors.New("the API server doesn't answer")
				}
				return c.SubResource(sub).Update(ctx, o, options...)
			}})}
	})

	DescribeTable("shows a change by somebody else, whatever they do to chorister's note",
		func(note func(d *appsv1.Deployment)) {
			start(asBefore)
			edit(func(d *appsv1.Deployment) {
				d.Spec.Template.Spec.Containers[0].Command = []string{"mine"}
				note(d)
			})
			Expect(look()).To(ConsistOf(And(HaveField("Kind", "Deployment"), HaveField("Fields", ContainElement(command)), HaveField("PutBack", true),
				HaveField("By", HavePrefix(`who calls itself "mallory"`)), HaveField("Values", ContainElement(Equal(choristerv1alpha1.AlteredValue{Field: command, Was: notThere, Is: `["mine"]`}))))))
			d := &appsv1.Deployment{}
			get(d)
			Expect(d.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
			Expect(d.Annotations).To(HaveKey(writtenAnnotation))
			Expect(metav1.IsControlledBy(d, web)).To(BeTrue())
		},
		Entry("they leave it", func(*appsv1.Deployment) {}),
		Entry("they take it off", func(d *appsv1.Deployment) { delete(d.Annotations, writtenAnnotation) }),
		Entry("they take everything off, as kubectl replace does", func(d *appsv1.Deployment) { d.Annotations, d.OwnerReferences = nil, nil }),
		Entry("they write something else there", func(d *appsv1.Deployment) { d.Annotations[writtenAnnotation] = "another" }),
	)

	It("is on record also if only the note or the owner goes", func() {
		start(asBefore)
		edit(func(d *appsv1.Deployment) { delete(d.Annotations, writtenAnnotation) })
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf("metadata.annotations["+writtenAnnotation+"]")), HaveField("PutBack", true))))
		edit(func(d *appsv1.Deployment) { d.OwnerReferences = nil })
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf("metadata.ownerReferences")), HaveField("PutBack", true))))
		d := &appsv1.Deployment{}
		get(d)
		Expect(metav1.IsControlledBy(d, web)).To(BeTrue())
	})

	It("accuses nobody because something else is declared", func() {
		start(asBefore)
		By("an edit or a promotion")
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		Expect(look()).To(BeEmpty())
		By("Kubernetes and kubectl rollout restart, which write there too")
		edit(func(d *appsv1.Deployment) {
			d.Annotations["deployment.kubernetes.io/revision"] = "7"
			d.Spec.Template.Annotations = map[string]string{restartedAnnotation: "now"}
		})
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = "example.com/web:3" })
		Expect(look()).To(BeEmpty())
		By("a new version of chorister, which has no record of what the old one wrote")
		web.Status.Written = nil
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = "example.com/web:4" })
		Expect(look()).To(BeEmpty())
		By("an autoscaler that comes, scales and goes")
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) {
			spec.Autoscaling = &choristerv1alpha1.AutoscalingSpec{MinReplicas: 1, MaxReplicas: 5}
		})
		Expect(look()).To(BeEmpty())
		edit(func(d *appsv1.Deployment) { d.Spec.Replicas = ptr.To(int32(4)) })
		Expect(look()).To(BeEmpty())
		edit(func(d *appsv1.Deployment) { d.Spec.Replicas = ptr.To(int32(5)) })
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Autoscaling, spec.Image = nil, "example.com/web:5" })
		Expect(look()).To(BeEmpty())
		By("what isn't declared any more")
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) {
			spec.Metrics = &choristerv1alpha1.MetricsSpec{Port: 9090}
		})
		Expect(look()).To(BeEmpty())
		Expect(web.Status.Written).To(ContainElement(HaveField("Name", compiler.MetricsService("web"))))
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Metrics = nil })
		Expect(look()).To(BeEmpty())
		Expect(web.Status.Written).NotTo(ContainElement(HaveField("Name", compiler.MetricsService("web"))))
		Expect(look()).To(BeEmpty())
	})

	It("accuses nobody of what chorister wrote and couldn't record", func() {
		start(asBefore)
		statusDown = true
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		look()
		d := &appsv1.Deployment{}
		get(d)
		Expect(d.Spec.Template.Spec.Containers[0].Image).To(Equal(second))
		By("yet something else")
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = "example.com/web:3" })
		look()
		statusDown = false
		Expect(look()).To(BeEmpty())
		get(d)
		Expect(d.Spec.Template.Spec.Containers[0].Image).To(Equal("example.com/web:3"))
		Expect(web.Status.Written).To(HaveEach(HaveField("Writing", false)))
	})

	It("accuses nobody because the cache is behind", func() {
		start(asBefore)
		old := &appsv1.Deployment{}
		get(old)
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		Expect(look()).To(BeEmpty())
		stale = old
		Expect(look()).To(BeEmpty())
	})

	It("shows a change that comes together with another declaration", func() {
		start(asBefore)
		edit(func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[0].Command, d.Annotations = []string{"mine"}, nil
		})
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Args = []string{"serve"} })
		statusDown = true
		look()
		statusDown = false
		altered := look()
		Expect(altered).To(ConsistOf(And(HaveField("Fields", ContainElement(command)), HaveField("PutBack", true),
			HaveField("By", And(HavePrefix(`who calls itself "mallory"`), HaveSuffix(declaredMeanwhile))),
			HaveField("Values", ContainElement(Equal(choristerv1alpha1.AlteredValue{Field: command, Is: `["mine"]`}))))))
		d := &appsv1.Deployment{}
		get(d)
		Expect(d.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
	})

	It("shows a change that comes while chorister writes", func() {
		start(asBefore)
		inner, done := reconciler.Client, false
		reconciler.Client = interceptor.NewClient(inner.(client.WithWatch), interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
			if _, ok := o.(*appsv1.Deployment); ok && !done {
				done = true
				edit(func(d *appsv1.Deployment) {
					d.Spec.Template.Spec.Containers[0].Command, d.Annotations = []string{"mine"}, nil
				})
			}
			return c.Update(ctx, o, options...)
		}})
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ContainElement(command)), HaveField("PutBack", true))))
	})

	It("shows that somebody deleted it", func() {
		start(asBefore)
		d := &appsv1.Deployment{}
		get(d)
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		Expect(look()).To(ConsistOf(And(HaveField("Kind", "Deployment"), HaveField("Fields", ConsistOf("metadata.uid")), HaveField("By", HavePrefix("somebody who deleted it")), HaveField("PutBack", true))))

		By("with another one in its place")
		get(d)
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		d.ResourceVersion, d.UID, d.ManagedFields = "", "", nil
		d.Spec.Template.Spec.Containers[0].Command = []string{"mine"}
		Expect(k8sClient.Create(ctx, d, client.FieldOwner("mallory"))).To(Succeed())
		web.Status.Altered[0].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf(command, "metadata.uid")), HaveField("By", And(HavePrefix(`who calls itself "mallory"`), ContainSubstring("had deleted"))), HaveField("PutBack", true))))
	})

	It("doesn't run a Job twice because somebody changes chorister's note on it", func() {
		start(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Variant, spec.Port = "job", nil })
		job := &batchv1.Job{}
		get(job)
		uid := job.UID
		job.Annotations, job.OwnerReferences = nil, nil
		Expect(k8sClient.Update(ctx, job, client.FieldOwner("mallory"))).To(Succeed())
		Expect(look()).To(ConsistOf(And(HaveField("Kind", "Job"), HaveField("PutBack", true),
			HaveField("Fields", ConsistOf("metadata.annotations["+writtenAnnotation+"]", "metadata.annotations["+jobRunAnnotation+"]", "metadata.ownerReferences")))))
		get(job)
		Expect(job.UID).To(Equal(uid))
		Expect(job.DeletionTimestamp).To(BeNil())
		Expect(metav1.IsControlledBy(job, web)).To(BeTrue())
		Expect(job.Annotations).To(HaveKeyWithValue(jobRunAnnotation, jobRun(web)))

		By("another version, which has to run")
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		look()
		get(job)
		Expect(job.DeletionTimestamp).NotTo(BeNil())
		job.Finalizers = nil
		Expect(k8sClient.Update(ctx, job)).To(Succeed())
		Expect(look()).To(BeEmpty())
		get(job)
		Expect(job.UID).NotTo(Equal(uid))
	})
})
