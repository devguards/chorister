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
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
)

func named(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name} }

func newCompute(variant string, scaling *choristerv1alpha1.AutoscalingSpec) *choristerv1alpha1.ChoCompute {
	compute := &choristerv1alpha1.ChoCompute{ObjectMeta: named("web"), Spec: choristerv1alpha1.ChoComputeSpec{Image: "example.com/web:1", Variant: variant, Autoscaling: scaling}}
	if variant == "cronjob" {
		compute.Spec.Schedule = "5 4 * * *"
	} else {
		compute.Spec.Port = ptr.To(int32(80))
	}
	return compute
}

func computeReconciler() reconcile.Reconciler {
	return &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
}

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
		// noQuestions says that a webhook refuses what isn't meant to be written.
		noQuestions bool
		stale       *appsv1.Deployment // what the cache still says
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
		statusDown, noQuestions, stale = false, false, nil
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
			Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
				wrote = true
				return c.Create(ctx, o, options...)
			},
			Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				asks := len((&client.UpdateOptions{}).ApplyOptions(options).DryRun) > 0
				if asks && noQuestions {
					return errors.New("admission webhook of others does not support dry run")
				}
				if _, ok := o.(*appsv1.Deployment); ok && !asks {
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
		d := &appsv1.Deployment{}
		get(d)
		owners := d.OwnerReferences
		Expect(owners).To(HaveLen(1))
		for _, change := range []func(d *appsv1.Deployment){
			func(d *appsv1.Deployment) { d.OwnerReferences = nil },
			// Kubernetes takes such an owner for the same or for none, but these wake nobody.
			func(d *appsv1.Deployment) { d.OwnerReferences[0].Name = "another" },
			func(d *appsv1.Deployment) { d.OwnerReferences[0].Kind = "ChoCache" },
			func(d *appsv1.Deployment) { d.OwnerReferences[0].APIVersion = "example.com/v1" },
			func(d *appsv1.Deployment) { d.OwnerReferences[0].Controller = nil },
		} {
			edit(change)
			altered := look()
			Expect(altered).To(ConsistOf(And(HaveField("Fields", ConsistOf("metadata.ownerReferences")), HaveField("PutBack", true))))
			Expect(altered[0].Values).To(ConsistOf(And(HaveField("Was", ContainSubstring(`"name":"web"`)), HaveField("Is", Not(ContainSubstring("not shown"))))))
			get(d)
			Expect(d.OwnerReferences).To(Equal(owners))
		}
	})

	Describe("what stands where chorister makes something for others", func() {
		var fails func(client.Object) error // what the API server says to a new object, or when one is deleted
		limits := func() []string {
			GinkgoHelper()
			found, err := (&ruleKeeper{target: k8sClient}).foreignLimits(ctx, app, []string{web.Namespace})
			Expect(err).NotTo(HaveOccurred())
			names := make([]string, 0, len(found))
			for _, o := range found {
				names = append(names, o.GetKind())
			}
			return names
		}
		forged := func(object client.Object, name string, finalizers ...string) client.Object {
			object.SetName(name)
			object.SetNamespace(web.Namespace)
			object.SetFinalizers(finalizers)
			object.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(web, choristerv1alpha1.GroupVersion.WithKind("ChoCompute"))})
			return object
		}
		scaler := func() *autoscalingv2.HorizontalPodAutoscaler {
			return &autoscalingv2.HorizontalPodAutoscaler{Spec: autoscalingv2.HorizontalPodAutoscalerSpec{MaxReplicas: 77,
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}}
		}
		isGone := func(object client.Object) bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(object), object))
		}
		BeforeEach(func() {
			fails = nil
			reconciler.Client = interceptor.NewClient(reconciler.Client.(client.WithWatch), interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
					if fails != nil && fails(o) != nil {
						return fails(o)
					}
					return c.Create(ctx, o, options...)
				},
				Delete: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.DeleteOption) error {
					if fails != nil && fails(o) != nil {
						return fails(o)
					}
					return c.Delete(ctx, o, options...)
				}})
		})

		It("is on record before chorister deletes it, though it names the component as its owner", func() {
			start(func(s *choristerv1alpha1.ChoComputeSpec) { s.Replicas, s.Port = ptr.To(int32(1)), nil })
			hpa := forged(scaler(), "web-hpa")
			service := forged(&corev1.Service{Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "elsewhere.example.com"}}, "web")
			budget := forged(&policyv1.PodDisruptionBudget{Spec: policyv1.PodDisruptionBudgetSpec{MinAvailable: ptr.To(intstr.FromInt32(5))}}, "web-pdb")
			for _, object := range []client.Object{hpa, service, budget} {
				Expect(k8sClient.Create(ctx, object, client.FieldOwner("mallory"))).To(Succeed())
			}
			Expect(limits()).To(ConsistOf("HorizontalPodAutoscaler", "PodDisruptionBudget"))
			by := And(HaveField("By", HavePrefix(`who calls itself "mallory"`)), HaveField("PutBack", true))
			says := func(kind, field, is string) types.GomegaMatcher {
				return And(HaveField("Kind", kind), by, HaveField("Values", ContainElement(And(HaveField("Field", field), HaveField("Is", ContainSubstring(is))))))
			}
			all := ConsistOf(says("HorizontalPodAutoscaler", "spec.maxReplicas", "77"), says("Service", "spec", `"externalName":"elsewhere.example.com"`), says("PodDisruptionBudget", "spec", `"minAvailable":5`))
			Expect(look()).To(all)
			for _, object := range []client.Object{hpa, service, budget} {
				Expect(isGone(object)).To(BeTrue())
			}
			Expect(limits()).To(BeEmpty())
			Expect(look()).To(all, "the deletion wakes chorister before the application has read it")
			Expect(web.Status.Written).To(HaveLen(1))
		})

		It("is named for as long as a finalizer keeps it", func() {
			start(func(s *choristerv1alpha1.ChoComputeSpec) { s.Replicas, s.Port = ptr.To(int32(1)), nil })
			hpa := forged(scaler(), "web-hpa", "example.com/keep")
			Expect(k8sClient.Create(ctx, hpa, client.FieldOwner("mallory"))).To(Succeed())
			Expect(look()).To(HaveLen(1))
			Expect(isGone(hpa)).To(BeFalse())
			Expect(limits()).To(ConsistOf("HorizontalPodAutoscaler"))
			hpa.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, hpa)).To(Succeed())
		})

		It("accuses nobody of what chorister made, whenever it stops or fails", func() {
			scaled := func(s *choristerv1alpha1.ChoComputeSpec) {
				s.Autoscaling = &choristerv1alpha1.AutoscalingSpec{MinReplicas: 2, MaxReplicas: 3, TargetCPUPercent: ptr.To(int32(50))}
			}
			unscaled := func(s *choristerv1alpha1.ChoComputeSpec) { s.Autoscaling, s.Port = nil, nil }
			start(scaled)
			Expect(limits()).To(BeEmpty())
			declare(unscaled)
			Expect(limits()).To(BeEmpty(), "chorister hasn't looked yet")
			By("not getting an answer when it deletes them")
			fails = func(o client.Object) error {
				if _, ok := o.(*autoscalingv2.HorizontalPodAutoscaler); ok {
					Expect(limits()).To(BeEmpty())
					return errors.New("the API server doesn't answer")
				}
				return nil
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(web)})
			Expect(err).To(HaveOccurred())
			Expect(limits()).To(BeEmpty())
			fails = nil
			Expect(look()).To(BeEmpty())
			Expect(limits()).To(BeEmpty())
			Expect(web.Status.Written).To(HaveLen(1))

			By("making all but one, and never getting so far to save that")
			fails = func(o client.Object) error {
				if _, ok := o.(*policyv1.PodDisruptionBudget); ok {
					return errors.New("the API server doesn't answer")
				}
				return nil
			}
			declare(func(s *choristerv1alpha1.ChoComputeSpec) { scaled(s); s.Port = ptr.To(int32(80)) })
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(web)})
			Expect(err).To(HaveOccurred())
			fails = nil
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
			declare(unscaled)
			Expect(look()).To(BeEmpty())
			Expect(isGone(forged(scaler(), "web-hpa"))).To(BeTrue())
			Expect(isGone(forged(&corev1.Service{}, "web"))).To(BeTrue())
			Expect(web.Status.Written).To(HaveLen(1))
		})
	})

	It("wakes chorister after somebody gave the owner another name", func() {
		noName := true // Another test may have used the name of this controller.
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
			Controller: config.Controller{SkipNameValidation: &noName}, Cache: cache.Options{DefaultNamespaces: map[string]cache.Config{web.Namespace: {}}}})
		Expect(err).NotTo(HaveOccurred())
		Expect((&ChoComputeReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme()}).SetupWithManager(mgr)).To(Succeed())
		running, stop := context.WithCancel(ctx)
		stopped := make(chan error, 1)
		go func() { stopped <- mgr.Start(running) }()
		defer func() { stop(); Expect(<-stopped).To(Succeed()) }()
		web.Spec = choristerv1alpha1.ChoComputeSpec{Application: app, Domain: "api", Image: "example.com/web:1", Port: ptr.To(int32(80))}
		Expect(k8sClient.Create(ctx, web)).To(Succeed())
		service := &corev1.Service{}
		change := func(f func()) {
			GinkgoHelper()
			Eventually(func() error {
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(web), service); err != nil {
					return err
				}
				f()
				return k8sClient.Update(ctx, service, client.FieldOwner("mallory"))
			}, "20s").Should(Succeed())
		}
		change(func() { service.OwnerReferences[0].Name = "another" })
		Eventually(func() string { get(service); return service.OwnerReferences[0].Name }, "20s").Should(Equal("web"))
		change(func() { service.Spec.Selector = map[string]string{"app": "mine"} })
		// It came back within the minute, so chorister says it now and puts it right then.
		Eventually(func() []choristerv1alpha1.AlteredObject { get(web); return web.Status.Altered }, "20s").Should(ContainElement(HaveField("Fields", ContainElement("spec.selector.app"))))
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

	It("says that no new version runs while a finalizer keeps what somebody deleted", func() {
		start(asBefore)
		state := func() *metav1.Condition { return meta.FindStatusCondition(web.Status.Conditions, conditionAsWritten) }
		edit(func(d *appsv1.Deployment) { d.Finalizers = []string{"example.com/keep"} })
		Expect(look()).To(BeEmpty())
		d := &appsv1.Deployment{}
		get(d)
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		held := And(HaveField("Kind", "Deployment"), HaveField("Fields", ConsistOf(deletedPath)), HaveField("PutBack", false), HaveField("By", HavePrefix("somebody who deleted it")),
			HaveField("Values", ConsistOf(HaveField("Is", ContainSubstring("example.com/keep")))))
		Expect(look()).To(ConsistOf(held))
		Expect(*state()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("Kubernetes rolls out no new version of it"))))
		version := web.ResourceVersion
		Expect(look()).To(ConsistOf(held))
		Expect(web.ResourceVersion).To(Equal(version))

		By("a new version is declared")
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		Expect(look()).To(ConsistOf(held))
		Expect(state().Status).To(Equal(metav1.ConditionFalse))

		By("somebody changes it")
		edit(func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].Command = []string{"mine"} })
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf(deletedPath, command)), HaveField("PutBack", false), HaveField("By", ContainSubstring("mallory")))))

		By("the finalizer goes")
		edit(func(d *appsv1.Deployment) { d.Finalizers = nil })
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf("metadata.uid")), HaveField("PutBack", true))))
		get(d)
		Expect(d.Spec.Template.Spec.Containers[0]).To(And(HaveField("Image", second), HaveField("Command", BeEmpty())))

		By("one that chorister deleted itself, and that it needs again")
		autoscaler := func(finalizers ...string) {
			GinkgoHelper()
			o := &autoscalingv2.HorizontalPodAutoscaler{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: web.Namespace, Name: "web" + hpaSuffix}, o)).To(Succeed())
			o.Finalizers = finalizers
			Expect(k8sClient.Update(ctx, o, client.FieldOwner("mallory"))).To(Succeed())
		}
		scaling := &choristerv1alpha1.AutoscalingSpec{MinReplicas: 1, MaxReplicas: 5}
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Autoscaling = scaling })
		_ = look()
		autoscaler("example.com/keep")
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Autoscaling = nil })
		_ = look()
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Autoscaling = scaling })
		waited := heldAfter
		defer func() { heldAfter = waited }()
		heldAfter = time.Hour
		Expect(look()).NotTo(ContainElement(HaveField("Kind", "HorizontalPodAutoscaler")))
		heldAfter = 0
		for range 2 {
			Expect(look()).To(ContainElement(And(HaveField("Kind", "HorizontalPodAutoscaler"), HaveField("Fields", ConsistOf(deletedPath)),
				HaveField("By", And(HavePrefix("chorister"), ContainSubstring("Nobody knows"))))))
		}
		autoscaler()
	})

	It("puts right at once what is changed in a Deployment that is being deleted, and says it once", func() {
		start(asBefore)
		edit(func(d *appsv1.Deployment) { d.Finalizers = []string{"example.com/keep"} })
		d := &appsv1.Deployment{}
		get(d)
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		Expect(look()).To(ConsistOf(HaveField("Fields", ConsistOf(deletedPath))))
		edit(func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].Command = []string{"mine"} })
		first := look()
		Expect(first).To(ConsistOf(And(HaveField("Fields", ConsistOf(deletedPath, command)), HaveField("By", And(HavePrefix("somebody who deleted it, at "), ContainSubstring("mallory"))))))
		get(d)
		Expect(d.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
		message := func(name string) string {
			text := meta.FindStatusCondition(web.Status.Conditions, name).Message
			return text[:min(200, len(text))]
		}
		Expect(message(conditionAsWritten)).To(ContainSubstring("Deployment web is being deleted, so Kubernetes rolls out no new version of it"))
		Expect(message("Ready")).To(ContainSubstring("Deployment web is being deleted, so Kubernetes rolls out no new version of it"))
		Expect(meta.FindStatusCondition(web.Status.Conditions, conditionAsWritten).Message).To(And(ContainSubstring("Whoever put a finalizer on it has to take that off"), ContainSubstring("Break-glass")),
			"an administrator can't without that")

		By("also while its pods run")
		get(d) // This test plays the controller of the Deployments.
		d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1, ReadyReplicas: 1}
		Expect(k8sClient.Status().Update(ctx, d)).To(Succeed())
		_ = look()
		Expect(message("Ready")).To(HavePrefix("Deployment web is being deleted, so Kubernetes rolls out no new version of it"))
		Expect(web.Status.Ready).To(BeTrue(), "its pods answer")

		By("it comes back within the minute")
		edit(func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].Command = []string{"mine"} })
		again := look()
		version := web.ResourceVersion
		for range 5 {
			time.Sleep(1100 * time.Millisecond)
			Expect(look()).To(Equal(again))
		}
		Expect(web.ResourceVersion).To(Equal(version))
		Expect(strings.Count(again[0].By, "mallory")).To(Equal(1))
	})

	DescribeTable("doesn't write without end about what is being deleted and changed",
		func(component client.Object, by func() reconcile.Reconciler, there client.Object, change func(client.Object)) {
			component, there = component.DeepCopyObject().(client.Object), there.DeepCopyObject().(client.Object)
			if namespaced, _ := k8sClient.IsObjectNamespaced(component); namespaced {
				component.SetNamespace(web.Namespace)
				spec := reflect.ValueOf(component).Elem().FieldByName("Spec")
				spec.FieldByName("Application").SetString(app)
				spec.FieldByName("Domain").SetString("api")
				there.SetNamespace(web.Namespace)
			}
			if there.GetName() == "" {
				there.SetName(cacheSecret(component.(*choristerv1alpha1.ChoCache)))
			}
			Expect(k8sClient.Create(ctx, component)).To(Succeed())
			looks := func() {
				GinkgoHelper()
				_, err := by().Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(component)})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(component), component)).To(Succeed())
			}
			write := func(change func(client.Object)) {
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
				change(there)
				Expect(k8sClient.Update(ctx, there, client.FieldOwner("mallory"))).To(Succeed())
			}
			for range 3 {
				looks()
			}
			write(func(o client.Object) { o.SetFinalizers(append(o.GetFinalizers(), "example.com/keep")) })
			defer func() {
				if cluster, ok := component.(*choristerv1alpha1.ChoCluster); ok {
					deleteCluster(cluster)
				} else {
					Expect(k8sClient.Delete(ctx, component)).To(Succeed())
				}
				write(func(o client.Object) { o.SetFinalizers(nil) })
			}()
			Expect(k8sClient.Delete(ctx, there)).To(Succeed())
			looks()
			write(change)
			looks()
			looks()
			version, altered := component.GetResourceVersion(), slices.Clone(*alteredIn(component))
			Expect(altered).To(ContainElement(And(HaveField("Name", there.GetName()), HaveField("Fields", ContainElement(deletedPath)), HaveField("By", ContainSubstring("mallory")))))
			for range 5 {
				time.Sleep(1100 * time.Millisecond)
				looks()
			}
			Expect(*alteredIn(component)).To(Equal(altered))
			Expect(component.GetResourceVersion()).To(Equal(version))
		},
		Entry("a Service", newCompute("long-running", nil), computeReconciler, &corev1.Service{ObjectMeta: named("web")}, func(o client.Object) { o.(*corev1.Service).Spec.Ports[0].Port = 81 }),
		Entry("an autoscaler", newCompute("long-running", &choristerv1alpha1.AutoscalingSpec{MinReplicas: 1, MaxReplicas: 5}), computeReconciler, &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: named("web" + hpaSuffix)},
			func(o client.Object) { o.(*autoscalingv2.HorizontalPodAutoscaler).Spec.MaxReplicas = 77 }),
		Entry("a CronJob", newCompute("cronjob", nil), computeReconciler, &batchv1.CronJob{ObjectMeta: named("web")}, func(o client.Object) { o.(*batchv1.CronJob).Spec.Schedule = "1 1 1 1 1" }),
		Entry("the Deployment of a cache", &choristerv1alpha1.ChoCache{ObjectMeta: named("web"), Spec: choristerv1alpha1.ChoCacheSpec{Size: "small"}},
			func() reconcile.Reconciler { return &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} }, &appsv1.Deployment{ObjectMeta: named("web")},
			func(o client.Object) { o.(*appsv1.Deployment).Spec.Template.Spec.HostNetwork = true }),
		Entry("the Secret of a cache", &choristerv1alpha1.ChoCache{ObjectMeta: named("web"), Spec: choristerv1alpha1.ChoCacheSpec{Size: "small"}},
			func() reconcile.Reconciler { return &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} }, &corev1.Secret{},
			func(o client.Object) { o.(*corev1.Secret).Data["host"] = []byte("elsewhere.example.com") }),
		Entry("the StatefulSet of a queue", &choristerv1alpha1.ChoQueue{ObjectMeta: named("web"), Spec: choristerv1alpha1.ChoQueueSpec{Type: "nats", Size: "small"}},
			func() reconcile.Reconciler { return &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} }, &appsv1.StatefulSet{ObjectMeta: named("web")},
			func(o client.Object) {
				o.(*appsv1.StatefulSet).Spec.Template.Spec.Containers[0].Command = []string{"mine"}
			}),
		Entry("the Deployment of Grafana", &choristerv1alpha1.ChoCluster{ObjectMeta: named("held-cluster")}, func() reconcile.Reconciler {
			return &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
		}, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-monitoring", Name: "grafana"}}, func(o client.Object) { o.(*appsv1.Deployment).Spec.Template.Spec.HostNetwork = true }),
	)

	It("says that a Job doesn't run while a finalizer keeps the one before", func() {
		start(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Variant, spec.Port = "job", nil })
		job := &batchv1.Job{}
		get(job)
		job.Finalizers = append(job.Finalizers, "example.com/keep")
		Expect(k8sClient.Update(ctx, job)).To(Succeed())
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		Expect(look()).To(BeEmpty())
		Expect(look()).To(BeEmpty(), "that is how it goes each time, for a moment")
		waited := heldAfter
		defer func() { heldAfter = waited }()
		heldAfter = 0
		Expect(look()).To(ConsistOf(And(HaveField("Kind", "Job"), HaveField("Fields", ConsistOf(deletedPath)), HaveField("By", HavePrefix("chorister")))))
		get(job)
		job.Finalizers = nil
		Expect(k8sClient.Update(ctx, job)).To(Succeed())
		Expect(look()).To(BeEmpty())
		get(job)
		Expect(job.Spec.Template.Spec.Containers[0].Image).To(Equal(second))
	})

	It("accuses nobody because the API server writes an amount in another way", func() {
		start(asBefore)
		for _, cpu := range []string{"0.5", "0.1255", "0.0001"} {
			amounts := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse("1000000001")}
			declare(func(spec *choristerv1alpha1.ChoComputeSpec) {
				spec.Resources = &corev1.ResourceRequirements{Limits: amounts, Requests: amounts}
			})
			Expect(look()).To(BeEmpty(), cpu)
			edit(func(d *appsv1.Deployment) {
				d.Spec.Template.Annotations = map[string]string{restartedAnnotation: cpu}
			})
			Expect(look()).To(BeEmpty(), cpu)
			version := web.ResourceVersion
			Expect(look()).To(BeEmpty(), cpu)
			Expect(web.ResourceVersion).To(Equal(version))
		}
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

	DescribeTable("accuses nobody and forgets nothing because a cache, a queue or a storage was read from a cache that is behind",
		func(declared client.Object, change func(o client.Object), made func() client.Object) {
			declared = declared.DeepCopyObject().(client.Object)
			declared.SetNamespace(web.Namespace)
			spec := reflect.ValueOf(declared).Elem().FieldByName("Spec")
			spec.FieldByName("Application").SetString(app)
			spec.FieldByName("Domain").SetString("api")
			Expect(k8sClient.Create(ctx, declared)).To(Succeed())
			var behind client.Object
			direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			c := interceptor.NewClient(direct, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				if behind != nil && reflect.TypeOf(o) == reflect.TypeOf(declared) {
					reflect.ValueOf(o).Elem().Set(reflect.ValueOf(behind).Elem())
					behind = nil // The cache knows it a moment later.
					return nil
				}
				return c.Get(ctx, key, o, options...)
			}})
			see := func() error {
				_, err := map[string]reconcile.Reconciler{
					"*v1alpha1.ChoCache":   &ChoCacheReconciler{Client: c, Scheme: c.Scheme()},
					"*v1alpha1.ChoQueue":   &ChoQueueReconciler{Client: c, Scheme: c.Scheme()},
					"*v1alpha1.ChoStorage": &ChoStorageReconciler{Client: c, Scheme: c.Scheme()},
				}[fmt.Sprintf("%T", declared)].Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(declared)})
				return err
			}
			altered := func() []choristerv1alpha1.AlteredObject {
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(declared), declared)).To(Succeed())
				return *alteredIn(declared)
			}
			Expect(see()).To(Succeed())
			Expect(see()).To(Succeed())
			Expect(altered()).To(BeEmpty())

			seeBehind := func(old client.Object) {
				GinkgoHelper()
				behind = old
				if err := see(); err != nil {
					Expect(apierrors.IsConflict(err)).To(BeTrue(), err.Error())
				}
				Expect(behind).To(BeNil())
			}

			By("somebody changing something, which chorister puts right")
			old := declared.DeepCopyObject().(client.Object)
			one := made()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(declared), one)).To(Succeed())
			one.GetLabels()[labelDomain] = "another"
			Expect(k8sClient.Update(ctx, one, client.FieldOwner("mallory"))).To(Succeed())
			Expect(see()).To(Succeed())
			before := altered()
			Expect(before).To(ConsistOf(And(HaveField("Fields", ContainElement("metadata.labels["+labelDomain+"]")), HaveField("PutBack", true))))
			seeBehind(old)
			Expect(altered()).To(Equal(before), "the change stays on record")

			By("another declaration a moment later, and a look that doesn't know it yet")
			old = declared.DeepCopyObject().(client.Object)
			change(declared)
			Expect(k8sClient.Update(ctx, declared)).To(Succeed())
			Expect(see()).To(Succeed())
			Expect(altered()).To(Equal(before))
			seeBehind(old)
			Expect(altered()).To(Equal(before), "what chorister itself wrote isn't from mallory")
		},
		Entry("a cache", &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "cache"}, Spec: choristerv1alpha1.ChoCacheSpec{Size: "small"}},
			func(o client.Object) { o.(*choristerv1alpha1.ChoCache).Spec.Size = "medium" }, func() client.Object { return &appsv1.Deployment{} }),
		Entry("a queue", &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "queue"}, Spec: choristerv1alpha1.ChoQueueSpec{Type: "nats", Size: "small"}},
			func(o client.Object) { o.(*choristerv1alpha1.ChoQueue).Spec.Size = "medium" }, func() client.Object { return &appsv1.StatefulSet{} }),
		Entry("a storage", &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "files"}, Spec: choristerv1alpha1.ChoStorageSpec{Variant: "file", Size: ptr.To(resource.MustParse("1Gi"))}},
			func(o client.Object) { o.(*choristerv1alpha1.ChoStorage).Spec.Size = ptr.To(resource.MustParse("2Gi")) }, func() client.Object { return &corev1.PersistentVolumeClaim{} }),
	)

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
			HaveField("By", And(HavePrefix(`who calls itself "mallory"`), HaveSuffix(declaredMeanwhile), Not(ContainSubstring(somebodyUnknown)))), // args differ only because of the declaration
			HaveField("Values", ContainElement(Equal(choristerv1alpha1.AlteredValue{Field: command, Is: `["mine"]`}))))))
		d := &appsv1.Deployment{}
		get(d)
		Expect(d.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
	})

	// A label of a Deployment is no part of what runs, and doesn't raise its generation. Who looks for what belongs to a domain goes by it.
	DescribeTable("shows a changed label of the object itself, whatever happens at the same time", func(before, meanwhile func(), change func(labels map[string]string), by, is string) {
		start(asBefore)
		before()
		statusDown = false
		edit(func(d *appsv1.Deployment) { change(d.Labels) })
		meanwhile()
		const label = "metadata.labels[" + labelDomain + "]"
		altered := look()
		Expect(altered).To(ConsistOf(And(HaveField("Kind", "Deployment"), HaveField("Fields", ConsistOf(label)), HaveField("PutBack", true), HaveField("By", HavePrefix(by)),
			HaveField("By", Not(ContainSubstring("declared at the same time"))), HaveField("Values", ConsistOf(choristerv1alpha1.AlteredValue{Field: label, Was: `"***"`, Is: is})))))
		d := &appsv1.Deployment{}
		get(d)
		Expect(d.Labels).To(HaveKeyWithValue(labelDomain, "api"))
		Expect(d.Spec.Template.Spec.Containers[0].Image).To(Equal(web.Spec.Image))
		Expect(look()).To(ConsistOf(HaveField("PutBack", true)))
	},
		Entry("nothing else", func() {}, func() {}, func(labels map[string]string) { labels[labelDomain] = "another" }, `who calls itself "mallory"`, `"***" (another value, but not shown)`),
		Entry("they take it off", func() {}, func() {}, func(labels map[string]string) { delete(labels, labelDomain) }, somebodyUnknown, notThere),
		Entry("something else is declared", func() {}, func() { declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second }) },
			func(labels map[string]string) { labels[labelDomain] = "another" }, `who calls itself "mallory"`, `"***" (another value, but not shown)`),
		Entry("chorister couldn't save that it wrote", func() {
			statusDown = true
			declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
			look()
		}, func() {}, func(labels map[string]string) { labels[labelDomain] = "another" }, `who calls itself "mallory"`, `"***" (another value, but not shown)`),
		Entry("chorister couldn't save that it wrote, and something else is declared", func() {
			statusDown = true
			declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
			look()
		}, func() { declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = "example.com/web:3" }) },
			func(labels map[string]string) { delete(labels, labelDomain) }, somebodyUnknown, notThere),
	)

	DescribeTable("accuses nobody because a new version of chorister gives other labels", func(savesIt bool) {
		start(asBefore)
		const old = "of-the-old-version"
		edit(func(d *appsv1.Deployment) { d.Labels[labelDomain], d.Annotations[writtenAnnotation] = old, old })
		for i := range web.Status.Written {
			if one := &web.Status.Written[i]; one.Kind == "Deployment" {
				one.Declared, one.Labels[labelDomain] = old, old
			}
		}
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		statusDown = !savesIt
		look()
		statusDown = false
		Expect(look()).To(BeEmpty())
		Expect(web.Status.Written).To(ContainElement(And(HaveField("Kind", "Deployment"), HaveField("Labels", HaveKeyWithValue(labelDomain, "api")))))
	},
		Entry("and it can save that", true),
		Entry("and it can't save that at once", false),
	)

	It("shows a changed label of what goes because it isn't declared any more", func() {
		start(func(spec *choristerv1alpha1.ChoComputeSpec) {
			spec.Metrics = &choristerv1alpha1.MetricsSpec{Port: 9090}
		})
		service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: compiler.MetricsService("web"), Namespace: web.Namespace}}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(service), service)).To(Succeed())
		delete(service.Labels, labelDomain)
		Expect(k8sClient.Update(ctx, service, client.FieldOwner("mallory"))).To(Succeed())
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Metrics = nil })
		Expect(look()).To(ConsistOf(And(HaveField("Kind", "Service"), HaveField("Name", service.Name), HaveField("Fields", ConsistOf("metadata.labels["+labelDomain+"]")),
			HaveField("By", somebodyUnknown), HaveField("PutBack", true))))
	})

	DescribeTable("shows a change of what chorister wrote and couldn't record, also if chorister's note stays and something else is declared then",
		func(noAnswer bool, by string) {
			start(asBefore)
			noQuestions = noAnswer
			statusDown = true
			declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
			look()
			statusDown = false
			d := &appsv1.Deployment{}
			get(d)
			Expect(d.Spec.Template.Spec.Containers[0].Image).To(Equal(second))
			d.Spec.Template.Spec.Containers[0].Command = []string{"mine"}
			Expect(k8sClient.Update(ctx, d, client.FieldOwner("mallory"))).To(Succeed())
			d.SetManagedFields([]metav1.ManagedFieldsEntry{{}}) // They hide who it was.
			Expect(k8sClient.Update(ctx, d, client.FieldOwner("mallory"))).To(Succeed())
			declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = "example.com/web:3" })
			Expect(look()).To(ConsistOf(And(HaveField("Fields", ContainElement(command)), HaveField("PutBack", true), HaveField("By", by+declaredMeanwhile),
				HaveField("Values", ContainElement(Equal(choristerv1alpha1.AlteredValue{Field: command, Is: `["mine"]`}))))))
			get(d)
			Expect(d.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
			Expect(web.Status.Written).To(HaveEach(And(HaveField("Writing", false), HaveField("Next", ""))))
		},
		Entry("somebody did it", false, somebodyUnknown),
		Entry("it can have been chorister, if a webhook of others lets nobody ask what will be there", true, oursOrNot),
	)

	DescribeTable("names what was there before the component, whatever its note says", func(note string, owner *metav1.OwnerReference, by string) {
		web.Spec = choristerv1alpha1.ChoComputeSpec{Application: app, Domain: "api", Image: "example.com/web:1"}
		labels := map[string]string{labelApplication: app, labelDomain: "api", "app": "web"}
		there := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: web.Namespace, Annotations: map[string]string{writtenAnnotation: note}},
			Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "example.com/other", Command: []string{"mine"}}}}}}}
		if owner != nil {
			there.OwnerReferences = []metav1.OwnerReference{*owner}
		}
		// As chorister names itself. Its writer chooses that.
		Expect(k8sClient.Create(ctx, there, client.FieldOwner(filepath.Base(os.Args[0])))).To(Succeed())
		Expect(k8sClient.Create(ctx, web)).To(Succeed())
		Expect(look()).To(ConsistOf(And(HaveField("Kind", "Deployment"), HaveField("Fields", ContainElement(command)), HaveField("PutBack", true), HaveField("By", by))))
		d := &appsv1.Deployment{}
		get(d)
		Expect(d.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
	},
		Entry("made up", "x", nil, somebodyUnknown),
		Entry("none", "", nil, somebodyUnknown),
		Entry("from an earlier component, or from somebody who says so", "x",
			&metav1.OwnerReference{APIVersion: choristerv1alpha1.GroupVersion.String(), Kind: "ChoCompute", Name: "web", UID: "an-earlier-one", Controller: ptr.To(true)}, earlierOrNot),
	)

	It("names a Job that was there before the component, for as long as it is there", func() {
		web.Spec = choristerv1alpha1.ChoComputeSpec{Application: app, Domain: "api", Image: "example.com/web:1", Variant: "job"}
		there := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: web.Namespace, Annotations: map[string]string{writtenAnnotation: "x"}},
			Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever,
				Containers: []corev1.Container{{Name: "web", Image: "example.com/other", Command: []string{"mine"}}}}}}}
		Expect(k8sClient.Create(ctx, there, client.FieldOwner("mallory"))).To(Succeed())
		Expect(k8sClient.Create(ctx, web)).To(Succeed())
		for range 2 {
			Expect(look()).To(ConsistOf(And(HaveField("Kind", "Job"), HaveField("Fields", ContainElement(command)), HaveField("PutBack", false), HaveField("By", HavePrefix(`who calls itself "mallory"`)))))
		}
	})

	It("shows a change that comes while chorister writes", func() {
		start(asBefore)
		inner, done := reconciler.Client, false
		reconciler.Client = interceptor.NewClient(inner.(client.WithWatch), interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
			if _, ok := o.(*appsv1.Deployment); ok && !done && len((&client.UpdateOptions{}).ApplyOptions(options).DryRun) == 0 {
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

	// replace puts another object in the place of the one that is there, and hides who did it: whoever writes an
	// object also chooses what it says about its writers.
	replace := func(there, another client.Object, manager string) {
		GinkgoHelper()
		Expect(k8sClient.Delete(ctx, there, client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
		Expect(k8sClient.Create(ctx, another, client.FieldOwner(manager))).To(Succeed())
		if manager == "mallory" {
			another.SetManagedFields([]metav1.ManagedFieldsEntry{{}})
			Expect(k8sClient.Update(ctx, another, client.FieldOwner(manager))).To(Succeed())
			Expect(another.GetManagedFields()).To(BeEmpty())
		}
	}
	nobodyKnows := And(HavePrefix(somebodyUnknown), ContainSubstring("had deleted"), Not(ContainSubstring("chorister made it again")), Not(ContainSubstring("webhook")))

	DescribeTable("names what another Deployment in its place says, also if that one doesn't say who made it", func(manager string) {
		start(asBefore)
		d := &appsv1.Deployment{}
		get(d)
		another := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: d.Namespace, Labels: d.Labels, Annotations: d.Annotations, OwnerReferences: d.OwnerReferences}, Spec: *d.Spec.DeepCopy()}
		another.Spec.Template.Spec.Containers[0].Command = []string{"mine"}
		replace(d, another, manager)
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf(command, "metadata.uid")), HaveField("PutBack", true), HaveField("By", nobodyKnows),
			HaveField("Values", ContainElement(Equal(choristerv1alpha1.AlteredValue{Field: command, Was: notThere, Is: `["mine"]`}))))))

		By("and one that says the same as chorister's")
		get(d)
		another = &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: d.Namespace, Labels: d.Labels, Annotations: d.Annotations, OwnerReferences: d.OwnerReferences}, Spec: *d.Spec.DeepCopy()}
		replace(d, another, manager)
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf("metadata.uid")), HaveField("PutBack", true), HaveField("By", nobodyKnows))))
	},
		Entry("they take off who wrote it", "mallory"),
		Entry("they call themselves as chorister does", filepath.Base(os.Args[0])),
	)

	It("names what another Job in its place runs, for as long as it is there", func() {
		start(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Variant, spec.Port = "job", nil })
		job := &batchv1.Job{}
		get(job)
		another := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: job.Name, Namespace: job.Namespace, Labels: job.Labels, Annotations: job.Annotations, OwnerReferences: job.OwnerReferences},
			Spec: batchv1.JobSpec{Template: *job.Spec.Template.DeepCopy()}}
		another.Spec.Template.Labels = map[string]string{"app": "web"}
		another.Spec.Template.Spec.Containers[0].Command = []string{"mine"}
		replace(job, another, "mallory")
		for range 2 {
			Expect(look()).To(ConsistOf(And(HaveField("Kind", "Job"), HaveField("Fields", ContainElements(command, "metadata.uid")), HaveField("PutBack", false), HaveField("By", nobodyKnows),
				HaveField("Values", ContainElement(Equal(choristerv1alpha1.AlteredValue{Field: command, Was: notThere, Is: `["mine"]`}))))))
		}
	})

	It("says that chorister made it again also if chorister couldn't save that", func() {
		start(asBefore)
		d := &appsv1.Deployment{}
		get(d)
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		statusDown = true
		look()
		statusDown = false
		get(d)
		Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf("metadata.uid")), HaveField("PutBack", true),
			HaveField("By", And(HavePrefix("somebody who deleted it"), ContainSubstring("chorister made it again"))))))
	})

	It("says who put another one there, and not that somebody deleted it, if chorister had to make it anew and couldn't save that", func() {
		start(asBefore)
		d := &appsv1.Deployment{}
		get(d)
		another := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: d.Namespace, Labels: d.Labels, Annotations: d.Annotations, OwnerReferences: d.OwnerReferences}, Spec: *d.Spec.DeepCopy()}
		another.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "mine"}}
		another.Spec.Template.Labels = map[string]string{"app": "mine"}
		replace(d, another, "eve")
		statusDown = true
		look()
		statusDown = false
		get(d)
		Expect(d.Spec.Selector.MatchLabels).NotTo(HaveKeyWithValue("app", "mine"))
		for range 2 {
			Expect(look()).To(ConsistOf(And(HaveField("Fields", ContainElement("spec.selector.matchLabels[app]")), HaveField("PutBack", true), HaveField("By", HavePrefix(`who calls itself "eve"`)))))
		}
	})

	It("tells of a deletion also if chorister couldn't save that it made the Job again, and another run is declared", func() {
		start(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Variant, spec.Port = "job", nil })
		job := &batchv1.Job{}
		get(job)
		Expect(k8sClient.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
		statusDown = true
		look()
		statusDown = false
		declare(func(spec *choristerv1alpha1.ChoComputeSpec) { spec.Image = second })
		Expect(look()).To(ConsistOf(And(HaveField("Kind", "Job"), HaveField("Fields", ConsistOf("metadata.uid")), HaveField("By", HavePrefix("somebody who deleted it")))))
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
