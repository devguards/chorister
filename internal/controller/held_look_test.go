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
	"regexp"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// refusesDeployments is an API server where a webhook of somebody else refuses each change of a Deployment.
type refusesDeployments struct{ client.Client }

func (c refusesDeployments) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if _, is := obj.(*appsv1.Deployment); is {
		return errors.New("no Deployments today")
	}
	return c.Client.Update(ctx, obj, opts...)
}

// elsewhere is an API server where the components name another domain since they were made. The CRDs don't let anybody change that. So this is as if
// somebody had taken that rule out of them.
type elsewhere struct{ client.Client }

func (c elsewhere) moved(obj client.Object, err error) error {
	const another = "books"
	switch one := obj.(type) {
	case *choristerv1alpha1.ChoCompute:
		one.Spec.Domain = another
	case *choristerv1alpha1.ChoQueue:
		one.Spec.Domain = another
	case *choristerv1alpha1.ChoCache:
		one.Spec.Domain = another
	case *choristerv1alpha1.ChoStorage:
		one.Spec.Domain = another
	}
	return err
}

func (c elsewhere) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return c.moved(obj, c.Client.Get(ctx, key, obj, opts...))
}

func (c elsewhere) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	return c.moved(obj, c.Client.Patch(ctx, obj, patch, opts...))
}

func (c elsewhere) Status() client.SubResourceWriter { return statusElsewhere{c.Client.Status(), c} }

type statusElsewhere struct {
	client.SubResourceWriter
	in elsewhere
}

func (s statusElsewhere) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	return s.in.moved(obj, s.SubResourceWriter.Update(ctx, obj, opts...))
}

func (s statusElsewhere) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	return s.in.moved(obj, s.SubResourceWriter.Patch(ctx, obj, patch, opts...))
}

// These run in the namespace of a sandbox with a component that names another domain, a wrong size or a refused disk: the look ends early for the same
// reason as in production. promotion_content_test.go has a component of production that isn't as promoted.
var _ = Describe("What chorister made for a component of which it changes nothing now", func() {
	const ownDomain, otherImage = "pay", "other/program:1"
	size := resource.MustParse("1Gi")
	var application, namespace string
	var c client.Client
	moves := func() { c = elsewhere{k8sClient} } // From now on, each names another domain.
	named := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: namespace}
	}
	count := 0
	BeforeEach(func() {
		count++ // Each has its own, as a disk that is refused once stays so.
		application = fmt.Sprintf("held-shop-%d", count)
		namespace = homeOf(application, ownDomain)
		c = k8sClient
	})
	look := func(obj client.Object) (altered []choristerv1alpha1.AlteredObject, asWritten, ready *metav1.Condition) {
		GinkgoHelper()
		var r reconcile.Reconciler
		switch obj.(type) {
		case *choristerv1alpha1.ChoCompute:
			r = &ChoComputeReconciler{Client: c, Scheme: k8sClient.Scheme()}
		case *choristerv1alpha1.ChoQueue:
			r = &ChoQueueReconciler{Client: c, Scheme: k8sClient.Scheme()}
		case *choristerv1alpha1.ChoCache:
			r = &ChoCacheReconciler{Client: c, Scheme: k8sClient.Scheme()}
		case *choristerv1alpha1.ChoStorage:
			r = &ChoStorageReconciler{Client: c, Scheme: k8sClient.Scheme()}
		}
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		if queue, ok := obj.(*choristerv1alpha1.ChoQueue); ok && queue.Spec.Type == "streaming" && !lifecycleOf(queue).archived() {
			Expect(err).To(MatchError(ContainSubstring("not supported")))
		} else {
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically("<=", uneditedInterval), "nothing wakes chorister for an object without its owner")
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		conditions := *conditionsIn(obj)
		return *alteredIn(obj), meta.FindStatusCondition(conditions, conditionAsWritten), meta.FindStatusCondition(conditions, "Ready")
	}
	same := func(obj client.Object) {
		GinkgoHelper()
		look(obj)
		version := obj.GetResourceVersion()
		aPast()
		look(obj)
		Expect(obj.GetResourceVersion()).To(Equal(version))
	}
	later := func(obj client.Object) { // when what was found is no longer shown
		GinkgoHelper()
		(*alteredIn(obj))[0].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
		Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed())
		altered, asWritten, _ := look(obj)
		Expect(altered).To(BeEmpty())
		Expect(asWritten.Status).To(Equal(metav1.ConditionTrue))
	}
	edit := func(obj client.Object, change func()) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		change()
		Expect(k8sClient.Update(ctx, obj, client.FieldOwner("kubectl-edit"))).To(Succeed())
	}
	// holds has each look end early for another reason.
	type hold struct {
		name string
		it   func()
	}
	archive := func(obj client.Object) hold {
		return hold{"in the archive", func() {
			l := lifecycleOf(obj)
			*l.state, *l.archivedAt, *l.deletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now()}, &metav1.Time{Time: time.Now().Add(1000 * time.Hour)}
			Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed())
		}}
	}
	deletable := func(obj client.Object) hold {
		return hold{"when its time there is over", func() {
			l := lifecycleOf(obj)
			*l.state, *l.archivedAt, *l.deletableAfter = lifecycleDeletable, &metav1.Time{Time: time.Now().Add(-time.Hour)}, &metav1.Time{Time: time.Now().Add(-time.Hour)}
			Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed())
		}}
	}
	refusesDisk := hold{"its disk is refused", func() {
		app := &choristerv1alpha1.ChoApplication{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "homes", Name: application}, app)).To(Succeed())
		app.Spec.Domains[0].Sensitivity = "confidential"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
	}}
	spec := func(obj client.Object, name string, change func()) hold {
		return hold{name, func() {
			change()
			Expect(k8sClient.Update(ctx, obj)).To(Succeed())
		}}
	}
	// tries does it all for an object that runs a program: another program, a foreign owner, and none any more.
	tries := func(obj, runs client.Object, pod *corev1.PodSpec, holds ...hold) {
		GinkgoHelper()
		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
		altered, asWritten, _ := look(obj)
		Expect(altered).To(BeEmpty())
		Expect(asWritten.Status).To(Equal(metav1.ConditionTrue))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(runs), runs)).To(Succeed())
		image, isRunning := pod.Containers[0].Image, kindNameOf(runs)
		for _, one := range holds {
			By(isRunning + ", " + one.name)
			one.it()
			altered, asWritten, ready := look(obj)
			Expect(altered).To(BeEmpty())
			Expect(asWritten).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", heldMessage)))
			Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			same(obj)

			edit(runs, func() { pod.Containers[0].Image = otherImage })
			altered, asWritten, _ = look(obj)
			Expect(altered).To(ConsistOf(And(HaveField("Kind", isRunning), HaveField("By", And(HavePrefix(`who calls itself "kubectl-edit"`), HaveSuffix(notAllNamed))), HaveField("PutBack", false),
				HaveField("Fields", ConsistOf(HaveSuffix("].image"))), HaveField("Values", ConsistOf(HaveField("Is", `"`+otherImage+`"`))))))
			Expect(asWritten).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", HavePrefix(heldAlteredMessage))))
			same(obj)
			edit(runs, func() { pod.Containers[0].Image = image })
			altered, _, _ = look(obj)
			Expect(altered).To(ConsistOf(HaveField("PutBack", true)), "it is right again, and stays for a while")
			same(obj)
			later(obj)

			if l := lifecycleOf(obj); l == nil || !l.archived() {
				edit(runs, func() { runs.SetOwnerReferences([]metav1.OwnerReference{foreignOwner}) })
				altered, _, _ = look(obj)
				Expect(altered).To(ConsistOf(And(HaveField("Kind", isRunning), HaveField("Fields", ConsistOf(ownersPath)), HaveField("PutBack", true))))
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(runs), runs)).To(Succeed())
				Expect(runs.GetOwnerReferences()).To(ConsistOf(HaveField("UID", obj.GetUID())))
				same(obj)
				later(obj)
			}
		}
		By(isRunning + " that somebody deletes")
		Expect(k8sClient.Delete(ctx, runs)).To(Succeed())
		altered, asWritten, _ = look(obj)
		Expect(altered).To(ConsistOf(And(HaveField("Kind", isRunning), HaveField("Fields", ConsistOf(uidPath)), HaveField("By", HavePrefix("somebody who deleted it")), HaveField("PutBack", false))))
		Expect(asWritten.Status).To(Equal(metav1.ConditionFalse))
		same(obj)
		Expect(client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(runs), runs))).To(Succeed())
	}

	It("is compared with what chorister wrote last, for a compute", func() {
		deploy := &appsv1.Deployment{ObjectMeta: named("web")}
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: named("web"), Spec: choristerv1alpha1.ChoComputeSpec{Application: application, Domain: ownDomain, Image: "good:1"}}
		tries(compute, deploy, &deploy.Spec.Template.Spec,
			spec(compute, "it names a Secret that it may not have", func() {
				compute.Spec.Env = []corev1.EnvVar{{Name: "KEY", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "held-taken"}, Key: "key"}}}}
				taken := &corev1.Secret{ObjectMeta: named("held-taken")}
				taken.Labels = map[string]string{labelApplication: application, labelDomain: "another"}
				Expect(k8sClient.Create(ctx, taken)).To(Succeed())
			}),
			spec(compute, "it names another domain", func() {
				moves()
				compute.Spec.Env = nil
			}))
	})

	It("is compared with what chorister wrote last, for a queue", func() {
		set := &appsv1.StatefulSet{ObjectMeta: named("jobs")}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("jobs"), Spec: choristerv1alpha1.ChoQueueSpec{Application: application, Domain: ownDomain, Type: "nats"}}
		tries(queue, set, &set.Spec.Template.Spec, refusesDisk,
			hold{"it names another domain", moves},
			spec(queue, "it became streaming", func() { c, queue.Spec.Type = k8sClient, "streaming" }), archive(queue), deletable(queue))
	})

	It("is compared with what chorister wrote last, for a cache", func() {
		set := &appsv1.StatefulSet{ObjectMeta: named("hot")}
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: named("hot"), Spec: choristerv1alpha1.ChoCacheSpec{Application: application, Domain: ownDomain,
			Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true, Size: "1Gi"}}}
		tries(cache, set, &set.Spec.Template.Spec, refusesDisk,
			hold{"it names another domain", moves}, archive(cache), deletable(cache))
	})

	It("is compared also while the component is being deleted and something keeps it", func() {
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("leaving"), Spec: choristerv1alpha1.ChoQueueSpec{Application: application, Domain: ownDomain, Type: "nats"}}
		queue.Finalizers = []string{"example.com/keeps"}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		look(queue)
		Expect(k8sClient.Delete(ctx, queue)).To(Succeed())
		altered, asWritten, _ := look(queue)
		Expect(altered).To(BeEmpty())
		Expect(asWritten).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", And(HavePrefix("Of what chorister made for this, these are gone: "), HaveSuffix("because it is being deleted")))))
		set := &appsv1.StatefulSet{ObjectMeta: named("leaving")}
		edit(set, func() { set.Spec.Template.Spec.Containers[0].Image = otherImage })
		altered, asWritten, _ = look(queue)
		Expect(altered).To(ConsistOf(And(HaveField("Kind", kindStatefulSet), HaveField("Fields", ConsistOf(HaveSuffix("].image"))))))
		Expect(asWritten.Status).To(Equal(metav1.ConditionFalse))
		same(queue)

		By("Kubernetes deletes what belongs to it, and that accuses nobody")
		Expect(k8sClient.Delete(ctx, set)).To(Succeed())
		altered, _, _ = look(queue)
		Expect(altered).To(BeEmpty())
		edit(queue, func() { queue.Finalizers = nil })
	})

	It("is compared also behind the first thing that fails, and what couldn't be put right isn't called right later", func() {
		port := int32(80)
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: named("shy"), Spec: choristerv1alpha1.ChoComputeSpec{Application: application, Domain: ownDomain, Image: "good:1", Port: &port}}
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, compute))).To(Succeed()) })
		look(compute)
		deploy, service := &appsv1.Deployment{ObjectMeta: named("shy")}, &corev1.Service{ObjectMeta: named("shy")}
		edit(deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		edit(service, func() { service.Spec.Selector = map[string]string{"app": "another"} })
		both := ConsistOf(And(HaveField("Kind", kindDeployment), HaveField("Fields", ContainElement(HaveSuffix("].image")))),
			And(HaveField("Kind", "Service"), HaveField("Fields", ContainElement(ContainSubstring("spec.selector")))))
		for range 2 {
			_, err := (&ChoComputeReconciler{Client: refusesDeployments{k8sClient}, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(compute)})
			Expect(err).To(MatchError(ContainSubstring("no Deployments today")))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(compute), compute)).To(Succeed())
			Expect(compute.Status.Altered).To(both)
			Expect(meta.FindStatusCondition(compute.Status.Conditions, conditionAsWritten)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", HavePrefix(failedAlteredMessage))))
		}
		moves()
		altered, _, _ := look(compute)
		Expect(altered).To(And(both, HaveEach(HaveField("PutBack", false))))
		same(compute)
	})

	It("says that it doesn't know when chorister has no record of it", func() {
		storage := &choristerv1alpha1.ChoStorage{ObjectMeta: named("files"),
			Spec: choristerv1alpha1.ChoStorageSpec{Application: application, Domain: ownDomain, Variant: "block", Size: &size, StorageClass: "plain"}}
		Expect(k8sClient.Create(ctx, storage)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, storage))).To(Succeed()) })
		_, _, ready := look(storage)
		Expect(ready.Reason).To(Equal("Reconciled"), ready.Message)
		moves()
		_, asWritten, _ := look(storage)
		Expect(asWritten).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", heldMessage)))
		storage.Status.Written = nil
		Expect(k8sClient.Status().Update(ctx, storage)).To(Succeed())
		altered, asWritten, _ := look(storage)
		Expect(altered).To(BeEmpty())
		Expect(asWritten).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", reasonNotCompared)))
		same(storage)
	})

	It("is freed from a foreign owner on a volume that a queue or a cache left behind", func() {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: named("cold"), Spec: choristerv1alpha1.ChoCacheSpec{Application: application, Domain: ownDomain}}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("news"), Spec: choristerv1alpha1.ChoQueueSpec{Application: application, Domain: ownDomain, Type: "streaming"}}
		for _, obj := range []client.Object{cache, queue} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
			claim := &corev1.PersistentVolumeClaim{ObjectMeta: named("data-" + obj.GetName() + "-0"), Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}, Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: size}}}}
			Expect(k8sClient.Create(ctx, claim)).To(Succeed())
			look(obj)
			edit(claim, func() { claim.OwnerReferences = []metav1.OwnerReference{foreignOwner} })
			altered, _, _ := look(obj)
			Expect(altered).To(ConsistOf(And(HaveField("Kind", kindClaim), HaveField("PutBack", true), HaveField("By", ContainSubstring("kubectl-edit")))), "%T", obj)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			Expect(claim.OwnerReferences).To(BeEmpty())
			same(obj)
		}
	})

	// as writes under a name of its own, and finds returns what the component then says about an object of this kind, with what the log goes by.
	as := func(who string, obj client.Object, change func()) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		change()
		Expect(k8sClient.Update(ctx, obj, client.FieldOwner(who))).To(Succeed())
	}
	finds := func(obj client.Object, kind string) (one choristerv1alpha1.AlteredObject, state string) {
		GinkgoHelper()
		altered, _, _ := look(obj)
		at := slices.IndexFunc(altered, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == kind })
		Expect(at).To(BeNumerically(">=", 0), "nothing about a %s: %v", kind, altered)
		return altered[at], ruleState(alteredOf("", obj, altered[at]))
	}
	heldCompute := func(name string, change func(*choristerv1alpha1.ChoComputeSpec)) (*choristerv1alpha1.ChoCompute, *appsv1.Deployment) {
		GinkgoHelper()
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: named(name), Spec: choristerv1alpha1.ChoComputeSpec{Application: application, Domain: ownDomain, Image: "good:1"}}
		if change != nil {
			change(&compute.Spec)
		}
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, compute))).To(Succeed()) })
		c = k8sClient
		look(compute)
		moves()
		altered, _, _ := look(compute)
		Expect(altered).To(BeEmpty())
		return compute, &appsv1.Deployment{ObjectMeta: named(name)}
	}
	unconfined := func(deploy *appsv1.Deployment) func() {
		return func() {
			deploy.Spec.Template.Spec.SecurityContext, deploy.Spec.Template.Spec.Containers[0].SecurityContext = nil, nil
		}
	}

	It("names nobody for what is taken away, though somebody started new pods or an autoscaler wrote before", func() {
		restarted, deploy := heldCompute("restarted", nil)
		as("innocent", deploy, func() {
			deploy.Spec.Template.Annotations = map[string]string{restartedAnnotation: "2026-12-27T10:00:00Z"}
		})
		altered, _, _ := look(restarted)
		Expect(altered).To(BeEmpty())
		as("culprit", deploy, unconfined(deploy))
		one, _ := finds(restarted, kindDeployment)
		Expect(one).To(And(HaveField("Fields", ConsistOf(generationPath)), HaveField("From", BeNil()),
			HaveField("By", And(HavePrefix(somebodyUnknown), HaveSuffix(notAllNamed), Not(ContainSubstring("innocent"))))))
		same(restarted)

		scaled, deploy := heldCompute("scaled", func(s *choristerv1alpha1.ChoComputeSpec) {
			s.Autoscaling = &choristerv1alpha1.AutoscalingSpec{MinReplicas: 1, MaxReplicas: 5}
		})
		scale := func(to int32) {
			GinkgoHelper()
			Expect(k8sClient.SubResource("scale").Update(ctx, deploy, client.WithSubResourceBody(&autoscalingv1.Scale{ObjectMeta: metav1.ObjectMeta{Name: deploy.Name, Namespace: deploy.Namespace},
				Spec: autoscalingv1.ScaleSpec{Replicas: to}}), client.FieldOwner("innocent"))).To(Succeed())
		}
		scale(4)
		altered, _, _ = look(scaled)
		Expect(altered).To(BeEmpty())
		as("culprit", deploy, unconfined(deploy))
		_, state := finds(scaled, kindDeployment)
		scale(5)
		one, now := finds(scaled, kindDeployment)
		Expect(one).To(And(HaveField("Fields", ConsistOf(generationPath)), HaveField("By", HavePrefix(somebodyUnknown))))
		Expect(now).To(Equal(state), "the autoscaler changed nothing that counts")
	})

	It("names nobody who only started new pods while something else is declared at the same time, and chorister puts it right or deletes it", func() {
		restart := func(deploy *appsv1.Deployment) {
			GinkgoHelper()
			as("innocent", deploy, func() {
				deploy.Spec.Template.Annotations = map[string]string{restartedAnnotation: "2026-12-27T10:00:00Z"}
			})
		}
		declares := func(name, value string) (*choristerv1alpha1.ChoCompute, *appsv1.Deployment) {
			GinkgoHelper()
			compute := &choristerv1alpha1.ChoCompute{ObjectMeta: named(name), Spec: choristerv1alpha1.ChoComputeSpec{Application: application, Domain: ownDomain, Image: "good:1",
				Env: []corev1.EnvVar{{Name: "MODE", Value: value}}}}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, compute))).To(Succeed()) })
			altered, _, _ := look(compute)
			Expect(altered).To(BeEmpty())
			return compute, &appsv1.Deployment{ObjectMeta: named(name)}
		}
		isMode := func(e corev1.EnvVar) bool { return e.Name == "MODE" }

		By("somebody takes a variable away that the spec doesn't have any more either")
		compute, deploy := declares("dropped", "fast")
		as("culprit", deploy, func() {
			pod := &deploy.Spec.Template.Spec.Containers[0]
			pod.Env = slices.DeleteFunc(pod.Env, isMode)
		})
		restart(deploy)
		compute.Spec.Env = nil
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		one, _ := finds(compute, kindDeployment)
		Expect(one).To(And(HaveField("Fields", ConsistOf(generationPath)), HaveField("From", BeNil()), HaveField("By", And(HavePrefix(somebodyUnknown), Not(ContainSubstring("innocent"))))))

		By("somebody writes what the spec says a moment later")
		compute, deploy = declares("same", "fast")
		as("anna", deploy, func() {
			env := deploy.Spec.Template.Spec.Containers[0].Env
			env[slices.IndexFunc(env, isMode)].Value = "slow"
		})
		aPast()
		restart(deploy)
		compute.Spec.Env[0].Value = "slow"
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		one, _ = finds(compute, kindDeployment)
		Expect(one).To(And(HaveField("Fields", ConsistOf(ContainSubstring("env"))), HaveField("By", And(HavePrefix(`who calls itself "anna"`), Not(ContainSubstring("innocent"))))))

		By("chorister deletes it, because the spec asks for another kind")
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: named("hot"), Spec: choristerv1alpha1.ChoCacheSpec{Application: application, Domain: ownDomain, Size: "small"}}
		Expect(k8sClient.Create(ctx, cache)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cache))).To(Succeed()) })
		look(cache)
		deploy = &appsv1.Deployment{ObjectMeta: named("hot")}
		as("culprit", deploy, unconfined(deploy))
		restart(deploy)
		cache.Spec.Persistence = &choristerv1alpha1.CachePersistenceSpec{Enabled: true, Size: "1Gi"}
		Expect(k8sClient.Update(ctx, cache)).To(Succeed())
		one, _ = finds(cache, kindDeployment)
		Expect(one).To(And(HaveField("Fields", ConsistOf(generationPath)), HaveField("By", And(HavePrefix(somebodyUnknown), Not(ContainSubstring("innocent"))))))
	})

	It("says it again when somebody changes the same object once more, also by taking something away", func() {
		compute, deploy := heldCompute("pair", func(s *choristerv1alpha1.ChoComputeSpec) { s.Env = []corev1.EnvVar{{Name: "MODE", Value: "fast"}} })
		mode := func(value string) func() {
			return func() {
				env := deploy.Spec.Template.Spec.Containers[0].Env
				env[slices.IndexFunc(env, func(e corev1.EnvVar) bool { return e.Name == "MODE" })].Value = value
			}
		}
		as("anna", deploy, mode("one"))
		first, state := finds(compute, kindDeployment)
		Expect(first.By).To(And(ContainSubstring(`"anna"`), Not(ContainSubstring(somebodyUnknown))))
		same(compute)

		By("somebody else gives the variable another value, which isn't shown")
		aPast()
		as("bert", deploy, mode("two"))
		second, next := finds(compute, kindDeployment)
		Expect(second.By).To(And(ContainSubstring(`"bert"`), Not(ContainSubstring(`"anna"`)), Not(ContainSubstring(changedAgain))))
		Expect(next).NotTo(Equal(state))
		same(compute)

		By("somebody takes something away, which the API server notes for nobody")
		aPast()
		as("carl", deploy, unconfined(deploy))
		third, last := finds(compute, kindDeployment)
		Expect(third.Fields).To(ConsistOf(append(slices.Clone(second.Fields), generationPath)))
		Expect(third.Values).To(ContainElement(And(HaveField("Field", generationPath), HaveField("Was", `"3"`), HaveField("Is", `"4"`))))
		Expect(third.By).To(And(ContainSubstring(`"bert"`), ContainSubstring(somebodyUnknown+" ("+generationPath+")"), ContainSubstring(changedAgain)))
		Expect(last).NotTo(Equal(next))
		same(compute)

		By("and once more, also what is noted for somebody")
		aPast()
		as("carl", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Env = nil })
		fourth, end := finds(compute, kindDeployment)
		Expect(fourth.By).To(And(HavePrefix(somebodyUnknown), ContainSubstring(changedAgain)))
		Expect(fourth.Values).To(ContainElement(And(HaveField("Field", generationPath), HaveField("Was", `"3"`), HaveField("Is", `"5"`))), "neither is right again as far as anybody knows")
		Expect(end).NotTo(Equal(last))

		By("new pods and a note change nothing that counts")
		as("dora", deploy, func() {
			deploy.Annotations["example.com/note"] = "x"
			deploy.Spec.Template.Annotations = map[string]string{restartedAnnotation: "2026-12-27T10:00:00Z"}
		})
		fifth, still := finds(compute, kindDeployment)
		Expect(fifth).To(Equal(fourth))
		Expect(still).To(Equal(end))
	})

	It("keeps every change that nobody is noted for when somebody with a name comes after them", func() {
		compute, deploy := heldCompute("twice", func(s *choristerv1alpha1.ChoComputeSpec) {
			s.Env = []corev1.EnvVar{{Name: "MODE", Value: "fast"}, {Name: "KIND", Value: "x"}}
		})
		step := func(who string, change func(c *corev1.Container)) choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			aPast()
			as(who, deploy, func() { change(&deploy.Spec.Template.Spec.Containers[0]) })
			one, _ := finds(compute, kindDeployment)
			same(compute)
			return one
		}
		first := step("x", func(c *corev1.Container) { c.Env = c.Env[1:] })
		second := step("y", func(c *corev1.Container) { c.Env = nil })
		Expect(second.By).NotTo(ContainSubstring(rightPerhaps))
		third := step("anna", func(c *corev1.Container) { c.Image = otherImage })
		Expect(third.Values).To(ContainElement(And(HaveField("Field", generationPath), HaveField("Was", first.Values[0].Was), HaveField("Is", second.Values[0].Is))))
		Expect(third.By).To(And(ContainSubstring(`"anna"`), HaveSuffix(changedAgain+rightPerhaps)))

		By("somebody puts what was taken away back, and the hashes don't show that")
		fourth := step("bert", func(c *corev1.Container) {
			c.Env = []corev1.EnvVar{{Name: "MODE", Value: "fast"}, {Name: "KIND", Value: "x"}}
		})
		Expect(fourth.By).To(And(ContainSubstring(`"anna"`), HaveSuffix(changedAgain+rightPerhaps)))
	})

	It("goes on to say that something was taken away when somebody with a name changes something else", func() {
		compute, deploy := heldCompute("away", nil)
		as("bert", deploy, unconfined(deploy))
		first, _ := finds(compute, kindDeployment)
		Expect(first.Fields).To(ConsistOf(generationPath))
		taken := And(HaveField("Field", generationPath), HaveField("Was", first.Values[0].Was), HaveField("Is", first.Values[0].Is))
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		second, _ := finds(compute, kindDeployment)
		Expect(second.Fields).To(ContainElements(generationPath, ContainSubstring("image")))
		Expect(second.Values).To(ContainElement(taken))
		Expect(second.By).To(And(MatchRegexp(`"anna", at \S+ \([^)]*image\)`), ContainSubstring(somebodyUnknown+" ("+generationPath+")"), Not(ContainSubstring(changedAgain))))
		same(compute)
		as("carl", deploy, func() { deploy.Labels["example.com/of"] = "carl" })
		as("carl", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage + "-2" })
		third, _ := finds(compute, kindDeployment)
		Expect(third.By).To(And(ContainSubstring(`"carl"`), Not(ContainSubstring(changedAgain))))
		Expect(third.Values).To(ContainElement(taken))
		same(compute)
	})

	It("says it again when somebody changes what was made in the place of chorister's", func() {
		compute, deploy := heldCompute("twice", nil)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(deploy), deploy)).To(Succeed())
		again := &appsv1.Deployment{ObjectMeta: named("twice"), Spec: *deploy.Spec.DeepCopy()}
		again.Labels, again.Annotations = deploy.Labels, deploy.Annotations
		Expect(k8sClient.Delete(ctx, deploy)).To(Succeed())
		Expect(k8sClient.Create(ctx, again, client.FieldOwner("anna"))).To(Succeed())
		first, state := finds(compute, kindDeployment)
		Expect(first.By).To(ContainSubstring(`"anna"`))
		same(compute)

		as("bert", again, func() { again.Spec.Template.Spec.Containers[0].Image = otherImage })
		second, next := finds(compute, kindDeployment)
		Expect(second.By).To(And(MatchRegexp(`"bert", at \S+ \([^)]*image\)`), ContainSubstring(`"anna"`)))
		Expect(second.Values).To(ContainElement(HaveField("Is", `"`+otherImage+`"`)))
		Expect(next).NotTo(Equal(state))
		same(compute)

		By("nobody is named for what is taken away, and least of all who made it")
		as("bert", again, unconfined(again))
		third, last := finds(compute, kindDeployment)
		Expect(third.By).To(ContainSubstring(somebodyUnknown + " (" + generationPath + ")"))
		Expect(last).NotTo(Equal(next))
		same(compute)
		as("bert", again, func() { again.Labels = nil })
		fourth, end := finds(compute, kindDeployment)
		Expect(fourth.Fields).To(ContainElement(HavePrefix("metadata.labels[")))
		Expect(fourth.By).To(MatchRegexp(regexp.QuoteMeta(somebodyUnknown) + ` \([^)]*metadata\.labels`))
		Expect(end).NotTo(Equal(last))
		same(compute)
	})

	It("says it again for what has no generation too, and not for each note on it", func() {
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("jobs"), Spec: choristerv1alpha1.ChoQueueSpec{Application: application, Domain: ownDomain, Type: "nats"}}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, queue))).To(Succeed()) })
		look(queue)
		moves()
		look(queue)
		secret := &corev1.Secret{ObjectMeta: named("pay--queue--jobs-credentials")}
		as("anna", secret, func() { secret.Data["host"] = []byte("another") })
		one, state := finds(queue, kindSecret)
		Expect(one.Values).To(ConsistOf(And(HaveField("Field", "data[host]"), HaveField("Was", ""), HaveField("Is", ContainSubstring(`"anna"`)))), "chorister doesn't know what it was, and it was there")
		same(queue)
		as("bert", secret, func() { delete(secret.Data, "port") })
		one, next := finds(queue, kindSecret)
		Expect(one.By).To(And(ContainSubstring(`"anna"`), ContainSubstring(somebodyUnknown+" ("+versionPath+")")))
		Expect(one.Values).To(ContainElement(And(HaveField("Field", versionPath), HaveField("Is", MatchRegexp(`^"\d+"$`)))))
		Expect(next).NotTo(Equal(state))
		same(queue)
		as("carl", secret, func() { metav1.SetMetaDataAnnotation(&secret.ObjectMeta, "example.com/note", "x") })
		_, still := finds(queue, kindSecret)
		Expect(still).To(Equal(next))

		service := &corev1.Service{ObjectMeta: named("jobs")}
		as("bert", service, func() { service.Spec.Ports, service.Spec.Selector = service.Spec.Ports[:1], nil })
		one, state = finds(queue, "Service")
		Expect(one).To(And(HaveField("Fields", ConsistOf(versionPath)), HaveField("By", HavePrefix(somebodyUnknown))))
		for i := range 2 {
			as("balancer", service, func() { metav1.SetMetaDataAnnotation(&service.ObjectMeta, "example.com/note", fmt.Sprint(i)) })
			_, still := finds(queue, "Service")
			Expect(still).To(Equal(state))
		}
	})

	It("says it again also when chorister put something else right in between", func() {
		compute, deploy := heldCompute("owned", nil)
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		finds(compute, kindDeployment)
		aPast()
		as("bert", deploy, func() {
			deploy.OwnerReferences = append(deploy.OwnerReferences, foreignOwner)
			unconfined(deploy)()
		})
		one, _ := finds(compute, kindDeployment)
		Expect(one.By).To(And(ContainSubstring(`"anna"`), ContainSubstring(somebodyUnknown+" ("+generationPath+")"), ContainSubstring(changedAgain)))
		same(compute)

		c = k8sClient
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: named("hot"), Spec: choristerv1alpha1.ChoCacheSpec{Application: application, Domain: ownDomain,
			Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true, Size: "1Gi"}}}
		Expect(k8sClient.Create(ctx, cache)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cache))).To(Succeed()) })
		look(cache)
		archive(cache).it()
		look(cache)
		set := &appsv1.StatefulSet{ObjectMeta: named("hot")}
		as("anna", set, func() { set.Spec.Template.Spec.Containers[0].Image = otherImage })
		finds(cache, kindStatefulSet)
		aPast()
		deletes := func() {
			set.Spec.PersistentVolumeClaimRetentionPolicy = &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
				WhenDeleted: appsv1.RetainPersistentVolumeClaimRetentionPolicyType, WhenScaled: appsv1.DeletePersistentVolumeClaimRetentionPolicyType}
		}
		as("dora", set, deletes)
		one, state := finds(cache, kindStatefulSet)
		Expect(one.By).To(And(ContainSubstring(`"anna"`), ContainSubstring(`"dora"`), Not(ContainSubstring(changedAgain))), "chorister has put that right itself, and nothing else changed")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(set), set)).To(Succeed())
		Expect(set.Spec.PersistentVolumeClaimRetentionPolicy.WhenScaled).To(Equal(appsv1.RetainPersistentVolumeClaimRetentionPolicyType))
		same(cache)
		as("dora", set, func() {
			deletes()
			set.Spec.Template.Spec.SecurityContext, set.Spec.Template.Spec.Containers[0].SecurityContext = nil, nil
		})
		one, next := finds(cache, kindStatefulSet)
		Expect(one.By).To(ContainSubstring(changedAgain))
		Expect(next).NotTo(Equal(state))
	})

	It("accuses nobody after an update of chorister, which didn't keep before what a finding is about", func() {
		compute, deploy := heldCompute("before", nil)
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		was, state := finds(compute, kindDeployment)
		Expect(was.Content).NotTo(BeEmpty())
		compute.Status.Altered[0].Content, compute.Status.Altered[0].Version = "", ""
		Expect(k8sClient.Status().Update(ctx, compute)).To(Succeed())
		aPast()
		now, still := finds(compute, kindDeployment)
		Expect(now).To(Equal(was))
		Expect(still).To(Equal(state))
	})

	anotherKey := func() {
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		aPast()
	}
	withSecret := func(spec *choristerv1alpha1.ChoComputeSpec) {
		spec.Env = []corev1.EnvVar{{Name: "PASSWORD", Value: "made-up"}}
	}
	DescribeTable("finds what somebody changes after chorister looked with another key", func(name string, change func(*choristerv1alpha1.ChoComputeSpec), before func(*appsv1.Deployment)) {
		compute, deploy := heldCompute(name, change)
		if before != nil { // It is right again, as chorister saw with the key from before.
			as("somebody", deploy, func() { before(deploy) })
			finds(compute, kindDeployment)
			as("somebody", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = "good:1" })
			one, _ := finds(compute, kindDeployment)
			Expect(one.PutBack).To(BeTrue())
			later(compute)
		}
		anotherKey()
		altered, asWritten, _ := look(compute)
		Expect(altered).To(BeEmpty())
		Expect(asWritten).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", reasonAsLeft)))
		same(compute)
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		one, _ := finds(compute, kindDeployment)
		Expect(one).To(And(HaveField("PutBack", false), HaveField("By", ContainSubstring("anna")), HaveField("Fields", ContainElement(ContainSubstring("image")))))
		same(compute)
	},
		Entry("with a password in it", "rekeyed-secret", withSecret, nil),
		Entry("without one", "rekeyed-plain", nil, nil),
		Entry("that was changed and changed back before", "rekeyed-back", withSecret, func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].Image = otherImage }),
	)

	It("says that nobody knows whether it is right if somebody changed it before chorister looked with another key", func() {
		compute, deploy := heldCompute("rekeyed-meanwhile", withSecret)
		anotherKey()
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		altered, asWritten, _ := look(compute)
		Expect(altered).To(BeEmpty(), "Kubernetes can have done it too")
		unknown := ContainSubstring("Nobody knows whether these still say what they should: Deployment " + deploy.Name + ". ")
		Expect(asWritten).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", reasonNotCompared), HaveField("Message", And(unknown, Not(ContainSubstring("anna"))))))
		same(compute)
		Expect(meta.FindStatusCondition(compute.Status.Conditions, conditionAsWritten)).To(Equal(asWritten))
		began, _ := notComparedSince(compute)
		Expect(began).NotTo(BeNil())

		By("and changes it again")
		as("ben", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = "third:1" })
		one, _ := finds(compute, kindDeployment)
		Expect(one).To(HaveField("By", ContainSubstring("ben")))
		same(compute)
		Expect(meta.FindStatusCondition(compute.Status.Conditions, conditionAsWritten)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", unknown)))
		still, _ := notComparedSince(compute)
		Expect(still.Time).To(BeTemporally("==", began.Time), "it is still so, though something else is wrong as well")

		By("until chorister goes on")
		c = k8sClient
		look(compute)
		for i := range compute.Status.Altered {
			compute.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
		}
		Expect(k8sClient.Status().Update(ctx, compute)).To(Succeed())
		look(compute)
		look(compute)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(deploy), deploy)).To(Succeed())
		Expect(deploy.Spec.Template.Spec.Containers[0].Image).To(Equal("good:1"))
		now, _ := notComparedSince(compute)
		Expect(now).To(BeNil())
		moves()
		_, asWritten, _ = look(compute)
		Expect(asWritten.Message).NotTo(unknown)
	})

	It("finds that somebody changes again what was found before chorister had another key", func() {
		compute, deploy := heldCompute("rekeyed-found", withSecret)
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		first, _ := finds(compute, kindDeployment)
		anotherKey()
		one, state := finds(compute, kindDeployment)
		Expect(one).To(And(HaveField("By", first.By), HaveField("Since", first.Since), HaveField("Content", Not(Equal(first.Content)))))
		same(compute)
		as("ben", deploy, unconfined(deploy))
		_, now := finds(compute, kindDeployment)
		Expect(now).NotTo(Equal(state))
		same(compute)

		By("and once more, before chorister looks with yet another key")
		vouch.Use([]byte("and one more for this, 32 bytes long"))
		aPast()
		as("ben", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = "third:1" })
		one, last := finds(compute, kindDeployment)
		Expect(last).NotTo(Equal(now))
		Expect(one).To(And(HaveField("PutBack", false), HaveField("By", ContainSubstring(perhapsAgain))))
		same(compute)
	})

	It("says that it can't tell whether what was found is right again since chorister has another key", func() {
		compute, deploy := heldCompute("rekeyed-right", withSecret)
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		first, _ := finds(compute, kindDeployment)
		Expect(first.By).NotTo(ContainSubstring(perhapsRight))
		anotherKey()
		finds(compute, kindDeployment)

		By("carl putting right what anna did")
		as("carl", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = "good:1" })
		one, _ := finds(compute, kindDeployment)
		Expect(one).To(And(HaveField("PutBack", false), HaveField("By", And(ContainSubstring(`"carl"`), HaveSuffix(perhapsRight)))))
		same(compute)

		By("somebody changing it after that")
		as("dora", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		one, _ = finds(compute, kindDeployment)
		Expect(one.By).To(And(ContainSubstring(`"dora"`), HaveSuffix(perhapsRight)))
		same(compute)
	})

	It("says so too if that was before chorister first looked with the other key", func() {
		compute, deploy := heldCompute("rekeyed-right-2", withSecret)
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		finds(compute, kindDeployment)
		anotherKey()
		as("carl", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = "good:1" })
		one, _ := finds(compute, kindDeployment)
		Expect(one).To(And(HaveField("PutBack", false), HaveField("By", And(ContainSubstring(perhapsAgain), HaveSuffix(perhapsRight)))))
		same(compute)
	})

	It("says so too if somebody made the change before chorister first looked with the other key, and nobody can be named for it", func() {
		compute, deploy := heldCompute("rekeyed-right-3", withSecret)
		anotherKey()
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		altered, says, _ := look(compute)
		Expect(altered).To(BeEmpty())
		Expect(says.Reason).To(Equal(reasonNotCompared))
		aPast()
		as("carl", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = "good:1" })
		one, _ := finds(compute, kindDeployment)
		Expect(one).To(And(HaveField("PutBack", false), HaveField("By", And(ContainSubstring(`"carl"`), HaveSuffix(perhapsRight)))))
		same(compute)
	})

	It("doesn't count as right again because chorister has another key", func() {
		compute, deploy := heldCompute("rekeyed", func(spec *choristerv1alpha1.ChoComputeSpec) {
			spec.Env = []corev1.EnvVar{{Name: "PASSWORD", Value: "made-up"}}
		})
		as("anna", deploy, func() { deploy.Spec.Template.Spec.Containers[0].Image = otherImage })
		finds(compute, kindDeployment)
		vouch.Use([]byte("made up for this test, 32 bytes long"))
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		aPast()
		altered, asWritten, _ := look(compute)
		Expect(altered).To(ConsistOf(And(HaveField("PutBack", false), HaveField("By", ContainSubstring("anna")))))
		Expect(asWritten.Status).To(Equal(metav1.ConditionFalse))
	})

	It("is compared for a database too, and an earlier version of chorister accuses nobody", func() {
		// StackGres is a fake client here: it takes objects of its kinds and changes nothing in them.
		_, db := databaseAtWork()
		writes := 0
		r := &ChoDatabaseReconciler{Client: withStackGres(&writes, db, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: db.Namespace, Annotations: map[string]string{ownership.Annotation: "ChoSandbox/a/b"}}}), Scheme: scheme.Scheme}
		profile := func() error {
			own := ofStackGres(db, sgInstanceProfileGVK, map[string]any{"cpu": "1", "memory": "1Gi"})
			own.SetName(sgClusterName(db))
			return r.ensureMade(ctx, db, own, nil)
		}
		db.Status.StackGres, db.Status.Altered = nil, nil
		Expect(profile()).To(Succeed())
		Expect(profile()).To(Succeed())
		asWritten := func() *metav1.Condition {
			GinkgoHelper()
			_, err := r.holds(ctx, db, time.Hour)
			Expect(err).NotTo(HaveOccurred())
			return meta.FindStatusCondition(db.Status.Conditions, conditionAsWritten)
		}
		Expect(asWritten()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", heldMessage+ofLogins)))
		Expect(db.Status.Altered).To(BeEmpty())

		there := ofStackGres(db, sgInstanceProfileGVK, nil)
		there.SetName(sgClusterName(db))
		Expect(r.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
		was := there.DeepCopy()
		there.Object["spec"].(map[string]any)["memory"] = "9Gi"
		Expect(r.Update(ctx, there)).To(Succeed())
		Expect(asWritten()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("spec.memory"))))
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGInstanceProfile"), HaveField("Fields", ConsistOf("spec.memory")), HaveField("PutBack", false))))
		since := db.Status.Altered[0]
		aPast()
		asWritten()
		Expect(db.Status.Altered).To(ConsistOf(since))

		there.Object["spec"] = was.Object["spec"]
		Expect(r.Update(ctx, there)).To(Succeed())
		Expect(asWritten().Status).To(Equal(metav1.ConditionFalse), "it stays for a minute")
		Expect(db.Status.Altered).To(ConsistOf(HaveField("PutBack", true)))

		By("after chorister itself wrote a setting there")
		db.Status.Altered = nil
		mine := there.DeepCopy()
		unstructured.RemoveNestedField(mine.Object, "status")
		mine.Object["spec"] = map[string]any{"requests": map[string]any{"cpu": "1"}}
		Expect(r.writeSettings(ctx, db, mine, nil)).To(Succeed())
		Expect(asWritten()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", heldMessage+ofLogins)))
		Expect(r.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
		Expect(there.Object["spec"]).To(And(HaveKey("requests"), HaveKey("memory")))

		By("and somebody changes a script again, of which only a part is shown and nobody is noted")
		script := ofStackGres(db, sgScriptGVK, map[string]any{"scripts": []any{map[string]any{"id": int64(0), "name": "login"}, map[string]any{"id": int64(1), "name": "more"}}})
		script.SetName(sgClusterName(db))
		writesScript := func(names ...string) {
			GinkgoHelper()
			Expect(r.Get(ctx, client.ObjectKeyFromObject(script), script)).To(Succeed())
			all := make([]any, 0, len(names))
			for i, name := range names {
				all = append(all, map[string]any{"id": int64(i), "name": name, "scriptFrom": map[string]any{"secretKeyRef": map[string]any{"name": name, "key": "sql"}}})
			}
			script.Object["spec"] = map[string]any{"scripts": all}
			Expect(r.Update(ctx, script)).To(Succeed())
		}
		for range 2 {
			Expect(r.ensureMade(ctx, db, script.DeepCopy(), nil)).To(Succeed())
		}
		Expect(asWritten().Status).To(Equal(metav1.ConditionTrue))
		writesScript("login")
		Expect(asWritten().Status).To(Equal(metav1.ConditionFalse))
		scriptFinding := func() choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			one := alteredEntry(db, sgScriptGVK.Kind, script.GetName())
			Expect(one).NotTo(BeNil())
			return *one
		}
		first := scriptFinding()
		aPast()
		asWritten()
		Expect(scriptFinding()).To(Equal(first))
		// The value can say the same after another change, as what a secret can be in is hidden. Here it is the same, and only the version is another one.
		writesScript("login", "again")
		writesScript("login")
		asWritten()
		Expect(scriptFinding()).To(And(HaveField("Fields", ConsistOf("spec", versionPath)), HaveField("By", And(HavePrefix(first.By), HaveSuffix(changedAgain)))))
		second := scriptFinding()
		aPast()
		asWritten()
		Expect(scriptFinding()).To(Equal(second))
		db.Status.Altered = nil
		delete(db.Status.StackGres, "SGScript/"+script.GetName())

		By("in a look in which StackGres takes nothing")
		there.Object["spec"].(map[string]any)["memory"] = "8Gi"
		Expect(r.Update(ctx, there)).To(Succeed())
		compared, _, err := r.lookHeld(ctx, db)
		Expect(err).NotTo(HaveOccurred())
		Expect(compared).To(BeTrue())
		made := &maker{Client: r.Client, found: db.Status.Altered, failed: true, compared: compared}
		made.finish(ctx, db, &db.Status.Conditions, ctrl.Result{})
		Expect(meta.FindStatusCondition(db.Status.Conditions, conditionAsWritten)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", HavePrefix(failedAlteredMessage))))

		By("which kept no record of it")
		db.Status.Altered = nil
		delete(db.Status.StackGres, "SGInstanceProfile/"+sgClusterName(db)+leftKey)
		there.Object["spec"].(map[string]any)["memory"] = "9Gi"
		Expect(r.Update(ctx, there)).To(Succeed())
		Expect(asWritten()).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", reasonNotCompared)))
		Expect(db.Status.Altered).To(BeEmpty())

		By("and it is gone")
		Expect(profile()).To(Succeed())
		Expect(profile()).To(Succeed())
		db.Status.Altered = nil
		Expect(r.Delete(ctx, there)).To(Succeed())
		Expect(asWritten().Status).To(Equal(metav1.ConditionFalse))
		Expect(db.Status.Altered).To(ConsistOf(HaveField("Fields", ConsistOf(allDeleted))))
	})
})
