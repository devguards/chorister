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
)

// refusesDeployments is an API server where a webhook of somebody else refuses each change of a Deployment.
type refusesDeployments struct{ client.Client }

func (c refusesDeployments) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if _, is := obj.(*appsv1.Deployment); is {
		return errors.New("no Deployments today")
	}
	return c.Client.Update(ctx, obj, opts...)
}

// These run in the namespace of a sandbox with a component that names another domain, a wrong size or a refused disk: the look ends early for the same
// reason as in production. promotion_content_test.go has a component of production that isn't as promoted.
var _ = Describe("What chorister made for a component of which it changes nothing now", func() {
	const ownDomain, otherDomain, otherImage = "pay", "books", "other/program:1"
	size := resource.MustParse("1Gi")
	var application, namespace string
	named := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: namespace}
	}
	count := 0
	BeforeEach(func() {
		count++ // Each has its own, as a disk that is refused once stays so.
		application = fmt.Sprintf("held-shop-%d", count)
		namespace = homeOf(application, ownDomain)
	})
	look := func(obj client.Object) (altered []choristerv1alpha1.AlteredObject, asWritten, ready *metav1.Condition) {
		GinkgoHelper()
		var r reconcile.Reconciler
		switch obj.(type) {
		case *choristerv1alpha1.ChoCompute:
			r = &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		case *choristerv1alpha1.ChoQueue:
			r = &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		case *choristerv1alpha1.ChoCache:
			r = &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		case *choristerv1alpha1.ChoStorage:
			r = &ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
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
			spec(compute, "it names another domain", func() { compute.Spec.Domain, compute.Spec.Env = otherDomain, nil }))
	})

	It("is compared with what chorister wrote last, for a queue", func() {
		set := &appsv1.StatefulSet{ObjectMeta: named("jobs")}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("jobs"), Spec: choristerv1alpha1.ChoQueueSpec{Application: application, Domain: ownDomain, Type: "nats"}}
		tries(queue, set, &set.Spec.Template.Spec, refusesDisk,
			spec(queue, "it names another domain", func() { queue.Spec.Domain = otherDomain }),
			spec(queue, "it became streaming", func() { queue.Spec.Domain, queue.Spec.Type = ownDomain, "streaming" }), archive(queue), deletable(queue))
	})

	It("is compared with what chorister wrote last, for a cache", func() {
		set := &appsv1.StatefulSet{ObjectMeta: named("hot")}
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: named("hot"), Spec: choristerv1alpha1.ChoCacheSpec{Application: application, Domain: ownDomain,
			Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true, Size: "1Gi"}}}
		tries(cache, set, &set.Spec.Template.Spec, refusesDisk,
			spec(cache, "it names another domain", func() { cache.Spec.Domain = otherDomain }), archive(cache), deletable(cache))
	})

	It("is compared also while the component is being deleted and something keeps it", func() {
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("leaving"), Spec: choristerv1alpha1.ChoQueueSpec{Application: application, Domain: ownDomain, Type: "nats"}}
		queue.Finalizers = []string{"example.com/keeps"}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		look(queue)
		Expect(k8sClient.Delete(ctx, queue)).To(Succeed())
		altered, asWritten, _ := look(queue)
		Expect(altered).To(BeEmpty())
		Expect(asWritten).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", HaveSuffix("because it is being deleted"))))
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
		compute.Spec.Domain = otherDomain
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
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
		storage.Spec.Domain = otherDomain
		Expect(k8sClient.Update(ctx, storage)).To(Succeed())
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

		By("in a look in which StackGres takes nothing")
		there.Object["spec"].(map[string]any)["memory"] = "8Gi"
		Expect(r.Update(ctx, there)).To(Succeed())
		compared, err := r.lookHeld(ctx, db)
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
