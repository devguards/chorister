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
	"encoding/json"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// The API server is a real one, so the notes about who wrote what are its own. It has no garbage collector: the test deletes in its place. The
// SGCluster is none of StackGres, the test only says what the watch would.
var _ = Describe("who is named for the owner that something was deleted for", func() {
	const guilty, innocent = "first-tool", "second-tool"
	var made *corev1.ConfigMap
	n := 0
	aSecond := func() { time.Sleep(1100 * time.Millisecond) }
	BeforeEach(func() {
		n++
		made = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("owner-causes-%d", n), Finalizers: []string{"example.com/later"}}}
		Expect(k8sClient.Create(ctx, made)).To(Succeed())
		DeferCleanup(func(one client.Object) {
			Expect(client.IgnoreNotFound(k8sClient.Patch(ctx, one, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, one))).To(Succeed())
		}, made.DeepCopy())
	})
	// applies has somebody write the owner beside the others who did, or again, and something else with it: the API server doesn't even note an apply that changes nothing.
	applies := func(who string) {
		GinkgoHelper()
		owners, err := json.Marshal([]metav1.OwnerReference{foreignOwner})
		Expect(err).NotTo(HaveOccurred())
		patch := fmt.Appendf(nil, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":%q,"namespace":"default","uid":%q,"annotations":{%q:%q},"ownerReferences":%s}}`, made.Name, made.UID, "example.com/"+who, time.Now().String(), owners)
		Expect(k8sClient.Patch(ctx, made, client.RawPatch(types.ApplyPatchType, patch), client.FieldOwner(who))).To(Succeed())
	}
	goes := func() { GinkgoHelper(); Expect(k8sClient.Delete(ctx, made.DeepCopy())).To(Succeed()) }
	went := func(actor string) map[string]string {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(made), made)).To(Succeed())
		e := &audit.Event{Actor: actor, Details: map[string]string{"uid": string(made.UID)}}
		noteWent(ctx, e, "ConfigMap/default/"+made.Name, &loss{there: made})
		return e.Details
	}
	// everywhere returns what is said in all other places after it is gone: a status, the record of what was put right, and the login of Grafana.
	everywhere := func() (all []string) {
		seesDeletions.Delete(event.DeleteEvent{Object: made})
		_, why := trapped("ConfigMap", &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: made.Name}}, string(made.UID))
		all = append(all, why.who(nameless))
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "of-nobody"}}
		declared := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: made.Name}}
		login := &corev1.Secret{ObjectMeta: *made.ObjectMeta.DeepCopy()}
		login.Name, login.UID = grafanaLoginSecret, "login-of-"+made.UID
		seesDeletions.Delete(event.DeleteEvent{Object: login})
		for _, e := range []audit.Event{
			putRightEvent(cluster, declared, nil, corev1.SchemeGroupVersion.WithKind("ConfigMap"), lookedAt{did: wasDeleted}, "chorister makes it again"),
			grafanaLoginGone(ctx, cluster, "default", string(login.UID), "chorister makes another password"),
		} {
			all = append(all, e.Details["client"]+" | "+e.Details["ownerWrittenAfter"]+" | "+e.Details["changed"]+" | "+e.Details["went"])
		}
		return all
	}

	// The API server keeps only the last time of each writer. So the second one can have been there before too, and the first one can have written another owner then.
	It("is the one who was there first, but not for sure if somebody wrote the same owner while a finalizer kept it", func() {
		applies(guilty)
		aSecond()
		goes()
		aSecond()
		applies(innocent)
		Expect(went(garbageCollector)).To(And(HaveKeyWithValue("client", HavePrefix(guilty+" at ")), HaveKeyWithValue("ownerWrittenAfter", HavePrefix(innocent+" at ")),
			HaveKeyWithValue("went", ContainSubstring(severalOwners)), HaveKeyWithValue(ownerDoubt, severalOwners)))
		found := (&ownersSeen{Client: k8sClient, component: &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "memo"}}}).finding("ConfigMap", made, made.OwnerReferences, nil, nil)
		Expect(found.By).To(And(HavePrefix(`who calls itself "`+guilty+`", at `), MatchRegexp(innocent+`", at [^;]*, when it was being deleted already`)), "as long as it is there")
		for _, says := range everywhere() {
			Expect(says).To(And(ContainSubstring(guilty), MatchRegexp(innocent+".*(being deleted already|"+severalOwners+")"), ContainSubstring(severalOwners)))
		}
	})

	It("is nobody if the owner is noted only for a later time, but chorister says what it doesn't know", func() {
		applies(guilty)
		goes()
		aSecond()
		applies(guilty) // which renews the time of all that this one wrote
		Expect(went(garbageCollector)).To(And(Not(HaveKey("client")), HaveKeyWithValue("ownerWrittenAfter", HavePrefix(guilty+" at ")),
			HaveKeyWithValue("went", And(ContainSubstring("isn't known whether that owner was there before"), Not(ContainSubstring("so it wasn't deleted for that one"))))))
		for _, says := range everywhere() {
			Expect(says).To(ContainSubstring("isn't known whether that owner was there before"))
			Expect(says).NotTo(HavePrefix(guilty))
			Expect(says).NotTo(ContainSubstring("calls itself"))
		}
	})

	It("is said with the doubt if that was in the second in which the deletion began", func() {
		for time.Now().Nanosecond() > 200_000_000 {
			time.Sleep(10 * time.Millisecond)
		}
		goes() // by hand
		applies(innocent)
		Expect(went(auditActorUnknown)).To(And(HaveKeyWithValue("client", HavePrefix(innocent+" at ")), HaveKeyWithValue("went", ContainSubstring("isn't known what was first"))))
		for _, says := range everywhere() {
			Expect(says).To(And(ContainSubstring(innocent), ContainSubstring("isn't known what was first")))
		}
	})

	inOneSecond := func() {
		for time.Now().Nanosecond() > 200_000_000 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	replaces := func(who, owner string) {
		GinkgoHelper()
		other := foreignOwner
		other.Name, other.UID = owner, types.UID(owner+"-uid")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(made), made)).To(Succeed())
		made.OwnerReferences = []metav1.OwnerReference{other}
		Expect(k8sClient.Update(ctx, made, client.FieldOwner(who))).To(Succeed())
	}

	It("isn't said for sure of one who put another owner in place of the one that it went for, in the same second", func() {
		replaces(guilty, "trap")
		aSecond()
		inOneSecond()
		goes()
		replaces(innocent, "its-own")
		Expect(went(garbageCollector)).To(And(HaveKeyWithValue("client", HavePrefix(innocent+" at ")), HaveKeyWithValue("went", ContainSubstring("isn't known what was first")), HaveKeyWithValue(ownerDoubt, sameSecond)))
		for _, says := range everywhere() {
			Expect(says).To(And(ContainSubstring(innocent), ContainSubstring("isn't known what was first")))
		}
	})

	DescribeTable("isn't said for sure of one while another one is noted who wrote on it again later", func(sameSecond bool) {
		applies(guilty)
		if !sameSecond {
			applies(innocent)
		}
		aSecond()
		inOneSecond()
		goes()
		if sameSecond {
			applies(innocent)
		}
		aSecond()
		applies(guilty) // which renews its only time
		Expect(went(garbageCollector)).To(And(HaveKeyWithValue("client", HavePrefix(innocent+" at ")), HaveKeyWithValue("ownerWrittenAfter", HavePrefix(guilty+" at ")), HaveKeyWithValue("went", ContainSubstring(severalOwners)),
			HaveKeyWithValue(ownerDoubt, severalOwners)))
		for _, says := range everywhere() {
			Expect(says).To(And(ContainSubstring(innocent), ContainSubstring(guilty), ContainSubstring(severalOwners)))
		}
	},
		Entry("if both had written before", false),
		Entry("if this one wrote in the second in which the deletion began", true),
	)

	It("is all of them if chorister took their owners off when Kubernetes had begun already", func() {
		applies(guilty)
		aSecond()
		applies(innocent)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(made), made)).To(Succeed())
		deleted.takesOff(made)
		made.OwnerReferences = nil
		Expect(k8sClient.Update(ctx, made, client.FieldOwner(ourName()))).To(Succeed())
		aSecond()
		goes()
		for _, actor := range []string{garbageCollector, auditActorUnknown} {
			Expect(went(actor)).To(And(HaveKeyWithValue("client", And(ContainSubstring(guilty+" at "), ContainSubstring(innocent+" at "))),
				HaveKeyWithValue("went", And(ContainSubstring("chorister took that one off at "), HaveSuffix(severalOwners))), HaveKeyWithValue(ownerDoubt, severalOwners)))
		}
	})

	It("is all of them if more than one had written an owner there", func() {
		applies(guilty)
		aSecond()
		applies("another-tool")
		aSecond()
		goes()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(made), made)).To(Succeed())
		for _, says := range everywhere() {
			Expect(says).To(And(ContainSubstring(guilty), ContainSubstring("another-tool"), ContainSubstring("it isn't known for whose")))
		}
		lost := choristerv1alpha1.AlteredObject{Fields: []string{ownersPath}, PutBack: true, By: everywhere()[0]}
		Expect(describeOne(lost, "here")).NotTo(ContainSubstring("off again"), "it is gone")
	})

	for _, first := range []bool{false, true} {
		It(fmt.Sprintf("is nobody for sure who wrote on the SGCluster of a database when it was being deleted, also if somebody had before: %v", first), func() {
			namespace, db := databaseAtWork()
			writes := 0
			c := withStackGres(&writes, namespace, db)
			Expect(c.Status().Update(ctx, db)).To(Succeed())
			began := metav1.NewTime(time.Now().Add(-time.Minute))
			note := func(who string, ago time.Duration) metav1.ManagedFieldsEntry {
				at := metav1.NewTime(time.Now().Add(-ago))
				return metav1.ManagedFieldsEntry{Manager: who, Operation: "Update", Time: &at, FieldsV1: &metav1.FieldsV1{Raw: fmt.Appendf(nil, `{"f:metadata":{"f:ownerReferences":{"k:{\"uid\":\"%s\"}":{}}}}`, foreignOwner.UID)}}
			}
			gone := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{Kind: sgClusterGVK.Kind}, ObjectMeta: metav1.ObjectMeta{Namespace: db.Namespace, Name: sgClusterName(db), UID: "cause-" + made.UID,
				OwnerReferences: []metav1.OwnerReference{foreignOwner}, DeletionTimestamp: &began, CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour)), ManagedFields: []metav1.ManagedFieldsEntry{note(innocent, 30*time.Second)}}}
			by := And(HavePrefix(nameless+". "), ContainSubstring("isn't known whether that owner was there before"), Not(ContainSubstring(innocent)))
			if first {
				gone.ManagedFields = append(gone.ManagedFields, note(guilty, 2*time.Minute))
				by = And(HavePrefix(`who calls itself "`+guilty+`", at `), ContainSubstring(`; who calls itself "`+innocent+`", at `), HaveSuffix(", when it was being deleted already. "+severalOwners))
			}
			seesDeletions.Delete(event.DeleteEvent{Object: gone})
			Expect(takeOwnersOff(ctx, c, db)).To(Succeed())
			Expect(c.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", sgClusterGVK.Kind), HaveField("By", by))))
			Expect(describeOne(db.Status.Altered[0], "here")).NotTo(ContainSubstring("off again"), "it is gone")
		})
	}
})
