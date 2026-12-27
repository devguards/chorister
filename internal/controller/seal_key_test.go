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
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/vouch"
)

var _ = Describe("What the ChoCluster says of the key of the seals", func() {
	var (
		r       *ChoClusterReconciler
		cluster *choristerv1alpha1.ChoCluster
		secret  *corev1.Secret
	)
	place := client.ObjectKey{Namespace: Namespace(), Name: vouch.SecretName}
	start := func() {
		GinkgoHelper()
		vouch.Use(nil)
		Expect(vouch.Load(ctx, k8sClient, Namespace())).To(Succeed())
	}
	// look does what a look at the ChoCluster does with the key, and returns the events that wait.
	look := func() (events []audit.Event) {
		GinkgoHelper()
		Expect(r.checkRecord(ctx, cluster)).To(Succeed())
		Expect(r.freeOwnParts(ctx, cluster)).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		for _, line := range cluster.Status.Audited.Pending {
			events = append(events, eventIn(line))
		}
		return events
	}
	// aboutKey returns what the events say of the Secret, and expects that the next look changes nothing.
	aboutKey := func() (texts []string) {
		GinkgoHelper()
		for _, e := range look() {
			if e.Action == actionPutRight {
				texts = append(texts, e.Details["changed"])
				Expect(e.Actor).To(Equal(auditActorUnknown))
			}
		}
		version, events := cluster.ResourceVersion, len(cluster.Status.Audited.Pending)
		time.Sleep(1100 * time.Millisecond)
		Expect(look()).To(HaveLen(events))
		Expect(cluster.ResourceVersion).To(Equal(version), "each look writes")
		return texts
	}
	condition := func() metav1.Condition {
		return ptr.Deref(meta.FindStatusCondition(cluster.Status.Conditions, conditionSealKey), metav1.Condition{})
	}
	drop := func() {
		GinkgoHelper()
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: place.Namespace, Name: place.Name}}))).To(Succeed())
	}
	// asBefore makes the record one of a version that didn't keep which key it was.
	asBefore := func() {
		GinkgoHelper()
		cluster.Status.Audited.Facts = slices.DeleteFunc(cluster.Status.Audited.Facts, func(fact string) bool { return strings.HasPrefix(fact, sealKeyMark) })
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
	}
	since := func() string {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, place, secret)).To(Succeed())
		return secret.CreationTimestamp.UTC().Format("2006-01-02 15:04:05 UTC")
	}

	BeforeEach(func() {
		_ = k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: Namespace()}}) // Another test may have made it.
		drop()
		DeferCleanup(drop)
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		start()
		r, secret = &ChoClusterReconciler{Client: k8sClient}, &corev1.Secret{}
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("seal-key-%d", time.Now().UnixNano())}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })
		cluster.Status.Audited = &choristerv1alpha1.AuditedState{}
		sealRecord(cluster)
		Expect(aboutKey()).To(BeEmpty(), "nobody did anything")
		Expect(condition()).To(BeZero())
		Expect(k8sClient.Get(ctx, place, secret)).To(Succeed())
		for _, value := range [][]byte{secret.Data["key"]} {
			Expect(fmt.Sprint(cluster.Status.Audited.Facts)).NotTo(Or(ContainSubstring(string(value)), ContainSubstring(fmt.Sprintf("%x", value))))
		}
	})

	It("is that it is another one, and since when, if chorister wasn't running when the Secret was deleted", func() {
		drop()
		start()
		texts := aboutKey()
		Expect(texts).To(ConsistOf(And(HavePrefix("Secret "+place.String()+" was deleted. chorister didn't see it go"), ContainSubstring("Another key is there than before"),
			ContainSubstring("chorister has this one since "+since()), ContainSubstring("counts as forged"), Not(ContainSubstring("same key")))))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "AnotherKey"),
			HaveField("Message", And(ContainSubstring("chorister has this one since "+since()), ContainSubstring("counts as forged")))))

		By("another start with that key, and the Secret deleted while it runs")
		start()
		Expect(aboutKey()).To(Equal(texts))
		Expect(condition()).To(HaveField("Reason", "AnotherKey"))
		drop()
		Expect(aboutKey()).To(HaveLen(2))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", ContainSubstring("sealed with it still counts"))))
	})

	It("is that it is another one if chorister ended between the event and putting the key back", func() {
		drop()
		Expect((&ChoClusterReconciler{Client: withoutCreate{k8sClient}}).freeOwnParts(ctx, cluster)).To(MatchError(ContainSubstring("no room")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		Expect(condition()).To(HaveField("Reason", "Deleted"))
		start()
		// The events that still waited have a seal of the key from before, and are in the log as refused.
		Expect(aboutKey()).To(ConsistOf(And(ContainSubstring("Another key is there than before"), Not(ContainSubstring("same key")))))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "AnotherKey")))
	})

	It("is that another one is there since then if chorister put the first one back earlier", func() {
		drop()
		Expect(aboutKey()).To(HaveLen(1))
		Expect(condition()).To(HaveField("Reason", "PutBack"))
		drop()
		start()
		Expect(aboutKey()).To(ConsistOf(ContainSubstring("Another key is there than before")))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "AnotherKey")))
	})

	It("has its date once chorister has started again with another key that it saw there", func() {
		drop()
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: place.Namespace, Name: place.Name},
			Data: map[string][]byte{"key": []byte("another one, made up for this test")}, Immutable: ptr.To(true)})).To(Succeed())
		Expect(aboutKey()).To(ConsistOf(ContainSubstring("Another key is there. chorister starts again with that one")))
		start()
		texts := aboutKey()
		Expect(texts).To(ConsistOf(And(HavePrefix("Secret "+place.String()+" isn't the one from before. Another key is there than before. chorister has this one since "+since()), Not(ContainSubstring("deleted")))))
		start()
		Expect(aboutKey()).To(Equal(texts))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("chorister has this one since "+since()))))
	})

	It("is that it is the same one if somebody put a copy of the Secret back", func() {
		drop()
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: place.Namespace, Name: place.Name}, Data: secret.Data, Immutable: ptr.To(true)})).To(Succeed())
		start()
		Expect(aboutKey()).To(ConsistOf(ContainSubstring("The same key is there again")))
		Expect(condition()).To(HaveField("Status", metav1.ConditionTrue))
	})

	It("is that nobody knows whether it is the same one if the record is from a version that didn't keep that", func() {
		asBefore()
		drop()
		start()
		Expect(aboutKey()).To(ConsistOf(And(ContainSubstring("Nobody knows whether the key there is the one from before"), ContainSubstring("chorister has this one since "+since()),
			Not(ContainSubstring("same key")), Not(ContainSubstring("somebody")))))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", "NotCompared")))
	})

	It("is nothing if the version before didn't keep it and the key stayed", func() {
		asBefore()
		start()
		Expect(aboutKey()).To(BeEmpty())
		Expect(condition()).To(BeZero())
		Expect(cluster.Status.Audited.Facts).To(ContainElement(HavePrefix(sealKeyMark)))
	})

	It("doesn't repeat that it is the same one if an older version said so of a key that chorister didn't put back", func() {
		asBefore()
		setCondition(&cluster.Status.Conditions, metav1.Condition{Type: conditionSealKey, Status: metav1.ConditionTrue, Reason: "PutBack", Message: "The same key is there again"})
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		Expect(aboutKey()).To(BeEmpty())
		Expect(condition()).To(HaveField("Reason", "NotCompared"))
	})

	It("isn't what somebody wrote into the record", func() {
		for i, fact := range cluster.Status.Audited.Facts {
			if strings.HasPrefix(fact, sealKeyMark) {
				cluster.Status.Audited.Facts[i] = sealKeyMark + strings.Repeat("0", 64)
			}
		}
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed()) // without the seal
		Expect(aboutKey()).To(BeEmpty(), "the Secret is the same one, and nobody can change what is in it")
		Expect(condition()).To(BeZero())
	})

	It("is that it is another one if somebody changed what is in a Secret that lets them", func() {
		drop()
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: place.Namespace, Name: place.Name}, Data: secret.Data})).To(Succeed())
		start()
		Expect(aboutKey()).To(HaveLen(1))
		Expect(k8sClient.Get(ctx, place, secret)).To(Succeed())
		secret.Data["key"] = []byte("another one, made up for this test")
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		start()
		Expect(aboutKey()).To(ConsistOf(And(HavePrefix("Secret "+place.String()+" was changed. Another key is there than before"), ContainSubstring("Nobody knows since when"), Not(ContainSubstring("deleted")))))
		Expect(condition()).To(HaveField("Reason", "AnotherKey"))
	})

	short := []byte("too short, made up")
	// without puts a Secret there that has no good key.
	without := func(data map[string][]byte) {
		GinkgoHelper()
		drop()
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: place.Namespace, Name: place.Name}, Data: data, Immutable: ptr.To(true)}, client.FieldOwner("mallory"))).To(Succeed())
	}
	isThere := func() {
		GinkgoHelper()
		there := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, place, there)).To(Succeed())
		Expect(there.Data).To(Equal(secret.Data), "the key from before")
		Expect(there.Immutable).To(HaveValue(BeTrue()))
	}

	DescribeTable("is that it is the same one if a Secret without a good key was in its place while chorister ran", func(data map[string][]byte, who string) {
		seal := vouch.Seal(vouch.Parts{{"x"}})
		without(data)
		texts := aboutKey()
		Expect(texts).To(ConsistOf(And(HavePrefix("Secret "+place.String()+" was deleted. chorister didn't see it go"), ContainSubstring("The Secret there has no key that chorister can use. It was made at "),
			ContainSubstring(who), ContainSubstring("chorister deletes it and puts the key that it has in its memory back"), Not(ContainSubstring("made up")))))
		isThere()
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", "PutBack"), HaveField("Message", And(ContainSubstring("The same key is there again"), ContainSubstring("so chorister deleted it at "), ContainSubstring(who)))))
		start()
		Expect(vouch.Good(seal, vouch.Parts{{"x"}})).To(BeTrue(), "what was approved would count as forged")
		Expect(aboutKey()).To(Equal(texts))

		By("the same once more")
		without(data)
		Expect(aboutKey()).To(HaveLen(2))
		isThere()
	},
		Entry("too short", map[string][]byte{"key": short}, `Who wrote what is in place of the key calls itself "mallory", and wrote there last at 20`),
		Entry("none", map[string][]byte{"other": short}, "Nobody knows who left the key out"),
		Entry("nothing in it", nil, "Nobody knows who left the key out"),
	)

	It("is that it is the same one if somebody took the key out of a Secret that lets them", func() {
		drop()
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: place.Namespace, Name: place.Name}, Data: secret.Data})).To(Succeed())
		Expect(aboutKey()).To(HaveLen(1))
		changed := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, place, changed)).To(Succeed())
		Expect(ownPartsTrapped.Generic(event.GenericEvent{Object: changed})).To(BeFalse())
		changed.Data["key"] = short
		Expect(k8sClient.Update(ctx, changed)).To(Succeed())
		Expect(ownPartsTrapped.Update(event.UpdateEvent{ObjectOld: changed, ObjectNew: changed})).To(BeTrue(), "or nobody looks for a while")
		texts := aboutKey()
		Expect(texts).To(HaveLen(2))
		Expect(texts[1]).To(And(HavePrefix("Secret "+place.String()+" was changed. The Secret there has no key that chorister can use"), Not(ContainSubstring("was deleted"))))
		isThere()
	})

	It("is on record if nobody led and another part of chorister replaced the Secret without a good key", func() {
		without(map[string][]byte{"key": short})
		useless := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, place, useless)).To(Succeed())
		_, err := vouch.PutInPlaceOf(ctx, k8sClient, useless)
		Expect(err).NotTo(HaveOccurred())
		Expect(aboutKey()).To(ConsistOf(And(HavePrefix("Secret "+place.String()+" was deleted"), ContainSubstring("The same key is there again"), ContainSubstring("so chorister deleted it at "), ContainSubstring(`calls itself "mallory"`))))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", ContainSubstring("so chorister deleted it at "))))
	})

	It("is that it is another one if chorister starts with a Secret that has no good key", func() {
		without(map[string][]byte{"key": short})
		start()
		texts := aboutKey()
		Expect(texts).To(ConsistOf(And(HavePrefix("Secret "+place.String()+" was deleted"), ContainSubstring("Another key is there than before. chorister has this one since "+since()),
			ContainSubstring("so chorister deleted it at "), ContainSubstring(`calls itself "mallory"`), Not(ContainSubstring("same key")))))
		said := And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "AnotherKey"), HaveField("Message", And(ContainSubstring("chorister has this one since "+since()), ContainSubstring("so chorister deleted it at "))))
		Expect(condition()).To(said)
		start()
		Expect(aboutKey()).To(Equal(texts))
		Expect(condition()).To(said)
	})

	DescribeTable("after chorister ended before it could replace the Secret without a good key", func(ranAlready bool) {
		without(map[string][]byte{"key": short})
		look := func() {
			GinkgoHelper()
			Expect((&ChoClusterReconciler{Client: withoutDelete{k8sClient}}).freeOwnParts(ctx, cluster)).To(MatchError(ContainSubstring("may not")))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			Expect(cluster.Status.Audited.Pending).To(HaveLen(1), "the event comes first, and once")
			Expect(condition()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "NoUsableKey")))
		}
		look()
		version := cluster.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		look()
		Expect(cluster.ResourceVersion).To(Equal(version))
		if ranAlready { // This one has the key in memory.
			Expect(aboutKey()).To(HaveLen(1), "it is on record already")
			Expect(condition()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", "PutBack"), HaveField("Message", ContainSubstring("so chorister deleted it at "))))
			isThere()
			return
		}
		start()
		Expect(aboutKey()).To(ConsistOf(And(ContainSubstring("Another key is there than before"), ContainSubstring(`calls itself "mallory"`))))
		Expect(condition()).To(HaveField("Reason", "AnotherKey"))
	},
		Entry("is that it is the same one if another chorister that ran already leads then", true),
		Entry("is that it is another one if one starts", false),
	)

	It("is that there is one key if two choristers do the same at once", func() {
		without(map[string][]byte{"key": short})
		useless := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, place, useless)).To(Succeed())

		By("two that run")
		slower := fasterDelete{k8sClient, func() {
			_, err := vouch.PutInPlaceOf(ctx, k8sClient, useless.DeepCopy())
			Expect(err).NotTo(HaveOccurred())
		}}
		_, err := vouch.PutInPlaceOf(ctx, slower, useless.DeepCopy())
		Expect(err).NotTo(HaveOccurred())
		isThere()

		By("two that start")
		without(map[string][]byte{"key": short})
		start()
		without(map[string][]byte{"key": short})
		var first *corev1.Secret
		Expect(vouch.Load(ctx, fasterDelete{k8sClient, func() {
			start()
			first = &corev1.Secret{}
			Expect(k8sClient.Get(ctx, place, first)).To(Succeed())
		}}, Namespace())).To(Succeed())
		there := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, place, there)).To(Succeed())
		Expect(there.UID).To(Equal(first.UID), "the one that was slower deleted the key of the other one")
		Expect(vouch.IsKey(there)).To(BeTrue())
	})
})

// withoutDelete is a client that may delete nothing.
type withoutDelete struct{ client.Client }

func (withoutDelete) Delete(context.Context, client.Object, ...client.DeleteOption) error {
	return errors.New("may not")
}

// fasterDelete is a client on which something else happens just before it deletes.
type fasterDelete struct {
	client.Client
	before func()
}

func (f fasterDelete) Delete(ctx context.Context, o client.Object, opts ...client.DeleteOption) error {
	f.before()
	return f.Client.Delete(ctx, o, opts...)
}
