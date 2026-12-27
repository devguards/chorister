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
	"errors"
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// With a real API server, which notes who wrote what.
var _ = Describe("The login of a database", func() {
	const (
		kubectl = client.FieldOwner("kubectl-edit")
		hidden  = "madeup-Pa55"
	)
	var (
		ctx    = context.Background()
		db     *choristerv1alpha1.ChoDatabase
		r      *ChoDatabaseReconciler
		secret *corev1.Secret
	)
	// look writes the login as a round does, and returns what is on record. With crash, nothing is saved at the end of it.
	look := func(password string, inSandbox, crash bool) []choristerv1alpha1.AlteredObject {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		var err error
		secret, err = r.ensureLogin(ctx, db, loginSecret(db), password, inSandbox)
		Expect(err).NotTo(HaveOccurred())
		if !crash {
			Expect(r.notePassword(ctx, db, secret, "2026-12-27T00:00:00Z", "", false)).To(Succeed())
			Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
		all, err := json.Marshal(db)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(all)).NotTo(Or(ContainSubstring(hidden), ContainSubstring(string(secret.Data["password"]))))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)).To(Succeed())
		return db.Status.Altered
	}
	write := func(change func(*corev1.Secret)) {
		GinkgoHelper()
		change(secret)
		Expect(k8sClient.Update(ctx, secret, kubectl)).To(Succeed())
	}
	BeforeEach(func() {
		db = &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("logins", "pay"), GenerateName: "main"},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "logins", Domain: "pay", Engine: "postgres", Size: "small"}}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, db))).To(Succeed()) })
		r = &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		Expect(look("", false, false)).To(BeEmpty())
		Expect(look("", false, false)).To(BeEmpty())
	})

	It("accuses nobody of what chorister does, also if it stops in between", func() {
		Expect(look("chosen-by-chorister", false, true)).To(BeEmpty())
		Expect(look("", false, false)).To(BeEmpty())
		Expect(secret.Data).To(HaveKeyWithValue("password", []byte("chosen-by-chorister")))
		By("a note of somebody's own")
		write(func(s *corev1.Secret) { s.Annotations["cost"], s.Labels["team"] = "a", "b" })
		Expect(look("", false, false)).To(BeEmpty())
	})

	It("is on record with each change, also if chorister stops right after", func() {
		write(func(s *corev1.Secret) { s.Data["password"] = []byte(hidden) })
		found := look("", false, true)
		Expect(found).To(ConsistOf(And(HaveField("Fields", ConsistOf("data[password]")), HaveField("By", ContainSubstring(`"kubectl-edit"`)),
			HaveField("Values", ConsistOf(HaveField("Is", HavePrefix(itCounts)))))))
		Expect(look("", false, false)[0].Values).To(HaveLen(1), "once")
		Expect(secret.Data).To(HaveKeyWithValue("password", []byte(hidden)))

		By("the same program with another one a second later, which also takes away who wrote it")
		time.Sleep(1100 * time.Millisecond)
		write(func(s *corev1.Secret) { s.Data["password"] = []byte(hidden + "2") })
		Expect(look("", false, false)[0].Values).To(HaveLen(2))
		write(func(s *corev1.Secret) {
			s.Data["password"] = []byte(hidden + "3")
			s.ManagedFields = []metav1.ManagedFieldsEntry{{}}
		})
		Expect(secret.ManagedFields).To(BeEmpty())
		found = look("", false, false)
		Expect(found[0].Values).To(ContainElement(HaveField("Is", ContainSubstring("without a name"))))
		values := len(found[0].Values)
		Expect(look("", false, false)[0].Values).To(HaveLen(values), "and only once")
	})

	It("has everybody on record who wrote there, and each of them once", func() {
		names := []string{"eve", "eve2", "x; eve"}
		for i, name := range names {
			secret.Data[fmt.Sprintf("extra%d", len(names)-i)] = []byte("x")
			Expect(k8sClient.Update(ctx, secret, client.FieldOwner(name))).To(Succeed())
			Expect(look("", false, false)).To(HaveLen(1))
		}
		found := look("", false, false)[0]
		Expect(strings.Count(found.By, "who calls itself")).To(Equal(len(names)), found.By)
		for _, name := range names {
			Expect(found.By).To(ContainSubstring(fmt.Sprintf("who calls itself %q, at ", name)))
		}
	})

	It("is on record too if whoever writes there takes the name of chorister's program", func() {
		forge := func(change func(*corev1.Secret)) {
			GinkgoHelper()
			change(secret)
			Expect(k8sClient.Update(ctx, secret, client.FieldOwner(ourName()))).To(Succeed())
		}
		password := And(HaveField("Kind", "Secret"), HaveField("Fields", ConsistOf("data[password]")), HaveField("By", HavePrefix(underOurName)),
			HaveField("Values", HaveLen(1)), HaveField("Values", ContainElement(HaveField("Is", HavePrefix(itCounts)))))
		forge(func(s *corev1.Secret) { s.Data["password"] = []byte(hidden) })
		Expect(look("", false, false)).To(ConsistOf(password))
		Expect(look("", false, false)).To(ConsistOf(password), "and only once")

		By("chorister starts again in between")
		db.Status.Altered = nil
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		forge(func(s *corev1.Secret) { s.Data["password"] = []byte(hidden + "2") })
		rememberedSecrets.Delete(secretID(secret))
		Expect(look("", false, false)).To(ConsistOf(password))

		By("and they write the note as it was")
		db.Status.Altered = nil
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		notes := secret.ManagedFields
		forge(func(s *corev1.Secret) { s.Data["password"] = []byte(hidden + "3") })
		forge(func(s *corev1.Secret) { s.ManagedFields = notes })
		Expect(claimedAt(secret)).NotTo(BeEmpty())
		Expect(look("", false, false)).To(ConsistOf(password))

		By("another address")
		db.Status.Altered = nil
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		forge(func(s *corev1.Secret) { s.Data["host"] = []byte("elsewhere.example.com") })
		Expect(look("", false, false)).To(ConsistOf(And(HaveField("Fields", ConsistOf("data[host]")), HaveField("By", HavePrefix(underOurName)))))
		Expect(secret.Data["host"]).NotTo(Equal([]byte("elsewhere.example.com")))
	})

	It("is on record if somebody writes, takes off or puts back what it says about its password", func() {
		const changed, long = "2026-12-27T00:00:00Z", "2026-11-01T00:00:00Z"
		at := func(name string) string { return "metadata.annotations[" + name + "]" }
		again := func() {
			GinkgoHelper()
			db.Status.Altered = nil
			Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		}
		asked := passwordAskedNote(secret, changed, "ann")
		ask := func() {
			GinkgoHelper()
			Expect(r.notePassword(ctx, db, secret, changed, "ann", true)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(db), db)).To(Succeed())
			Expect(db.Status.PasswordNotes[secret.Name]).To(HaveLen(1), "what was there before counts no more, or somebody could put it back")
			Expect(look("", false, false)).To(BeEmpty())
			Expect(notesOn(secret)).To(Equal(choristerv1alpha1.PasswordNotes{Changed: changed, Works: changed, AskedBy: asked}))
		}
		ask()

		By("under the name of chorister's program")
		for _, name := range []string{passwordChangedAnnotation, passwordWorksAnnotation, passwordAskedByAnnotation} {
			secret.Annotations[name] = hidden
			Expect(k8sClient.Update(ctx, secret, client.FieldOwner(ourName()))).To(Succeed())
			found := look("", false, false)
			Expect(found).To(ConsistOf(And(HaveField("Fields", ConsistOf(at(name))), HaveField("By", HavePrefix(underOurName)),
				HaveField("Values", ConsistOf(HaveField("Is", ContainSubstring(underOurName)))))), name)
			Expect(look("", false, false)[0].Values).To(Equal(found[0].Values), "once")
			Expect(notesOn(secret)).To(Equal(choristerv1alpha1.PasswordNotes{Changed: changed, Works: changed, AskedBy: asked}), name)
			again()
		}

		By("taken off, which leaves no name")
		write(func(s *corev1.Secret) { delete(s.Annotations, passwordAskedByAnnotation) })
		Expect(look("", false, false)).To(ConsistOf(And(HaveField("Fields", ConsistOf(at(passwordAskedByAnnotation))), HaveField("By", nameless),
			HaveField("Values", ConsistOf(HaveField("Is", HavePrefix(notThere)))))))
		Expect(passwordAsker(secret)).To(Equal("ann"), "so the log still gets whether the password that Ann asked for works")
		again()

		By("the one of another person from last month, with its seal")
		write(func(s *corev1.Secret) {
			s.Annotations[passwordChangedAnnotation], s.Annotations[passwordAskedByAnnotation] = long, passwordAskedNote(s, long, "bob")
		})
		Expect(passwordAsker(secret)).To(Equal("bob"))
		Expect(look("", false, false)).To(ConsistOf(And(HaveField("Fields", ConsistOf(at(passwordAskedByAnnotation), at(passwordChangedAnnotation))),
			HaveField("By", ContainSubstring(`"kubectl-edit"`)))))
		Expect(passwordAsker(secret)).To(Equal("ann"))
		again()

		By("an update from a version that kept no record of them")
		db.Status.PasswordNotes = nil
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Expect(look("", false, false)).To(BeEmpty(), "chorister wrote them itself")
		Expect(notesOn(secret)).To(Equal(choristerv1alpha1.PasswordNotes{Changed: changed, Works: changed, AskedBy: asked}), "another time restarts programs")
		Expect(db.Status.PasswordNotes[secret.Name]).To(Equal([]choristerv1alpha1.PasswordNotes{{Changed: changed, Works: changed, AskedBy: asked}}))

		By("chorister stops right before it writes, or right after")
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		for _, writes := range []bool{false, true} {
			r.Client = interceptor.NewClient(direct, interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if writes {
					Expect(c.Patch(ctx, o, patch, opts...)).To(Succeed())
				}
				return errors.New("chorister stops here")
			}})
			Expect(r.notePassword(ctx, db, secret, "2026-12-28T00:00:00Z", "", false)).NotTo(Succeed())
			r.Client = k8sClient
			Expect(look("", false, true)).To(BeEmpty())
			says := changed
			if writes {
				says = "2026-12-28T00:00:00Z"
			}
			Expect(secret.Annotations).To(HaveKeyWithValue(passwordChangedAnnotation, says))
		}
		Expect(look("", false, false)).To(BeEmpty())
		write(func(s *corev1.Secret) { s.Annotations[passwordAskedByAnnotation] = asked })
		Expect(look("", false, false)).To(HaveLen(1), "nobody asked for that one any more")
		Expect(notesOn(secret)).To(Equal(choristerv1alpha1.PasswordNotes{Changed: changed, Works: changed}))
	})

	It("is on record if it was there before chorister made one, and accuses nobody after a restart", func() {
		By("a restart, and a label of somebody's own meanwhile")
		write(func(s *corev1.Secret) { s.Labels["team"] = "b" })
		rememberedSecrets.Delete(secretID(secret))
		Expect(look("", false, false)).To(BeEmpty())
		By("chorister stops after it has made one")
		db.Status.StackGres = nil
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Expect(look("", false, true)).To(BeEmpty())
		rememberedSecrets.Delete(secretID(secret))
		Expect(look("", false, false)).To(BeEmpty())
		By("without a record")
		db.Status.StackGres = nil
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		rememberedSecrets.Delete(secretID(secret))
		Expect(look("", false, false)).To(ConsistOf(And(HaveField("Fields", ConsistOf("data[password]")), HaveField("By", ContainSubstring("nobody knows who")))))
	})

	It("accuses nobody after an update from a version that kept no record of it, and still says who changed it", func() {
		before := func() {
			GinkgoHelper()
			db.Status.StackGres, db.Status.Altered, db.Status.PasswordNotes = map[string]string{"SGCluster/" + sgClusterName(db): "0123456789abcdef"}, nil, nil
			Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
			rememberedSecrets.Delete(secretID(secret))
		}
		before()
		Expect(look("", false, false)).To(BeEmpty())
		Expect(db.Status.StackGres).To(HaveKey(secretKey(db, secret)))
		before()
		write(func(s *corev1.Secret) { s.Data["password"] = []byte(hidden) })
		Expect(look("", false, false)).To(ConsistOf(And(HaveField("Fields", ConsistOf("data[password]")), HaveField("By", ContainSubstring(`"kubectl-edit"`)))))

		By("the login of a consumer")
		consumer := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "pay--database--main-credentials", Namespace: "logins-web", UID: "u", Labels: map[string]string{labelApplication: "logins", labelDomain: "web"},
			Annotations: map[string]string{loginOfAnnotation: db.Namespace + "/" + db.Name}}, Data: map[string][]byte{"password": []byte("made-up")}}
		consumer.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: ourName(), Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.Now()), FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{"f:password":{}}}`)}}}
		Expect(foreignInSecret(consumer, consumer, recordOfSecret(db, consumer), nil)).NotTo(BeEmpty(), "chorister never handed it out")
		db.Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{Application: "logins", Domain: "web", Secret: consumer.Name}}
		Expect(foreignInSecret(consumer, consumer, recordOfSecret(db, consumer), nil)).To(BeEmpty())
	})

	It("comes back if somebody deletes it, keeps it from being changed, or takes something out", func() {
		write(func(s *corev1.Secret) {
			delete(s.Data, "host")
			delete(s.Labels, labelDomain)
			s.Immutable = ptr.To(true)
		})
		uid := secret.UID
		found := look("", false, false)
		Expect(found).To(ConsistOf(HaveField("Fields", ConsistOf("data[host]", "immutable", "metadata.labels["+labelDomain+"]"))))
		Expect(secret.UID).NotTo(Equal(uid))
		Expect(secret.Data).To(HaveKey("host"))
		Expect(look("", false, false)).To(Equal(found), "chorister deleted that one itself")

		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Expect(look("", false, false)[0].Fields).To(ContainElement(allDeleted))
	})

	It("is told once, with who wrote the owner that Kubernetes deleted it for", func() {
		goes := func() []choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			trap(k8sClient, secret)
			// There is no garbage collector here.
			Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
			Expect(seesDeletions.Delete(event.DeleteEvent{Object: secret})).To(BeTrue())
			Expect(takeOwnersOff(ctx, k8sClient, db)).To(Succeed())
			Expect(db.Status.Altered).To(HaveLen(1), "it is on record before chorister makes another one")
			return look("", false, false)
		}
		const who = `who calls itself "kubectl-edit", at `
		once := And(HaveField("Fields", ConsistOf(allDeleted, ownersPath)), HaveField("By", And(HavePrefix(who), HaveSuffix(". "+deletedFor), Not(ContainSubstring(nameless)))))
		found := goes()
		Expect(found).To(ConsistOf(once))
		Expect(strings.Count(found[0].By, who)).To(Equal(1), found[0].By)
		version := db.ResourceVersion
		nextSecond()
		Expect(look("", false, false)).To(Equal(found))
		Expect(db.ResourceVersion).To(Equal(version))

		By("a second time within the minute, with its own time")
		found = goes()
		Expect(found).To(ConsistOf(once))
		Expect(strings.Count(found[0].By, who)).To(Equal(2), found[0].By)

		By("one that somebody only deletes, after those")
		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Expect(look("", false, false)).To(ConsistOf(HaveField("By", HaveSuffix("; "+nameless))))

		By("when it isn't needed any more, and chorister sees that before it looks at the owners")
		db.Status.Altered = nil
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		trap(k8sClient, secret)
		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Expect(seesDeletions.Delete(event.DeleteEvent{Object: secret})).To(BeTrue())
		gone := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: secret.Namespace, Name: secret.Name}}
		Expect(r.dropSecret(ctx, db, gone)).To(Succeed())
		Expect(takeOwnersOff(ctx, k8sClient, db)).To(Succeed())
		Expect(db.Status.Altered).To(ConsistOf(once))
		Expect(strings.Count(db.Status.Altered[0].By, who)).To(Equal(1), db.Status.Altered[0].By)
	})

	It("isn't on record in a sandbox if somebody chooses a password there or deletes it for a new one", func() {
		write(func(s *corev1.Secret) { s.Data["password"] = []byte(hidden) })
		Expect(look("", true, false)).To(BeEmpty())
		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Expect(look("", true, false)).To(BeEmpty())
	})
})
