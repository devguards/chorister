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
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

var _ = Describe("Webhooks that somebody switched off", func() {
	var (
		c       client.Client
		log     *audit.MemoryLogger
		cluster *choristerv1alpha1.ChoCluster
		guard   *WebhookGuard
		r       *ChoClusterReconciler
	)
	// The API server of the tests has to store the configurations, with UID and generation,
	// but nobody would answer it. So they are stored for objects that don't exist.
	mark := func(o client.Object, stored bool) {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			return
		}
		hooks, _ := u.Object["webhooks"].([]any)
		for _, hook := range hooks {
			labels, _, err := unstructured.NestedMap(hook.(map[string]any), "objectSelector", "matchLabels")
			Expect(err).NotTo(HaveOccurred())
			if delete(labels, "in"); stored {
				if labels == nil {
					labels = map[string]any{}
				}
				labels["in"] = "no-object"
			}
			selector := map[string]any{}
			if len(labels) > 0 {
				selector["matchLabels"] = labels
			}
			hook.(map[string]any)["objectSelector"] = selector
		}
	}
	bundle := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
	// The API server refuses what isn't a certificate, so two real ones.
	var certificates [2][]byte

	restart := func() {
		guard = &WebhookGuard{Client: c, OwnCertificate: true}
		r = &ChoClusterReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log, Webhooks: guard}
	}
	hook := func(kind string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{}
		o.SetAPIVersion("admissionregistration.k8s.io/v1")
		o.SetKind(kind + "WebhookConfiguration")
		o.SetName("chorister-" + map[string]string{"Validating": "validating", "Mutating": "mutating"}[kind] + "-webhook-configuration")
		return o
	}
	get := func(kind string) *unstructured.Unstructured {
		o := hook(kind)
		ExpectWithOffset(1, c.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
		mark(o, false)
		return o
	}
	ignoreFailures := func(kind string) {
		o := get(kind)
		hooks := o.Object["webhooks"].([]any)
		hooks[len(hooks)-1].(map[string]any)["failurePolicy"] = "Ignore" // The first one has it anyway.
		ExpectWithOffset(1, c.Update(ctx, o)).To(Succeed())
	}
	look := func() reconcile.Result {
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		return result
	}
	events := func() []string {
		out := []string{}
		for _, e := range log.GetEvents() {
			if len(e.Action) > 8 && e.Action[:8] == "Webhooks" {
				if e.Action != "WebhooksRecorded" { // That one is about chorister's own notes.
					ExpectWithOffset(1, e.Actor).To(Equal(auditActorUnknown))
				}
				out = append(out, e.Action+": "+e.Details["problems"]+e.Details["rules"])
			}
		}
		log.Events = nil
		return out
	}
	details := func(action, key string) string {
		for _, e := range log.GetEvents() {
			if e.Action == action {
				return e.Details[key]
			}
		}
		return "no " + action
	}
	state := func() metav1.Condition {
		return *meta.FindStatusCondition(cluster.Status.Conditions, conditionWebhooks)
	}
	const (
		validating = "ValidatingWebhookConfiguration chorister-validating-webhook-configuration"
		mutating   = "MutatingWebhookConfiguration chorister-mutating-webhook-configuration"
	)

	BeforeEach(func() {
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		c = interceptor.NewClient(direct, interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
				err := c.List(ctx, list, options...)
				if items, ok := list.(*unstructured.UnstructuredList); ok {
					for i := range items.Items {
						mark(&items.Items[i], false)
					}
				}
				return err
			},
			Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
				mark(o, true)
				return c.Create(ctx, o, options...)
			},
			Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				mark(o, true)
				return c.Update(ctx, o, options...)
			},
		})
		for i := range certificates {
			// Each keeper makes its own.
			namespace := fmt.Sprintf("webhooks-%d-%d", i, time.Now().UnixNano())
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
			Expect((&webhookcert.Keeper{Client: k8sClient, Namespace: namespace}).Ensure(ctx)).To(Succeed())
			made := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: webhookcert.SecretName}, made)).To(Succeed())
			certificates[i] = made.Data[webhookcert.CAKey]
		}
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: Namespace()}}))).To(Succeed())
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: webhookcert.SecretName}, Data: map[string][]byte{webhookcert.CAKey: certificates[0]}}
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		log = &audit.MemoryLogger{}
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("webhooks%d", time.Now().UnixNano()), Namespace: "default"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() {
			deleteCluster(cluster)
			Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
			for _, kind := range []string{"Validating", "Mutating"} {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, hook(kind)))).To(Succeed())
			}
		})
		restart()
		Expect(guard.putBack(ctx)).To(Succeed()) // as setup would
		for range 3 {
			look()
		}
		Expect(state().Status).To(Equal(metav1.ConditionTrue), state().Message)
		Expect(events()).To(Equal([]string{"WebhooksRecorded: " + mutating + "; " + validating}))
		version := cluster.ResourceVersion
		look()
		Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")
	})

	It("are put back, and that they were off is on record", func() {
		Expect(c.Delete(ctx, hook("Validating"))).To(Succeed())
		r.woken.Store(time.Now().Add(-time.Second).UnixNano())
		look()
		Expect(state().Status).To(Equal(metav1.ConditionFalse))
		Expect(state().Message).To(ContainSubstring(validating + " is missing"))
		Expect(events()).To(Equal([]string{"WebhooksMissing: " + validating + " is missing"}))
		Expect(guard.putBack(ctx)).To(Succeed())
		Expect(admission.Trusts(get("Validating"))).To(Equal(bundle(string(certificates[0]))))
		look()
		Expect(events()).To(Equal([]string{"WebhooksRestored: "}))
		Expect(state().Status).To(Equal(metav1.ConditionTrue))
		look()
		Expect(events()).To(BeEmpty())
	})

	It("are on record too if they were back before anybody looked", func() {
		Expect(c.Delete(ctx, hook("Mutating"))).To(Succeed())
		noticed := time.Now()
		r.woken.Store(noticed.UnixNano())
		Expect(guard.putBack(ctx)).To(Succeed())
		look()
		Expect(details("WebhooksMissing", "from")).To(Equal(noticed.UTC().Format(time.RFC3339)))
		Expect(details("WebhooksRestored", "until")).To(Equal(get("Mutating").GetCreationTimestamp().UTC().Format(time.RFC3339)))
		Expect(events()).To(Equal([]string{"WebhooksMissing: " + mutating + " was deleted and made again", "WebhooksRestored: "}))
		look()
		Expect(events()).To(BeEmpty())
	})

	It("get a few events and then one every ten minutes, if somebody takes them away for ever", func() {
		again := func(kind string) reconcile.Result {
			Expect(c.Delete(ctx, hook(kind))).To(Succeed())
			Expect(guard.putBack(ctx)).To(Succeed())
			return look()
		}
		waited := func() { // ten minutes
			for thing, one := range cluster.Status.Audited.Repeated {
				one.Last.Time = one.Last.Add(-repeatInterval)
				cluster.Status.Audited.Repeated[thing] = one
			}
			sealRecord(cluster)
			Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		}
		gap, over := "WebhooksMissing: "+validating+" was deleted and made again", "WebhooksRestored: "
		for range 12 {
			Expect(again("Validating").RequeueAfter).To(BeNumerically("<=", repeatInterval))
		}
		Expect(events()).To(Equal([]string{gap, over, gap, over, gap, over, gap, over, gap, over, gap}),
			"while it goes on, the log doesn't say that it is over")

		By("another rule is news, and what waits comes before it")
		again("Mutating")
		Expect(details("WebhooksRestored", "repeated")).To(HavePrefix("6 times since 20"))
		Expect(events()).To(Equal([]string{over, "WebhooksMissing: " + mutating + " was deleted and made again"}))

		By("after ten minutes the log gets the last one")
		waited()
		look()
		Expect(details("WebhooksRestored", "until")).NotTo(BeEmpty())
		Expect(events()).To(Equal([]string{over}))
		look()
		Expect(events()).To(BeEmpty())
		again("Validating")
		Expect(events()).To(Equal([]string{gap}), "by the log it was over")

		By("what waits isn't lost with the record or the ChoCluster")
		cluster.Status.Audited.Facts = nil
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		look()
		Expect(events()).To(ContainElement(over))
		for range 7 {
			again("Validating")
		}
		events()
		Expect(k8sClient.Delete(ctx, cluster)).To(Succeed())
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		Expect(err).NotTo(HaveOccurred())
		Expect(details("WebhooksRestored", "repeated")).To(HavePrefix("1 times since"))
	})

	It("are on record too if chorister wasn't running", func() {
		ignoreFailures("Validating")
		Expect(guard.putBack(ctx)).To(Succeed())
		restart()
		look()
		Expect(details("WebhooksMissing", "notBefore")).NotTo(BeEmpty())
		Expect(details("WebhooksMissing", "from")).To(BeEmpty())
		Expect(events()).To(Equal([]string{"WebhooksMissing: " + validating + " was changed 2 times, and is as it should be again", "WebhooksRestored: "}))
	})

	Describe("while somebody also changes the record of that", func() {
		// away takes a rule away for a while and stops chorister in the meantime.
		away := func() {
			ignoreFailures("Validating")
			Expect(guard.putBack(ctx)).To(Succeed())
			restart()
		}
		// all returns what is said about the record and the rules, and checks that the log
		// would take each event for a new one.
		ids := map[string]bool{}
		all := func() []string {
			out := []string{}
			for _, e := range log.GetEvents() {
				ExpectWithOffset(1, ids).NotTo(HaveKey(e.ID), "%s would be left out", e.Action)
				ids[e.ID] = true
				// The rules aren't installed here, and other tests leave pods on the network of a node.
				if e.Action != "AdmissionRulesMissing" && e.Action != actionNodePodsFound {
					out = append(out, e.Action)
				}
			}
			log.Events = nil
			return out
		}
		save := func(record *choristerv1alpha1.AuditedState, seal string) {
			cluster.Status.Audited, cluster.Status.Seal = record, seal
			ExpectWithOffset(1, k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		}
		// asNow is a record that says that everything is as it should be.
		asNow := func() *choristerv1alpha1.AuditedState {
			record := cluster.Status.Audited.DeepCopy()
			o := get("Validating")
			for i, fact := range record.Facts {
				if name, rule, ok := readRuleFact(fact); ok && name == validating {
					rule.uid, rule.generation = string(o.GetUID()), o.GetGeneration()
					record.Facts[i] = rule.fact(name)
				}
			}
			return record
		}

		It("says that it can't know", func() {
			other := cluster.DeepCopy()
			other.UID = "another"
			Expect(isOurRecord(cluster)).To(BeTrue())
			Expect(isOurRecord(other)).To(BeFalse(), "the seal is for one ChoCluster")

			for _, person := range []string{"ann@x", "bea@x"} {
				list, err := edits.Add(edits.Of(cluster), 0, edits.Edit{User: person, What: edits.Spec, At: time.Now(), Generation: cluster.Generation + 1})
				Expect(err).NotTo(HaveOccurred())
				cluster.Annotations = map[string]string{edits.Annotation: edits.Encode(cluster, list)}
				cluster.Spec.ControllerRevision = person[:3]
				Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			}
			away()
			save(asNow(), cluster.Status.Seal)
			look()
			Expect(details("ClusterEdited", "note")).To(ContainSubstring("may be in the log already"))
			Expect(details("ClusterChanged", "unknownEdits")).To(BeEmpty())
			Expect(details("ClusterRecordRefused", "reason")).To(ContainSubstring("this did not come from chorister"))
			Expect(details("ClusterChanged", "previous.generation")).To(BeEmpty())
			Expect(details("ClusterChanged", "note")).To(ContainSubstring("nobody knows whether the spec changed"))
			Expect(all()).To(Equal([]string{"ClusterRecordRefused", "WebhooksRecorded", actionEncrypted, "ClusterEdited", "ClusterChanged"}))
			look()
			Expect(all()).To(BeEmpty())

			By("without a seal, and with a forged event that waits")
			record := asNow()
			record.Pending = []string{`{"action":"ClusterChanged","actor":"olga@x"}`}
			save(record, "")
			look()
			Expect(all()).To(Equal([]string{"AuditEventsRefused", "ClusterRecordRefused", "WebhooksRecorded", actionEncrypted, "ClusterEdited", "ClusterChanged"}))

			By("without a note about the last edit, because its event is long in the log")
			cluster.Annotations = nil
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			save(asNow(), "")
			look()
			Expect(details("ClusterChanged", "actorUnknown")).To(And(ContainSubstring("the log may have the name already"), Not(ContainSubstring("not running"))))
			Expect(all()).To(Equal([]string{"ClusterRecordRefused", "WebhooksRecorded", actionEncrypted, "ClusterChanged"}))

			By("going on as before afterwards")
			away()
			look()
			Expect(all()).To(Equal([]string{"WebhooksMissing", "WebhooksRestored"}))
		})

		It("says that the record is gone, unless there is no log yet", func() {
			head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"}}
			_ = k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: head.Namespace}})
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, head))).To(Succeed())
			gone := func() {
				cluster.Status.Written, cluster.Status.Altered, cluster.Status.Monitoring = nil, nil, nil
				save(nil, "")
			}
			away()
			gone()
			look()
			Expect(all()).To(Equal([]string{"ClusterCreated", "WebhooksRecorded", actionEncrypted}))

			head.Data = map[string]string{"head": `{"chain":"c","seq":1,"hash":"h","began":"2026-01-01T00:00:00Z"}`}
			Expect(k8sClient.Create(ctx, head)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, head)).To(Succeed()) })
			gone()
			look()
			Expect(log.GetEvents()[0].Action).To(Equal("ClusterRecordMissing"))
			log.Events = nil
			look()
			Expect(all()).To(BeEmpty())

			By("refusing what is left if somebody took away only a part of it")
			save(nil, "")
			look()
			Expect(log.GetEvents()[0].Action).To(Equal("ClusterRecordRefused"))
		})

		It("shows the gap also after an old record of chorister itself was put back", func() {
			old, seal := cluster.Status.Audited.DeepCopy(), cluster.Status.Seal
			for range 2 {
				away()
				save(old, seal)
				look()
				Expect(all()).To(Equal([]string{"WebhooksMissing", "WebhooksRestored"}))
			}

			By("naming a rule that wasn't on record yet, as with a new version of chorister")
			cluster.Status.Audited.Facts = slices.DeleteFunc(cluster.Status.Audited.Facts, func(fact string) bool { return strings.Contains(fact, mutating) })
			sealRecord(cluster)
			save(cluster.Status.Audited, cluster.Status.Seal)
			look()
			Expect(details("WebhooksUpdated", "rules")).To(Equal(mutating + " (new)"))
			log.Events = nil

			By("also if it is from its first moment, when the rules weren't in it yet")
			old.Facts = nil
			cluster.Status.Audited = old.DeepCopy()
			sealRecord(cluster)
			first := cluster.Status.Seal
			away()
			save(old, first)
			look()
			Expect(details("WebhooksRecorded", "notBefore")).To(BeEmpty(), "chorister was away")
			Expect(all()).To(Equal([]string{"WebhooksRecorded", actionEncrypted}))
			save(old, first)
			look()
			Expect(details("WebhooksRecorded", "notBefore")).NotTo(BeEmpty())
		})
	})

	It("are put right at once when somebody changes them, and called a gap when no update explains it", func() {
		ignoreFailures("Validating")
		Expect(look().RequeueAfter).To(Equal(settlingTime / 3))
		Expect(state().Status).To(Equal(metav1.ConditionFalse))
		Expect(guard.putBack(ctx)).To(Succeed())
		hooks := get("Validating").Object["webhooks"].([]any)
		Expect(hooks[len(hooks)-1].(map[string]any)["failurePolicy"]).To(Equal("Fail"), "the one that ignoreFailures changed")
		look()
		Expect(state().Status).To(Equal(metav1.ConditionUnknown), "it isn't clear yet what this was")
		Expect(events()).To(BeEmpty())
		later := func(by time.Duration) {
			seen := r.seen[cluster.Name+"/"+conditionWebhooks]
			seen.wrong = seen.wrong.Add(-by)
			r.seen[cluster.Name+"/"+conditionWebhooks] = seen
		}

		By("waiting longer while a new controller is being started, but not for ever")
		deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: "chorister-controller-manager"},
			Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "b"}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: "a"}}}}}}
		Expect(k8sClient.Create(ctx, deployment)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, deployment)).To(Succeed()) })
		later(settlingTime)
		look()
		Expect(events()).To(BeEmpty())
		later(rolloutTime)
		look()
		Expect(details("WebhooksMissing", "client")).To(MatchRegexp(`^\S+ at 20`))
		Expect(events()).To(Equal([]string{"WebhooksMissing: " + validating + " was changed 2 times, and is as it should be again", "WebhooksRestored: "}))
		Expect(state().Status).To(Equal(metav1.ConditionTrue))
	})

	It("aren't mistaken for a new certificate or a new version of chorister", func() {
		By("renewing the certificate")
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: Namespace(), Name: webhookcert.SecretName}, secret)).To(Succeed())
		secret.Data[webhookcert.CAKey] = certificates[1]
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		look() // between the Secret and the configurations
		Expect(events()).To(BeEmpty())
		Expect(guard.putBack(ctx)).To(Succeed())
		look()
		Expect(state().Status).To(Equal(metav1.ConditionTrue), state().Message)
		restart()
		look()
		Expect(events()).To(BeEmpty())

		By("trusting somebody else's certificate for a moment")
		o := get("Validating")
		admission.Trust(o, bundle(string(certificates[0])))
		Expect(c.Update(ctx, o)).To(Succeed())
		restart()
		look()
		Expect(events()).To(Equal([]string{"WebhooksMissing: " + validating + " trusts another certificate than that of chorister"}))
		Expect(guard.putBack(ctx)).To(Succeed())
		look()
		Expect(events()).To(Equal([]string{"WebhooksRestored: "}))

		By("starting a version of chorister that ships others")
		_, record, _ := readRuleFact(ruleFact + "K n u 1 v t a")
		for i, fact := range cluster.Status.Audited.Facts {
			if name, was, ok := readRuleFact(fact); ok {
				record = was
				record.version = "older"
				record.generation--
				cluster.Status.Audited.Facts[i] = record.fact(name)
			}
		}
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		restart()
		look()
		Expect(events()).To(Equal([]string{"WebhooksUpdated: " + mutating + " (once); " + validating + " (once)"}))
		Expect(state().Status).To(Equal(metav1.ConditionTrue))
	})

	It("count as off if this controller doesn't answer them", func() {
		r = &ChoClusterReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log, WebhooksOff: true}
		look()
		Expect(state().Status).To(Equal(metav1.ConditionFalse))
		Expect(events()).To(Equal([]string{"WebhooksMissing: this controller runs with ENABLE_WEBHOOKS=false and doesn't answer"}))
		restart()
		look()
		Expect(events()).To(Equal([]string{"WebhooksRestored: "}))
	})
})

var _ = Describe("The kinds of chorister", func() {
	const name = "choapplications.chorister.dev"
	var (
		log     *audit.MemoryLogger
		cluster *choristerv1alpha1.ChoCluster
		r       *ChoClusterReconciler
		direct  client.Client
	)
	look := func() {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
	}
	state := func() metav1.Condition {
		return *meta.FindStatusCondition(cluster.Status.Conditions, conditionSchemas)
	}
	events := func() (found []audit.Event) {
		for _, e := range log.GetEvents() {
			if strings.HasPrefix(e.Action, "Schemas") {
				found = append(found, e)
			}
		}
		log.Events = nil
		return found
	}
	get := func() *unstructured.Unstructured {
		kind := &unstructured.Unstructured{}
		kind.SetGroupVersionKind(admission.SchemaKind)
		ExpectWithOffset(1, direct.Get(ctx, client.ObjectKey{Name: name}, kind)).To(Succeed())
		return kind
	}
	tamper := func() {
		kind := get()
		version := kind.Object["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
		Expect(unstructured.SetNestedField(version, "nobody wrote this", "schema", "openAPIV3Schema", "properties", "spec", "properties", "policy", "properties", "nobody", "default")).To(Succeed())
		Expect(unstructured.SetNestedField(version, "string", "schema", "openAPIV3Schema", "properties", "spec", "properties", "policy", "properties", "nobody", "type")).To(Succeed())
		Expect(direct.Update(ctx, kind, client.FieldOwner("kubectl-edit"))).To(Succeed())
	}

	BeforeEach(func() {
		var err error
		direct, err = client.New(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		log = &audit.MemoryLogger{}
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("schemas%d", time.Now().UnixNano()), Namespace: "default"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		guard := &SchemaGuard{Client: direct}
		DeferCleanup(func() {
			Expect(guard.putBack(ctx)).To(Succeed())
			deleteCluster(cluster)
		})
		r = &ChoClusterReconciler{Client: direct, Scheme: direct.Scheme(), AuditLogger: log, Schemas: guard}
		for range 3 {
			look()
		}
		Expect(state().Status).To(Equal(metav1.ConditionTrue), state().Message)
		Expect(events()).To(ConsistOf(HaveField("Action", "SchemasRecorded")))
	})

	It("are put right when somebody changes one, and it is on record which and what", func() {
		tamper()
		look()
		Expect(fmt.Sprint(get().Object)).NotTo(ContainSubstring("nobody wrote this"))
		Expect(state().Status).To(Equal(metav1.ConditionUnknown), "it could be another version of chorister")
		seen := r.seen[cluster.Name+"/"+conditionSchemas]
		seen.wrong = seen.wrong.Add(-settlingTime)
		r.seen[cluster.Name+"/"+conditionSchemas] = seen
		look()
		found := events()
		Expect(found).To(HaveLen(2))
		Expect(found[0].Action).To(Equal("SchemasMissing"))
		Expect(found[0].Details["problems"]).To(Equal("CustomResourceDefinition " + name + " was changed 2 times, and is as it should be again"))
		Expect(found[0].Details["client"]).To(MatchRegexp(`^kubectl-edit at \S+ in ` + name + `: versions\[0\]\.schema\S+policy\.properties\.nobody is new: \{"default":"nobody wrote this","type":"string"\}$`))
		Expect(found[1].Action).To(Equal("SchemasRestored"))
		Expect(state().Status).To(Equal(metav1.ConditionTrue))
	})

	It("show a change that somebody undid while chorister was away", func() {
		before := get()
		tamper()
		undone := get()
		undone.Object["spec"] = before.Object["spec"]
		Expect(direct.Update(ctx, undone)).To(Succeed())
		r = &ChoClusterReconciler{Client: direct, Scheme: direct.Scheme(), AuditLogger: log, Schemas: &SchemaGuard{Client: direct}}
		look()
		found := events()
		Expect(found).To(HaveLen(2))
		Expect(found[0].Details["problems"]).To(ContainSubstring(name + " was changed 2 times"))
		Expect(found[0].Details["notBefore"]).NotTo(BeEmpty())
	})

	It("get no record while the API server drops its seal", func() {
		set, err := kubernetes.NewForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		r.Schemas = &SchemaGuard{Client: direct, Gate: NewSchemaGate(direct, set.Discovery().RESTClient())}
		kind := &unstructured.Unstructured{}
		kind.SetGroupVersionKind(admission.SchemaKind)
		Expect(direct.Get(ctx, client.ObjectKey{Name: "choclusters.chorister.dev"}, kind)).To(Succeed())
		version := kind.Object["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
		unstructured.RemoveNestedField(version, "schema", "openAPIV3Schema", "properties", "status", "properties", "seal")
		Expect(direct.Update(ctx, kind)).To(Succeed())
		revision, seal := cluster.Status.Audited.Revision, cluster.Status.Seal
		try := func() error {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			return err
		}
		Expect(try()).To(MatchError(ContainSubstring("does not serve ChoCluster.status.seal")))
		Eventually(try, 30*time.Second, 200*time.Millisecond).Should(Succeed(), "it was put right")
		for _, e := range log.GetEvents() {
			Expect(e.Action).NotTo(HavePrefix("ClusterRecord"), "chorister wrote it, and the API server left the seal out")
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		Expect(cluster.Status.Audited.Revision).To(BeNumerically(">=", revision))
		Expect(seal).NotTo(BeEmpty())
		key := cluster.Name + "/" + conditionSchemas
		seen := r.seen[key]
		seen.wrong = seen.wrong.Add(-settlingTime)
		r.seen[key] = seen
		look()
		found := events()
		Expect(found).To(HaveExactElements(HaveField("Action", "SchemasMissing"), HaveField("Action", "SchemasRestored")), "nobody is accused, and the evidence has the gap")
		Expect(found[0].Details["problems"]).To(ContainSubstring("choclusters.chorister.dev was changed 2 times"))
	})

	It("are brought up to date by a new version, which is no part of a later gap", func() {
		tamper()
		for i, fact := range cluster.Status.Audited.Facts {
			if ruleName, record, ok := readRuleFact(fact); ok && strings.HasSuffix(ruleName, name) {
				record.version, record.generation = "older", record.generation+1
				cluster.Status.Audited.Facts[i] = record.fact(ruleName)
			}
		}
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		look()
		found := events()
		Expect(found).To(ConsistOf(HaveField("Action", "SchemasUpdated")))
		Expect(found[0].Details["rules"]).To(Equal("CustomResourceDefinition " + name + " (once)"))
		Expect(r.Schemas.changes.take()).To(BeEmpty())
	})

	It("don't count what the API server itself writes about them", func() {
		kind := get()
		conditions, _, _ := unstructured.NestedSlice(kind.Object, "status", "conditions")
		conditions[0].(map[string]any)["message"] = "somebody else says so"
		Expect(unstructured.SetNestedSlice(kind.Object, conditions, "status", "conditions")).To(Succeed())
		Expect(direct.Status().Update(ctx, kind)).To(Succeed())
		look()
		Expect(events()).To(BeEmpty())
		Expect(state().Status).To(Equal(metav1.ConditionTrue))
	})
})
