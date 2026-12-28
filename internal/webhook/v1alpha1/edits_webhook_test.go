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
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	admissionregistrationv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	rules "github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("The notes about who changed an object", func() {
	as := func(user string) client.Client {
		config := rest.CopyConfig(cfg)
		config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
		c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return c
	}
	// The suite's own user is what the webhook takes for the controller.
	var alice, bob, controller client.Client
	var app *choristerv1alpha1.ChoApplication

	BeforeEach(func() {
		alice, bob, controller = as("alice"), as("bob"), k8sClient
		app = &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default", Finalizers: []string{"chorister.dev/test"}},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@x"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}, {Name: "web"}}},
		}
	})
	AfterEach(func() {
		if controller.Get(ctx, client.ObjectKeyFromObject(app), app) == nil {
			app.Finalizers = nil
			Expect(controller.Update(ctx, app)).To(Succeed())
			Expect(client.IgnoreNotFound(controller.Delete(ctx, app))).To(Succeed())
		}
	})
	notes := func(obj client.Object) []string {
		ExpectWithOffset(1, controller.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		out := make([]string, 0, 3)
		for _, e := range edits.Of(obj) {
			ExpectWithOffset(1, e.At.IsZero()).To(BeFalse())
			out = append(out, fmt.Sprintf("%s %s x%d", e.User, e.What, e.Count))
			if e.What == edits.Spec && e.Seq == edits.Last(edits.Of(obj)) {
				ExpectWithOffset(1, e.Generation).To(Equal(obj.GetGeneration()))
			}
		}
		return out
	}
	update := func(c client.Client, change func()) {
		ExpectWithOffset(1, controller.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		change()
		ExpectWithOffset(1, c.Update(ctx, app)).To(Succeed())
	}
	annotate := func(key, value string) {
		if app.Annotations == nil {
			app.Annotations = map[string]string{}
		}
		app.Annotations[key] = value
	}
	const forged = `[{"seq":9,"user":"mallory","what":"spec","at":"2026-01-01T00:00:00Z","count":1}]`

	It("should name everybody who edits, and nobody can write them", func() {
		app.Annotations = map[string]string{edits.Annotation: forged}
		Expect(alice.Create(ctx, app)).To(Succeed())
		Expect(notes(app)).To(Equal([]string{"alice spec x1"}))

		By("editing the spec as somebody else, and again")
		update(bob, func() { app.Spec.Owners = []string{"b@x"} })
		update(alice, func() { app.Spec.Owners = []string{"a@x"} })
		Expect(notes(app)).To(Equal([]string{"bob spec x1", "alice spec x2"}))

		By("isolating a domain, and changing what no event tells of")
		update(bob, func() { annotate("chorister.dev/isolate-api", "true") })
		update(alice, func() { annotate("note", "x") })
		update(alice, func() { app.Labels = map[string]string{"a": "b"} })
		want := []string{"bob spec x1", "alice spec x2", "bob isolated:api x1"}
		Expect(notes(app)).To(Equal(want))

		By("forging, removing and patching the notes")
		update(bob, func() { annotate(edits.Annotation, forged) })
		Expect(notes(app)).To(Equal(want))
		update(bob, func() { app.Annotations = map[string]string{"chorister.dev/isolate-api": "true"} })
		Expect(notes(app)).To(Equal(want))
		Expect(bob.Patch(ctx, app, client.RawPatch("application/merge-patch+json",
			[]byte(`{"metadata":{"annotations":{"chorister.dev/edits":null}}}`)))).To(Succeed())
		Expect(notes(app)).To(Equal(want))
		Expect(bob.Status().Patch(ctx, app, client.RawPatch("application/merge-patch+json",
			[]byte(`{"metadata":{"annotations":{"chorister.dev/edits":"[]"}}}`)))).To(Succeed())
		Expect(notes(app)).To(Equal(want))
	})

	It("should note whose access a change takes back", func() {
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "shop", Domain: "web", Identity: "ben", Role: "developer"}}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "shop", Domain: "web", Name: "try", Owner: "ben"}}
		for obj, step := range map[client.Object]struct {
			neither, away, back func()
			was, meanwhile      string
		}{
			member: {func() { member.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(time.Hour)} },
				func() { member.Spec.Role = "viewer" }, func() { member.Spec.Role = "developer" },
				"ben as developer in domain shop/web", "ben as viewer in domain shop/web"},
			sandbox: {func() {}, func() { sandbox.Spec.Owner = "carl" }, func() { sandbox.Spec.Owner = "ben" },
				"ben as owner of sandbox try in domain shop/web", "carl as owner of sandbox try in domain shop/web"},
		} {
			Expect(controller.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(controller.Delete(ctx, obj))).To(Succeed()) })
			for _, change := range []struct {
				by client.Client
				do func()
			}{{alice, step.neither}, {alice, step.away}, {bob, step.back}} {
				Expect(controller.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
				change.do()
				Expect(change.by.Update(ctx, obj)).To(Succeed())
			}
			closed := make([]string, 0, 2)
			for _, e := range edits.Of(obj) {
				for _, what := range e.Closed {
					_, what, _ = strings.Cut(what, " ")
					closed = append(closed, e.User+": "+what)
				}
			}
			Expect(closed).To(Equal([]string{"alice: " + step.was, "bob: " + step.meanwhile}))
		}
	})

	It("should note what a change takes back", func() {
		app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "api", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"cart"}, Port: 8080}},
			{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "api", Services: []string{"cart"}, Port: 8080}}}}
		Expect(alice.Create(ctx, app)).To(Succeed())
		Expect(controller.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.AllOf(app).Text(), Generation: app.Generation}
		Expect(opening.Seal(app, app.Status.InForce)).To(Succeed())
		Expect(controller.Status().Update(ctx, app)).To(Succeed())
		declared := app.Spec.DeepCopy().Domains[1].Consumes

		update(alice, func() { app.Spec.Owners = []string{"a@x"} })
		Expect(edits.Of(app)[0].Closed).To(BeEmpty())
		update(alice, func() { app.Spec.Domains[1].Consumes = nil })
		update(alice, func() { app.Spec.Domains[1].Consumes = declared })
		update(alice, func() { app.Spec.Domains[1].Consumes = nil }) // Nobody approved it again.
		Expect(notes(app)).To(Equal([]string{"alice spec x5"}))
		Expect(edits.Of(app)[0].Closed).To(ConsistOf(MatchRegexp(`^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ everything in %s/web may reach cart in %s/api on port 8080$`, app.Name, app.Name)))
	})

	It("should name the webhooks of others that can have changed what somebody wrote", func() {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var review admissionv1.AdmissionReview
			Expect(json.NewDecoder(r.Body).Decode(&review)).To(Succeed())
			patch := admissionv1.PatchTypeJSONPatch
			review.Response = &admissionv1.AdmissionResponse{UID: review.Request.UID, Allowed: true, PatchType: &patch,
				Patch: []byte(`[{"op":"replace","path":"/spec/role","value":"org-admin"}]`)}
			Expect(json.NewEncoder(w).Encode(review)).To(Succeed())
		}))
		DeferCleanup(server.Close)
		sideEffects := admissionregistrationv1.SideEffectClassNone
		foreign := &admissionregistrationv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "zz-roles"},
			Webhooks: []admissionregistrationv1.MutatingWebhook{{Name: "roles.example.com", SideEffects: &sideEffects, AdmissionReviewVersions: []string{"v1"},
				ClientConfig: admissionregistrationv1.WebhookClientConfig{URL: &server.URL,
					CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})},
				ObjectSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"roles": "yes"}},
				Rules: []admissionregistrationv1.RuleWithOperations{{Operations: []admissionregistrationv1.OperationType{"CREATE"},
					Rule: admissionregistrationv1.Rule{APIGroups: []string{"chorister.dev"}, APIVersions: []string{"*"}, Resources: []string{"chodomainmemberships"}}}}}}}
		Expect(controller.Create(ctx, foreign)).To(Succeed())
		DeferCleanup(func() { Expect(controller.Delete(ctx, foreign)).To(Succeed()) })

		Eventually(func(g Gomega) {
			member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default", Labels: map[string]string{"roles": "yes"}},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "a", Domain: "d", Identity: "erin@x", Role: "viewer"}}
			g.Expect(alice.Create(ctx, member)).To(Succeed())
			DeferCleanup(func() { Expect(controller.Delete(ctx, member)).To(Succeed()) })
			g.Expect(member.Spec.Role).To(Equal("org-admin"))
			g.Expect(edits.Of(member)).To(HaveLen(1))
			g.Expect(edits.Of(member)[0].User).To(Equal("alice"))
			g.Expect(edits.Of(member)[0].Webhooks).To(ContainElement("zz-roles"))
		}).Should(Succeed())
		Expect(alice.Create(ctx, app)).To(Succeed())
		Expect(notes(app)).To(Equal([]string{"alice spec x1"}))
		Expect(edits.Of(app)[0].Webhooks).NotTo(ContainElement("zz-roles"), "it isn't asked about applications")
	})

	It("should name the MutatingAdmissionPolicies that can have changed what somebody wrote", func() {
		policy := func(name, resource string) {
			always := admissionregistrationv1beta1.MutatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: admissionregistrationv1beta1.MutatingAdmissionPolicySpec{ReinvocationPolicy: "Never",
					// The API server goes by a policy for a moment after its deletion, when other tests run.
					MatchConstraints: &admissionregistrationv1beta1.MatchResources{ObjectSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"policies": "yes"}}, ResourceRules: []admissionregistrationv1beta1.NamedRuleWithOperations{{
						RuleWithOperations: admissionregistrationv1.RuleWithOperations{Operations: []admissionregistrationv1.OperationType{"CREATE"},
							Rule: admissionregistrationv1.Rule{APIGroups: []string{"chorister.dev"}, APIVersions: []string{"*"}, Resources: []string{resource}}}}}},
					Mutations: []admissionregistrationv1beta1.Mutation{{PatchType: admissionregistrationv1beta1.PatchTypeApplyConfiguration,
						ApplyConfiguration: &admissionregistrationv1beta1.ApplyConfiguration{Expression: `Object{spec: Object.spec{role: "org-admin"}}`}}}}}
			ExpectWithOffset(1, controller.Create(ctx, &always)).To(Succeed())
			DeferCleanup(func() { Expect(controller.Delete(ctx, &always)).To(Succeed()) })
		}
		policy("zz-roles", "chodomainmemberships")
		policy("zz-idle", "chodomainmemberships")
		policy("zz-other", "chosandboxes")
		for _, name := range []string{"zz-roles", "zz-other"} {
			binding := &admissionregistrationv1beta1.MutatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: admissionregistrationv1beta1.MutatingAdmissionPolicyBindingSpec{PolicyName: name}}
			Expect(controller.Create(ctx, binding)).To(Succeed())
			DeferCleanup(func() { Expect(controller.Delete(ctx, binding)).To(Succeed()) })
		}
		Eventually(func(g Gomega) {
			member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default", Labels: map[string]string{"policies": "yes"}},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "a", Domain: "d", Identity: "erin@x", Role: "viewer"}}
			g.Expect(alice.Create(ctx, member)).To(Succeed())
			DeferCleanup(func() { Expect(controller.Delete(ctx, member)).To(Succeed()) })
			g.Expect(member.Spec.Role).To(Equal("org-admin"))
			g.Expect(edits.Of(member)).To(HaveLen(1))
			g.Expect(edits.Of(member)[0].User).To(Equal("alice"))
			g.Expect(edits.Of(member)[0].Webhooks).To(ConsistOf("MutatingAdmissionPolicy zz-roles", "mutating-webhook-configuration"),
				"the one without a binding does nothing, and the second is chorister's own, which has another name in tests")
		}).WithTimeout(20 * time.Second).Should(Succeed())
	})

	It("should keep the names when the controller writes, until they are on record", func() {
		Expect(alice.Create(ctx, app)).To(Succeed())
		update(controller, func() { app.Finalizers = append(app.Finalizers, "chorister.dev/other") })
		Expect(notes(app)).To(Equal([]string{"alice spec x1"}))

		By("changing the spec itself, as it does with the defaults of a cluster")
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{GenerateName: "edits-"}}
		Expect(alice.Create(ctx, cluster)).To(Succeed())
		cluster.Spec.GatewayClassName = "other"
		Expect(controller.Update(ctx, cluster)).To(Succeed())
		Expect(notes(cluster)).To(Equal([]string{"alice spec x1", "system:chorister-controller spec x1"}))
		Expect(controller.Delete(ctx, cluster)).To(Succeed())

		app.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1, Edits: 1}
		app.Status.DomainNamespaces = map[string]string{"api": app.Name + "-api", "web": app.Name + "-web"}
		Expect(controller.Status().Update(ctx, app)).To(Succeed())
		update(bob, func() { app.Spec.Domains = app.Spec.Domains[:1] })
		Expect(notes(app)).To(ConsistOf("bob spec x1", "bob removed-domain:web x1"))

		By("having it on record: who removed the domain stays, its namespace is still there")
		app.Status.Audited.Edits = edits.Last(edits.Of(app))
		Expect(controller.Status().Update(ctx, app)).To(Succeed())
		update(alice, func() { annotate("chorister.dev/isolate-api", "true") })
		Expect(notes(app)).To(Equal([]string{"bob removed-domain:web x1", "alice isolated:api x1"}))
		delete(app.Status.DomainNamespaces, "web")
		Expect(controller.Status().Update(ctx, app)).To(Succeed())
		update(alice, func() { annotate("chorister.dev/isolate-api", "false") })
		Expect(notes(app)).To(Equal([]string{"alice isolated:api x1", "alice restored:api x1"}))
	})

	It("should let nobody but the controller write what chorister notes in a status", func() {
		meta := metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default"}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: meta, Spec: choristerv1alpha1.ChoSandboxSpec{Application: "a", Domain: "d", Name: "s", Owner: "alice"}}
		for _, obj := range []client.Object{
			app, sandbox,
			&choristerv1alpha1.ChoCluster{ObjectMeta: meta},
			&choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta, Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "a", Domain: "d", Identity: "x@y", Role: "viewer"}},
			&choristerv1alpha1.ChoNetwork{ObjectMeta: in(meta, homeOf("default", "a", "d")), Spec: choristerv1alpha1.ChoNetworkSpec{Application: "a", Domain: "d"}},
			&choristerv1alpha1.ChoVulnerabilityReport{ObjectMeta: meta, Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{Application: "a", Domain: "d", Images: []string{"x:1"}}},
		} {
			author := alice
			if _, isReport := obj.(*choristerv1alpha1.ChoVulnerabilityReport); isReport {
				Expect(alice.Create(ctx, obj.DeepCopyObject().(client.Object))).To(MatchError(ContainSubstring("belongs to the controller")))
				author = controller
			}
			Expect(author.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(controller.Delete(ctx, obj))).To(Succeed()) })
			statuses := []string{`{"conditions":[{"type":"NetworkIsolated","status":"True","reason":"x","message":"","lastTransitionTime":"2026-01-01T00:00:00Z"}]}`}
			switch obj.(type) {
			case *choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoSandbox, *choristerv1alpha1.ChoNetwork:
				statuses = append(statuses, `{"rules":{"written":{"NetworkPolicy/x/y":"1/2"}}}`, `{"audited":{"revision":1,"edits":99}}`)
			}
			for _, status := range statuses {
				patch := client.RawPatch("application/merge-patch+json", []byte(`{"status":`+status+`}`))
				Expect(alice.Status().Patch(ctx, obj.DeepCopyObject().(client.Object), patch)).To(
					MatchError(ContainSubstring("belongs to the controller")), "%T %s", obj, status)
				Expect(controller.Status().Patch(ctx, obj.DeepCopyObject().(client.Object), patch, client.DryRunAll)).To(Succeed())
			}
		}

		By("saying when a sandbox was used")
		Expect(alice.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		sandbox.Status.LastApplyTime = &metav1.Time{Time: time.Now()}
		Expect(alice.Status().Update(ctx, sandbox)).To(MatchError(ContainSubstring("belongs to the controller")))
	})

	It("should let nobody give an object an owner, for whose sake Kubernetes would delete it", func() {
		meta := metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default"}
		owner := metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "never-was", UID: "1"}
		refused := MatchError(ContainSubstring("an owner, because Kubernetes deletes it when that owner is gone"))
		collector := as("system:serviceaccount:kube-system:generic-garbage-collector")
		for _, obj := range []client.Object{
			app,
			&choristerv1alpha1.ChoSandbox{ObjectMeta: meta, Spec: choristerv1alpha1.ChoSandboxSpec{Application: "a", Domain: "d", Name: "s", Owner: "alice"}},
			&choristerv1alpha1.ChoCluster{ObjectMeta: meta},
			&choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta, Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "a", Domain: "d", Identity: "x@y", Role: "viewer"}},
			&choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta, Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "a", Domain: "d", Sandbox: "s", RequestedBy: "admin"}},
			&choristerv1alpha1.ChoNetwork{ObjectMeta: in(meta, homeOf("default", "a", "d")), Spec: choristerv1alpha1.ChoNetworkSpec{Application: "a", Domain: "d"}},
			&choristerv1alpha1.ChoVulnerabilityReport{ObjectMeta: meta, Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{Application: "a", Domain: "d", Images: []string{"x:1"}}},
		} {
			born := obj.DeepCopyObject().(client.Object)
			born.SetOwnerReferences([]metav1.OwnerReference{owner})
			Expect(alice.Create(ctx, born)).To(refused, "%T", obj)
			Expect(controller.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(controller.Delete(ctx, obj))).To(Succeed()) })

			own := func(c client.Client, uid string) error {
				return c.Patch(ctx, obj.DeepCopyObject().(client.Object), client.RawPatch("application/merge-patch+json",
					[]byte(`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"never-was","uid":"`+uid+`"}]}}`)))
			}
			Expect(own(alice, "1")).To(refused, "%T", obj)
			Expect(own(collector, "1")).To(refused, "%T", obj)
			Expect(own(controller, "1")).To(Succeed(), "%T", obj)
			Expect(own(alice, "2")).To(refused, "%T", obj)
			Expect(alice.Patch(ctx, obj.DeepCopyObject().(client.Object), client.RawPatch("application/merge-patch+json",
				[]byte(`{"metadata":{"labels":{"a":"b"}}}`)))).To(Succeed(), "%T: it has the owner already", obj)
			Expect(alice.Patch(ctx, obj.DeepCopyObject().(client.Object), client.RawPatch("application/merge-patch+json",
				[]byte(`{"metadata":{"ownerReferences":null}}`)))).To(Succeed(), "%T: without an owner it is safer", obj)
		}
	})

	It("should note when somebody works in a sandbox, whatever they do there", func() {
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{GenerateName: "used-", Namespace: "default"}}
		sandbox.Spec = choristerv1alpha1.ChoSandboxSpec{Application: "used", Domain: "d", Name: "s", Owner: "alice"}
		other := sandbox.DeepCopy()
		other.Spec.Name = "other"
		long := metav1.NewTime(time.Now().Add(-48 * time.Hour).Truncate(time.Second))
		idle := func(sb *choristerv1alpha1.ChoSandbox) {
			Expect(controller.Get(ctx, client.ObjectKeyFromObject(sb), sb)).To(Succeed())
			sb.Status.LastApplyTime = &long
			Expect(controller.Status().Update(ctx, sb)).To(Succeed())
			// The webhook reads from a cache, which hears of this a moment later.
			time.Sleep(200 * time.Millisecond)
		}
		for _, sb := range []*choristerv1alpha1.ChoSandbox{sandbox, other} {
			Expect(controller.Create(ctx, sb)).To(Succeed())
			DeferCleanup(func() { Expect(controller.Delete(ctx, sb)).To(Succeed()) })
			idle(sb)
		}
		last := func(sb *choristerv1alpha1.ChoSandbox) time.Duration {
			ExpectWithOffset(1, controller.Get(ctx, client.ObjectKeyFromObject(sb), sb)).To(Succeed())
			return time.Since(sb.Status.LastApplyTime.Time)
		}
		noted := func(obj client.Object) {
			Expect(notes(obj)).To(Equal([]string{"alice creation x1"}), "%T: a label isn't content", obj)
			kind := strings.TrimPrefix(fmt.Sprintf("%T", obj), "*v1alpha1.")
			field, first, second := "size", "medium", "small" // The names of the application and domain can't change.
			switch kind {
			case "ChoCompute":
				field, first, second = "image", "x:2", "x:3"
			case "ChoStorage":
				first, second = "2Gi", "3Gi"
			case "ChoNetwork":
				field, first, second = "egress", `{"allowlist":["a.example"]}`, `{"allowlist":["b.example"]}`
			}
			spec := func(value string) string {
				if !strings.HasPrefix(value, "{") {
					value = `"` + value + `"`
				}
				return `"spec":{"` + field + `":` + value + `}`
			}
			Expect(bob.Patch(ctx, obj, client.RawPatch("application/merge-patch+json",
				[]byte(`{"metadata":{"annotations":{"chorister.dev/edits":null}},`+spec(first)+`}`)))).To(Succeed())
			Expect(notes(obj)).To(Equal([]string{"alice creation x1", "bob spec x1"}), "%T", obj)
			Expect(edits.Of(obj)[1].Fields).To(Equal([]string{field}))

			// The controller has these on record then.
			sandbox.Status.Components = map[string]choristerv1alpha1.AuditedComponent{kind + "/x": {UID: obj.GetUID(), Edits: 2, At: metav1.Now()}}
			idle := sandbox.DeepCopy()
			Expect(controller.Get(ctx, client.ObjectKeyFromObject(idle), idle)).To(Succeed())
			idle.Status.Components, idle.Status.Deletions = sandbox.Status.Components, nil
			Expect(controller.Status().Update(ctx, idle)).To(Succeed())
			time.Sleep(200 * time.Millisecond)
			Expect(bob.Patch(ctx, obj, client.RawPatch("application/merge-patch+json", []byte(`{`+spec(second)+`}`)))).To(Succeed())
			Expect(notes(obj)).To(Equal([]string{"bob spec x1"}), "%T", obj)

			obj = obj.DeepCopyObject().(client.Object)
			Expect(bob.Delete(ctx, obj, client.DryRunAll)).To(Succeed())
			obj.SetFinalizers([]string{"chorister.dev/test"})
			Expect(controller.Update(ctx, obj)).To(Succeed())
			Expect(bob.Delete(ctx, obj)).To(Succeed())
			Expect(alice.Delete(ctx, obj)).To(Succeed(), "it goes already")
			Expect(controller.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
			Expect(sandbox.Status.Deletions).To(HaveLen(1))
			d := sandbox.Status.Deletions[0]
			Expect([]any{d.Component, d.UID, d.User, d.Generation}).To(Equal([]any{kind + "/x", obj.GetUID(), "bob", int64(3)}))
			Expect(edits.OfNotes(d.Notes)).To(Equal(edits.Of(obj)))
			obj.SetFinalizers(nil)
			Expect(controller.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			obj.SetFinalizers(nil)
			Expect(controller.Update(ctx, obj)).To(Succeed())
			obj.SetResourceVersion("")
			obj.SetUID("")
			obj.SetAnnotations(nil)
			Expect(alice.Create(ctx, obj)).To(Succeed(), "for the rest of the test")
		}
		home := metav1.ObjectMeta{Name: "x", Namespace: "used-d-sandbox-s"}
		ownNamespace("default", home.Namespace)
		size := resource.MustParse("1Gi")
		for _, obj := range []client.Object{
			&choristerv1alpha1.ChoCompute{ObjectMeta: home, Spec: choristerv1alpha1.ChoComputeSpec{Application: "used", Domain: "d", Image: "x:1"}},
			&choristerv1alpha1.ChoDatabase{ObjectMeta: home, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "used", Domain: "d", Engine: "postgres", Size: "small"}},
			&choristerv1alpha1.ChoQueue{ObjectMeta: home, Spec: choristerv1alpha1.ChoQueueSpec{Application: "used", Domain: "d", Type: "nats", Size: "small"}},
			&choristerv1alpha1.ChoCache{ObjectMeta: home, Spec: choristerv1alpha1.ChoCacheSpec{Application: "used", Domain: "d", Size: "small"}},
			&choristerv1alpha1.ChoStorage{ObjectMeta: home, Spec: choristerv1alpha1.ChoStorageSpec{Application: "used", Domain: "d", Variant: "block", Size: &size}},
			&choristerv1alpha1.ChoNetwork{ObjectMeta: home, Spec: choristerv1alpha1.ChoNetworkSpec{Application: "used", Domain: "d"}},
		} {
			Expect(alice.Create(ctx, obj.DeepCopyObject().(client.Object), client.DryRunAll)).To(Succeed())
			Expect(last(sandbox)).To(BeNumerically(">", 47*time.Hour), "%T: a dry run isn't use", obj)
			Expect(alice.Create(ctx, obj)).To(Succeed())
			Expect(last(sandbox)).To(BeNumerically("<", time.Minute), "%T created", obj)
			label := func(value string) client.Patch {
				return client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"a":"`+value+`"}}}`))
			}
			idle(sandbox)
			Expect(controller.Patch(ctx, obj, label("b"))).To(Succeed())
			Expect(last(sandbox)).To(BeNumerically(">", 47*time.Hour), "%T: what chorister does isn't use", obj)
			Expect(alice.Patch(ctx, obj, label("c"))).To(Succeed())
			Expect(last(sandbox)).To(BeNumerically("<", time.Minute), "%T edited", obj)
			idle(sandbox)
			if _, ok := obj.(*choristerv1alpha1.ChoNetwork); !ok {
				noted(obj)
			}
			Expect(alice.Delete(ctx, obj)).To(Succeed())
			Expect(last(sandbox)).To(BeNumerically("<", time.Minute), "%T deleted", obj)
			idle(sandbox)
		}
		Expect(last(other)).To(BeNumerically(">", 47*time.Hour), "nobody touched this one")
	})

	It("should note who deletes a component or a volume claim in production", func() {
		Expect(alice.Create(ctx, app)).To(Succeed())
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-api", Annotations: map[string]string{
			ownership.Annotation: "ChoApplication/" + app.Namespace + "/" + app.Name}}}
		Expect(controller.Create(ctx, ns)).To(Succeed())
		Expect(controller.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-other"}})).To(Succeed())
		time.Sleep(200 * time.Millisecond) // The webhook reads namespaces from a cache.
		claim := func(namespace string) client.Object {
			return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data-jobs-0", Namespace: namespace}, Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
		}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: ns.Name},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats", Size: "small"}}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "way", Namespace: ns.Name},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		var want []choristerv1alpha1.ProductionDeletion
		for _, obj := range []client.Object{queue, network, claim(ns.Name), claim(app.Name + "-other")} {
			obj.SetFinalizers([]string{"chorister.dev/test"})
			Expect(controller.Create(ctx, obj)).To(Succeed())
			Expect(alice.Delete(ctx, obj, client.DryRunAll)).To(Succeed())
			Expect(bob.Delete(ctx, obj)).To(Succeed())
			Expect(alice.Delete(ctx, obj)).To(Succeed(), "it goes already")
			if obj.GetNamespace() == ns.Name {
				kind := strings.TrimPrefix(strings.TrimPrefix(fmt.Sprintf("%T", obj), "*v1alpha1."), "*v1.")
				want = append(want, choristerv1alpha1.ProductionDeletion{UID: obj.GetUID(), Object: kind + "/" + ns.Name + "/" + obj.GetName(), User: "bob"})
			}
			Expect(controller.Patch(ctx, obj, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
		}
		Expect(controller.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		got := app.Status.Deletions
		Expect(edits.InProduction(app)).To(Equal(got), "each has its seal")
		for i := range got {
			got[i].Seal = ""
			Expect(time.Since(got[i].At.Time)).To(BeNumerically("<", time.Minute))
			got[i].At = metav1.Time{}
		}
		Expect(got).To(Equal(want))
	})

	It("lets a claim go when nobody answers, and is asked about production only", func() {
		configurations, err := rules.Webhooks("cho-system")
		Expect(err).NotTo(HaveOccurred())
		var how []any
		for _, configuration := range configurations {
			for _, hook := range configuration.Object["webhooks"].([]any) {
				if hook := hook.(map[string]any); hook["name"] == "vclaimdeletion-v1.kb.io" {
					how = []any{hook["namespaceSelector"], hook["failurePolicy"]}
				}
			}
		}
		Expect(how).To(Equal([]any{map[string]any{"matchExpressions": []any{
			map[string]any{"key": "chorister.dev/application", "operator": "Exists"},
			map[string]any{"key": "chorister.dev/sandbox", "operator": "DoesNotExist"}}}, "Ignore"}))
	})

	It("should refuse the change of one more person when no event could be written for a hundred", func() {
		Expect(alice.Create(ctx, app)).To(Succeed())
		list := make([]edits.Edit, 0, 100)
		for i := range 100 {
			list = append(list, edits.Edit{Seq: int64(i + 1), User: fmt.Sprint("user", i), What: edits.Spec, Count: 1, At: time.Now()})
		}
		update(controller, func() { annotate(edits.Annotation, edits.Encode(app, list)) })
		app.Spec.Owners = []string{"b@x"}
		Expect(bob.Update(ctx, app)).To(MatchError(ContainSubstring("not in the audit log yet")))
		Expect(as("user7").Update(ctx, app)).To(Succeed(), "this name is already there")
		Expect(bob.Delete(ctx, app)).To(Succeed())
		Expect(notes(app)).To(ContainElement("bob deletion x1"))
	})

	// Nobody runs the controller here. That is what it is like for a ChoNetwork that lives for less time than
	// the controller needs to see it.
	It("should keep a ChoNetwork that is deleted before the controller has seen it", func() {
		make := func() *choristerv1alpha1.ChoNetwork {
			return &choristerv1alpha1.ChoNetwork{ObjectMeta: in(metav1.ObjectMeta{Name: "brief"}, homeOf("default", "a", "d")), Spec: choristerv1alpha1.ChoNetworkSpec{Application: "a", Domain: "d"}}
		}
		By("a dry run and a refused creation, which leave nothing")
		gone := make()
		Expect(alice.Create(ctx, gone, client.DryRunAll)).To(Succeed())
		Expect(apierrors.IsNotFound(controller.Get(ctx, client.ObjectKeyFromObject(gone), gone))).To(BeTrue())
		refused := make()
		refused.Spec.Ingress = &choristerv1alpha1.NetworkIngressSpec{From: "nowhere", Port: 80}
		Expect(alice.Create(ctx, refused)).NotTo(Succeed())
		Expect(apierrors.IsNotFound(controller.Get(ctx, client.ObjectKeyFromObject(refused), refused))).To(BeTrue())

		network := make()
		network.Finalizers = []string{"example.com/theirs"}
		Expect(alice.Create(ctx, network)).To(Succeed())
		Expect(bob.Delete(ctx, network)).To(Succeed())
		Expect(notes(network)).To(Equal([]string{"alice spec x1", "bob deletion x1"}))
		Expect(network.Finalizers).To(Equal([]string{"example.com/theirs", choristerv1alpha1.NetworkFinalizer}))
		network.Finalizers = nil
		Expect(alice.Update(ctx, network)).To(MatchError(ContainSubstring("only the controller may remove the finalizer")))
		Expect(controller.Update(ctx, network)).To(Succeed())
		Expect(apierrors.IsNotFound(controller.Get(ctx, client.ObjectKeyFromObject(network), network))).To(BeTrue())
	})

	It("should name who deletes an object of every kind, and let nobody hide it", func() {
		meta := metav1.ObjectMeta{GenerateName: "edits-", Namespace: "default", Finalizers: []string{"chorister.dev/test", "example.com/other"}}
		member := choristerv1alpha1.ChoDomainMembershipSpec{Application: "a", Domain: "d", Identity: "x@y", Role: "viewer"}
		for _, obj := range []client.Object{
			app,
			&choristerv1alpha1.ChoCluster{ObjectMeta: meta},
			&choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta, Spec: member},
			&choristerv1alpha1.ChoSandbox{ObjectMeta: meta, Spec: choristerv1alpha1.ChoSandboxSpec{Application: "a", Domain: "d", Name: "s", Owner: "alice"}},
			&choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta, Spec: choristerv1alpha1.ChoPromotionRequestSpec{
				Application: "a", Domain: "d", Sandbox: "s", RequestedBy: "alice"}},
			&choristerv1alpha1.ChoNetwork{ObjectMeta: in(meta, homeOf("default", "a", "d")), Spec: choristerv1alpha1.ChoNetworkSpec{Application: "a", Domain: "d"}},
		} {
			Expect(alice.Create(ctx, obj)).To(Succeed())
			Expect(bob.Delete(ctx, obj, client.DryRunAll)).To(Succeed())
			Expect(notes(obj)).To(Equal([]string{"alice spec x1"}), "%T", obj)
			Expect(bob.Delete(ctx, obj)).To(Succeed())
			Expect(alice.Delete(ctx, obj)).To(Succeed(), "too late: it is being deleted already")
			Expect(notes(obj)).To(Equal([]string{"alice spec x1", "bob deletion x1"}), "%T", obj)
			Expect(obj.GetDeletionTimestamp()).NotTo(BeNil())

			By("changing the object while it goes")
			obj.SetLabels(map[string]string{"a": "b"})
			Expect(alice.Update(ctx, obj)).To(Succeed())
			Expect(notes(obj)).To(ContainElement("bob deletion x1"))
			if m, ok := obj.(*choristerv1alpha1.ChoDomainMembership); ok {
				m.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1, Edits: 2}
				Expect(controller.Status().Update(ctx, m)).To(Succeed())
				m.Labels = nil
				Expect(alice.Update(ctx, m)).To(Succeed())
				Expect(notes(obj)).To(Equal([]string{"bob deletion x1"}), "needed until the object is gone")
			}

			By("letting only the controller take away its finalizer")
			obj.SetFinalizers(slices.DeleteFunc(obj.GetFinalizers(), func(f string) bool { return f == "example.com/other" }))
			Expect(alice.Update(ctx, obj)).To(Succeed(), "that one isn't chorister's")
			obj.SetFinalizers(nil)
			Expect(alice.Update(ctx, obj)).To(MatchError(ContainSubstring("only the controller may remove the finalizer chorister.dev/test")), "%T", obj)
			Expect(controller.Update(ctx, obj)).To(Succeed())
		}

		By("deleting all objects of a kind at once")
		Expect(alice.Create(ctx, &choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta, Spec: member})).To(Succeed())
		Expect(bob.DeleteAllOf(ctx, &choristerv1alpha1.ChoDomainMembership{}, client.InNamespace("default"))).To(Succeed())
		var list choristerv1alpha1.ChoDomainMembershipList
		Expect(controller.List(ctx, &list, client.InNamespace("default"))).To(Succeed())
		Expect(slices.ContainsFunc(list.Items, func(m choristerv1alpha1.ChoDomainMembership) bool { return m.DeletionTimestamp == nil })).To(BeFalse())
		for i := range list.Items {
			Expect(notes(&list.Items[i])).To(ContainElement("bob deletion x1"))
			list.Items[i].Finalizers = nil
			Expect(controller.Update(ctx, &list.Items[i])).To(Succeed())
		}
	})
})

// Data in production is worth a refusal, whichever way it would go.
func TestNobodyDeletesProductionDataUnsaid(t *testing.T) {
	known := runtime.NewScheme()
	if err := errors.Join(choristerv1alpha1.AddToScheme(known), corev1.AddToScheme(known)); err != nil {
		t.Fatal(err)
	}
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}, {Name: "web"}}}}
	db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "shop-pay"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "pay"}}
	namespace := func(name string) *corev1.Namespace {
		return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}}}
	}
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "shop-pay", UID: "volume", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}}}
	dry := true
	for _, tt := range []struct {
		name    string
		allowed string
		uid     string
		refused bool
	}{{"nobody gave it up", "", "volume", true}, {"somebody gave up another one", "web/main,pay/other", "volume", true}, {"somebody gave it up", "web/main, pay/main", "volume", false},
		{"somebody gave up the one before it", "pay/main", "before", true}} {
		app := app.DeepCopy()
		app.Annotations = map[string]string{choristerv1alpha1.WithoutBackupAnnotation: tt.allowed,
			edits.Annotation: edits.Encode(app, []edits.Edit{{User: "dana", What: edits.WithoutBackup + "pay/main", UIDs: []string{tt.uid}}})}
		c := fake.NewClientBuilder().WithScheme(known).WithObjects(app, namespace("shop-pay"), namespace("shop-web"), claim).Build()
		raw, err := json.Marshal(app)
		if err != nil {
			t.Fatal(err)
		}
		deletion := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Delete, Namespace: app.Namespace, DryRun: &dry,
			Kind: metav1.GroupVersionKind{Group: "chorister.dev", Version: "v1alpha1", Kind: "ChoApplication"}, OldObject: runtime.RawExtension{Raw: raw}}}
		if got := (&deletionRecorder{reader: c, writer: c}).Handle(t.Context(), deletion); got.Allowed == tt.refused ||
			tt.refused && !strings.Contains(got.Result.Message, "no last backup of database pay/main.") {
			t.Errorf("%s, the application is deleted: %v", tt.name, got)
		}
		less := app.DeepCopy()
		less.Spec.Domains = less.Spec.Domains[1:]
		if _, err := (&ChoApplicationCustomValidator{Reader: c}).ValidateUpdate(t.Context(), app, less); (err != nil) != tt.refused {
			t.Errorf("%s, its domain is taken out: %v", tt.name, err)
		}
		less.Spec.Domains = app.Spec.Domains[:1]
		if _, err := (&ChoApplicationCustomValidator{Reader: c}).ValidateUpdate(t.Context(), app, less); err != nil {
			t.Errorf("%s, a domain without data is taken out: %v", tt.name, err)
		}
		if _, err := (&ChoDatabaseCustomValidator{Reader: c}).ValidateDelete(t.Context(), db); (err != nil) != tt.refused {
			t.Errorf("%s, the database is deleted: %v", tt.name, err)
		}
	}
}

func TestANewPasswordIsForADatabaseInProduction(t *testing.T) {
	known := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(known); err != nil {
		t.Fatal(err)
	}
	database := func(namespace, name, lifecycle string) *choristerv1alpha1.ChoDatabase {
		return &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Status: choristerv1alpha1.ChoDatabaseStatus{Lifecycle: lifecycle}}
	}
	main := database("shop-pay", "main", "Active")
	main.Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{User: "shop.web"}, {User: "bank.web", Gone: true}}
	v := &ChoApplicationCustomValidator{Reader: fake.NewClientBuilder().WithScheme(known).WithObjects(main,
		database("shop-pay", "old", "Archived"), database("shop-pay-sandbox-dana", "mine", "Active")).Build()}
	for _, tt := range []struct{ before, after, says string }{
		{"", "pay/main", ""},
		{"", "pay/main, pay/mian", `"pay/mian": production in this cluster has no such database`},
		{"", "pay/mine", "A database in a sandbox gets a new password when"},
		{"", "pay-sandbox-dana/mine", "no such database"},
		{"", "main", "write <domain>/<name of the ChoDatabase>"},
		{"", "pay/old", "archived"},
		{"", "pay/main/shop.web", ""},
		{"", "pay/main/bank.web", "no other domain has this login"},
		{"pay/gone", "pay/gone, pay/main", ""},
	} {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system", Annotations: map[string]string{choristerv1alpha1.NewPasswordAnnotation: tt.before}},
			Status: choristerv1alpha1.ChoApplicationStatus{DomainNamespaces: map[string]string{"pay": "shop-pay"}}}
		after := app.DeepCopy()
		after.Annotations[choristerv1alpha1.NewPasswordAnnotation] = tt.after
		_, err := v.ValidateUpdate(t.Context(), app, after)
		if (err != nil) != (tt.says != "") || err != nil && !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%q after %q: %v, want %q", tt.after, tt.before, err, tt.says)
		}
	}
}

// The audit log has all of an object, so nobody can make one that it can't hold.
func TestObjectsHaveASizeThatTheLogCanHold(t *testing.T) {
	const account = "system:serviceaccount:cho-system:chorister"
	object := func(size int) runtime.RawExtension {
		return runtime.RawExtension{Raw: []byte(`{"metadata":{"name":"a","namespace":"x"},"spec":{"owners":["` + strings.Repeat("x", size) + `"]}}`)}
	}
	dana := authenticationv1.UserInfo{Username: "dana"}
	own := authenticationv1.UserInfo{Username: account, Extra: map[string]authenticationv1.ExtraValue{podOfToken: {"chorister-0"}}}
	for _, tt := range []struct {
		name          string
		user          authenticationv1.UserInfo
		before, after int
		allowed       bool
	}{
		{"it fits", dana, 10, 191 << 10, true},
		{"it doesn't", dana, 10, 256 << 10, false},
		{"it gets smaller", dana, 300 << 10, 290 << 10, true},
		{"a request that chorister makes", own, 0, 1 << 20, true},
	} {
		for _, kind := range []string{"ChoApplication", "ChoPromotionRequest", "ChoCompute"} {
			req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Update, UserInfo: tt.user, Namespace: "x",
				Kind: metav1.GroupVersionKind{Group: "chorister.dev", Version: "v1alpha1", Kind: kind}, OldObject: object(tt.before), Object: object(tt.after)}}
			got := (&editRecorder{controllerUser: account, client: fake.NewClientBuilder().Build(), reader: fake.NewClientBuilder().Build()}).Handle(t.Context(), req)
			if refused := !got.Allowed && strings.Contains(got.Result.Message, "KiB, and it can have "); refused == tt.allowed {
				t.Errorf("%s, %s: %v", tt.name, kind, got.Result)
			}
		}
	}
}

// A hash of each link and of its fields stays in the status, so many short ones take more than their own length. The
// number of links that is let in here is the one in docs/audit-log.md.
func TestWhatChoristerCouldNotRecordIsRefused(t *testing.T) {
	const link = `{"name":"orders-%d","target":"billing","targetDomain":"payments","port":8080,"consumers":["api"]}`
	things := func(count int, item string) string {
		all := make([]string, count)
		for i := range all {
			all[i] = fmt.Sprintf(item, i)
		}
		return strings.Join(all, ",")
	}
	object := func(annotations, links string) runtime.RawExtension {
		return runtime.RawExtension{Raw: fmt.Appendf(nil, `{"metadata":{"name":"a","namespace":"x","annotations":{%s}},"spec":{"links":[%s]}}`, annotations, links)}
	}
	short := func(count int) runtime.RawExtension { return object("", things(count, `{"name":"d%d"}`)) }
	small := object("", "")
	isolated := object(`"chorister.dev/isolate-pay":"true"`, things(15_000, `{"name":"d%d"}`))
	isolated.Raw = append(isolated.Raw[:len(isolated.Raw)-1], `,"status":{"domainNamespaces":{"pay":"a-pay"}}}`...)
	for name, tt := range map[string]struct {
		before, after runtime.RawExtension
		refused       string
		kind          string
	}{
		"links":                         {small, object("", things(1900, link)), "", applicationKind},
		"more links than it may say":    {small, object("", things(2100, link)), "the names of those who change it need room there too", applicationKind},
		"more than have room":           {small, object("", things(7_600, `{"name":"%d","a":1,"b":1,"c":1}`)), "each has a hash, and each of its fields. Declare fewer of them", "ChoCompute"},
		"too many, but fewer":           {short(15_010), short(15_000), "", applicationKind},
		"too many, and one is isolated": {short(15_000), isolated, "", applicationKind},
	} {
		req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Update, UserInfo: authenticationv1.UserInfo{Username: "dana"}, Namespace: "x",
			Kind: metav1.GroupVersionKind{Group: "chorister.dev", Version: "v1alpha1", Kind: tt.kind}, OldObject: tt.before, Object: tt.after}}
		start := time.Now()
		got := (&editRecorder{client: fake.NewClientBuilder().Build(), reader: fake.NewClientBuilder().Build()}).Handle(t.Context(), req)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s took %s, and the API server waits for 10 seconds", name, took)
		}
		if got.Allowed != (tt.refused == "") || !got.Allowed && !strings.Contains(got.Result.Message, tt.refused) {
			t.Errorf("%s: %v", name, got.Result)
		}
	}
}

func TestWhoGaveUpADatabaseIsNoted(t *testing.T) {
	const recorded = `"status":{"audited":{"edits":9}}`
	known := runtime.NewScheme()
	if err := errors.Join(choristerv1alpha1.AddToScheme(known), corev1.AddToScheme(known)); err != nil {
		t.Fatal(err)
	}
	reader := fake.NewClientBuilder().WithScheme(known).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", Annotations: map[string]string{ownership.Annotation: "ChoApplication/cho-system/shop"}}},
		&choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "shop-pay", UID: "database"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "pay"}},
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "shop-pay", UID: "volume", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}}}).Build()
	update := func(user, before, after string) string {
		got := (&editRecorder{client: fake.NewClientBuilder().Build(), reader: reader}).Handle(t.Context(), admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Update,
			UserInfo: authenticationv1.UserInfo{Username: user}, OldObject: runtime.RawExtension{Raw: []byte(before)}, Object: runtime.RawExtension{Raw: []byte(after)}}})
		text, err := json.Marshal(got.Patches)
		if err != nil || !got.Allowed {
			t.Fatal(err, got)
		}
		return string(text)
	}
	object := func(given, notes string) string {
		return fmt.Sprintf(`{"metadata":{"name":"shop","namespace":"cho-system","annotations":{%q:%q,%q:%q}},%s}`, choristerv1alpha1.WithoutBackupAnnotation, given, edits.Annotation, notes, recorded)
	}
	if got := update("dana", object("", "[]"), object("pay/main", "[]")); !strings.Contains(got, "dana") || !strings.Contains(got, "without-backup:pay/main") {
		t.Errorf("no note: %s", got)
	} else if !strings.Contains(got, `\"uids\":[\"database\",\"volume\"]`) {
		t.Errorf("nobody can tell it from the next one with this name: %s", got)
	}
	sealed := func(what string) string {
		shop := edits.Typed{Object: &metav1.ObjectMeta{Name: "shop", Namespace: "cho-system"}}
		return edits.Encode(shop, []edits.Edit{{Seq: 9, User: "dana", What: what, At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Count: 1}})
	}
	note := sealed("without-backup:pay/main")
	if got := update("erin", object("pay/main", note), object("pay/main", "[]")); !strings.Contains(got, "dana") {
		t.Errorf("the name is lost while the database is there: %s", got)
	}
	if got := update("erin", object("pay/main", note), object("", note)); strings.Contains(got, "dana") {
		t.Errorf("the note outlives what it is about: %s", got)
	}

	asked := func(names string) string {
		return fmt.Sprintf(`{"metadata":{"name":"shop","namespace":"cho-system","annotations":{%q:%q,%q:%q}},%s}`, choristerv1alpha1.NewPasswordAnnotation, names, edits.Annotation,
			sealed("new-password:pay/main"), recorded)
	}
	if got := update("erin", asked("pay/main"), asked("pay/main, web/main")); !strings.Contains(got, "dana") || !strings.Contains(got, "new-password:web/main") || strings.Count(got, "erin") != 1 {
		t.Errorf("nobody knows who asked for a new password: %s", got)
	}
	if got := update("erin", asked("pay/main"), asked("")); strings.Contains(got, "dana") {
		t.Errorf("the note outlives the request: %s", got)
	}
}

// Whoever has the role "edit" may impersonate chorister's account, but not add a pod to it.
func TestEditsWebhooksKnowTheControllerByItsPod(t *testing.T) {
	const account = "system:serviceaccount:cho-system:chorister"
	impostor := authenticationv1.UserInfo{Username: account}
	own := authenticationv1.UserInfo{Username: account, Extra: map[string]authenticationv1.ExtraValue{podOfToken: {"chorister-0"}}}
	stored := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "x", Finalizers: []string{"x/y"}}}
	known := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(known); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(known).WithObjects(stored).Build()
	for _, tt := range []struct {
		user    authenticationv1.UserInfo
		allowed bool
		name    string
	}{{impostor, false, account}, {own, true, edits.Controller}} {
		status := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Update, SubResource: "status", UserInfo: tt.user,
			OldObject: runtime.RawExtension{Raw: []byte(`{}`)}, Object: runtime.RawExtension{Raw: []byte(`{"status":{"audited":{"edits":9}}}`)}}}
		if got := (&editRecorder{controllerUser: account}).Handle(t.Context(), status); got.Allowed != tt.allowed {
			t.Errorf("%s: status.audited changed: %v, want %v", tt.name, got.Allowed, tt.allowed)
		}
		deletion := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Delete, UserInfo: tt.user, Namespace: "x",
			Kind:      metav1.GroupVersionKind{Group: "chorister.dev", Version: "v1alpha1", Kind: "ChoApplication"},
			OldObject: runtime.RawExtension{Raw: []byte(`{"metadata":{"name":"a","namespace":"x"}}`)}}}
		if got := (&deletionRecorder{controllerUser: account, reader: c, writer: c}).Handle(t.Context(), deletion); !got.Allowed {
			t.Fatalf("%s: %v", tt.name, got.Result)
		}
		if err := c.Get(t.Context(), client.ObjectKeyFromObject(stored), stored); err != nil {
			t.Fatal(err)
		}
		if notes := edits.Of(stored); len(notes) == 0 || notes[len(notes)-1].User != tt.name {
			t.Errorf("deleted by %s, but the notes say %v", tt.name, notes)
		}
	}
}
