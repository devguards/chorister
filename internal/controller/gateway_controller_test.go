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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("The gateway to the internet", func() {
	const home, production, sandbox = "gateway-home", "gate-web", "gate-web-sandbox-dana"
	var networks *ChoNetworkReconciler
	var gateways *GatewayReconciler
	reconcileBoth := func(namespace string, names ...string) {
		GinkgoHelper()
		for _, name := range names {
			_, err := networks.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}})
			Expect(err).NotTo(HaveOccurred())
		}
		_, err := gateways.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: namespace}})
		Expect(err).NotTo(HaveOccurred())
	}
	gateway := func(namespace string) *unstructured.Unstructured {
		GinkgoHelper()
		found, err := gatewayOf(ctx, k8sClient, namespace)
		Expect(err).NotTo(HaveOccurred())
		return found
	}
	network := func(namespace, name string, routes ...choristerv1alpha1.NetworkRouteSpec) *choristerv1alpha1.ChoNetwork {
		return &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "gate", Domain: "web", Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Routes: routes,
				Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/jwks", Issuer: "https://idp.example"}}}}}
	}
	ready := func(namespace string) string {
		GinkgoHelper()
		found := &choristerv1alpha1.ChoNetwork{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: "api"}, found)).To(Succeed())
		return meta.FindStatusCondition(found.Status.Conditions, "Ready").Message
	}
	readyReason := func(namespace string) string {
		GinkgoHelper()
		found := &choristerv1alpha1.ChoNetwork{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: "api"}, found)).To(Succeed())
		return meta.FindStatusCondition(found.Status.Conditions, "Ready").Reason
	}
	open, private := choristerv1alpha1.NetworkRouteSpec{Path: "/open", Auth: "none"}, choristerv1alpha1.NetworkRouteSpec{Path: "/private"}

	BeforeEach(func() {
		networks = &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
		gateways = &GatewayReconciler{Client: k8sClient}
	})

	It("is there as long as something of a production domain is published", func() {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: home}})).To(Succeed())
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "gate", Namespace: home}, Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners: []string{"o@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}},
			Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
				Network: &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true,
					AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}}}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		dana := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "dana", Namespace: home},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "gate", Domain: "web", Name: "dana", Owner: "dana@example.com"}}
		Expect(k8sClient.Create(ctx, dana)).To(Succeed())
		owners := map[string]string{production: ownership.ApplicationOwner(app), sandbox: ownership.ForSandbox(dana).Owner}
		for name, labels := range map[string]map[string]string{production: {}, sandbox: {labelSandbox: "dana"}} {
			labels[labelApplication], labels[labelDomain] = "gate", "web"
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels,
				Annotations: map[string]string{ownership.Annotation: owners[name]}}})).To(Succeed())
			Expect(k8sClient.Create(ctx, network(name, "api", private))).To(Succeed())
		}

		By("publishing nothing while every path asks for a login")
		reconcileBoth(production, "api")
		Expect(gateway(production)).To(BeNil())

		By("publishing from two ChoNetworks")
		change := func(namespace string, routes ...choristerv1alpha1.NetworkRouteSpec) {
			GinkgoHelper()
			found := &choristerv1alpha1.ChoNetwork{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: "api"}, found)).To(Succeed())
			found.Spec.Ingress.Routes = routes
			Expect(k8sClient.Update(ctx, found)).To(Succeed())
		}
		change(production, open, private)
		Expect(k8sClient.Create(ctx, network(production, "docs", choristerv1alpha1.NetworkRouteSpec{Path: "/docs", Auth: "none"}, private))).To(Succeed())
		reconcileBoth(production, "api", "docs")
		Expect(ready(production)).To(ContainSubstring("there is no Gateway"))
		made := gateway(production)
		Expect(made).NotTo(BeNil())
		Expect(made.Object["spec"]).To(Equal(map[string]any{"gatewayClassName": "cilium", "listeners": []any{map[string]any{
			"name": "http", "port": int64(80), "protocol": "HTTP", "hostname": "gate-web.chorister.internal",
			"allowedRoutes": map[string]any{"namespaces": map[string]any{"from": "Same"},
				"kinds": []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute"}}}}}}))

		By("being ready only when its operator says so, about this version of it")
		reconcileBoth(production, "api")
		Expect(ready(production)).To(ContainSubstring("isn't Accepted"))
		say := func(generation int64, programmed string) {
			GinkgoHelper()
			made = gateway(production)
			condition := func(kind, status string) any {
				return map[string]any{"type": kind, "status": status, "reason": "Test", "message": "no address yet", "lastTransitionTime": "2026-01-01T00:00:00Z", "observedGeneration": generation}
			}
			made.Object["status"] = map[string]any{"conditions": []any{condition("Accepted", "True"), condition("Programmed", programmed)}}
			Expect(k8sClient.Status().Update(ctx, made)).To(Succeed())
			reconcileBoth(production, "api")
		}
		say(made.GetGeneration(), "False")
		Expect(ready(production)).To(ContainSubstring("isn't Programmed. no address yet"))
		Expect(readyReason(production)).To(Equal("WaitingForGateway"), "a promotion waits for the address, but not for paths that stay closed")
		say(made.GetGeneration(), "True")
		Expect(ready(production)).To(ContainSubstring("the Gateway hasn't accepted the route api-ingress"))
		sayRoute := func(generation int64, accepted, resolved string) {
			GinkgoHelper()
			route := &unstructured.Unstructured{}
			route.SetGroupVersionKind(httpRouteKind)
			Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "api-ingress"}, route)).To(Succeed())
			condition := func(kind, status string) any {
				return map[string]any{"type": kind, "status": status, "reason": "Test", "message": "says " + kind, "lastTransitionTime": "2026-01-01T00:00:00Z",
					"observedGeneration": route.GetGeneration() + generation}
			}
			route.Object["status"] = map[string]any{"parents": []any{map[string]any{"controllerName": "test.example/gateway",
				"parentRef":  map[string]any{"name": "chorister-internet-gateway"},
				"conditions": []any{condition("Accepted", accepted), condition("ResolvedRefs", resolved)}}}}
			Expect(k8sClient.Status().Update(ctx, route)).To(Succeed())
			reconcileBoth(production, "api")
		}
		sayRoute(0, "False", "True")
		Expect(ready(production)).To(ContainSubstring("says Accepted"))
		sayRoute(0, "True", "False")
		Expect(ready(production)).To(ContainSubstring("says ResolvedRefs"))
		sayRoute(-1, "True", "True")
		Expect(ready(production)).To(ContainSubstring("hasn't accepted the route"), "that was about an older route")
		sayRoute(0, "True", "True")
		Expect(readyReason(production)).To(Equal("PathsStayClosed"))
		Expect(ready(production)).To(ContainSubstring("Closed, because chorister can't check a login, claims or a signature yet: /private"))

		By("not calling published what leads to a port that the program doesn't have")
		program := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: production},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "gate", Domain: "web", Image: "x:1", Port: ptr.To[int32](9191)}}
		Expect(k8sClient.Create(ctx, program)).To(Succeed())
		reconcileBoth(production, "api")
		Expect(readyReason(production)).To(Equal("WrongPort"))
		Expect(ready(production)).To(And(ContainSubstring("ChoCompute api has port 9191, so nothing answers there"), Not(ContainSubstring("Published"))))
		program.Spec.Port = ptr.To[int32](8080)
		Expect(k8sClient.Update(ctx, program)).To(Succeed())
		reconcileBoth(production, "api")
		Expect(readyReason(production)).To(Equal("PathsStayClosed"))

		By("being ready when every path is open, also without naming a login")
		bare := &choristerv1alpha1.ChoNetwork{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "api"}, bare)).To(Succeed())
		bare.Spec.Ingress.Routes, bare.Spec.Ingress.Auth = []choristerv1alpha1.NetworkRouteSpec{open}, nil
		Expect(k8sClient.Update(ctx, bare)).To(Succeed())
		reconcileBoth(production, "api")
		Expect(readyReason(production)).To(Equal("Reconciled"))
		change(production, open, choristerv1alpha1.NetworkRouteSpec{Path: "/files/*", Auth: "none"})
		reconcileBoth(production, "api")
		Expect(readyReason(production)).To(Equal("PathsStayClosed"))
		Expect(ready(production)).To(ContainSubstring("Closed, because chorister publishes only exact paths: /files/*"))
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "api"}, bare)).To(Succeed())
		bare.Spec.Ingress = network(production, "api", open, private).Spec.Ingress
		Expect(k8sClient.Update(ctx, bare)).To(Succeed())
		reconcileBoth(production, "api")
		Expect(ready(production)).To(ContainSubstring("Published through the Gateway chorister-internet-gateway, not encrypted"))

		By("undoing what others change")
		revision := gateway(production).GetResourceVersion()
		reconcileBoth(production)
		Expect(gateway(production).GetResourceVersion()).To(Equal(revision), "nothing to change")
		Expect(k8sClient.Patch(ctx, gateway(production), client.RawPatch(types.JSONPatchType, []byte(
			`[{"op":"add","path":"/spec/listeners/-","value":{"name":"all","port":81,"protocol":"HTTP","allowedRoutes":{"namespaces":{"from":"All"}}}}]`)))).To(Succeed())
		reconcileBoth(production, "api")
		Expect(gateway(production).Object["spec"]).To(Equal(made.Object["spec"]))
		Expect(ready(production)).To(ContainSubstring("isn't Accepted"), "what is known is about the gateway before")
		Expect(k8sClient.Delete(ctx, gateway(production))).To(Succeed())
		reconcileBoth(production)
		Expect(gateway(production)).NotTo(BeNil())

		By("staying while the domain is isolated, so that its address does")
		isolate := func(patch string) {
			GinkgoHelper()
			Expect(k8sClient.Patch(ctx, app, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"annotations":{"chorister.dev/isolate-web":`+patch+`}}}`)))).To(Succeed())
			reconcileBoth(production, "api", "docs")
		}
		isolate(`"true"`)
		reconcileBoth(sandbox, "api")
		Expect(readyReason(production)).To(Equal("DomainIsolated"))
		Expect(readyReason(sandbox)).To(Equal("PathsStayClosed"), "sandboxes aren't isolated")
		route := &unstructured.Unstructured{}
		route.SetGroupVersionKind(httpRouteKind)
		Expect(client.IgnoreNotFound(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "api-ingress"}, route))).To(Succeed())
		Expect(route.GetUID()).To(BeEmpty(), "the way in is closed")
		Expect(gateway(production)).NotTo(BeNil())
		isolate("null")

		By("taking the class from the ChoCluster")
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "gateway-class"}, Spec: choristerv1alpha1.ChoClusterSpec{GatewayClassName: "cilium-internal"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		reconcileBoth(production)
		class, _, _ := unstructured.NestedString(gateway(production).Object, "spec", "gatewayClassName")
		Expect(class).To(Equal("cilium-internal"))
		Expect(k8sClient.Delete(ctx, cluster)).To(Succeed())

		By("making none for a sandbox")
		change(sandbox, open, private)
		reconcileBoth(sandbox, "api")
		Expect(gateway(sandbox)).To(BeNil())
		Expect(ready(sandbox)).To(ContainSubstring("Nothing in a sandbox can be reached from the internet"))

		By("going with the last path")
		change(production, private)
		reconcileBoth(production, "api")
		Expect(gateway(production)).NotTo(BeNil(), "docs still needs it")
		docs := network(production, "docs")
		Expect(k8sClient.Delete(ctx, docs)).To(Succeed())
		reconcileBoth(production, "docs")
		Expect(gateway(production)).To(BeNil())
	})

	// The webhook and the promotion refuse this. It takes that they were off, or that both came at once.
	It("publishes a path that two ChoNetworks declare for one of them only, and says so", func() {
		const home, production = "twice-home", "twice-web"
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: home}})).To(Succeed())
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "twice", Namespace: home}, Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners: []string{"o@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}},
			Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
				Network: &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true,
					AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}}}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: production, Labels: map[string]string{labelApplication: "twice", labelDomain: "web"},
			Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}}})).To(Succeed())
		log := audit.NewMemoryLogger()
		networks.AuditLogger = log
		of := func(name string, routes ...choristerv1alpha1.NetworkRouteSpec) *choristerv1alpha1.ChoNetwork {
			made := network(production, name, routes...)
			made.Spec.Application = "twice"
			return made
		}
		// paths returns those that the route of a ChoNetwork leads to it.
		paths := func(name string) (paths []string) {
			GinkgoHelper()
			route := &unstructured.Unstructured{}
			route.SetGroupVersionKind(httpRouteKind)
			err := k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: name + "-ingress"}, route)
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			rules, _, _ := unstructured.NestedSlice(route.Object, "spec", "rules")
			for _, rule := range rules {
				for _, match := range rule.(map[string]any)["matches"].([]any) {
					path, _, _ := unstructured.NestedString(match.(map[string]any), "path", "value")
					paths = append(paths, path)
				}
			}
			return paths
		}
		condition := func(name string) *metav1.Condition {
			GinkgoHelper()
			found := &choristerv1alpha1.ChoNetwork{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: name}, found)).To(Succeed())
			return meta.FindStatusCondition(found.Status.Conditions, "Ready")
		}
		paid := choristerv1alpha1.NetworkRouteSpec{Path: "/paid", Auth: "none"}
		Expect(k8sClient.Create(ctx, of("hook", paid))).To(Succeed())
		reconcileBoth(production, "hook")
		Expect(paths("hook")).To(ConsistOf("/paid"))

		time.Sleep(1100 * time.Millisecond) // A creationTimestamp has no fractions.

		By("asking for a login in the other one, whose name comes first, on a path that is open")
		Expect(k8sClient.Create(ctx, of("boss", choristerv1alpha1.NetworkRouteSpec{Path: "/paid"}, choristerv1alpha1.NetworkRouteSpec{Path: "/admin/*"},
			choristerv1alpha1.NetworkRouteSpec{Path: "/admin/health", Auth: "none"}))).To(Succeed())
		reconcileBoth(production, "boss", "hook")
		Expect(paths("hook")).To(ConsistOf("/paid"))
		Expect(paths("boss")).To(ConsistOf("/admin/health"))
		Expect(condition("boss").Reason).To(Equal("PathTaken"))
		Expect(condition("boss").Message).To(And(ContainSubstring("ChoNetwork hook declares these too, and only one can answer there, so that one decides whether they are open and to whom: /paid"),
			ContainSubstring("a signature yet: /admin/*. This isn't about paths below them that are declared open by themselves: /admin/health"), Not(ContainSubstring("yet: /admin/*, /paid"))))
		Expect(condition("hook").Message).NotTo(ContainSubstring("boss"))

		By("publishing it from both: requests would go to either program")
		boss := &choristerv1alpha1.ChoNetwork{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "boss"}, boss)).To(Succeed())
		boss.Spec.Ingress.Routes = []choristerv1alpha1.NetworkRouteSpec{paid}
		Expect(k8sClient.Update(ctx, boss)).To(Succeed())
		reconcileBoth(production, "boss", "hook")
		Expect(paths("hook")).To(ConsistOf("/paid"))
		Expect(paths("boss")).To(BeEmpty())
		Expect(condition("boss").Reason).To(Equal("PathTaken"))

		By("finding both open, as a chorister from before left them")
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "boss"}, boss)).To(Succeed())
		boss.Status.Audited.Facts = []string{"open=internet to twice/web:8080/paid without a login"}
		Expect(k8sClient.Status().Update(ctx, boss)).To(Succeed())
		reconcileBoth(production, "hook")
		hook := &choristerv1alpha1.ChoNetwork{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "hook"}, hook)).To(Succeed())
		reconcileBoth(production, "boss", "hook")
		Expect(paths("hook")).To(ConsistOf("/paid"))
		events := log.GetEvents()
		last := events[len(events)-1]
		Expect(last.Details).To(And(HaveKeyWithValue("closed", "internet to twice/web:8080/paid without a login"), HaveKeyWithValue("stillOpen", "/paid through ChoNetwork hook")))

		By("asking for a path that the younger one has open, while the audit log is down")
		other := of("other", choristerv1alpha1.NetworkRouteSpec{Path: "/other", Auth: "none"})
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		reconcileBoth(production, "other")
		Expect(paths("other")).To(ConsistOf("/other"))
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "hook"}, hook)).To(Succeed())
		hook.Spec.Ingress.Routes = append(hook.Spec.Ingress.Routes, choristerv1alpha1.NetworkRouteSpec{Path: "/other", Auth: "none"})
		Expect(k8sClient.Update(ctx, hook)).To(Succeed())
		reconcileBoth(production, "hook", "other")
		Expect(paths("other")).To(ConsistOf("/other"), "older isn't enough")
		Expect(paths("hook")).To(ConsistOf("/paid"))

		By("closing one of two that are on record as open at once, also without the log")
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: production, Name: "hook"}, hook)).To(Succeed())
		hook.Status.Audited.Facts = append(hook.Status.Audited.Facts, "open=internet to twice/web:8080/other without a login")
		Expect(k8sClient.Status().Update(ctx, hook)).To(Succeed())
		networks.AuditLogger = &switchLogger{broken: true}
		_, _ = networks.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: production, Name: "other"}})
		Expect(paths("other")).To(BeEmpty())
		networks.AuditLogger = log
		reconcileBoth(production, "hook", "other")
		Expect(paths("hook")).To(ConsistOf("/paid", "/other"))

		By("giving it to the other one when the first is gone")
		Expect(k8sClient.Delete(ctx, hook)).To(Succeed())
		reconcileBoth(production, "hook", "boss")
		Expect(paths("boss")).To(ConsistOf("/paid"))
		Expect(condition("boss").Reason).NotTo(Equal("PathTaken"))
	})
})
