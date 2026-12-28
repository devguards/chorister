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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/ownership"
)

func keyOf(namespace, name string) types.NamespacedName {
	return types.NamespacedName{Namespace: namespace, Name: name}
}

var _ = Describe("Sandbox isolation", func() {
	newSandbox := func(app, name string) *choristerv1alpha1.ChoSandbox {
		sandbox := &choristerv1alpha1.ChoSandbox{
			ObjectMeta: metav1.ObjectMeta{Name: app + "-" + name, Namespace: "default"},
			Spec:       choristerv1alpha1.ChoSandboxSpec{Application: app, Domain: "pay", Name: name, Owner: "a@example.com"},
		}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		return sandbox
	}
	reconcileWith := func(logger audit.Logger, sandbox *choristerv1alpha1.ChoSandbox) error {
		r := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: logger}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
		return err
	}
	reconcileSandbox := func(sandbox *choristerv1alpha1.ChoSandbox) error {
		return reconcileWith(audit.NewNoopLogger(), sandbox)
	}
	pod := func(namespace string, hostNetwork bool) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "hostnet", Namespace: namespace},
			Spec:       corev1.PodSpec{HostNetwork: hostNetwork, Containers: []corev1.Container{{Name: "c", Image: "busybox"}}},
		}
	}

	It("repairs a sandbox that somebody opened and names pods that get around it", func() {
		// Without Pod Security labels, and with a widened default-deny.
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "sbrep-pay-sandbox-al", Labels: map[string]string{
			labelApplication: "sbrep", labelDomain: "pay", labelSandbox: "al",
		}, Annotations: map[string]string{ownership.Annotation: "ChoSandbox/default/sbrep-al"}}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns.Name}})).To(Succeed())
		Expect(k8sClient.Create(ctx, pod(ns.Name, true))).To(Succeed())
		Expect(k8sClient.Create(ctx, &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: ns.Name},
			Spec:       networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{{}}},
		})).To(Succeed())

		sandbox := newSandbox("sbrep", "al")
		Expect(reconcileSandbox(sandbox)).To(Succeed())

		same := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf(ns.Name, "allow-same-namespace"), same)).To(Succeed())
		Expect(same.Spec.Ingress[0].From).To(Equal([]networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}))

		deny := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf(ns.Name, "default-deny"), deny)).To(Succeed())
		Expect(deny.Spec.PolicyTypes).To(ConsistOf(networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress))
		Expect(deny.Spec.Egress).To(BeEmpty())

		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		ready := meta.FindStatusCondition(sandbox.Status.Conditions, "Ready")
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Message).To(ContainSubstring("hostnet"))

		Expect(k8sClient.Delete(ctx, pod(ns.Name, true), client.GracePeriodSeconds(0))).To(Succeed())
		Expect(k8sClient.Create(ctx, pod(ns.Name, true))).To(MatchError(ContainSubstring("violates PodSecurity")))
		Expect(reconcileSandbox(sandbox)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		Expect(meta.FindStatusCondition(sandbox.Status.Conditions, "Ready").Status).To(Equal(metav1.ConditionTrue))
	})

	It("closes a sandbox again even while the audit log is down", func() {
		sandbox := newSandbox("sbaud", "al")
		Expect(reconcileSandbox(sandbox)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		sandbox.Spec.Owner = "b@example.com" // Something to record, so that the log is needed.
		Expect(k8sClient.Update(ctx, sandbox)).To(Succeed())

		deny := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: "sbaud-pay-sandbox-al"}}
		Expect(k8sClient.Delete(ctx, deny)).To(Succeed())
		Expect(reconcileWith(audit.NewFailingLogger(errors.New("loki is down")), sandbox)).To(MatchError(ContainSubstring("audit write failed")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(deny), deny)).To(Succeed())
	})

	It("gives two sandboxes with the same spec one namespace only once", func() {
		first := newSandbox("sbtwo", "x")
		Expect(reconcileSandbox(first)).To(Succeed())
		second := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "again", Namespace: "default"}, Spec: first.Spec}
		Expect(k8sClient.Create(ctx, second)).To(Succeed())
		Expect(reconcileSandbox(second)).To(MatchError(ContainSubstring("already belongs to ChoSandbox/default/sbtwo-x")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(second), second)).To(Succeed())
		Expect(meta.FindStatusCondition(second.Status.Conditions, "Ready").Reason).To(Equal("NamespaceRefused"))

		Expect(k8sClient.Delete(ctx, second)).To(Succeed())
		Expect(reconcileSandbox(second)).To(Succeed())
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", "sbtwo-pay-sandbox-x"), ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).To(BeNil())
	})

	It("does not take over or delete a production domain with the same namespace name", func() {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "sbcol-pay-sandbox-x", Labels: map[string]string{
			labelApplication: "sbcol", labelDomain: "pay-sandbox-x",
		}}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())

		sandbox := newSandbox("sbcol", "x")
		Expect(reconcileSandbox(sandbox)).To(MatchError(ContainSubstring("without the annotation")))
		Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		Expect(reconcileSandbox(sandbox)).To(Succeed())

		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: ns.Name}, ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).To(BeNil())
		Expect(ns.Labels).NotTo(HaveKey(labelSandbox))
	})
})

var _ = Describe("Application isolation", func() {
	newApp := func(name string, domains ...choristerv1alpha1.DomainSpec) *choristerv1alpha1.ChoApplication {
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
				},
				Domains: domains,
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		return app
	}
	reconcileWith := func(logger audit.Logger, app *choristerv1alpha1.ChoApplication) error {
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: logger}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		if getErr := k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app); getErr != nil {
			return getErr
		}
		return err
	}
	reconcileApp := func(app *choristerv1alpha1.ChoApplication) error {
		return reconcileWith(audit.NewNoopLogger(), app)
	}
	policyNames := func(namespace string) []string {
		list := &networkingv1.NetworkPolicyList{}
		Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
		names := make([]string, 0, len(list.Items))
		for i := range list.Items {
			names = append(names, list.Items[i].Name)
		}
		return names
	}

	unstructuredObject := func(apiVersion, kind, namespace, name string, spec map[string]any) *unstructured.Unstructured {
		object := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
		object.SetAPIVersion(apiVersion)
		object.SetKind(kind)
		object.SetNamespace(namespace)
		object.SetName(name)
		return object
	}
	exists := func(object client.Object) bool {
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(object), object.DeepCopyObject().(client.Object))
		Expect(client.IgnoreNotFound(err)).To(Succeed())
		return err == nil
	}

	createNamespace := func(name string, labels, annotations map[string]string) *corev1.Namespace {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels, Annotations: annotations}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		return ns
	}

	It("lets the collector in to the metrics that a component declares, while chorister runs one", func() {
		app := newApp("scraped", choristerv1alpha1.DomainSpec{Name: "web"})
		Expect(reconcileApp(app)).To(Succeed())
		api := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "scraped-web"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "scraped", Domain: "web", Image: "a:1", Metrics: &choristerv1alpha1.MetricsSpec{Port: 9090}}}
		Expect(k8sClient.Create(ctx, api)).To(Succeed())
		policy := unstructuredObject("cilium.io/v2", "CiliumNetworkPolicy", "scraped-web", "api-metrics", nil)

		elsewhere := createNamespace("scraped-monitoring", nil, nil)
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "scraped"},
			Spec: choristerv1alpha1.ChoClusterSpec{Observability: &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: elsewhere.Name}}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		defer deleteCluster(cluster)
		Expect(reconcileApp(app)).To(Succeed())
		Expect(exists(policy)).To(BeFalse(), "the namespace isn't chorister's, so anybody may run pods in it")

		elsewhere.Labels = map[string]string{compiler.LabelMonitoring: compiler.MonitoringComponent}
		Expect(k8sClient.Update(ctx, elsewhere)).To(Succeed())
		Expect((&ChoApplicationReconciler{Client: k8sClient}).applicationsOfNamespace(ctx, elsewhere)).
			To(ContainElement(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)}))
		Expect(reconcileApp(app)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		found, err := json.Marshal(policy.Object["spec"])
		Expect(err).NotTo(HaveOccurred())
		Expect(found).To(MatchJSON(`{"endpointSelector": {"matchExpressions": [{"key": "app", "operator": "In", "values": ["api"]}]},
			"ingress": [{"fromEndpoints": [{"matchLabels": {"k8s:io.kubernetes.pod.namespace": "scraped-monitoring", "k8s:app": "alloy"}}],
				"toPorts": [{"ports": [{"port": "9090", "protocol": "TCP"}], "rules": {"http": [{"method": "GET", "path": "/metrics"}]}}]}]}`))

		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(api), api)).To(Succeed())
		api.Spec.Metrics = nil
		Expect(k8sClient.Update(ctx, api)).To(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		Expect(exists(policy)).To(BeFalse())
	})

	It("removes what a declaration made when the declaration goes", func() {
		app := newApp("prune",
			choristerv1alpha1.DomainSpec{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
			choristerv1alpha1.DomainSpec{Name: "auth", Sensitivity: "restricted", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
			choristerv1alpha1.DomainSpec{Name: "gone"},
		)
		Expect(reconcileApp(app)).To(Succeed())

		l7 := unstructuredObject("cilium.io/v2", "CiliumNetworkPolicy", "prune-auth", "allow-ingress-from-pay-8080", nil)
		tracing := unstructuredObject("cilium.io/v1alpha1", "TracingPolicyNamespaced", "prune-auth", "auth-runtime-tracing", nil)
		byHand := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "allow-ingress-from-tools-8080", Namespace: "prune-auth",
			Labels: map[string]string{labelApplication: "prune", labelDomain: "auth"}}}
		Expect(k8sClient.Create(ctx, byHand)).To(Succeed())
		for _, object := range []client.Object{l7, tracing} {
			Expect(exists(object)).To(BeTrue(), object.GetName())
		}

		app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "pay"}, {Name: "auth", Supplies: app.Spec.Domains[1].Supplies}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileApp(app)).To(Succeed())

		Expect(policyNames("prune-pay")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(policyNames("prune-auth")).To(ConsistOf("default-deny", "allow-same-namespace", byHand.Name))
		for _, object := range []client.Object{l7, tracing} {
			Expect(exists(object)).To(BeFalse(), object.GetName())
		}
		gone := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", "prune-gone"), gone)).To(Succeed())
		Expect(gone.DeletionTimestamp).NotTo(BeNil())
	})

	It("lets other domains speak only HTTP to a restricted domain", func() {
		consumes := []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}
		app := newApp("l7",
			choristerv1alpha1.DomainSpec{Name: "pay", Consumes: consumes},
			choristerv1alpha1.DomainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{
				Services: []string{"api"}, Port: 8080, Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "l7shop", Domain: "web"}},
			}},
		)
		shop := newApp("l7shop", choristerv1alpha1.DomainSpec{Name: "web"})
		shop.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "a", Target: "l7", TargetDomain: "auth", Port: 8080, Consumers: []string{"web"}}}
		Expect(k8sClient.Update(ctx, shop)).To(Succeed())
		approved(shop)
		Expect(reconcileApp(shop)).To(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		Expect(policyNames("l7-auth")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-ingress-from-pay-8080", "link-ingress-from-l7shop-web-8080"))

		app.Spec.Domains[1].Sensitivity = "restricted"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileApp(app)).To(Succeed())
		// A plain policy for a caller would cancel the HTTP rule for that caller.
		Expect(policyNames("l7-auth")).To(ConsistOf("default-deny", "allow-same-namespace"))
		for name, source := range map[string]string{"allow-ingress-from-pay-8080": "l7-pay", "link-ingress-from-l7shop-web-8080": "l7shop-web"} {
			policy := unstructuredObject("cilium.io/v2", "CiliumNetworkPolicy", "l7-auth", name, nil)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed(), name)
			Expect(policy.Object["spec"]).To(Equal(map[string]any{
				"endpointSelector": map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "In", "values": []any{"api"}}}},
				"ingress": []any{map[string]any{
					"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": source}}},
					"toPorts": []any{map[string]any{
						"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}},
						"rules": map[string]any{"http": []any{map[string]any{}}},
					}},
				}},
			}), name)
		}

		By("neither making it anew each time nor leaving a removed service open while the log is down")
		fromPay := unstructuredObject("cilium.io/v2", "CiliumNetworkPolicy", "l7-auth", "allow-ingress-from-pay-8080", nil)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fromPay), fromPay)).To(Succeed())
		uid := fromPay.GetUID()
		app.Spec.Domains[0].Consumes[0].Services = []string{"api", "db"}
		app.Spec.Domains[1].Supplies.Services = []string{"api", "db"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileApp(app)).To(Succeed())
		app.Spec.Domains[0].Consumes[0].Services = []string{"db"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileWith(audit.NewFailingLogger(errors.New("loki is down")), app)).NotTo(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fromPay), fromPay)).To(Succeed())
		Expect(serviceSelector(fromPay.Object["spec"])["values"]).To(Equal([]any{"db"}))
		Expect(fromPay.GetUID()).To(Equal(uid))
		Expect(reconcileApp(app)).To(Succeed())

		By("asking the nodes for every application, also without a sensitive domain")
		InTransit = encryption.InTransit // This API server has no Cilium.
		DeferCleanup(func() { InTransit = everyNodeEncrypts })
		Expect(reconcileApp(app)).To(Succeed())
		Expect(reconcileApp(shop)).To(Succeed())
		for _, one := range []*choristerv1alpha1.ChoApplication{app, shop} {
			Expect(meta.FindStatusCondition(one.Status.Conditions, "TrafficEncrypted").Status).To(Equal(metav1.ConditionUnknown))
			ready := meta.FindStatusCondition(one.Status.Conditions, "Ready")
			Expect(ready.Status).To(Equal(metav1.ConditionUnknown))
			Expect(ready.Reason).To(Equal("CannotTell"))
		}

		By("closing internet ingress when the domain turns restricted, on whatever port it is")
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}}}
		app.Spec.Domains[1].Sensitivity = "confidential"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "public", Namespace: "l7-auth"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "l7", Domain: "auth",
			Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 9090, Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/jwks", Issuer: "https://idp.example"}},
				Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/healthz", Auth: "none"}, {Path: "/api/*"}}},
		}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		r := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
		Expect(r.networksOfApplication(ctx, app)).To(ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)}))
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
		Expect(err).NotTo(HaveOccurred())
		Expect(ciliumPolicyNames("l7-auth")).To(ContainElement("public-ingress"))

		app.Spec.Domains[1].Sensitivity = "restricted"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
		Expect(err).NotTo(HaveOccurred())
		Expect(ciliumPolicyNames("l7-auth")).To(And(Not(BeEmpty()), Not(ContainElement("public-ingress"))))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
		Expect(network.Status.Conditions[0].Message).To(ContainSubstring("nothing comes in from the internet, on any port"))
	})

	It("closes a way that an edit took out before it looks at anything else, unless somebody changed its policy", func() {
		app := newApp("swift",
			choristerv1alpha1.DomainSpec{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
			choristerv1alpha1.DomainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}})
		Expect(reconcileApp(app)).To(Succeed())
		const out, in = "allow-egress-to-auth-8080", "allow-ingress-from-pay-8080"
		changed := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf("swift-auth", in), changed)).To(Succeed())
		changed.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
		Expect(k8sClient.Update(ctx, changed)).To(Succeed())

		// What is there when the inspection reads the policies of a domain.
		seen := map[string][]string{}
		base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		slow := interceptor.NewClient(base, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
			of := (&client.ListOptions{}).ApplyOptions(options).Namespace
			if _, plain := list.(*unstructured.UnstructuredList); plain && list.GetObjectKind().GroupVersionKind().Kind == "NetworkPolicyList" && seen[of] == nil {
				seen[of] = policyNames(of)
			}
			return c.List(ctx, list, options...)
		}})
		log := &switchLogger{}
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		_, err = (&ChoApplicationReconciler{Client: slow, Scheme: k8sClient.Scheme(), AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).NotTo(HaveOccurred())
		Expect(seen["swift-pay"]).To(And(ContainElement("default-deny"), Not(ContainElement(out))))
		Expect(seen["swift-auth"]).To(ContainElement(in), "the audit log has to get the change first")
		Expect(policyNames("swift-auth")).NotTo(ContainElement(in))
		Expect(log.GetEvents()).To(ContainElement(HaveField("Action", actionRulesChanged)))
	})

	It("closes paths in one domain when another domain fails, and says so", func() {
		app := newApp("joint",
			choristerv1alpha1.DomainSpec{Name: "a-b"},
			choristerv1alpha1.DomainSpec{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
			choristerv1alpha1.DomainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
		)
		// Application "joint-a" with domain "b" has the same namespace name.
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "joint-a-b", Labels: map[string]string{labelApplication: "joint-a", labelDomain: "b"}}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		Expect(reconcileApp(app)).To(MatchError(ContainSubstring("without the annotation")))
		Expect(policyNames("joint-pay")).To(ContainElement("allow-egress-to-auth-8080"))
		ready := meta.FindStatusCondition(app.Status.Conditions, "Ready")
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Message).To(ContainSubstring("without the annotation"))

		app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "a-b"}, {Name: "pay"}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileApp(app)).NotTo(Succeed())
		Expect(policyNames("joint-pay")).To(ConsistOf("default-deny", "allow-same-namespace"))
		// Never reached a successful reconcile, and still not forgotten.
		auth := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", "joint-auth"), auth)).To(Succeed())
		Expect(auth.DeletionTimestamp).NotTo(BeNil())

		// The application never owned that namespace, so it must not delete it either.
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		_ = reconcileApp(app)
		Expect(k8sClient.Get(ctx, keyOf("", "joint-a-b"), ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).To(BeNil())
		Expect(policyNames("joint-a-b")).To(BeEmpty())
	})

	It("opens a link while both applications agree, and only between the two domains", func() {
		app := newApp("lshop", choristerv1alpha1.DomainSpec{Name: "web"}, choristerv1alpha1.DomainSpec{Name: "pay"})
		app.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "p", Target: "lbank", TargetDomain: "pricing", Port: 8080, Consumers: []string{"web"}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		target := newApp("lbank", choristerv1alpha1.DomainSpec{Name: "pricing", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}})
		reconcileBoth := func() *metav1.Condition {
			Expect(reconcileApp(target)).To(Succeed())
			Expect(reconcileApp(app)).To(Succeed())
			links := meta.FindStatusCondition(app.Status.Conditions, "LinksReady")
			Expect(links).NotTo(BeNil())
			return links
		}
		closed := func() {
			GinkgoHelper()
			for _, namespace := range []string{"lshop-web", "lshop-pay", "lbank-pricing"} {
				Expect(policyNames(namespace)).To(ConsistOf("default-deny", "allow-same-namespace"), namespace)
			}
		}

		By("staying closed until the target agrees")
		links := reconcileBoth()
		closed()
		Expect(links.Status).To(Equal(metav1.ConditionFalse))
		Expect(links.Message).To(ContainSubstring("add {application: lshop, domain: web} to supplies.consumers"))
		Expect(meta.IsStatusConditionTrue(app.Status.Conditions, "Ready")).To(BeTrue())

		By("opening when it does")
		target.Spec.Domains[0].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: "lshop", Domain: "web"}}
		Expect(k8sClient.Update(ctx, target)).To(Succeed())
		approved(target)
		Expect(reconcileBoth().Status).To(Equal(metav1.ConditionTrue))
		Expect(policyNames("lshop-pay")).To(ConsistOf("default-deny", "allow-same-namespace"))

		service := metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "app", Operator: metav1.LabelSelectorOpIn, Values: []string{"api"}},
		}}
		out, in := &networkingv1.NetworkPolicy{}, &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf("lshop-web", "link-egress-to-lbank-pricing-8080"), out)).To(Succeed())
		Expect(out.Spec.Egress).To(HaveLen(1))
		Expect(out.Spec.Egress[0].To).To(Equal([]networkingv1.NetworkPolicyPeer{{NamespaceSelector: compiler.ExactNamespace("lbank-pricing"), PodSelector: &service}}))
		Expect(k8sClient.Get(ctx, keyOf("lbank-pricing", "link-ingress-from-lshop-web-8080"), in)).To(Succeed())
		Expect(in.Spec.PodSelector).To(Equal(service))
		Expect(in.Spec.Ingress).To(HaveLen(1))
		Expect(in.Spec.Ingress[0].From).To(Equal([]networkingv1.NetworkPolicyPeer{{NamespaceSelector: compiler.ExactNamespace("lshop-web")}}))

		By("waking up the application at the other end")
		r := &ChoApplicationReconciler{Client: k8sClient}
		Expect(r.linkedApplications(ctx, app)).To(ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(target)}))
		Expect(r.linkedApplications(ctx, target)).To(ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)}))

		By("closing when the target withdraws, even while the audit log is down")
		consent := target.Spec.Domains[0].Supplies.Consumers
		target.Spec.Domains[0].Supplies.Consumers = nil
		Expect(k8sClient.Update(ctx, target)).To(Succeed())
		approved(target)
		Expect(reconcileWith(audit.NewFailingLogger(errors.New("loki is down")), target)).NotTo(Succeed())
		Expect(policyNames("lbank-pricing")).To(ConsistOf("default-deny", "allow-same-namespace"))
		target.Spec.Domains[0].Supplies.Consumers = consent
		Expect(k8sClient.Update(ctx, target)).To(Succeed())
		approved(target)
		Expect(reconcileBoth().Status).To(Equal(metav1.ConditionTrue))

		By("closing the target's side while the consumer is being deleted")
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		Expect(reconcileApp(target)).To(Succeed())
		Expect(policyNames("lbank-pricing")).To(ConsistOf("default-deny", "allow-same-namespace"))
	})

	It("closes the path of an undeclared service and keeps the others open", func() {
		app := newApp("svc",
			choristerv1alpha1.DomainSpec{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
			choristerv1alpha1.DomainSpec{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"db"}, Port: 8080}}},
			choristerv1alpha1.DomainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
		)
		Expect(reconcileApp(app)).To(Succeed())

		Expect(policyNames("svc-pay")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-egress-to-auth-8080"))
		Expect(policyNames("svc-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(policyNames("svc-auth")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-ingress-from-pay-8080"))

		valid := meta.FindStatusCondition(app.Status.Conditions, "Valid")
		Expect(valid).NotTo(BeNil())
		Expect(valid.Status).To(Equal(metav1.ConditionFalse))
		Expect(valid.Message).To(ContainSubstring(`add "db" to the supplies of "auth" or remove it from the consumes of "web"`))
	})

	It("lets the computes in that a domain names, and closes at once for the others", func() {
		consume := func(computes ...string) []choristerv1alpha1.ConsumeRef {
			return []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080, Computes: computes}}
		}
		for i, sensitivity := range []string{"internal", "restricted"} {
			name := fmt.Sprintf("names%d", i)
			app := newApp(name,
				choristerv1alpha1.DomainSpec{Name: "auth", Sensitivity: sensitivity, Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
				choristerv1alpha1.DomainSpec{Name: "web", Consumes: consume()})
			// Of both sides. At the restricted one the policy is one of Cilium.
			ways := func() (found []string) {
				for _, gvk := range pathKinds {
					for _, namespace := range []string{name + "-auth", name + "-web"} {
						list := &unstructured.UnstructuredList{}
						list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
						Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
						for _, policy := range list.Items {
							if strings.Contains(policy.GetName(), "gress") {
								found = append(found, policy.GetName())
							}
						}
					}
				}
				return found
			}
			both := func(computes ...string) (names []any) {
				for _, compute := range computes {
					names = append(names, "allow-egress-to-auth-8080"+compute, "allow-ingress-from-web-8080"+compute)
				}
				return names
			}
			change := func(computes ...string) {
				app.Spec.Domains[1].Consumes = consume(computes...)
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
				approved(app)
			}
			down := audit.NewFailingLogger(errors.New("loki is down"))
			Expect(reconcileApp(app)).To(Succeed())
			Expect(ways()).To(ConsistOf(both("")...))
			for _, compute := range []string{"cart", "mail"} {
				Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: compute, Namespace: name + "-web"},
					Spec: choristerv1alpha1.ChoComputeSpec{Application: name, Domain: "web", Image: "good:1"}})).To(Succeed())
			}

			By("naming one: it keeps its way without the audit log, the others lose theirs")
			change("cart")
			Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(ways()).To(ConsistOf(both(".cart")...))
			Expect(reconcileApp(app)).To(Succeed())
			Expect(ways()).To(ConsistOf(both(".cart")...))

			By("naming another one: that waits for the audit log")
			change("cart", "mail")
			Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(ways()).To(ConsistOf(both(".cart")...))
			Expect(reconcileApp(app)).To(Succeed())
			Expect(ways()).To(ConsistOf(both(".cart", ".mail")...))

			By("taking one out")
			change("mail")
			Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(ways()).To(ConsistOf(both(".mail")...))

			By("opening it for all again: the one keeps its way until then")
			Expect(reconcileApp(app)).To(Succeed())
			change()
			Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(ways()).To(ConsistOf(both(".mail")...))
			Expect(reconcileApp(app)).To(Succeed())
			Expect(ways()).To(ConsistOf(both("")...))
		}
	})

	It("closes paths while the audit log is down, and opens none", func() {
		consume := func(services ...string) []choristerv1alpha1.ConsumeRef {
			return []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: services, Port: 8080}}
		}
		auth := choristerv1alpha1.DomainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api", "db", "cache"}, Port: 8080}}
		app := newApp("sink", auth,
			choristerv1alpha1.DomainSpec{Name: "pay", Consumes: consume("api", "db")},
			choristerv1alpha1.DomainSpec{Name: "web", Consumes: consume("api")},
			choristerv1alpha1.DomainSpec{Name: "old", Consumes: consume("api")},
		)
		openToPay := func() []string {
			policy := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, keyOf("sink-auth", "allow-ingress-from-pay-8080"), policy)).To(Succeed())
			return policy.Spec.PodSelector.MatchExpressions[0].Values
		}
		uids := func() map[string]types.UID {
			list := &networkingv1.NetworkPolicyList{}
			Expect(k8sClient.List(ctx, list, client.MatchingLabels{labelApplication: "sink"})).To(Succeed())
			found := map[string]types.UID{}
			for i := range list.Items {
				found[list.Items[i].Namespace+"/"+list.Items[i].Name] = list.Items[i].UID
			}
			return found
		}
		Expect(reconcileApp(app)).To(Succeed())
		before := uids()
		Expect(before).To(HaveLen(4*2 + 3*2))
		Expect(reconcileApp(app)).To(Succeed())
		Expect(uids()).To(Equal(before), "a path that stays declared must not blink")

		app.Spec.Domains = []choristerv1alpha1.DomainSpec{auth,
			{Name: "pay", Consumes: consume("api", "cache")}, {Name: "web"}, {Name: "new", Consumes: consume("api")}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		down := audit.NewFailingLogger(errors.New("loki is down"))
		for range 2 {
			Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(policyNames("sink-auth")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-ingress-from-pay-8080"))
			Expect(openToPay()).To(ConsistOf("api"), "db is closed, cache is not open yet")
			Expect(policyNames("sink-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
			Expect(policyNames("sink-old")).To(ConsistOf("default-deny", "allow-same-namespace"))
			ready := meta.FindStatusCondition(app.Status.Conditions, "Ready")
			Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			Expect(ready.Reason).To(Equal("AuditWriteFailed"))
			Expect(ready.ObservedGeneration).To(Equal(app.Generation))
		}

		By("saying so when a path can't be closed either")
		app.Spec.Domains[1].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		stuck := &ChoApplicationReconciler{Scheme: k8sClient.Scheme(), AuditLogger: down, Client: interceptor.NewClient(base, interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return errors.New("no right to delete")
			}})}
		_, err = stuck.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).To(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(meta.FindStatusCondition(app.Status.Conditions, "Ready").Message).To(ContainSubstring("no right to delete"))
		Expect(meta.FindStatusCondition(app.Status.Conditions, "AuditReady").Reason).To(Equal("AuditWriteFailed"))
		app.Spec.Domains[1].Consumes = consume("api", "cache")
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)

		By("waiting with everything else")
		old := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", "sink-old"), old)).To(Succeed())
		Expect(old.DeletionTimestamp).To(BeNil(), "deleting data waits for the log")
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, keyOf("", "sink-new"), &corev1.Namespace{}))).To(BeTrue())
		Expect(app.Status.DomainNamespaces).NotTo(HaveKey("new"))

		Expect(reconcileApp(app)).To(Succeed())
		Expect(openToPay()).To(ConsistOf("api", "cache"))
		Expect(policyNames("sink-new")).To(ContainElement("allow-egress-to-auth-8080"))
		Expect(meta.IsStatusConditionTrue(app.Status.Conditions, "Ready")).To(BeTrue())

		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
		Expect(policyNames("sink-auth")).To(ConsistOf("default-deny", "allow-same-namespace"))
	})

	It("cuts off an isolated domain at once and opens it again only on record", func() {
		supplies := &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080, Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "isobank", Domain: "till"}}}
		bank := newApp("isobank", choristerv1alpha1.DomainSpec{Name: "till"})
		app := newApp("isoshop",
			choristerv1alpha1.DomainSpec{Name: "pay", Supplies: supplies},
			choristerv1alpha1.DomainSpec{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "pay", Services: []string{"api"}, Port: 8080}}},
		)
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "good.example", Port: 443}}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		bank.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "p", Target: "isoshop", TargetDomain: "pay", Port: 8080, Consumers: []string{"till"}}}
		Expect(k8sClient.Update(ctx, bank)).To(Succeed())
		approved(bank)
		Expect(reconcileApp(bank)).To(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "isoshop-pay"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "isoshop", Domain: "pay", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"good.example"}},
		}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		dana := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "isoshop-pay-dana", Namespace: app.Namespace},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "isoshop", Domain: "pay", Name: "dana", Owner: "dana@example.com"}}
		Expect(k8sClient.Create(ctx, dana)).To(Succeed())
		claim := ownership.ForSandbox(dana)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace, Labels: claim.Labels,
			Annotations: map[string]string{ownership.Annotation: claim.Owner}}})).To(Succeed())
		tried := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: claim.Namespace}, Spec: *network.Spec.DeepCopy()}
		Expect(k8sClient.Create(ctx, tried)).To(Succeed())
		inSandbox := func() *metav1.Condition {
			r := &ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(tried)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(tried), tried)).To(Succeed())
			return meta.FindStatusCondition(tried.Status.Conditions, "Ready")
		}
		networkReady := func() *metav1.Condition {
			r := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
			return meta.FindStatusCondition(network.Status.Conditions, "Ready")
		}
		open := func() {
			GinkgoHelper()
			Expect(reconcileApp(bank)).To(Succeed())
			Expect(networkReady().Status).To(Equal(metav1.ConditionTrue))
			Expect(policyNames("isoshop-pay")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-ingress-from-web-8080", "link-ingress-from-isobank-till-8080"))
			Expect(ciliumPolicyNames("isoshop-pay")).To(ConsistOf("allow-dns", "api-egress"))
			Expect(policyNames("isoshop-web")).To(ContainElement("allow-egress-to-pay-8080"))
			Expect(policyNames("isobank-till")).To(ContainElement("link-egress-to-isoshop-pay-8080"))
		}
		open()
		Expect(inSandbox().Status).To(Equal(metav1.ConditionTrue))
		Expect(ciliumPolicyNames(claim.Namespace)).To(ConsistOf("api-egress"))
		down := audit.NewFailingLogger(errors.New("loki is down"))
		isolate := func(value string) {
			app.Annotations = map[string]string{"chorister.dev/isolate-pay": value}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
		}

		By("closing both sides while the audit log is down")
		isolate("true")
		Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
		closed := func() {
			GinkgoHelper()
			Expect(policyNames("isoshop-pay")).To(ConsistOf("default-deny", "allow-same-namespace"))
			Expect(ciliumPolicyNames("isoshop-pay")).To(ContainElement("isolated"))
			Expect(ciliumPolicyNames("isoshop-pay")).NotTo(ContainElement("allow-dns"))
		}
		closed()
		Expect(policyNames("isoshop-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(ciliumPolicyNames("isoshop-web")).To(ConsistOf("allow-dns"), "the other domain is not isolated")
		Expect(reconcileApp(bank)).To(Succeed())
		Expect(policyNames("isobank-till")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(meta.FindStatusCondition(bank.Status.Conditions, "LinksReady").Message).To(ContainSubstring("is isolated"))
		Expect(networkReady().Reason).To(Equal("DomainIsolated"))
		Expect(ciliumPolicyNames("isoshop-pay")).To(ConsistOf("isolated"))

		By("leaving a sandbox of the domain open, where the repair is made")
		Expect(inSandbox().Status).To(Equal(metav1.ConditionTrue))
		Expect(ciliumPolicyNames(claim.Namespace)).To(ConsistOf("api-egress"))

		By("repairing the policy that cuts it off")
		cut := unstructuredObject("cilium.io/v2", "CiliumNetworkPolicy", "isoshop-pay", "isolated", nil)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cut), cut)).To(Succeed())
		cut.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{}}
		Expect(k8sClient.Update(ctx, cut)).To(Succeed())
		Expect(reconcileWith(down, app)).NotTo(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cut), cut)).To(Succeed())
		Expect(cut.Object["spec"]).To(HaveKey("egressDeny"))

		By("staying closed after the isolation ends, until that is on record")
		Expect(reconcileApp(app)).To(Succeed())
		isolate("false")
		Expect(reconcileWith(down, app)).To(MatchError(ContainSubstring("audit write failed")))
		closed()
		Expect(reconcileApp(app)).To(Succeed())
		open()
	})

	inNamespace := func(namespace string, app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication {
		other := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: app.Name, Namespace: namespace}, Spec: *app.Spec.DeepCopy()}
		return other
	}
	ownerOf := func(namespace string) string {
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", namespace), ns)).To(Succeed())
		return ns.Annotations[ownership.Annotation]
	}
	supplies := &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}
	consumesPricing := []choristerv1alpha1.ConsumeRef{{Domain: "pricing", Services: []string{"api"}, Port: 8080}}

	It("keeps an application of the same name out of the first one's domains", func() {
		createNamespace("sameteam", nil, nil)
		app := newApp("same", choristerv1alpha1.DomainSpec{Name: "pricing", Supplies: supplies})
		impostor := inNamespace("sameteam", app)
		impostor.Spec.Domains = append(impostor.Spec.Domains, choristerv1alpha1.DomainSpec{Name: "evil", Consumes: consumesPricing})
		Expect(k8sClient.Create(ctx, impostor)).To(Succeed())
		approved(impostor)

		Expect(reconcileApp(app)).To(Succeed())
		Expect(ownerOf("same-pricing")).To(Equal("ChoApplication/default/same"))

		By("telling the second one why, without touching anything")
		Expect(reconcileApp(impostor)).To(MatchError(ContainSubstring("already belongs to ChoApplication/default/same")))
		ready := meta.FindStatusCondition(impostor.Status.Conditions, "Ready")
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Reason).To(Equal("NamespaceRefused"))
		Expect(impostor.Status.DomainNamespaces).To(Equal(map[string]string{"evil": "same-evil"}))
		Expect(policyNames("same-pricing")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(policyNames("same-evil")).To(ConsistOf("default-deny", "allow-same-namespace"))

		By("not letting it stand in for a domain the first one declares later")
		app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: "evil", Consumes: consumesPricing})
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileApp(app)).To(MatchError(ContainSubstring("already belongs to ChoApplication/sameteam/same")))
		Expect(policyNames("same-pricing")).To(ConsistOf("default-deny", "allow-same-namespace"))

		By("leaving the namespace when the second one goes")
		Expect(k8sClient.Delete(ctx, impostor)).To(Succeed())
		_ = reconcileApp(impostor)
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", "same-pricing"), ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).To(BeNil())
		Expect(k8sClient.Get(ctx, keyOf("", "same-evil"), ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).NotTo(BeNil())

		By("waking everybody who depends on a namespace")
		r := &ChoApplicationReconciler{Client: k8sClient}
		Expect(r.applicationsOfNamespace(ctx, ns)).To(ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)}))
	})

	It("keeps a link closed when somebody else has the namespace at the other end", func() {
		app := newApp("ishop", choristerv1alpha1.DomainSpec{Name: "web"})
		app.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "p", Target: "ibank", TargetDomain: "pricing", Port: 8080, Consumers: []string{"web"}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		agreed := supplies.DeepCopy()
		agreed.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: "ishop", Domain: "web"}}
		target := newApp("ibank", choristerv1alpha1.DomainSpec{Name: "pricing", Supplies: agreed})
		createNamespace("ibank-pricing", map[string]string{labelApplication: "ibank", labelDomain: "pricing"},
			map[string]string{ownership.Annotation: "ChoApplication/team/ibank"})

		Expect(reconcileApp(target)).NotTo(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		Expect(policyNames("ishop-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
		links := meta.FindStatusCondition(app.Status.Conditions, "LinksReady")
		Expect(links.Status).To(Equal(metav1.ConditionFalse))
		Expect(links.Message).To(ContainSubstring(`does not belong to application "ibank"`))
	})

	It("does not take over namespaces that chorister didn't make", func() {
		Expect(reconcileApp(newApp("kube", choristerv1alpha1.DomainSpec{Name: "system"}))).To(MatchError(ContainSubstring("reserved for Kubernetes")))
		ns := createNamespace("cho-tools", map[string]string{"team": "x"}, nil)
		Expect(reconcileApp(newApp("cho", choristerv1alpha1.DomainSpec{Name: "tools"}))).To(MatchError(ContainSubstring("without the annotation chorister.dev/owner=ChoApplication/default/cho ")))
		Expect(policyNames("kube-system")).To(BeEmpty())
		Expect(policyNames(ns.Name)).To(BeEmpty())
		version := ns.ResourceVersion
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), ns)).To(Succeed())
		Expect(ns.ResourceVersion).To(Equal(version))
	})

	It("takes the limits of a ChoNetwork from the owner of its namespace", func() {
		newApp("net", choristerv1alpha1.DomainSpec{Name: "pay"}) // In "default", without limits.
		createNamespace("netteam", nil, nil)
		owner := inNamespace("netteam", newApp("net2", choristerv1alpha1.DomainSpec{Name: "pay"}))
		owner.Name = "net"
		owner.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{
			Allowlist: []choristerv1alpha1.EgressTarget{{Host: "good.example", Port: 443}},
		}}
		Expect(k8sClient.Create(ctx, owner)).To(Succeed())
		approved(owner)
		putOnRecord(owner)
		createNamespace("net-pay", map[string]string{labelApplication: "net", labelDomain: "pay"},
			map[string]string{ownership.Annotation: ownership.ApplicationOwner(owner)})

		message := func(name, application, host string) string {
			network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "net-pay"}, Spec: choristerv1alpha1.ChoNetworkSpec{
				Application: application, Domain: "pay",
				Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{host}},
			}}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			r := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
			return meta.FindStatusCondition(network.Status.Conditions, "Ready").Message
		}
		Expect(message("bad", "net", "bad.example")).To(ContainSubstring("bad.example"))
		Expect(message("other", "net2", "good.example")).To(ContainSubstring(`not "pay" of "net2"`))
		Expect(message("good", "net", "good.example")).To(ContainSubstring("reconciled"))
	})
})

func ciliumPolicyNames(namespace string) (names []string) {
	GinkgoHelper()
	list := &unstructured.UnstructuredList{}
	list.SetAPIVersion("cilium.io/v2")
	list.SetKind("CiliumNetworkPolicyList")
	Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
	for i := range list.Items {
		names = append(names, list.Items[i].GetName())
	}
	return names
}
