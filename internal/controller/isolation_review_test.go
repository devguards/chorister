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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

var _ = Describe("Isolation in unusual states", func() {
	const team = "review"
	type (
		application = choristerv1alpha1.ChoApplication
		domainSpec  = choristerv1alpha1.DomainSpec
	)
	createNamespace := func(name string, labels map[string]string) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
		ExpectWithOffset(1, k8sClient.Create(ctx, ns)).To(Succeed())
	}
	newApp := func(name string, links []choristerv1alpha1.LinkSpec, domains ...domainSpec) *application {
		app := &application{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: team},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
				},
				Domains: domains,
				Links:   links,
			},
		}
		ExpectWithOffset(1, k8sClient.Create(ctx, app)).To(Succeed())
		return app
	}
	reconcileWith := func(c client.Client, app *application) error {
		r := &ChoApplicationReconciler{Client: c, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		return err
	}
	reconcileApp := func(app *application) error { return reconcileWith(k8sClient, app) }
	condition := func(app *application, name string) metav1.Condition {
		found := meta.FindStatusCondition(app.Status.Conditions, name)
		ExpectWithOffset(1, found).NotTo(BeNil(), name)
		return *found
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
	// denying is a client that may not create the objects that match.
	denying := func(match func(client.Object) bool) client.Client {
		c, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		return interceptor.NewClient(c, interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, object client.Object, options ...client.CreateOption) error {
				if match(object) {
					return errors.New("denied " + object.GetName())
				}
				return c.Create(ctx, object, options...)
			},
		})
	}
	linkTo := func(target string) []choristerv1alpha1.LinkSpec {
		return []choristerv1alpha1.LinkSpec{{Name: "p", Target: target, TargetDomain: "pricing", Port: 8080, Consumers: []string{"web"}}}
	}
	pricingFor := func(consumer string) domainSpec {
		return domainSpec{Name: "pricing", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080,
			Consumers: []choristerv1alpha1.SupplyConsumer{{Application: consumer, Domain: "web"}}}}
	}

	BeforeEach(func() {
		err := k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: team}})
		if err != nil {
			Expect(client.IgnoreAlreadyExists(err)).To(Succeed())
		}
	})

	It("finishes the other policies when one can't be written", func() {
		app := newApp("part", nil,
			domainSpec{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
			domainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}})
		c := denying(func(object client.Object) bool {
			return object.GetName() == "default-deny" && object.GetNamespace() == "part-web"
		})
		Expect(reconcileWith(c, app)).To(MatchError(ContainSubstring("denied default-deny")))
		Expect(policyNames("part-web")).To(ConsistOf("allow-same-namespace", "allow-egress-to-auth-8080"))
		Expect(policyNames("part-auth")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-ingress-from-web-8080"))
	})

	It("doesn't link to an application in another namespace", func() {
		elsewhere := newApp("farbank", nil, pricingFor("farshop"))
		Expect(k8sClient.Delete(ctx, elsewhere)).To(Succeed())
		elsewhere = &application{ObjectMeta: metav1.ObjectMeta{Name: "farbank", Namespace: "default"}, Spec: elsewhere.Spec}
		Expect(k8sClient.Create(ctx, elsewhere)).To(Succeed())
		app := newApp("farshop", linkTo("farbank"), domainSpec{Name: "web"})
		Expect(reconcileApp(elsewhere)).To(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		Expect(condition(app, "LinksReady").Message).To(ContainSubstring(`there is no application "farbank" in namespace "review"`))
		Expect(policyNames("farshop-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
	})

	It("reports a link that can never work as a problem of the spec", func() {
		app := newApp("badlink", []choristerv1alpha1.LinkSpec{{Name: "p", Target: "bank", TargetDomain: "pricing", Port: 8080, Consumers: []string{"nobody"}}}, domainSpec{Name: "web"})
		Expect(reconcileApp(app)).To(Succeed())
		Expect(condition(app, "Valid").Status).To(Equal(metav1.ConditionFalse))
		Expect(condition(app, "Valid").Message).To(ContainSubstring(`names consumer "nobody"`))
		Expect(condition(app, "Ready").Status).To(Equal(metav1.ConditionFalse))
	})

	// The other tests call Reconcile. This one runs the controllers, to see that they
	// wake up by themselves when something they depend on changes.
	It("follows changes in what it depends on", func() {
		const home = "watching"
		createNamespace(home, nil)
		in := func(app *application) *application {
			return &application{ObjectMeta: metav1.ObjectMeta{Name: app.Name, Namespace: home}, Spec: app.Spec}
		}
		newWatched := func(name string, links []choristerv1alpha1.LinkSpec, domains ...domainSpec) *application {
			template := &application{ObjectMeta: metav1.ObjectMeta{Name: name}}
			template.Spec = choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a@example.com"}, Domains: domains, Links: links,
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
			}
			app := in(template)
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			return app
		}

		noName := true // Another test may have used the names of these controllers.
		options := ctrl.Options{Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0"}
		options.Controller.SkipNameValidation = &noName
		options.Cache = cache.Options{DefaultNamespaces: map[string]cache.Config{home: {}, "wshop-web": {}, "wbank-pricing": {}}}
		mgr, err := ctrl.NewManager(cfg, options)
		Expect(err).NotTo(HaveOccurred())
		Expect((&ChoApplicationReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme(), AuditLogger: audit.NewNoopLogger()}).SetupWithManager(mgr)).To(Succeed())
		Expect((&ChoNetworkReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme()}).SetupWithManager(mgr)).To(Succeed())
		running, stop := context.WithCancel(ctx)
		stopped := make(chan error, 1)
		go func() { stopped <- mgr.Start(running) }()
		defer func() { stop(); Expect(<-stopped).To(Succeed()) }()

		const soon, often = 10 * time.Second, 50 * time.Millisecond
		// settle lets the controllers finish with earlier changes. Otherwise work that is
		// still waiting could do what the next change should, and hide a missing watch.
		settle := func() { time.Sleep(time.Second) }
		newWatched("wshop", linkTo("wbank"), domainSpec{Name: "web"})
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ConsistOf("default-deny", "allow-same-namespace"))

		By("opening the consumer's side when the other application appears and gets its namespace")
		bank := newWatched("wbank", nil, pricingFor("wshop"))
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ContainElement("link-egress-to-wbank-pricing-8080"))
		Eventually(policyNames, soon, often).WithArguments("wbank-pricing").Should(ContainElement("link-ingress-from-wshop-web-8080"))

		By("putting back what somebody changed on a namespace")
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", "wbank-pricing"), ns)).To(Succeed())
		ns.Labels["pod-security.kubernetes.io/enforce"] = "privileged"
		Expect(k8sClient.Update(ctx, ns)).To(Succeed())
		Eventually(func() string {
			Expect(k8sClient.Get(ctx, keyOf("", "wbank-pricing"), ns)).To(Succeed())
			return ns.Labels["pod-security.kubernetes.io/enforce"]
		}, soon, often).Should(Equal("restricted"))

		By("closing the consumer's side when consent goes")
		settle()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
		bank.Spec.Domains[0].Supplies.Consumers = nil
		Expect(k8sClient.Update(ctx, bank)).To(Succeed())
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ConsistOf("default-deny", "allow-same-namespace"))

		By("closing internet ingress when the application restricts the domain")
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "public", Namespace: "wbank-pricing"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "wbank", Domain: "pricing",
			Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/jwks", Issuer: "https://idp.example"}}},
		}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		Eventually(policyNames, soon, often).WithArguments("wbank-pricing").Should(ContainElement("public-ingress"))
		settle()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
		bank.Spec.Domains[0].Sensitivity = "restricted"
		Expect(k8sClient.Update(ctx, bank)).To(Succeed())
		Eventually(policyNames, soon, often).WithArguments("wbank-pricing").ShouldNot(ContainElement("public-ingress"))
	})
})
