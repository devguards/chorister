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
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// reconciles returns how much work the controllers of all managers in this process were given and have done.
func reconciles() float64 {
	GinkgoHelper()
	families, err := metrics.Registry.Gather()
	Expect(err).NotTo(HaveOccurred())
	var n float64
	for _, family := range families {
		if name := family.GetName(); name == "workqueue_adds_total" || name == "controller_runtime_reconcile_total" {
			for _, m := range family.GetMetric() {
				n += m.GetCounter().GetValue()
			}
		}
	}
	Expect(n).To(BeNumerically(">", 0), "there is no such number any more")
	return n
}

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
		approved(app)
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

	It("doesn't take a namespace for its labels", func() {
		createNamespace("lab-new", map[string]string{labelApplication: "lab", labelDomain: "new"})
		app := newApp("lab", nil, domainSpec{Name: "new"}, domainSpec{Name: "late"})
		Expect(reconcileApp(app)).To(MatchError(ContainSubstring("without the annotation chorister.dev/owner=ChoApplication/review/lab ")))
		Expect(condition(app, "Ready").Reason).To(Equal("NamespaceRefused"))
		Expect(policyNames("lab-new")).To(BeEmpty())
		Expect(policyNames("lab-late")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(app.Status.DomainNamespaces).To(Equal(map[string]string{"late": "lab-late"}))

		By("not even when the status lists it")
		app.Status.DomainNamespaces["new"] = "lab-new"
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(reconcileApp(app)).To(MatchError(ContainSubstring("lab-new can't be used")))
		Expect(app.Status.DomainNamespaces).NotTo(HaveKey("new"))

		By("doing the same for sandboxes")
		createNamespace("lab-new-sandbox-al", map[string]string{labelApplication: "lab", labelDomain: "new", labelSandbox: "al"})
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "lab-al", Namespace: team},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "lab", Domain: "new", Name: "al", Owner: "a@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		r := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
		Expect(err).To(MatchError(ContainSubstring("without the annotation chorister.dev/owner=ChoSandbox/review/lab-al ")))
	})

	It("keeps the status within the size the API accepts", func() {
		const links = 150
		consumers := []string{"web", "shop"}
		app := newApp("many", nil, domainSpec{Name: "web"}, domainSpec{Name: "shop"}, domainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}})
		target := newApp("manybank", nil, domainSpec{Name: "pricing", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 1000,
			Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "many", Domain: "web"}, {Application: "many", Domain: "shop"}}}})
		for i := range links {
			app.Spec.Links = append(app.Spec.Links, choristerv1alpha1.LinkSpec{
				Name: fmt.Sprintf("link-%d", i), Target: "manybank", TargetDomain: "pricing", Port: 1000 + i, Consumers: consumers})
			app.Spec.Domains[2].Supplies.Services = append(app.Spec.Domains[2].Supplies.Services, fmt.Sprintf("supplied-%d", i))
		}
		services := make([]string, links)
		for i := range services {
			services[i] = fmt.Sprintf("missing-%d", i)
		}
		app.Spec.Domains[0].Consumes = []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: services, Port: 8080}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileApp(target)).To(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		Expect(reconcileApp(target)).To(Succeed()) // It opens its side once the consumer has a namespace.
		Expect(reconcileApp(app)).To(Succeed())

		Expect(condition(app, "LinksReady").ObservedGeneration).To(Equal(app.Generation))
		Expect(condition(app, "LinksReady").Message).To(HavePrefix(`link "link-1" from web`))
		Expect(condition(app, "LinksReady").Message).To(MatchRegexp(`; and \d+ more$`))
		Expect(condition(app, "Valid").Message).To(ContainSubstring(`"missing-0"`))

		By("cutting a single long message, which the API counts in characters")
		setCondition(&app.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "Long", Message: strings.Repeat("é", 40000)})
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(condition(app, "Ready").Message).To(HaveSuffix("characters more)"))
	})

	It("doesn't call a link open before the target has opened its side", func() {
		for _, sensitivity := range []string{"internal", "restricted"} { // They get different kinds of policy.
			name := "wait" + sensitivity
			pricing := pricingFor(name + "shop")
			pricing.Sensitivity = sensitivity
			target := newApp(name+"bank", nil, pricing)
			app := newApp(name+"shop", linkTo(name+"bank"), domainSpec{Name: "web"})
			Expect(reconcileApp(target)).To(Succeed()) // The consumer has no namespace yet.
			r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			request := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)}

			result, err := r.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(linkCheckInterval))
			Expect(k8sClient.Get(ctx, request.NamespacedName, app)).To(Succeed())
			Expect(condition(app, "LinksReady").Status).To(Equal(metav1.ConditionFalse))
			Expect(condition(app, "LinksReady").Message).To(ContainSubstring("waiting for application %q to open its side", target.Name))

			Expect(reconcileApp(target)).To(Succeed())
			result, err = r.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(encryptionCheckInterval), "when it asks the nodes again")
			Expect(k8sClient.Get(ctx, request.NamespacedName, app)).To(Succeed())
			Expect(condition(app, "LinksReady").Status).To(Equal(metav1.ConditionTrue), condition(app, "LinksReady").Message)
		}
	})

	It("reports the links even when the reconcile fails", func() {
		target := newApp("failbank", nil, pricingFor("failshop"))
		app := newApp("failshop", linkTo("failbank"), domainSpec{Name: "web"})
		Expect(reconcileApp(app)).To(Succeed())
		Expect(reconcileApp(target)).To(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		Expect(condition(app, "LinksReady").Status).To(Equal(metav1.ConditionTrue))

		By("not calling a link open that may not be")
		createNamespace("failshop-taken", nil)
		app.Spec.Domains = append(app.Spec.Domains, domainSpec{Name: "taken"})
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(reconcileApp(app)).NotTo(Succeed())
		links := condition(app, "LinksReady")
		Expect(links.Status).To(Equal(metav1.ConditionUnknown))
		Expect(links.Message).To(HavePrefix("The last reconcile failed, see Ready"))

		By("saying that it closed")
		target.Spec.Domains[0].Supplies.Consumers = nil
		Expect(k8sClient.Update(ctx, target)).To(Succeed())
		approved(target)
		Expect(reconcileApp(app)).NotTo(Succeed())
		Expect(policyNames("failshop-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
		links = condition(app, "LinksReady")
		Expect(links.Status).To(Equal(metav1.ConditionFalse))
		Expect(links.ObservedGeneration).To(Equal(app.Generation))
		Expect(links.Message).To(ContainSubstring("has not agreed"))
	})

	It("doesn't call a link open that it closed while the audit log is down", func() {
		target := newApp("downbank", nil, pricingFor("downshop"))
		app := newApp("downshop", linkTo("downbank"), domainSpec{Name: "web"}, domainSpec{Name: "other"})
		open := func() {
			Expect(reconcileApp(app)).To(Succeed())
			Expect(reconcileApp(target)).To(Succeed())
			Expect(reconcileApp(app)).To(Succeed())
			Expect(condition(app, "LinksReady").Status).To(Equal(metav1.ConditionTrue))
		}
		linksWithoutLog := func() metav1.Condition {
			r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewFailingLogger(errors.New("loki is down"))}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			ExpectWithOffset(1, err).To(MatchError(ContainSubstring("loki is down")))
			ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			ExpectWithOffset(1, condition(app, "Ready").Reason).To(Equal("AuditWriteFailed"))
			return condition(app, "LinksReady")
		}
		consent := target.Spec.Domains[0].Supplies.Consumers
		agree := func(consumers []choristerv1alpha1.SupplyConsumer) {
			target.Spec.Domains[0].Supplies.Consumers = consumers
			ExpectWithOffset(1, k8sClient.Update(ctx, target)).To(Succeed())
			approved(target)
			approved(target)
		}
		open()

		By("waiting with a change of its own when the consent is withdrawn")
		app.Spec.Owners = []string{"b@example.com"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(linksWithoutLog().Status).To(Equal(metav1.ConditionUnknown))
		agree(nil)
		links := linksWithoutLog()
		Expect(policyNames("downshop-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(links.Status).To(Equal(metav1.ConditionFalse))
		Expect(links.Message).To(ContainSubstring("has not agreed"))
		linksWithoutLog() // Notes once that the closed policy is gone.
		version := app.ResourceVersion
		linksWithoutLog()
		Expect(app.ResourceVersion).To(Equal(version), "a write per retry wakes the controller again")
		agree(consent)
		open()

		By("waiting to record that a namespace was refused")
		other := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "downshop-other"}, other)).To(Succeed())
		other.Annotations[ownership.Annotation] = "ChoApplication/else/downshop"
		Expect(k8sClient.Update(ctx, other)).To(Succeed())
		Expect(linksWithoutLog().Status).To(Equal(metav1.ConditionUnknown))
		other.Annotations[ownership.Annotation] = ownership.ApplicationOwner(app)
		Expect(k8sClient.Update(ctx, other)).To(Succeed())
		open()

		By("being deleted")
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		links = linksWithoutLog()
		Expect(policyNames("downshop-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(links.Status).To(Equal(metav1.ConditionFalse))
		Expect(links.Message).To(ContainSubstring("being deleted"))
	})

	It("keeps the tracing policies of two applications apart", func() {
		get := func(namespace string) error {
			object := &unstructured.Unstructured{}
			object.SetAPIVersion("cilium.io/v1alpha1")
			object.SetKind("TracingPolicyNamespaced")
			return k8sClient.Get(ctx, keyOf(namespace, "auth-runtime-tracing"), object)
		}
		a := newApp("tra", nil, domainSpec{Name: "auth", Sensitivity: "restricted"})
		b := newApp("trb", nil, domainSpec{Name: "auth", Sensitivity: "restricted"})
		Expect(reconcileApp(a)).To(Succeed())
		Expect(reconcileApp(b)).To(Succeed())
		Expect(get("tra-auth")).To(Succeed())
		Expect(get("trb-auth")).To(Succeed())

		// By default the API drops fields that Tetragon's definition doesn't have.
		policy := compiler.CompileTetragonTracingPolicy(a, a.Spec.Domains[0])
		policy.SetName("strict")
		Expect(client.WithFieldValidation(k8sClient, metav1.FieldValidationStrict).Create(ctx, policy, client.DryRunAll)).To(Succeed())

		a.Spec.Domains[0].Sensitivity = ""
		Expect(k8sClient.Update(ctx, a)).To(Succeed())
		approved(a)
		Expect(reconcileApp(a)).To(Succeed())
		Expect(apierrors.IsNotFound(get("tra-auth"))).To(BeTrue())
		Expect(get("trb-auth")).To(Succeed())
	})

	It("doesn't let a sandbox change the names its namespace is made of", func() {
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "fixed", Namespace: team},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "app", Domain: "pay", Name: "al", Owner: "a@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		for _, change := range []func(*choristerv1alpha1.ChoSandboxSpec){
			func(s *choristerv1alpha1.ChoSandboxSpec) { s.Application = "x" },
			func(s *choristerv1alpha1.ChoSandboxSpec) { s.Domain = "x" },
			func(s *choristerv1alpha1.ChoSandboxSpec) { s.Name = "x" },
		} {
			changed := sandbox.DeepCopy()
			change(&changed.Spec)
			Expect(k8sClient.Update(ctx, changed)).To(MatchError(ContainSubstring("create a new sandbox instead")))
		}
		sandbox.Spec.Owner = "b@example.com"
		Expect(k8sClient.Update(ctx, sandbox)).To(Succeed())
	})

	newDatabase := func(app, domain, name string) *choristerv1alpha1.ChoDatabase {
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: app + "-" + domain},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app, Domain: domain, Engine: "postgres", Size: "small"}}
		ExpectWithOffset(1, k8sClient.Create(ctx, db)).To(Succeed())
		return db
	}

	It("opens a database to the domains that both sides declare, says what they still need, and closes it when it goes", func() {
		uses := []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}, {Domain: "auth", Services: []string{"main"}, Port: 5432}}
		bank := newApp("dbbank", nil, domainSpec{Name: "web", Consumes: uses}, domainSpec{Name: "other"},
			domainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api", "main"}, Port: 8080,
				Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "dbshop", Domain: "web"}}}})
		shop := newApp("dbshop", []choristerv1alpha1.LinkSpec{{Name: "d", Target: "dbbank", TargetDomain: "auth", Port: 5432, Consumers: []string{"web"}}}, domainSpec{Name: "web"})
		round := func() {
			GinkgoHelper()
			for _, app := range []*application{shop, bank, shop} {
				Expect(reconcileApp(app)).To(Succeed())
			}
		}
		always := []any{"default-deny", "allow-same-namespace"}
		expectClosed := func(why string) {
			GinkgoHelper()
			round()
			Expect(policyNames("dbbank-auth")).To(ConsistOf(append(always, "allow-ingress-from-web-8080")...))
			Expect(policyNames("dbbank-web")).To(ConsistOf(append(always, "allow-egress-to-auth-8080")...))
			Expect(policyNames("dbshop-web")).To(ConsistOf(always...))
			for _, c := range []metav1.Condition{condition(bank, "Valid"), condition(shop, "LinksReady")} {
				Expect(c.Status).To(Equal(metav1.ConditionFalse))
				Expect(c.Message).To(ContainSubstring(why))
			}
			for _, app := range []*application{bank, shop} {
				Expect(meta.FindStatusCondition(app.Status.Conditions, conditionDataLinks)).To(BeNil())
			}
		}
		round()
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "dbbank-auth"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "dbbank", Domain: "auth", Image: "example.com/api:1", Port: ptr.To(int32(8080))}})).To(Succeed())
		expectClosed("has nothing of that name now")

		db := newDatabase("dbbank", "auth", "main")
		round()
		// A database out of a backup knows the logins of that time: nobody gets in until chorister's script ran there.
		Expect(policyNames("dbbank-auth")).To(ConsistOf(append(always, "allow-ingress-from-web-8080")...))
		Expect(policyNames("dbbank-web")).To(ConsistOf(append(always, "allow-egress-to-auth-8080", "database-allow-egress-to-auth-5432")...))
		Expect(policyNames("dbbank-other")).To(ConsistOf(always...))
		Expect(policyNames("dbshop-web")).To(ConsistOf(append(always, "database-link-egress-to-dbbank-auth-5432")...))
		Expect(condition(bank, "Valid").Status).To(Equal(metav1.ConditionTrue), condition(bank, "Valid").Message)
		Expect(condition(shop, "LinksReady").Status).To(Equal(metav1.ConditionFalse))
		Expect(condition(shop, "LinksReady").Message).To(ContainSubstring("is closed: the way to ChoDatabase main opens when dbshop.web has its login there"))
		for _, app := range []*application{bank, shop} {
			needs := condition(app, conditionDataLinks)
			Expect([]any{needs.Status, needs.Reason}).To(Equal([]any{metav1.ConditionFalse, "LoginNotReady"}))
			Expect(needs.Message).To(ContainSubstring("The way is closed until its login is ready"))
			db.Status.Consumers = append(db.Status.Consumers, choristerv1alpha1.DatabaseConsumer{Application: app.Name, Domain: "web", User: app.Name + ".web",
				Access: "read", Since: metav1.Now(), Secret: "web--from--dbbank-auth--main-credentials", Works: true, Admitted: true})
		}
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		round()
		Expect(policyNames("dbbank-auth")).To(ConsistOf(append(always, "allow-ingress-from-web-8080", "database-allow-ingress-from-web-5432", "database-link-ingress-from-dbshop-web-5432")...))
		Expect(condition(shop, "LinksReady").Status).To(Equal(metav1.ConditionTrue))
		for _, app := range []*application{bank, shop} {
			needs := condition(app, conditionDataLinks)
			Expect([]any{needs.Status, needs.Reason}).To(Equal([]any{metav1.ConditionTrue, "LoginReady"}))
			Expect(needs.Message).To(Equal(fmt.Sprintf("Domain web reaches ChoDatabase main at auth-main.dbbank-auth.svc:5432. "+
				"Secret web--from--dbbank-auth--main-credentials in %[1]s-web opens it as user %[1]s.web, who can only read", app.Name)))
		}

		By("the database being away for a while")
		for _, away := range []bool{true, false} {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
			state := choristerv1alpha1.DatabaseState{UID: string(db.UID), Primary: "auth-main-0"}
			if away {
				state.AwaySince = &metav1.Time{Time: time.Date(2026, 12, 25, 1, 53, 30, 0, time.UTC)}
			}
			bank.Status.Databases = map[string]choristerv1alpha1.DatabaseState{"auth/main": state}
			Expect(k8sClient.Status().Update(ctx, bank)).To(Succeed())
			round()
			for _, app := range []*application{bank, shop} {
				needs := condition(app, conditionDataLinks)
				Expect(needs.Status == metav1.ConditionFalse && needs.Reason == "DatabaseAway").To(Equal(away))
				Expect(strings.Contains(needs.Message, "svc:5432. Nobody can use the database now, since 2026-12-25T01:53:30Z. Secret web--from")).To(Equal(away))
			}
		}

		By("archiving it")
		db.Status.Lifecycle = lifecycleArchived
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		expectClosed("is archived, so it stays closed")
		db.Status.Lifecycle = lifecycleActive
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		round()
		Expect(policyNames("dbbank-auth")).To(ContainElement("database-allow-ingress-from-web-5432"))

		By("not calling it open while the way can't be checked")
		broken := &listFails{Client: k8sClient}
		_, _, err := (&ChoApplicationReconciler{Client: broken}).reportPaths(ctx, bank, nil, ownership.Owners{}, false)
		Expect(err).To(HaveOccurred())
		Expect(condition(bank, conditionDataLinks).Status).To(Equal(metav1.ConditionUnknown))

		By("deleting it")
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		newDatabase("dbbank", "auth", "renamed")
		expectClosed("has nothing of that name now")
	})

	It("says that a cache of another domain asks for no login", func() {
		app := newApp("hotapp", nil, domainSpec{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"hot"}, Port: 6379}}},
			domainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"hot"}, Port: 6379}})
		Expect(reconcileApp(app)).To(Succeed())
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "hot", Namespace: "hotapp-auth"},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: "hotapp", Domain: "auth", Size: "small"}})).To(Succeed())
		Expect(reconcileApp(app)).To(Succeed())
		Expect(policyNames("hotapp-auth")).To(ContainElement("cache-allow-ingress-from-web-6379"))
		needs := condition(app, conditionDataLinks)
		Expect(needs.Reason).To(Equal("NoLogin"))
		Expect(needs.Message).To(ContainSubstring("every pod in hotapp-web can read and change everything in it"))
	})

	It("says which supplied services other domains can't reach", func() {
		supplies := func(services ...string) *choristerv1alpha1.SupplySpec {
			return &choristerv1alpha1.SupplySpec{Services: services, Port: 6379}
		}
		app := newApp("sup", nil,
			domainSpec{Name: "open", Supplies: supplies("api", "main", "hot")},
			domainSpec{Name: "vault", Sensitivity: "restricted", Supplies: supplies("api", "tokens", "events")})
		Expect(reconcileApp(app)).To(Succeed())
		Expect(condition(app, "Valid").Status).To(Equal(metav1.ConditionTrue))

		cacheIn := func(domain, name string) client.Object {
			return &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "sup-" + domain},
				Spec: choristerv1alpha1.ChoCacheSpec{Application: "sup", Domain: domain, Size: "small"}}
		}
		for _, object := range []client.Object{
			&choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "sup-open"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "sup", Domain: "open", Engine: "postgres", Size: "small"}},
			cacheIn("open", "hot"), cacheIn("vault", "tokens"), cacheIn("vault", "not-supplied"),
			&choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "events", Namespace: "sup-vault"},
				Spec: choristerv1alpha1.ChoQueueSpec{Application: "sup", Domain: "vault", Type: "nats", Size: "small"}},
			&choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "sup-open"},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: "sup", Domain: "open", Image: "nginx:latest", Port: ptr.To(int32(8080))}},
		} {
			Expect(k8sClient.Create(ctx, object)).To(Succeed())
		}
		Expect(reconcileApp(app)).To(Succeed())
		valid := condition(app, "Valid")
		Expect(valid.Status).To(Equal(metav1.ConditionFalse))
		Expect(strings.Split(valid.Message, "; ")).To(ConsistOf(
			ContainSubstring(`domain "vault" supplies "tokens", which is a ChoCache`),
			ContainSubstring(`domain "vault" supplies "events", which is a ChoQueue`),
			ContainSubstring(`domain "open" supplies "api" on port 6379 (supplies.port), where nothing answers: this ChoCompute has port 8080`),
		))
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
		approved(elsewhere)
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

	It("refuses a ChoNetwork in a namespace with labels and no owner", func() {
		createNamespace("early-pay", map[string]string{labelApplication: "early", labelDomain: "pay"})
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: "early-pay"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "early", Domain: "pay", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"any.example"}},
		}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		r := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
		Expect(network.Status.Conditions[0].Message).To(ContainSubstring("no owner"))
		list := &unstructured.UnstructuredList{}
		list.SetAPIVersion("cilium.io/v2")
		list.SetKind("CiliumNetworkPolicyList")
		Expect(k8sClient.List(ctx, list, client.InNamespace("early-pay"))).To(Succeed())
		Expect(list.Items).To(BeEmpty())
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
			approved(app)
			return app
		}

		noName := true // Another test may have used the names of these controllers.
		options := ctrl.Options{Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0"}
		options.Controller.SkipNameValidation = &noName
		options.Cache = cache.Options{DefaultNamespaces: map[string]cache.Config{home: {}, "wshop-web": {}, "wbank-pricing": {}, "wshop-web-sandbox-al": {}, "wshop-web-sandbox-bo": {}}}
		mgr, err := ctrl.NewManager(cfg, options)
		Expect(err).NotTo(HaveOccurred())
		Expect((&ChoApplicationReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme(), AuditLogger: audit.NewNoopLogger()}).SetupWithManager(mgr)).To(Succeed())
		Expect((&ChoNetworkReconciler{Client: everythingPromoted{mgr.GetClient()}, Scheme: mgr.GetScheme(), AuditLogger: audit.NewNoopLogger()}).SetupWithManager(mgr)).To(Succeed())
		sandboxLog := &slowLogger{}
		Expect((&ChoSandboxReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme(), AuditLogger: sandboxLog}).SetupWithManager(mgr)).To(Succeed())
		Expect((&ChoDomainMembershipReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: mgr.GetScheme(), AuditLogger: audit.NewNoopLogger()}).SetupWithManager(mgr)).To(Succeed())
		running, stop := context.WithCancel(ctx)
		stopped := make(chan error, 1)
		go func() { stopped <- mgr.Start(running) }()
		defer func() { stop(); Expect(<-stopped).To(Succeed()) }()

		const soon, often = 10 * time.Second, 50 * time.Millisecond
		// settle lets the controllers finish with earlier changes. Otherwise work that is
		// still waiting could do what the next change should, and hide a missing watch.
		settle := func() {
			GinkgoHelper()
			quiet, last := time.Now(), reconciles()
			for end := time.Now().Add(time.Minute); time.Since(quiet) < 500*time.Millisecond; time.Sleep(20 * time.Millisecond) {
				Expect(time.Now()).To(BeTemporally("<", end), "the controllers never finish")
				if n := reconciles(); n != last {
					quiet, last = time.Now(), n
				}
			}
		}
		newWatched("wshop", linkTo("wbank"), domainSpec{Name: "web"})
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ConsistOf("default-deny", "allow-same-namespace"))

		By("opening the consumer's side when the other application appears and gets its namespace")
		bank := newWatched("wbank", nil, pricingFor("wshop"))
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ContainElement("link-egress-to-wbank-pricing-8080"))
		Eventually(policyNames, soon, often).WithArguments("wbank-pricing").Should(ContainElement("link-ingress-from-wshop-web-8080"))

		By("saying at once when a pod of a domain isn't ready, is, or has finished")
		settle()
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "waits", Namespace: "wshop-web"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app"}}}}
		restrictPod(&pod.Spec, ptr.To(int64(1000)))
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		health := func() string {
			app := &application{}
			Expect(k8sClient.Get(ctx, keyOf(home, "wshop"), app)).To(Succeed())
			return meta.FindStatusCondition(app.Status.Conditions, "DomainHealthy-web").Message
		}
		Eventually(health, soon, often).Should(Equal("1 of 1 pods of domain web aren't ready, such as waits"))
		settle()
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		Eventually(health, soon, often).Should(Equal("Domain web is healthy"))
		settle()
		pod.Status.Phase = corev1.PodSucceeded
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		Eventually(health, soon, often).Should(Equal("Domain web runs no pods"))

		By("putting back what somebody changed on a namespace")
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", "wbank-pricing"), ns)).To(Succeed())
		ns.Labels["pod-security.kubernetes.io/enforce"] = "privileged"
		Expect(k8sClient.Update(ctx, ns)).To(Succeed())
		Eventually(func() string {
			Expect(k8sClient.Get(ctx, keyOf("", "wbank-pricing"), ns)).To(Succeed())
			return ns.Labels["pod-security.kubernetes.io/enforce"]
		}, soon, often).Should(Equal("restricted"))

		By("closing the way to a database when it is archived")
		settle()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
		before := bank.DeepCopy() // A patch, because the controllers write to these too.
		bank.Spec.Domains[0].Supplies.Services = []string{"api", "main"}
		Expect(k8sClient.Patch(ctx, bank, client.MergeFrom(before))).To(Succeed())
		approved(bank)
		shop := &application{}
		Expect(k8sClient.Get(ctx, keyOf(home, "wshop"), shop)).To(Succeed())
		before = shop.DeepCopy()
		shop.Spec.Links = append(shop.Spec.Links, choristerv1alpha1.LinkSpec{Name: "d", Target: "wbank", TargetDomain: "pricing", Port: 5432, Consumers: []string{"web"}})
		Expect(k8sClient.Patch(ctx, shop, client.MergeFrom(before))).To(Succeed())
		approved(shop)
		db := newDatabase("wbank", "pricing", "main")
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ContainElement("database-link-egress-to-wbank-pricing-5432"))
		settle()
		db.Status.Lifecycle = lifecycleArchived
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ConsistOf("default-deny", "allow-same-namespace", "link-egress-to-wbank-pricing-8080"))
		Eventually(policyNames, soon, often).WithArguments("wbank-pricing").ShouldNot(ContainElement(HavePrefix("database-")))

		By("closing the consumer's side when consent goes")
		settle()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
		bank.Spec.Domains[0].Supplies.Consumers = nil
		Expect(k8sClient.Update(ctx, bank)).To(Succeed())
		approved(bank)
		Eventually(policyNames, soon, often).WithArguments("wshop-web").Should(ConsistOf("default-deny", "allow-same-namespace"))

		By("putting back policies that somebody deleted")
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "al", Namespace: home},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "wshop", Domain: "web", Name: "al", Owner: "a@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		for _, namespace := range []string{"wshop-web", "wshop-web-sandbox-al"} {
			Eventually(ciliumPolicyNames, soon, often).WithArguments(namespace).Should(ContainElement("allow-dns"))
			settle()
			Expect(k8sClient.Delete(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: namespace}})).To(Succeed())
			Eventually(policyNames, soon, often).WithArguments(namespace).Should(ContainElement("default-deny"))
			settle()
			dns := &unstructured.Unstructured{}
			dns.SetAPIVersion("cilium.io/v2")
			dns.SetKind("CiliumNetworkPolicy")
			dns.SetName("allow-dns")
			dns.SetNamespace(namespace)
			Expect(k8sClient.Delete(ctx, dns)).To(Succeed())
			Eventually(ciliumPolicyNames, soon, often).WithArguments(namespace).Should(ContainElement("allow-dns"))
		}

		By("letting the new owner into a sandbox when the audit log has that change")
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "al", Namespace: home},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "wshop", Domain: "web", Identity: "b@example.com", Role: "developer"}}
		Expect(k8sClient.Create(ctx, member)).To(Succeed())
		access := func(namespace string) int {
			list := &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
			return len(list.Items)
		}
		Eventually(access, soon, often).WithArguments("wshop-web").Should(Equal(1))
		settle()
		sandboxLog.Lock()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		sandbox.Spec.Owner = "b@example.com"
		Expect(k8sClient.Update(ctx, sandbox)).To(Succeed())
		settle()
		Expect(access("wshop-web-sandbox-al")).To(BeZero())
		sandboxLog.Unlock()
		Eventually(access, soon, often).WithArguments("wshop-web-sandbox-al").Should(Equal(1))

		By("asking the DNS servers that the ChoCluster names")
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "own-dns"}, Spec: choristerv1alpha1.ChoClusterSpec{DNS: &choristerv1alpha1.DNSSpec{
			ClusterDomain: "corp.example", Servers: []choristerv1alpha1.DNSServer{{Namespace: "openshift-dns", PodLabels: map[string]string{"dns": "default"}, Port: 5353}}}}}
		rules := func() string {
			GinkgoHelper()
			var all []string
			for _, policy := range []client.ObjectKey{keyOf("wshop-web", "allow-dns"), keyOf("wshop-web-sandbox-al", "allow-dns"), keyOf("wshop-web-sandbox-al", "out-egress")} {
				found := &unstructured.Unstructured{}
				found.SetAPIVersion("cilium.io/v2")
				found.SetKind("CiliumNetworkPolicy")
				Expect(client.IgnoreNotFound(k8sClient.Get(ctx, policy, found))).To(Succeed())
				if found.Object["spec"] == nil {
					continue
				}
				text := fmt.Sprint(found.Object["spec"])
				one := []string{policy.Name}
				for _, word := range []string{"*.cluster.local", "*.corp.example", "kube-dns", "k8s:dns:default", "openshift-dns", "port:53 ", "port:5353 "} {
					if strings.Contains(text, word) {
						one = append(one, strings.TrimSpace(word))
					}
				}
				all = append(all, strings.Join(one, " "))
			}
			return strings.Join(all, ", ")
		}
		const usual = "allow-dns *.cluster.local kube-dns port:53, allow-dns *.cluster.local kube-dns port:53"
		const own = "allow-dns *.corp.example k8s:dns:default openshift-dns port:5353, allow-dns *.corp.example k8s:dns:default openshift-dns port:5353"
		Expect(rules()).To(Equal(usual))
		settle()
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		Eventually(rules, soon, often).Should(Equal(own))

		By("looking at the sandboxes when their budget changes, or what is left of it")
		// The controllers write to the application too, so these are patches.
		editSandboxes := func(edit func(*choristerv1alpha1.SandboxPolicy)) {
			GinkgoHelper()
			settle()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(shop), shop)).To(Succeed())
			before := shop.DeepCopy()
			if shop.Spec.Policy.Sandbox == nil {
				shop.Spec.Policy.Sandbox = &choristerv1alpha1.SandboxPolicy{}
			}
			edit(shop.Spec.Policy.Sandbox)
			Expect(k8sClient.Patch(ctx, shop, client.MergeFrom(before))).To(Succeed())
		}
		phase := func(name string) string {
			GinkgoHelper()
			found := &choristerv1alpha1.ChoSandbox{}
			Expect(k8sClient.Get(ctx, keyOf(home, name), found)).To(Succeed())
			return found.Status.Phase
		}
		dear := func(name string) *choristerv1alpha1.ChoStorage {
			return &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: "wshop-web-sandbox-" + name},
				Spec: choristerv1alpha1.ChoStorageSpec{Application: "wshop", Domain: "web", Variant: "block", Size: ptr.To(resource.MustParse("100Gi"))}}
		}
		cluster.Spec.FinOps = &choristerv1alpha1.FinOpsSpec{Rates: &choristerv1alpha1.CostRates{StoragePerGBMonth: ptr.To(resource.MustParse("1"))}}
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(k8sClient.Create(ctx, dear("al"))).To(Succeed())
		editSandboxes(func(policy *choristerv1alpha1.SandboxPolicy) { policy.DefaultBudgetPerDomain = ptr.To(int64(50)) })
		Eventually(phase, soon, often).WithArguments("al").Should(Equal("BudgetExceeded"))
		other := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "bo", Namespace: home},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "wshop", Domain: "web", Name: "bo", Owner: "a@example.com"}}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		Eventually(phase, soon, often).WithArguments("bo").Should(Equal("BudgetExceeded"))
		settle()
		Expect(k8sClient.Delete(ctx, dear("al"))).To(Succeed())
		Eventually(phase, soon, often).WithArguments("bo").Should(Equal("Active"))
		settle()
		Expect(k8sClient.Create(ctx, dear("bo"))).To(Succeed())
		Eventually(phase, soon, often).WithArguments("al").Should(Equal("BudgetExceeded"))
		settle()
		Expect(k8sClient.Delete(ctx, other)).To(Succeed())
		Eventually(phase, soon, often).WithArguments("al").Should(Equal("Active"))

		By("looking at a sandbox when the days it may be idle change")
		editSandboxes(func(policy *choristerv1alpha1.SandboxPolicy) { policy.MaxIdleDays = ptr.To(3) })
		Eventually(func() *metav1.Condition {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
			return meta.FindStatusCondition(sandbox.Status.Conditions, conditionIdleWarning)
		}, soon, often).ShouldNot(BeNil())

		By("closing what a ChoNetwork opens in a sandbox that is being deleted, before the audit log knows")
		Eventually(func() error { // Its controller still writes that it has other policies now.
			if err := k8sClient.Get(ctx, keyOf(home, "wshop"), shop); err != nil {
				return err
			}
			shop.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "a.example", Port: 443}}}}
			return k8sClient.Update(ctx, shop)
		}, soon, often).Should(Succeed())
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: "wshop-web-sandbox-al"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "wshop", Domain: "web", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"a.example"}}}})).To(Succeed())
		Eventually(ciliumPolicyNames, soon, often).WithArguments("wshop-web-sandbox-al").Should(ContainElement("out-egress"))
		settle()
		Expect(rules()).To(Equal(own + ", out-egress k8s:dns:default openshift-dns port:5353"))

		By("asking the usual DNS servers again without the ChoCluster")
		Expect(k8sClient.Delete(ctx, cluster)).To(Succeed())
		Eventually(rules, soon, often).Should(Equal(usual + ", out-egress kube-dns port:53"))
		settle()
		sandboxLog.Lock()
		Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		Eventually(ciliumPolicyNames, soon, often).WithArguments("wshop-web-sandbox-al").Should(ConsistOf("allow-dns"))
		sandboxLog.Unlock()

		By("closing internet ingress when the application restricts the domain")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
		bank.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}}}
		Expect(k8sClient.Update(ctx, bank)).To(Succeed())
		approved(bank)
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "public", Namespace: "wbank-pricing"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "wbank", Domain: "pricing",
			Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/jwks", Issuer: "https://idp.example"}},
				Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/healthz", Auth: "none"}, {Path: "/api/*"}}},
		}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		Eventually(ciliumPolicyNames, soon, often).WithArguments("wbank-pricing").Should(ContainElement("public-ingress"))
		settle()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
		bank.Spec.Domains[0].Sensitivity = "restricted"
		Expect(k8sClient.Update(ctx, bank)).To(Succeed())
		approved(bank)
		Eventually(ciliumPolicyNames, soon, often).WithArguments("wbank-pricing").ShouldNot(ContainElement("public-ingress"))

		By("removing what poses as the rule of a ChoNetwork that doesn't exist")
		posing := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"endpointSelector": map[string]any{}, "egress": []any{}}}}
		posing.SetAPIVersion("cilium.io/v2")
		posing.SetKind("CiliumNetworkPolicy")
		posing.SetName("ghost-egress")
		posing.SetNamespace("wbank-pricing")
		posing.SetLabels(map[string]string{labelManagedBy: managedByNetwork})
		Expect(k8sClient.Create(ctx, posing)).To(Succeed())
		Eventually(ciliumPolicyNames, soon, often).WithArguments("wbank-pricing").ShouldNot(ContainElement("ghost-egress"))

		By("noticing a database that is supplied")
		settle()
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "wbank-pricing"},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "wbank", Domain: "pricing", Engine: "postgres", Size: "small"}})).To(Succeed())
		Eventually(func() string {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bank), bank)).To(Succeed())
			return condition(bank, "Valid").Message
		}, soon, often).Should(ContainSubstring("which is a ChoDatabase"))
	})
})

// slowLogger takes an event when it isn't locked.
type slowLogger struct{ sync.Mutex }

func (l *slowLogger) Log(context.Context, audit.Event) error {
	l.Lock()
	defer l.Unlock()
	return nil
}

// listFails is a client that can't list anything.
type listFails struct{ client.Client }

func (*listFails) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("the API server is busy")
}
