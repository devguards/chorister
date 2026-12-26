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
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("ChoApplication Webhook", func() {
	var (
		validator ChoApplicationCustomValidator
	)

	BeforeEach(func() {
		validator = ChoApplicationCustomValidator{Reader: k8sClient, APIReader: k8sClient}
	})

	Context("When creating or updating ChoApplication under Validating Webhook", func() {
		It("Should admit a valid ChoApplication", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance:       "essential",
						ArchiveRetention: "90d",
						Promotion: choristerv1alpha1.PromotionPolicy{
							RequiredApprovers: 1,
							AllowedRoles:      []string{"developer"},
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments", Sensitivity: "internal"},
					},
				},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should deny a new domain whose namespace belongs to somebody else", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "whbank-pricing", Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/whbank"}}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			with := func(name, namespace string, domains ...string) *choristerv1alpha1.ChoApplication {
				app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
				app.Spec.Policy.Compliance = "essential"
				for _, domain := range domains {
					app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: domain})
				}
				return app
			}
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cilium-x"}})).To(Succeed())
			for name, app := range map[string]*choristerv1alpha1.ChoApplication{
				"same name":     with("whbank", "team", "web", "pricing"),
				"not chorister": with("cilium", "default", "x"),
				"reserved":      with("kube", "default", "anything"),
			} {
				_, err := validator.ValidateCreate(ctx, app)
				Expect(err).To(MatchError(ContainSubstring("can't be used")), name)
			}
			_, err := validator.ValidateCreate(ctx, with("whbank", "default", "pricing"))
			Expect(err).NotTo(HaveOccurred())
			_, err = validator.ValidateUpdate(ctx, with("whbank", "team", "web"), with("whbank", "team", "web", "pricing"))
			Expect(err).To(MatchError(ContainSubstring("can't be used")))
			// An application that already has the domain must be able to close other paths.
			_, err = validator.ValidateUpdate(ctx, with("whbank", "team", "web", "pricing"), with("whbank", "team", "pricing"))
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should refuse a second application of one name, wherever the first one is", func() {
			for _, namespace := range []string{"team-a", "team-b"} {
				Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
			}
			app := func(namespace string) *choristerv1alpha1.ChoApplication {
				return &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "onlyone", Namespace: namespace, Finalizers: []string{"test/stays"}},
					Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}},
						Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}}}}
			}
			first := app("team-a")
			Expect(k8sClient.Create(ctx, first)).To(Succeed())
			// The domain is another one, so that no namespace is taken yet.
			second := app("team-b")
			second.Spec.Domains[0].Name = "pay"
			Expect(k8sClient.Create(ctx, second)).To(MatchError(ContainSubstring("there already is an application onlyone, in namespace team-a")))
			// In its own namespace the API server says what is wrong.
			Expect(apierrors.IsAlreadyExists(k8sClient.Create(ctx, app("team-a")))).To(BeTrue())

			Expect(k8sClient.Delete(ctx, first)).To(Succeed())
			Expect(k8sClient.Create(ctx, second)).To(MatchError(ContainSubstring("still being deleted")))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(first), first)).To(Succeed())
			first.Finalizers = nil
			Expect(k8sClient.Update(ctx, first)).To(Succeed())
			Expect(k8sClient.Create(ctx, second)).To(Succeed())
			second.Finalizers = nil
			Expect(k8sClient.Update(ctx, second)).To(Succeed())
			Expect(k8sClient.Delete(ctx, second)).To(Succeed())
		})

		It("Should deny creation when consumes reference is unresolved", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name: "payments",
							Consumes: []choristerv1alpha1.ConsumeRef{
								{Domain: "auth", Services: []string{"auth-svc"}, Port: 8080},
							},
						},
						{Name: "auth"}, // no supplies
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("does not declare supplies"))
		})

		It("Should deny creation when dependency cycle exists", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:     "a",
							Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "b", Port: 8080}},
							Supplies: &choristerv1alpha1.SupplySpec{Port: 8080},
						},
						{
							Name:     "b",
							Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "a", Port: 8080}},
							Supplies: &choristerv1alpha1.SupplySpec{Port: 8080},
						},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("cycle"))
		})

		It("Should deny creation when compliance escalation is violated", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "regulated",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"admin"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments", Sensitivity: "public"},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("weaker than application compliance"))
		})

		It("Should deny creation when archive retention is below 30 days", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance:       "essential",
						ArchiveRetention: "7d",
						Promotion:        choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments"},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("below minimum 30 days"))
		})

		It("Should deny creation when the audit retention can't be read", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance:     "essential",
						AuditRetention: "7 years",
						Promotion:      choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments"},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(MatchError(ContainSubstring("spec.policy.auditRetention")))
		})

		It("Should validate on update with same rules", func() {
			oldObj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			newObj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "regulated",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"admin"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments", Sensitivity: "public"},
					},
				},
			}
			_, err := validator.ValidateUpdate(ctx, oldObj, newObj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("weaker than application compliance"))
		})

		It("Should admit an update that leaves an invalid spec as it is", func() {
			oldObj := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Finalizers: []string{"chorister.dev/application-cleanup"}},
				Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
					{Name: "payments", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"db"}, Port: 8080}}},
					{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
				}},
			}
			newObj := oldObj.DeepCopy()
			newObj.Finalizers = nil
			_, err := validator.ValidateUpdate(ctx, oldObj, newObj)
			Expect(err).NotTo(HaveOccurred())

			newObj.Spec.Owners = []string{"owner@example.com"}
			_, err = validator.ValidateUpdate(ctx, oldObj, newObj)
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should refuse the name of a compute that the domain doesn't have", func() {
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "namer"}, Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
				{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 80}}},
				{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 80}}},
				Links: []choristerv1alpha1.LinkSpec{{Name: "l", Target: "bank", TargetDomain: "pay", Port: 80, Consumers: []string{"web"}}}}}
			for namespace, name := range map[string]string{"namer-web": "prod", "namer-web-sandbox-dana": "new", "namer-auth": "beside"} {
				Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
				Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
					Spec: choristerv1alpha1.ChoComputeSpec{Application: "namer", Domain: "web", Image: "good:1"}})).To(Succeed())
			}
			named := app.DeepCopy()
			named.Spec.Domains[0].Consumes[0].Computes, named.Spec.Links[0].Computes = []string{"prod", "new"}, []string{"new"}
			_, err := validator.ValidateUpdate(ctx, app, named)
			Expect(err).NotTo(HaveOccurred())

			wrong := named.DeepCopy()
			wrong.Spec.Domains[0].Consumes[0].Computes, wrong.Spec.Links[0].Computes = []string{"prod", "beside"}, []string{"typo"}
			_, err = validator.ValidateUpdate(ctx, named, wrong)
			Expect(err).To(MatchError(And(ContainSubstring(`domain "web" has no ChoCompute "beside"`), ContainSubstring(`domain "web" has no ChoCompute "typo"`),
				Not(ContainSubstring(`"prod",`)))))

			By("letting an old one be while something else is taken back")
			less := wrong.DeepCopy()
			less.Spec.Links = nil
			_, err = validator.ValidateUpdate(ctx, wrong, less)
			Expect(err).NotTo(HaveOccurred())

			wrong.Spec.Links[0].Computes, wrong.Spec.Links[0].Consumers = []string{"new"}, []string{"web", "auth"}
			_, err = validator.ValidateUpdate(ctx, named, wrong)
			Expect(err).To(MatchError(ContainSubstring("make a link for each consumer")))
		})

		It("Should let an application come with names while the domain has no compute", func() {
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "early"}, Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
				{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 80, Computes: []string{"cart"}}}},
				{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 80}}},
				Links: []choristerv1alpha1.LinkSpec{{Name: "l", Target: "bank", TargetDomain: "pay", Port: 80, Consumers: []string{"web"}, Computes: []string{"mail"}}}}}
			compute := func(namespace, name string) {
				Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
				Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
					Spec: choristerv1alpha1.ChoComputeSpec{Application: "early", Domain: "web", Image: "good:1"}})).To(Succeed())
			}
			compute("early-web-two", "beside") // Domain "web-two", which says nothing about this one.
			waits := ConsistOf(
				And(ContainSubstring(`domain "web" has no ChoCompute yet`), ContainSubstring(`the way of "cart" stays closed`)),
				ContainSubstring(`the way of "mail" stays closed`),
				"waits for approval: cart in early/web may reach api in early/auth on port 80",
				"waits for approval: other domains of early that declare it may reach api in early/auth, on port 80 if it is a ChoCompute. "+
					"Those that declare it now: early/web. One that declares it later needs an approval for itself only",
				"waits for approval: mail in early/web may reach bank/pay on port 80, once bank lets it in too. That is all that is supplied there, also what bank adds later",
				"until somebody else approves, production stays as it was. See who can: chorister requests --app early")
			warnings, err := validator.ValidateCreate(ctx, app)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(waits)
			before := app.DeepCopy()
			before.Spec.Links, before.Spec.Domains[0].Consumes = nil, nil
			warnings, err = validator.ValidateUpdate(ctx, before, app)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(waits)

			By("asking whether the name is right once a sandbox has another compute")
			compute("early-web-sandbox-dana", "cart")
			warnings, err = validator.ValidateCreate(ctx, app)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(And(ContainElement(And(ContainSubstring(`domain "web" has no ChoCompute "mail"`), ContainSubstring("Look whether the name is right"))),
				Not(ContainElement(And(ContainSubstring("has no ChoCompute"), ContainSubstring(`"cart"`))))))

			By("refusing a name that isn't there once production has a compute")
			compute("early-web", "front")
			warnings, err = validator.ValidateCreate(ctx, app)
			Expect(err).To(MatchError(And(ContainSubstring(`domain "web" has no ChoCompute "mail"`), Not(ContainSubstring(`"cart"`)))))
			Expect(warnings).To(BeEmpty())
		})

		It("Should refuse what makes a request that is too big to store", func() {
			with := func(services int) *choristerv1alpha1.ChoApplication {
				all := choristerv1alpha1.ConsumeRef{Domain: "data", Port: 8080}
				for i := range services {
					all.Services = append(all.Services, fmt.Sprintf("a-service-of-the-ledger-%d", i))
				}
				for i := range 250 {
					all.Computes = append(all.Computes, fmt.Sprintf("a-program-of-the-shop-%d", i))
				}
				return &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "large", Namespace: "default"}, Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"o"}, Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{all}}, {Name: "data", Supplies: &choristerv1alpha1.SupplySpec{Services: all.Services, Port: 8080}}}}}
			}
			refused := MatchError(And(ContainSubstring("somebody has to approve what this opens, and the request for that would take 1.6 MiB. It can have 1.0 MiB"),
				ContainSubstring("Name fewer programs or services at once, and add the others when these are approved")))
			_, err := validator.ValidateCreate(ctx, with(240))
			Expect(err).To(refused)
			_, err = validator.ValidateUpdate(ctx, with(100), with(240))
			Expect(err).To(refused)
			_, err = validator.ValidateCreate(ctx, with(100))
			Expect(err).NotTo(HaveOccurred())

			By("letting it get smaller, however big it still is")
			_, err = validator.ValidateUpdate(ctx, with(250), with(240))
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should refuse only the problems that an update adds", func() {
			type application = choristerv1alpha1.ChoApplication
			consumes := func(domain string, services ...string) []choristerv1alpha1.ConsumeRef {
				return []choristerv1alpha1.ConsumeRef{{Domain: domain, Services: services, Port: 80}}
			}
			before := &application{Spec: choristerv1alpha1.ChoApplicationSpec{
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", ArchiveRetention: "1d"},
				Domains: []choristerv1alpha1.DomainSpec{
					{Name: "web", Consumes: consumes("auth", "api", "old")},
					{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api", "extra"}, Port: 80,
						Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "shop", Domain: "web"}}}},
					{Name: "a", Consumes: consumes("b", "api")},
					{Name: "b", Consumes: consumes("a", "api")},
					{Name: "c", Consumes: consumes("d", "api")},
					{Name: "d", Consumes: consumes("c", "api")},
				},
				Links: []choristerv1alpha1.LinkSpec{{Name: "p", Target: "bank", Consumers: []string{"nobody"}}},
			}}
			_, err := validator.ValidateCreate(ctx, before)
			Expect(err).To(MatchError(And(ContainSubstring(`"old"`), ContainSubstring(`"nobody"`), ContainSubstring("cycle"), ContainSubstring("30 days"))))

			for name, change := range map[string]func(*application){
				"consent of a link": func(app *application) { app.Spec.Domains[1].Supplies.Consumers = nil },
				"another service":   func(app *application) { app.Spec.Domains[1].Supplies.Services = []string{"api"} },
				"a service in use":  func(app *application) { app.Spec.Domains[1].Supplies.Services = []string{"extra"} },
				"all supplies":      func(app *application) { app.Spec.Domains[1].Supplies = nil },
				"one of two cycles": func(app *application) { app.Spec.Domains[2].Consumes = nil },
				"a link":            func(app *application) { app.Spec.Links = nil },
			} {
				after := before.DeepCopy()
				change(after)
				_, err := validator.ValidateUpdate(ctx, before, after)
				Expect(err).NotTo(HaveOccurred(), "taking back "+name)
			}

			for problem, change := range map[string]func(*application){
				`"typo"`:            func(app *application) { app.Spec.Domains[0].Consumes[0].Services = []string{"api", "typo"} },
				"supplies on port":  func(app *application) { app.Spec.Domains[1].Supplies.Port = 81 },
				"does not exist":    func(app *application) { app.Spec.Domains[0].Consumes[0].Domain = "gone" },
				`"stranger"`:        func(app *application) { app.Spec.Links[0].Consumers = []string{"stranger"} },
				"below minimum":     func(app *application) { app.Spec.Policy.ArchiveRetention = "2d" },
				"auditRetention":    func(app *application) { app.Spec.Policy.AuditRetention = "forever" },
				"weaker than":       func(app *application) { app.Spec.Policy.Compliance = "regulated" },
				"cycle detected: b": func(app *application) { app.Spec.Domains = app.Spec.Domains[2:4] },
			} {
				after := before.DeepCopy()
				change(after)
				from := before
				if strings.HasPrefix(problem, "cycle") { // Without a cycle before, one is new.
					from = after.DeepCopy()
					from.Spec.Domains[0].Consumes = nil
					after.Spec.Domains[0], after.Spec.Domains[1] = after.Spec.Domains[1], after.Spec.Domains[0]
				}
				_, err := validator.ValidateUpdate(ctx, from, after)
				Expect(err).To(MatchError(ContainSubstring(problem)))
				Expect(err).NotTo(MatchError(ContainSubstring(`"old"`)))
			}
		})
	})
})
