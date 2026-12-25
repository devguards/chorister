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
	"slices"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var errKilled = errors.New("the controller was killed")

// killSwitch lets a controller take a number of steps, meaning writes to the
// cluster or the log, and then fails everything it does, as if it were gone.
type killSwitch struct {
	left int
	dead bool
}

func (k *killSwitch) step(do func() error) error {
	if k.dead {
		return errKilled
	}
	if k.left > 0 {
		k.left--
		return do()
	}
	k.dead = true
	return errKilled
}

func (k *killSwitch) client() client.Client {
	base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme(), Mapper: k8sClient.RESTMapper()})
	Expect(err).NotTo(HaveOccurred())
	return interceptor.NewClient(base, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return k.step(func() error { return c.Create(ctx, obj, opts...) })
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			return k.step(func() error { return c.Update(ctx, obj, opts...) })
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			return k.step(func() error { return c.Patch(ctx, obj, patch, opts...) })
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return k.step(func() error { return c.Delete(ctx, obj, opts...) })
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			return k.step(func() error { return c.SubResource(sub).Update(ctx, obj, opts...) })
		},
	})
}

// killedLogger writes to log as long as the controller lives.
type killedLogger struct {
	kill *killSwitch
	log  audit.Logger
}

func (l killedLogger) Log(ctx context.Context, e audit.Event) error {
	return l.kill.step(func() error { return l.log.Log(ctx, e) })
}

var _ = Describe("No change is missing from the audit log", func() {
	const ns = "default"
	ctx := context.Background()
	run := 0

	reconcileOnce := func(r reconcile.Reconciler, obj client.Object) error {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		return err
	}
	settle := func(r reconcile.Reconciler, obj client.Object) {
		for range 2 {
			ExpectWithOffset(1, reconcileOnce(r, obj)).To(Succeed())
		}
	}
	// stored returns the events that the chain would keep: it drops an ID it knows.
	stored := func(log *audit.MemoryLogger) []audit.Event {
		var out []audit.Event
		for _, e := range log.GetEvents() {
			if !slices.ContainsFunc(out, func(o audit.Event) bool { return o.ID == e.ID }) {
				out = append(out, e)
			}
		}
		return out
	}

	newApp := func() *choristerv1alpha1.ChoApplication {
		run++
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("kill-%d", run), Namespace: ns},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
				},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		return app
	}
	newNamespace := func(name string) {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: madeByChorister(name)}})).To(Succeed())
	}
	newMembership := func() client.Object {
		app := newApp()
		putOnRecord(app)
		newNamespace(app.Name + "-api")
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name, Namespace: ns},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "api", Identity: "carol", Role: "developer"}}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		return m
	}
	membershipReconciler := func(c client.Client, l audit.Logger) reconcile.Reconciler {
		return &ChoDomainMembershipReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: l}
	}

	// A subject is an object with a value that is changed and changed back.
	type subject struct {
		create     func() client.Object
		reconciler func(client.Client, audit.Logger) reconcile.Reconciler
		set        func(obj client.Object, value string)
		// said returns the value an event speaks of, or "" if it is about something else.
		said func(audit.Event) string
	}
	subjects := map[string]subject{
		"the role of a membership": {
			create:     newMembership,
			reconciler: membershipReconciler,
			set: func(obj client.Object, value string) {
				obj.(*choristerv1alpha1.ChoDomainMembership).Spec.Role = map[string]string{"a": "developer", "b": "org-admin"}[value]
			},
			said: func(e audit.Event) string {
				return map[string]string{"developer": "a", "org-admin": "b"}[e.Details["role"]]
			},
		},
		"the owner of the namespace of a membership": {
			create:     newMembership,
			reconciler: membershipReconciler,
			set: func(obj client.Object, value string) {
				domain := &corev1.Namespace{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Name: obj.GetName() + "-api"}, domain)).To(Succeed())
				domain.Annotations[ownership.Annotation] = map[string]string{"a": "ChoApplication/default/", "b": "ChoApplication/team/"}[value] + obj.GetName()
				Expect(k8sClient.Update(ctx, domain)).To(Succeed())
			},
			said: func(e audit.Event) string {
				return map[string]string{"MembershipGranted": "a", "MembershipRefused": "b"}[e.Action]
			},
		},
		"the isolation of a domain": {
			create: func() client.Object { return newApp() },
			reconciler: func(c client.Client, l audit.Logger) reconcile.Reconciler {
				return &ChoApplicationReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: l}
			},
			set: func(obj client.Object, value string) {
				obj.SetAnnotations(map[string]map[string]string{"b": {"chorister.dev/isolate-api": "true"}}[value])
			},
			said: func(e audit.Event) string {
				return map[string]string{"ApplicationCreated": "a", "DomainRestored": "a", "DomainIsolated": "b"}[e.Action]
			},
		},
		"the spec of an application": {
			create: func() client.Object { return newApp() },
			reconciler: func(c client.Client, l audit.Logger) reconcile.Reconciler {
				return &ChoApplicationReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: l}
			},
			set: func(obj client.Object, value string) {
				obj.(*choristerv1alpha1.ChoApplication).Spec.Owners = []string{value}
			},
			said: func(e audit.Event) string {
				spec := choristerv1alpha1.ChoApplicationSpec{}
				Expect(json.Unmarshal([]byte(e.Details["spec"]), &spec)).To(Succeed())
				return spec.Owners[0]
			},
		},
		"the owner of a sandbox": {
			create: func() client.Object {
				app := newApp()
				sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app.Name, Namespace: ns},
					Spec: choristerv1alpha1.ChoSandboxSpec{Application: app.Name, Domain: "api", Name: "s", Owner: "a"}}
				Expect(k8sClient.Create(ctx, sb)).To(Succeed())
				return sb
			},
			reconciler: func(c client.Client, l audit.Logger) reconcile.Reconciler {
				return &ChoSandboxReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: l}
			},
			set:  func(obj client.Object, value string) { obj.(*choristerv1alpha1.ChoSandbox).Spec.Owner = value },
			said: func(e audit.Event) string { return e.Details["owner"] },
		},
	}

	subjects["the host of a ChoNetwork"] = subject{
		create: func() client.Object {
			app := newApp()
			app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{
				{Host: "a.example", Port: 443}, {Host: "b.example", Port: 443}}}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			putOnRecord(app)
			newDomainNamespace(app.Name, "api")
			network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: app.Name + "-api"},
				Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api",
					Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"a.example"}}}}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			return network
		},
		reconciler: func(c client.Client, l audit.Logger) reconcile.Reconciler {
			return &ChoNetworkReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: l}
		},
		set: func(obj client.Object, value string) {
			obj.(*choristerv1alpha1.ChoNetwork).Spec.Egress.Allowlist = []string{value + ".example"}
		},
		said: func(e audit.Event) string {
			spec := choristerv1alpha1.ChoNetworkSpec{}
			Expect(json.Unmarshal([]byte(e.Details["spec"]), &spec)).To(Succeed())
			Expect(e.Details["opened"]).To(Or(BeEmpty(), HaveSuffix(" to "+spec.Egress.Allowlist[0]+":443")))
			value, _, _ := strings.Cut(spec.Egress.Allowlist[0], ".")
			return value
		},
	}

	for name, s := range subjects {
		It("when the controller is killed at any step and "+name+" is changed back", func() {
			for steps, done := 0, false; !done; steps++ {
				Expect(steps).To(BeNumerically("<", 40))
				when := fmt.Sprintf("killed after %d steps", steps)
				log := audit.NewMemoryLogger()
				obj := s.create()
				healthy := s.reconciler(k8sClient, log)
				settle(healthy, obj)
				set := func(value string) {
					ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
					s.set(obj, value)
					ExpectWithOffset(1, k8sClient.Update(ctx, obj)).To(Succeed())
				}
				// The log has to end with the value that holds, and an event that
				// repeats the value before it means that one in between is missing.
				check := func(value string) {
					var said []string
					for _, e := range stored(log) {
						// The controller may have been gone while two edits were made.
						// Then the log says that it didn't see them all.
						unseen := e.Details[undoneDetail] != ""
						if before, ok := e.Details["previous.generation"]; ok {
							var from, to int
							_, err := fmt.Sscan(before+" "+e.Details["generation"], &from, &to)
							Expect(err).NotTo(HaveOccurred())
							unseen = unseen || to > from+1
						}
						if unseen {
							said = append(said, "unseen")
						}
						if v := s.said(e); v != "" {
							said = append(said, v)
						}
					}
					ExpectWithOffset(1, said[len(said)-1]).To(Equal(value), "%s: %v", when, said)
					ExpectWithOffset(1, slices.Compact(slices.Clone(said))).To(Equal(said), when)
				}
				check("a")

				set("b")
				kill := &killSwitch{left: steps}
				done = reconcileOnce(s.reconciler(kill.client(), killedLogger{kill, log}), obj) == nil
				set("a")
				settle(healthy, obj)
				check("a")
				set("b")
				settle(healthy, obj)
				check("b")
			}
		})
	}

	It("when the controller is killed at any step while a domain is refused its namespace", func() {
		for steps, done := 0, false; !done; steps++ {
			Expect(steps).To(BeNumerically("<", 40))
			when := fmt.Sprintf("killed after %d steps", steps)
			log := audit.NewMemoryLogger()
			app := newApp()
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-api",
				Annotations: map[string]string{ownership.Annotation: "ChoApplication/team/other"}}})).To(Succeed())
			isolateWeb := func(value string) {
				ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				app.Annotations = map[string]string{"chorister.dev/isolate-web": value}
				app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "api"}, {Name: "web"}}
				ExpectWithOffset(1, k8sClient.Update(ctx, app)).To(Succeed())
			}
			reconcileWith := func(c client.Client, l audit.Logger) {
				err := reconcileOnce(&ChoApplicationReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: l}, app)
				ExpectWithOffset(1, err).To(HaveOccurred())
			}
			isolateWeb("true")
			kill := &killSwitch{left: steps}
			reconcileWith(kill.client(), killedLogger{kill, log})
			done = !kill.dead
			reconcileWith(k8sClient, log)
			isolateWeb("false")
			reconcileWith(k8sClient, log)
			reconcileWith(k8sClient, log)

			events := stored(log)
			said := make([]string, 0, len(events))
			for _, e := range events {
				said = append(said, e.Action)
			}
			Expect(said).To(Equal([]string{"ApplicationCreated", "DomainIsolated", "NamespaceRefused", "DomainRestored"}), when)
		}
	})

	It("when the controller is killed before a promotion request has its finalizer", func() {
		newNamespace(SandboxNamespace("early", "api", "s"))
		for steps, done := 0, false; !done; steps++ {
			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("early-%d", steps), Namespace: ns},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "early", Domain: "api", Sandbox: "s", RequestedBy: "alice"}}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			kill := &killSwitch{left: steps}
			done = reconcileOnce(&ChoPromotionRequestReconciler{Client: everythingRuns{kill.client()}, Scheme: k8sClient.Scheme(),
				AuditLogger: killedLogger{kill, audit.NewMemoryLogger()}}, pr) == nil
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			if pr.Status.Content != nil { // from here on it can be approved
				Expect(pr.Finalizers).To(ContainElement(choristerv1alpha1.PromotionFinalizer), "killed after %d steps", steps)
			}
			// Otherwise the request was refused, and this checks nothing.
			Expect(!done || pr.Status.Content != nil).To(BeTrue())
		}
	})

	It("when the controller is killed at any step of a promotion", func() {
		for steps, done := 0, false; !done; steps++ {
			Expect(steps).To(BeNumerically("<", 40))
			when := fmt.Sprintf("killed after %d steps", steps)
			log := audit.NewMemoryLogger()
			app := newApp()
			putOnRecord(app)
			newNamespace(app.Name + "-api")
			sandbox := SandboxNamespace(app.Name, "api", "s")
			newNamespace(sandbox)
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: sandbox},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "good:1"}})).To(Succeed())
			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: app.Name, Namespace: ns},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app.Name, Domain: "api", Sandbox: "s", RequestedBy: "alice"}}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			healthy := &ChoPromotionRequestReconciler{Client: everythingRuns{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: log}
			settle(healthy, pr)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "bob", Role: "developer", ApprovedAt: metav1.Now()}}
			Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())

			kill := &killSwitch{left: steps}
			done = reconcileOnce(&ChoPromotionRequestReconciler{Client: everythingRuns{kill.client()}, Scheme: k8sClient.Scheme(),
				AuditLogger: killedLogger{kill, log}}, pr) == nil
			// Meanwhile one approval is no longer enough. That counts at once, unless all is
			// copied already. What the log says about the promotion has to stay true all the same.
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			reached, copied := pr.Status.Phase, isCopied(pr)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed()) // it may say by now what was promoted
			app.Spec.Policy.Promotion.RequiredApprovers = 2
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			settle(healthy, pr)

			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			all := []string{"PromotionRequested", "PromotionApprovalGiven", "PromotionApproved", "PromotionExecuting", "PromotionCompleted"}
			events := stored(log)
			said := make([]string, 0, len(events))
			for _, e := range events {
				said = append(said, e.Action)
			}
			Expect(said[0]).To(Equal(actionComponentCreated), "before the request: who made what it copies")
			said = said[1:]
			switch {
			case reached == "Pending":
				Expect(pr.Status.Phase).To(Equal("Pending"), when)
				Expect(said).To(Equal(all[:2]), when)
			case !copied:
				Expect(pr.Status.Phase).To(Equal("Failed"), when)
				Expect(said).To(Equal(append(all[:slices.Index(all, "Promotion"+reached)+1:len(all)], "PromotionFailed")), when)
			default:
				Expect(pr.Status.Phase).To(Equal("Completed"), when)
				Expect(said).To(Equal(all), when)
			}
		}
	})

	for name, broken := range map[string]func(*lokitest.Server, bool){
		"Loki's answer is lost": func(l *lokitest.Server, on bool) { l.LoseAnswers(on) },
		"Loki answers 500": func(l *lokitest.Server, on bool) {
			l.Refuse(map[bool]int{true: 500}[on])
		},
	} {
		It("when "+name+", and AuditReady recovers", func() {
			loki := lokitest.New(GinkgoTB())
			defer func() {
				head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"}}
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, head))).To(Succeed())
			}()
			logger := audit.NewChainLogger(k8sClient, audit.NewLokiLogger(loki.URL))
			monitor := &AuditMonitor{Client: k8sClient, AuditLogger: logger}
			for _, subject := range []string{"the role of a membership", "the isolation of a domain"} {
				s := subjects[subject]
				obj := s.create()
				r := s.reconciler(k8sClient, logger)
				settle(r, obj)
				auditReady := func() *metav1.Condition {
					ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
					return meta.FindStatusCondition(*auditSubjectOf(obj).conditions, conditionAuditReady)
				}
				set := func(value string) {
					_ = auditReady()
					s.set(obj, value)
					ExpectWithOffset(1, k8sClient.Update(ctx, obj)).To(Succeed())
				}

				broken(loki, true)
				set("b")
				Expect(reconcileOnce(r, obj)).NotTo(Succeed())
				Expect(auditReady().Reason).To(Equal("AuditWriteFailed"))
				set("a")
				Expect(reconcileOnce(r, obj)).NotTo(Succeed())
				broken(loki, false)
				before := obj.GetResourceVersion()
				monitor.check(ctx)
				Expect(auditReady()).To(Or(BeNil(), HaveField("Reason", "Loki")))
				Expect(obj.GetResourceVersion()).NotTo(Equal(before), "the change wakes the controller")
				settle(r, obj)
				Expect(auditReady()).To(Or(BeNil(), HaveField("Reason", "Loki")))
				set("b")
				settle(r, obj)

				seen := map[string]bool{} // a line that arrived twice is one event
				var said []string
				for _, text := range loki.Texts() {
					var e audit.Event
					Expect(json.Unmarshal([]byte(text), &e)).To(Succeed())
					if v := s.said(e); v != "" && !seen[text] && e.Resource == auditSubjectOf(obj).kind+"/"+obj.GetName() {
						said = append(said, v)
					}
					seen[text] = true
				}
				Expect(said).To(Equal([]string{"a", "b", "a", "b"}), subject)
			}
		})
	}
})
