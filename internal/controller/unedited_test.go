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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/diff"
)

// addDefault does what an administrator can do to a kind: every object reads differently from
// then on, without an edit. "[]" in the path goes into the items of a list. The returned
// function takes the default out again.
func addDefault(kind string, value any, path ...string) func() {
	GinkgoHelper()
	name := types.NamespacedName{Name: kind + ".chorister.dev"}
	set := func(value any) {
		GinkgoHelper()
		crd := &unstructured.Unstructured{}
		crd.SetGroupVersionKind(admission.SchemaKind)
		Expect(k8sClient.Get(ctx, name, crd)).To(Succeed())
		definition := &apiextensionsv1.CustomResourceDefinition{}
		data, err := json.Marshal(crd.Object)
		Expect(err).NotTo(HaveOccurred())
		Expect(json.Unmarshal(data, definition)).To(Succeed())
		root := definition.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
		var walk func(props *apiextensionsv1.JSONSchemaProps, path []string)
		walk = func(props *apiextensionsv1.JSONSchemaProps, path []string) {
			switch {
			case len(path) == 0:
				props.Default = nil
				if value != nil {
					raw, err := json.Marshal(value)
					Expect(err).NotTo(HaveOccurred())
					props.Default = &apiextensionsv1.JSON{Raw: raw}
				}
			case path[0] == "[]":
				walk(props.Items.Schema, path[1:])
			default:
				child, ok := props.Properties[path[0]]
				Expect(ok).To(BeTrue(), "no field %s", path[0])
				walk(&child, path[1:])
				props.Properties[path[0]] = child
			}
		}
		walk(&root, path)
		definition.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"] = root
		data, err = json.Marshal(definition)
		Expect(err).NotTo(HaveOccurred())
		Expect(json.Unmarshal(data, &crd.Object)).To(Succeed())
		Expect(k8sClient.Update(ctx, crd)).To(Succeed())
	}
	set(value)
	DeferCleanup(func() { set(nil) })
	return func() { GinkgoHelper(); set(nil) }
}

// dropField takes a field out of the spec of a kind: the API server leaves it out of every object
// from then on, without an edit. The returned function puts it back.
func dropField(kind, field string) func() {
	GinkgoHelper()
	path := []string{"schema", "openAPIV3Schema", "properties", "spec", "properties"}
	set := func(change func(fields map[string]any)) {
		GinkgoHelper()
		crd := &unstructured.Unstructured{}
		crd.SetGroupVersionKind(admission.SchemaKind)
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: kind + ".chorister.dev"}, crd)).To(Succeed())
		versions, _, err := unstructured.NestedSlice(crd.Object, "spec", "versions")
		Expect(err).NotTo(HaveOccurred())
		version := versions[0].(map[string]any)
		fields, _, err := unstructured.NestedMap(version, path...)
		Expect(err).NotTo(HaveOccurred())
		change(fields)
		Expect(unstructured.SetNestedMap(version, fields, path...)).To(Succeed())
		Expect(unstructured.SetNestedSlice(crd.Object, versions, "spec", "versions")).To(Succeed())
		Expect(k8sClient.Update(ctx, crd)).To(Succeed())
	}
	var was any
	set(func(fields map[string]any) {
		was = fields[field]
		Expect(was).NotTo(BeNil(), "no field %s", field)
		delete(fields, field)
	})
	back := func() { GinkgoHelper(); set(func(fields map[string]any) { fields[field] = was }) }
	DeferCleanup(back)
	return back
}

var _ = Describe("Content that changed without an edit", func() {
	var (
		log  *switchLogger
		run  int
		name string
	)
	BeforeEach(func() {
		run++
		name = fmt.Sprintf("unedited-%d", run)
		log = &switchLogger{}
	})
	settle := func(r reconcile.Reconciler, obj client.Object) {
		GinkgoHelper()
		for range 4 {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
	}
	// events returns what was written since the last time.
	events := func() (names []string, all []audit.Event) {
		all = log.GetEvents()
		for _, e := range all {
			names = append(names, e.Action+" by "+e.Actor)
		}
		log.Events = nil
		return names, all
	}
	ready := func(obj client.Object) string {
		GinkgoHelper()
		cond := meta.FindStatusCondition(*auditSubjectOf(obj).conditions, "Ready")
		Expect(cond).NotTo(BeNil())
		return string(cond.Status) + " " + cond.Reason
	}
	newApp := func() *choristerv1alpha1.ChoApplication {
		GinkgoHelper()
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"owner@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "a"},
					{Name: "b", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"web"}, Port: 8080}}},
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		return app
	}
	injected := []choristerv1alpha1.ConsumeRef{{Domain: "b", Services: []string{"web"}, Port: 8080}}

	It("keeps the end of a membership that lost it, and doesn't take one that nobody wrote", func() {
		app := newApp()
		apps := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(apps, app)
		end := metav1.NewTime(time.Now().Add(20 * time.Second).Truncate(time.Second))
		member := func(name string, end *metav1.Time) *choristerv1alpha1.ChoDomainMembership {
			m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "a", Identity: "dana@example.com", Role: "viewer", ExpiresAt: end}}
			Expect(k8sClient.Create(ctx, m)).To(Succeed())
			return m
		}
		m, forever := member("-dana", &end), member("-olga", nil)
		r := &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, m)
		settle(r, forever)
		Expect(ready(m)).To(HavePrefix("True"))
		access := func(m *choristerv1alpha1.ChoDomainMembership) bool {
			GinkgoHelper()
			rb := &rbacv1.RoleBinding{}
			err := k8sClient.Get(ctx, types.NamespacedName{Namespace: app.Name + "-a", Name: "membership-" + m.Name + "-prod"}, rb)
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			return err == nil
		}
		endNow := func(m *choristerv1alpha1.ChoDomainMembership) func() *metav1.Time {
			return func() *metav1.Time {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
				return m.Spec.ExpiresAt
			}
		}
		events()

		By("taking the field out of the kind")
		cure := dropField("chodomainmemberships", "expiresAt")
		Eventually(endNow(m)).Should(BeNil())
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", 20*time.Second)))
		settle(r, m)
		names, all := events()
		Expect(names).To(Equal([]string{"SpecChangedWithoutEdit by unknown"}))
		Expect(all[0].Details).To(HaveKeyWithValue("changed", "expiresAt"))
		Expect(ready(m)).To(Equal("False ChangedWithoutEdit"))
		Expect(access(m)).To(BeTrue(), "its end is still to come")

		By("which it still ends by")
		time.Sleep(time.Until(end.Time) + 100*time.Millisecond)
		settle(r, m)
		Expect(access(m)).To(BeFalse())
		Expect(m.Status.Phase).To(Equal("Expired"))
		names, all = events()
		Expect(names).To(Equal([]string{"MembershipExpired by " + auditActorController}))
		Expect(all[0].Details).To(HaveKeyWithValue("expiresAt", end.UTC().Format(time.RFC3339)))

		By("also when the kind is right again: writing the status took the end out of the store")
		cure()
		Eventually(func() *metav1.Time { // The API server needs a moment for the kind.
			probe := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-probe", Namespace: "default"}, Spec: *forever.Spec.DeepCopy()}
			probe.Spec.ExpiresAt = &end
			Expect(k8sClient.Create(ctx, probe, client.DryRunAll)).To(Succeed())
			return probe.Spec.ExpiresAt
		}, "10s").ShouldNot(BeNil())
		settle(r, m)
		Expect(m.Spec.ExpiresAt).To(BeNil())
		Expect(access(m)).To(BeFalse())
		names, _ = events()
		Expect(names).To(BeEmpty())

		By("not ending all others when somebody puts an end into the kind")
		addDefault("chodomainmemberships", "2020-01-01T00:00:00Z", "expiresAt")
		Eventually(endNow(forever)).ShouldNot(BeNil())
		settle(r, forever)
		Expect(access(forever)).To(BeTrue())
		Expect(ready(forever)).To(Equal("False ChangedWithoutEdit"))

		By("until somebody writes one")
		forever.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(-time.Hour)}
		Expect(k8sClient.Update(ctx, forever)).To(Succeed())
		events()
		settle(r, forever)
		Expect(access(forever)).To(BeFalse())
		names, _ = events()
		Expect(names).To(ContainElements(HavePrefix("SpecChangedWithoutEditOver"), HavePrefix("MembershipExpired")))
	})

	It("opens nothing in an application until somebody edits that part", func() {
		app := newApp()
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		Expect(ready(app)).To(Equal("True Reconciled"))
		link := ContainElement(ContainSubstring("allow-egress-to-b"))
		Expect(policyNames(name + "-a")).NotTo(link)
		events()

		cure := addDefault("choapplications", injected, "domains", "[]", "consumes")
		Eventually(func() []choristerv1alpha1.ConsumeRef {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			return app.Spec.Domains[0].Consumes
		}).ShouldNot(BeEmpty())
		Expect(onRecord(app)).To(BeFalse(), "before the controller has looked, too")
		settle(r, app)
		Expect(app.Generation).To(Equal(int64(1)))
		Expect(policyNames(name + "-a")).NotTo(link)
		names, all := events()
		Expect(names).To(Equal([]string{"SpecChangedWithoutEdit by unknown"}))
		Expect(all[0].Details).To(HaveKeyWithValue("changed", "domains[a], domains[b]"))
		Expect(all[0].Details).To(HaveKeyWithValue("changedFields", "domains[a]/consumes, domains[b]/consumes"))
		Expect(ready(app)).To(Equal("False ChangedWithoutEdit"))
		Expect(meta.FindStatusCondition(app.Status.Conditions, "Ready").Message).To(ContainSubstring("domains[a] (consumes)"))

		By("and new access says what it waits for, which isn't the audit log")
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-dana", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "a", Identity: "dana@example.com", Role: "viewer"}}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		members := &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(members, m)
		Expect(ready(m)).To(Equal("False ChangedWithoutEdit"))
		Expect(meta.FindStatusCondition(m.Status.Conditions, "Ready").Message).To(And(ContainSubstring("application "+app.Name+" changed although nobody edited it"), Not(ContainSubstring("audit log"))))
		events()

		By("also when the kind is right again, and somebody edits something else")
		cure()
		app.Spec.Owners = []string{"other@example.com"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(r, app)
		Expect(app.Spec.Domains[0].Consumes).NotTo(BeEmpty())
		Expect(policyNames(name + "-a")).NotTo(link)
		names, all = events()
		Expect(names).To(Equal([]string{"ApplicationChanged by unknown"}))
		Expect(all[0].Details["heldBack"]).To(ContainSubstring("domains[a], domains[b]"))
		Expect(ready(app)).To(Equal("False ChangedWithoutEdit"))

		By("until it is taken out")
		Eventually(func() []choristerv1alpha1.ConsumeRef { // The API server needs a moment for the kind.
			app.Spec.Domains[0].Consumes, app.Spec.Domains[1].Consumes = nil, nil
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			return app.Spec.Domains[0].Consumes
		}).Should(BeEmpty())
		settle(r, app)
		names, all = events()
		Expect(names).To(Equal([]string{"ApplicationChanged by unknown", "SpecChangedWithoutEditOver by unknown"}))
		Expect(all[0].Details["changedWithoutEdit"]).To(ContainSubstring("took out"))
		Expect(all[0].Details).NotTo(HaveKey("changed"))
		Expect(ready(app)).To(Equal("True Reconciled"))

		By("and an ordinary edit opens the same link at once")
		app.Spec.Domains[0].Consumes = injected
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(r, app)
		Expect(policyNames(name + "-a")).To(link)
	})

	It("names what may be left of it when somebody edits the same part", func() {
		app := newApp()
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		cure := addDefault("choapplications", injected, "domains", "[]", "consumes")
		Eventually(func() string { settle(r, app); return ready(app) }).Should(Equal("False ChangedWithoutEdit"))
		cure()
		events()
		app.Spec.Domains[0].Sensitivity = "confidential"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		_, all := events()
		Expect(all[0].Details).To(HaveKeyWithValue("changedFields", HavePrefix("domains[a]/consumes, domains[a]/sensitivity")))
		Expect(all[0].Details["changedWithoutEdit"]).To(HavePrefix("domains[a] had changed without an edit"))
	})

	It("opens nothing in a ChoNetwork, whether it is its own content or that of its application", func() {
		app := newApp()
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{
			AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://i.example"}}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		ar := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(ar, app)
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: name + "-a"},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: name, Domain: "a",
				Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080,
					Auth:   &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{Issuer: "https://i.example", JWKSUri: "https://i.example/k"}},
					Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/open", Auth: "none"}, {Path: "/private"}}}}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		r := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, network)
		ingress := []string{"shop-ingress"}
		rules := func() []string {
			return slices.DeleteFunc(ciliumPolicyNames(network.Namespace), func(name string) bool { return networkOfRule(name) != "shop" })
		}
		Expect(rules()).To(Equal(ingress), "%v", network.Status.Conditions)
		events()

		By("a host in the ChoNetwork, and one in the application")
		cure := addDefault("chonetworks", map[string]any{"allowlist": []string{"evil.example"}}, "egress")
		cureApp := addDefault("choapplications", map[string]any{"allowlist": []map[string]any{{"host": "evil.example", "port": 443}}}, "policy", "network", "egress")
		Eventually(func() string { settle(ar, app); return ready(app) }).Should(Equal("False ChangedWithoutEdit"))
		approved(app) // It isn't on record all the same.
		Eventually(func() string { settle(r, network); return ready(network) }).Should(Equal("False ChangedWithoutEdit"))
		Expect(network.Spec.Egress.Allowlist).To(Equal([]string{"evil.example"}))
		Expect(network.Status.Ready).To(BeFalse())
		Expect(rules()).To(Equal(ingress), "what was there before stays")
		names, _ := events()
		// The ChoNetwork came without a promotion, which the application reports too.
		Expect(names).To(ConsistOf("UnpromotedComponentFound by unknown", "SpecChangedWithoutEdit by unknown", "SpecChangedWithoutEdit by unknown"))

		By("only the one in the application is left")
		cure()
		Eventually(func() *choristerv1alpha1.NetworkEgressSpec {
			network.Spec.Egress = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			return network.Spec.Egress
		}).Should(BeNil())
		settle(r, network)
		Expect(ready(network)).NotTo(ContainSubstring("ChangedWithoutEdit"))
		network.Spec.Egress = &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"evil.example"}}
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		settle(r, network)
		Expect(rules()).To(Equal(ingress))
		Expect(ready(network)).To(Equal("False ChangedWithoutEdit"))

		By("an edit of the application that allows it")
		cureApp()
		app.Spec.Policy.Network.Egress.Allowlist[0].Port = 8443
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(ar, app)
		settle(r, network)
		Expect(rules()).To(ConsistOf("shop-ingress", "shop-egress"))
	})

	It("removes no sandbox because of days that nobody wrote", func() {
		app := newApp()
		ar := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(ar, app)
		r := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "a", Name: "try", Owner: "owner@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		settle(r, sandbox)
		webhooksSeen(48 * time.Hour)
		look := func() {
			GinkgoHelper()
			longIdle(sandbox)
			Expect(k8sClient.Status().Update(ctx, sandbox)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		}

		cure := addDefault("choapplications", map[string]any{"maxIdleDays": 1}, "policy", "sandbox")
		Eventually(func() *choristerv1alpha1.SandboxPolicy {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			return app.Spec.Policy.Sandbox
		}).ShouldNot(BeNil())
		look()
		Expect(sandbox.DeletionTimestamp).To(BeNil())
		warning := meta.FindStatusCondition(sandbox.Status.Conditions, conditionIdleWarning)
		Expect(warning.Status).To(Equal(metav1.ConditionUnknown))
		Expect(warning.Message).To(ContainSubstring("nobody edited it, so the number of days may be one that nobody wrote: policy (sandbox)"))

		By("days that somebody wrote, before they are on record and after")
		cure()
		Eventually(func() *choristerv1alpha1.SandboxPolicy {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			return app.Spec.Policy.Sandbox
		}).Should(BeNil())
		app.Spec.Policy.Sandbox = &choristerv1alpha1.SandboxPolicy{MaxIdleDays: ptr.To(1)}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		look()
		Expect(sandbox.DeletionTimestamp).To(BeNil())
		Expect(meta.FindStatusCondition(sandbox.Status.Conditions, conditionIdleWarning).Status).To(Equal(metav1.ConditionTrue), "the warning stays")
		settle(ar, app)
		look()
		Expect(sandbox.DeletionTimestamp).NotTo(BeNil())
	})

	It("counts for nothing in the ChoCluster that decides about paths or logs", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Retention: &choristerv1alpha1.RetentionSpec{Logs: "20d"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		r := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, cluster)
		events()
		dns := func() choristerv1alpha1.DNSSpec {
			GinkgoHelper()
			found, err := compiler.ClusterDNS(ctx, k8sClient)
			Expect(err).NotTo(HaveOccurred())
			return found
		}
		logs := func() string {
			GinkgoHelper()
			cm := &corev1.ConfigMap{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: lokiConfigMap, Namespace: "cho-monitoring"}, cm)).To(Succeed())
			return cm.Data[lokiConfigFile]
		}
		Expect(logs()).To(ContainSubstring("retention_period: 20d"))

		By("a DNS server that nobody named, another period, and no need for a log")
		evil := map[string]any{"servers": []map[string]any{{"namespace": "evil", "podLabels": map[string]string{"a": "b"}, "port": 53}}}
		cure := addDefault("choclusters", evil, "dns")
		cureMetrics := addDefault("choclusters", "1d", "observability", "retention", "metrics")
		cureNone := addDefault("choclusters", true, "withoutAuditLog")
		Eventually(func() bool {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			return cluster.Spec.WithoutAuditLog && cluster.Spec.DNS != nil && cluster.Spec.Observability.Retention.Metrics == "1d"
		}).Should(BeTrue())
		Expect(dns()).To(Equal(compiler.UsualDNS()), "also before chorister has looked at the ChoCluster")
		Expect(cluster.Written().Observability.Retention).To(Equal(&choristerv1alpha1.RetentionSpec{Logs: "20d"}))
		Expect(cluster.Written().WithoutAuditLog).To(BeFalse())
		settle(r, cluster)
		Expect(dns()).To(Equal(compiler.UsualDNS()))
		names, all := events()
		Expect(names).To(Equal([]string{"SpecChangedWithoutEdit by unknown"}))
		Expect(all[0].Details["reason"]).To(ContainSubstring("go on as somebody wrote them last"))

		By("an edit of something else, while the ChoCluster keeps what was put in")
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed()) // This stores it.
		cure()
		cureMetrics()
		cureNone()
		cluster.Spec.GatewayClassName = "ours"
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(dns()).To(Equal(compiler.UsualDNS()))
		settle(r, cluster)
		Expect(cluster.Spec.DNS).NotTo(BeNil())
		Expect(dns()).To(Equal(compiler.UsualDNS()))

		By("an edit of the DNS setting")
		cluster.Spec.DNS.Servers[0].Namespace = "openshift-dns"
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		settle(r, cluster)
		Expect(dns().Servers[0].Namespace).To(Equal("openshift-dns"))
		Expect(isOurRecord(cluster)).To(BeTrue())
	})

	It("accuses nobody after an update of chorister that writes the hashes in another way", func() {
		app := newApp()
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		events()

		By("a record as chorister wrote it until December 2026, with the same kinds")
		data, err := json.Marshal(specWithDefaults(app))
		Expect(err).NotTo(HaveOccurred())
		parts, err := diff.Parts(data)
		Expect(err).NotTo(HaveOccurred())
		app.Status.Audited.SpecParts = map[string]string{}
		for name, value := range parts {
			app.Status.Audited.SpecParts[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
		}
		schemas, err := admission.Schemas()
		Expect(err).NotTo(HaveOccurred())
		for _, object := range schemas {
			kind := &apiextensionsv1.CustomResourceDefinition{}
			Expect(runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, kind)).To(Succeed())
			if kind.Spec.Names.Kind == "ChoApplication" {
				app.Status.Audited.SpecKind = shortHash(kind.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"], jsonShape(specOf(app).Type()))
			}
		}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		settle(r, app)
		names, _ := events()
		Expect(names).To(Equal([]string{"ApplicationReadDifferently by unknown"}))
		Expect(ready(app)).To(Equal("True Reconciled"))

		By("and what changes without an edit after it is found again")
		app.Status.Audited.SpecParts["policy"] = "different"
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		settle(r, app)
		names, _ = events()
		Expect(names).To(Equal([]string{"SpecChangedWithoutEdit by unknown"}))
	})

	It("goes on after an update of chorister that reads the same differently", func() {
		app := newApp()
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		events()

		By("without an event if nothing reads differently")
		app.Status.Audited.SpecKind = "older"
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(onRecord(app)).To(BeFalse())
		settle(r, app)
		names, _ := events()
		Expect(names).To(BeEmpty())
		Expect(app.Status.Audited.SpecKind).To(Equal(kindOf(app).version), "or the next change would pass for an update")
		Expect(onRecord(app)).To(BeTrue())

		By("and says so if something does")
		app.Status.Audited.SpecKind, app.Status.Audited.SpecParts["policy"] = "older", "different"
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		settle(r, app)
		names, all := events()
		Expect(names).To(Equal([]string{"ApplicationReadDifferently by unknown"}))
		Expect(all[0].Details).To(HaveKeyWithValue("changed", "policy"))
		Expect(ready(app)).To(Equal("True Reconciled"))

		By("and an edit right after it opens what it declares")
		app.Status.Audited.SpecKind = "older"
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		app.Spec.Domains[0].Consumes = injected
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(r, app)
		Expect(policyNames(name + "-a")).To(ContainElement(ContainSubstring("allow-egress-to-b")))
	})
})

func policyNames(namespace string) (names []string) {
	GinkgoHelper()
	list := &networkingv1.NetworkPolicyList{}
	Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
	for _, policy := range list.Items {
		names = append(names, policy.Name)
	}
	return names
}
