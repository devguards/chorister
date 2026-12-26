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
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/evidence"
	"github.com/chorister-dev/chorister/internal/query"
)

// Nobody can take anything out of the audit log again, and a bundle goes to people outside.
var _ = Describe("A secret in a place where people put them", func() {
	It("is neither in the audit log nor in a bundle", func() {
		ctx := context.Background()
		const name = "planted"
		secret := func(place string) string { return "hunter2-" + place }
		login := func(place string) string {
			return "https://bob:" + secret(place+"-login") + "@idp.example.com/keys?sig=" + secret(place+"-parameter")
		}
		meta := func(namespace, name string) metav1.ObjectMeta {
			return metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{"note": secret("label")}, Annotations: map[string]string{
				"note": secret("annotation"), corev1.LastAppliedConfigAnnotation: secret("last-applied")}}
		}
		create := func(o client.Object) {
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, o))).To(Succeed()) })
		}

		head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"}}
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, head))).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, head))).To(Succeed()) })
		loki := lokitest.New(GinkgoTB())
		log := audit.NewChainLogger(k8sClient, audit.NewLokiLogger(loki.URL))

		app := &choristerv1alpha1.ChoApplication{ObjectMeta: meta("default", name), Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners: []string{"a@example.com"},
			Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
				Network: &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{
					AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: login("issuer"), JWKSUri: login("keys")}}}}},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "auth"}},
		}}
		create(app)
		reconcileApp := func() {
			r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			for range 3 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		}
		openings := func() []choristerv1alpha1.ChoOpeningRequest {
			list := &choristerv1alpha1.ChoOpeningRequestList{}
			Expect(k8sClient.List(ctx, list, client.MatchingLabels{labelApplication: name})).To(Succeed())
			return list.Items
		}
		reconcileApp()
		asked := openings() // Members may read them, who may not read the application.
		Expect(asked).To(HaveLen(1))
		approved(app)
		reconcileApp()
		app.Spec.Policy.Network.Ingress.AllowedIdPs[0].Issuer = login("changed-issuer")
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		reconcileApp()
		asked = append(asked, openings()...)
		approved(app)

		create(&choristerv1alpha1.ChoCompute{ObjectMeta: meta(name+"-auth", "api"),
			Spec: choristerv1alpha1.ChoComputeSpec{Application: name, Domain: "auth", Image: "evil:1",
				Command: []string{"run", secret("command")}, Args: []string{secret("args")},
				Env: []corev1.EnvVar{{Name: "DB_PASSWORD", Value: secret("env")}}}})
		create(&rbacv1.RoleBinding{ObjectMeta: meta(name+"-auth", "by-hand"), RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: "eve@example.com"}}})
		policy := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
			"description":      "password=" + secret("description"),
			"endpointSelector": map[string]any{},
			"ingress": []any{map[string]any{"fromEntities": []any{"world"}, "toPorts": []any{map[string]any{
				"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}},
				"rules": map[string]any{"http": []any{map[string]any{"path": "/pay",
					"headers":       []any{"X-Token: " + secret("header")},
					"headerMatches": []any{map[string]any{"name": "X-Key", "value": secret("header-match")}}}}}}}}},
		}}}
		policy.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"})
		policy.SetNamespace(name + "-auth")
		policy.SetName("by-hand")
		policy.SetLabels(meta("", "").Labels)
		policy.SetAnnotations(meta("", "").Annotations)
		create(policy)
		reconcileApp()

		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: meta(name+"-auth", "in"), Spec: choristerv1alpha1.ChoNetworkSpec{Application: name, Domain: "auth",
			Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Auth: &choristerv1alpha1.NetworkAuthSpec{
				JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: login("network-keys"), Issuer: login("network-issuer")}}}}}
		create(network)
		for range 3 {
			_, err := (&ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}).Reconcile(ctx,
				reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
			Expect(err).NotTo(HaveOccurred())
		}
		create(&choristerv1alpha1.ChoSandbox{ObjectMeta: meta("default", name+"-al"),
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "auth", Name: "al", Owner: "a@example.com"}})
		create(&choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta("default", name+"-al"),
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "auth", Identity: "a@example.com", Role: "viewer"}})
		request := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta("default", name+"-1"), Spec: choristerv1alpha1.ChoPromotionRequestSpec{
			Application: name, Domain: "auth", Sandbox: "al", RequestedBy: "a@example.com", Diff: "+ " + secret("diff"), ExternalRef: login("ticket")}}
		create(request)
		Expect(auditPromotionDecisions(ctx, k8sClient, log, request)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), request)).To(Succeed())
		setCondition(&request.Status.Conditions, metav1.Condition{Type: "Failed", Status: metav1.ConditionTrue, Reason: "Scan",
			Message: "GET " + login("condition") + ": Authorization: Bearer " + secret("bearer")})
		Expect(k8sClient.Status().Update(ctx, request)).To(Succeed())
		scan := &choristerv1alpha1.ChoVulnerabilityReport{ObjectMeta: meta("default", name+"-1"),
			Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{Application: name, Domain: "auth", Images: []string{"evil:1"}}}
		create(scan)
		scan.Status.Findings = []choristerv1alpha1.VulnerabilityFinding{{Image: "evil:1", ID: "CVE-1", Severity: "CRITICAL", Title: "see " + login("finding")}}
		Expect(k8sClient.Status().Update(ctx, scan)).To(Succeed())

		q := query.NewQuerier(k8sClient)
		collect := func(readLog func(context.Context) (*audit.Excerpt, error)) *evidence.Bundle {
			bundle, err := evidence.Collect(ctx, k8sClient, evidence.Request{App: app, Collector: "a@example.com", Now: time.Now(), Since: time.Hour, AuditLog: readLog})
			Expect(err).NotTo(HaveOccurred())
			return bundle
		}
		bundle := collect(func(ctx context.Context) (*audit.Excerpt, error) { return q.ReadAuditLog(ctx, loki.URL, time.Hour) })
		Expect(bundle.Manifest.Missing).To(BeEmpty())
		withoutLog := collect(func(context.Context) (*audit.Excerpt, error) {
			return nil, fmt.Errorf("get %s: no answer", login("error"))
		})
		Expect(withoutLog.Manifest.Missing).To(HaveLen(1))
		bundle.Files["manifest without a log"] = withoutLog.Files[evidence.ManifestFile]
		bundle.Files["summary without a log"] = withoutLog.Files[evidence.SummaryFile]
		// Both ends of the way of an event: the log, and the status it waits in.
		// What is in force repeats the spec that it stands next to.
		status := app.Status.DeepCopy()
		status.InForce = nil
		stored, err := json.Marshal([]any{loki.Texts(), asked, status, request.Status.Audited})
		Expect(err).NotTo(HaveOccurred())
		bundle.Files["log"] = stored

		if dir := os.Getenv("KEEP_PLANTED"); dir != "" { // to look at
			for file, data := range bundle.Files {
				Expect(os.WriteFile(dir+"/"+file, data, 0o600)).To(Succeed())
			}
		}
		leaks := map[string]bool{}
		for file, data := range bundle.Files {
			for _, found := range regexp.MustCompile(`hunter2[a-z-]*`).FindAllString(string(data), -1) {
				leaks[file+": "+found] = true
			}
		}
		Expect(slices.Sorted(maps.Keys(leaks))).To(BeEmpty())
		// The names say that the planted things were there to be found.
		for file, names := range map[string][]string{
			"log":              {"DB_PASSWORD", "X-Token", "X-Key", "idp.example.com/keys?sig=", "externalRef", "NetworkCreated", "ForeignRoleBindingFound", "OpeningRequested", "may let in people from the internet who log in at https://"},
			"policies.json":    {"by-hand", "X-Token", "X-Key"},
			"access.json":      {"X-Token", "X-Key"},
			"application.json": {"idp.example.com/keys?sig="},
			"promotions.json":  {"idp.example.com/keys?sig="},
			"scans.json":       {"idp.example.com/keys?sig="},
		} {
			for _, name := range names {
				Expect(string(bundle.Files[file])).To(ContainSubstring(name), file)
			}
		}
	})
})
