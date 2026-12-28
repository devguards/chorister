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
	"reflect"
	"slices"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("The application and domain that a component names", func() {
	// What else a kind needs, for the API server to ask the webhook.
	needs := map[string]map[string]any{
		"ChoCompute":  {"image": "good:1"},
		"ChoDatabase": {"engine": "postgres", "size": "small", "restoreFrom": "s3://safe/sgbackups.stackgres.io/hr-payroll/payroll-mine/2026-11-25-04-24-21/16"},
		"ChoQueue":    {"type": "nats", "size": "small"},
		"ChoCache":    {"size": "small"},
		"ChoStorage":  {"variant": "block", "size": "1Gi"},
		"ChoNetwork":  {},
	}
	// These say which application they are about, from the namespace of that. A new kind that isn't here is a component.
	about := []string{"ChoSandbox", "ChoDomainMembership", "ChoPromotionRequest", "ChoVulnerabilityReport"}

	It("have to be those of its namespace, for every kind", func() {
		var kinds []string
		for kind, t := range scheme.Scheme.KnownTypes(choristerv1alpha1.GroupVersion) {
			spec, ok := t.FieldByName("Spec")
			if !ok || spec.Type.Kind() != reflect.Struct || slices.Contains(about, kind) {
				continue
			}
			_, application := spec.Type.FieldByName("Application")
			_, domain := spec.Type.FieldByName("Domain")
			if application && domain {
				kinds = append(kinds, kind)
			}
		}
		Expect(kinds).To(ContainElements("ChoCompute", "ChoDatabase", "ChoQueue", "ChoCache", "ChoStorage", "ChoNetwork"))

		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "belongs-dana", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "belongs", Domain: "pay", Name: "dana", Owner: "dana@example.com"}}
		claim := ownership.ForSandbox(sandbox)
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "belongs", Namespace: "default"}}
		production := ownership.ForDomain(app, "pay")
		for _, c := range []ownership.Claim{claim, production} {
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: c.Namespace, Labels: c.Labels, Annotations: map[string]string{ownership.Annotation: c.Owner}}})).To(Succeed())
		}
		// Whoever may make a namespace can write these labels, but not the owner.
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "belongs-to-nobody", Labels: map[string]string{ownership.LabelApplication: "belongs", ownership.LabelDomain: "pay"}}})).To(Succeed())

		for _, kind := range kinds {
			component := func(namespace, application, domain string) *unstructured.Unstructured {
				obj := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"application": application, "domain": domain}}}
				for field, value := range needs[kind] {
					Expect(unstructured.SetNestedField(obj.Object, value, "spec", field)).To(Succeed())
				}
				obj.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(kind))
				obj.SetName("mine")
				obj.SetNamespace(namespace)
				return obj
			}
			for _, namespace := range []string{claim.Namespace, production.Namespace} {
				for _, named := range [][2]string{{"hr", "payroll"}, {"belongs", "payroll"}, {"hr", "pay"}, {"belongs-pay", "sandbox"}} {
					Expect(k8sClient.Create(ctx, component(namespace, named[0], named[1]))).To(MatchError(ContainSubstring(`it is for domain "pay" of application "belongs", not`)), "%s %s %s", kind, namespace, named)
				}
			}
			Expect(k8sClient.Create(ctx, component("belongs-to-nobody", "belongs", "pay"))).To(MatchError(ContainSubstring("chorister didn't make it")), kind)

			right := component(claim.Namespace, "belongs", "pay")
			unstructured.RemoveNestedField(right.Object, "spec", "restoreFrom")
			Expect(k8sClient.Create(ctx, right)).To(Succeed(), kind)
			for _, field := range []string{"application", "domain"} { // The CRD says that, so it is so without the webhooks too.
				Expect(unstructured.SetNestedField(right.Object, "hr", "spec", field)).To(Succeed())
				Expect(k8sClient.Update(ctx, right)).To(MatchError(ContainSubstring("application and domain can't be changed")), kind)
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(right), right)).To(Succeed())
			}
			right.SetFinalizers([]string{"example.com/wait"})
			Expect(k8sClient.Update(ctx, right)).To(Succeed(), kind)
			right.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, right)).To(Succeed(), kind)
			Expect(k8sClient.Delete(ctx, right)).To(Succeed(), kind)
		}
	})
})

// ownNamespace makes a namespace as chorister does, for a domain or a sandbox of an application in home. The
// last word of the domain is the only one. One that is there stays.
func ownNamespace(home, name string) ownership.Place {
	GinkgoHelper()
	production, sandbox, isSandbox := strings.Cut(name, "-sandbox-")
	dash := strings.LastIndex(production, "-")
	place := ownership.Place{Application: production[:dash], Domain: production[dash+1:]}
	claim := ownership.ForDomain(&choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: place.Application, Namespace: home}}, place.Domain)
	if isSandbox {
		claim = ownership.ForSandbox(&choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: home},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: place.Application, Domain: place.Domain, Name: sandbox}})
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: claim.Labels, Annotations: map[string]string{ownership.Annotation: claim.Owner}}}
	Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
	return place
}

// homeOf returns the namespace of a domain in production, and makes it and its application in home if they aren't there.
// The application allows what the tests of ChoNetworks use.
func homeOf(home, app, domain string) string {
	GinkgoHelper()
	Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: app, Namespace: home},
		Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: domain}},
			Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
				Network: &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example.com"}}},
					Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "api.stripe.com", Port: 443}, {Host: "api.twilio.com", Port: 443}}}}}}}))).To(Succeed())
	ownNamespace(home, app+"-"+domain)
	return app + "-" + domain
}

func in(meta metav1.ObjectMeta, namespace string) metav1.ObjectMeta {
	meta.Namespace = namespace
	return meta
}
