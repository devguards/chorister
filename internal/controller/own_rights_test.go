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
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
)

var _ = Describe("Rights that somebody takes from chorister", func() {
	var (
		log     *audit.MemoryLogger
		cluster *choristerv1alpha1.ChoCluster
		role    *rbacv1.ClusterRole
		rights  *RightsMonitor
		r       *ChoClusterReconciler
	)
	give := func(change func(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule) {
		shipped, err := admission.Rights()
		Expect(err).NotTo(HaveOccurred())
		role.Rules = change(shipped.DeepCopy().Rules)
		ExpectWithOffset(1, k8sClient.Update(ctx, role)).To(Succeed())
	}
	all := func(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule { return rules }
	without := func(resource string, verbs ...string) func(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule {
		return func(rules []rbacv1.PolicyRule) (out []rbacv1.PolicyRule) {
			for _, rule := range rules {
				for _, one := range rule.Resources {
					next := *rule.DeepCopy()
					next.Resources, next.Verbs = []string{one}, nil
					for _, verb := range rule.Verbs {
						if one != resource || !strings.Contains(strings.Join(verbs, " "), verb) {
							next.Verbs = append(next.Verbs, verb)
						}
					}
					if len(next.Verbs) > 0 {
						out = append(out, next)
					}
				}
			}
			return out
		}
	}
	// The API server takes a moment to see a changed role.
	sees := func(problems ...string) {
		EventuallyWithOffset(1, func() []string {
			rights.look(ctx)
			return rights.watch.problems
		}).WithTimeout(10 * time.Second).Should(Equal(append([]string(nil), problems...)))
	}
	look := func() *metav1.Condition {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		return meta.FindStatusCondition(cluster.Status.Conditions, "OwnRightsComplete")
	}
	events := func() []audit.Event {
		var out []audit.Event
		for _, e := range log.GetEvents() {
			if strings.HasPrefix(e.Action, "OwnRights") {
				out = append(out, e)
			}
		}
		log.Events = nil
		return out
	}

	BeforeEach(func() {
		name := fmt.Sprintf("rights-%d", GinkgoRandomSeed()+time.Now().UnixNano()%1e6)
		user, err := testEnv.AddUser(envtest.User{Name: name}, nil)
		Expect(err).NotTo(HaveOccurred())
		c, err := client.New(user.Config(), client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		shipped, err := admission.Rights()
		Expect(err).NotTo(HaveOccurred())
		role = &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: shipped.Rules}
		Expect(k8sClient.Create(ctx, role)).To(Succeed())
		binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
			Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: name}}}
		Expect(k8sClient.Create(ctx, binding)).To(Succeed())
		log = &audit.MemoryLogger{}
		rights = NewRightsMonitor(c)
		r = &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log, Rights: rights}
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: name}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, binding))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, role))).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			cluster.Finalizers = nil
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cluster))).To(Succeed())
		})
	})

	It("says what it can't do without them, and from when to when", func() {
		Expect(look().Status).To(Equal(metav1.ConditionUnknown), "before anybody has asked")
		sees()
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(events()).To(BeEmpty())

		// A right in chorister's own namespace isn't one for those of the applications.
		give(without("networkpolicies", "create", "update"))
		lost := "chorister can't close links, or open declared ones (it may not create, update networkpolicies.networking.k8s.io)"
		sees(lost)
		condition := look()
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(ContainSubstring(lost))
		// It waits a moment for a new version of itself, which may need less.
		Expect(events()).To(BeEmpty())
		rights.watch.from = rights.watch.from.Add(-time.Hour)
		began := rights.watch.from.UTC().Format(time.RFC3339)
		look()
		got := events()
		Expect(got).To(HaveLen(1))
		Expect(got[0].Action).To(Equal("OwnRightsMissing"))
		Expect(got[0].Details).To(And(HaveKeyWithValue("problems", lost), HaveKeyWithValue("from", began), HaveKey("notBefore")))
		look()
		Expect(events()).To(BeEmpty(), "once is enough")

		give(all)
		sees()
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		got = events()
		Expect(got).To(HaveLen(1))
		Expect(got[0].Action).To(Equal("OwnRightsRestored"))
		Expect(got[0].Details).To(And(HaveKeyWithValue("previous.problems", lost), HaveKey("until")))
	})

	It("has on record afterwards what it couldn't write down then", func() {
		sees()
		look()
		events()
		give(without("secrets", "get", "list", "watch"))
		sees("chorister can't read passwords and certificates (it may not get, list, watch secrets)")
		give(all)
		sees()
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		got := events()
		Expect(got).To(HaveLen(2))
		Expect(got[0].Action + " " + got[1].Action).To(Equal("OwnRightsMissing OwnRightsRestored"))
		Expect(got[0].Details).To(HaveKey("from"))
		Expect(got[1].Details).To(HaveKey("until"))
	})

	It("doesn't miss rights that a wider role gives, nor those for what isn't installed", func() {
		give(func([]rbacv1.PolicyRule) []rbacv1.PolicyRule {
			return []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}
		})
		Consistently(func() []string {
			rights.look(ctx)
			return rights.watch.problems
		}).WithTimeout(2 * time.Second).Should(BeEmpty())
		give(without("verticalpodautoscalers", "get", "list", "watch"))
		Consistently(func() []string {
			rights.look(ctx)
			return rights.watch.problems
		}).WithTimeout(2 * time.Second).Should(BeEmpty())
	})
})
