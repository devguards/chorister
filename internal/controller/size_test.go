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
	"crypto/rand"
	"encoding/json"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/opening"
)

// While the webhooks are off, somebody can store an application that is too big to put on record. It isn't in
// force then. But nobody may have to live with it.
var _ = Describe("An application that is too big to put on record", func() {
	ctx := context.Background()
	// What the webhook lets in at most, see TestWhatChoristerCouldNotRecordIsRefused.
	DescribeTable("isn't one that the webhook lets in", func(name string, grow func(*choristerv1alpha1.ChoApplication)) {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
		grow(app)
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, app)).To(Succeed()) })
		log := audit.NewMemoryLogger()
		Expect(auditSpec(ctx, k8sClient, log, app, app.Spec)).To(Succeed())
		app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.AllOf(app).Text()} // Somebody approved all of it.
		app.Spec.Owners = append(app.Spec.Owners, "p@example.com")
		inForce := app.Status.InForce
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		app.Status.InForce = inForce
		Expect(auditSpec(ctx, k8sClient, log, app, app.Spec)).To(Succeed())
		Expect(log.GetEvents()).To(HaveLen(2))
		size, tooBig := tooBigToStore(app)
		GinkgoWriter.Printf("%s takes %d KiB\n", name, size>>10)
		Expect(tooBig).To(BeFalse())
	},
		Entry("with many links", "most-links", func(app *choristerv1alpha1.ChoApplication) {
			for i := range 2600 {
				app.Spec.Links = append(app.Spec.Links, choristerv1alpha1.LinkSpec{Name: fmt.Sprintf("orders-%d", i), Target: "billing", TargetDomain: "payments", Consumers: []string{"api"}, Port: 8080})
			}
		}),
		Entry("with as many short ones as it may say", "most-short", func(app *choristerv1alpha1.ChoApplication) {
			for i := range 3300 {
				app.Spec.Links = append(app.Spec.Links, choristerv1alpha1.LinkSpec{Name: fmt.Sprintf("a%d", i), Target: "b", TargetDomain: "a", Consumers: []string{"api"}, Port: 1})
			}
		}))

	DescribeTable("can be deleted, with an event for that and one for its last edit", func(name string, grow func(*choristerv1alpha1.ChoApplication)) {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		log := audit.NewMemoryLogger()
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		try := func() (err error) {
			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			return err
		}
		for range 4 {
			Expect(try()).To(Succeed())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		grow(app)
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		last, err := json.Marshal(app.Spec)
		Expect(err).NotTo(HaveOccurred())
		Expect(try()).To(MatchError(ContainSubstring("the API server stores 1.5 MiB at most")))
		log.Events = nil

		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		for range 4 {
			Expect(try()).To(Succeed())
		}
		Expect(errors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app))).To(BeTrue(), "it is still there")
		ids, actions := map[string]bool{}, map[string]int{}
		for _, e := range log.GetEvents() {
			if ids[e.ID] {
				continue // The log leaves out an event that it has.
			}
			ids[e.ID] = true
			actions[e.Action]++
			if e.Action == "ApplicationChanged" {
				Expect(hashText(e.Details["spec"])).To(Equal(hashText(string(last))), "the event about the last edit doesn't have all of it")
				Expect(e.Details["changed"]).NotTo(BeEmpty())
			}
		}
		Expect(actions).To(And(HaveKeyWithValue("ApplicationChanged", 1), HaveKeyWithValue("ApplicationDeleted", 1), HaveKeyWithValue("DomainNamespaceDeleted", 1)))
	},
		Entry("because of the hashes of its links", "full-links", func(app *choristerv1alpha1.ChoApplication) {
			for i := range 9000 {
				app.Spec.Links = append(app.Spec.Links, choristerv1alpha1.LinkSpec{Name: fmt.Sprintf("a%d", i), Target: "b", TargetDomain: "a", Consumers: []string{"api"}, Port: 1})
			}
		}),
		Entry("because of what it says", "full-spec", func(app *choristerv1alpha1.ChoApplication) {
			for range 47_000 { // The object takes nearly all that can be stored.
				app.Spec.Owners = append(app.Spec.Owners, rand.Text())
			}
		}))
})
