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
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/encryption"
)

// The API server of the tests has neither nodes nor Cilium. For all tests that don't say
// otherwise, every node encrypts. What nodes really say is read in internal/encryption.
func init() {
	InTransit = everyNodeEncrypts
}

func everyNodeEncrypts(context.Context, client.Client) encryption.Transit {
	return encryption.Transit{Status: metav1.ConditionTrue, Detail: "nodes that encrypt: a (WireGuard)"}
}

// nodesSay has the nodes say this until the end of the test.
func nodesSay(found encryption.Transit) {
	InTransit = func(context.Context, client.Client) encryption.Transit { return found }
	DeferCleanup(func() { InTransit = everyNodeEncrypts })
}

var _ = Describe("Encryption between nodes", func() {
	It("is on record when it ends and when it comes back, once each and by nobody", func() {
		log := &switchLogger{}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("encryption%d", time.Now().UnixNano()), Namespace: "default"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		r := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		look := func() {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		}
		said := func() (all []string) {
			GinkgoHelper()
			look()
			version := cluster.ResourceVersion
			look()
			Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")
			for _, e := range log.GetEvents() {
				if strings.HasPrefix(e.Action, "Traffic") {
					Expect(e.Actor).To(Equal(auditActorUnknown))
					Expect(e.Details).To(HaveKey("found"))
					_, since := e.Details["notBefore"]
					Expect(since).NotTo(Equal(e.Details["reason"] != ""), "%v", e.Details)
					all = append(all, e.Action)
				}
			}
			log.Events = nil
			return all
		}
		state := func() metav1.ConditionStatus {
			return meta.FindStatusCondition(cluster.Status.Conditions, conditionTrafficEncrypted).Status
		}
		off := encryption.Transit{Status: metav1.ConditionFalse, Detail: "nodes that don't encrypt: b"}
		away := encryption.Transit{Status: metav1.ConditionUnknown, Detail: "can't tell whether these nodes encrypt: b"}

		look() // It makes the login of Grafana, and notes that the next time.
		Expect(said()).To(Equal([]string{actionEncrypted}), "since when it is known")
		Expect(state()).To(Equal(metav1.ConditionTrue))

		nodesSay(off)
		Expect(said()).To(Equal([]string{actionNotEncrypted}))
		Expect(state()).To(Equal(metav1.ConditionFalse))
		nodesSay(encryption.Transit{Status: metav1.ConditionFalse, Detail: "nodes that don't encrypt: b, c"})
		Expect(said()).To(BeEmpty(), "it is off already")

		By("not calling a node that restarts a change, but one that is away for long")
		nodesSay(away)
		Expect(said()).To(BeEmpty())
		Expect(state()).To(Equal(metav1.ConditionUnknown))
		r.now = func() time.Time { return time.Now().Add(encryptionUnknownFor + time.Minute) }
		Expect(said()).To(Equal([]string{actionEncryptionUnknown}))
		r.now = nil

		InTransit = everyNodeEncrypts
		Expect(said()).To(Equal([]string{actionEncrypted}))
		nodesSay(encryption.Transit{Status: metav1.ConditionTrue, OneNode: true, Detail: "the cluster has one node"})
		Expect(said()).To(Equal([]string{actionOneNode}))

		By("saying that nobody knows when, if chorister wasn't running")
		r = &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		nodesSay(off)
		Expect(said()).To(Equal([]string{actionNotEncrypted}))
	})
})
