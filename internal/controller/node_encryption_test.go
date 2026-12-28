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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/multicluster"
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

	Describe("goes on record so that the evidence claims no more than chorister knew:", func() {
		var (
			log     *switchLogger
			cluster *choristerv1alpha1.ChoCluster
			r       *ChoClusterReconciler
			start   time.Time
		)
		off := encryption.Transit{Status: metav1.ConditionFalse, Detail: "nodes that don't encrypt: b"}
		away := encryption.Transit{Status: metav1.ConditionUnknown, Detail: "can't tell whether these nodes encrypt: b"}
		// at has chorister look, and returns the events of that.
		at := func(after time.Duration) (all []audit.Event) {
			GinkgoHelper()
			log.Events = nil
			r.now = func() time.Time { return start.Add(after) }
			for range 2 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			for _, e := range log.GetEvents() {
				if strings.HasPrefix(e.Action, "Traffic") {
					all = append(all, e)
				}
			}
			return all
		}
		// every has it look every five minutes from one time to another, where nothing is to be put on record.
		every := func(from, to time.Duration) {
			GinkgoHelper()
			for ; from < to; from += encryptionCheckInterval {
				Expect(at(from)).To(BeEmpty())
			}
		}
		newProcess := func() {
			r = &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log, ClusterClients: r.ClusterClients}
		}
		// onRecord has status.audited say this of the last event.
		onRecord := func(e encryptionRecord) {
			GinkgoHelper()
			next := *cluster.Status.Audited.DeepCopy()
			next.Facts = []string{e.fact()}
			Expect(saveChange(ctx, k8sClient, cluster, next)).To(Succeed())
		}
		text := func(after time.Duration) string { return start.Add(after).UTC().Format(time.RFC3339) }
		BeforeEach(func() {
			log, start = &switchLogger{}, time.Now().Truncate(time.Second)
			cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("encryption%d", time.Now().UnixNano()), Namespace: "default"}}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			DeferCleanup(func() { deleteCluster(cluster) })
			r = &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			for range 3 { // It makes the login of Grafana first, and takes an event out of its status with the next look.
				at(0)
			}
		})

		It("since when it can be in clear, if nobody knew for hours before", func() {
			nodesSay(away)
			every(5*time.Minute, 15*time.Minute)
			Expect(at(20 * time.Minute)).To(ConsistOf(HaveField("Action", actionEncryptionUnknown)))
			every(25*time.Minute, 60*time.Minute)
			nodesSay(off)
			Expect(at(time.Hour)).To(ConsistOf(And(HaveField("Action", actionNotEncrypted), HaveField("Details", HaveKeyWithValue("notBefore", text(0))))))
		})

		It("that it is still so, every 90 days", func() {
			onRecord(encryptionRecord{state: actionEncrypted, recorded: start.Add(-encryptionAgain - time.Minute), looked: start.Add(-5 * time.Minute)})
			Expect(at(0)).To(ConsistOf(And(HaveField("Action", actionEncrypted), HaveField("Actor", auditActorUnknown),
				HaveField("Details", HaveKeyWithValue("reason", ContainSubstring("still so"))), HaveField("Details", Not(HaveKey(detailNobodyAsked))))))
			every(5*time.Minute, 15*time.Minute)
		})

		It("from when to when nobody asked, also over a restart", func() {
			every(5*time.Minute, 41*time.Minute)
			newProcess()
			Expect(at(5 * time.Hour)).To(ConsistOf(And(HaveField("Action", actionEncrypted), HaveField("Details", HaveKeyWithValue(detailNobodyAsked, text(30*time.Minute))))))
			Expect(at(5*time.Hour + 5*time.Minute)).To(BeEmpty())

			By("not forgetting it while a node can't be asked either")
			onRecord(encryptionRecord{state: actionEncrypted, recorded: start.Add(-3 * time.Hour), looked: start.Add(-2 * time.Hour)})
			nodesSay(away)
			Expect(at(5 * time.Minute)).To(BeEmpty())
			InTransit = everyNodeEncrypts
			Expect(at(10 * time.Minute)).To(ConsistOf(HaveField("Details", HaveKeyWithValue(detailNobodyAsked, text(-2*time.Hour)))))
		})

		It("which cluster it is about, the one where production is", func() {
			far, home := off, everyNodeEncrypts(ctx, nil)
			InTransit = func(_ context.Context, c client.Client) encryption.Transit {
				if _, ok := c.(farAway); ok {
					return far
				}
				return home
			}
			DeferCleanup(func() { InTransit = everyNodeEncrypts })
			r.ClusterClients = farClients{farAway{k8sClient}, nil}
			Expect(at(5 * time.Minute)).To(ConsistOf(And(HaveField("Action", actionNotEncrypted), HaveField("Details", HaveKeyWithValue("cluster", "far")),
				HaveField("Details", Not(HaveKey("notBefore"))), HaveField("Details", HaveKeyWithValue("reason", ContainSubstring("became the cluster of production"))))))
			said := meta.FindStatusCondition(cluster.Status.Conditions, conditionTrafficEncrypted)
			Expect(said.Status).To(Equal(metav1.ConditionFalse))
			Expect(said.Message).To(ContainSubstring("in the cluster far, where production is"))

			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: cluster.Name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
					Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}}}}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			ready := func(clusters multicluster.ClientFactory) *metav1.Condition {
				GinkgoHelper()
				a := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log, ClusterClients: clusters}
				var again reconcile.Result
				for range 3 {
					var err error
					again, err = a.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
					Expect(err).NotTo(HaveOccurred())
				}
				Expect(again.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", encryptionCheckInterval)), "nothing wakes it")
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				return meta.FindStatusCondition(app.Status.Conditions, "Ready")
			}
			Expect(ready(r.ClusterClients)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("in the cluster far, where production is"))))
			far, home = home, far
			Expect(ready(r.ClusterClients)).To(HaveField("Status", metav1.ConditionTrue))
			gone := farClients{nil, errors.New("no route to host")}
			Expect(ready(gone)).To(And(HaveField("Status", metav1.ConditionUnknown), HaveField("Message", ContainSubstring("no route to host"))))

			Expect(at(10 * time.Minute)).To(ConsistOf(And(HaveField("Action", actionEncrypted), HaveField("Details", HaveKeyWithValue("cluster", "far")))))
			r.ClusterClients = gone
			every(15*time.Minute, 16*time.Minute)
			Expect(at(30 * time.Minute)).To(ConsistOf(And(HaveField("Action", actionEncryptionUnknown), HaveField("Details", HaveKeyWithValue("cluster", "far")))))
		})
	})
})

// farClients is a factory with production in the cluster far, which has this client or this error.
type farClients struct {
	c   client.Client
	err error
}

func (f farClients) Local() client.Client                                     { return k8sClient }
func (f farClients) Refresh(context.Context) error                            { return nil }
func (f farClients) ClientFor(context.Context, string) (client.Client, error) { return f.c, f.err }
func (f farClients) ClientForRole(context.Context, multicluster.ClusterRole) (client.Client, string, error) {
	return f.c, "far", f.err
}
