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
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("Pods on the network of their node", func() {
	It("are on record once for what makes them", func() {
		namespace := fmt.Sprintf("nodes%d", time.Now().UnixNano())
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		log := &switchLogger{}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace, Namespace: "default"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() {
			deleteCluster(cluster)
			Expect(k8sClient.DeleteAllOf(ctx, &corev1.Pod{}, client.InNamespace(namespace), client.GracePeriodSeconds(0))).To(Succeed())
		})
		r := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		look := func() error {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			return err
		}
		// said returns the events since the last call, without the pods of other tests.
		said := func() []string {
			GinkgoHelper()
			Expect(look()).To(Succeed())
			version := cluster.ResourceVersion
			Expect(look()).To(Succeed())
			Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")
			out := []string{}
			for _, e := range log.GetEvents() {
				if workload := e.Details["workload"]; strings.Contains(workload, namespace) {
					Expect(e.Actor).To(Equal(auditActorUnknown))
					text := strings.ReplaceAll(workload, namespace+"/", "")
					if e.Action == actionNodePodsFound {
						Expect(e.Details).To(And(HaveKey("since"), HaveKeyWithValue("account", "default"),
							HaveKeyWithValue("runs", And(HavePrefix("["), ContainSubstring(`"hostNetwork":true`), ContainSubstring(e.Details["image"])))))
						text += fmt.Sprintf(" runs %s on %s", e.Details["image"], e.Details["nodes"])
						if e.Details["changed"] != "" {
							text += ", changed"
						}
					}
					out = append(out, strings.TrimPrefix(e.Action, "NodeNetworkPods")+" "+text)
				} else if e.Action == actionNodePodsRecorded {
					Expect(e.Actor).To(Equal(auditActorController))
					Expect(e.Details["reason"]).To(ContainSubstring("isn't told apart from the update"))
					for one := range strings.SplitSeq(e.Details["workloads"], "; ") {
						if name, runs, _ := strings.Cut(one, " ("); strings.Contains(one, namespace) {
							Expect(e.Details["found."+name]).To(ContainSubstring(`"hostNetwork":true`))
							out = append(out, "Recorded "+strings.ReplaceAll(name, namespace+"/", "")+" ("+runs)
						}
					}
				}
			}
			log.Events = nil
			return out
		}
		pod := func(name, node, image, ownerKind, owner string, args ...string) *corev1.Pod {
			GinkgoHelper()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{"pod-template-hash": "5d9c"}},
				Spec: corev1.PodSpec{NodeName: node, HostNetwork: true, Containers: []corev1.Container{{Name: "main", Image: image, Args: args}}}}
			if owner != "" {
				yes := true
				p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: ownerKind, Name: owner, UID: "u", Controller: &yes}}
			}
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			return p
		}
		remove := func(p *corev1.Pod) {
			GinkgoHelper()
			Expect(k8sClient.Delete(ctx, p, client.GracePeriodSeconds(0))).To(Succeed())
		}

		agent := pod("agent-a", "n1", "agent:1", "DaemonSet", "agent", "--x")
		pod("proxy-n1", "n1", "proxy:1", "Node", "n1", "--address=10.0.0.1")
		pod("gate-5d9c-a", "n1", "gate:1", "ReplicaSet", "gate-5d9c")
		pod("scan-28911111-a", "n1", "scan:1", "Job", "scan-28911111")
		Expect(k8sClient.Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "inside"},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: "a:1"}}}})).To(Succeed())
		Expect(look()).To(Succeed()) // It makes the login of Grafana, and notes that the next time.
		Expect(said()).To(ConsistOf("Found DaemonSet agent runs agent:1 on n1", "Found static Pod proxy runs proxy:1 on n1",
			"Found Deployment gate runs gate:1 on n1", "Found CronJob scan runs scan:1 on n1"))

		By("saying nothing when a node comes, or one more pod of the same")
		pod("agent-b", "n2", "agent:1", "DaemonSet", "agent", "--x")
		pod("proxy-n2", "n2", "proxy:1", "Node", "n2", "--address=10.0.0.2")
		pod("gate-5d9c-b", "n2", "gate:1", "ReplicaSet", "gate-5d9c")
		pod("scan-28922222-a", "n2", "scan:1", "Job", "scan-28922222")
		Expect(said()).To(BeEmpty())

		By("naming one that says it is of something known, but runs something else")
		pod("agent-c", "n1", "agent:1", "DaemonSet", "agent", "--y")
		other := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "agent-d", OwnerReferences: agent.OwnerReferences}, Spec: corev1.PodSpec{NodeName: "n3", HostNetwork: true,
			Volumes:    []corev1.Volume{{Name: "node", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}},
			Containers: []corev1.Container{{Name: "main", Image: "agent:1", Args: []string{"--x"}}}}}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		sneaky := pod("sneaky", "n1", "busybox:1", "", "")
		Expect(said()).To(ConsistOf("Found DaemonSet agent runs agent:1 on n1, changed", "Found DaemonSet agent runs agent:1 on n3, changed", "Found Pod sneaky runs busybox:1 on n1"))

		By("not calling it a change that another version of chorister looks at other fields of a pod")
		otherVersion := func() {
			GinkgoHelper()
			for i, fact := range cluster.Status.Audited.Facts {
				if rest, ok := strings.CutPrefix(fact, nodePodsFact); ok {
					state, key, _ := strings.Cut(rest, " ")
					_, key, _ = strings.Cut(key, " ")
					cluster.Status.Audited.Facts[i] = fmt.Sprintf("%s%s 0123456789abcdef %s", nodePodsFact, state, key)
				}
			}
			slices.Sort(cluster.Status.Audited.Facts)
			cluster.Status.Audited.Facts = slices.Compact(cluster.Status.Audited.Facts)
			sealRecord(cluster)
			Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		}
		otherVersion()
		news := pod("news", "n1", "busybox:1", "", "")
		Expect(said()).To(ConsistOf("Recorded CronJob scan (scan:1 on n1, n2)", "Recorded Deployment gate (gate:1 on n1, n2)",
			HavePrefix("Recorded DaemonSet agent (agent:1 on n"), HavePrefix("Recorded DaemonSet agent (2) (agent:1 on n"), HavePrefix("Recorded DaemonSet agent (3) (agent:1 on n"),
			"Recorded Pod sneaky (busybox:1 on n1)", "Recorded static Pod proxy (proxy:1 on n1, n2)", "Found Pod news runs busybox:1 on n1"))
		changed := pod("agent-e", "n4", "agent:2", "DaemonSet", "agent")
		Expect(said()).To(Equal([]string{"Found DaemonSet agent runs agent:2 on n4, changed"}))
		remove(changed)
		remove(news)

		By("remembering for a day what has no pods any more")
		remove(sneaky)
		Expect(said()).To(BeEmpty())
		sneaky = pod("sneaky", "n1", "busybox:1", "", "")
		Expect(said()).To(BeEmpty())
		remove(sneaky)
		Expect(said()).To(BeEmpty())
		facts := cluster.Status.Audited.Facts
		at := slices.IndexFunc(facts, func(fact string) bool { return strings.HasSuffix(fact, "/sneaky") })
		parts := strings.SplitN(strings.TrimPrefix(facts[at], nodePodsFact), " ", 2)
		facts[at] = nodePodsFact + time.Now().Add(-nodePodsKept-time.Minute).UTC().Format(time.RFC3339) + " " + parts[1]
		slices.Sort(facts)
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		Expect(said()).To(Equal([]string{"Gone Pod sneaky"}))

		By("keeping the event while the audit log is down")
		log.broken = true
		remove(agent)
		pod("later", "n1", "busybox:1", "", "")
		Expect(look()).NotTo(Succeed())
		log.broken = false
		Expect(said()).To(Equal([]string{"Found Pod later runs busybox:1 on n1"}))
	})
})

// Whoever looks at more or less of a pod than before gets another format without having to think of it.
func TestFormatOfPods(t *testing.T) {
	now := formatOfPods()
	if formatOfPods() != now {
		t.Fatal("it isn't always the same")
	}
	for _, list := range []*[]string{&podFields, &containerFields, &policyLabels} {
		all := *list
		for i, field := range all {
			if *list = slices.Delete(slices.Clone(all), i, i+1); formatOfPods() == now {
				t.Errorf("it is the same without %s", field)
			}
		}
		*list = all
	}
}
