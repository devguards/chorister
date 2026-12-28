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
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
)

var _ = Describe("Access monitor", func() {
	var (
		log     *switchLogger
		c       client.Client
		monitor *AccessMonitor
		now     time.Time
		run     int
		app     *choristerv1alpha1.ChoApplication
		// What the cluster answers.
		unreadable error
		noAgent    bool
		conflict   bool
		auditMode  string
		logCut     bool
		started    []corev1.ContainerStatus
		pods       []corev1.Pod // also
	)
	restart := func() {
		monitor = &AccessMonitor{Client: c, now: func() time.Time { return now }, AgentLogs: &access.AgentLogs{
			Read: func(context.Context, string, string, string) (string, error) {
				if logCut {
					return "msg=\"Something\"\n", nil
				}
				return "msg=\"Something\"\nmsg=\"  --enable-policy='default'\"\nmsg=\"  --policy-audit-mode='" + auditMode + "'\"\nmsg=\"  --kube-proxy-replacement='true'\"\nmsg=\"Something\"\n", nil
			}}}
	}
	reconcileApp := func() {
		r := &ChoApplicationReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		ExpectWithOffset(2, err).NotTo(HaveOccurred())
	}
	// round compares once, a minute after the last time.
	round := func() {
		now = now.Add(time.Minute)
		monitor.check(ctx)
		reconcileApp()
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
	}
	// said returns the events about access since the last call.
	said := func() []string {
		out := []string{}
		for _, e := range log.GetEvents() {
			if e.Action == actionAccessDiffers || e.Action == actionAccessNoDiffers {
				out = append(out, e.Action+" "+e.Details["difference"]+" "+e.Details["cause"])
			}
		}
		log.Events = nil
		return out
	}
	condition := func() *metav1.Condition {
		return meta.FindStatusCondition(app.Status.Conditions, conditionAccess)
	}

	BeforeEach(func() {
		run++
		now = time.Now().Add(-24 * time.Hour).Truncate(time.Second)
		log, unreadable, noAgent, conflict, auditMode = &switchLogger{}, nil, false, false, "false"
		logCut, started, pods = false, nil, nil
		own := rest.CopyConfig(cfg)
		own.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:cho-system:chorister-controller-manager",
			Groups: []string{"system:serviceaccounts:cho-system", "system:masters"},
			Extra:  map[string][]string{"authentication.kubernetes.io/pod-name": {"chorister-0"}}}
		direct, err := client.NewWithWatch(own, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		name := fmt.Sprintf("access%d", run)
		c = interceptor.NewClient(direct, interceptor.Funcs{
			// A node where Cilium enforces the policies.
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
				switch l := list.(type) {
				case *corev1.NodeList:
					l.Items = []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "n1"}}}
					return unreadable
				case *corev1.PodList:
					if !noAgent {
						l.Items = []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "cilium", Namespace: "kube-system", Labels: map[string]string{"k8s-app": "cilium"}},
							Spec: corev1.PodSpec{HostNetwork: true, NodeName: "n1"}, Status: corev1.PodStatus{ContainerStatuses: started, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}}
					}
					l.Items = append(l.Items, pods...)
					return nil
				case *unstructured.UnstructuredList:
					if l.GetKind() == "CiliumEndpointList" {
						return nil
					}
				case *choristerv1alpha1.ChoClusterList: // not those of other tests
					cluster := choristerv1alpha1.ChoCluster{}
					err := c.Get(ctx, client.ObjectKey{Name: name}, &cluster)
					if err == nil {
						l.Items = []choristerv1alpha1.ChoCluster{cluster}
					}
					return client.IgnoreNotFound(err)
				case *choristerv1alpha1.ChoApplicationList: // not those of other tests
					err := c.List(ctx, list, options...)
					items := l.Items
					l.Items = nil
					for i := range items {
						if items[i].Name == name {
							l.Items = append(l.Items, items[i])
						}
					}
					return err
				}
				return c.List(ctx, list, options...)
			},
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				if key.Name == "cilium-config" { // says the opposite of the agents
					o.(*unstructured.Unstructured).Object["data"] = map[string]any{"enable-policy": "never"}
					return nil
				}
				return c.Get(ctx, key, o, options...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, name string, o client.Object, options ...client.SubResourceUpdateOption) error {
				if conflict {
					conflict = false
					return errors.NewConflict(schema.GroupResource{}, o.GetName(), nil)
				}
				return c.SubResource(name).Update(ctx, o, options...)
			},
		})
		restart()
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Network:   &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "api.example.com", Port: 443}, {Host: "b.example.com", Port: 443}}}},
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{
					{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
					{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
				},
			}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		monitor.check(ctx)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(app.Status.Access).To(BeNil(), "chorister hasn't made anything yet")
		reconcileApp()
		reconcileApp()
		round()
		Expect(condition()).To(HaveField("Reason", "AsDeclared"))
		Expect(app.Status.Access).To(And(HaveField("DeclaredAndOpen", BeNumerically(">", 0)), HaveField("Differences", BeEmpty())))
		Expect(said()).To(BeEmpty())
	})

	world := map[string]any{"toEntities": []any{"world"}}
	openPolicy := func(name string, to ...any) (*unstructured.Unstructured, string) {
		policy := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
			"endpointSelector": map[string]any{}, "egress": to}}}
		policy.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"})
		policy.SetNamespace(app.Name + "-pay")
		policy.SetName(name)
		ExpectWithOffset(1, k8sClient.Create(ctx, policy)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, policy))).To(Succeed()) })
		return policy, string(access.NotDeclared) + " CiliumNetworkPolicy " + app.Name + "-pay/" + name
	}

	It("records a difference once when it is there, and once when it is gone", func() {
		policy, difference := openPolicy("mine", world)
		round()
		Expect(condition().Status).To(Equal(metav1.ConditionTrue), "one comparison isn't enough")
		first := now
		round()
		Expect(said()).To(Equal([]string{actionAccessDiffers + " " + difference}))
		Expect(condition()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "OpenButNotDeclared"),
			HaveField("Message", And(ContainSubstring("pay/mine"), ContainSubstring("the internet")))))
		Expect(app.Status.Access.Differences).To(HaveLen(1))
		Expect(app.Status.Access.Differences[0].Since.Time).To(BeTemporally("==", first))

		By("saying nothing more while nothing changes, also after a restart")
		version := app.GetResourceVersion()
		round()
		restart()
		round()
		round()
		Expect(app.GetResourceVersion()).To(Equal(version), "every write of the status wakes the controller")

		By("not taking other words of another version for a change")
		app.Status.Access.Format, app.Status.Access.Differences[0].Cause = access.CauseFormat+1, "in other words"
		Expect(c.Status().Update(ctx, app)).To(Succeed())
		round()
		round()
		Expect(said()).To(BeEmpty())
		Expect(app.Status.Access.Differences).To(HaveLen(1))
		Expect(app.Status.Access.Differences[0]).To(And(HaveField("Cause", HaveSuffix("pay/mine")), HaveField("Since.Time", BeTemporally("==", first))))

		By("telling when it is gone")
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		round()
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		conflict = true // Somebody else changes the application just then.
		round()
		Expect(said()).To(BeEmpty())
		round()
		Expect(said()).To(Equal([]string{actionAccessNoDiffers + " " + difference}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
		round()
		Expect(said()).To(BeEmpty())
	})

	It("records at once what the policy of somebody else opens, and that it is over", func() {
		round()
		policy, difference := openPolicy("quick-look", world)
		Expect(monitor.foreignChanged(ctx)).To(BeFalse())
		reconcileApp()
		Expect(monitor.foreignChanged(ctx)).To(BeTrue(), "that is what makes it compare before the minute is over")
		round()
		Expect(said()).To(Equal([]string{actionAccessDiffers + " " + difference}))
		Expect(app.Status.Access.Differences[0].Since.Time).To(BeTemporally("==", now))
		Expect(monitor.foreignChanged(ctx)).To(BeFalse())

		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		reconcileApp()
		Expect(monitor.foreignChanged(ctx)).To(BeTrue())
		round()
		Expect(said()).To(Equal([]string{actionAccessNoDiffers + " " + difference}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
	})

	It("doesn't fill the audit log when a policy of somebody else comes again and again", func() {
		round()
		for range 12 {
			policy, _ := openPolicy("blinks", world)
			reconcileApp()
			round()
			Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
			reconcileApp()
			round()
		}
		Expect(len(said())).To(BeNumerically("<=", 2*maxRepeats+2))
	})

	It("says nothing while a database learns a login, unless that takes too long", func() {
		cause := access.Cause{Verdict: access.Closed, Reason: "declared from pay", Paths: []string{"pay -> auth/auth-main, TCP 6432: closed"}, Waits: true}
		var before map[string]metav1.Time
		saved := func(minutes int) []string {
			for range minutes {
				now = now.Add(time.Minute)
				var err error
				before, err = monitor.save(ctx, app, 1, []access.Cause{cause}, before, nil)
				ExpectWithOffset(1, err).NotTo(HaveOccurred())
				reconcileApp()
				ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			}
			return said()
		}
		found := []string{actionAccessDiffers + " " + string(access.Closed) + " declared from pay"}
		Expect(saved(9)).To(BeEmpty())

		By("giving chorister a round to open it, and no more")
		cause.Waits = false
		Expect(saved(1)).To(BeEmpty())
		Expect(saved(1)).To(Equal(found))

		By("telling when the login doesn't come")
		app.Status.Access, before, cause.Waits = nil, nil, true
		Expect(c.Status().Update(ctx, app)).To(Succeed())
		Expect(saved(10)).To(BeEmpty())
		Expect(saved(2)).To(Equal(found))
		Expect(saved(5)).To(BeEmpty())
	})

	// Whoever gives the policy another name and port each minute, has the way out all the time.
	It("accuses nobody of what waits for the audit log, and still names what is shut meanwhile", func() {
		approved(app)
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: app.Name + "-pay"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: app.Name, Domain: "pay", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.example.com"}}}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		DeferCleanup(func() {
			network.Finalizers = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, network))).To(Succeed())
		})
		pods = []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: network.Namespace,
			Labels: map[string]string{"app": "api", labelApplication: app.Name, labelDomain: "pay"}}, Status: corev1.PodStatus{Phase: corev1.PodPending}}}
		for range 4 { // The log is away, so its controller opens nothing.
			round()
		}
		Expect(said()).To(BeEmpty())
		Expect(condition()).To(HaveField("Reason", "AsDeclared"))

		By("the log having it, while no policy lets it out")
		network.Status.Audited = &choristerv1alpha1.AuditedState{Generation: network.Generation, Facts: []string{"open=" + app.Name + "/pay to api.example.com:443"}}
		Expect(k8sClient.Status().Update(ctx, network)).To(Succeed())
		By("somebody editing it while the log is away again")
		network.Spec.Egress.Allowlist = append(network.Spec.Egress.Allowlist, "b.example.com")
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		round()
		Expect(said()).To(BeEmpty())
		round()
		Expect(said()).To(ConsistOf(actionAccessDiffers + " " + string(access.Closed) + " declared from " + app.Name + "-pay by ChoNetwork " + app.Name + "-pay/out egress, allowlist of the application"))
		Expect(condition()).To(HaveField("Reason", "DeclaredButClosed"))
		Expect(condition().Message).To(ContainSubstring("api.example.com"))
	})

	It("counts a path that is open twice, whatever opens it", func() {
		first, _ := openPolicy("first", world)
		round()
		Expect(k8sClient.Delete(ctx, first)).To(Succeed())
		second, difference := openPolicy("second", map[string]any{"toEntities": []any{"world"},
			"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": "443", "protocol": "TCP"}}}}})
		seen := now
		round()
		var event audit.Event
		for _, e := range log.GetEvents() {
			if e.Action == actionAccessDiffers {
				event = e
			}
		}
		Expect(said()).To(Equal([]string{actionAccessDiffers + " " + difference}))
		Expect(condition()).To(HaveField("Reason", "OpenButNotDeclared"))
		Expect(app.Status.Access.Differences[0].Since.Time).To(BeTemporally("==", now), "the second policy wasn't there before")
		Expect(event.Details).To(And(HaveKeyWithValue("since", now.UTC().Format(time.RFC3339)), HaveKeyWithValue("earlier", ContainSubstring("at "+seen.UTC().Format(time.RFC3339)))))

		By("telling one more only for another cause")
		round()
		Expect(said()).To(BeEmpty())
		Expect(k8sClient.Delete(ctx, second)).To(Succeed())
		_, third := openPolicy("third", world)
		round()
		Expect(said()).To(Equal([]string{actionAccessDiffers + " " + third}))
		round()
		Expect(said()).To(Equal([]string{actionAccessNoDiffers + " " + difference}))
	})

	It("believes the agents of Cilium, not their ConfigMap", func() {
		auditMode = annotationTrue
		round()
		round()
		Expect(said()).To(ConsistOf(HavePrefix(actionAccessDiffers + " " + string(access.NotDeclared) + " Cilium is set up to only log")))
		Expect(condition()).To(HaveField("Reason", "OpenButNotDeclared"))
		auditMode = "false"
		round()
		round()
		Expect(said()).To(ConsistOf(HavePrefix(actionAccessNoDiffers)))
		Expect(condition()).To(HaveField("Reason", "AsDeclared"))
	})

	It("remembers what an agent started with when its log has lost its beginning", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: app.Name}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })
		started = []corev1.ContainerStatus{{Name: "cilium-agent", ContainerID: "containerd://1",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now)}}}}
		round()
		logCut = true
		restart()
		round()
		round()
		Expect(condition()).To(HaveField("Reason", "AsDeclared"))
		Expect(said()).To(BeEmpty())

		By("throwing out what somebody else wrote there, with an event")
		get := func() { Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed()) }
		get()
		real := cluster.Status.Cilium.DeepCopy()
		cluster.Status.Cilium.Agents[0].Settings["policy-audit-mode"] = annotationTrue
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		round()
		get()
		Expect(cluster.Status.Cilium.Agents).NotTo(Equal(real.Agents), "nothing changes before the cluster itself is on record")
		cluster.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1, Generation: cluster.Generation}
		sealRecord(cluster) // as chorister does
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		round()
		round()
		get()
		Expect(cluster.Status.Cilium).To(Equal(real))
		Expect(cluster.Status.Audited.Pending).To(ConsistOf(And(ContainSubstring(`"action":"CiliumSettingsRefused"`),
			ContainSubstring(`"claimed":"policy-audit-mode: true (agents: 1)"`))))
		Expect(cluster.Status.Audited.PendingSeals).To(HaveLen(1))
		Expect(condition()).To(HaveField("Reason", "AsDeclared"))

		By("not taking one agent for another")
		started[0].ContainerID = "containerd://2"
		round()
		round()
		Expect(condition()).To(And(HaveField("Reason", "NotChecked"), HaveField("Message", ContainSubstring("Restart the agent"))))
	})

	It("says nothing about what is only there for a moment", func() {
		for range 2 {
			policy, _ := openPolicy("mine", world)
			round()
			Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
			round()
		}
		Expect(said()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
	})

	It("says when it can't know, and keeps what it knew", func() {
		_, difference := openPolicy("mine", world)
		round()
		round()
		said()
		checked := app.Status.Access.CheckedAt
		unreadable = fmt.Errorf("no answer")
		round()
		Expect(condition().Message).To(And(ContainSubstring("The last comparison failed: read the nodes: no answer"), ContainSubstring("pay/mine")))
		round()
		Expect(said()).To(Equal([]string{actionAccessDiffers + " unknown " + causeNotRead}))
		Expect(app.Status.Access.Differences).To(HaveLen(2))
		Expect(app.Status.Access.CheckedAt).To(Equal(checked))
		unreadable = nil
		round()
		round()
		Expect(said()).To(Equal([]string{actionAccessNoDiffers + " unknown " + causeNotRead}))
		Expect(condition().Message).To(HavePrefix(strings.Replace(difference, " ", ": ", 1)))

		By("also when nobody enforces the policies on a node")
		noAgent = true
		round()
		round()
		Expect(said()).To(HaveExactElements(And(HavePrefix(actionAccessDiffers+" unknown"), ContainSubstring("an agent of Cilium isn't ready"))))
	})

	It("saves the time now and then, so that people see that it still compares", func() {
		checked := app.Status.Access.CheckedAt.Time
		now = now.Add(accessSaveInterval - 2*time.Minute)
		round()
		Expect(app.Status.Access.CheckedAt.Time).To(BeTemporally("==", checked))
		round()
		Expect(app.Status.Access.CheckedAt.Time).To(BeTemporally("==", now))

		By("somebody who writes a time that is still to come, by which the comparison would look alive for good")
		app.Status.Access.CheckedAt.Time = now.Add(1000 * time.Hour)
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		round()
		Expect(app.Status.Access.CheckedAt.Time).To(BeTemporally("==", now))
		Expect(said()).To(BeEmpty())
	})

	It("doesn't tell about differences that come and go for lack of room", func() {
		causes := make([]access.Cause, 0, maxAccessDifferences+2)
		for i := range maxAccessDifferences + 1 {
			causes = append(causes, access.Cause{Verdict: access.Closed, Reason: fmt.Sprint("old", i)})
		}
		known := map[string]choristerv1alpha1.AccessDifference{}
		for _, cause := range atMost(causes, nil) {
			known[accessKey(string(cause.Verdict), cause.Reason)] = choristerv1alpha1.AccessDifference{}
		}
		Expect(known).To(HaveLen(maxAccessDifferences + 1))
		worse := append([]access.Cause{{Verdict: access.NotDeclared, Reason: "new"}}, causes...)
		for _, cause := range atMost(worse, known) {
			Expect(known).To(HaveKey(accessKey(string(cause.Verdict), cause.Reason)))
		}
	})
})
