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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Two real API servers: what is meant for one must never show up in the other.
var _ = Describe("Work for a second cluster", Ordered, func() {
	var (
		far        client.Client // the second cluster
		kubeconfig []byte
		cluster    *choristerv1alpha1.ChoCluster
		clients    multicluster.ClientFactory
		log        *switchLogger
		run        int
		name       string
	)
	ctx := context.Background()

	BeforeAll(func() {
		env := newAPIServer()
		config, err := env.Start()
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { Eventually(env.Stop, time.Minute, time.Second).Should(Succeed()) })
		far, err = client.New(config, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		user, err := env.AddUser(envtest.User{Name: "chorister", Groups: []string{"system:masters"}}, nil)
		Expect(err).NotTo(HaveOccurred())
		kubeconfig, err = user.KubeConfig()
		Expect(err).NotTo(HaveOccurred())
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cho-system"}}))).To(Succeed())
	})

	// secret saves the kubeconfig under a name, or one with another address of the API server.
	secret := func(name, server string) {
		GinkgoHelper()
		config, err := clientcmd.Load(kubeconfig)
		Expect(err).NotTo(HaveOccurred())
		if server != "" {
			for _, c := range config.Clusters {
				c.Server = server
			}
		}
		data, err := clientcmd.Write(*config)
		Expect(err).NotTo(HaveOccurred())
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "cho-system"}, Data: map[string][]byte{"kubeconfig": data}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(k8sClient.Delete, ctx, s)
	}
	// register replaces the registered clusters, as an admin does, and lets the controller read them.
	register := func(entries ...choristerv1alpha1.ClusterRegistryEntry) {
		GinkgoHelper()
		cluster.Spec.Clusters = entries
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		(&ChoClusterReconciler{Client: k8sClient, ClusterClients: clients}).reconcileClusterConnectivity(ctx, cluster)
	}
	entry := func(role, secret string) choristerv1alpha1.ClusterRegistryEntry {
		return choristerv1alpha1.ClusterRegistryEntry{Name: "far", Role: role, SecretRef: secret}
	}

	BeforeEach(func() {
		run++
		name = fmt.Sprintf("second-%d", run)
		log = &switchLogger{}
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: name}} // Any name counts.
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		clients = multicluster.NewFactory(multicluster.FactoryConfig{Local: k8sClient, Scheme: k8sClient.Scheme()})
		secret(name, "")
	})

	Describe("a promotion", func() {
		var (
			r       *ChoPromotionRequestReconciler
			app     *choristerv1alpha1.ChoApplication
			pr      *choristerv1alpha1.ChoPromotionRequest
			compute *choristerv1alpha1.ChoCompute
		)
		// domain makes the namespace of production in one of the clusters.
		domain := func(c client.Client, owner string) {
			GinkgoHelper()
			Expect(c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name + "-api",
				Annotations: map[string]string{ownership.Annotation: owner}}})).To(Succeed())
		}
		ours := func() string { return "ChoApplication/default/" + name }
		BeforeEach(func() {
			r = &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log, ClusterClients: clients}
			app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
					Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
						Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}}}}
			sandbox := SandboxNamespace(name, "api", "alice")
			compute = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: sandbox},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: name, Domain: "api", Image: "good:1"}}
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: name, Domain: "api", Sandbox: "alice", RequestedBy: "alice@example.com"}}
			for _, obj := range []client.Object{
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sandbox, Annotations: madeByChorister(sandbox)}}, app, compute, pr,
			} {
				Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			}
			putOnRecord(app)
		})
		settle := func() {
			GinkgoHelper()
			for range 4 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
		}
		approve := func() {
			GinkgoHelper()
			pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "bob@example.com", Role: "developer", ApprovedAt: metav1.Now()}}
			Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
		}
		landed := func() (in []string) {
			GinkgoHelper()
			for where, c := range map[string]client.Client{"home": k8sClient, "far": far} {
				err := c.Get(ctx, client.ObjectKey{Namespace: name + "-api", Name: "web"}, &choristerv1alpha1.ChoCompute{})
				Expect(client.IgnoreNotFound(err)).To(Succeed())
				if err == nil {
					in = append(in, where)
				}
			}
			return in
		}
		why := func(condition string) string {
			GinkgoHelper()
			c := meta.FindStatusCondition(pr.Status.Conditions, condition)
			Expect(c).NotTo(BeNil(), "%v", pr.Status.Conditions)
			return string(c.Status) + " " + c.Reason + ": " + c.Message
		}

		It("lands there, and what runs there counts", func() {
			domain(k8sClient, "somebody else") // What this cluster has under that name doesn't matter.
			domain(far, ours())
			register(entry("production", name))
			settle()
			Expect(pr.Status.TargetCluster).To(Equal("far"))
			approve()
			settle()
			Expect(landed()).To(ConsistOf("far"))
			Expect(pr.Status.Phase).To(Equal("Executing"))

			By("the cluster not being registered any more before it is known whether the app runs")
			register()
			settle()
			Expect(why(conditionClusterConnected)).To(And(HavePrefix("False ClusterNotConnected"), ContainSubstring(`"far" isn't registered`)))
			Expect(pr.Status.Phase).To(Equal("Executing"))

			register(entry("production", name))
			web := &choristerv1alpha1.ChoCompute{}
			Expect(far.Get(ctx, client.ObjectKey{Namespace: name + "-api", Name: "web"}, web)).To(Succeed())
			setCondition(&web.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Test", ObservedGeneration: web.Generation})
			Expect(far.Status().Update(ctx, web)).To(Succeed())
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			Expect(meta.FindStatusCondition(pr.Status.Conditions, conditionClusterConnected)).To(BeNil())
		})

		It("that ends halfway says what is there, wherever production is by then", func() {
			domain(k8sClient, ours())
			domain(far, ours())
			register(entry("production", name))
			settle()
			approve()
			settle()
			meta.RemoveStatusCondition(&pr.Status.Conditions, choristerv1alpha1.PromotionCopied) // as while it copies
			register(entry("sandbox", name))
			Expect(r.leaveHalfway(ctx, pr)).To(Equal("In production as approved: ChoCompute/web"))
			register()
			Expect(r.leaveHalfway(ctx, pr)).To(And(HavePrefix("What was copied can't be said"), ContainSubstring(`"far" isn't registered`)))
		})

		It("isn't copied into somebody else's namespace there", func() {
			domain(k8sClient, ours())
			domain(far, "ChoApplication/other/"+name)
			register(entry("production", name))
			settle()
			approve()
			settle()
			Expect(why("Failed")).To(And(ContainSubstring("NamespaceRefused: In the cluster far"), ContainSubstring("it belongs to \"ChoApplication/other/")))
			Expect(landed()).To(BeEmpty())
		})

		It("needs the application there first, which makes the namespace", func() {
			domain(k8sClient, ours())
			register(entry("production", name))
			settle()
			approve()
			settle()
			Expect(why("Failed")).To(And(ContainSubstring("NamespaceRefused: In the cluster far"),
				ContainSubstring("create the ChoApplication default/"+name+" in the cluster far first")))
			Expect(landed()).To(BeEmpty())

			By("asking again, once the chorister over there made it")
			there := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}, Spec: app.Spec}
			Expect(far.Create(ctx, there)).To(Succeed())
			overThere := &ChoApplicationReconciler{Client: far, Scheme: far.Scheme(), AuditLogger: &switchLogger{}}
			for range 3 {
				_, err := overThere.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(there)})
				Expect(err).NotTo(HaveOccurred())
			}
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name + "-again", Namespace: "default"}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
			approve()
			settle()
			Expect(landed()).To(ConsistOf("far"))

			By("starting nothing over there, because only the application here has the promotion on record")
			web := &choristerv1alpha1.ChoCompute{}
			at := client.ObjectKey{Namespace: name + "-api", Name: "web"}
			held := func() string {
				GinkgoHelper()
				_, err := (&ChoComputeReconciler{Client: far, Scheme: far.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: at})
				Expect(err).NotTo(HaveOccurred())
				Expect(far.Get(ctx, at, web)).To(Succeed())
				Expect(apierrors.IsNotFound(far.Get(ctx, at, &appsv1.Deployment{}))).To(BeTrue())
				ready := meta.FindStatusCondition(web.Status.Conditions, "Ready")
				Expect(ready).NotTo(BeNil())
				return ready.Reason + ": " + ready.Message
			}
			Expect(held()).To(HavePrefix("NotPromoted: This isn't what a promotion put into production"))

			By("nor if the application over there is gone, and only the one here is left")
			Expect(far.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
			Expect(patchFinalizer(ctx, far, there, applicationFinalizerName, controllerutil.RemoveFinalizer)).To(Succeed())
			Expect(far.Delete(ctx, there)).To(Succeed())
			Expect(held()).To(HavePrefix("NotPromoted: Its application default/" + name + " isn't in this cluster"))
		})

		DescribeTable("waits while chorister can't get there", func(breakIt func(), want string) {
			domain(k8sClient, ours())
			domain(far, ours())
			register(entry("production", name))
			settle()
			approve()
			breakIt()
			settle()
			Expect(why(conditionClusterConnected)).To(And(HavePrefix("False ClusterNotConnected"), ContainSubstring(want)))
			Expect(landed()).To(BeEmpty())
			Expect(pr.Status.Phase).To(Equal("Pending"))
			events := log.GetEvents()
			recorded := make([]string, 0, len(events))
			for _, e := range events {
				recorded = append(recorded, e.Action)
			}
			Expect(recorded).To(ContainElement("PromotionApprovalGiven"), "an approval is recorded also while the promotion waits")

			register(entry("production", name))
			settle()
			Expect(landed()).To(ConsistOf("far"))
		},
			Entry("no Secret", func() { register(entry("production", "missing")) }, `reading kubeconfig Secret "missing"`),
			Entry("no answer", func() {
				secret(name+"-dead", "https://127.0.0.1:1")
				register(entry("production", name+"-dead"))
			}, "the cluster far doesn't answer: connect: connection refused"),
			Entry("not registered any more", func() { register() }, "the request is for the cluster far, which isn't registered for production any more"),
			Entry("registered for sandboxes only", func() { register(entry("sandbox", name)) }, "isn't registered for production any more"),
			Entry("not read since the start of the controller", func() {
				clients = multicluster.NewFactory(multicluster.FactoryConfig{Local: k8sClient, Scheme: k8sClient.Scheme()})
				r.ClusterClients = clients
			}, "its kubeconfig hasn't been read yet"),
		)

		It("doesn't use an approval that was given for another cluster", func() {
			domain(k8sClient, ours())
			domain(far, ours())
			settle()
			approve()
			register(entry("production", name))
			settle()
			Expect(why("Failed")).To(ContainSubstring("ClusterChanged: After the request, the cluster far became the cluster of production. The request was for the home cluster, ask again"))
			Expect(landed()).To(BeEmpty())
		})
	})

	Describe("a sandbox", func() {
		var (
			r       *ChoSandboxReconciler
			sandbox *choristerv1alpha1.ChoSandbox
		)
		BeforeEach(func() {
			r = &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log, ClusterClients: clients}
			sandbox = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "alice", Owner: "alice@example.com"}}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		})
		settle := func() {
			GinkgoHelper()
			for range 3 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox))).To(Succeed())
		}
		namespace := func(c client.Client) string {
			GinkgoHelper()
			ns := &corev1.Namespace{}
			err := c.Get(ctx, client.ObjectKey{Name: SandboxNamespace(name, "api", "alice")}, ns)
			switch {
			case apierrors.IsNotFound(err):
				return "none"
			case err != nil:
				Fail(err.Error())
			case ns.DeletionTimestamp != nil:
				return "deleted"
			}
			return "there"
		}
		ready := func() string {
			GinkgoHelper()
			c := meta.FindStatusCondition(sandbox.Status.Conditions, "Ready")
			Expect(c).NotTo(BeNil())
			return c.Reason + ": " + c.Message
		}

		It("isn't made or deleted here instead of there", func() {
			register(entry("sandbox", "missing"))
			settle()
			Expect(ready()).To(ContainSubstring(`ClusterNotConnected: Nothing is done until chorister gets to the right cluster: no connection to the sandbox cluster far: reading kubeconfig Secret "missing"`))
			register(entry("sandbox", name))
			settle()
			Expect([]string{sandbox.Status.Cluster, namespace(k8sClient), namespace(far)}).To(Equal([]string{"far", "none", "there"}))

			By("its cluster not being registered any more")
			register()
			settle()
			Expect(ready()).To(ContainSubstring(`"far" isn't registered`))
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
			settle()
			Expect(sandbox.Finalizers).To(ContainElement(sandboxFinalizerName), "it isn't gone while its namespace is still over there")
			Expect(ready()).To(And(ContainSubstring("may still run in the cluster far"), ContainSubstring("register it again"),
				ContainSubstring("takes chorister's webhooks away for a moment")))
			Expect([]string{namespace(k8sClient), namespace(far)}).To(Equal([]string{"none", "there"}))

			register(entry("sandbox", name))
			settle()
			Expect(namespace(far)).To(Equal("deleted"))
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox))).To(BeTrue())
		})

		It("is found again if it was made only half way", func() {
			register(entry("sandbox", name))
			settle()
			sandbox.Status.Namespace = "" // As after the first error.
			Expect(k8sClient.Status().Update(ctx, sandbox)).To(Succeed())
			register()
			settle()
			Expect(ready()).To(ContainSubstring(`"far" isn't registered`))
			Expect(namespace(k8sClient)).To(Equal("none"))
		})

		It("stays here if a cluster is registered later", func() {
			settle()
			register(entry("sandbox", name))
			settle()
			Expect(ready()).NotTo(ContainSubstring("ClusterNotConnected"))
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
			settle()
			Expect([]string{namespace(k8sClient), namespace(far)}).To(Equal([]string{"deleted", "none"}))
		})

		It("that was never made can be deleted without its cluster", func() {
			register(entry("sandbox", "missing"))
			settle()
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
			settle()
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox))).To(BeTrue())
		})
	})
})
