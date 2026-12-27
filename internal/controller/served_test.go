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
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
)

// Each spec takes a field out of a kind, as if the kinds were those of an older version of chorister.
var _ = Describe("The kinds that the API server serves", func() {
	const kinds = "chosandboxes.chorister.dev"
	var (
		direct  client.Client
		guard   *SchemaGuard
		log     *audit.MemoryLogger
		sandbox *choristerv1alpha1.ChoSandbox
	)
	newGate := func() *SchemaGate {
		set, err := kubernetes.NewForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		return NewSchemaGate(direct, set.Discovery().RESTClient())
	}
	// without takes the field at path in status away and waits until the API server drops it.
	without := func(path ...string) {
		GinkgoHelper()
		kind := &unstructured.Unstructured{}
		kind.SetGroupVersionKind(admission.SchemaKind)
		Expect(direct.Get(ctx, client.ObjectKey{Name: kinds}, kind)).To(Succeed())
		version := kind.Object["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
		unstructured.RemoveNestedField(version, append([]string{"schema", "openAPIV3Schema", "properties", "status", "properties"}, path...)...)
		Expect(direct.Update(ctx, kind)).To(Succeed())
		Eventually(func(g Gomega) {
			have, err := newGate().served(ctx)
			g.Expect(err).NotTo(HaveOccurred())
			_, there, _ := unstructured.NestedMap(have["ChoSandbox"], append([]string{"properties", "status", "properties"}, path...)...)
			g.Expect(there).To(BeFalse())
		}, 30*time.Second, 100*time.Millisecond).Should(Succeed())
	}
	// start runs a manager like cmd/main.go, for this sandbox only, and returns what it ended with.
	start := func(gate *SchemaGate, more ...func(ctrl.Manager)) chan error {
		GinkgoHelper()
		_ = gate.Look(ctx)
		only := map[client.Object]cache.ByObject{}
		for _, kind := range []client.Object{&choristerv1alpha1.ChoSandbox{}, &choristerv1alpha1.ChoApplication{}} {
			only[kind] = cache.ByObject{Label: labels.SelectorFromSet(sandbox.Labels)}
		}
		options := ctrl.Options{Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, Cache: cache.Options{ByObject: only},
			NewClient: func(config *rest.Config, options client.Options) (client.Client, error) {
				c, err := client.New(config, options)
				return gate.Client(SavesStatus(c)), err
			}}
		options.Controller.SkipNameValidation = ptr.To(true)
		mgr, err := ctrl.NewManager(cfg, options)
		Expect(err).NotTo(HaveOccurred())
		Expect(gate.AddTo(mgr)).To(Succeed())
		Expect((&ChoSandboxReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: mgr.GetScheme(), AuditLogger: log}).SetupWithManager(gate.Hold(mgr, 0))).To(Succeed())
		for _, add := range more {
			add(mgr)
		}
		running, stop := context.WithCancel(ctx)
		ended := make(chan error, 1)
		go func() {
			defer GinkgoRecover()
			ended <- mgr.Start(running)
			close(ended)
		}()
		DeferCleanup(func() {
			stop()
			Eventually(ended, time.Minute).Should(BeClosed())
		})
		return ended
	}
	actions := func() (all []string) {
		for _, e := range log.GetEvents() {
			all = append(all, e.Action)
		}
		return all
	}
	now := func() choristerv1alpha1.ChoSandboxStatus {
		GinkgoHelper()
		Expect(direct.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		return sandbox.Status
	}

	BeforeEach(func() {
		var err error
		direct, err = client.New(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		log = &audit.MemoryLogger{}
		guard = &SchemaGuard{Client: direct}
		name := fmt.Sprintf("served%d", time.Now().UnixNano())
		only := map[string]string{"test": name}
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Labels: only},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"ada@x"}, Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
		sandbox = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Labels: only},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "x", Owner: "ada@x"}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		DeferCleanup(func() {
			Expect(guard.putBack(ctx)).To(Succeed())
			for _, object := range []client.Object{sandbox, app} {
				Expect(client.IgnoreNotFound(direct.Delete(ctx, object))).To(Succeed())
				Expect(client.IgnoreNotFound(direct.Patch(ctx, object, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`))))).To(Succeed())
			}
		})
	})

	It("accuse nobody during an update, when they drop the seals of a new version", func() {
		without("editorsSeal")
		gate := newGate()
		start(gate)
		Consistently(func() []string { return actions() }, 3*time.Second, 200*time.Millisecond).Should(BeEmpty(), "nothing is judged or done meanwhile")
		Expect(gate.Lacks("ChoSandbox")).To(Equal("ChoSandbox.status.editorsSeal"))
		Expect(now().Audited).To(BeNil(), "nothing is written meanwhile")

		Expect(guard.putBack(ctx)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(now().Audited).NotTo(BeNil())
			g.Expect(now().EditorsSeal).NotTo(BeEmpty())
			g.Expect(now().Audited.Pending).To(BeEmpty())
		}, 30*time.Second, 100*time.Millisecond).Should(Succeed())
		Consistently(actions, time.Second, 200*time.Millisecond).Should(Equal([]string{"SandboxCreated"}))
	})

	It("open nothing and hide nothing while chorister waits for them", func() {
		without("editorsSeal")
		start(newGate())
		By("somebody naming another person as the one who changed the sandbox")
		now()
		sandbox.Status.Editors = map[string]choristerv1alpha1.SandboxEditor{"bob@x": {Since: metav1.NowMicro(), Last: metav1.NowMicro()}}
		Expect(direct.Status().Update(ctx, sandbox)).To(Succeed())
		namespace := func() error {
			return direct.Get(ctx, client.ObjectKey{Name: SandboxNamespace(sandbox.Spec.Application, "api", "x")}, &corev1.Namespace{})
		}
		Consistently(func(g Gomega) {
			g.Expect(errors.IsNotFound(namespace())).To(BeTrue(), "nobody gets anything")
			g.Expect(now().Audited).To(BeNil())
			g.Expect(actions()).To(BeEmpty())
		}, 3*time.Second, 200*time.Millisecond).Should(Succeed())

		Expect(guard.putBack(ctx)).To(Succeed())
		Eventually(namespace, 30*time.Second, 100*time.Millisecond).Should(Succeed())
		Eventually(actions, 30*time.Second, 100*time.Millisecond).Should(ContainElement(actionEditorsRefused), "it is found afterwards")
		Consistently(actions, 2*time.Second, 200*time.Millisecond).Should(ConsistOf("SandboxCreated", actionEditorsRefused), "once")
		Expect(now().Editors).To(HaveKey(choristerv1alpha1.UnknownEditor))
	})

	It("are read again when they are complete, because what the cache has lacks the seals", func() {
		status := now()
		sealEditors(sandbox)
		status.EditorsSeal = sandbox.Status.EditorsSeal
		Expect(direct.Status().Update(ctx, sandbox)).To(Succeed())
		without("editorsSeal")
		gate := newGate()
		var cached client.Client
		var from cache.Cache
		start(gate, func(mgr ctrl.Manager) { cached, from = mgr.GetClient(), mgr.GetCache() })
		seal := func() string { // as a webhook reads it
			read := &choristerv1alpha1.ChoSandbox{}
			_ = cached.Get(ctx, client.ObjectKeyFromObject(sandbox), read)
			return read.Status.EditorsSeal
		}
		Eventually(func() error {
			return cached.Get(ctx, client.ObjectKeyFromObject(sandbox), &choristerv1alpha1.ChoSandbox{})
		}, 10*time.Second, 100*time.Millisecond).Should(Succeed())
		Expect(seal()).To(BeEmpty())
		before, err := from.GetInformer(ctx, &choristerv1alpha1.ChoSandbox{})
		Expect(err).NotTo(HaveOccurred())
		Expect(guard.putBack(ctx)).To(Succeed())
		Eventually(seal, 30*time.Second, 100*time.Millisecond).ShouldNot(BeEmpty())
		Eventually(gate.isOpen, 30*time.Second, 100*time.Millisecond).Should(BeTrue())
		// It is told to stop before the gate opens, and says that it did when its last goroutine is done.
		Eventually(before.IsStopped, 10*time.Second, 10*time.Millisecond).Should(BeTrue(), "an API server that keeps the watch would never send the seals")
	})

	It("let the webhooks write only what isn't dropped", func() {
		without("deletions", "items", "properties", "seal")
		gate := newGate()
		Expect(gate.Look(ctx)).To(Succeed())
		c := gate.Client(direct)
		now()
		before := sandbox.DeepCopy()
		sandbox.Status.LastApplyTime = ptr.To(metav1.Now())
		Expect(c.Status().Patch(ctx, sandbox, client.MergeFrom(before))).To(Succeed())
		before = sandbox.DeepCopy()
		sandbox.Status.Deletions = []choristerv1alpha1.ComponentDeletion{{Component: "ChoCompute/web", UID: "u", User: "ada@x", At: metav1.Now(), Seal: "s"}}
		Expect(c.Status().Patch(ctx, sandbox, client.MergeFrom(before))).To(MatchError(ContainSubstring("would drop ChoSandbox.status.deletions[0].seal")))
		Expect(now().Deletions).To(BeEmpty())
	})

	It("end chorister when a field goes later, before it judges by what is left", func() {
		gate := newGate()
		guard.Gate = gate
		ended := start(gate)
		Eventually(actions, 30*time.Second, 100*time.Millisecond).Should(ContainElement("SandboxCreated"))
		kind := &unstructured.Unstructured{}
		kind.SetGroupVersionKind(admission.SchemaKind)
		Expect(direct.Get(ctx, client.ObjectKey{Name: kinds}, kind)).To(Succeed())
		version := kind.Object["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
		unstructured.RemoveNestedField(version, "schema", "openAPIV3Schema", "properties", "status", "properties", "editorsSeal")
		Expect(direct.Update(ctx, kind)).To(Succeed())
		Expect(guard.putBack(ctx)).To(Succeed())
		Eventually(ended, 10*time.Second).Should(Receive(MatchError(ContainSubstring("it lacks ChoSandbox.status.editorsSeal"))))
	})
})

// kubebuilder writes a new controller into cmd/main.go with mgr, and then it would not wait.
func TestAllControllersWaitForTheKinds(t *testing.T) {
	text, err := os.ReadFile("../../cmd/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "}).SetupWithManager(mgr)") {
		t.Error("a controller in cmd/main.go doesn't wait until the API server serves all fields: give SetupWithManager held")
	}
	if n := strings.Count(string(text), "}).SetupWithManager(held)"); n < 10 {
		t.Errorf("only %d controllers wait", n)
	}
}
