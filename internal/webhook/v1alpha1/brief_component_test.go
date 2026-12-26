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
	"path/filepath"
	"reflect"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/controller"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// as returns a client with all rights of somebody with this name.
func as(user string) client.Client {
	GinkgoHelper()
	config := rest.CopyConfig(cfg)
	config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
	c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	return c
}

// kindsOfOthers gives the API server the kinds of others that the controllers write.
func kindsOfOthers() {
	GinkgoHelper()
	_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{Paths: []string{filepath.Join("..", "..", "controller", "testdata", "crds")}, ErrorIfPathMissing: true})
	Expect(err).NotTo(HaveOccurred())
}

// briefComponents returns one of each kind that is a component, in the sandbox dev.
func briefComponents(app, domain, name string) []client.Object {
	meta := metav1.ObjectMeta{Name: name, Namespace: ownership.SandboxNamespace(app, domain, "dev")}
	return []client.Object{
		&choristerv1alpha1.ChoNetwork{ObjectMeta: meta, Spec: choristerv1alpha1.ChoNetworkSpec{Application: app, Domain: domain}},
		&choristerv1alpha1.ChoCompute{ObjectMeta: meta, Spec: choristerv1alpha1.ChoComputeSpec{Application: app, Domain: domain, Image: "x:1"}},
		&choristerv1alpha1.ChoDatabase{ObjectMeta: meta, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app, Domain: domain, Engine: "postgres", Size: "small"}},
		&choristerv1alpha1.ChoQueue{ObjectMeta: meta, Spec: choristerv1alpha1.ChoQueueSpec{Application: app, Domain: domain, Type: "nats", Size: "small"}},
		&choristerv1alpha1.ChoCache{ObjectMeta: meta, Spec: choristerv1alpha1.ChoCacheSpec{Application: app, Domain: domain, Size: "small"}},
		&choristerv1alpha1.ChoStorage{ObjectMeta: meta, Spec: choristerv1alpha1.ChoStorageSpec{Application: app, Domain: domain, Variant: "block", Size: ptr.To(resource.MustParse("1Gi"))}},
	}
}

// kindOfObject returns the kind of an object of chorister, which it doesn't say itself.
func kindOfObject(obj client.Object) string {
	return reflect.TypeOf(obj).Elem().Name()
}

// The webhooks and the controllers together: the controllers look only after a component was made and deleted, as it
// is when both come within a second, or while chorister is updated.
var _ = Describe("A component in a sandbox that is gone before chorister looks", func() {
	It("is in the audit log with its creation and its deletion, each once", func() {
		alice, bob := as("alice"), as("bob")
		kindsOfOthers()
		const app, domain = "brief", "web"
		homeOf("default", app, domain)
		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "brief", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: app, Domain: domain, Name: "dev", Owner: "alice"}}
		Expect(alice.Create(ctx, sb)).To(Succeed())
		log := audit.NewMemoryLogger()
		sandboxes := &controller.ChoSandboxReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		networks := &controller.ChoNetworkReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		look := func(r reconcile.Reconciler, obj client.Object) {
			GinkgoHelper()
			for range 4 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				Expect(err).NotTo(HaveOccurred())
			}
		}
		look(sandboxes, sb)
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, sb)).To(Succeed())
			look(sandboxes, sb)
		})
		Eventually(func() ([]choristerv1alpha1.ChoSandbox, error) {
			return sandboxesOf(ctx, webhookClient, ownership.SandboxNamespace(app, domain, "dev"))
		}).Should(HaveLen(1))

		components := func(name string) []client.Object {
			return briefComponents(app, domain, name)
		}
		events := func() (all []string) {
			for _, e := range log.GetEvents() {
				all = append(all, e.Action+" "+e.Resource+" by "+e.Actor)
			}
			log.Events = nil
			return all
		}
		created := func(kind, name, by string) string {
			if kind == networkKind {
				return "NetworkCreated " + kind + "/" + name + " by " + by
			}
			return "SandboxComponentCreated " + kind + "/" + name + " by " + by
		}
		deleted := func(kind, name, by string) string {
			if kind == networkKind {
				return "NetworkDeleted " + kind + "/" + name + " by " + by
			}
			return "SandboxComponentDeleted " + kind + "/" + name + " by " + by
		}
		kinds := []string{networkKind, "ChoCompute", "ChoDatabase", "ChoQueue", "ChoCache", "ChoStorage"}
		gone := func(obj client.Object) {
			GinkgoHelper()
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj))).To(BeTrue(), "%T", obj)
		}
		events()

		By("deleting it at once")
		want := make([]string, 0, 2*len(kinds))
		for i, obj := range components("quick") {
			Expect(alice.Create(ctx, obj)).To(Succeed(), kinds[i])
			Expect(bob.Delete(ctx, obj)).To(Succeed(), kinds[i])
			want = append(want, created(kinds[i], "quick", "alice"), deleted(kinds[i], "quick", "bob"))
		}
		look(networks, components("quick")[0])
		look(sandboxes, sb)
		Expect(events()).To(ConsistOf(want))
		for _, obj := range components("quick") {
			gone(obj)
		}

		By("a dry run, and a creation that is refused after the webhook that notes it")
		for i, obj := range components("dry") {
			Expect(alice.Create(ctx, obj, client.DryRunAll)).To(Succeed(), kinds[i])
			gone(obj)
		}
		refused := components("Refused_Name") // by the API server itself, which looks at the name after the webhooks
		for i, obj := range refused {
			Expect(alice.Create(ctx, obj)).NotTo(Succeed(), kinds[i])
		}
		look(networks, components("dry")[0])
		look(sandboxes, sb)
		Expect(events()).To(BeEmpty())

		By("deleting it while there are no webhooks and no controller")
		for i, obj := range components("away") {
			Expect(alice.Create(ctx, obj)).To(Succeed(), kinds[i])
		}
		withoutWebhooks(func() {
			for i, obj := range components("away") {
				Expect(bob.Delete(ctx, obj)).To(Succeed(), kinds[i])
			}
		})
		look(networks, components("away")[0])
		look(sandboxes, sb)
		for _, obj := range components("away") {
			gone(obj) // Nothing holds it once chorister is back.
		}
		Expect(events()).To(Equal([]string{created(networkKind, "away", "alice"), deleted(networkKind, "away", "unknown")}),
			"the others came and went with nobody there to note it")
	})
})
