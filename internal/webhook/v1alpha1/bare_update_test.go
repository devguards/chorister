package v1alpha1

import (
	"context"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admission/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/edits"
)

// bare returns obj as "kubectl replace" sends it from a manifest: without what the API server put into its metadata.
func bare[T client.Object](obj T) T {
	sent := obj.DeepCopyObject().(T)
	sent.SetUID("")
	sent.SetCreationTimestamp(metav1.Time{})
	sent.SetDeletionTimestamp(nil)
	sent.SetGeneration(0)
	sent.SetResourceVersion("")
	return sent
}

// The API server puts these into an update only after it asked the webhooks.
func TestAnUpdateHasTheIdentityOfWhatItChanges(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	const old = `{"metadata":{"name":"a","uid":"u-1","creationTimestamp":"2026-01-01T00:00:00Z","deletionTimestamp":"2026-01-02T00:00:00Z","deletionGracePeriodSeconds":5,"generation":7},"spec":{}}`
	const whole = `{"metadata":{"creationTimestamp":"2026-01-01T00:00:00Z","deletionGracePeriodSeconds":5,"deletionTimestamp":"2026-01-02T00:00:00Z","generation":7,"name":"a","uid":"u-1"},"spec":{"n":9007199254740993}}`
	for name, tt := range map[string]struct {
		operation              admissionv1.Operation
		group, kind, sent, got string
	}{
		"nothing sent":     {admissionv1.Update, "chorister.dev", "ChoApplication", `{"metadata":{"name":"a"},"spec":{"n":9007199254740993}}`, whole},
		"nothing in there": {admissionv1.Update, "chorister.dev", "ChoApplication", `{"metadata":{"name":"a","uid":"","creationTimestamp":null,"generation":0},"spec":{"n":9007199254740993}}`, whole},
		"of another one":   {admissionv1.Update, "chorister.dev", "ChoApplication", `{"metadata":{"name":"a","uid":"u-2"}}`, `{"metadata":{"name":"a","uid":"u-2"}}`},
		"a new one":        {admissionv1.Create, "chorister.dev", "ChoApplication", `{"metadata":{"name":"a"}}`, `{"metadata":{"name":"a"}}`},
		"not ours":         {admissionv1.Update, "batch", "Job", `{"metadata":{"name":"a"}}`, `{"metadata":{"name":"a"}}`},
	} {
		req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: tt.operation, Object: runtime.RawExtension{Raw: []byte(tt.sent)},
			Kind: metav1.GroupVersionKind{Group: tt.group, Version: map[string]string{"batch": "v1", "chorister.dev": "v1alpha1"}[tt.group], Kind: tt.kind}}}
		if tt.operation == admissionv1.Update {
			req.OldObject.Raw = []byte(old)
		}
		var got string
		(&requestChecker{scheme: scheme, next: admission.HandlerFunc(func(_ context.Context, req admission.Request) admission.Response {
			got = string(req.Object.Raw)
			return admission.Allowed("")
		})}).Handle(t.Context(), req)
		if got != tt.got {
			t.Errorf("%s: the webhooks get\n%s, want\n%s", name, got, tt.got)
		}
	}
}

var _ = Describe("An update without metadata.uid", func() {
	as := func(user string) client.Client {
		config := rest.CopyConfig(cfg)
		config.QPS = -1
		config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
		c, err := client.New(config, client.Options{Scheme: clientgoscheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		return c
	}

	It("keeps the name of its author, for every kind", func() {
		const larger = "medium"
		meta := metav1.ObjectMeta{Name: "replaced", Namespace: "default"}
		component := in(meta, homeOf("default", "replaced-app", "d"))
		component.Namespace = "replaced-app-d-sandbox-s"
		ownNamespace("default", component.Namespace)
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: component.Namespace, Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "replaced-app", Domain: "d", Name: "s", Owner: "alice"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed()) })

		app := &choristerv1alpha1.ChoApplication{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "replaced-app"}, app)).To(Succeed())
		app.ObjectMeta = meta
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta, Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "replaced-app", Domain: "d", Identity: "x@y", Role: "viewer"}}
		other := &choristerv1alpha1.ChoSandbox{ObjectMeta: meta, Spec: choristerv1alpha1.ChoSandboxSpec{Application: "replaced-app", Domain: "d", Name: "t", Owner: "alice"}}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: meta}
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: component, Spec: choristerv1alpha1.ChoComputeSpec{Application: "replaced-app", Domain: "d", Image: "x:1"}}
		database := &choristerv1alpha1.ChoDatabase{ObjectMeta: component, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "replaced-app", Domain: "d", Engine: "postgres", Size: "small"}}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: component, Spec: choristerv1alpha1.ChoQueueSpec{Application: "replaced-app", Domain: "d", Type: "nats", Size: "small"}}
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: component, Spec: choristerv1alpha1.ChoCacheSpec{Application: "replaced-app", Domain: "d", Size: "small"}}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: component, Spec: choristerv1alpha1.ChoNetworkSpec{Application: "replaced-app", Domain: "d"}}
		for _, tt := range []struct {
			obj    client.Object
			change func()
		}{
			{app, func() { app.Spec.Owners = []string{"b@x"} }},
			{member, func() { member.Spec.Role = "org-admin" }},
			{other, func() { other.Spec.Owner = "bob" }},
			{cluster, func() { cluster.Spec.GatewayClassName = "x" }},
			{compute, func() { compute.Spec.Image = "x:2" }},
			{database, func() { database.Spec.Size = larger }},
			{queue, func() { queue.Spec.Size = larger }},
			{cache, func() { cache.Spec.Size = larger }},
			{network, func() {
				network.Spec.Egress = &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.stripe.com"}}
			}},
		} {
			obj := tt.obj
			Expect(as("alice").Create(ctx, obj)).To(Succeed(), "%T", obj)
			DeferCleanup(func() {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
				obj.SetFinalizers(nil)
				Expect(k8sClient.Update(ctx, obj)).To(Succeed())
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
			})
			before := obj.GetUID()
			tt.change()

			By("bringing the UID of another object")
			foreign := bare(obj)
			foreign.SetUID("6b1d0a5e-0000-4000-8000-000000000001")
			Expect(apierrors.IsConflict(as("mallory").Update(ctx, foreign))).To(BeTrue(), "%T", obj)

			sent := bare(obj)
			sent.SetResourceVersion(obj.GetResourceVersion()) // The API server wants one for these kinds.
			Expect(as("bob").Update(ctx, sent)).To(Succeed(), "%T", obj)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			Expect(obj.GetUID()).To(Equal(before))

			// A note without a UID counts for some minutes after the creation, so look at it as if that was long ago.
			aged := obj.DeepCopyObject().(client.Object)
			aged.SetCreationTimestamp(metav1.NewTime(time.Now().Add(-time.Hour)))
			Expect(edits.Of(aged)).To(ContainElement(And(HaveField("User", "bob"), HaveField("What", edits.Spec))), "%T", obj)
			if m, ok := obj.(*choristerv1alpha1.ChoDomainMembership); ok {
				approval.SayWritersKnown(m)
				Expect(m.Status.Conditions).To(BeEmpty(), "chorister knows who wrote the membership")
			}
		}
	})

	It("keeps the name of whoever deletes an object that others still change", func() {
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "goes", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "replaced-app", Domain: "d", Identity: "x@y", Role: "viewer"}}
		Expect(as("alice").Create(ctx, member)).To(Succeed())
		Expect(as("bob").Delete(ctx, member)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
		member.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1, Edits: edits.Last(edits.Of(member))}
		Expect(k8sClient.Status().Update(ctx, member)).To(Succeed())
		sent := bare(member)
		sent.SetResourceVersion(member.GetResourceVersion())
		sent.Labels = map[string]string{"a": "b"}
		Expect(as("alice").Update(ctx, sent)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
		Expect(edits.Of(member)).To(ContainElement(And(HaveField("User", "bob"), HaveField("What", edits.Deletion))))
		member.Finalizers = nil
		Expect(k8sClient.Update(ctx, member)).To(Succeed())
	})

	// The API server takes generateName from the update, and the notes from before are sealed with it.
	It("keeps the notes of an object whose name came from generateName", func() {
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{GenerateName: "made-", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "replaced-app", Domain: "d", Identity: "x@y", Role: "viewer"}}
		Expect(as("alice").Create(ctx, member)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
			member.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, member)).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, member))).To(Succeed())
		})
		for _, prefix := range []string{"", "other-"} {
			sent := bare(member)
			sent.SetResourceVersion(member.GetResourceVersion())
			sent.GenerateName = prefix
			sent.Spec.Role = map[string]string{"": "developer", "other-": "viewer"}[prefix]
			Expect(as("bob").Update(ctx, sent)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
			refused, _ := edits.Refused(member)
			Expect(refused).To(BeEmpty())
			Expect(edits.Of(member)).To(And(ContainElement(HaveField("User", "alice")), ContainElement(HaveField("User", "bob"))))
			Expect(member.GenerateName).To(Equal("made-"))
		}
	})

	// Otherwise whoever changed an object could take their own name, and all others, off it.
	It("lets nobody make the notes unreadable by giving the object a generateName", func() {
		addName := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"generateName":"x-"}}`))
		homeOf("default", "named-app", "d")
		app := &choristerv1alpha1.ChoApplication{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "named-app"}, app)).To(Succeed())
		app.Spec.Owners = []string{"new@example.com"}
		Expect(as("alice").Update(ctx, app)).To(Succeed())
		request := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "named-request", Namespace: "default"},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "named-app", Domain: "d", Sandbox: "s", RequestedBy: "alice"}}
		Expect(as("alice").Create(ctx, request)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), request)).To(Succeed())
			request.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, request)).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, request))).To(Succeed())
		})

		Expect(as("mallory").Patch(ctx, app, addName)).To(Succeed())
		Expect(app.GenerateName).To(BeEmpty())
		refused, _ := edits.Refused(app)
		Expect(refused).To(BeEmpty())
		Expect(edits.Of(app)).To(ContainElement(HaveField("User", "alice")))

		Expect(as("mallory").Patch(ctx, request, addName)).To(Succeed())
		Expect(request.GenerateName).To(BeEmpty())
		Expect(approval.CheckRequester(request)).To(Succeed())
	})
})
