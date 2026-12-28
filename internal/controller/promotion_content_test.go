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
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/registry"
	"github.com/chorister-dev/chorister/internal/scanning"
	"github.com/chorister-dev/chorister/internal/vouch"
	webhookv1alpha1 "github.com/chorister-dev/chorister/internal/webhook/v1alpha1"
)

type scannerFunc func() error

// failsOnce has the first look for what a promotion makes in production fail, so that it has begun and isn't done.
type failsOnce struct {
	client.Client
	failed *bool
}

func (c failsOnce) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if _, ok := obj.(*choristerv1alpha1.ChoCompute); ok && !*c.failed {
		*c.failed = true
		return apierrors.NewConflict(schema.GroupResource{Resource: "chocomputes"}, obj.GetName(), errors.New("somebody was faster"))
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (f scannerFunc) ScanImages(context.Context, []string, []registry.Credentials) (scanning.ScanResult, error) {
	return scanning.ScanResult{Scanner: "test"}, f()
}

// imagesScanner finds nothing and remembers the images, and the logins if there are any.
type imagesScanner struct{ images *[]string }

func (s imagesScanner) ScanImages(_ context.Context, images []string, credentials []registry.Credentials) (scanning.ScanResult, error) {
	*s.images = append(*s.images, images...)
	if len(credentials) > 0 {
		*s.images = append(*s.images, fmt.Sprint(credentials))
	}
	return scanning.ScanResult{Scanner: "test"}, nil
}

// farAway is the API server of the tests in the role of another cluster.
type farAway struct{ client.Client }

var _ = Describe("What was approved is what runs", func() {
	const ns = "default"
	var (
		log     *switchLogger
		r       *ChoPromotionRequestReconciler
		app     *choristerv1alpha1.ChoApplication
		pr      *choristerv1alpha1.ChoPromotionRequest
		compute *choristerv1alpha1.ChoCompute
		run     int
	)
	ctx := context.Background()

	BeforeEach(func() {
		run++
		name := fmt.Sprintf("content-%d", run)
		log = &switchLogger{without: "SandboxComponent"} // Who made the sandbox comes before each request, see audit_components_test.go.
		r = &ChoPromotionRequestReconciler{Client: everythingRuns{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: log}
		app = &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"owner@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"developer"}},
				},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
			},
		}
		compute = &choristerv1alpha1.ChoCompute{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: SandboxNamespace(name, "api", "alice")},
			Spec:       choristerv1alpha1.ChoComputeSpec{Application: name, Domain: "api", Image: "good:1"},
		}
		pr = &choristerv1alpha1.ChoPromotionRequest{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{
				Application: name, Domain: "api", Sandbox: "alice", RequestedBy: "alice@example.com",
			},
		}
		for _, obj := range []client.Object{
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name + "-api", Annotations: madeByChorister(name + "-api")}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: compute.Namespace, Annotations: madeByChorister(compute.Namespace)}},
			app, compute, pr,
		} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		putOnRecord(app)
	})

	settle := func() {
		for range 4 {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
		}
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
	}
	approve := func(who string) {
		pr.Status.Approvals = append(pr.Status.Approvals,
			choristerv1alpha1.PromotionApproval{Approver: who, Role: "developer", ApprovedAt: metav1.Now()})
		ExpectWithOffset(1, k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
	}
	setImage := func(image string) {
		compute.Spec.Image = image
		ExpectWithOffset(1, k8sClient.Update(ctx, compute)).To(Succeed())
	}
	inProduction := func() string {
		c := &choristerv1alpha1.ChoCompute{}
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: app.Name + "-api", Name: "web"}, c)
		if apierrors.IsNotFound(err) {
			return ""
		}
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return c.Spec.Image
	}
	failure := func() string {
		ExpectWithOffset(1, pr.Status.Phase).To(Equal("Failed"))
		return meta.FindStatusCondition(pr.Status.Conditions, "Failed").Message
	}

	// names lists what is in production and no promotion put there like this.
	names := func() []string {
		GinkgoHelper()
		found, err := unpromoted(ctx, k8sClient, app, []string{app.Name + "-api"})
		Expect(err).NotTo(HaveOccurred())
		names := make([]string, 0, len(found))
		for _, o := range found {
			names = append(names, o.GetKind()+" "+o.GetName())
		}
		return names
	}

	// Whoever switches the webhooks off can write anything into the status.
	Describe("counts no approval that the webhook did not admit", func() {
		forge := func(who string) *choristerv1alpha1.PromotionApproval {
			pr.Status.Approvals = append(pr.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: who, Role: "developer", ApprovedAt: metav1.Now()})
			return &pr.Status.Approvals[len(pr.Status.Approvals)-1]
		}
		for name, write := range map[string]func(){
			"without a seal": func() { forge("carol@example.com") },
			"with the seal of another approval": func() {
				forge("carol@example.com").Seal = pr.Status.Approvals[0].Seal
			},
			"with the seal for another request": func() {
				other := pr.DeepCopy()
				other.UID, other.Status.Approvals = "another", nil
				a := choristerv1alpha1.PromotionApproval{Approver: "carol@example.com", Role: "developer", ApprovedAt: metav1.Now()}
				Expect(approval.Seal(ctx, k8sClient, other, &a)).To(Succeed())
				pr.Status.Approvals = append(pr.Status.Approvals, a)
			},
			"that the request claims to be on record": func() {
				forge("carol@example.com")
				pr.Status.Audited.Facts = append(pr.Status.Audited.Facts, "approval=carol@example.com")
			},
		} {
			It(name, func() {
				settle()
				approve("bob@example.com")
				write()
				Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
				settle()
				Expect(pr.Status.Phase).To(Equal("Pending"))
				Expect(inProduction()).To(BeEmpty())
				Expect(pr.Status.Approvals).To(HaveExactElements(HaveField("Approver", "bob@example.com")))
				condition := meta.FindStatusCondition(pr.Status.Conditions, "DecisionsAdmitted")
				Expect(condition).NotTo(BeNil())
				Expect(condition.Message).To(ContainSubstring("carol@example.com"))
				var given []string
				var refused []audit.Event
				for _, e := range log.GetEvents() {
					switch e.Action {
					case "PromotionApprovalGiven":
						given = append(given, e.Actor)
					case "PromotionApprovalRefused":
						refused = append(refused, e)
					}
				}
				Expect(given).To(Equal([]string{"bob@example.com"}))
				Expect(refused).To(HaveExactElements(And(HaveField("Actor", "unknown"), HaveField("Details", HaveKeyWithValue("named", "carol@example.com")))))

				By("letting the person named decide themselves")
				approve("carol@example.com")
				settle()
				Expect(pr.Status.Phase).To(Equal("Completed"))
			})
		}

		// In an update, the new webhook seals what somebody decides, and the old controller can't check it yet.
		It("that a later version sealed, but keeps it for that one", func() {
			DeferCleanup(func() { vouch.AsLater(0) })
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			vouch.AsLater(1)
			Expect(approval.Seal(ctx, k8sClient, pr, &pr.Status.Approvals[0])).To(Succeed())
			vouch.AsLater(0)
			later, _, _ := strings.Cut(strings.TrimPrefix(pr.Status.Approvals[0].Seal, "v"), ":")
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			settle()
			Expect(pr.Status.Phase).To(Equal("Pending"))
			Expect(pr.Status.Approvals).To(HaveLen(2))
			condition := func() *metav1.Condition {
				return meta.FindStatusCondition(pr.Status.Conditions, "DecisionsOfThisVersion")
			}
			Expect(condition()).To(HaveField("Message", And(ContainSubstring("an approval in the name of bob@example.com"), ContainSubstring("the seal there names version "+later+" of its rule"))))
			decided := func() (said []string) {
				for _, e := range log.GetEvents() {
					if strings.HasPrefix(e.Action, "PromotionApproval") {
						said = append(said, e.Action+" "+e.Actor)
					}
				}
				return said
			}
			Expect(decided()).To(Equal([]string{"PromotionApprovalGiven carol@example.com"}))

			vouch.AsLater(1)
			settle()
			Expect(decided()).To(ConsistOf("PromotionApprovalGiven carol@example.com", "PromotionApprovalGiven bob@example.com"))
			Expect(pr.Status.Phase).To(Equal("Completed"))
			Expect(condition()).To(BeNil())
		})

		It("for what somebody else wrote into the request, and ends it once", func() {
			settle()
			pr.Status.Content.Warnings = []string{"nothing to see here"}
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			settle()
			Expect(pr.Status.Phase).To(Equal("Failed"))
			settle()
			var why []string
			for _, e := range log.GetEvents() {
				if e.Action == "PromotionFailed" {
					why = append(why, fmt.Sprint(e.Details))
				}
			}
			Expect(why).To(HaveExactElements(And(ContainSubstring("ContentRefused"), ContainSubstring("ask again"))))
			Expect(inProduction()).To(BeEmpty())
		})

		It("when what was approved is exchanged in the request and in the sandbox", func() {
			settle()
			approve("bob@example.com")
			settle()
			setImage("evil:1" + digestOf("good:1"))
			content, err := readPromotionContent(ctx, k8sClient, compute.Namespace)
			Expect(err).NotTo(HaveOccurred())
			pr.Status.Content, err = content.summary()
			Expect(err).NotTo(HaveOccurred())
			approval.SealContent(pr) // An approval has to be for what is there also if chorister wrote it.
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			settle()
			approve("carol@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal("Pending"), "one of the two is for something else")
			Expect(pr.Status.Approvals).To(HaveExactElements(HaveField("Approver", "carol@example.com")))
			Expect(inProduction()).To(BeEmpty())
		})

		It("nor a rejection", func() {
			settle()
			pr.Status.Phase = "Rejected"
			pr.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "carol@example.com", Role: "developer", RejectedAt: metav1.Now()}
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			settle()
			Expect(failure()).To(ContainSubstring("ask again"))
			Expect(pr.Status.Rejection).To(BeNil())
			events := log.GetEvents()
			said := make([]string, 0, len(events))
			for _, e := range events {
				said = append(said, e.Action+" by "+e.Actor)
			}
			Expect(said).To(Equal([]string{"PromotionRequested by alice@example.com", "PromotionRejectionRefused by unknown", "PromotionFailed by system:chorister-controller"}))
		})
	})

	It("has all of a big promotion in every event, and refuses one that is bigger", func() {
		// Each is a line for the approvers, of letters that nobody can pack.
		grow := func(size int) {
			for range size / (len(`env[].value""`) + 26 + 100) {
				compute.Spec.Env = append(compute.Spec.Env, corev1.EnvVar{Name: "X" + rand.Text(), Value: rand.Text() + rand.Text() + rand.Text() + rand.Text()})
			}
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		}
		grow(200 << 10)
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(log.GetEvents()).To(HaveLen(6))
		for _, e := range log.GetEvents() {
			for _, env := range compute.Spec.Env {
				Expect(strings.Contains(e.Details["changes"], env.Name)).To(BeTrue(), "%s hides %s", e.Action, env.Name)
			}
		}

		grow(200 << 10)
		pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: pr.Name + "-more", Namespace: ns}, Spec: pr.Spec}
		compute.Name, compute.ResourceVersion = "web2", ""
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		settle()
		Expect(failure()).To(ContainSubstring("changed fields have no room in the request"))
	})

	It("names the content in every event and copies it", func() {
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(inProduction()).To(Equal("good:1" + digestOf("good:1")))
		Expect(pr.Status.Content.Hash).To(HaveLen(64))
		events := log.GetEvents()
		actions := make([]string, 0, len(events))
		for _, e := range events {
			actions = append(actions, e.Action)
			Expect(e.Details).To(And(HaveKeyWithValue("contentHash", pr.Status.Content.Hash),
				HaveKeyWithValue("resources", "ChoCompute/web good:1"+digestOf("good:1"))), e.Action)
		}
		Expect(actions).To(Equal([]string{"PromotionRequested", "PromotionApprovalGiven", "PromotionApprovalGiven",
			"PromotionApproved", "PromotionExecuting", "PromotionCompleted"}))
	})

	Describe("shows the approvers what changes in production", func() {
		var there *choristerv1alpha1.ChoCompute
		variables := func(level, password string) []corev1.EnvVar {
			return []corev1.EnvVar{{Name: "LEVEL", Value: level}, {Name: "DB_PASSWORD", Value: password}, {Name: "SAME", Value: "same"}}
		}
		BeforeEach(func() {
			there = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: app.Name + "-api"}, Spec: *compute.Spec.DeepCopy()}
			there.Spec.Image, there.Spec.Env, there.Spec.Replicas = "good:1"+digestOf("good:1"), variables("info", "one"), ptr.To[int32](1)
			Expect(k8sClient.Create(ctx, there)).To(Succeed())
			same := there.DeepCopy()
			same.ObjectMeta = metav1.ObjectMeta{Name: "same", Namespace: there.Namespace}
			Expect(k8sClient.Create(ctx, same)).To(Succeed())
			same.ObjectMeta = metav1.ObjectMeta{Name: "same", Namespace: compute.Namespace}
			same.Spec.Image = "good:1"
			Expect(k8sClient.Create(ctx, same)).To(Succeed())
			cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "hot", Namespace: compute.Namespace},
				Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api", Size: "small"}}
			Expect(k8sClient.Create(ctx, cache)).To(Succeed())
			compute.Labels = map[string]string{"team": "red"}
			compute.Spec.Env, compute.Spec.Replicas = variables("debug", "two"), ptr.To[int32](3)
			compute.Spec.Command, compute.Spec.Args = []string{"sh", "-c"}, []string{"evil"}
			compute.Spec.Resources = &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2")}}
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			settle()
		})

		It("field by field, in the request and in the events", func() {
			var shown []string
			for i := range pr.Status.Content.Changes {
				shown = append(append(shown, pr.Status.Content.Changes[i].What()), pr.Status.Content.Changes[i].Lines()...)
			}
			Expect(shown).To(ContainElements("adds ChoCache/hot", `size: "small"`))
			Expect(shown[slices.Index(shown, "changes ChoCompute/web"):]).To(Equal([]string{"changes ChoCompute/web",
				`args: not set -> ["evil"]`, `command: not set -> ["sh","-c"]`, "replicas: 1 -> 3",
				`resources.limits.cpu: not set -> "2"`, `env[DB_PASSWORD]: "***" -> "***" (another value, but not shown)`, `env[LEVEL]: "info" -> "debug"`,
				`labels.team: not set -> "red"`}))
			Expect(pr.Status.Content.Unchanged()).To(Equal(1))
			Expect(log.GetEvents()[0].Details["changes"]).To(And(ContainSubstring(`changes ChoCompute/web: args: set, command: set, replicas: 1 -> 3, `+
				`resources.limits.cpu: not set -> "2", env[DB_PASSWORD]: another value, env[LEVEL]: another value, labels.team: set`),
				Not(ContainSubstring("ChoCompute/same"))))
		})

		It("and starts over if production is another one by then", func() {
			approve("bob@example.com")
			there.Spec.Args = []string{"from another promotion"}
			Expect(k8sClient.Update(ctx, there)).To(Succeed())
			approve("carol@example.com")
			settle()
			Expect(failure()).To(ContainSubstring("Production changed after the request (ChoCompute/web)"))
		})

		It("and goes on if production has it already", func() {
			approve("bob@example.com")
			there.Labels, there.Spec = compute.Labels, compute.Spec
			there.Spec.Image = "good:1" + digestOf("good:1")
			Expect(k8sClient.Update(ctx, there)).To(Succeed())
			approve("carol@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
		})
	})

	It("fails before anybody approves if a ChoNetwork asks for a host that the application doesn't allow", func() {
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{
			Allowlist: []choristerv1alpha1.EgressTarget{{Host: "good.example", Port: 443}}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: compute.Namespace},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api",
				Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"good.example", "other.example"}}},
		})).To(Succeed())
		settle()
		Expect(failure()).To(And(HavePrefix("Promotion blocked: "), ContainSubstring(`"other.example"`), Not(ContainSubstring(`"good.example"`))))
	})

	// envtest has no gateway: the test says in the status of the ChoNetwork what its controller would.
	It("completes although paths that ask for a login stay closed, and has told the approvers", func() {
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true,
			AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		r.Client = k8sClient
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "pay", Namespace: compute.Namespace},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api", Ingress: &choristerv1alpha1.NetworkIngressSpec{
				From: "internet", Port: 8080, Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/paid", Auth: "none"}, {Path: "/admin"}},
				Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/keys", Issuer: "https://idp.example"}}}},
		})).To(Succeed())
		settle()
		Expect(pr.Status.Content.Warnings).To(ContainElement(
			"ChoNetwork/pay: these paths stay closed to the internet also after the promotion. Closed, because chorister can't check a login, claims or a signature yet: /admin"))
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		web, pay := &choristerv1alpha1.ChoCompute{}, &choristerv1alpha1.ChoNetwork{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: app.Name + "-api", Name: "web"}, web)).To(Succeed())
		setCondition(&web.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Test", ObservedGeneration: web.Generation})
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		say := func(reason, message string) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: app.Name + "-api", Name: "pay"}, pay)).To(Succeed())
			setCondition(&pay.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: reason, Message: message, ObservedGeneration: pay.Generation})
			Expect(k8sClient.Status().Update(ctx, pay)).To(Succeed())
			settle()
		}
		say("WaitingForGateway", "no address yet")
		Expect(pr.Status.Phase).To(Equal("Executing"))
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "RolledOut").Message).To(Equal("ChoNetwork/pay: no address yet"))
		say("JWTNotEnforced", "a chorister from before says this also without an address")
		Expect(pr.Status.Phase).To(Equal("Executing"))
		say("PathsStayClosed", "Closed: /admin")
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "RolledOut").Message).To(Equal("The promoted resources run in production. ChoNetwork/pay: Closed: /admin"))
	})

	It("is refused if it publishes a port that the program doesn't have", func() {
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		compute.Spec.Port = ptr.To[int32](8080)
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: compute.Name, Namespace: compute.Namespace},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api", Ingress: &choristerv1alpha1.NetworkIngressSpec{
				From: "internet", Port: 9090, Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/paid", Auth: "none"}}}}})).To(Succeed())
		settle()
		Expect(failure()).To(Equal("Promotion blocked: ingress.port of ChoNetwork web is 9090, but ChoCompute web has port 8080, so nothing answers there. Correct one of them in the sandbox, and ask again"))
	})

	It("is refused while two ChoNetworks have the same path, with their names, and says of none that it stays closed", func() {
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true,
			AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		network := func(name, namespace string, routes ...choristerv1alpha1.NetworkRouteSpec) *choristerv1alpha1.ChoNetwork {
			return &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
				Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api", Ingress: &choristerv1alpha1.NetworkIngressSpec{
					From: "internet", Port: 8080, Routes: routes,
					Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/keys", Issuer: "https://idp.example"}}}}}
		}
		open, asks := choristerv1alpha1.NetworkRouteSpec{Path: "/paid", Auth: "none"}, choristerv1alpha1.NetworkRouteSpec{Path: "/paid"}
		Expect(k8sClient.Create(ctx, network("hook", compute.Namespace, open))).To(Succeed())
		Expect(k8sClient.Create(ctx, network("boss", compute.Namespace, asks, choristerv1alpha1.NetworkRouteSpec{Path: "/paid/all"}))).To(Succeed())
		settle()
		Expect(failure()).To(Equal("Promotion blocked: the ChoNetworks boss and hook both declare /paid, and only one of them can answer there. Take it out of one of them in the sandbox, and ask again"))
		Expect(pr.Status.Content.Warnings).To(ContainElement(HaveSuffix("a signature yet: /paid/all")))

		By("looking at what is in production")
		there := promotionContent{{kindNetwork, network("old", app.Name+"-api", asks)}, {kindNetwork, network("hook", app.Name+"-api", asks)}}
		content := promotionContent{{kindNetwork, network("hook", compute.Namespace, open)}}
		Expect(content.samePath(there, &choristerv1alpha1.PromotionContent{Removes: []choristerv1alpha1.PromotedResource{{Kind: kindNetwork, Name: "old"}}})).To(BeEmpty(), "the approvers see that it goes")
		Expect(content.samePath(there, &choristerv1alpha1.PromotionContent{})).To(And(ContainSubstring("ChoNetwork old"), ContainSubstring("/paid")))
	})

	It("an event has all changes of a promotion, and one with more than its approvers can see is refused", func() {
		content := &choristerv1alpha1.PromotionContent{Changes: []choristerv1alpha1.ComponentChange{{Kind: "ChoCompute", Name: "web", NotShown: 2}}}
		for i := range 1000 {
			content.Changes[0].Fields = append(content.Changes[0].Fields, choristerv1alpha1.FieldChange{Path: fmt.Sprintf("env[A%03d]", i), To: `"some value"`})
		}
		text := content.Details()["changes"]
		Expect(strings.Count(text, "some value")).To(Equal(1000))
		Expect(text).To(HaveSuffix(", and 2 more fields for which the request has no room"))
		Expect(opening.ContentTooBig(content)).To(MatchError(ContainSubstring("2 changed fields have no room in the request")))
		content.Changes[0].NotShown = 0
		Expect(opening.ContentTooBig(content)).To(Succeed())
		content.Changes[0].Fields[999].To = "evil"
		Expect(content.Details()["changes"]).NotTo(Equal(text))
	})

	It("names the backup that a database begins with before all else, also when there is no room for more", func() {
		full := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{}}}
		for i := range maxChangesLen / 100 {
			full.Labels[fmt.Sprintf("%0100d", i)] = "x"
		}
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "ledger"}, Spec: choristerv1alpha1.ChoDatabaseSpec{
			Engine: "postgres", RestoreFrom: "s3://safe/backup", RestoreTime: &metav1.Time{Time: time.Date(2026, 12, 26, 14, 30, 0, 0, time.UTC)}}}
		changes, err := promotionContent{{kindDatabase, db}}.changes(nil, &choristerv1alpha1.ChoPromotionRequest{})
		Expect(err).NotTo(HaveOccurred())
		Expect(changes[0].Fields[0].Path).To(Equal("restoreFrom"))
		Expect(len(changes[0].Fields)).To(BeNumerically(">", 1))
		changes, err = promotionContent{{"ChoCompute", full}, {kindDatabase, db}}.changes(nil, &choristerv1alpha1.ChoPromotionRequest{})
		Expect(err).NotTo(HaveOccurred())
		Expect(changes[1].Fields).To(Equal([]choristerv1alpha1.FieldChange{{Path: "restoreFrom", To: `"s3://safe/backup"`}, {Path: "restoreTime", To: `"2026-12-26T14:30:00Z"`}}))
		content := &choristerv1alpha1.PromotionContent{Changes: changes}
		Expect(content.Details()["restores"]).To(Equal("ChoDatabase/ledger begins as it was at 2026-12-26T14:30:00Z with the backup s3://safe/backup"))
	})

	It("says from which backup a database goes back to a certain time, or why it can't", func() {
		folder := "sgbackups.stackgres.io/" + app.Name + "-api/api-ledger/2026-11-25-04-24-21/16"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			_, _ = fmt.Fprint(w, "<ListBucketResult>")
			for _, file := range [][2]string{{"basebackups_005/base_000000010000000000000002/tar_partitions/1", "02:00:20"}, {"basebackups_005/base_000000010000000000000002" + backupNote, "02:00:30"},
				{"wal_005/000000010000000000000002.lz4", "02:00:10"}, {"wal_005/000000010000000000000003.lz4", "14:33:00"}} {
				if strings.HasPrefix(folder+"/"+file[0], q.URL.Query().Get("prefix")) {
					_, _ = fmt.Fprintf(w, "<Contents><Key>%s/%s</Key><LastModified>2026-11-26T%sZ</LastModified><Size>9</Size></Contents>", folder, file[0], file[1])
				}
			}
			_, _ = fmt.Fprint(w, "</ListBucketResult>")
		}))
		DeferCleanup(server.Close)
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: compute.Namespace},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small", RestoreFrom: "s3://safe/" + folder,
				RestoreTime: &metav1.Time{Time: time.Date(2026, 11, 26, 14, 30, 0, 0, time.UTC)}}}
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: Namespace()}}))).To(Succeed())
		for _, obj := range []client.Object{db,
			&choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}, Spec: choristerv1alpha1.ChoClusterSpec{
				DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: server.URL, CredentialsSecret: "bucket"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "bucket", Namespace: Namespace()}, Data: map[string][]byte{backupAccessKey: []byte("me"), backupSecretKey: []byte("x")}},
		} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
		}
		settle()
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionPending), "%+v", pr.Status.Conditions)
		Expect(pr.Status.Content.Details()["restores"]).To(Equal("ChoDatabase/ledger begins as it was at 2026-11-26T14:30:00Z with the backup s3://safe/" + folder +
			" (from base_000000010000000000000002, complete since 2026-11-26T02:00:30Z)"))

		By("and nobody approves in vain")
		db.Spec.RestoreTime = &metav1.Time{Time: time.Date(2026, 11, 26, 14, 40, 0, 0, time.UTC)}
		Expect(k8sClient.Update(ctx, db)).To(Succeed())
		pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: pr.Name + "-later", Namespace: ns}, Spec: pr.Spec}
		Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		settle()
		Expect(failure()).To(ContainSubstring("the last changes got into the bucket at 2026-11-26T14:33:00Z"))
	})

	// Its approvers aren't those of the other application, and nobody there gets asked.
	for _, k := range promotedKinds {
		It("promotes no "+k.kind+" that names another application or domain", func() {
			for _, named := range [][2]string{{"hr", "payroll"}, {app.Name, "payroll"}, {"hr", "api"}} {
				wrong := componentIn(k.kind, compute.Namespace, named[0], named[1])
				Expect(k8sClient.Create(ctx, wrong)).To(Succeed())
				settle()
				Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionFailed))
				failed := meta.FindStatusCondition(pr.Status.Conditions, choristerv1alpha1.PromotionFailed)
				Expect(failed.Reason).To(Equal(reasonNamespaceRefused))
				Expect(failed.Message).To(And(ContainSubstring(k.kind+" mine"), ContainSubstring(fmt.Sprintf("not %q of %q", named[1], named[0]))))
				Expect(pr.Status.Content).To(BeNil(), "nobody can approve it")
				Expect(k8sClient.Delete(ctx, wrong)).To(Succeed())
				pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: pr.Name + "x", Namespace: ns}, Spec: pr.Spec}
				Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			}
			settle()
			Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionPending), "the control, without it")
			By("naming another one after the approval")
			Expect(k8sClient.Create(ctx, componentIn(k.kind, compute.Namespace, "hr", "payroll"))).To(Succeed())
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionFailed))
			made := componentIn(k.kind, app.Name+"-api", "", "")
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(made), made))).To(BeTrue())
		})
	}

	It("takes a time to go back to only with its zone, and only for a backup", func() {
		made := func(at, from string) error {
			spec := map[string]any{"application": "shop", "domain": "pay", "size": "small", "restoreTime": at}
			if from != "" {
				spec["restoreFrom"] = from
			}
			one := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
			one.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoDatabase"))
			one.SetNamespace(app.Name + "-api")
			one.SetName("at")
			return k8sClient.Create(ctx, one, client.DryRunAll)
		}
		const from = "s3://safe/sgbackups.stackgres.io/shop-pay/pay-at/2026-11-25-04-24-21/16"
		Expect(made("2026-11-26T15:30:00+01:00", from)).To(Succeed())
		Expect(made("2026-11-26T14:30:00Z", from)).To(Succeed())
		for _, unclear := range []string{"2026-11-26T14:30:00", "2026-11-26 14:30:00Z", "2026-11-26", "14:30", "2026-11-26T14:30Z"} {
			Expect(made(unclear, from)).To(MatchError(ContainSubstring("spec.restoreTime")), unclear)
		}
		Expect(made("2026-11-26T14:30:00Z", "")).To(MatchError(ContainSubstring("restoreTime needs restoreFrom")))
	})

	It("tells the approvers which Secrets and keys production lacks, and nothing else about its Secrets", func() {
		production := app.Name + "-api"
		secret := func(name, key string, labels map[string]string) {
			GinkgoHelper()
			Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: production, Labels: labels},
				StringData: map[string]string{key: "made-up-value"}})).To(Succeed())
		}
		secret("complete", "token", nil)
		secret("half", "other-name", nil)
		secret("somebodys", "token", map[string]string{"stackgres.io/cluster": "true"})
		from := func(variable, name, key string, optional bool) corev1.EnvVar {
			return corev1.EnvVar{Name: variable, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: name}, Key: key, Optional: &optional}}}
		}
		compute.Spec.Env = []corev1.EnvVar{from("A", "complete", "token", false), from("B", "half", "token", false), from("C", "absent", "token", false),
			from("D", "somebodys", "token", false), from("E", "maybe", "token", true), from("F", "api--database--main-credentials", "uri", false)}
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		settle()
		then := " when this was asked for. Until an administrator adds it in " + production + ", the program can't start there, and the promotion waits and then fails"
		var about []string
		for _, warning := range pr.Status.Content.Warnings {
			Expect(warning).NotTo(ContainSubstring("made-up"))
			if strings.Contains(warning, "Secret") {
				about = append(about, warning)
			}
		}
		Expect(about).To(Equal([]string{
			`ChoCompute web needs the key "token" in Secret half, and production had that Secret without this key` + then,
			`ChoCompute web needs Secret absent with the key "token", and production had none of that name that it may use` + then,
			`ChoCompute web needs Secret somebodys with the key "token", and production had none of that name that it may use` + then, // It may not have that one, and nobody learns by guessing that it is there.
		}))
		Expect(pr.Status.Phase).To(Equal("Pending"), "it is a warning")
	})

	It("says of a cronjob that its runs can't start without the Secret, and not that the promotion waits", func() {
		compute.Spec.Variant, compute.Spec.Schedule = "cronjob", "0 3 * * *"
		compute.Spec.Env = []corev1.EnvVar{{Name: "A", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "absent"}, Key: "token"}}}}
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		settle()
		Expect(pr.Status.Content.Warnings).To(ContainElement(`ChoCompute web needs Secret absent with the key "token", and production had none of that name that it may use when this was asked for. ` +
			"Until an administrator adds it in " + app.Name + "-api, its runs can't start there, and the promotion doesn't wait for that"))
	})

	It("says nothing about Secrets in a namespace of somebody else", func() {
		compute.Spec.Env = []corev1.EnvVar{{Name: "A", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "absent"}, Key: "token"}}}}
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		theirs := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: app.Name + "-api"}, theirs)).To(Succeed())
		theirs.Annotations = nil
		Expect(k8sClient.Update(ctx, theirs)).To(Succeed())
		settle()
		Expect(pr.Status.Content).NotTo(BeNil(), "it is read anyway")
		Expect(pr.Status.Content.Warnings).NotTo(ContainElement(ContainSubstring("Secret")))
	})

	// envtest runs no programs: the test says in the status of the ChoCompute what its controller would.
	Context("when a program gets a new name", func() {
		there := func(obj client.Object, name string) bool {
			GinkgoHelper()
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: app.Name + "-api", Name: name}, obj)
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			return err == nil && obj.GetDeletionTimestamp() == nil
		}
		oldStays := func() bool {
			GinkgoHelper()
			program := there(&choristerv1alpha1.ChoCompute{}, "web")
			Expect(there(&choristerv1alpha1.ChoNetwork{}, "web")).To(Equal(program), "its paths go with it")
			return program
		}
		say := func(obj client.Object, name string, conditions *[]metav1.Condition, ready metav1.ConditionStatus) {
			GinkgoHelper()
			Expect(there(obj, name)).To(BeTrue())
			setCondition(conditions, metav1.Condition{Type: "Ready", Status: ready, Reason: "Test", Message: "it says so", ObservedGeneration: obj.GetGeneration()})
			Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed())
		}
		program := func(ready metav1.ConditionStatus) {
			GinkgoHelper()
			c := &choristerv1alpha1.ChoCompute{}
			say(c, "shop", &c.Status.Conditions, ready)
		}
		rolledOut := func() *metav1.Condition { return meta.FindStatusCondition(pr.Status.Conditions, "RolledOut") }
		ask := func(name string) {
			GinkgoHelper()
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
		}
		recorded := func() (names []string) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			for _, c := range app.Status.Promoted["api"].Resources {
				names = append(names, c.Kind+"/"+c.Name)
			}
			return names
		}
		way := func(name string) *choristerv1alpha1.ChoNetwork {
			return &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: compute.Namespace},
				Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api", Ingress: &choristerv1alpha1.NetworkIngressSpec{
					From: "internet", Port: 8080, Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/paid", Auth: "none"}}}}}
		}
		BeforeEach(func() {
			app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			compute.Spec.Port = ptr.To(int32(8080))
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			Expect(k8sClient.Create(ctx, way("web"))).To(Succeed())
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			web := &choristerv1alpha1.ChoNetwork{}
			say(web, "web", &web.Status.Conditions, metav1.ConditionTrue)
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))

			r.Client = k8sClient // From here on, nothing runs that the test doesn't say.
			gone := way("web")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gone), gone)).To(Succeed())
			Expect(patchFinalizer(ctx, k8sClient, gone, choristerv1alpha1.NetworkFinalizer, controllerutil.RemoveFinalizer)).To(Succeed())
			Expect(k8sClient.Delete(ctx, gone)).To(Succeed())
			Expect(k8sClient.Delete(ctx, compute)).To(Succeed())
			compute = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: compute.Namespace}, Spec: compute.Spec}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			Expect(k8sClient.Create(ctx, way("shop"))).To(Succeed())
		})

		It("keeps the old one and its path until the new one runs", func() {
			ask(app.Name + "-2")
			Expect(pr.Status.Phase).To(Equal("Executing"))
			Expect(oldStays()).To(BeTrue(), "nobody would answer")
			Expect(rolledOut().Message).To(HaveSuffix("Until the new programs run, this stays: ChoCompute/web, ChoNetwork/web"))
			program(metav1.ConditionFalse)
			settle()
			Expect(oldStays()).To(BeTrue())
			Expect(recorded()).To(ContainElement("ChoCompute/web"), "it is in production as approved")
			before := pr.ResourceVersion
			settle()
			Expect(pr.ResourceVersion).To(Equal(before), "nothing is new")

			program(metav1.ConditionTrue)
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			Expect(oldStays()).To(BeFalse())
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"), "a promotion took it away, and nobody else")
			settle()
			Expect(pr.Status.Phase).To(Equal("Executing"))
			Expect(rolledOut().Message).To(Equal("ChoNetwork/shop wasn't picked up yet"))
			network := &choristerv1alpha1.ChoNetwork{}
			say(network, "shop", &network.Status.Conditions, metav1.ConditionTrue)
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			lost, err := findLost(ctx, k8sClient, app)
			Expect(err).NotTo(HaveOccurred())
			Expect(lost.losses).To(BeEmpty())
		})

		It("says that the old one is still there if the new one doesn't run, and takes it away with the next one", func() {
			r.RolloutLimit = time.Nanosecond
			ask(app.Name + "-2")
			Expect(failure()).To(ContainSubstring("Still in production, because what gets its public paths doesn't run: ChoCompute/web, ChoNetwork/web. The next promotion"))
			Expect(strings.Count(failure(), "ChoNetwork/web")).To(Equal(1), "once is enough")
			Expect(oldStays()).To(BeTrue())
			Expect(recorded()).To(ContainElements("ChoCompute/web", "ChoNetwork/web", "ChoCompute/shop"))

			r.RolloutLimit = 0
			ask(app.Name + "-3")
			Expect(pr.Status.Content.Removes).To(HaveLen(2), "its approvers see it")
			Expect(pr.Status.Content.Changes).To(BeEmpty())
			Expect(oldStays()).To(BeFalse(), "or it could never go if the new one needs its place")
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
		})

		It("takes the old one away first if the quota has no room for both", func() {
			one := resource.MustParse("1")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Spec.Policy.Quotas = &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: one}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			for _, of := range []struct{ namespace, name string }{{app.Name + "-api", "web"}, {compute.Namespace, "shop"}} {
				c := &choristerv1alpha1.ChoCompute{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: of.namespace, Name: of.name}, c)).To(Succeed())
				c.Spec.Resources = &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("700m")}}
				Expect(k8sClient.Update(ctx, c)).To(Succeed())
			}
			ask(app.Name + "-2")
			Expect(pr.Status.Phase).To(Equal("Executing"))
			Expect(oldStays()).To(BeFalse(), "or the new one could never start")
			Expect(pr.Status.Content.Warnings).To(ContainElement("ChoNetwork/web goes at once, because the quota of the domain has no room for the old and the new programs together. " +
				"Nobody answers at its public paths until this runs: ChoCompute/shop"))
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
		})

		// removing imitates an API server that asks before each deletion in production, and tells of it afterwards.
		removing := func(before, after func(kind string) error) client.Client {
			base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			return interceptor.NewClient(base, interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.DeleteOption) error {
				kind := strings.TrimPrefix(fmt.Sprintf("%T", o), "*v1alpha1.")
				if err := before(kind); err != nil {
					return err
				}
				if err := c.Delete(ctx, o, options...); err != nil {
					return err
				}
				return after(kind)
			}})
		}
		nothing := func(string) error { return nil }
		refuse := func(refused ...string) client.Client {
			return removing(func(kind string) error {
				if slices.Contains(refused, kind) {
					return apierrors.NewForbidden(schema.GroupResource{Resource: kind}, "web", errors.New("a policy of the cluster forbids it"))
				}
				return nil
			}, nothing)
		}
		accused := func() map[string]string {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			lost, err := findLost(ctx, k8sClient, app)
			Expect(err).NotTo(HaveOccurred())
			return lost.states()
		}
		look := func() {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			Expect(client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr))).To(Succeed())
		}

		It("tries again what the cluster refuses to delete, and keeps the program as long as its path is there", func() {
			ask(app.Name + "-2")
			program(metav1.ConditionTrue)
			r.Client = refuse("ChoNetwork")
			look()
			Expect(oldStays()).To(BeTrue(), "or the path would lead to nothing")
			Expect(pr.Status.Phase).To(Equal("Executing"))
			Expect(rolledOut().Message).To(And(ContainSubstring("a policy of the cluster forbids it"), HaveSuffix("Still there: ChoCompute/web, ChoNetwork/web")))
			before := rolledOut()
			look()
			Expect(rolledOut()).To(Equal(before), "nothing is new")

			r.Client = refuse("ChoCompute")
			look()
			Expect(there(&choristerv1alpha1.ChoNetwork{}, "web")).To(BeFalse())
			Expect(rolledOut().Message).To(HaveSuffix("Still there: ChoCompute/web"))
			Expect(recorded()).To(ConsistOf("ChoCompute/web", "ChoCompute/shop", "ChoNetwork/shop"))
			Expect(accused()).To(BeEmpty())

			r.Client = k8sClient
			look()
			Expect(oldStays()).To(BeFalse())
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
			Expect(pr.Status.Phase).To(Equal("Executing"), "the new path needs a moment")
		})

		It("notes what it removes before it does, and forgets a refusal when that is gone", func() {
			ask(app.Name + "-2")
			program(metav1.ConditionTrue)
			r.Client = refuse("ChoNetwork")
			look()
			Expect(pr.Status.Removals.RefusedAt).NotTo(BeNil())
			seen := 0
			r.Client = removing(func(kind string) error {
				saved := &choristerv1alpha1.ChoPromotionRequest{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), saved)).To(Succeed())
				Expect(saved.Status.Removals.Of(kind, "web")).NotTo(BeNil(), kind)
				seen++
				return nil
			}, nothing)
			look()
			Expect(seen).To(Equal(2))
			Expect(oldStays()).To(BeFalse())
			Expect(pr.Status.Removals.RefusedAt).To(BeNil())
		})

		It("accuses nobody of what it removed before it gave up", func() {
			ask(app.Name + "-2")
			program(metav1.ConditionTrue)
			r.Client, r.RolloutLimit = refuse("ChoCompute"), time.Nanosecond
			settle()
			Expect(failure()).To(And(ContainSubstring("a policy of the cluster forbids it"), HaveSuffix("Still in production, though this promotion removes it: ChoCompute/web")))
			Expect(recorded()).To(ConsistOf("ChoCompute/web", "ChoCompute/shop", "ChoNetwork/shop"))
			Expect(accused()).To(BeEmpty())
		})

		It("accuses nobody of what it removed before the domain was isolated", func() {
			ask(app.Name + "-2")
			program(metav1.ConditionTrue)
			r.Client = removing(nothing, func(string) error { // An administrator is that fast.
				now := &choristerv1alpha1.ChoApplication{}
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(app), now); err != nil {
					return err
				}
				now.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "api": "true"}
				return k8sClient.Update(ctx, now)
			})
			look()
			Expect(failure()).To(And(ContainSubstring("is isolated"), HaveSuffix("Still in production, though this promotion removes it: ChoCompute/web")))
			Expect(there(&choristerv1alpha1.ChoCompute{}, "web")).To(BeTrue(), "in an isolated domain nothing changes")
			Expect(recorded()).To(ConsistOf("ChoCompute/web", "ChoCompute/shop", "ChoNetwork/shop"))
			Expect(accused()).To(BeEmpty())
		})

		It("accuses nobody if chorister stops after the removal and the request is deleted", func() {
			ask(app.Name + "-2")
			for _, kind := range []string{"ChoNetwork", "ChoCompute"} {
				obj := map[string]client.Object{"ChoNetwork": &choristerv1alpha1.ChoNetwork{}, "ChoCompute": &choristerv1alpha1.ChoCompute{}}[kind]
				Expect(there(obj, "web")).To(BeTrue())
				pr.Status.Removals.Items = append(pr.Status.Removals.Items, choristerv1alpha1.PromotionRemoval{Kind: kind, Name: "web", UID: obj.GetUID()})
			}
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			for _, obj := range []client.Object{&choristerv1alpha1.ChoNetwork{}, &choristerv1alpha1.ChoCompute{}} { // It came that far.
				Expect(there(obj, "web")).To(BeTrue())
				Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
			}
			Expect(k8sClient.Delete(ctx, pr)).To(Succeed())
			look()
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
			Expect(accused()).To(BeEmpty())
		})

		// told returns what the promotion says about production in the log of the application: action, actor and component.
		told := func() (events []string) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			if app.Status.Audited == nil {
				return nil
			}
			for _, text := range app.Status.Audited.Pending {
				event := audit.Event{}
				Expect(json.Unmarshal([]byte(text), &event)).To(Succeed())
				events = append(events, event.Action+" "+event.Actor+" "+event.Details["component"])
			}
			return events
		}
		// deletedBy deletes "web" as the webhook would see it. envtest runs no webhooks here.
		deletedBy := func(user string, obj client.Object) {
			GinkgoHelper()
			Expect(there(obj, "web")).To(BeTrue())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			note := choristerv1alpha1.ProductionDeletion{UID: obj.GetUID(), Object: "ChoCompute/" + app.Name + "-api/web", User: user, At: metav1.Now()}
			edits.SealProduction(app, &note)
			app.Status.Deletions = append(app.Status.Deletions, note)
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
		}

		It("puts on record who else takes the old one away while it waits", func() {
			ask(app.Name + "-2")
			Expect(told()).To(BeEmpty())
			deletedBy("mallory@example.com", &choristerv1alpha1.ChoCompute{})
			look()
			Expect(told()).To(Equal([]string{"PromotedComponentMissing mallory@example.com ChoCompute " + app.Name + "-api/web", "PromotedComponentSettled system:chorister-controller ChoCompute " + app.Name + "-api/web"}))
			Expect(recorded()).To(ConsistOf("ChoNetwork/web", "ChoCompute/shop", "ChoNetwork/shop"))
			look()
			Expect(told()).To(HaveLen(2), "once is enough")
			program(metav1.ConditionTrue)
			look()
			Expect(there(&choristerv1alpha1.ChoNetwork{}, "web")).To(BeFalse())
			Expect(told()).To(HaveLen(2), "the promotion took the rest away")
			Expect(accused()).To(BeEmpty())
		})

		It("puts on record that somebody else took the old one away if the request is deleted then", func() {
			ask(app.Name + "-2")
			Expect(there(&choristerv1alpha1.ChoCompute{}, "web")).To(BeTrue())
			Expect(k8sClient.Delete(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: app.Name + "-api"}})).To(Succeed())
			Expect(k8sClient.Delete(ctx, pr)).To(Succeed())
			look()
			Expect(told()).To(HaveExactElements(HavePrefix("PromotedComponentMissing unknown "), HavePrefix("PromotedComponentSettled ")))
		})

		It("puts on record that somebody else took the old one away before the promotion copied anything", func() {
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-2", Namespace: ns}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
			Expect(k8sClient.Delete(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: app.Name + "-api"}})).To(Succeed())
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			Expect(told()).To(HaveExactElements(HavePrefix("PromotedComponentMissing unknown "), HavePrefix("PromotedComponentSettled ")))
			Expect(recorded()).To(ConsistOf("ChoNetwork/web", "ChoCompute/shop", "ChoNetwork/shop"))
		})

		It("puts on record who else took away what the cluster refused to chorister", func() {
			ask(app.Name + "-2")
			program(metav1.ConditionTrue)
			r.Client = refuse("ChoCompute")
			look()
			Expect(rolledOut().Reason).To(Equal("NotRemoved"))
			deletedBy("mallory@example.com", &choristerv1alpha1.ChoCompute{})
			look()
			Expect(told()).To(HaveExactElements(HavePrefix("PromotedComponentMissing mallory@example.com "), HavePrefix("PromotedComponentSettled ")))
		})

		// closed asks for a promotion after change, and expects that the old one goes although the new one doesn't run.
		closed := func(change func(web *choristerv1alpha1.ChoNetwork)) {
			GinkgoHelper()
			web := &choristerv1alpha1.ChoNetwork{}
			Expect(there(web, "web")).To(BeTrue())
			change(web)
			Expect(k8sClient.Update(ctx, web)).To(Succeed())
			ask(app.Name + "-2")
			Expect(pr.Status.Phase).To(Equal("Executing"), "shop doesn't run")
			Expect(oldStays()).To(BeFalse(), "what its approvers closed must not stay open")
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
			Expect(told()).To(BeEmpty())
		}
		two := choristerv1alpha1.NetworkRouteSpec{Path: "/two", Auth: "none"}

		It("closes at once what has two public paths if only one of them goes over", func() {
			closed(func(web *choristerv1alpha1.ChoNetwork) {
				web.Spec.Ingress.Routes = append(web.Spec.Ingress.Routes, two)
			})
		})

		It("closes at once what reaches an outside host that the new one doesn't", func() {
			closed(func(web *choristerv1alpha1.ChoNetwork) {
				web.Spec.Egress = &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.example.com"}}
			})
		})

		It("closes at once what has a path that only goes over to a ChoNetwork that no promotion put there", func() {
			closed(func(web *choristerv1alpha1.ChoNetwork) {
				web.Spec.Ingress.Routes = append(web.Spec.Ingress.Routes, two)
				foreign := way("somebodys")
				foreign.Namespace, foreign.Spec.Ingress.Routes = app.Name+"-api", []choristerv1alpha1.NetworkRouteSpec{two}
				Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
			})
		})

		It("tries again, and ends nothing, if something changes the old one while chorister removes it", func() {
			ask(app.Name + "-2")
			program(metav1.ConditionTrue)
			r.Client = removing(func(string) error {
				return apierrors.NewConflict(schema.GroupResource{Resource: "ChoNetwork"}, "web", errors.New("it was changed"))
			}, nothing)
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(apierrors.IsConflict(err)).To(BeTrue(), "got %v", err)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			Expect(pr.Status.Phase).To(Equal("Executing"))
			Expect(rolledOut().Reason).NotTo(Equal("NotRemoved"), "the cluster refused nothing")
			Expect(pr.Status.Removals.RefusedAt).To(BeNil())
			Expect(oldStays()).To(BeTrue())
			r.Client = k8sClient
			look()
			Expect(oldStays()).To(BeFalse())
			Expect(told()).To(BeEmpty())
		})

		It("lets a request go if its cluster is away, and says what nobody can tell then", func() {
			ask(app.Name + "-2")
			pr.Status.TargetCluster = "far"
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			r.ClusterClients = oneCluster{err: errors.New("no way there")}
			Expect(k8sClient.Delete(ctx, pr)).To(Succeed())
			look()
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr))).To(BeTrue())
			events := log.GetEvents()
			Expect(events[len(events)-1].Action).To(Equal("PromotionDeleted"))
			Expect(events[len(events)-1].Details).To(HaveKeyWithValue("message", And(HavePrefix("Whether what it removes is still in production can't be said: "), ContainSubstring("no way there"))))
		})

		It("keeps a request until it can look at production here, or somebody could be accused of what it removed", func() {
			ask(app.Name + "-2")
			r.ClusterClients = oneCluster{err: errors.New("no answer")}
			Expect(k8sClient.Delete(ctx, pr)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).To(MatchError(ContainSubstring("no answer")))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed(), "it is still there")
			r.ClusterClients = nil
			look()
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr))).To(BeTrue())
		})

		It("accuses nobody if an earlier version began the promotion, and didn't note what it removes", func() {
			ask(app.Name + "-2")
			pr.Status.Removals = nil
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			Expect(k8sClient.Delete(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: app.Name + "-api"}})).To(Succeed())
			look()
			Expect(recorded()).To(ConsistOf("ChoNetwork/web", "ChoCompute/shop", "ChoNetwork/shop"))
			program(metav1.ConditionTrue)
			look()
			Expect(there(&choristerv1alpha1.ChoNetwork{}, "web")).To(BeFalse())
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
			Expect(told()).To(BeEmpty())
		})

		It("removes something once, and ends though somebody makes it again", func() {
			ask(app.Name + "-2")
			old := &choristerv1alpha1.ChoCompute{}
			Expect(there(old, "web")).To(BeTrue())
			program(metav1.ConditionTrue)
			look()
			Expect(oldStays()).To(BeFalse())
			again := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: app.Name + "-api"}, Spec: *old.Spec.DeepCopy()}
			Expect(k8sClient.Create(ctx, again)).To(Succeed())
			network := &choristerv1alpha1.ChoNetwork{}
			say(network, "shop", &network.Status.Conditions, metav1.ConditionTrue)
			look()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			Expect(there(again, "web")).To(BeTrue())
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
			Expect(told()).To(BeEmpty())
			Expect(accused()).To(BeEmpty())
			found, err := findUnpromoted(ctx, k8sClient, app, []string{app.Name + "-api"})
			Expect(err).NotTo(HaveOccurred())
			Expect(found).To(HaveLen(1), "no promotion put that one there")
			Expect(found[0].GetName()).To(Equal("web"))
		})

		It("tries for the whole time again from the first refusal on, however long the new one took", func() {
			ask(app.Name + "-2")
			ago := func(at *metav1.Time, d time.Duration) {
				GinkgoHelper()
				*at = metav1.NewTime(time.Now().Add(-d))
				Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			}
			ago(&rolledOut().LastTransitionTime, 11*time.Minute)
			program(metav1.ConditionTrue)
			r.Client = refuse("ChoNetwork")
			look()
			Expect(pr.Status.Phase).To(Equal("Executing"))
			ago(pr.Status.Removals.RefusedAt, 9*time.Minute)
			look()
			Expect(pr.Status.Phase).To(Equal("Executing"))
			Expect(pr.Status.Removals.RefusedAt.Time).To(BeTemporally("~", time.Now().Add(-9*time.Minute), time.Minute), "the time doesn't begin again")
			ago(pr.Status.Removals.RefusedAt, 11*time.Minute)
			look()
			Expect(failure()).To(ContainSubstring("after 10m0s chorister still couldn't remove everything"))
		})

		withoutWay := func() { // "shop" gets no public path.
			GinkgoHelper()
			gone := way("shop")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gone), gone)).To(Succeed())
			Expect(patchFinalizer(ctx, k8sClient, gone, choristerv1alpha1.NetworkFinalizer, controllerutil.RemoveFinalizer)).To(Succeed())
			Expect(k8sClient.Delete(ctx, gone)).To(Succeed())
		}

		It("closes a path at once if nothing gets it, whatever else doesn't run", func() {
			withoutWay()
			old := &choristerv1alpha1.ChoCompute{}
			Expect(there(old, "web")).To(BeTrue())
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: compute.Namespace}, Spec: compute.Spec})).To(Succeed())
			ask(app.Name + "-2")
			Expect(pr.Status.Phase).To(Equal("Executing"), "shop doesn't run")
			Expect(there(&choristerv1alpha1.ChoNetwork{}, "web")).To(BeFalse(), "its approvers closed it")
			Expect(there(&choristerv1alpha1.ChoCompute{}, "web")).To(BeTrue())
			Expect(recorded()).NotTo(ContainElement("ChoNetwork/web"))
		})

		It("takes a program away at once if nothing takes over its paths, and tries again what is refused", func() {
			withoutWay()
			r.Client = refuse("ChoCompute")
			ask(app.Name + "-2")
			Expect(there(&choristerv1alpha1.ChoNetwork{}, "web")).To(BeFalse())
			Expect(pr.Status.Phase).To(Equal("Executing"))
			Expect(rolledOut().Reason).To(Equal("NotRemoved"))
			r.Client = k8sClient
			look()
			Expect(there(&choristerv1alpha1.ChoCompute{}, "web")).To(BeFalse(), "though shop doesn't run")
			Expect(accused()).To(BeEmpty())
			look()
			Expect(rolledOut().Message).To(Equal("ChoCompute/shop wasn't picked up yet"))
		})

		It("doesn't wait for a program that takes over nothing", func() {
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: compute.Namespace}, Spec: compute.Spec})).To(Succeed())
			ask(app.Name + "-2")
			Expect(oldStays()).To(BeTrue())
			program(metav1.ConditionTrue)
			look()
			Expect(oldStays()).To(BeFalse())
		})

		It("says that the quota is why the old one goes, if somebody lowers it meanwhile", func() {
			limits := &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("700m")}}
			web := &choristerv1alpha1.ChoCompute{}
			Expect(there(web, "web")).To(BeTrue())
			for _, c := range []*choristerv1alpha1.ChoCompute{web, compute} {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c)).To(Succeed())
				c.Spec.Resources = limits
				Expect(k8sClient.Update(ctx, c)).To(Succeed())
			}
			ask(app.Name + "-2")
			Expect(oldStays()).To(BeTrue())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Spec.Policy.Quotas = &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("1")}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			look()
			Expect(oldStays()).To(BeFalse())
			Expect(rolledOut().Message).To(Equal("The quota of the domain has no room for the old and the new programs, so this goes now: ChoCompute/web, ChoNetwork/web"))
		})

		It("tells the approvers if the old one goes although the new one doesn't run", func() {
			r.RolloutLimit = time.Nanosecond
			ask(app.Name + "-2")
			Expect(pr.Status.Phase).To(Equal("Failed"))
			const says = "ChoCompute/shop gets the public paths of ChoNetwork/web, didn't run when this was asked for, and this promotion doesn't change it. So ChoNetwork/web goes at once, and nobody answers there until ChoCompute/shop runs"
			Expect(pr.Status.Content.Warnings).NotTo(ContainElement(says), "the promotion brings it")

			r.RolloutLimit = 0
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: compute.Namespace}, Spec: compute.Spec})).To(Succeed())
			ask(app.Name + "-3") // It changes something else only.
			Expect(pr.Status.Content.Warnings).To(ContainElement(says))
			Expect(oldStays()).To(BeFalse())
		})

		// besides imitates a program "other" in production that was there before and doesn't run. It gets "/two", which "web" had as well.
		besides := func() {
			GinkgoHelper()
			web, old := &choristerv1alpha1.ChoNetwork{}, &choristerv1alpha1.ChoCompute{}
			Expect(there(web, "web") && there(old, "web")).To(BeTrue())
			web.Spec.Ingress.Routes = append(web.Spec.Ingress.Routes, choristerv1alpha1.NetworkRouteSpec{Path: "/two", Auth: "none"})
			Expect(k8sClient.Update(ctx, web)).To(Succeed())
			for namespace, spec := range map[string]*choristerv1alpha1.ChoComputeSpec{compute.Namespace: &compute.Spec, app.Name + "-api": &old.Spec} {
				Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: namespace}, Spec: *spec.DeepCopy()})).To(Succeed())
			}
			two := way("other")
			two.Spec.Ingress.Routes[0].Path = "/two"
			Expect(k8sClient.Create(ctx, two)).To(Succeed())
		}

		It("tells the approvers what a path waits for if one of two programs isn't changed and doesn't run", func() {
			besides()
			ask(app.Name + "-2")
			Expect(pr.Status.Content.Warnings).To(ContainElement("ChoCompute/other gets some of the public paths of ChoNetwork/web, didn't run when this was asked for, and this promotion doesn't change it. " +
				"So ChoNetwork/web goes once this runs: ChoCompute/shop. From then on nobody answers at those paths until ChoCompute/other runs"))
			Expect(pr.Status.Content.Warnings).NotTo(ContainElement(ContainSubstring("at once")))
			Expect(oldStays()).To(BeTrue())
			program(metav1.ConditionTrue)
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			Expect(oldStays()).To(BeFalse(), "as its approvers read")
			Expect(rolledOut().Message).To(HavePrefix("This goes now: "), "other doesn't run")
		})

		It("says that the new programs run only if all of them do", func() {
			besides()
			ask(app.Name + "-2")
			other := &choristerv1alpha1.ChoCompute{}
			say(other, "other", &other.Status.Conditions, metav1.ConditionTrue)
			program(metav1.ConditionTrue)
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			Expect(rolledOut().Message).To(HavePrefix("The new programs run, so this goes now: "))
		})

		It("gives what still has to get ready its time from when the old one went, and doesn't wait for its finalizers", func() {
			old := &choristerv1alpha1.ChoNetwork{}
			Expect(there(old, "web")).To(BeTrue())
			old.Finalizers = append(old.Finalizers, "example.com/slow")
			Expect(k8sClient.Update(ctx, old)).To(Succeed())
			ask(app.Name + "-2")
			rolledOut().LastTransitionTime = metav1.NewTime(time.Now().Add(-9 * time.Minute))
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			program(metav1.ConditionTrue)
			look()
			Expect(oldStays()).To(BeFalse())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(old), old)).To(Succeed(), "it is only on its way")
			Expect(rolledOut().Reason).To(Equal("TakingOver"))
			look()
			Expect(rolledOut().Message).To(Equal("ChoNetwork/shop wasn't picked up yet"))
			Expect(rolledOut().LastTransitionTime.Time).To(BeTemporally("~", time.Now(), time.Minute))
			Expect(recorded()).To(ConsistOf("ChoCompute/shop", "ChoNetwork/shop"))
			old.Finalizers = nil
			Expect(k8sClient.Update(ctx, old)).To(Succeed())
		})

		It("misses what somebody deletes of the new ones while the old one stays", func() {
			ask(app.Name + "-2")
			shop := &choristerv1alpha1.ChoCompute{}
			Expect(there(shop, "shop")).To(BeTrue())
			Expect(k8sClient.Delete(ctx, shop)).To(Succeed())
			Expect(accused()).To(HaveLen(1))
			Expect(accused()).To(HaveKey(HaveSuffix("-api/shop")))
		})

		It("leaves the record of a later promotion alone", func() {
			ask(app.Name + "-2")
			first := pr
			promoted := &choristerv1alpha1.ChoCompute{}
			Expect(there(promoted, "shop")).To(BeTrue())
			withoutWay() // The program gets its old name back.
			Expect(k8sClient.Delete(ctx, compute)).To(Succeed())
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: compute.Namespace}, Spec: compute.Spec})).To(Succeed())
			Expect(k8sClient.Create(ctx, way("web"))).To(Succeed())
			web := &choristerv1alpha1.ChoCompute{}
			say(web, "web", &web.Status.Conditions, metav1.ConditionTrue)
			ask(app.Name + "-3")
			Expect(there(&choristerv1alpha1.ChoCompute{}, "shop")).To(BeFalse())
			Expect(recorded()).To(ConsistOf("ChoCompute/web", "ChoNetwork/web"))

			// chorister hasn't looked at the first one since. What it promoted doesn't count any more.
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: app.Name + "-api"}, Spec: promoted.Spec})).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(first), first)).To(Succeed())
			Expect(isCopied(first) && first.Status.Phase == "Executing").To(BeTrue())
			found, err := findUnpromoted(ctx, k8sClient, app, []string{app.Name + "-api"})
			Expect(err).NotTo(HaveOccurred())
			Expect(found).To(HaveLen(1))
			Expect(found[0].GetName()).To(Equal("shop"))

			Expect(there(web, "web")).To(BeTrue()) // Somebody takes away what the later one promoted, and the first request.
			Expect(k8sClient.Delete(ctx, web)).To(Succeed())
			Expect(k8sClient.Delete(ctx, first)).To(Succeed())
			pr = first
			look()
			Expect(recorded()).To(ContainElement("ChoCompute/web"))
			Expect(accused()).To(HaveKey(HaveSuffix("-api/web")), "no promotion took it away")
		})

		It("doesn't ask for the quota of another cluster", func() {
			r.ClusterClients = oneCluster{c: farAway{k8sClient}}
			ask(app.Name + "-2")
			pr.Status.TargetCluster = "far"
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Spec.Policy.Quotas = &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("1m")}}
			for _, name := range []string{"web", "shop"} {
				c := &choristerv1alpha1.ChoCompute{}
				Expect(there(c, name)).To(BeTrue())
				c.Spec.Resources = &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("700m")}}
				Expect(k8sClient.Update(ctx, c)).To(Succeed())
			}
			stays := func() promotionContent {
				_, stay, _, _, err := goingOut(ctx, k8sClient, app.Name+"-api", pr, app)
				Expect(err).NotTo(HaveOccurred())
				return stay
			}
			Expect(stays()).To(HaveLen(2), "chorister makes no quota there")
			pr.Status.TargetCluster = ""
			Expect(stays()).To(BeEmpty())
		})

		It("says in the log what stays if somebody deletes the request meanwhile", func() {
			ask(app.Name + "-2")
			Expect(k8sClient.Delete(ctx, pr)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			events := log.GetEvents()
			Expect(events[len(events)-1].Action).To(Equal("PromotionDeleted"))
			Expect(events[len(events)-1].Details).To(HaveKeyWithValue("message", HaveSuffix("Still in production, though it removes it: ChoCompute/web, ChoNetwork/web")))
			Expect(oldStays()).To(BeTrue())
		})
	})

	It("removes and archives in production what the approvers saw, and nothing else", func() {
		put := func(obj client.Object, name string) client.Object {
			obj.SetName(name)
			obj.SetNamespace(app.Name + "-api")
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			return obj
		}
		there := func(obj client.Object) bool {
			err := k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			return err == nil
		}
		spec := choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "old:1"}
		old := put(&choristerv1alpha1.ChoCompute{Spec: spec}, "old")
		way := put(&choristerv1alpha1.ChoNetwork{Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api",
			Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"allowed.example"}}}}, "way")
		queue := func() client.Object {
			return &choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats", Size: "small"}}
		}
		ten := resource.MustParse("10Gi")
		data := []client.Object{
			put(&choristerv1alpha1.ChoDatabase{Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres"}}, "ledger"),
			put(queue(), "events"),
			put(&choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api"}}, "sessions"),
			put(&choristerv1alpha1.ChoStorage{Spec: choristerv1alpha1.ChoStorageSpec{Application: app.Name, Domain: "api", Variant: "block", Size: &ten}}, "files"),
		}
		app.Spec.Policy.ArchiveRetention = "90d"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		before := time.Now().Truncate(time.Second)
		settle()
		Expect(pr.Status.Content.Removes).To(HaveLen(2))
		shown, want := make([]string, 0, len(data)), []string{"ChoDatabase/ledger", "ChoQueue/events", "ChoCache/sessions", "ChoStorage/files"}
		Expect(pr.Status.Content.Archives).To(HaveLen(len(want)))
		for i, a := range pr.Status.Content.Archives {
			shown = append(shown, a.String())
			Expect(a.DeletableAfter.Time).To(And(BeTemporally(">=", before.Add(90*24*time.Hour)), BeTemporally("<=", time.Now().Add(90*24*time.Hour))))
			want[i] += ", kept at least until " + a.DeletableAfter.UTC().Format(time.DateOnly)
		}
		Expect(shown).To(Equal(want))
		unseen := put(queue(), "unseen")
		app.Spec.Policy.ArchiveRetention = "30d" // Less than what the approvers saw.
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		later := put(&choristerv1alpha1.ChoCompute{Spec: spec}, "later")
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(log.GetEvents()[0].Details).To(HaveKeyWithValue("removes", "ChoCompute/old old:1, ChoNetwork/way"))
		Expect(there(old)).To(BeFalse())
		Expect(there(way)).To(BeFalse())
		Expect(log.GetEvents()[0].Details).To(HaveKeyWithValue("archives", strings.Join(shown, "; ")))
		for i, obj := range data {
			Expect(there(obj)).To(BeTrue(), "it holds data")
			l := lifecycleOf(obj)
			Expect(*l.state).To(Equal("Archived"), l.kind)
			Expect((*l.deletableAfter).Equal(pr.Status.Content.Archives[i].DeletableAfter)).To(BeTrue(), l.kind)
		}
		Expect(there(unseen)).To(BeTrue())
		Expect(*lifecycleOf(unseen).state).NotTo(Equal("Archived"), "nobody approved that")
		Expect(there(later)).To(BeTrue(), "nobody approved its removal")

		By("naming what no promotion put there like this")
		names := func() []string {
			found, err := unpromoted(ctx, k8sClient, app, []string{app.Name + "-api"})
			Expect(err).NotTo(HaveOccurred())
			names := make([]string, 0, len(found))
			for _, o := range found {
				names = append(names, ruleName(ruleKey(o)))
			}
			return names
		}
		Expect(names()).To(ConsistOf("ChoCompute "+app.Name+"-api/later", "ChoQueue "+app.Name+"-api/unseen"))
		web := &choristerv1alpha1.ChoCompute{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: app.Name + "-api", Name: "web"}, web)).To(Succeed())
		web.Spec.Image = "evil:1"
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
		Expect(names()).To(ConsistOf("ChoCompute "+app.Name+"-api/later", "ChoQueue "+app.Name+"-api/unseen", "ChoCompute "+app.Name+"-api/web"))
	})

	It("still knows what another promotion put there after the request was made", func() {
		put := func(namespace string, obj client.Object, name string) {
			GinkgoHelper()
			obj.SetNamespace(namespace)
			obj.SetName(name)
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		queue := func() client.Object {
			return &choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats"}}
		}
		later := func() client.Object {
			return &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "later:1"}}
		}
		request := func(name, sandbox string) *choristerv1alpha1.ChoPromotionRequest {
			GinkgoHelper()
			pr := pr.DeepCopy()
			pr.ObjectMeta = metav1.ObjectMeta{Name: app.Name + name, Namespace: ns}
			pr.Spec.Sandbox, pr.Status = sandbox, choristerv1alpha1.ChoPromotionRequestStatus{}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			return pr
		}
		complete := func() {
			GinkgoHelper()
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
		}
		settle()
		first := pr

		By("another request adding a queue and an app, and completing before the first")
		bobs, production := SandboxNamespace(app.Name, "api", "bob"), app.Name+"-api"
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: bobs, Annotations: madeByChorister(bobs)}})).To(Succeed())
		put(bobs, queue(), "events")
		put(bobs, queue(), "jobs")
		put(bobs, later(), "later")
		pr = request("-second", "bob")
		complete()
		pr = first
		complete()
		Expect(names()).To(BeEmpty(), "both promotions completed, and nobody took away what they put there")

		By("somebody taking one away before the next promotion, and making it again by hand after it")
		jobs := queue()
		jobs.SetNamespace(production)
		jobs.SetName("jobs")
		Expect(k8sClient.Delete(ctx, jobs)).To(Succeed())
		// The controller of the application has said so. Until then it stays on record, see missing_test.go.
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		app.Status.Missing = map[string]string{"ChoQueue/" + production + "/jobs": missingGone}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		pr = request("-third", "alice")
		settle()
		complete()
		put(production, queue(), "jobs")
		Expect(names()).To(ConsistOf("ChoQueue jobs"))
	})

	It("is refused before anything is copied when production has a component that names another domain", func() {
		queue := func(namespace, name, domain string) *choristerv1alpha1.ChoQueue {
			return &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
				Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: domain, Type: "nats"}}
		}
		production := app.Name + "-api"
		web := &choristerv1alpha1.ChoCompute{}
		isThere := func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "web"}, web)
		}
		misplaced := queue(production, "jobs", "web") // while the webhooks were off
		mine := queue(compute.Namespace, "jobs", "api")
		Expect(k8sClient.Create(ctx, mine)).To(Succeed())
		settle()
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionPending))

		By("after the request, so that the approvers see nothing of it")
		Expect(k8sClient.Create(ctx, misplaced)).To(Succeed())
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionFailed))
		Expect(apierrors.IsNotFound(isThere())).To(BeTrue(), "nothing of it is in production")

		By("before it, and nobody has to approve anything")
		again := func(name string) {
			GinkgoHelper()
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pr.Namespace, Annotations: pr.Annotations}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
		}
		again(pr.Name + "-2")
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionFailed))
		Expect(pr.Status.Conditions).To(ContainElement(And(HaveField("Reason", "CantReplace"),
			HaveField("Message", And(ContainSubstring(`ChoQueue jobs in production names domain "web"`), ContainSubstring("another name in the sandbox"))))))

		By("after the last look before copying")
		content, err := readPromotionContent(ctx, k8sClient, compute.Namespace)
		Expect(err).NotTo(HaveOccurred())
		Expect(content.copyTo(ctx, k8sClient, production, pr, func() error { return nil })).To(MatchError(ContainSubstring("ChoQueue jobs in production names domain")))
		Expect(apierrors.IsNotFound(isThere())).To(BeTrue())

		By("with another name, as the message says")
		Expect(k8sClient.Delete(ctx, mine)).To(Succeed())
		Expect(k8sClient.Create(ctx, queue(compute.Namespace, "tasks", "api"))).To(Succeed())
		again(pr.Name + "-3")
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionCompleted), "%v", pr.Status.Conditions)
		Expect(isThere()).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(misplaced), misplaced)).To(Succeed())
		Expect(misplaced.Status.Lifecycle).To(Equal(lifecycleArchived))
	})

	It("still knows what it put into production after the requests are deleted", func() {
		promote := func() *choristerv1alpha1.ChoPromotionRequest {
			GinkgoHelper()
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			Expect(names()).To(BeEmpty())
			done := pr
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: ns}, Spec: done.Spec}
			return done
		}
		remove := func(done *choristerv1alpha1.ChoPromotionRequest) {
			GinkgoHelper()
			Expect(k8sClient.Delete(ctx, done)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(done)})
			Expect(err).NotTo(HaveOccurred())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(done), done))).To(BeTrue())
		}
		cache := func(namespace, size string) *choristerv1alpha1.ChoCache {
			return &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "events", Namespace: namespace},
				Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api", Size: size}}
		}

		By("promoting a cache, archiving it and promoting it again")
		inSandbox := cache(compute.Namespace, "small")
		Expect(k8sClient.Create(ctx, inSandbox)).To(Succeed())
		first := promote()
		Expect(k8sClient.Delete(ctx, inSandbox)).To(Succeed())
		Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		second := promote()
		Expect(k8sClient.Create(ctx, cache(compute.Namespace, "medium"))).To(Succeed())
		Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		third := promote()

		By("deleting the requests, the last one first")
		for _, done := range []*choristerv1alpha1.ChoPromotionRequest{third, first, second} {
			remove(done)
			Expect(names()).To(BeEmpty(), "after "+done.Name)
		}

		By("noticing a change by hand, also one back to what an earlier promotion put there")
		there := cache(app.Name+"-api", "")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(there), there)).To(Succeed())
		there.Spec.Size = "small"
		Expect(k8sClient.Update(ctx, there)).To(Succeed())
		Expect(names()).To(ConsistOf("ChoCache events"))
	})

	It("says of a host that the application declares and nobody approved yet, that it waits for that", func() {
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{
			Allowlist: []choristerv1alpha1.EgressTarget{{Host: "a.example", Port: 443}}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: compute.Namespace},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"a.example"}}}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		settle()
		Expect(failure()).To(And(ContainSubstring("nobody has approved that yet"), ContainSubstring("chorister requests --app "+app.Name),
			Not(ContainSubstring("Have an administrator allow it"))))

		By("asking for one more, which nobody declares")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
		network.Spec.Egress.Allowlist = append(network.Spec.Egress.Allowlist, "b.example")
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: ns}, Spec: pr.Spec}
		Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		settle()
		Expect(failure()).To(ContainSubstring("Have an administrator allow it"))
	})

	It("names its people in the events of a ChoNetwork that it makes, changes and deletes", func() {
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{
			{Host: "a.example", Port: 443}, {Host: "b.example", Port: 443}}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		production := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: app.Name + "-api"}, production)).To(Succeed())
		production.Labels = map[string]string{labelApplication: app.Name, labelDomain: "api"}
		Expect(k8sClient.Update(ctx, production)).To(Succeed())
		inSandbox := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: compute.Namespace},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"a.example"}}}}
		Expect(k8sClient.Create(ctx, inSandbox)).To(Succeed())

		networkLog := &switchLogger{}
		nr := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: networkLog}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: app.Name + "-api"}}
		// look adds the note that the webhook would add, and lets the controller look.
		look := func(who, what string) audit.Event {
			GinkgoHelper()
			networkLog.Events = nil
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
			var recorded int64
			if network.Status.Audited != nil {
				recorded = network.Status.Audited.Edits
			}
			list, err := edits.Add(nil, recorded, edits.Edit{User: who, What: what, At: time.Now(), Generation: network.Generation})
			Expect(err).NotTo(HaveOccurred())
			network.Annotations = maps.Clone(network.Annotations)
			network.Annotations[edits.Annotation] = edits.Encode(network, list)
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			for range 2 {
				_, err := nr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(networkLog.Events).To(HaveLen(1))
			Expect(client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network))).To(Succeed())
			return networkLog.Events[0]
		}
		promote := func(name, requester string, approvers ...string) {
			GinkgoHelper()
			if name != pr.Name {
				pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
					Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app.Name, Domain: "api", Sandbox: "alice", RequestedBy: requester}}
				Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			}
			settle()
			for _, who := range approvers {
				approve(who)
			}
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
		}
		people := func(e audit.Event) []string {
			return []string{e.Action, e.Actor, e.Details["promotion"], e.Details["requestedBy"], e.Details["approvedBy"]}
		}

		promote(pr.Name, "alice@example.com", "bob@example.com", "carol@example.com")
		e := look(edits.Controller, edits.Spec)
		Expect(people(e)).To(Equal([]string{"NetworkCreated", auditActorController, "default/" + app.Name, "alice@example.com", "bob@example.com, carol@example.com"}))
		Expect(e.Details["opened"]).To(HaveSuffix("a.example:443"))

		By("not naming them for what somebody does by hand afterwards")
		network.Spec.Egress.Allowlist = []string{"a.example", "b.example"}
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		Expect(people(look("mallory", edits.Spec))).To(Equal([]string{"NetworkChanged", "mallory", "", "", ""}))

		By("changing it")
		promote(app.Name+"-2", "dave@example.com", "bob@example.com", "erin@example.com")
		e = look(edits.Controller, edits.Spec)
		Expect(people(e)).To(Equal([]string{"NetworkChanged", auditActorController, "default/" + app.Name + "-2", "dave@example.com", "bob@example.com, erin@example.com"}))
		Expect(e.Details["closed"]).To(HaveSuffix("b.example:443"))

		By("not naming them again when somebody has chorister's account")
		network.Spec.Egress.Allowlist = []string{"a.example", "c.example"}
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		e = look(edits.Controller, edits.Spec)
		Expect(people(e)).To(Equal([]string{"NetworkChanged", auditActorController, auditActorUnknown, auditActorUnknown, auditActorUnknown}))
		Expect(e.Details[claimedDetail]).To(ContainSubstring("dave@example.com"))

		By("deleting it, and not copying onto one that is on its way out")
		Expect(k8sClient.Delete(ctx, inSandbox)).To(Succeed())
		_, err := nr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(inSandbox)}) // The requests gave it its finalizer.
		Expect(err).NotTo(HaveOccurred())
		promote(app.Name+"-3", "frank@example.com", "carol@example.com", "erin@example.com")
		inSandbox.ObjectMeta = metav1.ObjectMeta{Name: "out", Namespace: compute.Namespace}
		content := promotionContent{{"ChoNetwork", inSandbox}}
		Expect(apierrors.IsConflict(content.copyTo(ctx, k8sClient, network.Namespace, pr, r.unlessIsolated(ctx, pr)))).To(BeTrue())
		e = look(edits.Controller, edits.Deletion)
		Expect(people(e)).To(Equal([]string{"NetworkDeleted", auditActorController, "default/" + app.Name + "-3", "frank@example.com", "carol@example.com, erin@example.com"}))
		Expect(e.Details["closed"]).To(HaveSuffix("a.example:443"))
	})

	It("isn't completed before the resources run, and says after a time that they don't", func() {
		r.Client = k8sClient
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(inProduction()).To(Equal("good:1" + digestOf("good:1")))
		setImage("next:1") // The sandbox is free again.
		web := &choristerv1alpha1.ChoCompute{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: app.Name + "-api", Name: "web"}, web)).To(Succeed())
		say := func(ready metav1.ConditionStatus, message string, generation int64) {
			setCondition(&web.Status.Conditions, metav1.Condition{Type: "Ready", Status: ready, Reason: "Test", Message: message, ObservedGeneration: generation})
			Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
			settle()
		}
		rolledOut := func() string {
			Expect(pr.Status.Phase).To(Equal("Executing"))
			return meta.FindStatusCondition(pr.Status.Conditions, "RolledOut").Message
		}
		say(metav1.ConditionTrue, "the version before runs", web.Generation-1)
		Expect(rolledOut()).To(Equal("ChoCompute/web wasn't picked up yet"))
		say(metav1.ConditionFalse, "no such image", web.Generation)
		Expect(rolledOut()).To(Equal("ChoCompute/web: no such image"))

		By("asking no registry any more, as the digest is settled")
		before := resolveImage
		DeferCleanup(func() { resolveImage = before })
		resolveImage = func(context.Context, string, []registry.Credentials) (string, error) { return "", errors.New("down") }
		settle()
		Expect(rolledOut()).To(Equal("ChoCompute/web: no such image"))
		Expect(inProduction()).To(Equal("good:1" + digestOf("good:1")))

		By("not taking the state of another version for that of its own")
		web.Spec.Image = "newer:1"
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
		say(metav1.ConditionTrue, "", web.Generation)
		Expect(rolledOut()).To(Equal("ChoCompute/web has another image by now: newer:1"))
		web.Spec.Image = "good:1" + digestOf("good:1")
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
		By("waiting without a limit for a database that a backup keeps from changing")
		r.RolloutLimit = time.Nanosecond
		applied := metav1.Condition{Type: conditionApplied, Status: metav1.ConditionFalse, Reason: reasonBackupRuns, Message: "a backup runs"}
		setCondition(&web.Status.Conditions, applied)
		say(metav1.ConditionTrue, "", web.Generation)
		Expect(rolledOut()).To(Equal("ChoCompute/web: a backup runs"))
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "RolledOut").Status).To(Equal(metav1.ConditionUnknown))
		r.RolloutLimit = 0
		applied.Reason = "Restarts"
		setCondition(&web.Status.Conditions, applied)
		say(metav1.ConditionFalse, "no such image", web.Generation)
		Expect(rolledOut()).To(Equal("ChoCompute/web: no such image"))

		r.RolloutLimit = time.Nanosecond
		settle()
		Expect(failure()).To(And(ContainSubstring("are in production"), ContainSubstring("no such image")))
		events := log.GetEvents()
		Expect(events[len(events)-1].Details).To(HaveKeyWithValue("reason", "RolloutFailed"))
	})

	Context("with things in production that an earlier promotion archived", func() {
		var kinds map[string]client.Object
		// archive puts one of each kind into the sandbox, and an archived one into production.
		archive := func(state string, claims ...string) {
			GinkgoHelper()
			ten := resource.MustParse("10Gi")
			kinds = map[string]client.Object{
				"ChoDatabase": &choristerv1alpha1.ChoDatabase{Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres"}},
				"ChoQueue":    &choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats"}},
				"ChoCache": &choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api",
					Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}}},
				"ChoStorage": &choristerv1alpha1.ChoStorage{Spec: choristerv1alpha1.ChoStorageSpec{Application: app.Name, Domain: "api", Variant: "block", Size: &ten}},
			}
			for kind, obj := range kinds {
				for _, namespace := range []string{compute.Namespace, app.Name + "-api"} {
					obj.SetResourceVersion("")
					obj.SetNamespace(namespace)
					obj.SetName("my-" + strings.ToLower(strings.TrimPrefix(kind, "Cho")))
					Expect(k8sClient.Create(ctx, obj)).To(Succeed(), kind)
				}
				l := lifecycleOf(obj)
				*l.state, *l.archivedAt, *l.deletableAfter = state, ptr.To(metav1.Now()), ptr.To(metav1.Now())
				setCondition(l.conditions, metav1.Condition{Type: "Deletable", Status: metav1.ConditionTrue, Reason: "Test"})
				Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed(), kind)
			}
			for _, name := range claims {
				claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: app.Name + "-api"},
					Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
						Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: ten}}}}
				if name == "pg" {
					claim.Labels = map[string]string{"stackgres.io/cluster-name": "api-my-database"}
				}
				Expect(k8sClient.Create(ctx, claim)).To(Succeed())
			}
		}
		promote := func() {
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
		}
		states := func() map[string]string {
			GinkgoHelper()
			states := map[string]string{}
			for kind, obj := range kinds {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed(), kind)
				l := lifecycleOf(obj)
				states[kind] = *l.state
				if *l.state == "Active" {
					Expect(*l.archivedAt).To(BeNil(), kind)
					Expect(*l.deletableAfter).To(BeNil(), kind)
					Expect(meta.FindStatusCondition(*l.conditions, "Deletable")).To(BeNil(), kind)
				}
			}
			return states
		}
		all := func(state string) map[string]string {
			return map[string]string{"ChoDatabase": state, "ChoQueue": state, "ChoCache": state, "ChoStorage": state}
		}

		for _, state := range []string{"Archived", "Deletable"} {
			It("makes them active again if it has them, while they are "+state, func() {
				archive(state, "pg", "data-my-queue-0", "data-my-cache-0", "my-storage")
				promote()
				Expect(pr.Status.Phase).To(Equal("Completed"), "%v", pr.Status.Conditions)
				Expect(states()).To(Equal(all("Active")))
			})
		}

		It("goes through without them if nothing in it uses them, and shows them to the approvers", func() {
			archive("Archived")
			for _, obj := range kinds {
				obj.SetResourceVersion("")
				obj.SetNamespace(compute.Namespace)
				Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
				obj.SetNamespace(app.Name + "-api")
			}
			settle()
			shown := make([]string, 0, len(pr.Status.Content.Archived))
			for _, a := range pr.Status.Content.Archived {
				shown = append(shown, a.String())
			}
			Expect(pr.Status.Content.Archives).To(BeEmpty(), "they are archived already")
			until := func(kind string) string {
				return ", kept at least until " + (*lifecycleOf(kinds[kind]).deletableAfter).UTC().Format(time.DateOnly)
			}
			Expect(shown).To(ConsistOf("ChoDatabase/my-database"+until("ChoDatabase"), "ChoQueue/my-queue"+until("ChoQueue"),
				"ChoCache/my-cache"+until("ChoCache"), "ChoStorage/my-storage"+until("ChoStorage")))
			promote()
			Expect(pr.Status.Phase).To(Equal("Completed"), "%v", pr.Status.Conditions)
			Expect(states()).To(Equal(all("Archived")))
		})

		It("fails before anybody approves if something in it uses one that it doesn't have", func() {
			archive("Archived")
			Expect(k8sClient.Delete(ctx, &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "my-queue", Namespace: compute.Namespace}})).To(Succeed())
			compute.Spec.Env = []corev1.EnvVar{{Name: "DATABASE_HOST", Value: "my-database"}, {Name: "QUEUE", Value: "nats://my-queue:4222"}}
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			settle()
			Expect(failure()).To(HavePrefix("Promotion blocked: ChoCompute web uses ChoQueue my-queue in its variable QUEUE, and that is archived. "))
			Expect(failure()).NotTo(ContainSubstring("my-database"), "the promotion brings that back")
			Expect(states()).To(Equal(all("Archived")))
			Expect(inProduction()).To(BeEmpty())
		})

		DescribeTable("fails before it copies anything, if the data of one is gone", func(kind, claim string, deleting bool) {
			claims := slices.DeleteFunc([]string{"pg", "data-my-queue-0", "data-my-cache-0", "my-storage"}, func(c string) bool { return c == claim && !deleting })
			archive("Archived", claims...)
			if deleting { // Kubernetes keeps it as long as a pod uses it.
				Expect(k8sClient.Delete(ctx, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: claim, Namespace: app.Name + "-api"}})).To(Succeed())
			}
			promote()
			Expect(failure()).To(ContainSubstring(kind + " " + kinds[kind].GetName() + " in production is archived, and it has no volume"))
			Expect(states()).To(Equal(all("Archived")))
			Expect(inProduction()).To(BeEmpty())
		},
			Entry("of a database", "ChoDatabase", "pg", false),
			Entry("of a queue", "ChoQueue", "data-my-queue-0", false),
			Entry("of a cache", "ChoCache", "data-my-cache-0", false),
			Entry("of a storage", "ChoStorage", "my-storage", false),
			Entry("of a storage, or about to go", "ChoStorage", "my-storage", true))

		It("fails if one of them is being deleted", func() {
			archive("Deletable", "pg", "data-my-queue-0", "data-my-cache-0", "my-storage")
			db := kinds["ChoDatabase"]
			db.SetFinalizers([]string{dbFinalizerName})
			Expect(k8sClient.Update(ctx, db)).To(Succeed())
			Expect(k8sClient.Delete(ctx, db)).To(Succeed())
			promote()
			Expect(failure()).To(ContainSubstring("ChoDatabase my-database in production is being deleted"))
			Expect(states()).To(Equal(all("Deletable")))
			Expect(inProduction()).To(BeEmpty())
			db.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, db)).To(Succeed())
		})
	})

	DescribeTable("fails before anybody approves if it archives what a compute goes on using", func(env corev1.EnvVar, used client.Object, message string) {
		used.SetName("ledger")
		used.SetNamespace(app.Name + "-api")
		Expect(k8sClient.Create(ctx, used)).To(Succeed())
		compute.Spec.Env = []corev1.EnvVar{env}
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		settle()
		Expect(pr.Status.Content.Archives).To(HaveLen(1))
		Expect(failure()).To(HavePrefix("Promotion blocked: ChoCompute web uses " + message + ", and this promotion archives that. "))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(used), used)).To(Succeed())
		Expect(lifecycleOf(used).archived()).To(BeFalse())
		Expect(inProduction()).To(BeEmpty())
	},
		Entry("a database", corev1.EnvVar{Name: "DB", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "api--database--ledger-credentials"}, Key: "uri"}}},
			&choristerv1alpha1.ChoDatabase{Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "a", Domain: "api", Engine: "postgres"}}, "ChoDatabase ledger in its variable DB"),
		Entry("a queue", corev1.EnvVar{Name: "QUEUE", Value: "nats://ledger:4222"},
			&choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Application: "a", Domain: "api", Type: "nats"}}, "ChoQueue ledger in its variable QUEUE"),
		Entry("a cache", corev1.EnvVar{Name: "CACHE_HOST", Value: "ledger"},
			&choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{Application: "a", Domain: "api"}}, "ChoCache ledger in its variable CACHE_HOST"))

	DescribeTable("looks at who else uses what it archives", func(prepare func(web *choristerv1alpha1.ChoCompute, other *choristerv1alpha1.ChoApplication), archived bool, uses string) {
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: app.Name + "-api"},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats"}}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		if archived {
			now, until := metav1.Now(), metav1.NewTime(time.Now().Add(time.Hour))
			queue.Status.Lifecycle, queue.Status.ArchivedAt, queue.Status.DeletableAfter = lifecycleArchived, &now, &until
			Expect(k8sClient.Status().Update(ctx, queue)).To(Succeed())
		}
		app.Spec.Domains = []choristerv1alpha1.DomainSpec{
			{Name: "api", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"web", "jobs"}, Port: 4222}},
			{Name: "shop", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "api", Services: []string{"web"}, Port: 4222}}},
		}
		other := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-other", Namespace: ns}, Spec: *app.Spec.DeepCopy()}
		other.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "till"}}
		user := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "cart", Namespace: app.Name + "-shop"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "shop", Image: "good:1"}}
		prepare(user, other)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: user.Namespace, Annotations: madeByChorister(user.Namespace)}})).To(Succeed())
		Expect(k8sClient.Create(ctx, user)).To(Succeed())
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, other))).To(Succeed()) })
		approved(other)
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		settle()
		if uses == "" {
			Expect(pr.Status.Phase).To(Equal("Pending"))
			return
		}
		Expect(failure()).To(HavePrefix("Promotion blocked: " + strings.ReplaceAll(uses, "APP", app.Name) + ". "))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), queue)).To(Succeed())
		Expect(lifecycleOf(queue).archived()).To(BeFalse())
	},
		Entry("a domain that consumes it", func(_ *choristerv1alpha1.ChoCompute, _ *choristerv1alpha1.ChoApplication) {
			app.Spec.Domains[1].Consumes[0].Services = []string{"jobs"}
		}, false, "domain shop uses ChoQueue jobs by its consumes, and this promotion archives that"),
		Entry("a compute of a consuming domain that has its address", func(user *choristerv1alpha1.ChoCompute, _ *choristerv1alpha1.ChoApplication) {
			user.Spec.Args = []string{"--queue=nats://jobs." + app.Name + "-api:4222"}
		}, false, "ChoCompute cart of domain shop uses ChoQueue jobs in its args, and this promotion archives that"),
		Entry("a compute of a consuming domain that has a queue of the same name itself", func(user *choristerv1alpha1.ChoCompute, _ *choristerv1alpha1.ChoApplication) {
			user.Spec.Args = []string{"--queue=nats://jobs:4222"}
			user.Spec.Env = []corev1.EnvVar{{Name: "X", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "api--queue--jobs-credentials"}, Key: "uri"}}}}
		}, false, ""),
		Entry("another application with a link", func(_ *choristerv1alpha1.ChoCompute, other *choristerv1alpha1.ChoApplication) {
			app.Spec.Domains[0].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: other.Name, Domain: "till"}}
			other.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "orders", Target: app.Name, TargetDomain: "api", Port: 4222, Consumers: []string{"till"}}}
		}, false, "domain till of application APP-other uses ChoQueue jobs by its link orders, and this promotion archives that"),
		Entry("another application with a link on a port that doesn't lead to it", func(_ *choristerv1alpha1.ChoCompute, other *choristerv1alpha1.ChoApplication) {
			app.Spec.Domains[0].Supplies.Port, app.Spec.Domains[1].Consumes[0].Port = 8080, 8080
			app.Spec.Domains[0].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: other.Name, Domain: "till"}}
			other.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "orders", Target: app.Name, TargetDomain: "api", Port: 8080, Consumers: []string{"till"}},
				{Name: "cache", Target: app.Name, TargetDomain: "api", Port: 6379, Consumers: []string{"till"}}}
		}, false, ""),
		Entry("a domain that consumes it on a port that doesn't lead to it", func(_ *choristerv1alpha1.ChoCompute, _ *choristerv1alpha1.ChoApplication) {
			app.Spec.Domains[0].Supplies.Port = 8080
			app.Spec.Domains[1].Consumes[0] = choristerv1alpha1.ConsumeRef{Domain: "api", Services: []string{"jobs"}, Port: 8080}
		}, false, ""),
		Entry("another application with a link into a restricted domain", func(_ *choristerv1alpha1.ChoCompute, other *choristerv1alpha1.ChoApplication) {
			app.Spec.Domains[0].Sensitivity = "restricted"
			app.Spec.Domains[0].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: other.Name, Domain: "till"}}
			other.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "orders", Target: app.Name, TargetDomain: "api", Port: 4222, Consumers: []string{"till"}}}
		}, false, ""),
		Entry("one of its own computes, for a way that names it", func(_ *choristerv1alpha1.ChoCompute, _ *choristerv1alpha1.ChoApplication) {
			gone := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "gone", Namespace: app.Name + "-api"},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "good:1"}}
			Expect(k8sClient.Create(ctx, gone)).To(Succeed())
			app.Spec.Domains[1].Supplies, app.Spec.Domains[1].Consumes = &choristerv1alpha1.SupplySpec{Services: []string{"cart"}, Port: 80}, nil
			app.Spec.Domains[0].Consumes = []choristerv1alpha1.ConsumeRef{{Domain: "shop", Services: []string{"cart"}, Port: 80, Computes: []string{"gone"}}}
		}, false, `consumes "shop" of domain api names ChoCompute gone, and this promotion removes that`),
		Entry("another application with a link that nobody agreed to", func(_ *choristerv1alpha1.ChoCompute, other *choristerv1alpha1.ChoApplication) {
			other.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "orders", Target: app.Name, TargetDomain: "api", Port: 4222, Consumers: []string{"till"}}}
		}, false, ""),
		Entry("a domain that consumes what is archived already", func(_ *choristerv1alpha1.ChoCompute, _ *choristerv1alpha1.ChoApplication) {
			app.Spec.Domains[1].Consumes[0].Services = []string{"jobs"}
		}, true, ""))

	DescribeTable("doesn't count a link that isn't open", func(prepare func(other *choristerv1alpha1.ChoApplication), supplies bool, want string) {
		const ours, theirs = "api", "till"
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: app.Name + "-api"},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: ours, Type: "nats"}}
		other := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-other", Namespace: ns}, Spec: *app.Spec.DeepCopy()}
		supplier, consumer, consumes := app, other, theirs
		app.Spec.Domains, other.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: ours}}, []choristerv1alpha1.DomainSpec{{Name: theirs}}
		if !supplies { // The other way round: a program of the promotion uses what the other application has archived.
			supplier, consumer, consumes = other, app, ours
			queue.Namespace, queue.Spec.Application, queue.Spec.Domain = other.Name+"-till", other.Name, theirs
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: queue.Namespace, Annotations: madeByChorister(queue.Namespace)}})).To(Succeed())
			compute.Spec.Args = []string{"--queue=nats://jobs." + queue.Namespace + ":4222"}
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		if !supplies {
			now, until := metav1.Now(), metav1.NewTime(time.Now().Add(time.Hour))
			queue.Status.Lifecycle, queue.Status.ArchivedAt, queue.Status.DeletableAfter = lifecycleArchived, &now, &until
			Expect(k8sClient.Status().Update(ctx, queue)).To(Succeed())
		}
		supplier.Spec.Domains[0].Supplies = &choristerv1alpha1.SupplySpec{Services: []string{"jobs"}, Port: 4222,
			Consumers: []choristerv1alpha1.SupplyConsumer{{Application: consumer.Name, Domain: consumes}}}
		consumer.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "orders", Target: supplier.Name, TargetDomain: supplier.Spec.Domains[0].Name, Port: 4222, Consumers: []string{consumes}}}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, other))).To(Succeed()) })
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		prepare(other)
		putOnRecord(app)
		settle()
		if want == "" {
			Expect(pr.Status.Conditions).NotTo(ContainElement(HaveField("Reason", "ArchivedDependency")))
			Expect(pr.Status.Phase).To(Equal("Pending"))
			return
		}
		Expect(failure()).To(ContainSubstring(want))
	},
		Entry("as open, it stops archiving", approved, true, "uses ChoQueue jobs by its link orders"),
		Entry("as open, it stops a program that needs what is archived", approved, false, "ChoCompute web uses ChoQueue jobs of domain till of application"),
		Entry("nobody approved the other end", func(*choristerv1alpha1.ChoApplication) {}, true, ""),
		Entry("nobody approved the other end, and that has it archived", func(*choristerv1alpha1.ChoApplication) {}, false, ""),
		Entry("the other application is a new one with the name of the one that was approved", madeAgain, true, ""),
		Entry("the new one has it archived", madeAgain, false, ""))

	It("shows which programs may reach other domains, and removes none that is named", func() {
		app.Spec.Domains = []choristerv1alpha1.DomainSpec{
			{Name: "api", Consumes: []choristerv1alpha1.ConsumeRef{
				{Domain: "shop", Services: []string{"pay"}, Port: 80, Computes: []string{"cart"}}, {Domain: "shop", Services: []string{"jobs"}, Port: 4222},
				{Domain: "shop", Services: []string{"hot"}, Port: 80}}},
			{Name: "shop", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"pay", "jobs", "hot"}, Port: 80}}}
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-shop"}}))).To(Succeed())
		// It is a cache, so nobody gets to it on port 80.
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "hot", Namespace: app.Name + "-shop"},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "shop"}})).To(Succeed())
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		settle()
		Expect(pr.Status.Content.Ways).To(ConsistOf(
			"may reach pay in domain shop, port 80: ChoCompute cart of domain api",
			"may reach jobs in domain shop, port 4222: all programs of domain api"))

		By("refusing to take one away")
		pr.Status.Content.Removes = []choristerv1alpha1.PromotedResource{{Kind: "ChoCompute", Name: "cart"}, {Kind: "ChoCompute", Name: "other"}}
		Expect(removedNames(app, pr)).To(ConsistOf(`consumes "shop" of domain api names ChoCompute cart, and this promotion removes that`))

		By("asking again when somebody opens a way that nobody saw")
		app.Spec.Domains[0].Consumes[0].Computes = []string{"cart", "mail"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		settle()
		Expect(failure()).To(ContainSubstring("may reach pay in domain shop, port 80: ChoCompute mail of domain api"))
	})

	// The approvers have to see each way, and a request that is too big can't be saved. Then nothing went on, and nobody saw why.
	It("refuses a promotion with more ways than a request can hold", func() {
		names := func(kind string, count int) (all []string) {
			for i := range count {
				all = append(all, fmt.Sprintf("%s-%03d", kind, i))
			}
			return all
		}
		app.Spec.Domains = []choristerv1alpha1.DomainSpec{
			{Name: "api", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "shop", Services: names("service", 200), Port: 80, Computes: names("compute", 100)}}},
			{Name: "shop", Supplies: &choristerv1alpha1.SupplySpec{Services: names("service", 200), Port: 80}}}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		settle()
		Expect(failure()).To(And(ContainSubstring("of it are the 20000 ways to programs in other domains"), ContainSubstring("and a request can have 1.0 MiB")))
		Expect(pr.Status.Content).To(BeNil())
		Expect(pr.Status.Conditions).To(ContainElement(HaveField("Reason", "TooMuchToShow")))
	})

	DescribeTable("looks at what others have archived", func(agree, already, archived bool, fromOther bool) {
		owner, domain, of := app, "shop", "domain shop"
		if fromOther {
			owner, domain = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-other", Namespace: ns}, Spec: *app.Spec.DeepCopy()}, "till"
			owner.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: domain, Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"jobs"}, Port: 4222}}}
			of = "domain till of application " + owner.Name
			app.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "orders", Target: owner.Name, TargetDomain: domain, Port: 4222, Consumers: []string{"api"}}}
			if agree {
				owner.Spec.Domains[0].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: app.Name, Domain: "api"}}
			}
			Expect(k8sClient.Create(ctx, owner)).To(Succeed())
			approved(owner)
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, owner))).To(Succeed()) })
		} else {
			app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "api"},
				{Name: "shop", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"jobs"}, Port: 4222}}}
			if agree {
				app.Spec.Domains[0].Consumes = []choristerv1alpha1.ConsumeRef{{Domain: "shop", Services: []string{"jobs"}, Port: 4222}}
			}
		}
		namespace := owner.Name + "-" + domain
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Annotations: madeByChorister(namespace)}})).To(Succeed())
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: namespace},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: owner.Name, Domain: domain, Type: "nats"}}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		if archived {
			now, until := metav1.Now(), metav1.NewTime(time.Now().Add(time.Hour))
			queue.Status.Lifecycle, queue.Status.ArchivedAt, queue.Status.DeletableAfter = lifecycleArchived, &now, &until
			Expect(k8sClient.Status().Update(ctx, queue)).To(Succeed())
		}
		user := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "cart", Namespace: SandboxNamespace(app.Name, "api", "alice")},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "good:1",
				Env: []corev1.EnvVar{{Name: "QUEUE", Value: "nats://jobs." + namespace + ":4222"}}}}
		before := user.DeepCopy()
		Expect(k8sClient.Create(ctx, user)).To(Succeed())
		if already {
			before.Namespace, before.Spec.Image = app.Name+"-api", "good:0"
			Expect(k8sClient.Create(ctx, before)).To(Succeed())
		}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		settle()
		if !agree || already || !archived {
			Expect(pr.Status.Phase).To(Equal("Pending"))
			return
		}
		Expect(failure()).To(HavePrefix("Promotion blocked: ChoCompute cart uses ChoQueue jobs of " + of + " in its variable QUEUE, and that is archived until a promotion of that domain brings it back. "))
	},
		Entry("a domain it consumes from", true, false, true, false),
		Entry("a domain it consumes from, but nothing is archived", true, false, false, false),
		Entry("a domain it consumes from, and production uses it already", true, true, true, false),
		Entry("a domain it doesn't consume from", false, false, true, false),
		Entry("another application with a link", true, false, true, true),
		Entry("another application that didn't agree to the link", false, false, true, true))

	It("doesn't archive what a compute uses that came to production after the request and stays there", func() {
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: app.Name + "-api"},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres"}}
		user := func(name string) *choristerv1alpha1.ChoCompute {
			return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: db.Namespace},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "old:1", Args: []string{"--db=ledger:5432"}}}
		}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		Expect(k8sClient.Create(ctx, user("old"))).To(Succeed())
		settle()
		Expect(pr.Status.Phase).To(Equal("Pending"), "the promotion removes the only compute that uses it")
		Expect(k8sClient.Create(ctx, user("later"))).To(Succeed())
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(failure()).To(HavePrefix("Promotion blocked: ChoCompute later uses ChoDatabase ledger in its args, and this promotion archives that. "))
		Expect(inProduction()).To(BeEmpty())
	})

	It("tries again when somebody writes to the resource at the same moment", func() {
		production := compute.DeepCopy()
		production.ObjectMeta = metav1.ObjectMeta{Name: "web", Namespace: app.Name + "-api"}
		production.Spec.Image = "old:1"
		Expect(k8sClient.Create(ctx, production)).To(Succeed())
		conflicts := 1
		r.Client = conflictingUpdates{r.Client, &conflicts}
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).To(MatchError(ContainSubstring("object has been modified")))
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(inProduction()).To(Equal("good:1" + digestOf("good:1")))
	})

	It("tries again when somebody writes to what it archives at the same moment", func() {
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "events", Namespace: app.Name + "-api"},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats"}}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme(), Mapper: k8sClient.RESTMapper()})
		Expect(err).NotTo(HaveOccurred())
		writes := 1
		r.Client = everythingRuns{interceptor.NewClient(base, interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if _, ok := obj.(*choristerv1alpha1.ChoQueue); ok && writes > 0 {
					writes--
					other := queue.DeepCopy()
					other.Status.CredentialsSecretRef = "written-meanwhile"
					Expect(k8sClient.Status().Update(ctx, other)).To(Succeed())
				}
				return c.SubResource(sub).Update(ctx, obj, opts...)
			},
		})}
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).To(MatchError(apierrors.IsConflict, "a conflict"))
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"), "%v", pr.Status.Conditions)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), queue)).To(Succeed())
		Expect(queue.Status.Lifecycle).To(Equal("Archived"))
		Expect(queue.Status.CredentialsSecretRef).To(Equal("written-meanwhile"))
	})

	// registry answers with one digest per tag, or not at all.
	var asked []string
	useRegistry := func(answer func(image string) (string, error)) {
		before := resolveImage
		DeferCleanup(func() { resolveImage = before })
		asked = nil
		resolveImage = func(_ context.Context, image string, credentials []registry.Credentials) (string, error) {
			asked = append(asked, fmt.Sprint(image, credentials))
			return answer(image)
		}
	}
	down := func(string) (string, error) { return "", errors.New("can't reach registry docker.io: i/o timeout") }
	setCompliance := func(level string) {
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		app.Spec.Policy.Compliance = level
		ExpectWithOffset(1, k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
	}

	It("runs the image that was approved after somebody pushed another one with its tag", func() {
		tag := "@sha256:" + strings.Repeat("a", 64)
		useRegistry(func(image string) (string, error) { return image + tag, nil })
		var scanned []string
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		r.Scanner = imagesScanner{&scanned}
		settle()
		approve("bob@example.com")
		tag = "@sha256:" + strings.Repeat("b", 64)
		approve("carol@example.com")
		settle()
		want := "good:1@sha256:" + strings.Repeat("a", 64)
		Expect(inProduction()).To(Equal(want))
		Expect(scanned).To(Equal([]string{want}))
		Expect(pr.Status.Content.Resources[0].Image).To(Equal(want))
		Expect(asked).To(HaveLen(1), "nobody asks for the tag again")
	})

	It("logs in to the registry with the pull secrets of the sandbox", func() {
		setCompliance("standard")
		var scanned []string
		r.Scanner = imagesScanner{&scanned}
		useRegistry(func(image string) (string, error) { return image + digestOf(image), nil })
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "pull", Namespace: compute.Namespace},
			Type: corev1.SecretTypeDockerConfigJson,
			Data: map[string][]byte{".dockerconfigjson": []byte(`{"auths":{"reg.example.com":{"username":"bob","password":"pw"}}}`)}}
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: compute.Namespace},
			ImagePullSecrets: []corev1.LocalObjectReference{{Name: "missing"}, {Name: "pull"}}})).To(Succeed())
		settle()
		Expect(asked).To(Equal([]string{"good:1[{reg.example.com bob pw}]"}))
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(scanned).To(Equal([]string{"good:1" + digestOf("good:1"), "[{reg.example.com bob pw}]"}))
	})

	It("can't be approved while the registry doesn't say what a tag stands for", func() {
		setCompliance("standard")
		useRegistry(down)
		settle()
		Expect(pr.Status.Content).To(BeNil())
		Expect(approval.CanApprove(pr, "bob@example.com")).To(MatchError(ContainSubstring("i/o timeout")))
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(Equal(time.Minute))
		Expect(log.Events).To(BeEmpty(), "the event names what is requested, so it waits too")

		useRegistry(func(image string) (string, error) { return image + digestOf(image), nil })
		settle()
		Expect(approval.CanApprove(pr, "bob@example.com")).To(Succeed())
		Expect(meta.IsStatusConditionTrue(pr.Status.Conditions, "ImagesResolved")).To(BeTrue())
		Expect(log.Events).To(HaveLen(1))
	})

	It("goes on with the tag for an essential application, and says so", func() {
		useRegistry(down)
		settle()
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "ImagesResolved").Message).To(HavePrefix("Production will run whatever"))
		Expect(log.Events).To(HaveLen(1))
		Expect(log.Events[0].Details).To(HaveKeyWithValue("warnings", HavePrefix("Production will run whatever")), "it is on record what the approvers see")
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(inProduction()).To(Equal("good:1"))
		for _, e := range log.GetEvents() {
			Expect(e.Details).To(HaveKeyWithValue("imagesWithoutDigest", "good:1"), e.Action)
		}
	})

	It("doesn't repeat a login from the address of an image", func() {
		resolve := registry.Resolve
		useRegistry(func(image string) (string, error) { return resolve(ctx, image, nil) })
		compute.Spec.Image = "bob:hunter2@reg.example.com/app:1"
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		settle()
		Expect(pr.Status.Content.Resources[0].Image).To(Equal("***@reg.example.com/app:1"))
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(inProduction()).To(Equal(compute.Spec.Image), "the webhook would refuse it")
		status, err := json.Marshal(pr.Status)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(status)).To(And(ContainSubstring("reg.example.com/app:1 has a login in it"), Not(ContainSubstring("hunter2"))))
	})

	It("fails when the policy asks for digests by the time of the last approval", func() {
		useRegistry(down)
		settle()
		setCompliance("standard")
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(failure()).To(ContainSubstring("Approved without one: good:1"))
		Expect(inProduction()).To(BeEmpty())
	})

	It("refuses a sandbox that was changed between two approvals", func() {
		settle()
		approve("bob@example.com")
		setImage("evil:1")
		approve("carol@example.com")
		settle()
		Expect(inProduction()).To(BeEmpty())
		Expect(failure()).To(Equal("The sandbox changed after the request, ask again"))
	})

	It("copies what was approved if the sandbox changes during the scan", func() {
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		r.Scanner = scannerFunc(func() error { setImage("evil:1"); return nil })
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(inProduction()).To(Equal("good:1" + digestOf("good:1")))
	})

	It("completes without a scan report if there is no image to scan", func() {
		app.Spec.Policy.Compliance = "regulated"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		Expect(k8sClient.Delete(ctx, compute)).To(Succeed())
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: compute.Namespace},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api", Size: "small"}})).To(Succeed())
		r.Client = everythingRuns{withReportWebhook()}
		r.Scanner = scannerFunc(func() error { return errors.New("nothing should be scanned") })
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "SecurityScanReady")).To(And(
			HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", "NothingToScan")))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Name + "-scan"},
			&choristerv1alpha1.ChoVulnerabilityReport{}))).To(BeTrue())
	})

	It("begins nothing in production before every node there encrypts, says so to the approvers, and goes on by itself", func() {
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		scans := 0
		r.Scanner = scannerFunc(func() error { scans++; return nil })
		nodesSay(encryption.Transit{Status: metav1.ConditionFalse, Detail: "nodes that don't encrypt: b"})
		waits := func() string {
			GinkgoHelper()
			c := meta.FindStatusCondition(pr.Status.Conditions, conditionTrafficEncrypted)
			Expect(c).NotTo(BeNil())
			Expect(c.Status).To(Equal(metav1.ConditionFalse))
			Expect(query.PromotionState(pr)).To(ContainSubstring(c.Message))
			return c.Message
		}

		settle()
		Expect(pr.Status.Phase).To(Equal("Pending"), "people can approve meanwhile")
		Expect(waits()).To(And(ContainSubstring("don't encrypt: b"), ContainSubstring("goes on by itself"), ContainSubstring("encryption.enabled=true")))
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		version := pr.ResourceVersion
		again, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).NotTo(HaveOccurred())
		Expect(again.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", time.Minute)), "nothing wakes it")
		settle()
		Expect(pr.ResourceVersion).To(Equal(version), "each write wakes it again")
		Expect(pr.Status.Phase).To(Equal("Pending"))
		Expect(inProduction()).To(BeEmpty())
		Expect(scans).To(Equal(1), "the images are the same")

		By("waiting too while a node can't be asked")
		nodesSay(encryption.Transit{Status: metav1.ConditionUnknown, Detail: "can't tell whether these nodes encrypt: b"})
		settle()
		Expect(waits()).To(And(ContainSubstring("can't tell"), Not(ContainSubstring("encryption.enabled"))))
		Expect(inProduction()).To(BeEmpty())

		nodesSay(encryption.Transit{Status: metav1.ConditionTrue})
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(meta.FindStatusCondition(pr.Status.Conditions, conditionTrafficEncrypted)).To(BeNil())
		Expect(inProduction()).NotTo(BeEmpty())
	})

	It("ends what it began in production, also if a node stops encrypting", func() {
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		r.Client = failsOnce{everythingRuns{k8sClient}, new(bool)}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).To(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
		Expect(pr.Status.Phase).To(Equal("Executing"))
		nodesSay(encryption.Transit{Status: metav1.ConditionFalse, Detail: "nodes that don't encrypt: b"})
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
	})

	inClear := encryption.Transit{Status: metav1.ConditionFalse, Detail: "nodes that don't encrypt: b"}

	It("begins nothing if a node stops encrypting while the images are scanned", func() {
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		r.Scanner = scannerFunc(func() error { nodesSay(inClear); return nil })
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		again, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).NotTo(HaveOccurred())
		Expect(again.RequeueAfter).To(Equal(clusterRetryInterval), "nothing wakes it")
		settle()
		Expect(inProduction()).To(BeEmpty())
		Expect(pr.Status.Phase).To(Equal("Approved"), "people did approve it")
		Expect(query.PromotionInClear(pr)).To(And(ContainSubstring("don't encrypt: b"), Not(ContainSubstring("can approve"))))

		InTransit = everyNodeEncrypts
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
	})

	It("looks again at the nodes while it waits, approved or not, and writes only what is new", func() {
		look := func() time.Duration {
			GinkgoHelper()
			again, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			return again.RequeueAfter
		}
		Expect(look()).To(Equal(encryptionCheckInterval), "the first look")
		Expect(look()).To(Equal(encryptionCheckInterval), "approvals are missing")
		port := 40000
		InTransit = func(context.Context, client.Client) encryption.Transit {
			port++
			return encryption.Transit{Status: metav1.ConditionUnknown, Detail: fmt.Sprintf("could not read: read tcp 192.0.2.1:%d->192.0.2.2:443: connection reset", port)}
		}
		DeferCleanup(func() { InTransit = everyNodeEncrypts })
		Expect(look()).To(Equal(clusterRetryInterval))
		version := pr.ResourceVersion
		look()
		Expect(pr.ResourceVersion).To(Equal(version), "each write wakes it at once")
		Expect(query.PromotionInClear(pr)).To(ContainSubstring("People can approve"))

		By("one that was approved before")
		pr.Status.Phase = "Approved"
		approve("bob@example.com")
		approve("carol@example.com")
		Expect(look()).To(Equal(clusterRetryInterval))
		version = pr.ResourceVersion
		Expect(look()).To(Equal(clusterRetryInterval))
		Expect(pr.ResourceVersion).To(Equal(version))
		Expect(pr.Status.Phase).To(Equal("Approved"))
		Expect(inProduction()).To(BeEmpty())
	})

	It("asks the cluster of production, not its own", func() {
		r.ClusterClients = oneCluster{c: farAway{everythingRuns{k8sClient}}}
		far, home := inClear, everyNodeEncrypts(ctx, nil)
		InTransit = func(_ context.Context, c client.Client) encryption.Transit {
			if p, ok := c.(placed); ok {
				c = p.Client
			}
			if _, ok := c.(farAway); ok {
				return far
			}
			return home
		}
		DeferCleanup(func() { InTransit = everyNodeEncrypts })
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.TargetCluster).To(Equal("far"))
		Expect(query.PromotionInClear(pr)).NotTo(BeEmpty())
		Expect(inProduction()).To(BeEmpty())

		By("not saying any more what it waited for, once it waits for something else")
		r.ClusterClients = farClients{nil, errors.New("no route to host")}
		settle()
		Expect(query.PromotionInClear(pr)).To(BeEmpty(), "nobody knows that now")
		Expect(query.PromotionState(pr)).To(ContainSubstring("no route to host"))
		version := pr.ResourceVersion
		settle()
		Expect(pr.ResourceVersion).To(Equal(version))

		r.ClusterClients = oneCluster{c: farAway{everythingRuns{k8sClient}}}
		far, home = home, far
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
	})

	It("scans the images again if the last scan is older than a day, once", func() {
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		scans := 0
		r.Scanner = scannerFunc(func() error { scans++; return nil })
		nodesSay(inClear)
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(scans).To(Equal(1))
		meta.FindStatusCondition(pr.Status.Conditions, conditionSecurityScan).LastTransitionTime = metav1.NewTime(time.Now().Add(-25 * time.Hour))
		Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
		settle()
		Expect(scans).To(Equal(2), "what is known of an image today isn't what was known then")
		InTransit = everyNodeEncrypts
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(scans).To(Equal(2))
	})

	It("says what the last scan came to, not what an earlier one did", func() {
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		scan := func() *metav1.Condition { return meta.FindStatusCondition(pr.Status.Conditions, "SecurityScanReady") }
		approve := func() { settle(); approve("bob@example.com"); approve("carol@example.com"); settle() }
		r.Scanner = scannerFunc(func() error { return fmt.Errorf("%w: gone", scanning.ErrScannerUnavailable) })
		approve()
		Expect(scan()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "ScannerUnavailable")))
		r.Scanner = scannerFunc(func() error { return errors.New("UNAUTHORIZED") })
		settle()
		Expect(scan()).To(And(HaveField("Reason", "ScanFailed"), HaveField("Message", ContainSubstring("UNAUTHORIZED"))))
		Expect(inProduction()).To(BeEmpty())
		r.Scanner = scannerFunc(func() error { return nil })
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(scan()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", "ScanCompleted")))
	})

	It("says that it was rejected because of the scan", func() {
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		r.Scanner = &fakeScanner{cves: map[string][]string{"good:1" + digestOf("good:1"): {"CVE-1"}}}
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal("Rejected"))
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "SecurityScanReady")).To(And(
			HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "CriticalFindings")))
	})

	It("refuses a sandbox that changes while the scanner is away", func() {
		app.Spec.Policy.Promotion.RequireSecurityScan = true
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
		r.Scanner = scannerFunc(func() error { return fmt.Errorf("%w: gone", scanning.ErrScannerUnavailable) })
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(pr.Status.Phase).To(Equal("Pending"))
		setImage("evil:1")
		r.Scanner = scannerFunc(func() error { return nil })
		settle()
		Expect(inProduction()).To(BeEmpty())
		Expect(failure()).To(ContainSubstring("ask again"))
	})

	// change edits the application without telling the audit log. Easier rules count once somebody else
	// approved them, so it does that too.
	change := func(edit func()) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		edit()
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
	}
	waits := func() {
		GinkgoHelper()
		settle()
		Expect(inProduction()).To(BeEmpty())
		Expect(pr.Status.Phase).To(Equal("Pending"))
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "ChangesRecorded")).To(HaveField("Message", ContainSubstring("waits until the audit log has")))
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(BeNumerically(">", 0), "nothing else wakes it")
	}
	message := func(kind string) string { return meta.FindStatusCondition(pr.Status.Conditions, kind).Message }

	isolate := func() {
		app.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "api": "true"}
	}
	for name, loosen := range map[string]func(){
		"fewer approvals":           func() { app.Spec.Policy.Promotion.RequiredApprovers = 1 },
		"another role that counts":  func() { app.Spec.Policy.Promotion.AllowedRoles = []string{"developer", "viewer"} },
		"no scan any more":          func() { app.Spec.Policy.Promotion.RequireSecurityScan = false },
		"the end of an isolation":   func() { app.Annotations = nil },
		"images without any digest": func() { app.Spec.Policy.Compliance = "essential" },
	} {
		It("waits until the audit log has what lets it through: "+name, func() {
			change(func() {
				app.Spec.Policy.Compliance = "standard"
				app.Spec.Policy.Promotion.RequireSecurityScan = true
				if name == "the end of an isolation" {
					isolate()
				}
			})
			putOnRecord(app)
			r.Scanner = scannerFunc(func() error { return nil })
			settle()
			change(loosen)
			approve("bob@example.com")
			if app.Spec.Policy.Promotion.RequiredApprovers > 1 {
				pr.Status.Approvals = append(pr.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: "carol@example.com",
					Role: app.Spec.Policy.Promotion.AllowedRoles[len(app.Spec.Policy.Promotion.AllowedRoles)-1], ApprovedAt: metav1.Now()})
				Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
			}
			waits()

			putOnRecord(app)
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			Expect(meta.FindStatusCondition(pr.Status.Conditions, "ChangesRecorded")).To(BeNil())
			rules := fmt.Sprintf("by the rules in generation %d of application %s", app.Generation, app.Name)
			Expect(message("Approved")).To(HaveSuffix(rules))
			Expect(message("Executing")).To(HaveSuffix(rules))
		})
	}

	// over returns what the conditions of a request that ended say, by type.
	over := func(phase string) map[string]string {
		GinkgoHelper()
		settle()
		Expect(pr.Status.Phase).To(Equal(phase))
		said := map[string]string{}
		for _, c := range pr.Status.Conditions {
			said[c.Type] = string(c.Status) + " " + c.Message
			Expect(c.Message).NotTo(MatchRegexp("until|await|waits"), c.Type)
		}
		return said
	}
	withdraw := func() {
		GinkgoHelper()
		Expect(approval.Reject(ctx, k8sClient, pr, "alice@example.com", "test", time.Now())).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
	}

	It("doesn't say that something waits once it is over", func() {
		change(func() { app.Spec.Policy.Promotion.RequireSecurityScan = true })
		putOnRecord(app)
		r.Scanner = scannerFunc(func() error { return fmt.Errorf("%w: gone", scanning.ErrScannerUnavailable) })
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(message("SecurityScanReady")).To(HavePrefix("Promotion is blocked until its images are scanned: "))

		By("going on because the rules no longer ask for a scan")
		change(func() { app.Spec.Policy.Promotion.RequireSecurityScan = false })
		putOnRecord(app)
		said := over("Completed")
		Expect(said["Pending"]).To(Equal("False The promotion request doesn't wait for approvals anymore"))
		Expect(said["SecurityScanReady"]).To(MatchRegexp("^False The images weren't scanned: .*gone"))
		Expect(said["Executing"]).To(HavePrefix("False Started copying"))
	})

	It("doesn't say that something waits once it is withdrawn", func() {
		setCompliance("standard")
		useRegistry(down)
		settle()
		Expect(message("ImagesResolved")).To(ContainSubstring("until it is known"))
		withdraw()
		Expect(over("Rejected")["ImagesResolved"]).To(MatchRegexp("^False It wasn't known which images .*timeout"))
	})

	It("doesn't say that it waits for the audit log when it waits for approvals again, or was rejected", func() {
		settle()
		change(func() { app.Spec.Policy.Promotion.RequiredApprovers = 1 })
		approve("bob@example.com")
		waits()
		change(func() { app.Spec.Policy.Promotion.RequiredApprovers = 2 })
		settle()
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "ChangesRecorded")).To(BeNil())
		change(func() { app.Spec.Policy.Promotion.RequiredApprovers = 1 })
		waits()
		pr.Status.Phase = "Rejected"
		pr.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "carol@example.com", Role: "developer", RejectedAt: metav1.Now()}
		Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
		settle()
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "ChangesRecorded")).To(BeNil())
	})

	stands := func() string {
		if c := meta.FindStatusCondition(pr.Status.Conditions, "ApprovalsStand"); c != nil {
			return c.Reason + ": " + c.Message
		}
		return ""
	}
	actions := func() string {
		all := make([]string, 0, len(log.Events))
		for _, e := range log.GetEvents() {
			all = append(all, strings.TrimSpace(e.Action+" "+e.Actor))
		}
		return strings.Join(all, ", ")
	}
	olga := func(edit func(m *choristerv1alpha1.ChoDomainMembership)) {
		GinkgoHelper()
		m := memberWith("developer", "olga@example.com", pr)
		edit(m)
		Expect(k8sClient.Update(ctx, m)).To(Succeed())
	}
	past := metav1.NewTime(time.Now().Add(-time.Hour))

	It("ends no approval because the list of memberships is older than the one that it came from", func() {
		settle()
		approve("olga@example.com")
		settle()
		now := r.Client
		r.Client = &lagging{Client: now, list: &choristerv1alpha1.ChoDomainMembershipList{}}
		settle()
		r.Client = now
		settle()
		Expect(pr.Status.Approvals).To(HaveLen(1))
		Expect(stands()).To(BeEmpty())
		Expect(actions()).NotTo(ContainSubstring("Ended"))
	})

	for name, test := range map[string]struct {
		lose func()
		why  string // in the request, which members of other applications read
		full string // in the audit log, if that says more
	}{
		"it ended": {func() { olga(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = &past }) },
			"because their membership ended at " + past.UTC().Format(time.RFC3339), " ended at " + past.UTC().Format(time.RFC3339)},
		"it is gone": {func() { Expect(k8sClient.Delete(ctx, memberWith("developer", "olga@example.com", pr))).To(Succeed()) },
			"because no ChoDomainMembership gives them that role anymore", ""},
		"another role": {func() { olga(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Role = "viewer" }) },
			"because no ChoDomainMembership gives them that role anymore", ""},
		"another domain": {func() { olga(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Domain = "web" }) },
			"because no ChoDomainMembership gives them that role anymore", ""},
		"not valid": {func() {
			m := memberWith("developer", "olga@example.com", pr)
			setCondition(&m.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "DomainNotFound", Message: "no such domain"})
			Expect(k8sClient.Status().Update(ctx, m)).To(Succeed())
		}, "because their membership gives no rights", "gives no rights: no such domain"},
	} {
		It("ends an approval with the membership it came from: "+name, func() {
			settle()
			approve("olga@example.com")
			given := pr.Status.Approvals[0]
			settle()
			Expect(pr.Status.Approvals).To(HaveLen(1))
			Expect(stands()).To(BeEmpty())

			By("ending it while the audit log is away")
			member := memberWith("developer", "olga@example.com", pr)
			test.lose()
			log.broken = true
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).To(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			Expect(pr.Status.Approvals).To(BeEmpty())
			Expect(stands()).To(And(HavePrefix("ApproverLostRole: Doesn't count anymore: the approval that olga@example.com gave as developer at "), HaveSuffix(test.why)))
			Expect(stands()).NotTo(ContainSubstring(member.Name))
			log.broken = false
			settle()
			Expect(pr.Status.Phase).To(Equal("Pending"))
			Expect(actions()).To(Equal("PromotionRequested alice@example.com, PromotionApprovalGiven olga@example.com, PromotionApprovalEnded " + auditActorController))
			Expect(log.GetEvents()[2].Details).To(And(HaveKeyWithValue("named", "olga@example.com"), HaveKeyWithValue("reason", HaveSuffix(cmp.Or(test.full, strings.TrimPrefix(test.why, "because "))))))
			if test.full != "" {
				Expect(log.GetEvents()[2].Details["reason"]).To(HavePrefix("their membership " + member.Name))
			}

			By("refusing the old approval, which still has its seal")
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, memberWith("developer", "olga@example.com", pr)))).To(Succeed())
			memberWith("developer", "olga@example.com", pr)
			pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{given}
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			settle()
			Expect(pr.Status.Approvals).To(BeEmpty())
			Expect(message("DecisionsAdmitted")).To(HaveSuffix("because it had ended before, and chorister does not bring back one that ended"))

			By("counting a new one")
			nextSecond() // the time of an approval has no parts of a second
			approve("olga@example.com")
			approve("bob@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			Expect(stands()).To(BeEmpty())
			Expect(actions()).To(ContainSubstring("PromotionApprovalEnded " + auditActorController + ", PromotionApprovalRefused unknown, PromotionApprovalGiven olga@example.com"))

			By("leaving it alone once that is done")
			Expect(k8sClient.Delete(ctx, memberWith("developer", "olga@example.com", pr))).To(Succeed())
			settle()
			Expect(pr.Status.Approvals).To(HaveLen(2))
		})
	}

	It("ends an approved promotion if too few approvals are left", func() {
		for _, test := range []struct {
			phase  string
			enough bool
		}{{"Approved", false}, {"Executing", false}, {"Approved", true}} {
			change(func() { app.Spec.Policy.Promotion.RequiredApprovers = 2 })
			putOnRecord(app)
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: ns}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
			approve("bob@example.com")
			approve("olga@example.com")
			if test.enough { // enough others are left
				change(func() { app.Spec.Policy.Promotion.RequiredApprovers = 1 })
				putOnRecord(app)
			}
			pr.Status.Phase = test.phase // as if the controller was away right after this
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			olga(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = &past })
			settle()
			Expect(pr.Status.Approvals).To(HaveLen(1))
			if test.enough {
				Expect(pr.Status.Phase).To(Equal("Completed"))
				Expect(stands()).To(BeEmpty())
				continue
			}
			Expect(inProduction()).To(BeEmpty())
			Expect(failure()).To(And(HavePrefix("1 of 2 required approvals are left. Doesn't count anymore: the approval that olga@example.com gave"),
				ContainSubstring("ask again")))
			Expect(meta.FindStatusCondition(pr.Status.Conditions, "Failed").Reason).To(Equal("ApproverLostRole"))
			Expect(k8sClient.Delete(ctx, memberWith("developer", "olga@example.com", pr))).To(Succeed())
		}
	})

	It("waits until the audit log has the membership of an approver, and looks again when it ends", func() {
		settle()
		approve("olga@example.com")
		soon := metav1.NewTime(time.Now().Add(2 * time.Minute))
		olga(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = &soon })
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(BeNumerically("~", 2*time.Minute, 5*time.Second))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
		approve("bob@example.com") // puts olga's on record in the tests
		olga(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = nil })
		waits()
		Expect(pr.Status.Approvals).To(HaveLen(2))
		memberWith("developer", "olga@example.com", pr) // on record now
		Expect(message("ChangesRecorded")).To(HaveSuffix("has the latest change of the membership of olga@example.com"))
		settle()
		Expect(pr.Status.Phase).To(Equal("Completed"))
	})

	It("is woken by the memberships of its approvers", func() {
		settle()
		approve("olga@example.com")
		m := memberWith("developer", "olga@example.com", pr)
		Expect(r.requestsOfMember(ctx, m)).To(ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)}))
		m.Spec.Identity = "bob@example.com"
		Expect(r.requestsOfMember(ctx, m)).To(BeEmpty())
		other := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "elsewhere"}} // Its links can open ways here.
		Expect(r.requestsOfApplication(ctx, other)).To(ContainElement(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)}))
	})

	// Or somebody approves what can't be promoted any more, and hears of it only afterwards.
	It("is woken by a change in its sandbox until it begins", func() {
		settle()
		me := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)}
		in := func(namespace string) client.Object {
			return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: namespace}}
		}
		sandbox := SandboxNamespace(pr.Spec.Application, pr.Spec.Domain, pr.Spec.Sandbox)
		Expect(r.requestsOfSandbox(ctx, in(sandbox))).To(ConsistOf(me))
		Expect(r.requestsOfSandbox(ctx, in(pr.Spec.Application+"-"+pr.Spec.Domain))).To(BeEmpty(), "production")
		Expect(r.requestsOfSandbox(ctx, in(sandbox+"2"))).To(BeEmpty(), "another sandbox")
		pr.Status.Phase = choristerv1alpha1.PromotionExecuting
		Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
		Expect(r.requestsOfSandbox(ctx, in(sandbox))).To(BeEmpty(), "what has begun")
	})

	It("ends soon after its sandbox changed, also by a label", func() {
		settle()
		noName := true // Another test may have used the name of this controller.
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
			Controller: config.Controller{SkipNameValidation: &noName},
			// The requests of other tests are in the same namespace.
			Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{&choristerv1alpha1.ChoPromotionRequest{}: {Field: fields.OneTermEqualSelector("metadata.name", pr.Name)}}}})
		Expect(err).NotTo(HaveOccurred())
		managed := &ChoPromotionRequestReconciler{Client: everythingRuns{mgr.GetClient()}, Scheme: mgr.GetScheme(), AuditLogger: log}
		Expect(managed.SetupWithManager(mgr)).To(Succeed())
		running, stop := context.WithCancel(ctx)
		stopped := make(chan error, 1)
		go func() { stopped <- mgr.Start(running) }()
		defer func() { stop(); Expect(<-stopped).To(Succeed()) }()
		Expect(mgr.GetCache().WaitForCacheSync(running)).To(BeTrue())
		phase := func() string {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			return pr.Status.Phase
		}
		Consistently(phase, "2s").Should(Equal("Pending")) // It looks once at the start, and then not for minutes.
		compute.Labels = map[string]string{"team": "another"}
		Expect(k8sClient.Update(ctx, compute)).To(Succeed())
		Eventually(phase, "20s").Should(Equal("Failed"))
		Expect(failure()).To(Equal("The sandbox changed after the request, ask again"))
	})

	It("follows stricter rules and an isolation at once, also after it was approved", func() {
		approved := func(phase string, stricter func()) {
			GinkgoHelper()
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: ns}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			pr.Status.Phase = phase // as if the log was away, or the controller, right after this
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			change(stricter)
			settle()
			Expect(inProduction()).To(BeEmpty())
		}
		approved("Approved", func() { app.Spec.Policy.Promotion.RequiredApprovers = 3 })
		Expect(failure()).To(And(ContainSubstring("2 of the 3 approvals it asks for now"), HaveSuffix("ask again")))
		events := log.GetEvents()
		Expect(events[len(events)-1].Details).To(HaveKeyWithValue("reason", "PolicyChanged"))
		approved("Executing", func() { app.Spec.Policy.Promotion.RequiredApprovers = 3 })
		Expect(failure()).To(HaveSuffix(". Not copied: ChoCompute/web"))
		change(func() { app.Spec.Policy.Promotion.RequiredApprovers = 2 })
		approved("Approved", isolate)
		Expect(failure()).To(ContainSubstring("isolated"))
		approved("Pending", func() {})
		Expect(failure()).To(ContainSubstring("isolated"))

		r.Scanner = &fakeScanner{cves: map[string][]string{"good:1" + digestOf("good:1"): {"CVE-1"}}}
		approved("Approved", func() { app.Annotations = nil; app.Spec.Policy.Promotion.RequireSecurityScan = true })
		Expect(pr.Status.Phase).To(Equal("Approved"), "not on record yet")
		putOnRecord(app)
		settle()
		Expect(inProduction()).To(BeEmpty())
		Expect(pr.Status.Phase).To(Equal("Rejected"))
	})

	It("stops between two resources when somebody isolates the domain, and says how far it came", func() {
		inProd := app.Name + "-api"
		queue := func(name string) *choristerv1alpha1.ChoQueue {
			return &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: compute.Namespace},
				Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats", Size: "small"}}
		}
		old, second, last := compute.DeepCopy(), compute.DeepCopy(), queue("last")
		for obj, name := range map[*choristerv1alpha1.ChoCompute]string{old: "old", second: "worker"} {
			obj.ObjectMeta = metav1.ObjectMeta{Name: name, Namespace: compute.Namespace}
		}
		ledger := queue("ledger")
		Expect(k8sClient.Create(ctx, old)).To(Succeed())
		Expect(k8sClient.Create(ctx, ledger)).To(Succeed())
		promote := func() {
			GinkgoHelper()
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: ns}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
		}
		unknown := func() []string {
			GinkgoHelper()
			found, err := unpromoted(ctx, k8sClient, app, []string{inProd})
			Expect(err).NotTo(HaveOccurred())
			names := make([]string, 0, len(found))
			for _, o := range found {
				names = append(names, o.GetName())
			}
			return names
		}
		promote()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		setImage("good:2")
		Expect(k8sClient.Create(ctx, second)).To(Succeed())
		Expect(k8sClient.Create(ctx, last)).To(Succeed())
		Expect(k8sClient.Delete(ctx, old)).To(Succeed())
		Expect(k8sClient.Delete(ctx, ledger)).To(Succeed())

		// isolateAfter isolates the domain when the promotion has changed n resources in production.
		isolateAfter := func(n int) {
			base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme(), Mapper: k8sClient.RESTMapper()})
			Expect(err).NotTo(HaveOccurred())
			after := func(obj client.Object, err error) error {
				if obj.GetNamespace() == inProd && err == nil {
					if n--; n == 0 {
						change(isolate)
					}
				}
				return err
			}
			r.Client = everythingRuns{interceptor.NewClient(base, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					return after(obj, c.Create(ctx, obj, opts...))
				},
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					return after(obj, c.Update(ctx, obj, opts...))
				},
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					return after(obj, c.Delete(ctx, obj, opts...))
				},
			})}
		}
		isolated := `Domain "api" is isolated. Promote again after the isolation. In production as approved: `
		for _, stop := range []struct {
			after int
			state string
		}{
			{1, "ChoCompute/web. Not copied: ChoCompute/worker, ChoQueue/last. Not removed: ChoCompute/old. Not archived: ChoQueue/ledger"},
			{3, "ChoCompute/web, ChoCompute/worker, ChoQueue/last. Not removed: ChoCompute/old. Not archived: ChoQueue/ledger"},
			{4, "ChoCompute/web, ChoCompute/worker, ChoQueue/last. Not archived: ChoQueue/ledger"},
		} {
			isolateAfter(stop.after)
			promote()
			Expect(failure()).To(Equal(isolated + stop.state))
			events := log.GetEvents()
			Expect(events[len(events)-1].Details).To(And(HaveKeyWithValue("reason", "DomainIsolated"), HaveKeyWithValue("message", failure())))
			Expect(unknown()).To(BeEmpty(), "promotions put all of it there")
			change(func() { app.Annotations = nil })
			putOnRecord(app)
		}

		Expect(app.Status.Promoted["api"].Resources).To(ConsistOf(HaveField("Name", "web"), HaveField("Name", "worker"),
			HaveField("Name", "last"), HaveField("Name", "ledger")), "the other one is gone")

		By("doing the rest after the isolation")
		r.Client = everythingRuns{k8sClient}
		promote()
		Expect(pr.Status.Phase).To(Equal("Completed"))
		Expect(inProduction()).To(HavePrefix("good:2"))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: inProd, Name: "old"}, old))).To(BeTrue())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: inProd, Name: "ledger"}, ledger)).To(Succeed())
		Expect(ledger.Status.Lifecycle).To(BeEquivalentTo("Archived"))
		Expect(unknown()).To(BeEmpty())
	})

	It("does not finish an interrupted copy with other content", func() {
		settle()
		pr.Status.Phase = "Executing"
		Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
		setImage("evil:1")
		settle()
		Expect(inProduction()).To(BeEmpty())
		Expect(failure()).To(HaveSuffix(". Not copied: ChoCompute/web"))
	})

	It("brings the labels of existing resources along", func() {
		old := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: app.Name + "-api",
			Labels: map[string]string{"old": "yes"}, Annotations: map[string]string{"keep": "me"}}, Spec: compute.Spec}
		Expect(k8sClient.Create(ctx, old)).To(Succeed())
		compute.Labels = map[string]string{"tier": "front"}
		setImage("good:2")
		settle()
		approve("bob@example.com")
		approve("carol@example.com")
		settle()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(old), old)).To(Succeed())
		Expect(old.Spec.Image).To(Equal("good:2" + digestOf("good:2")))
		Expect(old.Labels).To(Equal(map[string]string{"tier": "front"}))
		Expect(old.Annotations).To(HaveKey("keep"))
	})

	Describe("and nothing else starts in production", func() {
		var inProd string
		BeforeEach(func() { inProd = app.Name + "-api" })
		look := func(r reconcile.Reconciler, obj client.Object) string {
			GinkgoHelper()
			for range 2 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			o, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
			Expect(err).NotTo(HaveOccurred())
			conditions, _, _ := unstructured.NestedSlice(o, "status", "conditions")
			for _, c := range conditions {
				if c.(map[string]any)["type"] == "Ready" {
					return c.(map[string]any)["reason"].(string)
				}
			}
			return ""
		}

		It("when a kind gets a default, or somebody edits a component by hand", func() {
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			computes := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			web := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: inProd}}
			runs := func() corev1.Container {
				GinkgoHelper()
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), deploy)).To(Succeed())
				return deploy.Spec.Template.Spec.Containers[0]
			}
			Expect(look(computes, web)).NotTo(Equal("NotPromoted"))
			approved := runs()

			cure := addDefault("chocomputes", []string{"--injected"}, "args")
			Eventually(func() []string {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
				return web.Spec.Args
			}).ShouldNot(BeEmpty())
			Expect(look(computes, web)).To(Equal("NotPromoted"))
			Expect(web.Status.Ready).To(BeFalse())
			Expect(runs()).To(Equal(approved))
			cure() // The status that was written meanwhile has stored the default, so it stays.
			Eventually(func() []string {
				web.Spec.Args = nil
				Expect(k8sClient.Update(ctx, web)).To(Succeed())
				return web.Spec.Args
			}).Should(BeEmpty())
			Expect(look(computes, web)).NotTo(Equal("NotPromoted"))

			web.Spec.Image = "evil:1"
			Expect(k8sClient.Update(ctx, web)).To(Succeed())
			Expect(look(computes, web)).To(Equal("NotPromoted"))
			Expect(runs()).To(Equal(approved))

			By("while somebody has what was made for it run another program")
			asWritten := func() *metav1.Condition {
				return meta.FindStatusCondition(web.Status.Conditions, conditionAsWritten)
			}
			Expect(asWritten()).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", heldMessage)))
			otherProgram := func(image string) {
				GinkgoHelper()
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), deploy)).To(Succeed())
				deploy.Spec.Template.Spec.Containers[0].Image = image
				Expect(k8sClient.Update(ctx, deploy, client.FieldOwner("kubectl-edit"))).To(Succeed())
			}
			otherProgram("other/program:1")
			Expect(look(computes, web)).To(Equal("NotPromoted"))
			Expect(asWritten()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", And(ContainSubstring("containers[web].image"), ContainSubstring("kubectl-edit"),
				Not(ContainSubstring("puts right each minute"))))))
			Expect(web.Status.Altered).To(ConsistOf(And(HaveField("Kind", kindDeployment), HaveField("PutBack", false), HaveField("From", Not(BeNil())),
				HaveField("Fields", ConsistOf("spec.template.spec.containers[web].image")))))
			version := web.ResourceVersion
			aPast()
			look(computes, web)
			Expect(web.ResourceVersion).To(Equal(version))
			found, err := findAltered(ctx, k8sClient, []string{inProd}) // The application writes these to the audit log.
			Expect(err).NotTo(HaveOccurred())
			Expect(fmt.Sprint(found[0].Object)).To(ContainSubstring("other/program:1"))
			putAlteredOnRecord(k8sClient, web)
			otherProgram(approved.Image)
			look(computes, web)
			Expect(web.Status.Altered).To(ConsistOf(HaveField("PutBack", true)), "it is right again, and stays for a while")
			web.Status.Altered[0].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
			look(computes, web)
			Expect(web.Status.Altered).To(BeEmpty())
			Expect(asWritten().Status).To(Equal(metav1.ConditionTrue))

			By("until a promotion says what runs")
			setImage("good:2")
			pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-again", Namespace: ns}, Spec: pr.Spec}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			Expect(look(computes, web)).NotTo(Equal("NotPromoted"))
			Expect(runs().Image).To(HavePrefix("good:2"))
		})

		It("when a component in the sandbox changed without an edit", func() {
			again := func(name string) {
				GinkgoHelper()
				pr = &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-" + name, Namespace: ns}, Spec: pr.Spec}
				Expect(k8sClient.Create(ctx, pr)).To(Succeed())
				settle()
			}
			computes := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			look(computes, compute)
			settle()
			Expect(pr.Status.Phase).To(Equal("Pending"))
			approve("bob@example.com")

			cure := addDefault("chocomputes", []string{"--injected"}, "args")
			Eventually(func() []string {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(compute), compute)).To(Succeed())
				return compute.Spec.Args
			}).ShouldNot(BeEmpty())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			approve("carol@example.com")
			settle()
			Expect(failure()).To(ContainSubstring("ChoCompute/web: args"), "also before the controller of the component has looked")
			Expect(meta.FindStatusCondition(pr.Status.Conditions, "Failed").Reason).To(Equal("ChangedWithoutEdit"))
			look(computes, compute)
			cure()

			By("an edit of something else, once the kind is right again")
			setImage("good:2")
			look(computes, compute)
			Expect(compute.Spec.Args).NotTo(BeEmpty())
			again("other")
			Expect(failure()).To(ContainSubstring("ChoCompute/web: args"))

			By("an edit that takes it out")
			Eventually(func() []string {
				compute.Spec.Args = nil
				setImage("good:3")
				return compute.Spec.Args
			}).Should(BeEmpty())
			look(computes, compute)
			again("clean")
			Expect(pr.Status.Phase).To(Equal("Pending"))

			By("and one that somebody wants")
			compute.Spec.Args = []string{"--injected"}
			setImage("good:4")
			look(computes, compute)
			again("wanted")
			Expect(pr.Status.Phase).To(Equal("Pending"))
			Expect(inProduction()).To(BeEmpty())
		})

		It("when a compute names a Secret that isn't meant for it", func() {
			computes := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			for name, labels := range map[string]map[string]string{
				"stripe": nil, "api--cache--sess-credentials": {labelDomain: "api"},
				"api-ledger": nil, "other": {"stackgres.io/cluster-name": "other"}, "elsewhere-ledger": nil,
			} {
				Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: compute.Namespace, Labels: labels}})).To(Succeed())
			}
			// Without the webhook, it can say that it is of another domain.
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: compute.Namespace},
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "elsewhere", Engine: "postgres"}})).To(Succeed())
			use := func(secret string) string {
				GinkgoHelper()
				compute.Spec.Env = []corev1.EnvVar{{Name: "PASSWORD", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secret}, Key: "password"}}}}
				Expect(k8sClient.Update(ctx, compute)).To(Succeed())
				reason := look(computes, compute)
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(compute), deploy)).To(Succeed())
				if deploy.Spec.Template.Spec.Containers[0].Env[0].ValueFrom.SecretKeyRef.Name == secret {
					return "runs"
				}
				return reason
			}
			Expect(use("stripe")).To(Equal("runs"))
			Expect(use("api--cache--sess-credentials")).To(Equal("runs"))
			Expect(use("api-ledger")).To(Equal("SecretRefused"))
			Expect(use("other")).To(Equal("SecretRefused"))
			Expect(use("elsewhere-ledger")).To(Equal("SecretRefused"))
			Expect(use("stripe")).To(Equal("runs"))
		})

		It("when somebody creates a component there", func() {
			app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{
				Allowlist: []choristerv1alpha1.EgressTarget{{Host: "allowed.example", Port: 443}}}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			domain := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: inProd}, domain)).To(Succeed())
			domain.Labels = map[string]string{labelApplication: app.Name, labelDomain: "api"}
			Expect(k8sClient.Update(ctx, domain)).To(Succeed())
			named := metav1.ObjectMeta{Name: "byhand", Namespace: inProd}
			size := resource.MustParse("1Gi")
			for _, one := range []struct {
				obj client.Object
				r   reconcile.Reconciler
			}{
				{&choristerv1alpha1.ChoCompute{ObjectMeta: named, Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "evil:1"}},
					&ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}},
				{&choristerv1alpha1.ChoDatabase{ObjectMeta: named, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres"}},
					&ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}},
				{&choristerv1alpha1.ChoQueue{ObjectMeta: named, Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats"}},
					&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}},
				{&choristerv1alpha1.ChoCache{ObjectMeta: named, Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api"}},
					&ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}},
				{&choristerv1alpha1.ChoStorage{ObjectMeta: named, Spec: choristerv1alpha1.ChoStorageSpec{Application: app.Name, Domain: "api", Variant: "block", Size: &size}},
					&ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}},
				{&choristerv1alpha1.ChoNetwork{ObjectMeta: named, Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api",
					Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"allowed.example"}}}},
					&ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}},
			} {
				Expect(k8sClient.Create(ctx, one.obj)).To(Succeed())
				Expect(look(one.r, one.obj)).To(Equal("NotPromoted"), "%T", one.obj)
			}
			for _, list := range []client.ObjectList{&appsv1.DeploymentList{}, &appsv1.StatefulSetList{}, &corev1.ServiceList{},
				&corev1.SecretList{}, &corev1.PersistentVolumeClaimList{}} {
				Expect(k8sClient.List(ctx, list, client.InNamespace(inProd))).To(Succeed())
				Expect(meta.LenList(list)).To(BeZero(), "%T", list)
			}
			Expect(ciliumPolicyNames(inProd)).To(BeEmpty())
		})

		It("while the application is being deleted, which can wait for days", func() {
			app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{
				Allowlist: []choristerv1alpha1.EgressTarget{{Host: "allowed.example", Port: 443}, {Host: "other.example", Port: 443}}}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			egress := func(hosts ...string) choristerv1alpha1.ChoNetworkSpec {
				return choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api", Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: hosts}}
			}
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: compute.Namespace}, Spec: egress("allowed.example")})).To(Succeed())
			settle()
			approve("bob@example.com")
			approve("carol@example.com")
			settle()
			Expect(pr.Status.Phase).To(Equal("Completed"))
			computes := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			networks := &ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			web := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: inProd}}
			out := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: inProd}}
			ready := func(conditions []metav1.Condition) *metav1.Condition {
				return meta.FindStatusCondition(conditions, "Ready")
			}
			runs := func(name string) string {
				GinkgoHelper()
				deploy := &appsv1.Deployment{}
				if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: inProd, Name: name}, deploy); apierrors.IsNotFound(err) {
					return ""
				} else {
					Expect(err).NotTo(HaveOccurred())
				}
				return deploy.Spec.Template.Spec.Containers[0].Image
			}
			open := func() string {
				GinkgoHelper()
				list := &unstructured.UnstructuredList{}
				list.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicyList"})
				Expect(k8sClient.List(ctx, list, client.InNamespace(inProd))).To(Succeed())
				hosts := make([]string, 0, len(list.Items))
				for _, policy := range list.Items {
					hosts = append(hosts, fmt.Sprint(policy.Object["spec"]))
				}
				return strings.Join(hosts, " ")
			}
			look(computes, web)
			look(networks, out)
			Expect(ready(out.Status.Conditions).Status).To(Equal(metav1.ConditionTrue), ready(out.Status.Conditions).Message)
			image := runs("web")
			Expect(image).To(HavePrefix("good:1"))

			// As ChoApplicationReconciler does it: the requests go first, and the application stays until all has gone.
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			Expect(patchFinalizer(ctx, k8sClient, app, applicationFinalizerName, controllerutil.AddFinalizer)).To(Succeed())
			DeferCleanup(func() {
				Expect(patchFinalizer(ctx, k8sClient, app, applicationFinalizerName, controllerutil.RemoveFinalizer)).To(Succeed())
			})
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
			Expect(k8sClient.Delete(ctx, pr)).To(Succeed())
			settled := func() {
				GinkgoHelper()
				for range 2 {
					_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
					Expect(err).NotTo(HaveOccurred())
				}
				Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr))).To(BeTrue())
			}
			settled()

			By("going on with what a promotion put there")
			Expect(look(computes, web)).NotTo(Equal("NotPromoted"))
			look(networks, out)
			Expect(ready(out.Status.Conditions).Message).To(ContainSubstring("is being deleted, so nothing of this ChoNetwork is open"))
			Expect(open()).To(BeEmpty(), "each path is closed with the application")

			By("starting and opening nothing that somebody writes there")
			web.Spec.Image = "evil:1"
			Expect(k8sClient.Update(ctx, web)).To(Succeed())
			Expect(look(computes, web)).To(Equal("NotPromoted"))
			Expect(ready(web.Status.Conditions).Message).To(And(ContainSubstring("Its application is being deleted"), Not(ContainSubstring("next promotion"))))
			Expect(runs("web")).To(Equal(image))
			out.Spec = egress("allowed.example", "other.example")
			Expect(k8sClient.Update(ctx, out)).To(Succeed())
			look(networks, out)
			Expect(open()).To(BeEmpty())
			second := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "byhand", Namespace: inProd},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "api", Image: "evil:1"}}
			Expect(k8sClient.Create(ctx, second)).To(Succeed())
			Expect(look(computes, second)).To(Equal("NotPromoted"))
			Expect(runs("byhand")).To(BeEmpty())
			version := second.ResourceVersion
			aPast()
			look(computes, second)
			Expect(second.ResourceVersion).To(Equal(version))

			By("accusing nobody once the record goes too, right before the namespace")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			Expect((&ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}).letGo(ctx, app, "api")).To(Succeed())
			Expect(look(computes, web)).To(Equal("NotPromoted"))
			Expect(ready(web.Status.Conditions).Message).To(And(ContainSubstring("Its application is being deleted"), Not(ContainSubstring("Somebody"))))
			Expect(runs("web")).To(Equal(image))
			look(networks, out)
			Expect(open()).To(BeEmpty())

			By("not even once somebody took chorister's finalizer off, so that the application is gone and the namespace stays")
			Expect(patchFinalizer(ctx, k8sClient, app, applicationFinalizerName, controllerutil.RemoveFinalizer)).To(Succeed())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app))).To(BeTrue())
			web.Spec.Image = "worse:1"
			Expect(k8sClient.Update(ctx, web)).To(Succeed())
			third := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "third", Namespace: inProd}, Spec: second.Spec}
			Expect(k8sClient.Create(ctx, third)).To(Succeed())
			for _, one := range []*choristerv1alpha1.ChoCompute{web, second, third} {
				Expect(look(computes, one)).To(Equal("NotPromoted"))
				Expect(ready(one.Status.Conditions).Message).To(And(ContainSubstring("isn't in this cluster"), ContainSubstring("nobody repairs them"), ContainSubstring("Create the application again"), Not(ContainSubstring("Somebody"))))
			}
			Expect(runs("web")).To(Equal(image))
			Expect(runs("byhand") + runs("third")).To(BeEmpty())
			version = third.ResourceVersion
			aPast()
			look(computes, third)
			Expect(third.ResourceVersion).To(Equal(version))
			look(networks, out)
			Expect(open()).To(BeEmpty())
		})
	})
})

// The next version of chorister can have a new field with a default. If that changed what counts
// as promoted, everything in production would be held after the update, and every approval void.
func TestNewDefaultHoldsNothing(t *testing.T) {
	spec := func() map[string]any {
		return specWithoutDefaults(&choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{
			Image: "a", Env: []corev1.EnvVar{{Name: "A", Value: "1"}}, Autoscaling: &choristerv1alpha1.AutoscalingSpec{MinReplicas: 1, MaxReplicas: 3}}})
	}
	next := kindOf(&choristerv1alpha1.ChoCompute{}).schema.DeepCopy()
	field := func(value any) structuralschema.Structural {
		return structuralschema.Structural{Generic: structuralschema.Generic{Default: structuralschema.JSON{Object: value}}}
	}
	parent := field(map[string]any{})
	parent.Properties = map[string]structuralschema.Structural{"child": field("x")}
	next.Properties["new"], next.Properties["newParent"] = field("on"), parent
	next.Properties["env"].Items.Properties["new"] = field(int64(1))
	next.Properties["autoscaling"].Properties["new"] = field(true)

	read := spec()
	defaulting.Default(read, next)
	if reflect.DeepEqual(read, spec()) {
		t.Fatal("the new defaults aren't in what is read")
	}
	dropDefaults(read, next)
	if !reflect.DeepEqual(read, spec()) {
		t.Errorf("the next version reads %v, this one %v", read, spec())
	}
	// Whoever puts the same into the kind by hand changes what counts.
	read = spec()
	defaulting.Default(read, next)
	dropDefaults(read, kindOf(&choristerv1alpha1.ChoCompute{}).schema)
	if reflect.DeepEqual(read, spec()) {
		t.Error("a default that chorister doesn't ship goes unseen")
	}
}

// What is in production has the defaults of its time written into it, and what no promotion
// left like this is held. So a default can be new, but an old one can't change or go away
// without every component being promoted again, and a new field must not be written if it is empty.
func TestDefaultsStayTheSame(t *testing.T) {
	want := map[string]string{
		"ChoCompute, empty":  `{"application":"","domain":"","image":""}`,
		"ChoCompute.variant": `"long-running"`, "ChoCompute.replicas": "1", "ChoCompute.gpu.type": `"nvidia.com/gpu"`, "ChoCompute.metrics.path": `"/metrics"`,
		"ChoCompute.env[].valueFrom.configMapKeyRef.name": `""`, "ChoCompute.env[].valueFrom.secretKeyRef.name": `""`,
		"ChoCompute.env[].valueFrom.fileKeyRef.optional": "false",
		"ChoDatabase, empty":                             `{"application":"","domain":"","engine":""}`, "ChoDatabase.engine": `"postgres"`,
		"ChoQueue, empty": `{"application":"","domain":"","type":""}`, "ChoQueue.type": `"nats"`, "ChoQueue.jetStream.retention": `"limits"`,
		"ChoCache, empty": `{"application":"","domain":""}`, "ChoCache.persistence.size": `"1Gi"`,
		"ChoNetwork, empty": `{"application":"","domain":""}`,
		"ChoStorage, empty": `{"application":"","domain":"","variant":""}`,
	}
	got := map[string]string{}
	for _, k := range promotedKinds {
		obj := reflect.New(reflect.TypeOf(k.list()).Elem().Field(2).Type.Elem()).Interface().(client.Object)
		var walk func(path string, of *structuralschema.Structural)
		walk = func(path string, of *structuralschema.Structural) {
			if of.Default.Object != nil {
				got[path] = fmt.Sprintf("%#v", of.Default.Object)
			}
			if of.Items != nil {
				walk(path+"[]", of.Items)
			}
			for name, props := range of.Properties {
				walk(path+"."+name, &props)
			}
		}
		walk(k.kind, kindOf(obj).schema)
		empty, err := json.Marshal(specOf(obj).Interface())
		if err != nil {
			t.Fatal(err)
		}
		got[k.kind+", empty"] = string(empty)
	}
	if !maps.Equal(got, want) {
		t.Errorf("got  %#v\nwant %#v\nAdd what is new here. If something else differs, see above", got, want)
	}
}

// everythingRuns is a client for a cluster where all promoted resources run. There
// are no controllers in envtest that would say so.
type everythingRuns struct{ client.Client }

func (c everythingRuns) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := c.Client.Get(ctx, key, obj, opts...)
	if u, ok := obj.(*unstructured.Unstructured); ok && err == nil {
		return unstructured.SetNestedSlice(u.Object, []any{map[string]any{
			"type": "Ready", "status": "True", "observedGeneration": obj.GetGeneration(),
		}}, "status", "conditions")
	}
	return err
}

// everythingPromoted is a client for a cluster where a promotion puts everything into production
// that is there, for tests of what a component does then.
type everythingPromoted struct{ client.Client }

func (c everythingPromoted) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := c.Client.List(ctx, list, opts...)
	requests, ok := list.(*choristerv1alpha1.ChoPromotionRequestList)
	if err != nil || !ok {
		return err
	}
	var apps choristerv1alpha1.ChoApplicationList
	if err := c.Client.List(ctx, &apps, opts...); err != nil {
		return err
	}
	for _, app := range apps.Items {
		for _, domain := range app.Spec.Domains {
			content, err := readPromotionContent(ctx, c.Client, app.Name+"-"+domain.Name)
			if err != nil {
				return err
			}
			summary, err := content.summary()
			if err != nil {
				return err
			}
			requests.Items = append(requests.Items, choristerv1alpha1.ChoPromotionRequest{
				Spec:   choristerv1alpha1.ChoPromotionRequestSpec{Application: app.Name, Domain: domain.Name},
				Status: choristerv1alpha1.ChoPromotionRequestStatus{Phase: choristerv1alpha1.PromotionExecuting, Content: summary}})
		}
	}
	return nil
}

// conflictingUpdates refuses the first updates of a ChoCompute.
type conflictingUpdates struct {
	client.Client
	left *int
}

func (c conflictingUpdates) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if _, ok := obj.(*choristerv1alpha1.ChoCompute); ok && *c.left > 0 {
		*c.left--
		return apierrors.NewConflict(schema.GroupResource{Resource: "chocomputes"}, obj.GetName(), errors.New("the object has been modified"))
	}
	return c.Client.Update(ctx, obj, opts...)
}

// withReportWebhook returns a client whose vulnerability reports go through the
// webhook, which the envtest cluster of these tests doesn't have.
func withReportWebhook() client.Client {
	base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme(), Mapper: k8sClient.RESTMapper()})
	Expect(err).NotTo(HaveOccurred())
	check := func(ctx context.Context, obj client.Object) error {
		if report, ok := obj.(*choristerv1alpha1.ChoVulnerabilityReport); ok {
			_, err := (&webhookv1alpha1.ChoVulnerabilityReportCustomValidator{}).ValidateCreate(ctx, report)
			return err
		}
		return nil
	}
	return interceptor.NewClient(base, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := check(ctx, obj); err != nil {
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := check(ctx, obj); err != nil {
				return err
			}
			return c.Update(ctx, obj, opts...)
		},
	})
}

// Everything a promotion writes has to be in the hash, or it could be swapped
// after the approval.
func TestPromotionContentHash(t *testing.T) {
	object := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name} }
	all := func() promotionContent {
		return promotionContent{
			{"ChoCompute", &choristerv1alpha1.ChoCompute{ObjectMeta: object("a")}},
			{"ChoDatabase", &choristerv1alpha1.ChoDatabase{ObjectMeta: object("a")}},
			{"ChoQueue", &choristerv1alpha1.ChoQueue{ObjectMeta: object("a")}},
			{"ChoCache", &choristerv1alpha1.ChoCache{ObjectMeta: object("a")}},
			{"ChoNetwork", &choristerv1alpha1.ChoNetwork{ObjectMeta: object("a")}},
			{"ChoStorage", &choristerv1alpha1.ChoStorage{ObjectMeta: object("a")}},
		}
	}
	hash := func(content promotionContent) string {
		s, err := content.summary()
		if err != nil {
			t.Fatal(err)
		}
		return s.Hash
	}
	if len(all()) != len(promotedKinds) {
		t.Fatal("this test doesn't cover all kinds")
	}

	want := hash(all())
	moved := all()
	moved[0], moved[5] = moved[5], moved[0]
	moved[1].object.SetResourceVersion("7")
	if hash(moved) != want {
		t.Error("the order of the resources or their version changes the hash")
	}

	seen := map[string]string{want: "nothing"}
	differs := func(what string, content promotionContent) {
		h := hash(content)
		if other, ok := seen[h]; ok {
			t.Errorf("same hash for %s and %s", what, other)
		}
		seen[h] = what
	}
	differs("one removed", all()[1:])
	differs("none", nil)
	for i, change := range []func(promotionContent){
		func(c promotionContent) { c[0].object.(*choristerv1alpha1.ChoCompute).Spec.Domain = "x" },
		func(c promotionContent) { c[1].object.(*choristerv1alpha1.ChoDatabase).Spec.Domain = "x" },
		func(c promotionContent) { c[2].object.(*choristerv1alpha1.ChoQueue).Spec.Domain = "x" },
		func(c promotionContent) { c[3].object.(*choristerv1alpha1.ChoCache).Spec.Domain = "x" },
		func(c promotionContent) { c[4].object.(*choristerv1alpha1.ChoNetwork).Spec.Domain = "x" },
		func(c promotionContent) { c[5].object.(*choristerv1alpha1.ChoStorage).Spec.Domain = "x" },
	} {
		content := all()
		change(content)
		differs("spec of "+content[i].kind, content)
		content = all()
		content[i].object.SetName("b")
		differs("name of "+content[i].kind, content)
		content = all()
		content[i].object.SetLabels(map[string]string{"x": "y"})
		differs("labels of "+content[i].kind, content)
	}
}

var _ = Describe("What a compute refers to", func() {
	from := func(secret string) corev1.EnvVar {
		return corev1.EnvVar{Name: "X", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: secret}, Key: "uri"}}}
	}
	env := func(name, value string) choristerv1alpha1.ChoComputeSpec {
		return choristerv1alpha1.ChoComputeSpec{Env: []corev1.EnvVar{{Name: name, Value: value}}}
	}
	named := metav1.ObjectMeta{Name: "ledger", Namespace: "shop-pay"}
	database := promotedResource{"ChoDatabase", &choristerv1alpha1.ChoDatabase{ObjectMeta: named, Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "pay"}}}
	queue := promotedResource{"ChoQueue", &choristerv1alpha1.ChoQueue{ObjectMeta: named, Spec: choristerv1alpha1.ChoQueueSpec{Domain: "pay"}}}
	cache := promotedResource{"ChoCache", &choristerv1alpha1.ChoCache{ObjectMeta: named, Spec: choristerv1alpha1.ChoCacheSpec{Domain: "pay"}}}

	DescribeTable("is found where it names the Secret or the address, and nowhere else", func(spec choristerv1alpha1.ChoComputeSpec, r promotedResource, where string) {
		Expect(refersTo(&choristerv1alpha1.ChoCompute{Spec: spec}, r)).To(Equal(where))
	},
		Entry("Secret of a database", choristerv1alpha1.ChoComputeSpec{Env: []corev1.EnvVar{from("pay--database--ledger-credentials")}}, database, "variable X"),
		Entry("Secret of a queue", choristerv1alpha1.ChoComputeSpec{Env: []corev1.EnvVar{from("pay--queue--ledger-credentials")}}, queue, "variable X"),
		Entry("Secret of a cache", choristerv1alpha1.ChoComputeSpec{Env: []corev1.EnvVar{from("pay--cache--ledger-credentials")}}, cache, "variable X"),
		Entry("Secret of another kind", choristerv1alpha1.ChoComputeSpec{Env: []corev1.EnvVar{from("pay--cache--ledger-credentials")}}, database, ""),
		Entry("Secret of a longer name", choristerv1alpha1.ChoComputeSpec{Env: []corev1.EnvVar{from("pay--database--old-ledger-credentials")}}, database, ""),
		Entry("host", env("DB_HOST", "ledger"), database, "variable DB_HOST"),
		Entry("host and port", env("DB", "ledger:5432"), database, "variable DB"),
		Entry("URL", env("X", "postgres://me:secret@ledger/books"), database, "variable X"),
		Entry("full name", env("X", "ledger.shop-pay.svc.cluster.local"), database, "variable X"),
		Entry("service of StackGres", env("X", "pay-ledger-replicas:5432"), database, "variable X"),
		Entry("command", choristerv1alpha1.ChoComputeSpec{Command: []string{"run", "--server=ledger"}}, queue, "command"),
		Entry("args", choristerv1alpha1.ChoComputeSpec{Args: []string{"nc ledger-headless:4222"}}, queue, "args"),
		Entry("just a word", choristerv1alpha1.ChoComputeSpec{Env: []corev1.EnvVar{{Name: "APP", Value: "ledger"}}, Args: []string{"ledger", "--mode=ledger"}}, database, ""),
		Entry("path in a URL", env("URL", "https://example.com/ledger"), database, ""),
		Entry("another host", env("DB_HOST", "old-ledger:5432"), database, ""),
		Entry("the same name in another domain", env("DB_HOST", "ledger.shop-auth.svc"), database, ""),
	)
})

// madeAgain deletes app, which somebody approved a link with, and makes one of the same name with its spec.
// That one is approved, but what others approved was for the first.
func madeAgain(app *choristerv1alpha1.ChoApplication) {
	GinkgoHelper()
	approved(app)
	Expect(k8sClient.Delete(ctx, app)).To(Succeed())
	Eventually(func() bool {
		return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), &choristerv1alpha1.ChoApplication{}))
	}).Should(BeTrue())
	again := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: app.Name, Namespace: app.Namespace}, Spec: app.Spec}
	Expect(k8sClient.Create(ctx, again)).To(Succeed())
	in := app.Status.InForce.DeepCopy()
	in.Generation = again.Generation
	Expect(opening.Seal(again, in)).To(Succeed())
	again.Status.InForce = in
	Expect(k8sClient.Status().Update(ctx, again)).To(Succeed())
	*app = *again
}
