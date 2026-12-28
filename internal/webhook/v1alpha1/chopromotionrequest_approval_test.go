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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// These are plain go tests (not part of the envtest ginkgo suite): they
// exercise the approval-integrity rules of the ChoPromotionRequest validator
// directly, with the authenticated admission user injected via context.

const approvalTestNS = "cho-system"

func approvalCtx(username string) context.Context {
	return userCtx(authenticationv1.UserInfo{Username: username})
}

// controllerCtx is that of chorister's own pod.
func controllerCtx(username string) context.Context {
	return userCtx(authenticationv1.UserInfo{Username: username, Extra: map[string]authenticationv1.ExtraValue{podOfToken: {"chorister-0"}}})
}

func userCtx(user authenticationv1.UserInfo) context.Context {
	return admission.NewContextWithRequest(context.Background(), admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			UserInfo: user,
		},
	})
}

func approvalValidator(t *testing.T, memberships ...*choristerv1alpha1.ChoDomainMembership) *ChoPromotionRequestCustomValidator {
	t.Helper()
	s := runtime.NewScheme()
	if err := errors.Join(choristerv1alpha1.AddToScheme(s), corev1.AddToScheme(s)); err != nil {
		t.Fatal(err)
	}
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "myproduct", Namespace: approvalTestNS}}
	app.Spec.Policy.Promotion.AllowedRoles = []string{"domain-admin", "org-admin"}
	b := fake.NewClientBuilder().WithScheme(s).WithObjects(app)
	for _, m := range memberships {
		b = b.WithObjects(m)
	}
	return &ChoPromotionRequestCustomValidator{Client: b.Build()}
}

func approvalPR(approvals ...choristerv1alpha1.PromotionApproval) *choristerv1alpha1.ChoPromotionRequest {
	pr := &choristerv1alpha1.ChoPromotionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-1", Namespace: approvalTestNS},
		Spec: choristerv1alpha1.ChoPromotionRequestSpec{
			Application: "myproduct",
			Domain:      "payments",
			Sandbox:     "alice",
			RequestedBy: "requester@chorister.dev",
		},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{
			Phase:     "Pending",
			Content:   &choristerv1alpha1.PromotionContent{Hash: "abc"},
			Approvals: approvals,
		},
	}
	vouch.Use([]byte("the key of the tests"))
	approval.SealContent(pr)
	metav1.SetMetaDataAnnotation(&pr.ObjectMeta, approval.AskedAnnotation, approval.AskedNote(pr, pr.Spec.RequestedBy))
	return pr
}

func approverMembership(identity, role string) *choristerv1alpha1.ChoDomainMembership {
	m := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m-" + identity, Namespace: approvalTestNS},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct",
			Domain:      "payments",
			Identity:    identity,
			Role:        role,
		},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Audited: &choristerv1alpha1.AuditedState{}},
	}
	vouch.Use([]byte("the key of the tests"))
	metav1.SetMetaDataAnnotation(&m.ObjectMeta, approval.WrittenAnnotation, approval.WrittenNote(nil, m, "admin@chorister.dev"))
	return m
}

// sealed is pr with the seals that the first webhook puts on.
func sealed(t *testing.T, v *ChoPromotionRequestCustomValidator, pr *choristerv1alpha1.ChoPromotionRequest) *choristerv1alpha1.ChoPromotionRequest {
	t.Helper()
	vouch.Use([]byte("the key of the tests"))
	for i := range pr.Status.Approvals {
		if err := approval.Seal(context.Background(), v.Client, pr, &pr.Status.Approvals[i]); err != nil {
			t.Fatal(err)
		}
	}
	if pr.Status.Rejection != nil {
		approval.SealRejection(pr)
	}
	return pr
}

// Whoever asks or approves while the domain is isolated hears it at once: the controller would let it fail afterwards. A member
// can't read the application, so chorister promote doesn't know. The fake client stands for the API server.
func TestIsolatedDomainTakesNoPromotion(t *testing.T) {
	const bob, requester = "bob@chorister.dev", "requester@chorister.dev"
	v := approvalValidator(t, approverMembership(bob, "domain-admin"))
	try := func(what, want string) {
		t.Helper()
		asked := approvalPR()
		asked.Status = choristerv1alpha1.ChoPromotionRequestStatus{}
		_, asking := v.ValidateCreate(approvalCtx(requester), asked)
		approved := sealed(t, v, approvalPR(choristerv1alpha1.PromotionApproval{Approver: bob, Role: "domain-admin", ApprovedAt: metav1.Now()}))
		_, approving := v.ValidateUpdate(approvalCtx(bob), approvalPR(), approved)
		for did, err := range map[string]error{"asked": asking, "approved": approving} {
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s, %s: want %q, got %v", what, did, want, err)
			}
		}
	}
	isolate := func(domain string) {
		t.Helper()
		app := &choristerv1alpha1.ChoApplication{}
		if err := v.Client.Get(context.Background(), client.ObjectKey{Namespace: approvalTestNS, Name: "myproduct"}, app); err != nil {
			t.Fatal(err)
		}
		app.Annotations = nil
		if domain != "" {
			app.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + domain: "true"}
		}
		if err := v.Client.Update(context.Background(), app); err != nil {
			t.Fatal(err)
		}
	}
	try("open", "")
	isolate("payments")
	try("isolated", `domain "payments" is isolated, so nothing gets into its production`)
	rejected := approvalPR()
	rejected.Status.Phase = choristerv1alpha1.PromotionRejected
	rejected.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: bob, Role: "domain-admin", RejectedAt: metav1.Now()}
	if _, err := v.ValidateUpdate(approvalCtx(bob), approvalPR(), sealed(t, v, rejected)); err != nil {
		t.Errorf("a rejection does no harm: %v", err)
	}
	isolate("orders")
	try("another domain is isolated", "")
	isolate("")
	try("open again", "")
}

// Whoever approves a request that has ended hears why it did.
func TestApprovalOfAnEndedRequestSaysWhy(t *testing.T) {
	const bob = "bob@chorister.dev"
	v := approvalValidator(t, approverMembership(bob, "domain-admin"))
	end := func(pr *choristerv1alpha1.ChoPromotionRequest) *choristerv1alpha1.ChoPromotionRequest {
		pr.Status.Phase = choristerv1alpha1.PromotionFailed
		pr.Status.Conditions = []metav1.Condition{{Type: "Failed", Status: metav1.ConditionTrue, Reason: "SandboxChanged",
			Message: "The sandbox changed after the request, ask again"}}
		return pr
	}
	approved := end(approvalPR(choristerv1alpha1.PromotionApproval{Approver: bob, Role: "domain-admin", ApprovedAt: metav1.Now()}))
	_, err := v.ValidateUpdate(approvalCtx(bob), end(approvalPR()), approved)
	if err == nil || !strings.Contains(err.Error(), "The sandbox changed after the request, ask again") {
		t.Errorf("want the reason, got %v", err)
	}
}

// The seal stands for everything the validator checks, also while somebody has switched the
// validator off. And the validator lets nothing through that the controller wouldn't count.
func TestDecisionSealer(t *testing.T) {
	const bob, mallory = "bob@chorister.dev", "mallory@chorister.dev"
	v := approvalValidator(t, approverMembership(bob, "domain-admin"))
	vouch.Use([]byte("the key of the tests"))
	handler := &decisionSealer{validator: v, decoder: admission.NewDecoder(v.Client.Scheme())}
	before := approvalPR()
	approved := approvalPR(choristerv1alpha1.PromotionApproval{Approver: bob, Role: "domain-admin", ApprovedAt: metav1.Now(), Seal: "made up"})
	rejected := approvalPR()
	rejected.Status.Phase = choristerv1alpha1.PromotionRejected
	rejected.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: bob, Role: "domain-admin", RejectedAt: metav1.Now()}
	for name, pr := range map[string]*choristerv1alpha1.ChoPromotionRequest{"approval": approved, "rejection": rejected} {
		if _, err := v.ValidateUpdate(approvalCtx(bob), before, pr); err == nil || !strings.Contains(err.Error(), "did not seal") {
			t.Errorf("%s without a seal: want a refusal that says so, got %v", name, err)
		}
		request := func(user string) admission.Request {
			raw := func(o *choristerv1alpha1.ChoPromotionRequest) runtime.RawExtension {
				data, err := json.Marshal(o)
				if err != nil {
					t.Fatal(err)
				}
				return runtime.RawExtension{Raw: data}
			}
			return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{SubResource: "status", Operation: admissionv1.Update,
				UserInfo: authenticationv1.UserInfo{Username: user}, OldObject: raw(before), Object: raw(pr)}}
		}
		if got := handler.Handle(context.Background(), request(mallory)); got.Allowed || len(got.Patches) > 0 {
			t.Errorf("sealed an %s in somebody else's name: %+v", name, got)
		}
		if got := handler.Handle(context.Background(), request(bob)); !got.Allowed || len(got.Patches) == 0 {
			t.Errorf("no seal on an %s by the person named: %+v", name, got)
		}
		dry := request(bob)
		dry.DryRun = ptr.To(true)
		if got := handler.Handle(context.Background(), dry); !got.Allowed || len(got.Patches) == 0 || got.Patches[len(got.Patches)-1].Value != dryRunSeal {
			t.Errorf("a dry run of an %s: %+v", name, got)
		}
		if _, err := v.ValidateUpdate(approvalCtx(bob), before, sealed(t, v, pr)); err != nil {
			t.Errorf("refused a sealed %s: %v", name, err)
		}
	}
}

func TestApprovalWebhook_AcceptsSelfRecordedApprovalWithMembership(t *testing.T) {
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "domain-admin"))
	oldPR := approvalPR()
	newPR := approvalPR(choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), oldPR, sealed(t, v, newPR)); err != nil {
		t.Fatalf("expected approval to be accepted, got: %v", err)
	}
}

// An approval stands for what the sandbox held at the time of the request. Until
// the controller has recorded that, there is nothing to approve.
func TestApprovalWebhook_RejectsApprovalOfUnknownContent(t *testing.T) {
	const bob = "bob@chorister.dev"
	v := approvalValidator(t, approverMembership(bob, "domain-admin"))
	mine := choristerv1alpha1.PromotionApproval{Approver: bob, Role: "domain-admin", ApprovedAt: metav1.Now()}

	unknown, approved := approvalPR(), approvalPR(mine)
	unknown.Status.Content, approved.Status.Content = nil, nil
	if _, err := v.ValidateUpdate(approvalCtx(bob), unknown, approved); err == nil {
		t.Error("approved a request that doesn't say what it covers")
	}
	if _, err := v.ValidateUpdate(approvalCtx(bob), unknown, approvalPR(mine)); err == nil {
		t.Error("an approver said what the request covers")
	}
	swapped := approvalPR(mine)
	swapped.Status.Content.Hash = "def"
	if _, err := v.ValidateUpdate(approvalCtx(bob), approvalPR(), swapped); err == nil {
		t.Error("an approver changed what the request covers")
	}
}

func TestApprovalWebhook_RejectsApprovalNamingAnotherUser(t *testing.T) {
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "domain-admin"))
	oldPR := approvalPR()
	newPR := approvalPR(choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("mallory@chorister.dev"), oldPR, newPR); err == nil {
		t.Fatal("an approval naming a different user than the authenticated caller must be rejected")
	}
}

func TestApprovalWebhook_RejectsRoleWithoutMembership(t *testing.T) {
	// bob holds only developer; the approval claims org-admin.
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "developer"))
	oldPR := approvalPR()
	newPR := approvalPR(choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "org-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), oldPR, newPR); err == nil {
		t.Fatal("a claimed role not granted by any membership must be rejected")
	}
}

// What is there and has another port would wait for an approval, and then open nothing.
func TestAWayOnTheWrongPortIsRefused(t *testing.T) {
	c := approvalValidator(t).Client
	v := &ChoApplicationCustomValidator{Reader: c, APIReader: c}
	at := func(name, namespace string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: namespace}
	}
	shop := func(service string, port int) *choristerv1alpha1.ChoApplication {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: at("shop", approvalTestNS)}
		app.Spec.Policy.Compliance = "essential"
		app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "pay", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"ledger", "hot", "api"}, Port: port}},
			{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "pay", Services: []string{service}, Port: port}}}}
		return app
	}
	if _, err := v.ValidateCreate(t.Context(), shop("ledger", 5555)); err != nil {
		t.Errorf("nobody knows yet what it is: %v", err)
	}
	bank := &choristerv1alpha1.ChoApplication{ObjectMeta: at("bank", approvalTestNS)}
	bank.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "api", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"main"}, Port: 5555}}}
	for _, object := range []client.Object{&choristerv1alpha1.ChoDatabase{ObjectMeta: at("ledger", "shop-pay")}, &choristerv1alpha1.ChoCache{ObjectMeta: at("hot", "shop-pay-sandbox-ann")},
		&choristerv1alpha1.ChoDatabase{ObjectMeta: at("main", "bank-api")}, bank} {
		if err := c.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
	}
	for service, want := range map[string]string{
		"ledger": `service "ledger", which is a ChoDatabase, on port 5555: that kind is supplied on port 5432 only`,
		"hot":    `service "hot", which is a ChoCache, on port 5555: that kind is supplied on port 6379 only`,
	} {
		app := shop(service, 5555)
		for how, before := range map[string]*choristerv1alpha1.ChoApplication{"new": nil, "an edit": shop("api", 5555)} {
			warnings, err := v.ValidateCreate(t.Context(), app)
			if before != nil {
				warnings, err = v.ValidateUpdate(t.Context(), before, app)
			}
			if service == "hot" { // only in ann's sandbox, which stops nobody else
				if i := slices.IndexFunc(warnings, func(w string) bool { return strings.Contains(w, want) }); err != nil || i < 0 || !strings.HasSuffix(warnings[i], "only a sandbox has it so far") {
					t.Errorf("%s: warns %q (%v), want %q", how, warnings, err, want)
				}
			} else if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(strings.Join(warnings, " "), want) {
				t.Errorf("%s: says %v, want %q", how, err, want)
			}
		}
		more := app.DeepCopy()
		more.Spec.Domains = append(more.Spec.Domains, choristerv1alpha1.DomainSpec{Name: "more"})
		if _, err := v.ValidateUpdate(t.Context(), app, more); err != nil {
			t.Errorf("it was wrong before this edit: %v", err)
		}
	}
	if _, err := v.ValidateCreate(t.Context(), shop("ledger", 5432)); err != nil {
		t.Error(err)
	}
	app := shop("api", 80)
	app.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "l", Target: "bank", TargetDomain: "api", Port: 5555, Consumers: []string{"web"}}}
	if warnings, err := v.ValidateCreate(t.Context(), app); err != nil || !slices.Contains(warnings, `link "l" opens nothing like this, also once it is approved: nothing answers there on port 5555`) ||
		strings.Contains(strings.Join(warnings, " "), `"main"`) {
		t.Errorf("bank doesn't let shop in, and whoever writes a link hears %q (%v)", warnings, err)
	}
	bank.Spec.Domains[0].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: "shop", Domain: "web"}}
	if err := c.Update(t.Context(), bank); err != nil {
		t.Fatal(err)
	}
	if warnings, err := v.ValidateCreate(t.Context(), app); err != nil || !slices.Contains(warnings, `link "l" opens nothing like this, also once it is approved: it uses port 5555 but "api" supplies ChoDatabase "main" on port 5432`) {
		t.Errorf("warns %q (%v)", warnings, err)
	}
	if warnings, err := v.ValidateUpdate(t.Context(), &choristerv1alpha1.ChoApplication{ObjectMeta: bank.ObjectMeta}, bank); err != nil ||
		!slices.Contains(warnings, `domain "api" supplies nothing on port 5555 (supplies.port): "main" is a ChoDatabase, always on port 5432`) {
		t.Errorf("nobody uses bank yet, and whoever declares it hears %q (%v)", warnings, err)
	}
}

// Whoever had a role reads what became of it, from the command line and from the webhook, for an approval and a rejection.
func TestARefusedDecisionSaysWhatBecameOfTheMembership(t *testing.T) {
	const bob = "bob@chorister.dev"
	past := metav1.NewTime(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	ended := func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = &past }
	const endedText = "The membership old ended at 2026-01-02T03:04:05Z"
	for name, tt := range map[string]struct {
		role    string // that the other membership gives
		change  func(*choristerv1alpha1.ChoDomainMembership)
		want    string
		rejects bool   // go through
		not     string // may be in it
	}{
		"ended": {change: ended, want: endedText},
		"ended, and another one that doesn't count": {role: "viewer", change: ended, want: endedText},
		"without an end where it needs one": {change: func(m *choristerv1alpha1.ChoDomainMembership) {
			m.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "ExpiryRequired", Message: "No access without an end"}}
		}, want: "The membership old gives no rights: No access without an end"},
		"not in the audit log yet": {change: func(m *choristerv1alpha1.ChoDomainMembership) { m.Generation = 2 },
			want: "The membership old gives no role until the audit log has its latest change", rejects: true},
		"for another domain": {change: func(m *choristerv1alpha1.ChoDomainMembership) {
			ended(m)
			m.Spec.Domain = "web"
			m.Spec.Role = "domain-admin"
		}, not: "old"},
	} {
		old := approverMembership(bob, "org-admin")
		old.Name = "old"
		tt.change(old)
		all := []*choristerv1alpha1.ChoDomainMembership{old}
		if tt.role != "" {
			all = append(all, approverMembership(bob, tt.role))
		}
		v := approvalValidator(t, all...)
		rejected := approvalPR()
		rejected.Status.Phase = choristerv1alpha1.PromotionRejected
		rejected.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: bob, Role: cmp.Or(tt.role, "org-admin"), RejectedAt: metav1.Now()}
		_, approves := approval.Approve(t.Context(), v.Client, approvalPR(), bob, time.Now())
		_, admits := v.ValidateUpdate(approvalCtx(bob), approvalPR(),
			sealed(t, v, approvalPR(choristerv1alpha1.PromotionApproval{Approver: bob, Role: cmp.Or(tt.role, "org-admin"), ApprovedAt: metav1.Now()})))
		_, admitsRejection := v.ValidateUpdate(approvalCtx(bob), approvalPR(), sealed(t, v, rejected))
		for what, err := range map[string]error{"approve": approves, "webhook": admits,
			"reject": approval.Reject(t.Context(), v.Client, approvalPR(), bob, "a test", time.Now()), "webhook for a rejection": admitsRejection} {
			if tt.rejects && strings.Contains(what, "reject") {
				if err != nil {
					t.Errorf("%s: %s: %v", name, what, err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) || tt.not != "" && strings.Contains(err.Error(), "membership "+tt.not) {
				t.Errorf("%s: %s says %v", name, what, err)
			}
		}
	}
}

func TestApprovalWebhook_RejectsRoleThatDoesNotCount(t *testing.T) {
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "developer"))
	newPR := approvalPR(choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "developer", ApprovedAt: metav1.Now(),
	})

	_, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(), newPR)
	if err == nil || !strings.Contains(err.Error(), "domain-admin, org-admin") {
		t.Fatalf("want a refusal that names the roles that count, got: %v", err)
	}
}

func TestApprovalWebhook_RejectsRemovalAndMutation(t *testing.T) {
	existing := choristerv1alpha1.PromotionApproval{
		Approver: "alice@chorister.dev", Role: "org-admin", ApprovedAt: metav1.Now(),
	}
	v := approvalValidator(t)

	// Removal.
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), approvalPR()); err == nil {
		t.Fatal("removing an approval must be rejected")
	}

	// Mutation.
	mutated := existing
	mutated.Role = "viewer"
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), approvalPR(mutated)); err == nil {
		t.Fatal("mutating an existing approval must be rejected")
	}
	stripped := approvalPR(existing)
	stripped.Status.Approvals[0].Seal = "another"
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), stripped); err == nil {
		t.Fatal("somebody else must not take the seal off an approval")
	}
	redated := existing
	redated.ApprovedAt = metav1.NewTime(existing.ApprovedAt.Add(time.Minute))
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), approvalPR(redated)); err == nil {
		t.Fatal("an existing approval must keep its time")
	}
}

func TestApprovalWebhook_RejectsDuplicateApprover(t *testing.T) {
	existing := choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	}
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "domain-admin"))
	newPR := approvalPR(existing, choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), newPR); err == nil {
		t.Fatal("a second approval by the same identity must be rejected")
	}
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(), newPR); err == nil {
		t.Fatal("two approvals by the same identity at once must be rejected")
	}
}

func TestApprovalWebhook_OnlyTheControllerMovesThePhase(t *testing.T) {
	const controller = "system:serviceaccount:cho-system:chorister"
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "org-admin"))
	v.ControllerUser = controller
	approved := approvalPR()
	approved.Status.Phase = choristerv1alpha1.PromotionApproved

	if _, err := v.ValidateUpdate(controllerCtx(controller), approvalPR(), approved); err != nil {
		t.Fatalf("the controller must be able to approve, got: %v", err)
	}
	if _, err := v.ValidateUpdate(approvalCtx(controller), approvalPR(), approved); err == nil {
		t.Fatal("whoever impersonates the controller's account isn't the controller")
	}
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(), approved); err == nil {
		t.Fatal("an approver setting the phase skips the other approvals and the scan")
	}
}

func TestRejectionWebhook(t *testing.T) {
	const bob, requester = "bob@chorister.dev", "requester@chorister.dev"
	rejected := func(by, role string, change func(*choristerv1alpha1.ChoPromotionRequest)) *choristerv1alpha1.ChoPromotionRequest {
		pr := approvalPR()
		pr.Status.Phase = choristerv1alpha1.PromotionRejected
		pr.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: by, Role: role, RejectedAt: metav1.Now()}
		pr.Status.Conditions = []metav1.Condition{{
			Type: choristerv1alpha1.PromotionRejected, Status: metav1.ConditionTrue, Reason: "ManuallyRejected", LastTransitionTime: metav1.Now(),
		}}
		if change != nil {
			change(pr)
		}
		return pr
	}
	cases := []struct {
		name, user string
		pr         *choristerv1alpha1.ChoPromotionRequest
		ok         bool
	}{
		{"member", bob, rejected(bob, "domain-admin", nil), true},
		{"requester withdraws", requester, rejected(requester, "", nil), true},
		{"someone else's name", "mallory@chorister.dev", rejected(bob, "domain-admin", nil), false},
		{"no membership", "mallory@chorister.dev", rejected("mallory@chorister.dev", "", nil), false},
		{"role not held", bob, rejected(bob, "org-admin", nil), false},
		{"role that doesn't count", "dev@chorister.dev", rejected("dev@chorister.dev", "developer", nil), false},
		{"dated back", bob, rejected(bob, "domain-admin", func(pr *choristerv1alpha1.ChoPromotionRequest) {
			pr.Status.Rejection.RejectedAt = metav1.NewTime(time.Now().Add(-time.Hour))
		}), false},
		{"nobody named", bob, rejected(bob, "", func(pr *choristerv1alpha1.ChoPromotionRequest) { pr.Status.Rejection = nil }), false},
		{"phase set to Approved", bob, rejected(bob, "domain-admin", func(pr *choristerv1alpha1.ChoPromotionRequest) {
			pr.Status.Phase = choristerv1alpha1.PromotionApproved
		}), false},
		{"other status fields", bob, rejected(bob, "domain-admin", func(pr *choristerv1alpha1.ChoPromotionRequest) {
			pr.Status.TargetCluster = "elsewhere"
		}), false},
	}
	v := approvalValidator(t, approverMembership(bob, "domain-admin"), approverMembership("dev@chorister.dev", "developer"))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.ValidateUpdate(approvalCtx(tc.user), approvalPR(), sealed(t, v, tc.pr)); (err == nil) != tc.ok {
				t.Fatalf("accepted=%v, want %v: %v", err == nil, tc.ok, err)
			}
		})
	}

	// A decision that was made stays as it is.
	old := rejected(bob, "domain-admin", nil)
	if _, err := v.ValidateUpdate(approvalCtx(bob), old, approvalPR()); err == nil {
		t.Fatal("a rejection must not be undone")
	}
}

// Somebody who may write approvals anyway gets a role that counts while the audit log is down.
func TestApprovalWebhook_MembershipNotOnRecord(t *testing.T) {
	const bob = "bob@chorister.dev"
	promoted := approverMembership(bob, "domain-admin")
	promoted.Name, promoted.Generation = "m-new", 1
	v := approvalValidator(t, approverMembership(bob, "developer"), promoted)
	approved := approvalPR(choristerv1alpha1.PromotionApproval{Approver: bob, Role: "domain-admin", ApprovedAt: metav1.Now()})
	if _, err := v.ValidateUpdate(approvalCtx(bob), approvalPR(), approved); err == nil || !strings.Contains(err.Error(), "that the audit log knows") {
		t.Errorf("want a refusal that names the audit log, got: %v", err)
	}
	rejected := approvalPR()
	rejected.Status.Phase = choristerv1alpha1.PromotionRejected
	rejected.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: bob, Role: "domain-admin", RejectedAt: metav1.Now()}
	if _, err := v.ValidateUpdate(approvalCtx(bob), approvalPR(), sealed(t, v, rejected)); err != nil {
		t.Errorf("a rejection waited for the audit log: %v", err)
	}
}

// The time goes into the audit log, so it has to be true, give or take a clock
// that is a little off.
func TestApprovalWebhook_RejectsWrongTime(t *testing.T) {
	const bob = "bob@chorister.dev"
	v := approvalValidator(t, approverMembership(bob, "domain-admin"))
	for off, ok := range map[time.Duration]bool{-2 * time.Minute: true, 2 * time.Minute: true,
		-6 * time.Minute: false, 6 * time.Minute: false, -200 * 365 * 24 * time.Hour: false} {
		pr := approvalPR(choristerv1alpha1.PromotionApproval{Approver: bob, Role: "domain-admin", ApprovedAt: metav1.NewTime(time.Now().Add(off))})
		if _, err := v.ValidateUpdate(approvalCtx(bob), approvalPR(), sealed(t, v, pr)); (err == nil) != ok {
			t.Errorf("%s off: accepted=%v, want %v: %v", off, err == nil, ok, err)
		}
	}
}

func TestPromotionWebhook_FinalizerBelongsToTheController(t *testing.T) {
	const controller = "system:serviceaccount:cho-system:chorister"
	v := approvalValidator(t)
	v.ControllerUser = controller
	with := approvalPR()
	with.Finalizers = []string{"example.com/other", choristerv1alpha1.PromotionFinalizer}
	other := approvalPR()
	other.Finalizers = with.Finalizers[1:]
	alice, impostor, own := approvalCtx("alice"), approvalCtx(controller), controllerCtx(controller)
	for _, tt := range []struct {
		user string
		ctx  context.Context
		pr   *choristerv1alpha1.ChoPromotionRequest
		ok   bool
	}{{"alice", alice, approvalPR(), false}, {"alice", alice, other, true}, {"impostor", impostor, approvalPR(), false}, {controller, own, approvalPR(), true}} {
		if _, err := v.ValidateUpdate(tt.ctx, with, tt.pr); (err == nil) != tt.ok {
			t.Errorf("%s leaves finalizers %v: accepted=%v, want %v: %v", tt.user, tt.pr.Finalizers, err == nil, tt.ok, err)
		}
	}
}
