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

// Package approval centralizes the rules for who may approve a
// ChoPromotionRequest. Identity is never taken from user input: callers pass
// the authenticated username (SelfSubjectReview in the CLI and web, admission
// UserInfo in the webhook), and the approver's role is derived from their own
// ChoDomainMembership resources rather than a claimed value.
package approval

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// rolePreference orders membership roles from most to least privileged.
var rolePreference = []string{"org-admin", "domain-admin", "developer", "viewer"}

// StrictCompliance tells whether the policy of an application is standard or
// regulated. Both ask for images with a digest that are scanned, also later.
func StrictCompliance(app *choristerv1alpha1.ChoApplication) bool {
	compliance := opening.InForce(app).Spec.Policy.Compliance
	return compliance == "standard" || compliance == "regulated"
}

// NeedsSecurityScan tells whether a promotion has to wait for a scan of its images.
func NeedsSecurityScan(app *choristerv1alpha1.ChoApplication) bool {
	return opening.InForce(app).Spec.Policy.Promotion.RequireSecurityScan || StrictCompliance(app)
}

// ConditionImagesResolved says whether a request is for images with a digest.
const ConditionImagesResolved = "ImagesResolved"

// ImagesProblem says why it isn't known which images pr is for, or returns "".
func ImagesProblem(pr *choristerv1alpha1.ChoPromotionRequest) string {
	if c := meta.FindStatusCondition(pr.Status.Conditions, ConditionImagesResolved); c != nil && c.Status == metav1.ConditionFalse {
		return c.Message
	}
	return ""
}

// MembershipRoles returns the roles that identity actively holds for the
// application and domain of pr, based on ChoDomainMembership resources in its namespace.
// An org-admin membership counts for every domain of its application. Expired,
// deprovisioned, invalid or deleted memberships never grant a role.
// For an approval the audit log must have the latest change of the membership, and it may not be the
// work of whoever asked or changed the sandbox, after they did: refused says so. A rejection opens nothing, so it doesn't wait for that.
func MembershipRoles(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity string, approves bool, now time.Time) (roles []string, refused, err error) {
	memberships, err := readableMemberships(ctx, c, pr.Namespace)
	if err != nil {
		return nil, nil, redact.Errorf("list ChoDomainMemberships: %w", err)
	}
	for _, m := range memberships {
		if !isFor(&m, pr, identity) || ended(&m, now) != "" || approves && waitsForLog(&m) {
			continue
		}
		if approves {
			if _, no := byPromoter(pr, &m); no != nil {
				refused = no
				continue
			}
		}
		roles = append(roles, m.Spec.Role)
	}
	return roles, refused, nil
}

// byPromoter is byAuthor for the promotion pr. Without the key it says nothing: the webhook judges.
func byPromoter(pr *choristerv1alpha1.ChoPromotionRequest, m *choristerv1alpha1.ChoDomainMembership) (said remark, refused *reason) {
	if !vouch.HasKey() {
		return remark{}, nil
	}
	return byAuthor(promotedBy(pr), m, true)
}

// isFor tells whether m is about identity and the application and domain of pr.
func isFor(m *choristerv1alpha1.ChoDomainMembership, pr *choristerv1alpha1.ChoPromotionRequest, identity string) bool {
	return m.Spec.Application == pr.Spec.Application && m.Spec.Identity == identity &&
		(m.Spec.Domain == pr.Spec.Domain || m.Spec.Role == "org-admin")
}

// ended says why m gives nobody its role at now, or returns "".
func ended(m *choristerv1alpha1.ChoDomainMembership, now time.Time) string {
	why, more := endedHow(m, now)
	return why + more
}

// endedHow is ended in two parts. The second one can have names.
func endedHow(m *choristerv1alpha1.ChoDomainMembership, now time.Time) (why, more string) {
	ready := meta.FindStatusCondition(m.Status.Conditions, "Ready")
	switch {
	case !m.DeletionTimestamp.IsZero():
		return "was deleted", ""
	case m.Spec.ExpiresAt != nil && m.Spec.ExpiresAt.Time.Before(now):
		return "ended at " + m.Spec.ExpiresAt.UTC().Format(time.RFC3339), ""
	case ready != nil && ready.Status == metav1.ConditionFalse &&
		ready.Reason != choristerv1alpha1.ReasonAuditWriteFailed && ready.Reason != choristerv1alpha1.ReasonWaitingForAuditLog:
		return "gives no rights", ": " + ready.Message
	case m.Status.Phase == "Expired" || m.Status.Phase == "Deprovisioned":
		return "is " + strings.ToLower(m.Status.Phase), ""
	}
	return "", ""
}

// waitsForLog tells whether the audit log doesn't have the latest change of m yet, or that
// of its application. That change may be what gives the role.
func waitsForLog(m *choristerv1alpha1.ChoDomainMembership) bool {
	return !m.Status.Audited.Covers(m.Generation) || meta.IsStatusConditionFalse(m.Status.Conditions, "Ready")
}

// Standing says whether somebody who approved still has the role they did it in.
type Standing struct {
	// Lost says why not, or is empty. It names memberships and who wrote them, so it is for the audit log.
	Lost string
	// LostTold says it without those names, for the request: members of all applications in the namespace read it.
	LostTold string
	// Waits says that the audit log doesn't have the latest change yet of the membership that gives the role.
	// Until then, the approval opens nothing.
	Waits bool
	// Until is when the membership ends, or nil.
	Until *metav1.Time
	// remark is what others should know about the membership.
	remark remark
}

// StandingOf returns where a, an approval of pr, stands at now. Another role that the approver
// may have doesn't matter: they agreed in this one, and can approve again in the other.
func StandingOf(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, a choristerv1alpha1.PromotionApproval, now time.Time) (Standing, error) {
	memberships, err := readableMemberships(ctx, c, pr.Namespace)
	if err != nil {
		return Standing{}, redact.Errorf("list ChoDomainMemberships: %w", err)
	}
	var waits *Standing
	var lost, told []string
	for _, m := range memberships {
		if !isFor(&m, pr, a.Approver) || m.Spec.Role != a.Role {
			continue
		}
		if why, more := endedHow(&m, now); why != "" {
			lost, told = append(lost, redact.Sprintf("their membership %s %s%s", m.Name, why, more)), append(told, "their membership "+why)
		} else if said, no := byPromoter(pr, &m); no != nil {
			lost, told = append(lost, no.text), append(told, no.kind)
		} else if waitsForLog(&m) {
			waits = &Standing{Waits: true, Until: m.Spec.ExpiresAt, remark: said}
		} else {
			return Standing{Until: m.Spec.ExpiresAt, remark: said}, nil
		}
	}
	switch {
	case waits != nil:
		return *waits, nil
	case len(lost) == 0:
		const gone = "no ChoDomainMembership gives them that role anymore"
		return Standing{Lost: gone, LostTold: gone}, nil
	}
	return Standing{Lost: redact.Join(lost, ", and "), LostTold: redact.Join(told, ", and ")}, nil
}

// readableMemberships returns the memberships in namespace. A member may only read
// their own ones, by name, and not list them. So who may not list asks Kubernetes for
// the names.
func readableMemberships(ctx context.Context, c client.Client, namespace string) ([]choristerv1alpha1.ChoDomainMembership, error) {
	list := &choristerv1alpha1.ChoDomainMembershipList{}
	err := c.List(ctx, list, client.InNamespace(namespace))
	if !apierrors.IsForbidden(err) {
		return list.Items, err
	}
	names, reviewErr := OwnNames(ctx, c, namespace, "chodomainmemberships")
	if reviewErr != nil {
		return nil, errors.Join(err, reviewErr)
	}
	var own []choristerv1alpha1.ChoDomainMembership
	for _, name := range names {
		m := choristerv1alpha1.ChoDomainMembership{}
		if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &m); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, err
		}
		own = append(own, m)
	}
	return own, nil
}

// OwnNames returns the names of the objects of a resource in namespace that whoever asks
// may read one by one.
func OwnNames(ctx context.Context, c client.Client, namespace, resource string) ([]string, error) {
	review := &authorizationv1.SelfSubjectRulesReview{Spec: authorizationv1.SelfSubjectRulesReviewSpec{Namespace: namespace}}
	if err := c.Create(ctx, review); err != nil {
		return nil, err
	}
	var names []string
	for _, rule := range review.Status.ResourceRules {
		if slices.Contains(rule.Resources, resource) && slices.Contains(rule.Verbs, "get") {
			names = append(names, rule.ResourceNames...)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// PickRole returns the most privileged role in roles, or "" when roles is empty.
func PickRole(roles []string) string {
	for _, preferred := range rolePreference {
		for _, r := range roles {
			if r == preferred {
				return preferred
			}
		}
	}
	if len(roles) > 0 {
		return roles[0]
	}
	return ""
}

// HasRole reports whether role is present in roles.
func HasRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// Independent says why approver can't approve pr, whatever their role: it takes a person, and
// another one than those who asked or changed something in the sandbox. As for an application, it is
// the same whatever they changed there.
func Independent(pr *choristerv1alpha1.ChoPromotionRequest, approver string) error {
	if opening.IsServiceAccount(approver) {
		return redact.Errorf("%q is a service account, and this takes a person", approver)
	}
	if err := CheckRequester(pr); err != nil {
		return err
	}
	if SamePerson(pr.Spec.RequestedBy, approver) {
		return redact.Errorf("requester %q cannot approve their own promotion request", approver)
	}
	if content := pr.Status.Content; content != nil &&
		slices.ContainsFunc(content.Editors, func(e choristerv1alpha1.ContentEditor) bool { return SamePerson(e.User, approver) }) {
		return redact.Errorf("%q changed sandbox %q since the last promotion from it, so somebody else has to approve", approver, pr.Spec.Sandbox)
	}
	return nil
}

// CanApprove checks the approval rules that don't depend on roles: the request must
// be pending and say what it covers, the approver must be Independent
// (separation of duties), and each identity may approve at most once.
func CanApprove(pr *choristerv1alpha1.ChoPromotionRequest, approver string) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	if err := Independent(pr, approver); err != nil {
		return err
	}
	for _, a := range pr.Status.Approvals {
		// One that the webhook never let in doesn't keep the real one away. Without the key nobody can tell.
		if SamePerson(a.Approver, approver) && (Sealed(pr, a) || !vouch.HasKey()) {
			return redact.Errorf("%q has already approved this promotion request", approver)
		}
	}
	if problem := ImagesProblem(pr); pr.Status.Content == nil && problem != "" {
		return redact.Errorf("promotion request %q: %s", pr.Name, problem)
	}
	if pr.Status.Content == nil {
		return redact.Errorf("the controller has not recorded yet what promotion request %q covers, try again in a moment", pr.Name)
	}
	return nil
}

// NoRight is what somebody hears who may not read a request. What Kubernetes says names the
// first kind that was looked for, a promotion, and the request can be one to open something.
func NoRight(name, namespace, user string) error {
	return redact.Errorf("%s has no active membership that lets them decide about request %q in namespace %s: "+
		"it takes one in a role that the application's promotion policy counts, and it may have expired. "+
		"Whoever administers the application gives it with chorister admin member add", user, name, namespace)
}

// Approve adds the approval of identity to pr, for the caller to save, and
// returns the role it was given in: of those that identity holds, the most
// privileged one that counts. Approvers needn't be able to read the application.
// If this one can't, the webhook, which can, has to judge the role.
func Approve(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity string, now time.Time) (string, error) {
	if err := CanApprove(pr, identity); err != nil {
		return "", err
	}
	roles, refused, err := MembershipRoles(ctx, c, pr, identity, true, now)
	if err != nil {
		return "", err
	}
	if len(roles) == 0 && refused != nil {
		return "", refused
	}
	if len(roles) == 0 {
		return "", redact.Errorf("%q has no active ChoDomainMembership for application %q domain %q that the audit log knows, and approval rights come from memberships%s",
			identity, pr.Spec.Application, pr.Spec.Domain, WhyNoRole(ctx, c, pr, identity, true, now))
	}
	role, err := countedRole(ctx, c, pr, identity, true, roles, now)
	if err != nil {
		return "", err
	}
	pr.Status.Approvals = append(pr.Status.Approvals, choristerv1alpha1.PromotionApproval{
		Approver: identity, Role: role, ApprovedAt: metav1.NewTime(now),
	})
	return role, nil
}

// Save writes the decision that decide has put into pr. If somebody else wrote to the request after
// it was read, such as another approver or the controller, it decides again on what is there now.
// But only on the content that whoever decides was shown.
func Save(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, decide func() error) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		err := c.Status().Update(ctx, pr)
		if !apierrors.IsConflict(err) {
			return err
		}
		now := &choristerv1alpha1.ChoPromotionRequest{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(pr), now); err != nil {
			return err
		}
		if !equality.Semantic.DeepEqual(pr.Status.Content, now.Status.Content) || pr.UID != now.UID {
			return redact.Errorf("what promotion request %q changes isn't what you were shown: look at it again", pr.Name)
		}
		*pr = *now
		if refused := decide(); refused != nil {
			return refused
		}
		return err // the conflict: write it once more
	})
}

// countedRole returns the most privileged of roles that counts for pr, as far as the
// caller may know that.
func countedRole(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity string, approves bool, roles []string, now time.Time) (string, error) {
	allowed, err := AllowedRoles(ctx, c, pr)
	if apierrors.IsForbidden(err) {
		allowed = roles
	} else if err != nil {
		return "", err
	}
	role := PickRole(slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return !HasRole(allowed, r) }))
	if role == "" {
		return "", NotCounted(pr, identity, roles, allowed, WhyNoRole(ctx, c, pr, identity, approves, now))
	}
	return role, nil
}

// AllowedRoles returns the roles whose approvals and rejections count for pr, from the
// promotion policy that its application has in force.
func AllowedRoles(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest) ([]string, error) {
	app, err := applicationOf(ctx, c, pr)
	if err != nil {
		return nil, err
	}
	return opening.InForce(app).Spec.Policy.Promotion.AllowedRoles, nil
}

// CheckIsolated returns an error if the domain of pr is isolated, for whoever asks or approves. Without an application to
// read it returns nil: the controller looks again before it changes anything.
func CheckIsolated(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest) error {
	app, err := applicationOf(ctx, c, pr)
	if err != nil || !app.IsIsolated(pr.Spec.Domain) {
		return nil
	}
	return redact.Errorf("domain %q is isolated, so nothing gets into its production. Try again after the isolation", pr.Spec.Domain)
}

func applicationOf(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest) (*choristerv1alpha1.ChoApplication, error) {
	app := &choristerv1alpha1.ChoApplication{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); err != nil {
		return nil, redact.Errorf("read which roles may approve from ChoApplication %q: %w", pr.Spec.Application, err)
	}
	return app, nil
}

// NotCounted is the error for a decision on pr by somebody whose roles the policy
// doesn't count. why is what WhyNoRole says about others that they had.
func NotCounted(pr *choristerv1alpha1.ChoPromotionRequest, identity string, roles, allowed []string, why string) error {
	return redact.Errorf("a decision by %q (%s) does not count: application %q only counts approvals and rejections by %s%s",
		identity, redact.Join(roles, ", "), pr.Spec.Application, redact.Join(allowed, ", "), why)
}

// Reject marks pr as rejected by identity, for the caller to save. It asks for
// the same membership and role as an approval, except from requesters, who may
// withdraw their own request. via says which tool was used.
func Reject(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity, via string, now time.Time) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	rejection := &choristerv1alpha1.PromotionRejection{RejectedBy: identity, RejectedAt: metav1.NewTime(now)}
	message := redact.Sprintf("Withdrawn by the requester %s via %s", identity, via)
	if identity != pr.Spec.RequestedBy {
		roles, _, err := MembershipRoles(ctx, c, pr, identity, false, now)
		if err != nil {
			return err
		}
		if len(roles) == 0 {
			return noMembership(pr, rejection, WhyNoRole(ctx, c, pr, identity, false, now))
		}
		if rejection.Role, err = countedRole(ctx, c, pr, identity, false, roles, now); err != nil {
			return err
		}
		message = redact.Sprintf("Rejected by %s via %s", identity, via)
	}
	pr.Status.Phase = choristerv1alpha1.PromotionRejected
	pr.Status.Rejection = rejection
	meta.SetStatusCondition(&pr.Status.Conditions, metav1.Condition{
		Type:               choristerv1alpha1.PromotionRejected,
		Status:             metav1.ConditionTrue,
		Reason:             "ManuallyRejected",
		Message:            message,
		ObservedGeneration: pr.Generation,
	})
	return nil
}

// CheckRejection checks, with everything it needs from c, that the pending request pr
// may be rejected like this.
func CheckRejection(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, rejection *choristerv1alpha1.PromotionRejection, now time.Time) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	if rejection.Role == "" && rejection.RejectedBy == pr.Spec.RequestedBy {
		return nil
	}
	roles, _, err := MembershipRoles(ctx, c, pr, rejection.RejectedBy, false, now)
	if err != nil {
		return err
	}
	why := func() string { return WhyNoRole(ctx, c, pr, rejection.RejectedBy, false, now) }
	if !HasRole(roles, rejection.Role) {
		return noMembership(pr, rejection, why())
	}
	allowed, err := AllowedRoles(ctx, c, pr)
	if err != nil {
		return err
	}
	if !HasRole(allowed, rejection.Role) {
		return NotCounted(pr, rejection.RejectedBy, []string{rejection.Role}, allowed, why())
	}
	return nil
}

func noMembership(pr *choristerv1alpha1.ChoPromotionRequest, rejection *choristerv1alpha1.PromotionRejection, why string) error {
	in := ""
	if rejection.Role != "" {
		in = redact.Sprintf(" in the role %q", rejection.Role)
	}
	return redact.Errorf("rejecting needs an active ChoDomainMembership, and %q has none%s for application %q domain %q%s",
		rejection.RejectedBy, in, pr.Spec.Application, pr.Spec.Domain, why)
}

func checkPending(pr *choristerv1alpha1.ChoPromotionRequest) error {
	if pr.Status.Phase != "" && pr.Status.Phase != choristerv1alpha1.PromotionPending {
		why := ""
		if c := meta.FindStatusCondition(pr.Status.Conditions, pr.Status.Phase); c != nil && c.Message != "" {
			why = ": " + c.Message
		}
		return redact.Errorf("promotion request %q is in phase %q, not Pending%s", pr.Name, pr.Status.Phase, why)
	}
	return nil
}
