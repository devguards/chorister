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

package approval

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The rules for who may approve a ChoOpeningRequest.

func openingApprovalParts(req *choristerv1alpha1.ChoOpeningRequest, a *choristerv1alpha1.PromotionApproval) vouch.Parts {
	return vouch.Parts{append(openingParts(req, "opening approval", a.Approver, a.Role, a.ApprovedAt), a.Remark)}
}

func openingRejectionParts(req *choristerv1alpha1.ChoOpeningRequest, r *choristerv1alpha1.PromotionRejection) vouch.Parts {
	return vouch.Parts{openingParts(req, "opening rejection", r.RejectedBy, r.Role, r.RejectedAt)}
}

// openingParts are in version 1 of both.
func openingParts(req *choristerv1alpha1.ChoOpeningRequest, what, who, role string, at metav1.Time) []string {
	spec, _ := json.Marshal(req.Spec)
	return []string{what, who, role, at.UTC().Format(time.RFC3339), string(req.UID), req.Namespace, req.Name, string(spec)}
}

// SealOpening marks a, an approval of req that the webhook is about to admit, as admitted.
func SealOpening(req *choristerv1alpha1.ChoOpeningRequest, a *choristerv1alpha1.PromotionApproval) {
	a.Seal = vouch.Seal(openingApprovalParts(req, a))
}

// OpeningSealed reports whether the webhook admitted a, for req as it is now.
func OpeningSealed(req *choristerv1alpha1.ChoOpeningRequest, a choristerv1alpha1.PromotionApproval) bool {
	return vouch.Good(a.Seal, openingApprovalParts(req, &a))
}

// SealOpeningRejection marks the rejection of req as admitted.
func SealOpeningRejection(req *choristerv1alpha1.ChoOpeningRequest) {
	r := req.Status.Rejection
	r.Seal = vouch.Seal(openingRejectionParts(req, r))
}

// OpeningRejectionSealed reports whether the webhook admitted the rejection of req.
func OpeningRejectionSealed(req *choristerv1alpha1.ChoOpeningRequest) bool {
	r := req.Status.Rejection
	return r != nil && vouch.Good(r.Seal, openingRejectionParts(req, r))
}

// WhyOpeningUnsealed says what it means that the webhook didn't admit a.
func WhyOpeningUnsealed(req *choristerv1alpha1.ChoOpeningRequest, a choristerv1alpha1.PromotionApproval) string {
	return vouch.NoSeal(time.Now(), a.Seal, openingApprovalParts(req, &a))
}

// WhyOpeningRejectionUnsealed says the same of the rejection of req, which can be missing.
func WhyOpeningRejectionUnsealed(req *choristerv1alpha1.ChoOpeningRequest) string {
	if req.Status.Rejection == nil {
		return vouch.NoSeal(time.Now(), "", nil)
	}
	return vouch.NoSeal(time.Now(), req.Status.Rejection.Seal, openingRejectionParts(req, req.Status.Rejection))
}

// OpeningOfLater tells whether a says that a later version of chorister admitted it. It doesn't count here.
func OpeningOfLater(req *choristerv1alpha1.ChoOpeningRequest, a choristerv1alpha1.PromotionApproval) bool {
	return vouch.NamesLater(a.Seal, openingApprovalParts(req, &a))
}

// OpeningRejectionOfLater says the same of the rejection of req.
func OpeningRejectionOfLater(req *choristerv1alpha1.ChoOpeningRequest) bool {
	r := req.Status.Rejection
	return r != nil && vouch.NamesLater(r.Seal, openingRejectionParts(req, r))
}

// Later says what becomes of a decision that names a later version.
const Later = "If an update of chorister runs right now, it counts when that is done"

// openingRoles returns, for each domain that req is about, the roles that identity has now to
// decide about it. "" stands for the whole application, where any of its domains will do. To approve
// what app wants, a membership may not be the work of its authors: refused says so, and remark what
// an approver should know. app is nil if that isn't for the caller to say.
func openingRoles(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest, identity string, now time.Time) (roles map[string][]string, remark string, refused, err error) {
	memberships, err := readableMemberships(ctx, c, req.Namespace)
	if err != nil {
		return nil, "", nil, fmt.Errorf("list ChoDomainMemberships: %w", err)
	}
	roles = map[string][]string{}
	for _, m := range memberships {
		if m.Spec.Application != req.Spec.Application || m.Spec.Identity != identity || ended(&m, now) != "" || waitsForLog(&m) {
			continue
		}
		if app != nil && vouch.HasKey() { // Without the key, the webhook judges.
			said, no := byAuthor(changedBy(app), &m)
			if no != nil {
				refused = no
				continue
			}
			if said != "" {
				remark = said
			}
		}
		for _, domain := range req.Spec.Domains() {
			if domain == "" || m.Spec.Domain == domain || m.Spec.Role == "org-admin" {
				roles[domain] = append(roles[domain], m.Spec.Role)
			}
		}
	}
	return roles, remark, refused, nil
}

// RemarkOn returns what others should know about the approval of identity, or nothing.
func RemarkOn(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest, identity string) (string, error) {
	_, remark, _, err := openingRoles(ctx, c, app, req, identity, time.Now())
	return remark, err
}

func pendingOpening(req *choristerv1alpha1.ChoOpeningRequest) error {
	if req.Status.Phase != "" && req.Status.Phase != choristerv1alpha1.OpeningPending {
		return fmt.Errorf("opening request %q is %s, so nobody can decide about it any more", req.Name, req.Status.Phase)
	}
	return nil
}

// MayDecide says why identity can't approve req in this role under the rules that app has in
// force, or reject it, or returns the role. With role "" any of theirs will do. For an approval, ask
// NotAuthor too: that takes the key for the seals, which the command line doesn't have.
func MayDecide(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest, identity, role string, approves bool, now time.Time) (string, error) {
	if err := pendingOpening(req); err != nil {
		return "", err
	}
	if approves {
		if opening.IsServiceAccount(identity) {
			return "", fmt.Errorf("%q is a service account, and this takes a person", identity)
		}
		if slices.ContainsFunc(req.Status.Approvals, func(a choristerv1alpha1.PromotionApproval) bool {
			return SamePerson(a.Approver, identity) && (OpeningSealed(req, a) || !vouch.HasKey())
		}) {
			return "", fmt.Errorf("%q has already approved this", identity)
		}
	}
	judges := app
	if !approves {
		judges = nil
	}
	roles, _, refused, err := openingRoles(ctx, c, judges, req, identity, now)
	if err != nil {
		return "", err
	}
	var all []string
	for _, some := range roles {
		all = append(all, some...)
	}
	if role != "" {
		all = slices.DeleteFunc(all, func(r string) bool { return r != role })
	}
	allowed := all
	if app != nil {
		allowed = opening.InForce(app).Spec.Policy.Promotion.AllowedRoles
	}
	counted := PickRole(slices.DeleteFunc(all, func(r string) bool { return !HasRole(allowed, r) }))
	if counted == "" && refused != nil {
		return "", refused
	}
	if counted == "" {
		domains := strings.Join(slices.DeleteFunc(req.Spec.Domains(), func(d string) bool { return d == "" }), ", ")
		if domains != "" {
			domains = " for domain " + domains
		}
		counts := " with a role that counts (" + strings.Join(allowed, ", ") + ")"
		if app == nil {
			counts = "" // This person can't read which ones do.
		}
		why := whyNone(ctx, c, req.Namespace, func(m *choristerv1alpha1.ChoDomainMembership) bool {
			return m.Spec.Application == req.Spec.Application && m.Spec.Identity == identity
		}, true, now)
		return "", fmt.Errorf("%q has no active ChoDomainMembership in application %q%s%s that the audit log knows%s", identity, req.Spec.Application, domains, counts, why)
	}
	return counted, nil
}

// NotAuthor refuses those who wrote what waits. It is the same whatever they have changed: chorister
// knows who saved the application, and not which part of it was whose.
func NotAuthor(app *choristerv1alpha1.ChoApplication, identity string) error {
	authors, known := opening.Authors(app)
	switch {
	case !known:
		return fmt.Errorf("%s", opening.UnknownAuthors(app))
	case isOneOf(authors, identity):
		for name, other := range opening.ChangedOther(app) {
			if SamePerson(name, identity) && !isOneOf(opening.ChangedBy(app), identity) {
				return fmt.Errorf("%q made or changed the application %q that %s has a link with, and nobody approved a link with that one yet, so somebody else has to approve", identity, other, app.Name)
			}
		}
		return fmt.Errorf("%q changed application %q since the last approval, so somebody else has to approve", identity, app.Name)
	}
	return nil
}

// ApproveOpening adds the approval of identity to req, for the caller to save, and returns the
// role it was given in. Who can't read the application can approve too: the webhook judges.
func ApproveOpening(ctx context.Context, c client.Client, req *choristerv1alpha1.ChoOpeningRequest, identity string, now time.Time) (string, error) {
	app, err := applicationFor(ctx, c, req)
	if err != nil {
		return "", err
	}
	role, err := MayDecide(ctx, c, app, req, identity, "", true, now)
	if err != nil {
		return "", err
	}
	req.Status.Approvals = append(req.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: identity, Role: role, ApprovedAt: metav1.NewTime(now)})
	return role, nil
}

// RejectOpening marks req as rejected by identity, for the caller to save.
func RejectOpening(ctx context.Context, c client.Client, req *choristerv1alpha1.ChoOpeningRequest, identity string, now time.Time) error {
	app, err := applicationFor(ctx, c, req)
	if err != nil {
		return err
	}
	role, err := MayDecide(ctx, c, app, req, identity, "", false, now)
	if err != nil {
		return err
	}
	req.Status.Phase = choristerv1alpha1.OpeningRejected
	req.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: identity, Role: role, RejectedAt: metav1.NewTime(now)}
	return nil
}

// SaveOpening writes the decision that decide has put into req. If somebody else wrote to the request
// in between, it decides again. The spec can't change, so what was shown is what it is about.
func SaveOpening(ctx context.Context, c client.Client, req *choristerv1alpha1.ChoOpeningRequest, decide func() error) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		err := c.Status().Update(ctx, req)
		if !apierrors.IsConflict(err) {
			return err
		}
		now := &choristerv1alpha1.ChoOpeningRequest{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(req), now); err != nil {
			return err
		}
		if req.UID != now.UID {
			return fmt.Errorf("opening request %q was made again since you looked at it: look at it again", req.Name)
		}
		*req = *now
		if refused := decide(); refused != nil {
			return refused
		}
		return err // the conflict: write it once more
	})
}

func applicationFor(ctx context.Context, c client.Client, req *choristerv1alpha1.ChoOpeningRequest) (*choristerv1alpha1.ChoApplication, error) {
	app := &choristerv1alpha1.ChoApplication{}
	err := c.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: req.Spec.Application}, app)
	if apierrors.IsForbidden(err) {
		return nil, nil
	}
	return app, err
}

// OpeningState says how far the approvals of a request are.
type OpeningState struct {
	// By are those whose approval counts.
	By []string
	// Remarks are what everybody should know about them.
	Remarks []string
	// WaitsFor says what is missing, or is empty.
	WaitsFor string
}

// StateOf counts the approvals of req that are in the audit log, under the rules that app has in
// force. Each domain that something opens for needs enough people who may decide about it.
func StateOf(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest, now time.Time) (OpeningState, error) {
	rules, needed := opening.InForce(app).Spec.Policy.Promotion, opening.Approvers(app)
	var state OpeningState
	count := map[string]int{}
	var ignored, later []string
	for i, a := range req.Status.Approvals {
		if OpeningOfLater(req, a) {
			later = append(later, WhyOpeningUnsealed(req, a)+". "+Later+". Whoever gave it can also approve again")
		}
		if i >= req.Status.Recorded || !OpeningSealed(req, a) || NotAuthor(app, a.Approver) != nil || isOneOf(state.By, a.Approver) {
			continue
		}
		roles, remark, refused, err := openingRoles(ctx, c, app, req, a.Approver, now)
		if err != nil {
			return state, err
		}
		counts := false
		for domain, some := range roles {
			if slices.ContainsFunc(some, func(role string) bool { return HasRole(rules.AllowedRoles, role) }) {
				count[domain]++
				counts = true
			}
		}
		if counts {
			state.By = append(state.By, a.Approver)
			if remark != "" {
				state.Remarks = append(state.Remarks, remark)
			}
		} else if refused != nil {
			ignored = append(ignored, refused.Error())
		}
	}
	slices.Sort(state.By)
	if _, known := opening.Authors(app); !known {
		renew, err := toRenew(ctx, c, app, now)
		state.WaitsFor = opening.UnknownAuthors(app) + renew
		return state, err
	}
	var waits []string
	missing := map[string]int{}
	domains := req.Spec.Domains()
	orgAdmins := HasRole(rules.AllowedRoles, "org-admin") // They count for every domain, see openingRoles.
	if orgAdmins && len(domains) > 1 && len(rules.AllowedRoles) == 1 {
		least := slices.MinFunc(domains, func(a, b string) int { return count[a] - count[b] })
		domains, count[""] = []string{""}, count[least]
	}
	for _, domain := range domains {
		if left := needed - count[domain]; left > 0 {
			where := "any domain of " + app.Name
			if domain != "" {
				where = "domain " + domain
			}
			people := "people"
			if left == 1 {
				people = "person"
			}
			missing[domain] = left
			waits = append(waits, fmt.Sprintf("%d more %s with the role %s in %s", left, people, strings.Join(rules.AllowedRoles, " or "), where))
		}
	}
	state.WaitsFor = strings.Join(waits, ", and ")
	if orgAdmins && len(waits) > 1 {
		state.WaitsFor += ". The same org-admin counts for each of these, whatever domain they have the role in"
	}
	if len(waits) > 0 && len(ignored) > 0 {
		state.WaitsFor += ". One approval doesn't count: " + opening.Some(ignored, "; ")
	}
	if len(waits) > 0 && len(later) == 1 {
		state.WaitsFor += ". One approval doesn't count here: " + later[0]
	} else if len(waits) > 0 && len(later) > 1 {
		state.WaitsFor += fmt.Sprintf(". %d approvals don't count here. The first: %s", len(later), later[0])
	}
	cant, err := whyTooFew(ctx, c, app, missing, state.By, ignored, now)
	state.WaitsFor += cant
	return state, err
}
