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
	stderrors "errors"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	// sensitivityRestricted is the sensitivity of a domain whose access always has an end.
	sensitivityRestricted = "restricted"

	labelMembership = "chorister.dev/membership"
	// labelMembershipNamespace tells apart memberships of the same name in
	// different namespaces, so that one never deletes the bindings of the other.
	labelMembershipNamespace = "chorister.dev/membership-namespace"
	// labelMembershipUID tells a membership from an earlier one of the same name.
	labelMembershipUID = "chorister.dev/membership-uid"
	// membershipFinalizerName keeps a deleted membership until its access is gone.
	membershipFinalizerName = choristerv1alpha1.MembershipFinalizer

	membershipActive = choristerv1alpha1.MembershipActive
	membershipWaits  = choristerv1alpha1.MembershipWaiting
	roleViewer       = "viewer"
	// oidcSyncRequeueInterval is how often OIDC-sourced memberships are re-checked.
	oidcSyncRequeueInterval = 5 * time.Minute
)

// OIDCGroupChecker verifies whether an identity belongs to an OIDC group.
type OIDCGroupChecker interface {
	IsMember(ctx context.Context, group, identity string) (bool, error)
}

// ChoDomainMembershipReconciler reconciles a ChoDomainMembership object
type ChoDomainMembershipReconciler struct {
	client.Client
	// APIReader reads past the cache. A binding created a moment ago may not be
	// in the cache yet, and one missed when a membership goes is never found
	// again. Falls back to Client when nil.
	APIReader        client.Reader
	Scheme           *runtime.Scheme
	OIDCGroupChecker OIDCGroupChecker
	AuditLogger      audit.Logger

	now func() time.Time // nil: time.Now. For tests.
}

func (r *ChoDomainMembershipReconciler) time() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chodomainmemberships,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chodomainmemberships/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chodomainmemberships/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;list;watch;create;update;patch;delete
// Kubernetes lets nobody give out rights they don't have, unless they may bind the role.
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=bind,resourceNames=admin;edit;view
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile creates or removes RoleBindings based on membership spec and expiry.
func (r *ChoDomainMembershipReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) {
	log := logf.FromContext(ctx)

	membership := &choristerv1alpha1.ChoDomainMembership{}
	if err := r.Get(ctx, req.NamespacedName, membership); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if r.AuditLogger == nil {
		return ctrl.Result{}, errNoAuditLogger
	}
	defer func() { result = releaseInTime(membership, result) }()
	defer func() { // Access that is still there hasn't ended.
		result, err = reportHeld(ctx, r.Client, r.AuditLogger, membership, result, err, func() error { return r.saveStatus(ctx, membership) })
	}()

	if !membership.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalizeMembership(ctx, membership)
	}

	// The finalizer has to be there before any access is given out.
	if err := patchFinalizer(ctx, r.Client, membership, membershipFinalizerName, controllerutil.AddFinalizer); err != nil {
		return ctrl.Result{}, err
	}
	if err := freeDeclared(ctx, r.Client, membership); err != nil {
		return ctrl.Result{}, err
	}

	// Check membership expiry. spec stays what it is when a write of the status reads the object again.
	spec := writtenSpec(membership)
	now := r.time()
	if end := spec.ExpiresAt; end != nil && !end.IsZero() && now.After(end.Time) {
		return ctrl.Result{}, r.revokeMembership(ctx, membership, "Expired", "Expired",
			"Membership has expired, RoleBindings removed")
	}
	end, err := r.keepRecordedEnd(ctx, membership, spec.ExpiresAt, now)
	if err != nil {
		return ctrl.Result{}, err
	}
	if end != nil {
		// Whatever fails below, access ends on time.
		defer func() { result, err = beforeEnd(ctx, end.Sub(r.time()), result, err) }()
	}

	// OIDC group sync: verify identity still belongs to the group
	if spec.Source == "oidc-group" && spec.OIDCGroup != "" && r.OIDCGroupChecker != nil {
		isMember, err := r.OIDCGroupChecker.IsMember(ctx, spec.OIDCGroup, spec.Identity)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("checking OIDC group membership: %w", err)
		}
		if !isMember {
			return ctrl.Result{RequeueAfter: oidcSyncRequeueInterval}, r.revokeMembership(ctx, membership,
				"Deprovisioned", "OIDCGroupRemoved",
				redact.Sprintf("Identity %q is no longer a member of OIDC group %q", spec.Identity, spec.OIDCGroup))
		}
	}

	// Look up the ChoApplication to find domain sensitivity and validate restricted domains
	app := &choristerv1alpha1.ChoApplication{}
	appKey := types.NamespacedName{Name: spec.Application, Namespace: membership.Namespace}
	if err := r.Get(ctx, appKey, app); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, r.revokeMembership(ctx, membership, "", "ApplicationNotFound",
				fmt.Sprintf("Application %q not found", spec.Application))
		}
		return ctrl.Result{}, err
	}

	// Both can take long to go, because that waits for the audit log. The access doesn't.
	if !app.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.revokeMembership(ctx, membership, "", "ApplicationNotFound",
			fmt.Sprintf("Application %q is being deleted", app.Name))
	}
	domain := slices.IndexFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == spec.Domain })
	if domain < 0 {
		return ctrl.Result{}, r.revokeMembership(ctx, membership, "", "DomainNotFound",
			fmt.Sprintf("Application %q has no domain %q", app.Name, spec.Domain))
	}

	if why := validation.EndRequired(opening.InForce(app), spec.Domain); why != "" && spec.ExpiresAt == nil {
		return ctrl.Result{}, r.revokeMembership(ctx, membership, "", "ExpiryRequired", why)
	}

	domainNs := fmt.Sprintf("%s-%s", spec.Application, spec.Domain)

	// Another application of the same name may have this namespace.
	err = ownership.RequireOwner(ctx, r.Client, domainNs, ownership.ApplicationOwner(app))
	var bindings membershipBindings
	if err == nil {
		bindings, err = r.reconcileMembershipBindings(ctx, membership, domainNs, app)
	}
	given := holdsAccess(membership) || slices.Contains(auditedFacts(membership.Status.Audited), "state="+membershipActive)
	if refused := (*ownership.RefusedError)(nil); stderrors.As(err, &refused) && refused.Missing && !given {
		// Nobody refused anything: a new application is about to get its namespaces.
		if err := r.deleteMembershipBindings(ctx, membership, nil, nil); err != nil {
			return ctrl.Result{}, err
		}
		setCondition(&membership.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			Reason:             "WaitingForNamespace",
			Message:            fmt.Sprintf("The access waits until domain %s has its namespace %s", spec.Domain, domainNs),
			ObservedGeneration: membership.Generation,
		})
		return ctrl.Result{RequeueAfter: time.Minute}, r.saveStatus(ctx, membership)
	}
	if ownership.IsRefused(err) {
		return ctrl.Result{RequeueAfter: time.Minute}, r.revokeMembership(ctx, membership, "", reasonNamespaceRefused, err.Error())
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	if bindings.application {
		if rightsWait(membership) {
			membership.Status.Phase = membershipWaits
		}
		reason, message := reasonWaitingForAuditLog, fmt.Sprintf("New access waits until the audit log has the latest change of application %s", app.Name)
		if len(unedited(app)) > 0 { // The log has that. It waits until somebody puts it right.
			reason = choristerv1alpha1.ReasonChangedWithoutEdit
			message = fmt.Sprintf("New access waits because application %s changed although nobody edited it, see its condition Ready. What was there before stays", app.Name)
		}
		setCondition(&membership.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			Reason:             reason,
			Message:            message,
			ObservedGeneration: membership.Generation,
		})
		return ctrl.Result{RequeueAfter: r.nextCheck(spec.Source, end)}, r.saveStatus(ctx, membership)
	}

	// Update status
	membership.Status.Phase = membershipActive
	membership.Status.RoleBindingRef = bindings.production
	if r.OIDCGroupChecker == nil {
		reportNotEnforced(membership, &membership.Status.Conditions)
	}
	message := fmt.Sprintf("View-only RoleBinding created in production namespace %s; role %q bound in owned sandbox namespaces", domainNs, spec.Role)
	if len(bindings.sandboxes) > 0 {
		message += ", but not yet in those whose latest change the audit log doesn't have: " + redact.Join(bindings.sandboxes, ", ")
	}
	setCondition(&membership.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            message,
		ObservedGeneration: membership.Generation,
	})

	check := r.nextCheck(spec.Source, end)
	if len(unedited(membership)) > 0 {
		setCondition(&membership.Status.Conditions, metav1.Condition{
			Type:   "Ready",
			Status: metav1.ConditionFalse,
			Reason: choristerv1alpha1.ReasonChangedWithoutEdit,
			Message: joinMessages(append([]string{fmt.Sprintf("The access goes on, and ends, as somebody wrote it last, because the content changed although nobody edited it. "+
				"No approval counts by this membership until it is right again. The audit log has it under %s. What changed", actionUnedited)}, uneditedParts(membership)...)),
			ObservedGeneration: membership.Generation,
		})
		if check == 0 || check > uneditedInterval {
			check = uneditedInterval
		}
	}
	if err := r.saveStatus(ctx, membership); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoDomainMembership", "identity", spec.Identity, "role", spec.Role, "namespace", domainNs)

	return ctrl.Result{RequeueAfter: check}, nil
}

// retryAtMost is how long a controller that takes something away waits before it tries again.
// The default grows to 17 minutes. After a night without the audit log, one failure
// of another kind would leave a path or a right in place for that long.
const retryAtMost = time.Minute

// closesOnTime returns the options of such a controller.
func closesOnTime() controller.Options {
	return controller.Options{RateLimiter: workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](5*time.Millisecond, retryAtMost)}
}

// beforeEnd replaces an error by a next try at the end, for which so much time is left, if the
// retry of the error could come later than that.
func beforeEnd(ctx context.Context, left time.Duration, result ctrl.Result, err error) (ctrl.Result, error) {
	if err == nil || left > retryAtMost {
		return result, err
	}
	logf.FromContext(ctx).Error(err, "Failed to reconcile ChoDomainMembership, trying again when it ends", "left", left)
	return ctrl.Result{RequeueAfter: max(left, time.Millisecond)}, nil
}

// keepRecordedEnd takes the access away at the end that the audit log has, if the one in the
// spec is later and the log doesn't know it. If the log takes the change after that, the access
// comes back. It returns which end is the next.
func (r *ChoDomainMembershipReconciler) keepRecordedEnd(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, end *metav1.Time, now time.Time) (*metav1.Time, error) {
	recorded := recordedEnd(membership)
	switch {
	case recorded.IsZero():
		return end, nil
	case now.After(recorded):
		if err := r.deleteMembershipBindings(ctx, membership, nil, nil); err != nil || !givesAccess(membership) {
			return end, err
		}
		membership.Status.Phase = "Expired"
		membership.Status.RoleBindingRef = ""
		return end, auditGone(ctx, r.Client, r.AuditLogger, membership, givenFacts(membership), "Expired", auditActorController, map[string]string{
			"reason": "somebody made the end a later one, but the audit log did not have that when it came"})
	case end == nil || recorded.Before(end.Time):
		return &metav1.Time{Time: recorded}, nil
	}
	return end, nil
}

// recordedEnd returns when a membership ends according to the audit log, if the log doesn't
// have its latest change. It is zero for never.
func recordedEnd(membership *choristerv1alpha1.ChoDomainMembership) time.Time {
	if onRecord(membership) {
		return time.Time{}
	}
	at, _ := time.Parse(time.RFC3339, factDetails(nil, givenFacts(membership))["expiresAt"]) // zero without an end
	return at
}

// writtenSpec returns the spec of a membership as somebody wrote it last. What changed without
// an edit since, because somebody took the field out of the kind for instance, comes from the
// record. That has every field, and keeps the old value of such a part.
func writtenSpec(membership *choristerv1alpha1.ChoDomainMembership) choristerv1alpha1.ChoDomainMembershipSpec {
	spec := *membership.Spec.DeepCopy()
	held := unedited(membership)
	if len(held) == 0 {
		return spec
	}
	recorded := factDetails(nil, auditedFacts(membership.Status.Audited))
	for name, field := range map[string]*string{"application": &spec.Application, "domain": &spec.Domain, "identity": &spec.Identity,
		"role": &spec.Role, "source": &spec.Source, "oidcGroup": &spec.OIDCGroup} {
		if _, changed := held[name]; changed {
			*field = recorded[name]
		}
	}
	if _, changed := held["expiresAt"]; changed {
		spec.ExpiresAt = nil
		if end, err := time.Parse(time.RFC3339, recorded["expiresAt"]); err == nil {
			spec.ExpiresAt = &metav1.Time{Time: end}
		}
	}
	return spec
}

// nextCheck returns after what time a membership has to be looked at again, when it ends or
// when its group is asked again, or 0 for never.
func (r *ChoDomainMembershipReconciler) nextCheck(source string, end *metav1.Time) time.Duration {
	var after time.Duration
	if source == "oidc-group" {
		after = oidcSyncRequeueInterval
	}
	if end != nil {
		if left := max(end.Sub(r.time()), time.Millisecond); after == 0 || left < after {
			after = left
		}
	}
	return after
}

// reconcileMembershipBindings creates the RoleBindings for a membership.
// Sandbox namespaces owned by the member get the role-appropriate binding;
// the production (domain) namespace is view-only for every human role.
// RBAC is additive, so the full role must never be bound in production:
// a single edit/admin binding there would void the read-only guarantee.
// In the namespace of the membership it gives the rights for promotions, see promotionRules.
// Access that isn't there yet may come from a change of the application (another role
// that counts, a domain that is no longer restricted) or of a sandbox (another owner). It
// waits until the audit log has that change. Access that is there stays, if it is still due.
func (r *ChoDomainMembershipReconciler) reconcileMembershipBindings(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, domainNs string, app *choristerv1alpha1.ChoApplication) (membershipBindings, error) {
	var none membershipBindings
	object := membership
	membership = object.DeepCopy() // The one that is saved reads as it is now.
	membership.Spec = writtenSpec(object)
	clusterRole := roleToClusterRole(membership.Spec.Role)
	rbName := fmt.Sprintf("membership-%s", membership.Name)

	// For sandbox-specific bindings, list all sandbox namespaces for this domain.
	sandboxList := &choristerv1alpha1.ChoSandboxList{}
	if err := r.List(ctx, sandboxList, client.InNamespace(membership.Namespace)); err != nil {
		return none, err
	}

	var desired []*rbacv1.RoleBinding
	unrecorded := map[string]bool{} // namespaces of sandboxes
	places := map[string]client.Object{domainNs: app, membership.Namespace: object}
	var own []string // sandboxes on record
	for _, sb := range sandboxList.Items {
		if sb.Spec.Application == membership.Spec.Application && sb.Spec.Domain == membership.Spec.Domain {
			// Only grant access to the sandbox owned by this member (Gap 21)
			if sb.Spec.Owner != membership.Spec.Identity || !sb.DeletionTimestamp.IsZero() {
				continue
			}
			sbNs := SandboxNamespace(sb.Spec.Application, sb.Spec.Domain, sb.Spec.Name)
			if err := ownership.RequireOwner(ctx, r.Client, sbNs, ownership.ForSandbox(&sb).Owner); ownership.IsRefused(err) {
				continue // Somebody else's sandbox, or not created yet.
			} else if err != nil {
				return none, err
			}
			unrecorded[sbNs], places[sbNs] = !onRecord(&sb), &sb
			if onRecord(&sb) {
				own = append(own, sb.Name)
			}
			desired = append(desired, membershipRoleBinding(membership, rbName, sbNs, clusterRole))
		}
	}

	// Production namespace: view-only for all human roles
	prodRbName := fmt.Sprintf("membership-%s-prod", membership.Name)
	desired = append(desired, membershipRoleBinding(membership, prodRbName, domainNs, "view"))

	promotions := promotionRole(membership, opening.InForce(app).Spec.Policy.Promotion.AllowedRoles, own)
	if promotions != nil {
		rb := membershipRoleBinding(membership, promotions.Name, promotions.Namespace, promotions.Name)
		rb.RoleRef.Kind = "Role"
		desired = append(desired, rb)
	}

	// Take old access away first: a namespace that is missing below must not
	// keep the previous identity, role or domain in place.
	if err := r.deleteMembershipBindings(ctx, object, desired, promotions); err != nil {
		return none, err
	}
	if promotions != nil {
		if err := r.ensureRole(ctx, object, promotions, false); err != nil {
			return none, err
		}
	}
	bindings := membershipBindings{production: prodRbName}
	var missing []*rbacv1.RoleBinding
	for _, rb := range desired {
		if exists, err := r.hasBinding(ctx, rb); err != nil {
			return none, err
		} else if exists {
			continue
		}
		switch {
		case !onRecord(app):
			bindings.application = true
		case unrecorded[rb.Namespace]:
			bindings.sandboxes = append(bindings.sandboxes, rb.Namespace)
		default:
			missing = append(missing, rb)
		}
	}
	if bindings.application {
		// Not recorded as granted before the log has the reason. What is gone above is.
		if err := auditReplaced(ctx, r.Client, r.AuditLogger, object); err != nil {
			return none, err
		}
		return bindings, deliverAudit(ctx, r.Client, r.AuditLogger, object)
	}
	// New access only once it is on record.
	if err := auditMembership(ctx, r.Client, r.AuditLogger, object, membershipActive, ""); err != nil {
		return none, err
	}
	if promotions != nil {
		if err := r.ensureRole(ctx, object, promotions, true); err != nil {
			return none, err
		}
	}
	for _, rb := range missing {
		if err := r.giveBinding(ctx, placedFor(r.Client, places[rb.Namespace]), object, rb); err != nil {
			return none, err
		}
	}
	return bindings, nil
}

// membershipBindings says what became of the RoleBindings of a membership.
type membershipBindings struct {
	production string // name of the view-only one in the namespace of the domain
	// What new access waits for, until the audit log has its latest change.
	application bool
	sandboxes   []string // their namespaces
}

// promotionRole returns the Role for a member's part in promotions, or nil if there
// is none. Everybody but a viewer may ask for one and withdraw it, and those whose role
// the application counts may approve or reject. All of that is writing the status. Who may
// write what there, and to which request, is up to the webhook: a Role can't tell one
// request from another. A member can also read their own sandboxes there, whose status says
// when an idle one goes.
func promotionRole(membership *choristerv1alpha1.ChoDomainMembership, approverRoles, sandboxes []string) *rbacv1.Role {
	requests := rbacv1.PolicyRule{APIGroups: []string{choristerv1alpha1.GroupVersion.Group},
		Resources: []string{"chopromotionrequests"}, Verbs: []string{"get", "list"}}
	asks := membership.Spec.Role != roleViewer
	if !asks && !slices.Contains(approverRoles, membership.Spec.Role) {
		return nil
	}
	if asks {
		requests.Verbs = append(requests.Verbs, "create")
	}
	rules := []rbacv1.PolicyRule{requests,
		{APIGroups: requests.APIGroups, Resources: []string{"choopeningrequests"}, Verbs: []string{"get", "list"}},
		{APIGroups: requests.APIGroups, Resources: []string{"chopromotionrequests/status"}, Verbs: []string{"update"}},
		// An approval names the role it is given in, and that is in the membership.
		{APIGroups: requests.APIGroups, Resources: []string{"chodomainmemberships"}, ResourceNames: []string{membership.Name}, Verbs: []string{"get"}}}
	if slices.Contains(approverRoles, membership.Spec.Role) { // Nobody asks for what opens: chorister does.
		rules = append(rules, rbacv1.PolicyRule{APIGroups: requests.APIGroups, Resources: []string{"choopeningrequests/status"}, Verbs: []string{"update"}})
	}
	if len(sandboxes) > 0 {
		slices.Sort(sandboxes)
		rules = append(rules, rbacv1.PolicyRule{APIGroups: requests.APIGroups, Resources: []string{"chosandboxes"}, ResourceNames: sandboxes, Verbs: []string{"get"}})
	}
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("membership-%s-promotions", membership.Name),
			Namespace: membership.Namespace,
			Labels:    membershipLabels(membership),
		},
		Rules: rules,
	}
}

// ensureRole creates or corrects the Role of a membership. Without give it only takes
// away, which doesn't wait for the audit log. Like hasBinding, it returns a RefusedError
// if somebody else's has its name.
func (r *ChoDomainMembershipReconciler) ensureRole(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, desired *rbacv1.Role, give bool) error {
	existing := &rbacv1.Role{}
	err := r.uncached().Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if errors.IsNotFound(err) {
		if !give {
			return nil
		}
		made := desired.DeepCopy()
		if err := r.Create(ctx, made); err != nil {
			return err
		}
		return r.accessGiven(ctx, membership, desired, made)
	}
	if err != nil {
		return err
	}
	if !hasLabels(existing, desired.Labels) {
		return &ownership.RefusedError{Namespace: desired.Namespace, Reason: fmt.Sprintf(
			"Role %s exists already and was not made for this membership: remove it or rename the membership", desired.Name)}
	}
	rules := desired.Rules
	if !give {
		rules = commonRules(existing.Rules, desired.Rules)
	}
	if equality.Semantic.DeepEqual(existing.Rules, rules) {
		return nil
	}
	existing.Rules = rules
	if err := r.Update(ctx, existing); err != nil {
		return err
	}
	if !give {
		return accessWritten(membership, desired, existing, isWriting)
	}
	return r.accessGiven(ctx, membership, desired, existing)
}

// commonRules returns what of desired the existing rules allow already.
func commonRules(existing, desired []rbacv1.PolicyRule) []rbacv1.PolicyRule {
	var common []rbacv1.PolicyRule
	for _, rule := range desired {
		rule.Verbs = slices.DeleteFunc(slices.Clone(rule.Verbs), func(verb string) bool {
			return !slices.ContainsFunc(existing, func(e rbacv1.PolicyRule) bool {
				return slices.Contains(e.Verbs, verb) && slices.Equal(e.APIGroups, rule.APIGroups) &&
					slices.Equal(e.Resources, rule.Resources) && slices.Equal(e.ResourceNames, rule.ResourceNames)
			})
		})
		if len(rule.Verbs) > 0 {
			common = append(common, rule)
		}
	}
	return common
}

// finalizeMembership removes the access of a deleted membership and then lets
// the object go. It needs neither the application nor its namespaces.
func (r *ChoDomainMembershipReconciler) finalizeMembership(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership) error {
	if !controllerutil.ContainsFinalizer(membership, membershipFinalizerName) {
		return nil
	}
	if err := r.deleteMembershipBindings(ctx, membership, nil, nil); err != nil {
		return err
	}
	// The object stays until its removal is on record. The access is gone already.
	if err := auditEnd(ctx, r.Client, r.AuditLogger, membership, "MembershipRemoved", factDetails(nil, membershipFacts(membership))); err != nil {
		return err
	}
	if err := patchFinalizer(ctx, r.Client, membership, membershipFinalizerName, controllerutil.RemoveFinalizer); err != nil {
		return err
	}
	logf.FromContext(ctx).Info("Removed access of deleted ChoDomainMembership",
		"identity", membership.Spec.Identity, "role", membership.Spec.Role)
	return nil
}

// uncached reads past the cache, see APIReader.
func (r *ChoDomainMembershipReconciler) uncached() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// deleteMembershipBindings deletes every RoleBinding of the membership, in any
// namespace, that isn't exactly like one in keep. One that can't be deleted
// doesn't stop the others from going. Another namespace can have a membership of
// the same name, so both are compared. The UID isn't, to find what an earlier
// membership of this name left behind. It returns a heldError if one still gives rights afterwards.
func (r *ChoDomainMembershipReconciler) deleteMembershipBindings(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, keep []*rbacv1.RoleBinding, keptRole *rbacv1.Role) error {
	var declared []client.Object
	if keptRole != nil {
		declared = append(declared, keptRole)
	}
	for _, rb := range keep {
		declared = append(declared, rb)
	}
	// If it can't be saved who changed something, this takes away all the same what isn't due, and gives nothing.
	lookErr := r.lookAtAccess(ctx, membership, declared)
	if errors.IsConflict(lookErr) {
		return lookErr
	}
	rbList := &rbacv1.RoleBindingList{}
	ofMembership := client.MatchingLabels{
		labelMembership:          membership.Name,
		labelMembershipNamespace: membership.Namespace,
	}
	if err := r.uncached().List(ctx, rbList, ofMembership); err != nil {
		return err
	}

	errs := []error{lookErr}
	held := &heldError{}
	var failed []client.Object
	for i := range rbList.Items {
		rb := &rbList.Items[i]
		if slices.ContainsFunc(keep, func(k *rbacv1.RoleBinding) bool {
			return k.Name == rb.Name && k.Namespace == rb.Namespace && sameBinding(rb, k)
		}) {
			continue
		}
		left, err := takeAway(ctx, r.Client, membership.UID, rb)
		if left != nil {
			held.left = append(held.left, left)
		}
		if left != nil || err != nil {
			failed = append(failed, rb)
		}
		errs = append(errs, err)
	}

	// The Role goes when no binding names it anymore.
	roles := &rbacv1.RoleList{}
	if err := r.uncached().List(ctx, roles, client.InNamespace(membership.Namespace), ofMembership); err != nil {
		return stderrors.Join(append(errs, err)...)
	}
	for i := range roles.Items {
		role := &roles.Items[i]
		if slices.ContainsFunc(keep, func(k *rbacv1.RoleBinding) bool {
			return k.Namespace == role.Namespace && k.RoleRef.Kind == "Role" && k.RoleRef.Name == role.Name && hasLabels(role, k.Labels)
		}) {
			continue
		}
		if err := r.Delete(ctx, role); client.IgnoreNotFound(err) != nil {
			errs, failed = append(errs, err), append(failed, role)
		}
	}
	forgetTaken(membership, declared, failed)
	errs = append(errs, sayEmptied(ctx, r.Client, r.AuditLogger, membership))
	if len(held.left) > 0 {
		errs = append(errs, held)
	}
	return stderrors.Join(errs...)
}

// saveStatus also says whether approvals can count by membership, see approval.WritersKnown.
func (r *ChoDomainMembershipReconciler) saveStatus(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership) error {
	approval.SayWritersKnown(membership)
	return r.Status().Update(ctx, membership)
}

// revokeMembership removes all access of a membership that no longer counts and
// says why in its status.
func (r *ChoDomainMembershipReconciler) revokeMembership(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, phase, reason, message string) error {
	if err := r.deleteMembershipBindings(ctx, membership, nil, nil); err != nil {
		return err
	}
	state := phase
	switch {
	case reason == reasonNamespaceRefused:
		state = membershipStateRefused
	case state == "":
		state = membershipStateInvalid
	}
	if err := auditMembership(ctx, r.Client, r.AuditLogger, membership, state, message); err != nil {
		return err
	}
	membership.Status.Phase = phase
	membership.Status.RoleBindingRef = ""
	setCondition(&membership.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: membership.Generation,
	})
	if err := r.saveStatus(ctx, membership); err != nil {
		return err
	}
	logf.FromContext(ctx).Info("Revoked ChoDomainMembership access",
		"identity", membership.Spec.Identity, "role", membership.Spec.Role, "reason", reason)
	return nil
}

func membershipLabels(membership *choristerv1alpha1.ChoDomainMembership) map[string]string {
	return map[string]string{
		labelApplication:         membership.Spec.Application,
		labelDomain:              membership.Spec.Domain,
		labelMembership:          membership.Name,
		labelMembershipNamespace: membership.Namespace,
		labelMembershipUID:       string(membership.UID),
	}
}

func hasLabels(obj client.Object, want map[string]string) bool {
	for key, value := range want {
		if obj.GetLabels()[key] != value {
			return false
		}
	}
	return true
}

// membershipRoleBinding returns the RoleBinding that gives the member clusterRole in namespace.
func membershipRoleBinding(membership *choristerv1alpha1.ChoDomainMembership, name, namespace, clusterRole string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    membershipLabels(membership),
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:     rbacv1.UserKind,
				Name:     membership.Spec.Identity,
				APIGroup: rbacv1.GroupName,
			},
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     clusterRole,
		},
	}
}

// sameBinding tells whether a RoleBinding gives the desired access and belongs to
// the same membership, down to its UID.
func sameBinding(existing, desired *rbacv1.RoleBinding) bool {
	return hasLabels(existing, desired.Labels) && existing.RoleRef == desired.RoleRef && equality.Semantic.DeepEqual(existing.Subjects, desired.Subjects)
}

// isLeftOver tells whether existing is what a finalizer kept of the desired one when this access ended before.
func isLeftOver(existing, desired *rbacv1.RoleBinding) bool {
	return existing.DeletionTimestamp != nil && len(existing.Subjects) == 0 && hasLabels(existing, desired.Labels) && existing.RoleRef == desired.RoleRef
}

// giveBinding makes the desired RoleBinding, also from what is left of an earlier one.
func (r *ChoDomainMembershipReconciler) giveBinding(ctx context.Context, c client.Client, membership *choristerv1alpha1.ChoDomainMembership, desired *rbacv1.RoleBinding) error {
	made := desired.DeepCopy()
	err := c.Create(ctx, made)
	if err == nil {
		return r.accessGiven(ctx, membership, desired, made)
	}
	if !errors.IsAlreadyExists(err) {
		return err
	}
	existing := &rbacv1.RoleBinding{}
	if getErr := r.uncached().Get(ctx, client.ObjectKeyFromObject(desired), existing); getErr != nil || !isLeftOver(existing, desired) {
		return err
	}
	existing.Subjects = desired.Subjects
	filledAgain(existing.UID)
	if err := c.Update(ctx, existing); err != nil {
		return err
	}
	return r.accessGiven(ctx, membership, desired, existing)
}

// hasBinding tells whether the desired RoleBinding is there. It returns a
// RefusedError if somebody else's has its name: that isn't chorister's to change.
func (r *ChoDomainMembershipReconciler) hasBinding(ctx context.Context, desired *rbacv1.RoleBinding) (bool, error) {
	existing := &rbacv1.RoleBinding{}
	if err := r.uncached().Get(ctx, client.ObjectKeyFromObject(desired), existing); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if isLeftOver(existing, desired) {
		return false, nil
	}
	if !sameBinding(existing, desired) {
		return false, &ownership.RefusedError{Namespace: desired.Namespace, Reason: fmt.Sprintf(
			"RoleBinding %s exists already and was not made for this membership: remove it or rename the membership", desired.Name)}
	}
	return true, nil
}

// roleToClusterRole maps a membership role to the corresponding Kubernetes ClusterRole.
func roleToClusterRole(role string) string {
	switch role {
	case "org-admin":
		return "admin"
	case "domain-admin":
		return "admin"
	case "developer":
		return "edit"
	case roleViewer:
		return "view"
	default:
		return "view"
	}
}

// membershipsFor returns the memberships that a change of an application or a
// sandbox can touch: a domain that turned restricted, or a new sandbox owner. The
// namespace of a domain or sandbox counts too, because access waits until it is there. So
// does the moment when the audit log has their change, because access waits for that as well.
func (r *ChoDomainMembershipReconciler) membershipsFor(ctx context.Context, obj client.Object) []reconcile.Request {
	app := obj.GetName()
	if sb, ok := obj.(*choristerv1alpha1.ChoSandbox); ok {
		app = sb.Spec.Application
	}
	home := obj.GetNamespace()
	if ns, ok := obj.(*corev1.Namespace); ok {
		app, home = ns.Labels[labelApplication], ownership.HomeOf(ns.Annotations[ownership.Annotation])
	}
	if app == "" {
		return nil
	}
	list := &choristerv1alpha1.ChoDomainMembershipList{}
	if err := r.List(ctx, list, client.InNamespace(home)); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list ChoDomainMemberships", "application", app)
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if list.Items[i].Spec.Application == app {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoDomainMembershipReconciler) SetupWithManager(mgr ctrl.Manager) error {
	onChange := builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, getsOnRecord, comesInForce))
	return ctrl.NewControllerManagedBy(mgr).
		WithEventFilter(seesDeletions).
		WithOptions(closesOnTime()).
		For(&choristerv1alpha1.ChoDomainMembership{}).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.membershipsFor), onChange).
		Watches(&choristerv1alpha1.ChoSandbox{}, handler.EnqueueRequestsFromMapFunc(r.membershipsFor), onChange).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.membershipsFor)).
		// The application watches the metadata of all of these too, see watchRules.
		WatchesMetadata(&rbacv1.Role{}, onAccessChange()).
		WatchesMetadata(&rbacv1.RoleBinding{}, onAccessChange()).
		Named("chodomainmembership").
		Complete(r)
}
