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
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const (
	labelMembership = "chorister.dev/membership"
	// labelMembershipNamespace tells apart memberships of the same name in
	// different namespaces, so that one never deletes the bindings of the other.
	labelMembershipNamespace = "chorister.dev/membership-namespace"
	// labelMembershipUID tells a membership from an earlier one of the same name.
	labelMembershipUID = "chorister.dev/membership-uid"
	// membershipFinalizerName keeps a deleted membership until its access is gone.
	membershipFinalizerName = "chorister.dev/membership-access"

	membershipActive = "Active"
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
func (r *ChoDomainMembershipReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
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

	if !membership.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalizeMembership(ctx, membership)
	}

	// The finalizer has to be there before any access is given out.
	if controllerutil.AddFinalizer(membership, membershipFinalizerName) {
		if err := r.Update(ctx, membership); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Check membership expiry
	if membership.Spec.ExpiresAt != nil && !membership.Spec.ExpiresAt.Time.IsZero() {
		if time.Now().After(membership.Spec.ExpiresAt.Time) {
			return ctrl.Result{}, r.revokeMembership(ctx, membership, "Expired", "Expired",
				"Membership has expired, RoleBindings removed")
		}
	}

	// OIDC group sync: verify identity still belongs to the group
	if membership.Spec.Source == "oidc-group" && membership.Spec.OIDCGroup != "" && r.OIDCGroupChecker != nil {
		isMember, err := r.OIDCGroupChecker.IsMember(ctx, membership.Spec.OIDCGroup, membership.Spec.Identity)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("checking OIDC group membership: %w", err)
		}
		if !isMember {
			return ctrl.Result{RequeueAfter: oidcSyncRequeueInterval}, r.revokeMembership(ctx, membership,
				"Deprovisioned", "OIDCGroupRemoved",
				fmt.Sprintf("Identity %q is no longer a member of OIDC group %q", membership.Spec.Identity, membership.Spec.OIDCGroup))
		}
	}

	// Look up the ChoApplication to find domain sensitivity and validate restricted domains
	app := &choristerv1alpha1.ChoApplication{}
	appKey := types.NamespacedName{Name: membership.Spec.Application, Namespace: membership.Namespace}
	if err := r.Get(ctx, appKey, app); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, r.revokeMembership(ctx, membership, "", "ApplicationNotFound",
				fmt.Sprintf("Application %q not found", membership.Spec.Application))
		}
		return ctrl.Result{}, err
	}

	// Find domain and check sensitivity
	var domainSensitivity string
	for _, d := range app.Spec.Domains {
		if d.Name == membership.Spec.Domain {
			domainSensitivity = d.Sensitivity
			break
		}
	}

	// Restricted domains require expiresAt
	if domainSensitivity == "restricted" && membership.Spec.ExpiresAt == nil {
		return ctrl.Result{}, r.revokeMembership(ctx, membership, "", "ExpiryRequired",
			"Restricted domain membership requires expiresAt to be set")
	}

	domainNs := fmt.Sprintf("%s-%s", membership.Spec.Application, membership.Spec.Domain)

	// Another application of the same name may have this namespace.
	err := ownership.RequireOwner(ctx, r.Client, domainNs, ownership.ApplicationOwner(app))
	var prodRbName string
	if err == nil {
		prodRbName, err = r.reconcileMembershipBindings(ctx, membership, domainNs, app.Spec.Policy.Promotion.AllowedRoles)
	}
	if ownership.IsRefused(err) {
		return ctrl.Result{RequeueAfter: time.Minute}, r.revokeMembership(ctx, membership, "", reasonNamespaceRefused, err.Error())
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	// Update status
	membership.Status.Phase = membershipActive
	membership.Status.RoleBindingRef = prodRbName
	setCondition(&membership.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            fmt.Sprintf("View-only RoleBinding created in production namespace %s; role %q bound in owned sandbox namespaces", domainNs, membership.Spec.Role),
		ObservedGeneration: membership.Generation,
	})

	if err := r.Status().Update(ctx, membership); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoDomainMembership", "identity", membership.Spec.Identity, "role", membership.Spec.Role, "namespace", domainNs)

	// If there's an expiry, requeue before it expires
	if membership.Spec.ExpiresAt != nil {
		untilExpiry := time.Until(membership.Spec.ExpiresAt.Time)
		if untilExpiry > 0 {
			// For OIDC-sourced memberships, use the shorter of expiry or sync interval
			if membership.Spec.Source == "oidc-group" && oidcSyncRequeueInterval < untilExpiry {
				return ctrl.Result{RequeueAfter: oidcSyncRequeueInterval}, nil
			}
			return ctrl.Result{RequeueAfter: untilExpiry}, nil
		}
	}

	// OIDC-sourced memberships need periodic re-reconciliation
	if membership.Spec.Source == "oidc-group" {
		return ctrl.Result{RequeueAfter: oidcSyncRequeueInterval}, nil
	}

	return ctrl.Result{}, nil
}

// reconcileMembershipBindings creates the RoleBindings for a membership.
// Sandbox namespaces owned by the member get the role-appropriate binding;
// the production (domain) namespace is view-only for every human role.
// RBAC is additive, so the full role must never be bound in production:
// a single edit/admin binding there would void the read-only guarantee.
// In the namespace of the membership it gives the rights for promotions, see promotionRules.
// It returns the name of the production view-only RoleBinding.
func (r *ChoDomainMembershipReconciler) reconcileMembershipBindings(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, domainNs string, approverRoles []string) (string, error) {
	clusterRole := roleToClusterRole(membership.Spec.Role)
	rbName := fmt.Sprintf("membership-%s", membership.Name)

	// For sandbox-specific bindings, list all sandbox namespaces for this domain.
	sandboxList := &choristerv1alpha1.ChoSandboxList{}
	if err := r.List(ctx, sandboxList, client.InNamespace(membership.Namespace)); err != nil {
		return "", err
	}

	var desired []*rbacv1.RoleBinding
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
				return "", err
			}
			desired = append(desired, membershipRoleBinding(membership, rbName, sbNs, clusterRole))
		}
	}

	// Production namespace: view-only for all human roles
	prodRbName := fmt.Sprintf("membership-%s-prod", membership.Name)
	desired = append(desired, membershipRoleBinding(membership, prodRbName, domainNs, "view"))

	promotions := promotionRole(membership, approverRoles)
	if promotions != nil {
		rb := membershipRoleBinding(membership, promotions.Name, promotions.Namespace, promotions.Name)
		rb.RoleRef.Kind = "Role"
		desired = append(desired, rb)
	}

	// Take old access away first: a namespace that is missing below must not
	// keep the previous identity, role or domain in place.
	if err := r.deleteMembershipBindings(ctx, membership, desired); err != nil {
		return "", err
	}
	var missing []*rbacv1.RoleBinding
	for _, rb := range desired {
		if exists, err := r.hasBinding(ctx, rb); err != nil {
			return "", err
		} else if !exists {
			missing = append(missing, rb)
		}
	}
	// New access only once it is on record.
	if err := auditMembership(ctx, r.Client, r.AuditLogger, membership, membershipActive, ""); err != nil {
		return "", err
	}
	if promotions != nil {
		if err := r.ensureRole(ctx, promotions); err != nil {
			return "", err
		}
	}
	for _, rb := range missing {
		if err := r.Create(ctx, rb); err != nil {
			return "", err
		}
	}
	return prodRbName, nil
}

// promotionRole returns the Role for a member's part in promotions, or nil if there
// is none. Everybody but a viewer may ask for one, and those whose role the
// application counts may approve or reject. Which request they may decide on, and how,
// is up to the webhook: a Role can't tell the requests of one application from another's.
func promotionRole(membership *choristerv1alpha1.ChoDomainMembership, approverRoles []string) *rbacv1.Role {
	requests := rbacv1.PolicyRule{APIGroups: []string{choristerv1alpha1.GroupVersion.Group},
		Resources: []string{"chopromotionrequests"}, Verbs: []string{"get", "list"}}
	asks := membership.Spec.Role != roleViewer
	if asks {
		requests.Verbs = append(requests.Verbs, "create")
	}
	rules := []rbacv1.PolicyRule{requests}
	if slices.Contains(approverRoles, membership.Spec.Role) {
		rules = append(rules,
			rbacv1.PolicyRule{APIGroups: requests.APIGroups, Resources: []string{"chopromotionrequests/status"}, Verbs: []string{"update"}},
			// An approval names the role it is given in, and that is in the membership.
			rbacv1.PolicyRule{APIGroups: requests.APIGroups, Resources: []string{"chodomainmemberships"},
				ResourceNames: []string{membership.Name}, Verbs: []string{"get"}})
	} else if !asks {
		return nil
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

// ensureRole creates or corrects the Role of a membership. Like hasBinding, it
// returns a RefusedError if somebody else's has its name.
func (r *ChoDomainMembershipReconciler) ensureRole(ctx context.Context, desired *rbacv1.Role) error {
	existing := &rbacv1.Role{}
	err := r.uncached().Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	if !hasLabels(existing, desired.Labels) {
		return &ownership.RefusedError{Namespace: desired.Namespace, Reason: fmt.Sprintf(
			"Role %s exists already and was not made for this membership: remove it or rename the membership", desired.Name)}
	}
	if equality.Semantic.DeepEqual(existing.Rules, desired.Rules) {
		return nil
	}
	existing.Rules = desired.Rules
	return r.Update(ctx, existing)
}

// finalizeMembership removes the access of a deleted membership and then lets
// the object go. It needs neither the application nor its namespaces.
func (r *ChoDomainMembershipReconciler) finalizeMembership(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership) error {
	if !controllerutil.ContainsFinalizer(membership, membershipFinalizerName) {
		return nil
	}
	if err := r.deleteMembershipBindings(ctx, membership, nil); err != nil {
		return err
	}
	// The object stays until its removal is on record. The access is gone already.
	if err := deliverAudit(ctx, r.Client, r.AuditLogger, membership); err != nil {
		return err
	}
	if err := writeAudit(ctx, r.Client, r.AuditLogger, membership, newAuditEvent(membership, "MembershipRemoved",
		auditActorUnknown, auditResultSuccess, factDetails(nil, membershipFacts(membership)))); err != nil {
		return err
	}
	controllerutil.RemoveFinalizer(membership, membershipFinalizerName)
	if err := r.Update(ctx, membership); err != nil {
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
// membership of this name left behind.
func (r *ChoDomainMembershipReconciler) deleteMembershipBindings(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, keep []*rbacv1.RoleBinding) error {
	rbList := &rbacv1.RoleBindingList{}
	ofMembership := client.MatchingLabels{
		labelMembership:          membership.Name,
		labelMembershipNamespace: membership.Namespace,
	}
	if err := r.uncached().List(ctx, rbList, ofMembership); err != nil {
		return err
	}

	var errs []error
	for i := range rbList.Items {
		rb := &rbList.Items[i]
		if slices.ContainsFunc(keep, func(k *rbacv1.RoleBinding) bool {
			return k.Name == rb.Name && k.Namespace == rb.Namespace && sameBinding(rb, k)
		}) {
			continue
		}
		if err := r.Delete(ctx, rb); err != nil && !errors.IsNotFound(err) {
			errs = append(errs, err)
		}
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
			errs = append(errs, err)
		}
	}
	return stderrors.Join(errs...)
}

// revokeMembership removes all access of a membership that no longer counts and
// says why in its status.
func (r *ChoDomainMembershipReconciler) revokeMembership(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, phase, reason, message string) error {
	if err := r.deleteMembershipBindings(ctx, membership, nil); err != nil {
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
	if err := r.Status().Update(ctx, membership); err != nil {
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

// hasBinding tells whether the desired RoleBinding is there. It returns a
// RefusedError if somebody else's has its name: that isn't chorister's to change.
func (r *ChoDomainMembershipReconciler) hasBinding(ctx context.Context, desired *rbacv1.RoleBinding) (bool, error) {
	existing := &rbacv1.RoleBinding{}
	if err := r.uncached().Get(ctx, client.ObjectKeyFromObject(desired), existing); err != nil {
		return false, client.IgnoreNotFound(err)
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
// namespace of a domain or sandbox counts too, because access waits until it is there.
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
	onSpecChange := builder.WithPredicates(predicate.GenerationChangedPredicate{})
	return ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoDomainMembership{}).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.membershipsFor), onSpecChange).
		Watches(&choristerv1alpha1.ChoSandbox{}, handler.EnqueueRequestsFromMapFunc(r.membershipsFor), onSpecChange).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.membershipsFor)).
		Named("chodomainmembership").
		Complete(r)
}
