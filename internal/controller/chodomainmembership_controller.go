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
)

const (
	labelMembership = "chorister.dev/membership"
	// labelMembershipNamespace tells apart memberships of the same name in
	// different namespaces, so that one never deletes the bindings of the other.
	labelMembershipNamespace = "chorister.dev/membership-namespace"
	// membershipFinalizerName keeps a deleted membership until its access is gone.
	membershipFinalizerName = "chorister.dev/membership-access"

	membershipActive = "Active"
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

	prodRbName, err := r.reconcileMembershipBindings(ctx, membership, domainNs)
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
// It returns the name of the production view-only RoleBinding.
func (r *ChoDomainMembershipReconciler) reconcileMembershipBindings(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, domainNs string) (string, error) {
	clusterRole := roleToClusterRole(membership.Spec.Role)
	rbName := fmt.Sprintf("membership-%s", membership.Name)

	// Remove the legacy full-role binding in the production namespace left by
	// earlier controller versions, which bound the member's role there.
	legacyRb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: rbName, Namespace: domainNs}}
	if err := r.Delete(ctx, legacyRb); err != nil && !errors.IsNotFound(err) {
		return "", err
	}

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
			desired = append(desired, membershipRoleBinding(membership, rbName, sbNs, clusterRole))
		}
	}

	// Production namespace: view-only for all human roles
	prodRbName := fmt.Sprintf("membership-%s-prod", membership.Name)
	desired = append(desired, membershipRoleBinding(membership, prodRbName, domainNs, "view"))

	// Take old access away first: a namespace that is missing below must not
	// keep the previous identity, role or domain in place.
	if err := r.deleteMembershipBindings(ctx, membership, desired); err != nil {
		return "", err
	}
	// New access only once it is on record.
	onRecord := membership.Status.Audited
	if err := auditMembership(ctx, r.Client, r.AuditLogger, membership, membershipActive, ""); err != nil {
		return "", err
	}
	if membership.Status.Audited != onRecord {
		if err := r.Status().Update(ctx, membership); err != nil {
			return "", err
		}
	}
	for _, rb := range desired {
		if err := r.ensureRoleBinding(ctx, rb); err != nil {
			return "", err
		}
	}
	return prodRbName, nil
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

// deleteMembershipBindings deletes every RoleBinding of the membership, in any
// namespace, that doesn't grant exactly what one in keep grants. One that can't
// be deleted doesn't stop the others from going.
func (r *ChoDomainMembershipReconciler) deleteMembershipBindings(ctx context.Context, membership *choristerv1alpha1.ChoDomainMembership, keep []*rbacv1.RoleBinding) error {
	var reader client.Reader = r.Client
	if r.APIReader != nil {
		reader = r.APIReader
	}
	rbList := &rbacv1.RoleBindingList{}
	if err := reader.List(ctx, rbList, client.MatchingLabels{labelMembership: membership.Name}); err != nil {
		return err
	}

	var errs []error
	for i := range rbList.Items {
		rb := &rbList.Items[i]
		// Bindings from earlier controller versions don't have this label.
		if ns, ok := rb.Labels[labelMembershipNamespace]; ok && ns != membership.Namespace {
			continue
		}
		if slices.ContainsFunc(keep, func(k *rbacv1.RoleBinding) bool {
			return k.Name == rb.Name && k.Namespace == rb.Namespace && k.RoleRef == rb.RoleRef &&
				equality.Semantic.DeepEqual(k.Subjects, rb.Subjects)
		}) {
			continue
		}
		if err := r.Delete(ctx, rb); err != nil && !errors.IsNotFound(err) {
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
	if state == "" {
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

// membershipRoleBinding returns the RoleBinding that gives the member clusterRole in namespace.
func membershipRoleBinding(membership *choristerv1alpha1.ChoDomainMembership, name, namespace, clusterRole string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				labelApplication:         membership.Spec.Application,
				labelDomain:              membership.Spec.Domain,
				labelMembership:          membership.Name,
				labelMembershipNamespace: membership.Namespace,
			},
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

// ensureRoleBinding creates or updates a RoleBinding.
func (r *ChoDomainMembershipReconciler) ensureRoleBinding(ctx context.Context, desired *rbacv1.RoleBinding) error {
	existing := &rbacv1.RoleBinding{}
	err := r.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	// Update if labels, subjects or roleRef changed
	needsUpdate := false
	if existing.Labels[labelMembershipNamespace] != desired.Labels[labelMembershipNamespace] {
		existing.Labels = desired.Labels
		needsUpdate = true
	}
	if len(existing.Subjects) != len(desired.Subjects) ||
		(len(existing.Subjects) > 0 && existing.Subjects[0].Name != desired.Subjects[0].Name) {
		existing.Subjects = desired.Subjects
		needsUpdate = true
	}
	if existing.RoleRef.Name != desired.RoleRef.Name {
		// RoleRef is immutable — delete and recreate
		if err := r.Delete(ctx, existing); err != nil {
			return err
		}
		return r.Create(ctx, desired)
	}
	if needsUpdate {
		return r.Update(ctx, existing)
	}
	return nil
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
	case "viewer":
		return "view"
	default:
		return "view"
	}
}

// membershipsFor returns the memberships that a change of an application or a
// sandbox can touch: a domain that turned restricted, or a new sandbox owner.
func (r *ChoDomainMembershipReconciler) membershipsFor(ctx context.Context, obj client.Object) []reconcile.Request {
	app := obj.GetName()
	if sb, ok := obj.(*choristerv1alpha1.ChoSandbox); ok {
		app = sb.Spec.Application
	}
	list := &choristerv1alpha1.ChoDomainMembershipList{}
	if err := r.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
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
		Named("chodomainmembership").
		Complete(r)
}
