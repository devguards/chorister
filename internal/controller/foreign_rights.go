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
	"encoding/json"
	"fmt"
	"slices"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var (
	roleBindingKind = rbacv1.SchemeGroupVersion.WithKind("RoleBinding")
	roleKind        = rbacv1.SchemeGroupVersion.WithKind("Role")
)

// onlyMemberships is about RoleBindings from before the admission rules, or made while
// they were off.
var onlyMemberships = foreignKind{
	detail: "binding", found: "ForeignRoleBindingFound", gone: "ForeignRoleBindingGone",
	condition: "RightsFromMemberships", reason: "OtherRights",
	ok: "Every RoleBinding here comes from a membership, or is for the pods of a database",
	wrong: "No membership gives these rights, so they don't end with one. Delete them, and give people access with " +
		"chorister admin member add: ",
}

// foreignRights returns the RoleBindings in the namespaces that neither a membership nor
// the operator of a database explains. roleOf tells which ClusterRole a membership gives
// in a namespace, or "".
func (k *ruleKeeper) foreignRights(ctx context.Context, namespaces []string, roleOf func(m *choristerv1alpha1.ChoDomainMembership, namespace string) string) ([]*unstructured.Unstructured, error) {
	var found []*unstructured.Unstructured
	remembered, _ := seenBindings.LoadOrStore(k.obj.GetUID(), map[types.UID]seenBinding{})
	before, next := remembered.(map[types.UID]seenBinding), map[types.UID]seenBinding{}
	for _, namespace := range namespaces {
		items, err := k.list(ctx, roleBindingKind, namespace)
		if err != nil {
			return nil, err
		}
		for i := range items {
			binding := &rbacv1.RoleBinding{}
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(items[i].Object, binding); err != nil {
				return nil, err
			}
			if len(binding.Subjects) == 0 { // One that is being deleted counts as long as it is there.
				continue
			}
			explained, err := k.fromMembership(ctx, binding, roleOf, false)
			if err == nil && !explained {
				if explained, err = k.ofDatabase(ctx, binding); explained {
					next[binding.UID] = seenBinding{state: ruleState(&items[i])}
				} else if err == nil {
					if seen, ok := wasOfDatabase(before, binding, ruleState(&items[i])); seen.state != "" {
						next[binding.UID], explained = seen, ok
					}
				}
			}
			if err == nil && !explained {
				explained, err = k.wasBehind(ctx, binding, roleOf)
			}
			if err != nil {
				return nil, err
			}
			if !explained {
				if err := k.addRules(ctx, &items[i]); err != nil {
					return nil, err
				}
				found = append(found, &items[i])
			}
		}
	}
	seenBindings.Store(k.obj.GetUID(), next)
	return found, nil
}

const (
	// roleMadeField is where addRules puts when the Role was made. It is "" if there is none.
	roleMadeField = "roleMade"
	noSuchRole    = "none, there is no such role"
	// madeDetail says when a RoleBinding was made that gives these rights since later, or nobody knows since when.
	madeDetail = "made"
)

// rightsSince returns since when a RoleBinding that is new to chorister gives somebody what it gives, or no time if nobody knows.
// It can have been there for long without that: empty, for somebody else, or for a Role that somebody made later. The API server
// notes when each program last wrote, and it has one time for all that this program wrote. So the right can be older, if
// the same program came back for a label, but never older than the RoleBinding. What chorister itself wrote was right once.
func rightsSince(binding *unstructured.Unstructured) metav1.Time {
	var since metav1.Time
	for _, entry := range binding.GetManagedFields() {
		var fields map[string]any
		if entry.Time == nil || entry.FieldsV1 == nil || json.Unmarshal(entry.FieldsV1.Raw, &fields) != nil {
			continue
		}
		// Those who are in there together wrote the same. A change takes it away from all others.
		if _, wrote := fields["f:subjects"]; wrote && (since.IsZero() || entry.Time.Before(&since)) {
			if entry.Manager == ourName() {
				return metav1.Time{}
			}
			since = *entry.Time
		}
	}
	made := binding.GetCreationTimestamp()
	role, _ := binding.Object[roleMadeField].(string)
	if made, err := time.Parse(time.RFC3339, role); err == nil && !since.IsZero() && since.Time.Before(made) {
		since = metav1.NewTime(made)
	}
	if !since.IsZero() && since.Sub(made.Time) <= time.Second { // The API server takes the two times one after the other.
		return made
	}
	return since
}

// addRules gives a RoleBinding a spec, which is what the audit log shows of something that was found, with what its
// role allows. Whoever changes the Role gives other rights with it, while the RoleBinding stays as it is. So this is
// part of ruleState, and who wrote the Role counts like who wrote the RoleBinding.
func (k *ruleKeeper) addRules(ctx context.Context, binding *unstructured.Unstructured) error {
	kind, _, _ := unstructured.NestedString(binding.Object, "roleRef", "kind")
	name, _, _ := unstructured.NestedString(binding.Object, "roleRef", "name")
	var rules any = "those of a ClusterRole, which chorister can't read"
	if kind == roleKind.Kind {
		role := &unstructured.Unstructured{}
		role.SetGroupVersionKind(roleKind)
		err := k.target.Get(ctx, client.ObjectKey{Namespace: binding.GetNamespace(), Name: name}, role)
		switch {
		case errors.IsNotFound(err):
			rules, binding.Object[roleMadeField] = noSuchRole, ""
		case err != nil: // As a text in the event it would look like a change.
			return fmt.Errorf("read Role %s, which RoleBinding %s names: %w", name, binding.GetName(), err)
		default:
			rules, binding.Object[roleMadeField] = role.Object["rules"], role.GetCreationTimestamp().UTC().Format(time.RFC3339)
			binding.SetManagedFields(append(binding.GetManagedFields(), role.GetManagedFields()...))
		}
	}
	binding.Object["spec"] = map[string]any{"roleRef": binding.Object["roleRef"], "subjects": binding.Object["subjects"], "rules": rules}
	binding.Object[programsField] = shortHash(rules)
	return nil
}

// wasBehind looks again at a binding that nothing explains, before anybody is accused. The
// cache may not have its membership yet, or not its latest state. And a membership that ends
// takes its bindings away first, so one that is gone after the membership was read was fine.
func (k *ruleKeeper) wasBehind(ctx context.Context, binding *rbacv1.RoleBinding, roleOf func(*choristerv1alpha1.ChoDomainMembership, string) string) (bool, error) {
	if explained, err := k.fromMembership(ctx, binding, roleOf, true); err != nil || explained {
		return explained, err
	}
	now := &unstructured.Unstructured{}
	now.SetGroupVersionKind(roleBindingKind)
	err := k.target.Get(ctx, client.ObjectKeyFromObject(binding), now)
	return errors.IsNotFound(err) || err == nil && now.GetUID() != binding.UID, client.IgnoreNotFound(err)
}

// membershipOf follows the labels of a binding to its membership, or returns nil: anybody can
// copy a label. With latest it asks the API server and not the cache.
func (k *ruleKeeper) membershipOf(ctx context.Context, binding *rbacv1.RoleBinding, latest bool) (*choristerv1alpha1.ChoDomainMembership, error) {
	name := binding.Labels[labelMembership]
	if name == "" {
		return nil, nil
	}
	m := &choristerv1alpha1.ChoDomainMembership{}
	key := client.ObjectKey{Namespace: binding.Labels[labelMembershipNamespace], Name: name}
	if latest {
		o := &unstructured.Unstructured{} // see readRule
		o.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoDomainMembership"))
		if err := k.home.Get(ctx, key, o); err != nil {
			return nil, client.IgnoreNotFound(err)
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, m); err != nil {
			return nil, err
		}
	} else if err := k.home.Get(ctx, key, m); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if string(m.UID) != binding.Labels[labelMembershipUID] {
		return nil, nil
	}
	return m, nil
}

// fromMembership tells whether a binding gives what its membership says.
func (k *ruleKeeper) fromMembership(ctx context.Context, binding *rbacv1.RoleBinding, roleOf func(*choristerv1alpha1.ChoDomainMembership, string) string, latest bool) (bool, error) {
	m, err := k.membershipOf(ctx, binding, latest)
	if m == nil || err != nil {
		return false, err
	}
	ready := meta.FindStatusCondition(m.Status.Conditions, "Ready")
	if !m.DeletionTimestamp.IsZero() || ready == nil || ready.ObservedGeneration != m.Generation {
		return true, nil // It is being given or taken away. That wakes the controller again.
	}
	// The bindings are made when the log has the access, and the phase is saved after them.
	given := holdsAccess(m) || slices.Contains(auditedFacts(m.Status.Audited), "state="+membershipActive)
	role := roleOf(m, binding.Namespace)
	return given && role != "" &&
		sameBinding(binding, membershipRoleBinding(m, binding.Name, binding.Namespace, role)), nil
}

// endOldOwner takes away what the membership of the owner on record gave them in a sandbox that
// has another owner now. The controller of the memberships does the same, but perhaps only after
// the new owner is on record. From then on nothing explains such a binding.
func (k *ruleKeeper) endOldOwner(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, namespace string) error {
	if sandbox.Status.Audited == nil || slices.Contains(sandbox.Status.Audited.Facts, "owner="+sandbox.Spec.Owner) {
		return nil
	}
	items, err := k.list(ctx, roleBindingKind, namespace)
	if err != nil {
		return err
	}
	for i := range items {
		binding := &rbacv1.RoleBinding{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(items[i].Object, binding); err != nil {
			return err
		}
		m, err := k.membershipOf(ctx, binding, true)
		if err != nil {
			return err
		}
		if m == nil || m.Namespace != sandbox.Namespace || m.Spec.Application != sandbox.Spec.Application || m.Spec.Domain != sandbox.Spec.Domain ||
			!slices.Contains(sandbox.Status.Audited.Facts, "owner="+m.Spec.Identity) ||
			!sameBinding(binding, membershipRoleBinding(m, binding.Name, namespace, roleToClusterRole(m.Spec.Role))) {
			continue
		}
		if err := noteRemoval(ctx, k.home, m, binding); err != nil {
			return err
		}
		if left, err := takeAway(ctx, k.target, k.obj.GetUID(), binding, client.Preconditions{UID: &binding.UID}); err != nil {
			return err
		} else if left != nil {
			return &heldError{[]client.Object{left}}
		}
	}
	return nil
}

// ofDatabase tells whether a binding is one that StackGres makes for the pods of a database.
// It owns those through an object that chorister made, and removes others that claim that.
// What their Role allows is for compareRoles.
func (k *ruleKeeper) ofDatabase(ctx context.Context, binding *rbacv1.RoleBinding) (bool, error) {
	owner := metav1.GetControllerOf(binding)
	if owner == nil || binding.RoleRef.Kind != "Role" || slices.ContainsFunc(binding.Subjects, func(s rbacv1.Subject) bool {
		return s.Kind != rbacv1.ServiceAccountKind || s.Namespace != binding.Namespace
	}) {
		return false, nil
	}
	kinds := []schema.GroupVersionKind{sgClusterGVK, sgBackupGVK}
	at := slices.IndexFunc(kinds, func(kind schema.GroupVersionKind) bool {
		group, err := schema.ParseGroupVersion(owner.APIVersion)
		return err == nil && group.Group == kind.Group && owner.Kind == kind.Kind
	})
	if at < 0 {
		return false, nil
	}
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(kinds[at])
	err := k.target.Get(ctx, client.ObjectKey{Namespace: binding.Namespace, Name: owner.Name}, object)
	if errors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return false, nil
	}
	return err == nil && object.GetUID() == owner.UID, err
}
