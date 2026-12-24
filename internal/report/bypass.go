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

package report

import (
	"context"
	"fmt"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/query"
)

// switchOff is the way of an administrator. The admission policies ask for the same right
// before they let somebody into chorister's own namespace.
const switchOff = "may change or delete the rules"

// waysRound are the rights that lead past the admission rules. They let the accounts of
// Kubernetes and of operators through, so it is enough to act as one of those.
var waysRound = []struct {
	way                      string
	groups, resources, verbs []string
	clusterOnly              bool // no use in a single namespace
}{
	{switchOff, []string{"admissionregistration.k8s.io"}, []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings",
		"validatingwebhookconfigurations", "mutatingwebhookconfigurations"}, []string{"create", "update", "patch", "delete", "deletecollection"}, true},
	{"may give out any right", []string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind", "escalate"}, true},
	{"may impersonate others", []string{"", "authentication.k8s.io"}, []string{"users", "groups", "serviceaccounts", "userextras"}, []string{"impersonate"}, false},
	{"may take tokens of service accounts", []string{""}, []string{"serviceaccounts/token"}, []string{"create"}, false},
	{"may start pods", []string{"", "apps", "batch"}, []string{"pods", "replicationcontrollers", "deployments", "replicasets", "statefulsets",
		"daemonsets", "jobs", "cronjobs"}, []string{"create", "update", "patch"}, false},
	{"may get into pods", []string{""}, []string{"pods/exec", "pods/attach", "pods/ephemeralcontainers"}, []string{"create", "get", "update", "patch"}, false},
	{"may get into pods through their node", []string{""}, []string{"nodes/proxy"}, []string{"create", "get"}, true},
}

// waysOf returns which of the waysRound a role gives, in the whole cluster or in one namespace.
func waysOf(rules []rbacv1.PolicyRule, wholeCluster bool) []string {
	var ways []string
	for _, w := range waysRound {
		if (wholeCluster || !w.clusterOnly) && slices.ContainsFunc(rules, func(rule rbacv1.PolicyRule) bool {
			return slices.ContainsFunc(rule.Resources, func(resource string) bool {
				if part, sub, ok := strings.Cut(resource, "/"); ok && part == "*" { // as in */exec
					return slices.ContainsFunc(w.resources, func(r string) bool { return strings.HasSuffix(r, "/"+sub) })
				}
				return resource == "*" || slices.Contains(w.resources, resource)
			}) && overlap(rule.APIGroups, w.groups) && overlap(rule.Verbs, w.verbs)
		}) {
			ways = append(ways, w.way)
		}
	}
	return ways
}

func overlap(given, wanted []string) bool {
	return slices.ContainsFunc(given, func(g string) bool { return g == "*" || slices.Contains(wanted, g) })
}

// checkBypass names who has rights that lead past the admission rules. Cluster
// administrators always do. Whether others need theirs is for people to judge, but a
// person who isn't an administrator should have a membership instead.
func checkBypass(ctx context.Context, c client.Client) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "only-admins-bypass-rules",
		Description: "Only cluster administrators have rights that lead past the admission rules, no other people",
	}
	const notSeen = "Not seen here: who is in a group, who has a certificate of an administrator or access to a node, and rights that don't come from RBAC"
	looked := "Read all cluster roles and who has them, and the roles in the namespaces of accounts that the rules let through. " + notSeen
	var f findings
	var clusterRoles rbacv1.ClusterRoleList
	var clusterBindings rbacv1.ClusterRoleBindingList
	var roles rbacv1.RoleList
	var bindings rbacv1.RoleBindingList
	for _, list := range []client.ObjectList{&clusterRoles, &clusterBindings, &roles, &bindings} {
		if err := c.List(ctx, list); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("who has which rights (%v)", err))
			f.apply(&check, looked)
			return check
		}
	}
	rules := map[string][]rbacv1.PolicyRule{}
	for _, role := range clusterRoles.Items {
		rules["ClusterRole/"+role.Name] = role.Rules
	}
	for _, role := range roles.Items {
		rules["Role/"+role.Namespace+"/"+role.Name] = role.Rules
	}

	var administrators, accounts []string
	letThrough := map[string]bool{metav1.NamespaceSystem: true} // namespaces with accounts that get past the rules
	for _, binding := range clusterBindings.Items {
		ways := waysOf(rules["ClusterRole/"+binding.RoleRef.Name], true)
		if len(ways) == 0 {
			continue
		}
		for _, s := range binding.Subjects {
			through := fmt.Sprintf("%s through ClusterRoleBinding %s (%s)", s.Name, binding.Name, binding.RoleRef.Name)
			switch {
			case partOfKubernetes(s) || s.Kind == rbacv1.ServiceAccountKind && s.Namespace == query.ControlPlaneNamespace:
			case s.Kind == rbacv1.ServiceAccountKind:
				letThrough[s.Namespace] = true
				accounts = append(accounts, s.Namespace+"/"+through)
			case slices.Contains(ways, switchOff):
				administrators = append(administrators, strings.ToLower(s.Kind)+" "+through)
			default:
				f.failed = append(f.failed, strings.ToLower(s.Kind)+" "+through+" "+strings.Join(ways, ", "))
			}
		}
	}
	for _, binding := range bindings.Items {
		// In chorister's own namespace the rules themselves see to it.
		if !letThrough[binding.Namespace] || binding.Namespace == query.ControlPlaneNamespace {
			continue
		}
		role := "ClusterRole/" + binding.RoleRef.Name
		if binding.RoleRef.Kind == "Role" {
			role = "Role/" + binding.Namespace + "/" + binding.RoleRef.Name
		}
		if ways := waysOf(rules[role], false); len(ways) > 0 {
			for _, s := range binding.Subjects {
				if s.Kind != rbacv1.ServiceAccountKind && !partOfKubernetes(s) {
					f.failed = append(f.failed, fmt.Sprintf("%s %s through RoleBinding %s/%s (%s) %s there, and so can act as an account that the rules let through",
						strings.ToLower(s.Kind), s.Name, binding.Namespace, binding.Name, binding.RoleRef.Name, strings.Join(ways, ", ")))
				}
			}
		}
	}
	if len(f.failed) == 0 {
		f.passed = append(f.passed, "nobody else")
	} else {
		f.failed = append(f.failed, "give these people a ChoDomainMembership instead")
	}
	for _, names := range []struct {
		what string
		list []string
	}{{"Administrators, who can switch the rules off", administrators}, {"Service accounts with such rights, for you to judge", accounts}} {
		if len(names.list) > 0 {
			looked += ". " + names.what + ": " + strings.Join(names.list, "; ")
		}
	}
	f.apply(&check, looked)
	return check
}

// partOfKubernetes reports whether a subject is one of Kubernetes' own. It keeps names
// with "system:" for itself, but some of its groups are everybody, or administrators.
func partOfKubernetes(s rbacv1.Subject) bool {
	switch s.Kind {
	case rbacv1.ServiceAccountKind:
		return s.Namespace == metav1.NamespaceSystem
	case rbacv1.GroupKind:
		return s.Name == "system:nodes" || strings.HasPrefix(s.Name, "system:bootstrappers")
	default:
		return strings.HasPrefix(s.Name, "system:") && !strings.HasPrefix(s.Name, "system:serviceaccount:") && s.Name != "system:anonymous"
	}
}
