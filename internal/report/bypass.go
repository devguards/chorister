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
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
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
	names                    []string // only for these objects, if a role names objects
	clusterOnly              bool     // A RoleBinding can't give it, or it is no use in a single namespace.
	beside                   bool     // The rules don't refuse it in chorister's own namespace.
}{
	{way: switchOff, groups: []string{"admissionregistration.k8s.io"}, resources: []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings",
		"mutatingadmissionpolicies", "mutatingadmissionpolicybindings", "validatingwebhookconfigurations", "mutatingwebhookconfigurations"}, verbs: anyChange, clusterOnly: true},
	{way: "may give out any right", groups: []string{rbacv1.GroupName}, resources: []string{"clusterroles", "roles"}, verbs: []string{"bind", "escalate"}, beside: true},
	{way: "may impersonate others", groups: []string{"", "authentication.k8s.io"}, resources: []string{"users", "groups", "serviceaccounts", "userextras"}, verbs: []string{"impersonate"}},
	{way: "may take tokens of service accounts", groups: []string{""}, resources: []string{"serviceaccounts/token"}, verbs: []string{"create"}},
	{way: "may read secrets", groups: []string{""}, resources: []string{"secrets"}, verbs: []string{"get", "list", "watch"}, beside: true},
	{way: "may make secrets, and with them tokens of service accounts", groups: []string{""}, resources: []string{"secrets"}, verbs: []string{"create", "update", "patch"}},
	{way: "may approve certificates for any name", groups: []string{"certificates.k8s.io"}, resources: []string{"signers"}, verbs: []string{"approve"},
		names: []string{"kubernetes.io/*", "kubernetes.io/kube-apiserver-client", "kubernetes.io/kube-apiserver-client-kubelet"}, clusterOnly: true},
	{way: "may start pods", groups: []string{"", "apps", "batch"}, resources: []string{"pods", "replicationcontrollers", "deployments", "replicasets", "statefulsets",
		"daemonsets", "jobs", "cronjobs"}, verbs: []string{"create", "update", "patch"}},
	{way: "may get into pods", groups: []string{""}, resources: []string{"pods/exec", "pods/attach", "pods/ephemeralcontainers"}, verbs: []string{"create", "get", "update", "patch"}},
	{way: "may reach pods past the network policies", groups: []string{""}, resources: []string{"pods/portforward", "pods/proxy", "services/proxy"},
		verbs: []string{"create", "get", "update", "patch", "delete"}},
	{way: "may get into pods through their node", groups: []string{""}, resources: []string{"nodes/proxy"}, verbs: []string{"create", "get"}, clusterOnly: true},
	{way: "may change nodes", groups: []string{""}, resources: []string{"nodes", "nodes/status"}, verbs: anyChange, clusterOnly: true},
	{way: "may make volumes on the disk of a node", groups: []string{""}, resources: []string{"persistentvolumes"}, verbs: []string{"create"}, clusterOnly: true},
	{way: "may lead the traffic of services elsewhere", groups: []string{"", "discovery.k8s.io", "cilium.io"}, resources: []string{"services", "endpoints", "endpointslices",
		"ciliumenvoyconfigs", "ciliumclusterwideenvoyconfigs", "ciliumlocalredirectpolicies"}, verbs: []string{"create", "update", "patch"}},
	{way: "may change what the cluster knows chorister's objects as, or who answers for them", groups: []string{"apiextensions.k8s.io", "apiregistration.k8s.io"},
		resources: []string{"customresourcedefinitions", "apiservices"}, verbs: anyChange, clusterOnly: true},
}

var anyChange = []string{"create", "update", "patch", "delete", "deletecollection"}

// reach is where a binding gives its rights.
type reach int

const (
	wholeCluster reach = iota
	oneNamespace
	ownNamespace // of chorister, where the rules refuse most of the ways
)

// waysOf returns which of the waysRound a role gives.
func waysOf(rules []rbacv1.PolicyRule, where reach) []string {
	var ways []string
	for _, w := range waysRound {
		if where != wholeCluster && w.clusterOnly || where == ownNamespace && !w.beside {
			continue
		}
		if slices.ContainsFunc(rules, func(rule rbacv1.PolicyRule) bool {
			return slices.ContainsFunc(rule.Resources, func(resource string) bool {
				if part, sub, ok := strings.Cut(resource, "/"); ok && part == "*" { // as in */exec
					return slices.ContainsFunc(w.resources, func(r string) bool { return strings.HasSuffix(r, "/"+sub) })
				}
				return resource == "*" || slices.Contains(w.resources, resource)
			}) && overlap(rule.APIGroups, w.groups) && overlap(rule.Verbs, w.verbs) &&
				(w.names == nil || len(rule.ResourceNames) == 0 || overlap(rule.ResourceNames, w.names))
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
// administrators always do. Whether an operator needs its rights is for people to judge,
// but a person who isn't an administrator should have a membership instead, and whoever
// may start pods in a domain can act as the accounts there.
func checkBypass(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "only-admins-bypass-rules",
		Description: "Only cluster administrators have rights that lead past the admission rules, no other people",
	}
	looked := "Read all cluster roles and who has them, and the roles in the namespaces of accounts that the rules let through. " +
		"Not seen here: who is in a group, who has a certificate of an administrator or of a part of Kubernetes, who has access to a node, and rights that don't come from RBAC"
	var f findings
	var clusterRoles rbacv1.ClusterRoleList
	var clusterBindings rbacv1.ClusterRoleBindingList
	var roles rbacv1.RoleList
	var bindings rbacv1.RoleBindingList
	owners, err := ownership.ListOwners(ctx, c)
	for _, list := range []client.ObjectList{&clusterRoles, &clusterBindings, &roles, &bindings} {
		err = cmp.Or(err, c.List(ctx, list))
	}
	if err != nil {
		f.unknown = append(f.unknown, fmt.Sprintf("who has which rights (%v)", err))
		f.apply(&check, looked)
		return check
	}
	rules := map[string][]rbacv1.PolicyRule{}
	for _, role := range clusterRoles.Items {
		rules["ClusterRole/"+role.Name] = role.Rules
	}
	for _, role := range roles.Items {
		rules["Role/"+role.Namespace+"/"+role.Name] = role.Rules
	}

	found := bypass{app: app, owners: owners, letThrough: []string{metav1.NamespaceSystem, query.ControlPlaneNamespace}}
	for _, binding := range clusterBindings.Items {
		ways := waysOf(rules["ClusterRole/"+binding.RoleRef.Name], wholeCluster)
		for _, s := range binding.Subjects {
			if len(ways) > 0 && !madeByKubernetes(&binding, s) {
				found.add(s, "ClusterRoleBinding "+binding.Name, binding.RoleRef.Name, ways)
			}
		}
	}
	for i := 0; i < len(found.letThrough); i++ { // It grows: an account with rights in one of them is let through too.
		namespace, where := found.letThrough[i], oneNamespace
		if namespace == query.ControlPlaneNamespace {
			where = ownNamespace
		}
		for _, binding := range bindings.Items {
			if binding.Namespace != namespace {
				continue
			}
			role := "ClusterRole/" + binding.RoleRef.Name
			if binding.RoleRef.Kind == "Role" {
				role = "Role/" + namespace + "/" + binding.RoleRef.Name
			}
			ways := waysOf(rules[role], where)
			for _, s := range binding.Subjects {
				if s.Kind == rbacv1.ServiceAccountKind && s.Namespace == namespace || len(ways) == 0 {
					continue
				}
				found.add(s, "RoleBinding "+namespace+"/"+binding.Name, binding.RoleRef.Name, append(slices.Clone(ways), "all in that namespace, and so can act as an account that the rules let through"))
			}
		}
	}
	f = found.findings
	if len(f.failed) == 0 && len(f.unknown) == 0 {
		f.passed = append(f.passed, "nobody else")
	} else if len(f.failed) > 0 {
		f.failed = append(f.failed, "give people a ChoDomainMembership instead")
	}
	for _, names := range []struct {
		what string
		list []string
	}{{"Administrators, who can switch the rules off", found.administrators}, {"Service accounts with such rights, for you to judge", found.accounts}} {
		if len(names.list) > 0 {
			looked += ". " + names.what + ": " + strings.Join(names.list, "; ")
		}
	}
	f.apply(&check, looked)
	return check
}

// bypass collects who gets past the admission rules.
type bypass struct {
	findings
	app                      *choristerv1alpha1.ChoApplication
	owners                   ownership.Owners
	administrators, accounts []string
	// letThrough are the namespaces with accounts that get past the rules. Who has rights
	// there can act as one.
	letThrough []string
}

// add judges one subject that has ways past the rules.
func (b *bypass) add(s rbacv1.Subject, binding, role string, ways []string) {
	who, can := strings.ToLower(s.Kind)+" "+s.Name+" through "+binding+" ("+role+") ", strings.Join(ways, ", ")
	if s.Kind == rbacv1.UserKind { // An account can be written as a user, too.
		if parts := strings.Split(s.Name, ":"); len(parts) == 4 && strings.HasPrefix(s.Name, "system:serviceaccount:") {
			s = rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: parts[2], Name: parts[3]}
		}
	}
	switch {
	case s.Kind == rbacv1.ServiceAccountKind && (b.owners[s.Namespace] != "" || slices.ContainsFunc(b.app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool {
		return s.Namespace == domainNamespace(b.app, d.Name)
	})):
		b.failed = append(b.failed, "account "+s.Namespace+"/"+s.Name+" of a domain through "+binding+" ("+role+") "+can)
	case s.Kind == rbacv1.ServiceAccountKind:
		if s.Namespace != query.ControlPlaneNamespace {
			b.accounts = append(b.accounts, s.Namespace+"/"+s.Name+" through "+binding+" ("+role+")")
			b.letThrough = addOnce(b.letThrough, s.Namespace)
		}
	case slices.Contains(everybody, s.Name) || strings.HasPrefix(s.Name, "system:serviceaccounts:"):
		b.failed = append(b.failed, who+can)
	case slices.Contains(ways, switchOff):
		b.administrators = append(b.administrators, strings.TrimSpace(who))
	case strings.HasPrefix(s.Name, "system:"):
		// Kubernetes asks people not to use such names, but nothing stops them.
		b.unknown = append(b.unknown, "whether this is a part of the cluster or a person: "+who+can)
	default:
		b.failed = append(b.failed, who+can)
	}
}

// everybody are the subjects that say nothing about who somebody is.
var everybody = []string{"system:authenticated", "system:unauthenticated", "system:anonymous", "system:serviceaccounts"}

// madeByKubernetes reports whether a part of Kubernetes has its rights through the binding
// that Kubernetes itself makes for it when it starts. A name alone proves nothing: whoever
// gets a certificate can have any, and a binding made by hand can give more to that name.
func madeByKubernetes(binding *rbacv1.ClusterRoleBinding, s rbacv1.Subject) bool {
	if binding.Name != binding.RoleRef.Name {
		return false
	}
	switch s.Kind {
	case rbacv1.ServiceAccountKind:
		return s.Namespace == metav1.NamespaceSystem && binding.Name == "system:controller:"+s.Name
	case rbacv1.UserKind:
		return s.Name != "" && s.Name == map[string]string{
			"system:kube-controller-manager": "system:kube-controller-manager",
			"system:kube-scheduler":          "system:kube-scheduler",
			"system:volume-scheduler":        "system:kube-scheduler",
			"system:node-proxier":            "system:kube-proxy",
		}[binding.Name]
	}
	return false
}
