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

// Package selfcheck compares what chorister needs for its own work with what it has: its rights, and the way
// from the API server to its webhooks. The controller and the report use the same rules.
package selfcheck

import (
	"context"
	"maps"
	"slices"
	"strings"

	authorizationv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/config/admission"
)

// Account is the ServiceAccount of chorister, and the name of the Deployment that its pods come from.
const Account = "chorister-controller-manager"

// Right is one thing that an account may do.
type Right struct{ Group, Resource, Name, Verb string }

// Kind is the kind that it is about, with its group.
func (r Right) Kind() string {
	return schema.GroupResource{Group: r.Group, Resource: r.Resource}.String()
}

// Attributes is how to ask the API server about it.
func (r Right) Attributes() *authorizationv1.ResourceAttributes {
	resource, sub, _ := strings.Cut(r.Resource, "/")
	return &authorizationv1.ResourceAttributes{Group: r.Group, Resource: resource, Subresource: sub, Name: r.Name, Verb: r.Verb}
}

// Split returns every single right that a role gives.
func Split(role *rbacv1.ClusterRole) (all []Right) {
	for _, rule := range role.Rules {
		names := rule.ResourceNames
		if len(names) == 0 {
			names = []string{""}
		}
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				for _, name := range names {
					for _, verb := range rule.Verbs {
						all = append(all, Right{group, resource, name, verb})
					}
				}
			}
		}
	}
	return all
}

// Gives says whether a rule gives a right.
func Gives(have rbacv1.PolicyRule, want Right) bool {
	has := func(list []string, one string) bool { return slices.Contains(list, one) || slices.Contains(list, "*") }
	return has(have.APIGroups, want.Group) && has(have.Resources, want.Resource) && has(have.Verbs, want.Verb) &&
		(len(have.ResourceNames) == 0 || slices.Contains(have.ResourceNames, want.Name))
}

// purposes says what chorister needs its rights for: what it can't see without those that only read, and
// what it can't do without the others. Those that matter most come first.
var purposes = []struct {
	see, do string
	kinds   []string
}{
	{"see whether the links between applications are as declared", "close links, or open declared ones",
		[]string{"networkpolicies.networking.k8s.io", "ciliumnetworkpolicies.cilium.io"}},
	{"see whether something else opens a path", "",
		[]string{"ciliumclusterwidenetworkpolicies.cilium.io", "ciliumendpoints.cilium.io", "ciliumnodes.cilium.io", "nodes", "endpoints"}},
	{"see what is declared", "write down what it found, or what is on record",
		[]string{"*.chorister.dev"}},
	{"see who has access", "give people access, or take it away",
		[]string{"roles.rbac.authorization.k8s.io", "rolebindings.rbac.authorization.k8s.io", "clusterroles.rbac.authorization.k8s.io"}},
	{"see whether the rules and webhooks that keep others out are in force", "put back the rules and webhooks that keep others out",
		[]string{"*.admissionregistration.k8s.io", "customresourcedefinitions.apiextensions.k8s.io", "endpointslices.discovery.k8s.io"}},
	{"see the namespaces of applications", "make or mark the namespaces of applications", []string{"namespaces"}},
	{"read passwords and certificates", "make passwords, and renew certificates", []string{"secrets"}},
	{"read settings and the end of the audit log", "write settings and the end of the audit log", []string{"configmaps"}},
	{"see how names lead to components", "make names lead to components, or away from them", []string{"services", "gateways.gateway.networking.k8s.io", "httproutes.gateway.networking.k8s.io", "gatewayclasses.gateway.networking.k8s.io"}},
	{"see what runs", "start, change or stop what runs", []string{"pods", "*.apps", "*.batch", "*.autoscaling", "*.autoscaling.k8s.io", "*.policy", "limitranges", "resourcequotas", "events", "serviceaccounts"}},
	{"see the databases and their backups", "make, back up or change databases", []string{"*.stackgres.io"}},
	{"see where data is stored", "make or delete the storage of components", []string{"persistentvolumeclaims", "persistentvolumes", "storageclasses.storage.k8s.io"}},
	{"see which programs are watched", "have programs watched", []string{"tracingpoliciesnamespaced.cilium.io"}},
}

// purposeOf returns which of purposes a kind is for, or -1.
func purposeOf(kind string) int {
	resource, group, _ := strings.Cut(kind, ".")
	resource, _, _ = strings.Cut(resource, "/")
	return slices.IndexFunc(purposes, func(p struct {
		see, do string
		kinds   []string
	}) bool {
		return slices.ContainsFunc(p.kinds, func(k string) bool {
			return k == "*."+group || k == strings.TrimSuffix(resource+"."+group, ".")
		})
	})
}

// InWords says what chorister can't do without these rights, one text for each purpose.
func InWords(missing []Right) (all []string) {
	verbs, kinds := map[int][]string{}, map[int]map[string][]string{}
	add := func(list []string, one string) []string {
		if slices.Contains(list, one) {
			return list
		}
		return append(list, one)
	}
	for _, one := range missing {
		at := purposeOf(one.Kind())
		verbs[at] = add(verbs[at], one.Verb)
		if kinds[at] == nil {
			kinds[at] = map[string][]string{}
		}
		kinds[at][one.Kind()] = add(kinds[at][one.Kind()], one.Verb)
	}
	for at, used := range verbs {
		var what string
		reads := !slices.ContainsFunc(used, func(verb string) bool { return !slices.Contains([]string{"get", "list", "watch"}, verb) })
		switch {
		case at < 0:
			what = "do all of its work"
		case reads || purposes[at].do == "":
			what = purposes[at].see
		default:
			what = purposes[at].do
		}
		byVerbs := map[string][]string{} // One list of verbs for all the kinds that lack the same.
		for _, kind := range slices.Sorted(maps.Keys(kinds[at])) {
			slices.Sort(kinds[at][kind])
			key := strings.Join(kinds[at][kind], ", ")
			byVerbs[key] = append(byVerbs[key], kind)
		}
		lacks := make([]string, 0, len(byVerbs))
		for _, key := range slices.Sorted(maps.Keys(byVerbs)) {
			lacks = append(lacks, key+" "+strings.Join(byVerbs[key], ", "))
		}
		all = append(all, "chorister can't "+what+" (it may not "+strings.Join(lacks, " and not ")+")")
	}
	return all
}

// NotInstalled tells of rights that nobody needs because the cluster doesn't have the kind: StackGres, for example,
// isn't everywhere.
func NotInstalled(mapper meta.RESTMapper) func(Right) bool {
	known := map[string]bool{}
	return func(one Right) bool {
		gone, ok := known[one.Kind()]
		if !ok {
			resource, _, _ := strings.Cut(one.Resource, "/")
			_, err := mapper.ResourceFor(schema.GroupVersionResource{Group: one.Group, Resource: resource})
			gone = meta.IsNoMatchError(err)
			known[one.Kind()] = gone
		}
		return gone
	}
}

// MissingRights returns the rights that the ClusterRoles in the cluster don't give to the account of chorister, but
// should. It is for others who want to know; chorister itself asks the API server.
func MissingRights(ctx context.Context, c client.Client, namespace string) ([]Right, error) {
	want, err := admission.Rights()
	if err != nil {
		return nil, err
	}
	bindings, roles := &rbacv1.ClusterRoleBindingList{}, &rbacv1.ClusterRoleList{}
	if err := c.List(ctx, bindings); err != nil {
		return nil, err
	}
	if err := c.List(ctx, roles); err != nil {
		return nil, err
	}
	groups := []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + namespace}
	var have []rbacv1.PolicyRule
	for _, binding := range bindings.Items {
		if !slices.ContainsFunc(binding.Subjects, func(s rbacv1.Subject) bool {
			return s.Kind == rbacv1.ServiceAccountKind && s.Namespace == namespace && s.Name == Account ||
				s.Kind == rbacv1.UserKind && s.Name == "system:serviceaccount:"+namespace+":"+Account ||
				s.Kind == rbacv1.GroupKind && slices.Contains(groups, s.Name)
		}) {
			continue
		}
		for _, role := range roles.Items {
			if role.Name == binding.RoleRef.Name {
				have = append(have, role.Rules...)
			}
		}
	}
	notInstalled := NotInstalled(c.RESTMapper())
	return slices.DeleteFunc(Split(want), func(one Right) bool {
		return slices.ContainsFunc(have, func(rule rbacv1.PolicyRule) bool { return Gives(rule, one) }) || notInstalled(one)
	}), nil
}
