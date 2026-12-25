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
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/config/admission"
)

// rightsInterval is how often chorister asks which rights it has. That is one request.
const rightsInterval = 30 * time.Second

// noNamespace is what the API server is asked about, because it wants a namespace. No namespace can have this
// name, so the answer has only what chorister may do everywhere: in its own namespace it has a few more rights,
// and those would hide that it lost the same one for the namespaces of applications.
const noNamespace = "-"

// RightsMonitor compares what chorister may do with what it was installed with. Without a right it closes
// nothing and repairs nothing, and otherwise only its log would say so.
type RightsMonitor struct {
	// Client must not read from a cache.
	Client client.Client

	watch selfWatch
}

// NewRightsMonitor returns one that the controller of the ChoCluster can ask.
func NewRightsMonitor(c client.Client) *RightsMonitor {
	return &RightsMonitor{Client: c, watch: newSelfWatch()}
}

// Start runs until ctx ends. The manager runs it on the leader only.
func (m *RightsMonitor) Start(ctx context.Context) error {
	wait.UntilWithContext(ctx, m.look, rightsInterval)
	return nil
}

func (m *RightsMonitor) look(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, rightsInterval)
	defer cancel()
	missing, err := m.missing(ctx)
	if errors.IsForbidden(err) {
		// Every account may ask that, unless somebody took that away too.
		m.watch.saw([]string{"chorister can't find out which rights it has (create selfsubjectrulesreviews.authorization.k8s.io)"}, nil)
		return
	}
	m.watch.saw(inWords(missing), err)
}

// right is one thing that an account may do.
type right struct{ group, resource, name, verb string }

func (r right) kind() string {
	return schema.GroupResource{Group: r.group, Resource: r.resource}.String()
}

// missing returns the rights that chorister was installed with and doesn't have.
func (m *RightsMonitor) missing(ctx context.Context) ([]right, error) {
	role, err := admission.Rights()
	if err != nil {
		return nil, err
	}
	review := &authorizationv1.SelfSubjectRulesReview{Spec: authorizationv1.SelfSubjectRulesReviewSpec{Namespace: noNamespace}}
	if err := m.Client.Create(ctx, review); err != nil {
		return nil, fmt.Errorf("ask which rights chorister has: %w", err)
	}
	var missing []right
	notInstalled := map[string]bool{}
	for _, one := range split(role) {
		if slices.ContainsFunc(review.Status.ResourceRules, func(have authorizationv1.ResourceRule) bool { return gives(&have, one) }) {
			continue
		}
		if review.Status.Incomplete {
			// Not every way to give rights can list them. Each can answer a question.
			ask := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: one.attributes()}}
			if err := m.Client.Create(ctx, ask); err != nil {
				return nil, fmt.Errorf("ask whether chorister may %s %s: %w", one.verb, one.kind(), err)
			}
			if ask.Status.Allowed {
				continue
			}
		}
		// Without StackGres, for example, nobody needs a right for its kinds.
		gone, known := notInstalled[one.kind()]
		if !known {
			resource, _, _ := strings.Cut(one.resource, "/")
			_, err := m.Client.RESTMapper().ResourceFor(schema.GroupVersionResource{Group: one.group, Resource: resource})
			gone = meta.IsNoMatchError(err)
			notInstalled[one.kind()] = gone
		}
		if !gone {
			missing = append(missing, one)
		}
	}
	return missing, nil
}

func (r right) attributes() *authorizationv1.ResourceAttributes {
	resource, sub, _ := strings.Cut(r.resource, "/")
	return &authorizationv1.ResourceAttributes{Group: r.group, Resource: resource, Subresource: sub, Name: r.name, Verb: r.verb}
}

func split(role *rbacv1.ClusterRole) (all []right) {
	for _, rule := range role.Rules {
		names := rule.ResourceNames
		if len(names) == 0 {
			names = []string{""}
		}
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				for _, name := range names {
					for _, verb := range rule.Verbs {
						all = append(all, right{group, resource, name, verb})
					}
				}
			}
		}
	}
	return all
}

func gives(have *authorizationv1.ResourceRule, want right) bool {
	has := func(list []string, one string) bool { return slices.Contains(list, one) || slices.Contains(list, "*") }
	return has(have.APIGroups, want.group) && has(have.Resources, want.resource) && has(have.Verbs, want.verb) &&
		(len(have.ResourceNames) == 0 || slices.Contains(have.ResourceNames, want.name))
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

// inWords says what chorister can't do without these rights, one text for each purpose.
func inWords(missing []right) (all []string) {
	verbs, kinds := map[int][]string{}, map[int]map[string][]string{}
	add := func(list []string, one string) []string {
		if slices.Contains(list, one) {
			return list
		}
		return append(list, one)
	}
	for _, one := range missing {
		at := purposeOf(one.kind())
		verbs[at] = add(verbs[at], one.verb)
		if kinds[at] == nil {
			kinds[at] = map[string][]string{}
		}
		kinds[at][one.kind()] = add(kinds[at][one.kind()], one.verb)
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
		var lacks []string
		for _, key := range slices.Sorted(maps.Keys(byVerbs)) {
			lacks = append(lacks, key+" "+strings.Join(byVerbs[key], ", "))
		}
		all = append(all, "chorister can't "+what+" (it may not "+strings.Join(lacks, " and not ")+")")
	}
	return all
}
