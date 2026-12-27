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

package evidence

import (
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// foreign is a cluster in which these things are that chorister didn't make, by their keys in the status.
func foreign(keys ...string) *content {
	rules := &choristerv1alpha1.NetworkRules{Foreign: map[string]string{}}
	policies := []unstructured.Unstructured{}
	for _, key := range keys {
		rules.Foreign[key] = "abc"
		if kind, name, _ := strings.Cut(key, "/"); strings.HasSuffix(kind, "NetworkPolicy") {
			p := unstructured.Unstructured{Object: map[string]any{"kind": kind}}
			namespace, name, _ := strings.Cut(name, "/")
			p.SetNamespace(namespace)
			p.SetName(name)
			policies = append(policies, p)
		}
	}
	return &content{policies: policies, access: &access.Matrix{},
		declared: &declared{Application: choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop, Namespace: "cho-system"}, Status: choristerv1alpha1.ChoApplicationStatus{Rules: rules}}}}
}

// The log hides what looks like a secret, also in a name, and closes the quotes of one like token:". The cluster has the name as
// somebody chose it. Both are the same thing: one that is there isn't over, and it is known since when.
func TestANameThatTheLogWritesInAnotherWay(t *testing.T) {
	const slack = "xoxb-123456789012-abcdef" // not a real one
	for title, one := range map[string]struct{ found, detail, key string }{
		"Rights that no membership gives":                                                 {"ForeignRoleBindingFound", "binding", `RoleBinding/shop-web/token:"`},
		"Something runs in production that no component explains":                         {"UnexplainedPodsFound", ofPods, "Pods/shop-web/" + slack},
		"A network policy that is not from chorister":                                     {"ForeignNetworkPolicyFound", ofPolicy, "NetworkPolicy/shop-web/" + slack},
		"Something in production that no promotion put there like this":                   {"UnpromotedComponentFound", "component", "ChoCompute/shop-web/" + slack},
		"Something that is not from chorister scales or limits production":                {"ForeignLimitFound", ofLimit, "ResourceQuota/shop-web/" + slack},
		"Somebody used StackGres directly on a database in production":                    {"ForeignDatabaseObjectFound", ofStackGres, "SGScript/shop-web/" + slack},
		"Somebody changed what chorister or StackGres made for a component in production": {"AlteredObjectFound", ofAltered, "Altered Deployment/shop-web/" + slack},
		"Rights that no membership gives ":                                                {"ForeignRoleBindingFound", "binding", "RoleBinding/shop-web/password=apple"},
	} {
		title = strings.TrimSpace(title)
		t.Run(one.key, func(t *testing.T) {
			kind, name, _ := strings.Cut(one.key, "/")
			event := audit.AsLogged(logged("unknown", one.found, appShop, one.detail, kind+" "+redact.Item(name)))
			f := foundIn(chainOf(t, 200, logged(ada, actionApplicationCreated, appShop), event), foreign(one.key))
			was := slices.DeleteFunc(slices.Concat(f.holds, f.ended), func(f finding) bool { return f.title != title })
			if len(was) != 1 || !was[0].until.IsZero() || was[0].noStart || !slices.Equal(was[0].events, []uint64{2}) {
				t.Fatalf("want it once, since event 2 and not over, got %+v", was)
			}
			if strings.Contains(was[0].detail, slack) || strings.Contains(was[0].detail, "apple") {
				t.Errorf("the summary must not show what the log hides: %s", was[0].detail)
			}
		})
	}
	// One that isn't there any more is over.
	event := audit.AsLogged(logged("unknown", "ForeignRoleBindingFound", appShop, "binding", "RoleBinding "+redact.Item(`shop-web/token:"`)))
	if f := foundIn(chainOf(t, 200, event), foreign()); !named(f.ended, "Rights that no membership gives", "It was over when this was collected") {
		t.Errorf("want it to be over, got %+v", f.holds)
	}
}

// Two names can look the same in the log. Then nothing may say of one what is only true for the other.
func TestTwoNamesThatLookTheSameInTheLog(t *testing.T) {
	const title = "Rights that no membership gives"
	of := func(action, name string) audit.Event {
		return audit.AsLogged(logged("unknown", action, appShop, "binding", "RoleBinding "+redact.Item("shop-web/"+name)))
	}
	const apple, pear = "RoleBinding/shop-web/password=apple", "RoleBinding/shop-web/password=pear"
	both := []audit.Event{of("ForeignRoleBindingFound", "password=apple"), of("ForeignRoleBindingFound", "password=pear")}
	f := foundIn(chainOf(t, 200, both...), foreign(apple, pear))
	if n := len(slices.DeleteFunc(slices.Clone(f.holds), func(f finding) bool { return f.title != title })); n != 1 || !named(f.holds, title, "The cluster has 2 whose names look the same in the audit log, so an event can be about each of them") {
		t.Errorf("want one line that says that there are two, got %+v", f.holds)
	}
	// One of them is gone, and nobody can tell which. What is there now is still wrong.
	f = foundIn(chainOf(t, 200, append(both, of("ForeignRoleBindingGone", "password=pear"))...), foreign(apple))
	if !named(f.holds, title, "The audit log hides a part of this name, so an event can be about another one that looks the same there") {
		t.Errorf("want the other one to be there, and that the log can't tell them apart, got %+v", f.holds)
	}
	if f = foundIn(chainOf(t, 200, of("ForeignRoleBindingFound", `token:"`)), foreign(`RoleBinding/shop-web/token:"`)); !named(f.holds, title, `In the cluster it is RoleBinding shop-web/token:". Another one can look the same in the audit log`) {
		t.Errorf("want the name as it is in the cluster, got %+v", f.holds)
	}
}

// A path is open because of a policy, and the comparison in the cluster has its name as it is.
func TestAPathThatAPolicyWithAHiddenNameOpens(t *testing.T) {
	const policy = "NetworkPolicy shop-web/xoxb-123456789012-abcdef"
	c := foreign("NetworkPolicy/shop-web/xoxb-123456789012-abcdef")
	c.access.Rows = []access.Row{{From: "shop-data", To: "shop-web", Ports: "TCP 80", Verdict: access.NotDeclared, AllowedBy: []string{policy}}}
	log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop), audit.AsLogged(logged("unknown", "ForeignNetworkPolicyFound", appShop, ofPolicy, policy)),
		audit.AsLogged(logged("unknown", actionDiffers, appShop, "difference", string(access.NotDeclared), "cause", redact.Item(policy), "paths", "shop-data -> shop-web, TCP 80")))
	f := foundIn(log, c)
	was := slices.DeleteFunc(slices.Concat(f.holds, f.ended), func(f finding) bool { return f.rank != pathOpen })
	if len(was) != 1 || !was[0].until.IsZero() || eventNumbers(was[0].events) != "events 2 and 3" || !strings.Contains(was[0].detail, "The audit log hides a part of this name") {
		t.Errorf("want one open path, by the policy, since the events 2 and 3, got %+v", was)
	}
}

func TestADatabaseWithAHiddenNameThatIsAway(t *testing.T) {
	const name = "web/xoxb-123456789012-abcdef"
	since := metav1.NewTime(firstDay.AddDate(0, 0, 1))
	c := foreign()
	c.declared.Application.Status.Databases = map[string]choristerv1alpha1.DatabaseState{name: {AwaySince: &since, Problem: "it doesn't start"}}
	f := foundIn(chainOf(t, 200, logged(ada, actionApplicationCreated, appShop), audit.AsLogged(logged("chorister", "DatabaseAway", appShop, ofDatabase, name, "state", "no instance"))), c)
	if !named(f.holds, "Nobody can use the database web/*** in production", "it doesn't start") {
		t.Errorf("want it to be away still, for the reason that the cluster has now, got %+v, over %+v", f.holds, f.ended)
	}
}
