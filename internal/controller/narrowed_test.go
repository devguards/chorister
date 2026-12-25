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
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Closing goes ahead of the audit log, opening waits for it. So while a policy goes from one
// list of services to another, only those on both lists are open.
func TestNarrowedOpensNothing(t *testing.T) {
	// The policy at the supplier. For a restricted domain it is one of Cilium.
	policy := func(sensitivity string, port int, services ...string) *unstructured.Unstructured {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}, Spec: choristerv1alpha1.ChoApplicationSpec{
			Domains: []choristerv1alpha1.DomainSpec{
				{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Port: port, Services: services}}},
				{Name: "auth", Sensitivity: sensitivity, Supplies: &choristerv1alpha1.SupplySpec{Port: port, Services: services}},
			}}}
		owners := ownership.Owners{"shop-pay": ownership.ApplicationOwner(app), "shop-auth": ownership.ApplicationOwner(app)}
		for _, object := range compiler.CompileDomainPolicies(app, "auth", owners, compiler.UsualDNS(), compiler.Databases{}) {
			if object.GetLabels()[compiler.LabelNetpolType] == "supplies-ingress" {
				return toUnstructured(object)
			}
		}
		t.Fatal("no policy for the path")
		return nil
	}
	for _, sensitivity := range []string{"internal", "restricted"} {
		for name, c := range map[string]struct{ existing, wanted, open *unstructured.Unstructured }{
			"one leaves, one is new":  {policy(sensitivity, 80, "api", "old"), policy(sensitivity, 80, "api", "new"), policy(sensitivity, 80, "api")},
			"only new ones":           {policy(sensitivity, 80, "api"), policy(sensitivity, 80, "api", "new"), policy(sensitivity, 80, "api")},
			"nothing in common":       {policy(sensitivity, 80, "old"), policy(sensitivity, 80, "new"), nil},
			"also changed in between": {policy(sensitivity, 81, "api", "old"), policy(sensitivity, 80, "api"), nil},
		} {
			existing, wanted := c.existing.DeepCopy(), c.wanted.DeepCopy()
			got := narrowed(existing, wanted)
			if (got == nil) != (c.open == nil) || got != nil && !reflect.DeepEqual(got.Object["spec"], c.open.Object["spec"]) {
				t.Errorf("%s, %s: got %v, want %v", sensitivity, name, got, c.open)
			}
			if !reflect.DeepEqual(existing, c.existing) || !reflect.DeepEqual(wanted, c.wanted) {
				t.Errorf("%s, %s: changed what it was given", sensitivity, name)
			}
		}
	}
}
