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
package admission_test

import (
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/chorister-dev/chorister/config"
	"github.com/chorister-dev/chorister/config/admission"
)

// The controller may change only the policies, bindings and kinds that its role names. One that
// is missing there would stay as somebody changed it, and without a kind setup never ends.
func TestTheControllerMayPutBackWhatItGuards(t *testing.T) {
	installed, err := config.Objects()
	if err != nil {
		t.Fatal(err)
	}
	policies, err := admission.Objects("cho-system")
	if err != nil {
		t.Fatal(err)
	}
	kinds, err := admission.Schemas()
	if err != nil {
		t.Fatal(err)
	}
	for _, guarded := range []struct {
		resources []string
		verbs     []string
		shipped   []*unstructured.Unstructured
	}{
		{[]string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"}, []string{"update"}, policies},
		{[]string{"customresourcedefinitions"}, []string{"get", "update"}, kinds},
	} {
		var may []string
		for _, object := range installed {
			if object.GetKind() != "ClusterRole" {
				continue
			}
			role := &rbacv1.ClusterRole{}
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, role); err != nil {
				t.Fatal(err)
			}
			for _, rule := range role.Rules {
				everyOne := len(rule.ResourceNames) == 0 && slices.Contains(rule.Verbs, "update")
				if everyOne && has(rule.Resources, guarded.resources[:1]) {
					t.Errorf("%s may change all %s in the cluster", role.Name, guarded.resources[0])
				}
				if has(rule.Resources, guarded.resources) && has(rule.Verbs, guarded.verbs) {
					may = append(may, rule.ResourceNames...)
				}
			}
		}
		if len(guarded.shipped) == 0 {
			t.Errorf("chorister ships no %v", guarded.resources)
		}
		for _, object := range guarded.shipped {
			if !slices.Contains(may, object.GetName()) {
				t.Errorf("chorister may not put back %s %s", object.GetKind(), object.GetName())
			}
		}
	}
}

func has(all, wanted []string) bool {
	return !slices.ContainsFunc(wanted, func(one string) bool { return !slices.Contains(all, one) })
}
