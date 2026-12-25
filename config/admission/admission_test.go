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
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/chorister-dev/chorister/config"
	"github.com/chorister-dev/chorister/config/admission"
)

// The controller may change only the policies and bindings that its role names. One that is
// missing there would stay as somebody changed it.
func TestTheControllerMayPutBackEachPolicy(t *testing.T) {
	installed, err := config.Objects()
	if err != nil {
		t.Fatal(err)
	}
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
			if slices.Contains(rule.Resources, "validatingadmissionpolicies") && slices.Contains(rule.Verbs, "update") {
				if len(rule.ResourceNames) == 0 {
					t.Errorf("%s may change every policy in the cluster", role.Name)
				}
				if slices.Contains(rule.Resources, "validatingadmissionpolicybindings") {
					may = append(may, rule.ResourceNames...)
				}
			}
		}
	}
	shipped, err := admission.Objects("cho-system")
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range shipped {
		if !slices.Contains(may, object.GetName()) {
			t.Errorf("chorister may not put back %s %s", object.GetKind(), object.GetName())
		}
	}
}
