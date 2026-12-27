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
	"encoding/json"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/chorister-dev/chorister/internal/access"
)

// What chorister can't delete it empties. A policy that closes something has to go on with that.
func TestWithoutEffect(t *testing.T) {
	for is, want := range map[string]string{
		`{"kind":"RoleBinding","roleRef":{"name":"view"},"subjects":[{"name":"ada"}]}`:                                              `{"kind":"RoleBinding","roleRef":{"name":"view"}}`,
		`{"kind":"NetworkPolicy","spec":{"egress":[{}],"ingress":[{}],"podSelector":{"a":"b"},"policyTypes":["Ingress","Egress"]}}`: `{"kind":"NetworkPolicy","spec":{"podSelector":{"a":"b"},"policyTypes":["Ingress","Egress"]}}`,
		`{"kind":"HTTPRoute","spec":{"parentRefs":[{"name":"public"}],"rules":[{}]}}`:                                               `{"kind":"HTTPRoute","spec":{"rules":[{}]}}`,
		// Cilium closes a direction for which there is a rule, also one that matches nothing.
		`{"kind":"CiliumNetworkPolicy","spec":{"egress":[{"toEntities":["all"]},{"toPorts":[]}],"egressDeny":[{"toEntities":["world"]}],"endpointSelector":{}}}`: `{"kind":"CiliumNetworkPolicy","spec":{"egress":[{}],"egressDeny":[{"toEntities":["world"]}],"endpointSelector":{}}}`,
		`{"kind":"CiliumNetworkPolicy","specs":[{"endpointSelector":{},"ingress":[{"fromEntities":["all"]}]}]}`:                                                  `{"kind":"CiliumNetworkPolicy","specs":[{"endpointSelector":{},"ingress":[{}]}]}`,
	} {
		o := &unstructured.Unstructured{}
		if err := json.Unmarshal([]byte(is), &o.Object); err != nil {
			t.Fatal(err)
		}
		o = withoutEffect(o)
		if got, err := json.Marshal(o.Object); err != nil || string(got) != want {
			t.Errorf("%s became %s, %v", is, got, err)
		}
		if kind := o.GetKind(); kind != roleBindingKind.Kind && kind != httpRouteKind.Kind && access.Opens(o) != access.OpensNothing {
			t.Errorf("%v: %s", o.Object, access.Opens(o))
		}
	}
}
