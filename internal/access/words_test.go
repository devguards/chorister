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

package access

import (
	"encoding/json"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestOpens(t *testing.T) {
	for name, c := range map[string]struct{ kind, spec, want string }{
		"a namespace": {kindNetworkPolicy, `{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"outside"}}}]}]}`,
			"lets in namespace outside, any port"},
		"everybody": {kindNetworkPolicy, `{"podSelector":{},"ingress":[{}],"egress":[{"ports":[{"port":443}]}]}`,
			"lets in everybody, any port; lets out to everybody, TCP 443"},
		"some pods": {kindNetworkPolicy, `{"podSelector":{},"ingress":[{"from":[{"podSelector":{"matchLabels":{"app":"x"}}},{"ipBlock":{"cidr":"0.0.0.0/0"}}],"ports":[{"port":1,"endPort":9,"protocol":"UDP"}]}]}`,
			"lets in the pods labelled app=x in namespace shop-auth and the internet, UDP 1-9"},
		"labelled namespaces": {kindNetworkPolicy, `{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"team":"x"}}},{"namespaceSelector":{}}]}]}`,
			"lets in namespaces labelled team=x and every namespace, any port"},
		"nothing":      {kindNetworkPolicy, `{"podSelector":{},"policyTypes":["Ingress"]}`, "opens nothing"},
		"not readable": {kindNetworkPolicy, `{"podSelector":7}`, ""},
		"no spec":      {kindNetworkPolicy, `null`, ""},
		"Cilium": {kindCiliumPolicy, `{"endpointSelector":{},"ingress":[{"fromEntities":["cluster"],"toPorts":[{"ports":[{"port":"8080","protocol":"TCP"}],"rules":{"http":[{"path":"/pay"}]}}]}],"egress":[{"toFQDNs":[{"matchName":"a.example"}]}]}`,
			"lets in everything in the cluster, TCP 8080 (only some requests); lets out to a.example, any port"},
		"only denies":             {kindCiliumPolicy, `{"endpointSelector":{},"ingressDeny":[{"fromEntities":["all"]}]}`, "opens nothing"},
		"something nobody knows":  {kindCiliumPolicy, `{"endpointSelector":{},"ingress":[{"fromGroups":[{}]}]}`, ""},
		"an entity with a name":   {kindCiliumPolicy, `{"endpointSelector":{},"egress":[{"toEntities":["world"]}]}`, "lets out to the internet (any address outside the cluster), any port"},
		"Cilium without any spec": {kindCiliumPolicy, `null`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var spec any
			if err := json.Unmarshal([]byte(c.spec), &spec); err != nil {
				t.Fatal(err)
			}
			o := &unstructured.Unstructured{Object: map[string]any{"kind": c.kind, "spec": spec}}
			o.SetNamespace("shop-auth")
			o.SetName("x")
			if got := Opens(o); got != c.want {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
		})
	}
}

// Limits on requests go into tables for people.
func TestLimitsInWords(t *testing.T) {
	item := map[string]any{"path": "/pay", "headers": []any{"X-Token: a", "X-There"}, "headerMatches": []any{map[string]any{"name": "X-Key", "value": "b"}}}
	if got, want := describe("http", item), "headerMatches X-Key: *** and headers X-Token: ***, X-There and path /pay"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
