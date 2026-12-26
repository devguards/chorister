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

// Package validation_test, because opening imports validation.
package validation_test

import (
	"strings"
	"testing"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/validation"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Nothing comes from the internet into a restricted domain. It doesn't matter what the domain
// supplies: whoever takes supplies back, or asks for another port, would open it alone.
func TestRestrictedDomainHasNoPublicIngress(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for name, change := range map[string]func(*choristerv1alpha1.ChoApplicationSpec){
		"as it is":    func(*choristerv1alpha1.ChoApplicationSpec) {},
		"other port":  func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains[0].Supplies.Port = 9090 },
		"no supplies": func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains[0].Supplies = nil },
	} {
		t.Run(name, func(t *testing.T) {
			app := &choristerv1alpha1.ChoApplication{}
			app.Name, app.Namespace, app.UID, app.Generation = "shop", "default", "1", 5
			app.Spec.Policy = choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
				Network: &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp", JWKSUri: "https://idp/keys"}}}}}
			app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "pay", Sensitivity: "restricted", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}}}
			app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(app).Text(), Generation: 5}
			if err := opening.Seal(app, app.Status.InForce); err != nil {
				t.Fatal(err)
			}
			network := &choristerv1alpha1.ChoNetwork{}
			network.Name, network.Namespace = "public", "shop-pay"
			network.Spec = choristerv1alpha1.ChoNetworkSpec{Application: "shop", Domain: "pay", Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080,
				Auth:   &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{Issuer: "https://idp", JWKSUri: "https://idp/keys"}},
				Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/public", Auth: "none"}, {Path: "/private"}}}}
			before := app.DeepCopy()
			change(&app.Spec)
			app.Generation++
			app.Annotations = map[string]string{opening.Annotation: opening.Note(before, app, "ann")}
			objects, problems := validation.CompileNetwork(network, opening.InForce(app), choristerv1alpha1.DNSSpec{})
			if len(objects) != 0 || len(problems) != 1 || !strings.Contains(problems[0], "nothing comes in from the internet, on any port") {
				t.Errorf("%d objects are open on port 8080, problems %v", len(objects), problems)
			}
			app.Spec.Domains[0].Sensitivity = "confidential" // That would be the way, and it takes an approval.
			if objects, _ := validation.CompileNetwork(network, opening.InForce(app), choristerv1alpha1.DNSSpec{}); len(objects) != 0 {
				t.Error("one person made it less sensitive, and it is open")
			}
			if objects, problems := validation.CompileNetwork(network, app, choristerv1alpha1.DNSSpec{}); len(objects) != 2 {
				t.Errorf("another domain can't have it either: %v", problems)
			}
		})
	}
}
