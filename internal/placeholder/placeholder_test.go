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

package placeholder

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	corev1 "k8s.io/api/core/v1"

	v1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestNotEnforced(t *testing.T) {
	quantity := resource.MustParse("1")
	app := func(change func(*v1alpha1.ChoApplicationSpec)) client.Object {
		o := &v1alpha1.ChoApplication{}
		change(&o.Spec)
		return o
	}
	jwt := &v1alpha1.NetworkAuthSpec{JWT: &v1alpha1.JWTAuthSpec{}}
	for name, tt := range map[string]struct {
		obj  client.Object
		want []string
	}{
		"nothing set in an application": {app(func(*v1alpha1.ChoApplicationSpec) {}), nil},
		"one cluster is what there is": {app(func(s *v1alpha1.ChoApplicationSpec) {
			s.Policy.HA = &v1alpha1.HAPolicy{Strategy: "single-cluster"}
		}), nil},
		"application": {app(func(s *v1alpha1.ChoApplicationSpec) {
			s.Policy.HA = &v1alpha1.HAPolicy{Strategy: "active-active"}
			s.Policy.Promotion.RequireTicketRef = true
			s.Policy.Network = &v1alpha1.AppNetworkPolicy{
				Ingress: &v1alpha1.IngressPolicy{AllowedIdPs: []v1alpha1.IdPReference{{}}},
				Egress: &v1alpha1.EgressPolicy{Allowlist: []v1alpha1.EgressTarget{
					{Host: "a.com", Port: 443, Criticality: "high", ExpectedLatency: "1s", AlertOnErrorRate: "5%"}, {Host: "b.com", Port: 443}}},
			}
			s.Policy.Sandbox = &v1alpha1.SandboxPolicy{BudgetAlertThreshold: ptr.To(80), MaxIdleDays: ptr.To(3)}
			s.Domains = []v1alpha1.DomainSpec{{Name: "pay", Sandbox: &v1alpha1.DomainSandboxPolicy{Budget: ptr.To(int64(1)), MaxIdleDays: ptr.To(1)}}}
			s.Links = []v1alpha1.LinkSpec{{Name: "l", Auth: &v1alpha1.LinkAuth{}, RateLimit: &v1alpha1.LinkRateLimit{}, CircuitBreaker: &v1alpha1.LinkCircuitBreaker{}}}
		}), []string{
			"spec.policy.ha", "spec.policy.promotion.requireTicketRef",
			"spec.policy.network.ingress.allowAnonymousRoutes", "spec.policy.network.ingress.allowedIdPs",
			"spec.policy.network.egress.allowlist[a.com:443].criticality", "spec.policy.network.egress.allowlist[a.com:443].expectedLatency",
			"spec.policy.network.egress.allowlist[a.com:443].alertOnErrorRate", "spec.policy.sandbox.budgetAlertThreshold",
			"spec.domains[pay].sandbox.budget", "spec.domains[pay].sandbox.maxIdleDays",
			"spec.links[l].auth", "spec.links[l].rateLimit", "spec.links[l].circuitBreaker",
		}},
		"cluster": {&v1alpha1.ChoCluster{Spec: v1alpha1.ChoClusterSpec{
			SizingTemplates:       map[string]v1alpha1.SizingTemplateSet{"database": {}},
			ExternalSecretBackend: &v1alpha1.ExternalSecretBackendSpec{},
			Revisions:             []v1alpha1.ControllerRevisionEntry{{}},
			FinOps: &v1alpha1.FinOpsSpec{Rates: &v1alpha1.CostRates{
				CPUPerHour: &quantity, PostgresSmall: &quantity, PostgresMedium: &quantity, PostgresLarge: &quantity}},
		}}, []string{
			"spec.sizingTemplates", "spec.externalSecretBackend", "spec.revisions",
			"spec.finops.rates.postgresSmall", "spec.finops.rates.postgresMedium", "spec.finops.rates.postgresLarge",
		}},
		"database": {&v1alpha1.ChoDatabase{Spec: v1alpha1.ChoDatabaseSpec{Size: "huge", Resources: &corev1.ResourceRequirements{}}},
			[]string{"spec.size", "spec.resources", "status.credentialsSecretRef"}},
		"compute": {&v1alpha1.ChoCompute{Spec: v1alpha1.ChoComputeSpec{Size: "small", Variant: "job",
			Autoscaling: &v1alpha1.AutoscalingSpec{}, GPU: &v1alpha1.GPUSpec{Memory: &quantity}}},
			[]string{"spec.size", "spec.autoscaling", "spec.gpu", "spec.gpu.memory"}},
		"a GPU works": {&v1alpha1.ChoCompute{Spec: v1alpha1.ChoComputeSpec{Variant: "gpu", GPU: &v1alpha1.GPUSpec{Count: 1}}}, nil},
		"cache":       {&v1alpha1.ChoCache{Spec: v1alpha1.ChoCacheSpec{Size: "huge", HA: true, Replicas: ptr.To(int32(2))}}, []string{"spec.size", "spec.ha"}},
		"two caches":  {&v1alpha1.ChoCache{Spec: v1alpha1.ChoCacheSpec{Size: "large", Replicas: ptr.To(int32(2))}}, []string{"spec.replicas"}},
		"resources count more than a size": {&v1alpha1.ChoCache{Spec: v1alpha1.ChoCacheSpec{
			Size: "huge", Resources: &corev1.ResourceRequirements{}}}, nil},
		"streaming queue": {&v1alpha1.ChoQueue{Spec: v1alpha1.ChoQueueSpec{Type: "streaming"}}, []string{"spec.type"}},
		"queue": {&v1alpha1.ChoQueue{Spec: v1alpha1.ChoQueueSpec{Size: "huge", JetStream: &v1alpha1.JetStreamConfig{
			MaxBytes: "1Gi", Retention: "interest", MaxAge: "1h"}}},
			[]string{"spec.size", "spec.jetStream.maxBytes", "spec.jetStream.retention", "spec.jetStream.maxAge"}},
		"the default retention": {&v1alpha1.ChoQueue{Spec: v1alpha1.ChoQueueSpec{JetStream: &v1alpha1.JetStreamConfig{Retention: "limits"}}}, nil},
		"bucket":                {&v1alpha1.ChoStorage{Spec: v1alpha1.ChoStorageSpec{Variant: "object"}}, []string{"spec.variant"}},
		"volume":                {&v1alpha1.ChoStorage{Spec: v1alpha1.ChoStorageSpec{Variant: "block"}}, nil},
		"network": {&v1alpha1.ChoNetwork{Spec: v1alpha1.ChoNetworkSpec{Ingress: &v1alpha1.NetworkIngressSpec{Auth: jwt,
			Routes: []v1alpha1.NetworkRouteSpec{{Path: "/a", Claims: map[string]string{"x": "y"}, HMAC: true}, {Path: "/b", Auth: "none"}}}}},
			[]string{"spec.ingress.auth.jwt", "spec.ingress.routes[/a].claims", "spec.ingress.routes[/a].hmac"}},
		"group membership":  {&v1alpha1.ChoDomainMembership{Spec: v1alpha1.ChoDomainMembershipSpec{Source: "oidc-group"}}, []string{"spec.oidcGroup"}},
		"manual membership": {&v1alpha1.ChoDomainMembership{Spec: v1alpha1.ChoDomainMembershipSpec{Source: "manual"}}, nil},
	} {
		fields := NotEnforced(tt.obj)
		got := make([]string, 0, len(fields))
		for _, field := range fields {
			path, _, _ := strings.Cut(field, " (")
			got = append(got, path)
		}
		if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}
