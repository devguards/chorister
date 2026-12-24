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

// Package placeholder knows the fields that chorister accepts but doesn't act on yet.
// The controllers name them in the status and the compliance report calls them Unknown,
// both from this one list. Who builds a field takes it out here.
package placeholder

import (
	"fmt"
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// NotEnforced returns the fields that are set in obj and that nothing acts on, each
// with what happens instead. Fields that aren't set are not named.
func NotEnforced(obj client.Object) []string {
	var fields []string
	add := func(set bool, field, instead string) {
		if set {
			fields = append(fields, field+" ("+instead+")")
		}
	}
	// other tells that spec.resources is used instead.
	size := func(name string, other bool) {
		add(!other && !slices.Contains([]string{"", "small", "medium", "large"}, name), "spec.size",
			fmt.Sprintf("there is no size %q, it gets the one of \"small\"", name))
	}

	switch o := obj.(type) {
	case *choristerv1alpha1.ChoApplication:
		ofApplication(o, add)

	case *choristerv1alpha1.ChoCluster:
		add(len(o.Spec.SizingTemplates) > 0, "spec.sizingTemplates", "the sizes small, medium and large are fixed in chorister, with other values")
		add(o.Spec.ExternalSecretBackend != nil, "spec.externalSecretBackend", "passwords are kept in Kubernetes Secrets")
		add(len(o.Spec.Revisions) > 0, "spec.revisions", "nobody starts another controller")
		if o.Spec.FinOps != nil && o.Spec.FinOps.Rates != nil {
			rates := o.Spec.FinOps.Rates
			const unused = "a database costs what its cpu, memory and storage cost"
			add(rates.PostgresSmall != nil, "spec.finops.rates.postgresSmall", unused)
			add(rates.PostgresMedium != nil, "spec.finops.rates.postgresMedium", unused)
			add(rates.PostgresLarge != nil, "spec.finops.rates.postgresLarge", unused)
		}

	case *choristerv1alpha1.ChoDatabase:
		size(o.Spec.Size, false)
		add(o.Spec.Resources != nil, "spec.resources", "the size decides, and \"small\" without one")
		add(true, "status.credentialsSecretRef", "nobody gives StackGres this password, so it opens nothing")

	case *choristerv1alpha1.ChoCompute:
		add(o.Spec.Size != "", "spec.size", "only spec.resources counts")
		add(o.Spec.Autoscaling != nil, "spec.autoscaling", "chorister sets the number of pods back to spec.replicas")
		if gpu := o.Spec.GPU; gpu != nil {
			add(o.Spec.Variant == "job" || o.Spec.Variant == "cronjob", "spec.gpu", "a job gets no GPU")
			add(gpu.Memory != nil, "spec.gpu.memory", "any GPU of the type will do")
		}

	case *choristerv1alpha1.ChoCache:
		size(o.Spec.Size, o.Spec.Resources != nil)
		const alone = "each instance has its own data, none is a copy of another"
		add(o.Spec.HA, "spec.ha", alone)
		add(!o.Spec.HA && o.Spec.Replicas != nil && *o.Spec.Replicas > 1, "spec.replicas", alone)

	case *choristerv1alpha1.ChoQueue:
		if o.Spec.Type == "streaming" {
			add(true, "spec.type", "chorister can't run a streaming queue, so there is none")
			break
		}
		size(o.Spec.Size, o.Spec.Resources != nil)
		if js := o.Spec.JetStream; js != nil {
			add(js.MaxBytes != "", "spec.jetStream.maxBytes", "it limits only streams in memory, not those on disk")
			add(js.Retention != "" && js.Retention != "limits", "spec.jetStream.retention", "whoever creates a stream decides")
			add(js.MaxAge != "", "spec.jetStream.maxAge", "whoever creates a stream decides")
		}

	case *choristerv1alpha1.ChoStorage:
		add(o.Spec.Variant == "object", "spec.variant", "chorister only writes down that a bucket is wanted, nothing in it makes one")

	case *choristerv1alpha1.ChoNetwork:
		if ingress := o.Spec.Ingress; ingress != nil {
			const closed = "nobody checks a login, so paths that ask for one aren't published"
			add(ingress.Auth != nil && ingress.Auth.JWT != nil, "spec.ingress.auth.jwt", closed)
			for _, route := range ingress.Routes {
				field := fmt.Sprintf("spec.ingress.routes[%s]", route.Path)
				add(len(route.Claims) > 0, field+".claims", closed)
				add(route.HMAC, field+".hmac", closed)
			}
		}

	case *choristerv1alpha1.ChoDomainMembership:
		add(o.Spec.Source == "oidc-group" || o.Spec.OIDCGroup != "", "spec.oidcGroup", "nobody looks whether the person is still in the group")
	}
	return fields
}

func ofApplication(app *choristerv1alpha1.ChoApplication, add func(set bool, field, instead string)) {
	policy := app.Spec.Policy
	if ha := policy.HA; ha != nil {
		add(ha.Clusters != nil || ha.Strategy != "" && ha.Strategy != "single-cluster", "spec.policy.ha",
			"everything runs in one cluster, without failover")
	}
	add(policy.Promotion.RequireTicketRef, "spec.policy.promotion.requireTicketRef", "promotions without a ticket go through")
	if policy.Network != nil && policy.Network.Ingress != nil {
		add(!policy.Network.Ingress.AllowAnonymousRoutes, "spec.policy.network.ingress.allowAnonymousRoutes",
			"it isn't true, but paths with auth none are published")
		add(len(policy.Network.Ingress.AllowedIdPs) > 0, "spec.policy.network.ingress.allowedIdPs",
			"a ChoNetwork can name no other, but nobody checks a login")
	}
	if policy.Network != nil && policy.Network.Egress != nil {
		for _, target := range policy.Network.Egress.Allowlist {
			field := fmt.Sprintf("spec.policy.network.egress.allowlist[%s:%d]", target.Host, target.Port)
			const unmeasured = "nobody measures this host or raises an alert"
			add(target.Criticality != "", field+".criticality", unmeasured)
			add(target.ExpectedLatency != "", field+".expectedLatency", unmeasured)
			add(target.AlertOnErrorRate != "", field+".alertOnErrorRate", unmeasured)
		}
	}
	add(policy.Sandbox != nil && policy.Sandbox.BudgetAlertThreshold != nil, "spec.policy.sandbox.budgetAlertThreshold", "nobody raises an alert")
	for _, domain := range app.Spec.Domains {
		if domain.Sandbox == nil {
			continue
		}
		field := fmt.Sprintf("spec.domains[%s].sandbox", domain.Name)
		add(domain.Sandbox.Budget != nil, field+".budget", "the budget of the application applies")
		add(domain.Sandbox.MaxIdleDays != nil, field+".maxIdleDays", "the limit of the application applies")
	}
	for _, link := range app.Spec.Links {
		field := fmt.Sprintf("spec.links[%s]", link.Name)
		add(link.Auth != nil, field+".auth", "the link stays closed")
		add(link.RateLimit != nil, field+".rateLimit", "there is no limit")
		add(link.CircuitBreaker != nil, field+".circuitBreaker", "nothing breaks the circuit")
	}
}
