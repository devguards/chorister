// Package openingtest has the longest applications that the webhooks let through, for tests.
package openingtest

import (
	"fmt"
	"maps"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Long is an application with much of one kind.
type Long struct {
	Name string
	// Most is how many of them the webhooks let through, about.
	Most int
	// Spec has n of them. Last tells which of the n is left out, or is n if none is.
	Spec func(n, left int) v1.ChoApplicationSpec
}

// App returns the application with n of them, or without one if closed is true.
func (l Long) App(n int, closed bool) *v1.ChoApplication {
	left := n
	if closed {
		left = n / 2
	}
	app := &v1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "apps", UID: "1", Generation: 1}, Spec: l.Spec(n, left)}
	app.Spec.Owners = []string{"ann@example.com"}
	app.Spec.Policy.Compliance = "essential"
	app.Spec.Policy.Promotion.RequiredApprovers = 1
	if app.Spec.Policy.Promotion.AllowedRoles == nil {
		app.Spec.Policy.Promotion.AllowedRoles = []string{"org-admin"}
	}
	return app
}

// names returns prefix0suffix and so on, without the one that is left out.
func names(n, left int, prefix, suffix string) []string {
	list := make([]string, 0, n)
	for i := range n {
		if i != left {
			list = append(list, fmt.Sprintf("%s%d%s", prefix, i, suffix))
		}
	}
	return list
}

func each[T any](n, left int, one func(i int) T) []T {
	list := make([]T, 0, n)
	for i := range n {
		if i != left {
			list = append(list, one(i))
		}
	}
	return list
}

func domains(list ...v1.DomainSpec) v1.ChoApplicationSpec {
	return v1.ChoApplicationSpec{Domains: list}
}

func consumes(domain string, services, computes []string) v1.ConsumeRef {
	return v1.ConsumeRef{Domain: domain, Port: 80, Services: services, Computes: computes}
}

// All returns one application of each kind.
func All() []Long {
	one := []string{"a"}
	pay := func(services []string) v1.DomainSpec {
		return v1.DomainSpec{Name: "pay", Supplies: &v1.SupplySpec{Port: 80, Services: services}}
	}
	list := map[string]struct {
		most int
		spec func(n, left int) v1.ChoApplicationSpec
	}{
		"domains": {13000, func(n, left int) v1.ChoApplicationSpec {
			return domains(each(n, left, func(i int) v1.DomainSpec { return v1.DomainSpec{Name: fmt.Sprintf("d%d", i)} })...)
		}},
		"domains that use one": {3000, func(n, left int) v1.ChoApplicationSpec {
			return domains(append(each(n, left, func(i int) v1.DomainSpec {
				return v1.DomainSpec{Name: fmt.Sprintf("d%d-token", i), Consumes: []v1.ConsumeRef{consumes("pay", one, nil)}}
			}), pay(one))...)
		}},
		"domains in a row": {2000, func(n, left int) v1.ChoApplicationSpec {
			return domains(each(n, n, func(i int) v1.DomainSpec {
				d := v1.DomainSpec{Name: fmt.Sprintf("d%d", i), Supplies: pay(one).Supplies}
				if i != left && i < n-1 {
					d.Consumes = []v1.ConsumeRef{consumes(fmt.Sprintf("d%d", i+1), one, nil)}
				}
				return d
			})...)
		}},
		"services": {14000, func(n, left int) v1.ChoApplicationSpec {
			return domains(v1.DomainSpec{Name: "web", Consumes: []v1.ConsumeRef{consumes("pay", names(n, left, "s", ""), nil)}}, pay(names(n, n, "s", "")))
		}},
		"services that go": {14000, func(n, left int) v1.ChoApplicationSpec {
			services := names(n, n, "s", "")
			if left < n {
				services = one
			}
			return domains(v1.DomainSpec{Name: "web", Consumes: []v1.ConsumeRef{consumes("pay", names(n, n, "s", ""), nil)}}, pay(services))
		}},
		"services and programs": {10000, func(n, left int) v1.ChoApplicationSpec {
			return domains(v1.DomainSpec{Name: "web", Consumes: []v1.ConsumeRef{consumes("pay", names(n, left, "s", ""), names(n, left, "c", ""))}}, pay(one))
		}},
		"services that are there, with programs": {7000, func(n, left int) v1.ChoApplicationSpec {
			return domains(v1.DomainSpec{Name: "web", Consumes: []v1.ConsumeRef{consumes("pay", names(n, left, "s", ""), names(n, left, "c", ""))}}, pay(names(n, n, "s", "")))
		}},
		"programs that go": {10000, func(n, left int) v1.ChoApplicationSpec {
			programs := names(n, n, "c", "")
			if left < n {
				programs = programs[:n/2]
			}
			return domains(v1.DomainSpec{Name: "web", Consumes: []v1.ConsumeRef{consumes("pay", names(n, n, "s", ""), programs)}}, pay(one))
		}},
		"entries for one place": {3500, func(n, left int) v1.ChoApplicationSpec {
			return domains(v1.DomainSpec{Name: "web", Consumes: each(n, left, func(i int) v1.ConsumeRef {
				return consumes("pay", one, []string{fmt.Sprintf("c%d", i)})
			})}, pay(one))
		}},
		"services with programs of their own": {2000, func(n, left int) v1.ChoApplicationSpec {
			all := names(4*n, 4*n, "c", "")
			if left < n {
				all = all[:3*n]
			}
			return domains(v1.DomainSpec{Name: "web", Consumes: append(each(n, left, func(i int) v1.ConsumeRef {
				return consumes("pay", []string{fmt.Sprintf("s%d", i)}, []string{fmt.Sprintf("own%d", i)})
			}), consumes("pay", names(n, n, "s", ""), all))}, pay(one))
		}},
		"links": {1200, func(n, left int) v1.ChoApplicationSpec {
			spec := domains(v1.DomainSpec{Name: "web"})
			spec.Links = each(n, left, func(i int) v1.LinkSpec {
				return v1.LinkSpec{Name: fmt.Sprintf("l%d", i), Target: fmt.Sprintf("app%d", i), TargetDomain: "pay", Port: 80, Consumers: []string{"web"}}
			})
			return spec
		}},
		"domains with a link": {5000, func(n, left int) v1.ChoApplicationSpec {
			spec := domains(each(n, n, func(i int) v1.DomainSpec { return v1.DomainSpec{Name: fmt.Sprintf("d%d", i)} })...)
			spec.Links = []v1.LinkSpec{{Name: "l", Target: "bank", TargetDomain: "pay", Port: 80, Consumers: names(n, left, "d", "")}}
			return spec
		}},
		"other applications": {1500, func(n, left int) v1.ChoApplicationSpec {
			d := pay(names(4*n, n*2+left, "s", " token:"))
			d.Supplies.Consumers = each(n, left, func(i int) v1.SupplyConsumer {
				return v1.SupplyConsumer{Application: fmt.Sprintf("app%d-token", i), Domain: "web"}
			})
			return domains(d)
		}},
		"databases": {1000, func(n, left int) v1.ChoApplicationSpec {
			d := pay(names(n, n, "db", ""))
			d.Supplies.Consumers = each(n, left, func(i int) v1.SupplyConsumer {
				return v1.SupplyConsumer{Application: fmt.Sprintf("app%d", i), Domain: "web"}
			})
			d.Supplies.Databases = each(n, left, func(i int) v1.SuppliedDatabase {
				return v1.SuppliedDatabase{Name: fmt.Sprintf("db%d", i), Access: v1.AccessWrite}
			})
			return domains(d, v1.DomainSpec{Name: "web", Consumes: []v1.ConsumeRef{consumes("pay", names(n, n, "db", ""), nil)}})
		}},
		"roles": {20000, func(n, left int) v1.ChoApplicationSpec {
			spec := domains(v1.DomainSpec{Name: "web"})
			spec.Policy.Promotion.AllowedRoles = names(n, left, "role", "")
			return spec
		}},
		"targets outside": {6000, func(n, left int) v1.ChoApplicationSpec {
			spec := domains(v1.DomainSpec{Name: "web"})
			spec.Policy.Network = &v1.AppNetworkPolicy{Egress: &v1.EgressPolicy{Allowlist: each(n, left, func(i int) v1.EgressTarget {
				return v1.EgressTarget{Host: fmt.Sprintf("h%d-token", i), Port: 443}
			})}}
			return spec
		}},
		"identity providers": {5000, func(n, left int) v1.ChoApplicationSpec {
			spec := domains(v1.DomainSpec{Name: "web"})
			spec.Policy.Network = &v1.AppNetworkPolicy{Ingress: &v1.IngressPolicy{AllowedIdPs: each(n, left, func(i int) v1.IdPReference {
				return v1.IdPReference{Issuer: fmt.Sprintf("https://i%d", i), JWKSUri: fmt.Sprintf("k%d token:", i)}
			})}}
			return spec
		}},
	}
	all := make([]Long, 0, len(list))
	for _, name := range slices.Sorted(maps.Keys(list)) {
		all = append(all, Long{Name: name, Most: list[name].most, Spec: list[name].spec})
	}
	return all
}
