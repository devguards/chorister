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

package opening

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
)

// both returns what is in wanted and in approved, and what wanted has beyond that. The same test
// decides about both, so nothing can stay closed without anybody being asked. app is for the text.
func both(app string, wanted, approved Content) (Content, []choristerv1alpha1.Opening) {
	c := compare(app, wanted, approved)
	return c.counts, c.missing
}

func compare(app string, wanted, approved Content) *comparison {
	c := &comparison{app: app, wanted: wanted}
	counts := Content{Policy: c.policy(wanted.Policy, approved.Policy), Approvers: approved.Approvers}
	known := slices.Concat(approved.Domains, approved.Left)
	for _, d := range wanted.Domains {
		before := &choristerv1alpha1.DomainSpec{Sensitivity: d.Sensitivity} // It is new, and nothing gets in or out.
		if i := slices.IndexFunc(known, func(a choristerv1alpha1.DomainSpec) bool { return a.Name == d.Name }); i >= 0 {
			before = &known[i]
		}
		counts.Domains = append(counts.Domains, c.domain(d, before))
	}
	for _, d := range known {
		if !slices.ContainsFunc(wanted.Domains, func(w choristerv1alpha1.DomainSpec) bool { return w.Name == d.Name }) {
			counts.Left = append(counts.Left, choristerv1alpha1.DomainSpec{Name: d.Name, Sensitivity: d.Sensitivity})
		}
	}
	counts.Links = c.links(wanted.Links, approved.Links)
	for name, uid := range approved.Others {
		counts.approve(name, uid)
	}
	c.counts = counts
	return c
}

type comparison struct {
	app     string
	wanted  Content
	counts  Content
	missing []choristerv1alpha1.Opening
	frames  []frame // one for each of missing
}

func (c *comparison) add(domain, format string, args ...any) {
	c.addFrame(frame{domain: domain, before: fmt.Sprintf(format, args...), names: []string{""}})
}

func (c *comparison) addFrame(f frame) {
	opening := choristerv1alpha1.Opening{Domain: f.domain, Text: f.before + strings.Join(f.names, namesBetween) + f.after}
	if !slices.Contains(c.missing, opening) {
		c.missing, c.frames = append(c.missing, opening), append(c.frames, f)
	}
}

// addRule is for a rule that is easier than the one before.
func (c *comparison) addRule(domain, text, before, after string) {
	c.addFrame(frame{domain: domain, before: text, names: []string{before}, after: after, rule: true})
}

// addUsers is for a way that these programs of a domain get, or everything in it. others tells whether some have it.
func (c *comparison) addUsers(domain string, computes []string, others bool, format string, args ...any) {
	if slices.Contains(computes, "") {
		computes = []string{"everything"}
	} else {
		others = false // The request names them itself.
	}
	c.addFrame(frame{domain: domain, names: computes, after: fmt.Sprintf(" in %s/%s ", c.app, domain) + fmt.Sprintf(format, args...), others: others})
}

var (
	compliances   = []string{"essential", "standard", "regulated"}
	sensitivities = []string{"public", "internal", "confidential", "restricted"}
)

// stricter returns the later one of two values in order. An empty one is the default.
func stricter(order []string, fallback, wanted, approved string) (value string, lower bool) {
	rank := func(v string) int {
		if v == "" {
			v = fallback
		}
		return slices.Index(order, v)
	}
	if rank(wanted) >= rank(approved) {
		return wanted, false
	}
	return approved, true
}

func (c *comparison) policy(wanted, approved choristerv1alpha1.ApplicationPolicy) choristerv1alpha1.ApplicationPolicy {
	counts := *wanted.DeepCopy()
	var lower bool
	if counts.Compliance, lower = stricter(compliances, "essential", wanted.Compliance, approved.Compliance); lower {
		c.addRule("", fmt.Sprintf("the compliance of %s goes down from ", c.app), approved.Compliance, " to "+wanted.Compliance)
	}

	rules, before := &counts.Promotion, approved.Promotion
	if rules.RequiredApprovers < before.RequiredApprovers {
		c.addRule("", fmt.Sprintf("%d instead of ", rules.RequiredApprovers), strconv.Itoa(before.RequiredApprovers), " people have to approve what changes in "+c.app)
		rules.RequiredApprovers = before.RequiredApprovers
	}
	if before.RequireSecurityScan && !rules.RequireSecurityScan {
		c.add("", "promotions in %s don't wait for a scan of their images any more", c.app)
		rules.RequireSecurityScan = true
	}
	rules.AllowedRoles = nil
	for _, role := range wanted.Promotion.AllowedRoles {
		if slices.Contains(before.AllowedRoles, role) {
			rules.AllowedRoles = append(rules.AllowedRoles, role)
		} else {
			c.add("", "everybody with the role %s can approve what changes in %s", role, c.app)
		}
	}
	if len(rules.AllowedRoles) == 0 { // Otherwise nobody could approve the new ones.
		rules.AllowedRoles = slices.Clone(before.AllowedRoles)
	}

	counts.Network = c.network(wanted.Network, approved.Network)
	return counts
}

func (c *comparison) network(wanted, approved *choristerv1alpha1.AppNetworkPolicy) *choristerv1alpha1.AppNetworkPolicy {
	if wanted == nil {
		return nil
	}
	counts := wanted.DeepCopy()
	if approved == nil {
		approved = &choristerv1alpha1.AppNetworkPolicy{}
	}
	if counts.Egress != nil {
		counts.Egress.Allowlist = slices.DeleteFunc(counts.Egress.Allowlist, func(t choristerv1alpha1.EgressTarget) bool {
			if approved.Egress != nil && slices.ContainsFunc(approved.Egress.Allowlist, func(a choristerv1alpha1.EgressTarget) bool { return a.Host == t.Host && a.Port == t.Port }) {
				return false
			}
			c.add("", "a ChoNetwork of %s may open the way out to %s on port %d", c.app, redact.Item(t.Host), t.Port)
			return true
		})
	}
	if counts.Ingress != nil {
		counts.Ingress.AllowedIdPs = slices.DeleteFunc(counts.Ingress.AllowedIdPs, func(idp choristerv1alpha1.IdPReference) bool {
			if approved.Ingress != nil && slices.Contains(approved.Ingress.AllowedIdPs, idp) {
				return false
			}
			c.add("", "a ChoNetwork of %s may let in people from the internet who log in at %s (keys from %s)", c.app, redact.Item(idp.Issuer), redact.Item(idp.JWKSUri))
			return true
		})
		if counts.Ingress.AllowAnonymousRoutes && (approved.Ingress == nil || !approved.Ingress.AllowAnonymousRoutes) {
			c.add("", "a ChoNetwork of %s may let in everybody without a login", c.app)
			counts.Ingress.AllowAnonymousRoutes = false
		}
	}
	return counts
}

func (c *comparison) domain(wanted choristerv1alpha1.DomainSpec, approved *choristerv1alpha1.DomainSpec) choristerv1alpha1.DomainSpec {
	counts := *wanted.DeepCopy()
	var lower bool
	if counts.Sensitivity, lower = stricter(sensitivities, "internal", wanted.Sensitivity, approved.Sensitivity); lower {
		now := wanted.Sensitivity
		if now == "" {
			now = "internal"
		}
		// The first of the three texts is all that ClosedSince needs, because a domain has one sensitivity.
		c.addFrame(frame{domain: wanted.Name, before: fmt.Sprintf("%s/%s goes down from ", c.app, wanted.Name), rule: true,
			names: []string{fmt.Sprintf("%s to %s, so what protects it as %s ends", approved.Sensitivity, now, approved.Sensitivity)}})
	}
	counts.Consumes = nil
	for _, consume := range wanted.Consumes {
		counts.Consumes = append(counts.Consumes, c.consume(wanted.Name, consume, approved.Consumes)...)
	}
	counts.Supplies = c.supplies(wanted.Name, wanted.Supplies, approved.Supplies)
	return counts
}

// users returns who of wanted counts, if approved has who was approved: names of ChoComputes,
// where none stand for everything in the domain. ok is false if nobody does.
func users(wanted []string, approved [][]string) (counts, missing []string, ok bool) {
	all := slices.ContainsFunc(approved, func(names []string) bool { return len(names) == 0 })
	if all {
		return wanted, nil, true
	}
	names := slices.Concat(approved...)
	if len(wanted) == 0 {
		return names, []string{""}, len(names) > 0
	}
	for _, name := range wanted {
		if slices.Contains(names, name) {
			counts = append(counts, name)
		} else {
			missing = append(missing, name)
		}
	}
	return counts, missing, len(counts) > 0
}

// consume returns what counts of one entry. That can take several, if its services have other users.
func (c *comparison) consume(domain string, wanted choristerv1alpha1.ConsumeRef, approved []choristerv1alpha1.ConsumeRef) []choristerv1alpha1.ConsumeRef {
	var counts []choristerv1alpha1.ConsumeRef
	for _, service := range wanted.Services {
		var before [][]string
		for _, a := range approved {
			if a.Domain == wanted.Domain && a.Port == wanted.Port && slices.Contains(a.Services, service) {
				before = append(before, a.Computes)
			}
		}
		computes, missing, ok := users(wanted.Computes, before)
		if len(missing) > 0 {
			c.addUsers(domain, missing, ok, "may reach %s in %s/%s on port %d", service, c.app, wanted.Domain, wanted.Port)
		}
		if !ok {
			continue
		}
		if i := slices.IndexFunc(counts, func(r choristerv1alpha1.ConsumeRef) bool { return slices.Equal(r.Computes, computes) }); i >= 0 {
			counts[i].Services = append(counts[i].Services, service)
		} else {
			counts = append(counts, choristerv1alpha1.ConsumeRef{Domain: wanted.Domain, Port: wanted.Port, Services: []string{service}, Computes: computes})
		}
	}
	if len(wanted.Services) == 0 {
		counts = append(counts, wanted) // It opens nothing, and the conditions say why.
	}
	return counts
}

// reach returns the domains of the application that declare one of services, which domain supplies, and
// those of other applications that the domain lets in. Whether these have a link, the application
// doesn't know.
func (c *comparison) reach(domain string, supplies *choristerv1alpha1.SupplySpec, services ...string) (inside, outside []string) {
	for _, d := range c.wanted.Domains {
		if slices.ContainsFunc(d.Consumes, func(consume choristerv1alpha1.ConsumeRef) bool {
			return consume.Domain == domain && slices.ContainsFunc(consume.Services, func(s string) bool { return slices.Contains(services, s) })
		}) {
			inside = append(inside, c.app+"/"+d.Name)
		}
	}
	for _, consumer := range supplies.Consumers {
		outside = append(outside, consumer.Application+"/"+consumer.Domain)
	}
	return inside, outside
}

func (c *comparison) supplies(domain string, wanted, approved *choristerv1alpha1.SupplySpec) *choristerv1alpha1.SupplySpec {
	if wanted == nil {
		return nil
	}
	counts := wanted.DeepCopy()
	if approved == nil {
		approved = &choristerv1alpha1.SupplySpec{Port: wanted.Port}
	}
	otherPort := wanted.Port != approved.Port && wanted.Port != 0 // 0 is what InForce makes of it.
	if otherPort {
		counts.Port = 0 // Closed for ChoComputes. What holds data has a port of its own.
	}
	var missing []string
	counts.Services = slices.DeleteFunc(counts.Services, func(service string) bool {
		known := slices.Contains(approved.Services, service)
		if !known || otherPort {
			missing = append(missing, service)
		}
		return !known
	})
	if len(missing) > 0 {
		inside, outside := c.reach(domain, wanted, missing...)
		text := fmt.Sprintf(" in %s/%s, on port %d if it is a ChoCompute", c.app, domain, wanted.Port)
		if len(inside) > 0 {
			text += fmt.Sprintf(". Those that declare it now: %s", redact.Join(inside, ", "))
		} else {
			text += ". None declares it now"
		}
		text += ". One that declares it later needs an approval for itself only"
		if len(outside) > 0 {
			text += fmt.Sprintf(". It opens for other applications too: %s. A link reaches all that a domain supplies, so nobody there is asked again", redact.Join(outside, ", "))
		}
		c.addFrame(frame{domain: domain, before: fmt.Sprintf("other domains of %s that declare it may reach ", c.app), names: missing, after: text})
	}
	for i := range counts.Databases {
		db := &counts.Databases[i]
		if db.Access == choristerv1alpha1.AccessWrite && !slices.ContainsFunc(approved.Databases, func(a choristerv1alpha1.SuppliedDatabase) bool {
			return a.Name == db.Name && a.Access == choristerv1alpha1.AccessWrite
		}) {
			inside, outside := c.reach(domain, wanted, db.Name)
			who := "nobody yet"
			if all := append(inside, outside...); len(all) > 0 {
				who = redact.Join(all, ", ")
			}
			c.add(domain, "whoever reaches the database %s in %s/%s may change what is in it, not only read. Those let in now: %s", db.Name, c.app, domain, who)
			db.Access = choristerv1alpha1.AccessRead
		}
	}
	counts.Consumers = slices.DeleteFunc(counts.Consumers, func(consumer choristerv1alpha1.SupplyConsumer) bool {
		if slices.Contains(approved.Consumers, consumer) {
			return false
		}
		c.add(domain, "%s/%s, of another application, may reach all that %s/%s supplies (%s), once %s declares a link that somebody approved there",
			consumer.Application, consumer.Domain, c.app, domain, redact.Join(wanted.Services, ", "), consumer.Application)
		return true
	})
	return counts
}

func (c *comparison) links(wanted, approved []choristerv1alpha1.LinkSpec) []choristerv1alpha1.LinkSpec {
	var counts []choristerv1alpha1.LinkSpec
	for _, link := range wanted {
		first := len(counts)
		for _, consumer := range link.Consumers {
			var before [][]string
			for _, a := range approved {
				if a.Target == link.Target && a.TargetDomain == link.TargetDomain && a.Port == link.Port && slices.Contains(a.Consumers, consumer) &&
					(a.Auth == nil || link.Auth != nil) { // One that asks for a login stays closed today.
					before = append(before, a.Computes)
				}
			}
			computes, missing, ok := users(link.Computes, before)
			if len(missing) > 0 {
				c.addUsers(consumer, missing, ok, "may reach %s/%s on port %d, once %s lets it in too. That is all that is supplied there, also what %s adds later",
					link.Target, link.TargetDomain, link.Port, link.Target, link.Target)
			}
			if !ok {
				continue
			}
			if i := slices.IndexFunc(counts[first:], func(l choristerv1alpha1.LinkSpec) bool { return slices.Equal(l.Computes, computes) }); i >= 0 {
				counts[first+i].Consumers = append(counts[first+i].Consumers, consumer)
			} else {
				one := *link.DeepCopy()
				one.Consumers, one.Computes = []string{consumer}, computes
				counts = append(counts, one)
			}
		}
	}
	return counts
}
