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
	c := compare(app, wanted, approved, everything)
	return c.counts, c.openings()
}

// scope is what of a comparison somebody needs. An application of 256 KiB can name 20,000 services and 20,000 programs
// that use them, so what is said about each of them can take gigabytes. A webhook has to answer all the same.
type scope int

const (
	// everything has no limit.
	everything scope = iota
	// onlyCounts is for what is kept. More than maxNamed can't be stored.
	onlyCounts
	// onlyMissing is for what is missing, of which nobody can approve more than maxNamed at once.
	onlyMissing
)

// maxNamed is how many bytes the names of programs can take in a comparison that isn't about everything. An object can
// have annotations of 256 KiB, and a request can have 1 MiB.
const maxNamed = 4 << 20

// compare takes about as long as wanted and approved are, and not the square of that: the API server waits only a few
// seconds for a webhook, and then nobody could take back anything.
func compare(app string, wanted, approved Content, scope scope) *comparison {
	c := &comparison{app: app, wanted: wanted, scope: scope, room: maxNamed, added: map[frameKey]bool{}, lists: map[string]*string{}, consumed: consumed(wanted.Domains)}
	counts := Content{Policy: c.policy(wanted.Policy, approved.Policy), Approvers: approved.Approvers}
	known := slices.Concat(approved.Domains, approved.Left)
	places := make(map[string]int, len(known))
	for i := range known {
		if _, there := places[known[i].Name]; !there {
			places[known[i].Name] = i
		}
	}
	declared := make(map[string]bool, len(wanted.Domains))
	for _, d := range wanted.Domains {
		c.next()
		declared[d.Name] = true
		before := &choristerv1alpha1.DomainSpec{Sensitivity: d.Sensitivity} // It is new, and nothing gets in or out.
		if i, there := places[d.Name]; there {
			before = &known[i]
		}
		counts.Domains = append(counts.Domains, c.domain(d, before))
	}
	for _, d := range known {
		if !declared[d.Name] {
			counts.Left = append(counts.Left, choristerv1alpha1.DomainSpec{Name: d.Name, Sensitivity: d.Sensitivity})
		}
	}
	counts.Links = c.links(wanted.Links, approved.Links)
	counts.approve(approved.Others)
	c.counts = counts
	return c
}

type comparison struct {
	app    string
	wanted Content
	counts Content
	frames []frame // one for each opening that is missing
	added  map[frameKey]bool
	lists  map[string]*string
	// consumed has the names of the domains that declare a service of a domain.
	consumed map[place][]int

	scope scope
	room  int
	// full says that not all is in counts and frames, because it is more than maxNamed. unnamed is how many ways that are
	// missing have no frame for that reason.
	full    bool
	unnamed int
}

// place is a service of a domain.
type place struct{ domain, service string }

// consumed returns for each service which of domains declare it.
func consumed(domains []choristerv1alpha1.DomainSpec) map[place][]int {
	by := map[place][]int{}
	for i, d := range domains {
		for _, consume := range d.Consumes {
			for _, service := range consume.Services {
				at := place{consume.Domain, service}
				if known := by[at]; len(known) == 0 || known[len(known)-1] != i {
					by[at] = append(known, i)
				}
			}
		}
	}
	return by
}

// takes notes that a name of a program goes into the result, and returns false if there is no room any more.
func (c *comparison) takes(name string) bool {
	if c.scope == everything {
		return true
	}
	c.room -= len(name) + len(namesBetween)
	c.full = c.full || c.room < 0
	return c.room >= 0
}

// next gives the next domain or link a small room of its own, so that one with very many ways hides none of the others. All of
// these together get as much again.
func (c *comparison) next() {
	if c.scope == onlyMissing {
		c.room = max(c.room, maxNamed/(len(c.wanted.Domains)+len(c.wanted.Links)))
	}
}

// stops says that nothing else matters, because nobody can store what is kept.
func (c *comparison) stops() bool { return c.full && c.scope == onlyCounts }

// list returns the one place of a text that many frames share.
func (c *comparison) list(text string) *string {
	if c.lists[text] == nil {
		c.lists[text] = &text
	}
	return c.lists[text]
}

func (c *comparison) openings() (missing []choristerv1alpha1.Opening) {
	for _, f := range c.frames {
		missing = append(missing, f.opening())
	}
	return missing
}

// maxTexts is how many bytes a webhook makes of the texts that nobody stores as they are.
const maxTexts = 4 << 20

// first returns the first of openings: at least one, and then as long as they take less than so many bytes.
func (c *comparison) first(bytes int) (missing []choristerv1alpha1.Opening) {
	for _, f := range c.frames {
		if bytes -= f.len(); bytes < 0 && len(missing) > 0 {
			break
		}
		missing = append(missing, f.opening())
	}
	return missing
}

// firstOfEach is the same, with one of each domain at least.
func (c *comparison) firstOfEach(bytes int) (missing []choristerv1alpha1.Opening) {
	named := map[string]bool{}
	for _, f := range c.frames {
		bytes -= f.len()
		if bytes >= 0 || !named[f.domain] {
			missing, named[f.domain] = append(missing, f.opening()), true
		}
	}
	return missing
}

func (c *comparison) add(domain, format string, args ...any) {
	c.addFrame(frame{domain: domain, before: fmt.Sprintf(format, args...), names: []string{""}})
}

func (c *comparison) addFrame(f frame) {
	if c.scope == onlyCounts {
		return
	}
	if f.who == nil {
		f.who = c.list(strings.Join(f.names, namesBetween))
	}
	key := frameKey{domain: f.domain, before: f.before, shared: f.shared, rest: f.rest, who: f.who, after: f.after}
	if !c.added[key] {
		c.added[key], c.frames = true, append(c.frames, f)
	}
}

// addRule is for a rule that is easier than the one before.
func (c *comparison) addRule(domain, text, before, after string) {
	c.addFrame(frame{domain: domain, before: text, names: []string{before}, after: after, rule: true})
}

// addUsers is for a way that these programs of a domain get, or everything in it, if any do. If some have it, the request says
// so only by who is missing.
func (c *comparison) addUsers(domain string, of *who, format string, args ...any) {
	if of.unnamed {
		c.unnamed++
	}
	if len(of.missing) == 0 {
		return
	}
	if of.names == nil {
		of.names, of.others = of.missing, false // The request names the others itself.
		if slices.Contains(of.missing, "") {
			of.names, of.others = []string{"everything"}, of.ok
		}
		of.list = c.list(strings.Join(of.names, namesBetween))
	}
	c.addFrame(frame{domain: domain, names: of.names, who: of.list, after: fmt.Sprintf(" in %s/%s ", c.app, domain) + fmt.Sprintf(format, args...), others: of.others})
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
	known := setOf(before.AllowedRoles)
	for _, role := range wanted.Promotion.AllowedRoles {
		if known[role] {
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
		type way struct {
			host string
			port int
		}
		known := map[way]bool{}
		if approved.Egress != nil {
			for _, a := range approved.Egress.Allowlist {
				known[way{a.Host, a.Port}] = true
			}
		}
		counts.Egress.Allowlist = slices.DeleteFunc(counts.Egress.Allowlist, func(t choristerv1alpha1.EgressTarget) bool {
			if known[way{t.Host, t.Port}] {
				return false
			}
			c.add("", "a ChoNetwork of %s may open the way out to %s on port %d", c.app, redact.Item(t.Host), t.Port)
			return true
		})
	}
	if counts.Ingress != nil {
		var known map[choristerv1alpha1.IdPReference]bool
		if approved.Ingress != nil {
			known = setOf(approved.Ingress.AllowedIdPs)
		}
		counts.Ingress.AllowedIdPs = slices.DeleteFunc(counts.Ingress.AllowedIdPs, func(idp choristerv1alpha1.IdPReference) bool {
			if known[idp] {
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
	ways := approvedWays{}
	for _, a := range approved.Consumes {
		ways.add(target{domain: a.Domain, port: a.Port}, a.Services, a.Computes)
	}
	for _, consume := range wanted.Consumes {
		counts.Consumes = append(counts.Consumes, c.consume(wanted.Name, consume, ways[target{domain: consume.Domain, port: consume.Port}])...)
	}
	counts.Supplies = c.supplies(wanted.Name, wanted.Supplies, approved.Supplies)
	return counts
}

// consume returns what counts of one entry. That can take several, if its services have other users.
func (c *comparison) consume(domain string, wanted choristerv1alpha1.ConsumeRef, approved *ways) []choristerv1alpha1.ConsumeRef {
	var counts []choristerv1alpha1.ConsumeRef
	users := c.usersOf(wanted.Computes, approved)
	for _, service := range wanted.Services {
		of := users.of(service)
		if c.stops() {
			return nil
		}
		c.addUsers(domain, of, "may reach %s in %s/%s on port %d", service, c.app, wanted.Domain, wanted.Port)
		if !of.ok {
			continue
		}
		if of.place < len(counts) {
			counts[of.place].Services = append(counts[of.place].Services, service)
		} else {
			counts = append(counts, choristerv1alpha1.ConsumeRef{Domain: wanted.Domain, Port: wanted.Port, Services: []string{service}, Computes: of.counts})
		}
	}
	if len(wanted.Services) == 0 {
		counts = append(counts, wanted) // It opens nothing, and the conditions say why.
	}
	return counts
}

// reach returns the domains of the application that declare one of services, which domain supplies. Whether those of
// other applications that the domain lets in have a link, the application doesn't know.
func (c *comparison) reach(domain string, services ...string) (inside []string) {
	places := make([]int, 0, len(services))
	for _, service := range services {
		places = append(places, c.consumed[place{domain, service}]...)
	}
	slices.Sort(places)
	for _, i := range slices.Compact(places) {
		inside = append(inside, c.app+"/"+c.wanted.Domains[i].Name)
	}
	return inside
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
	services := setOf(approved.Services)
	counts.Services = slices.DeleteFunc(counts.Services, func(service string) bool {
		known := services[service]
		if !known || otherPort {
			missing = append(missing, service)
		}
		return !known
	})
	var consumers []string
	for _, consumer := range wanted.Consumers {
		consumers = append(consumers, consumer.Application+"/"+consumer.Domain)
	}
	outside := ""
	if c.scope != onlyCounts {
		outside = redact.Join(consumers, ", ")
	}
	if len(missing) > 0 && c.scope != onlyCounts {
		inside := c.reach(domain, missing...)
		text := fmt.Sprintf(" in %s/%s, on port %d if it is a ChoCompute", c.app, domain, wanted.Port)
		if len(inside) > 0 {
			text += fmt.Sprintf(". Those that declare it now: %s", redact.Join(inside, ", "))
		} else {
			text += ". None declares it now"
		}
		text += ". One that declares it later needs an approval for itself only"
		if outside != "" {
			text += fmt.Sprintf(". It opens for other applications too: %s. A link reaches all that a domain supplies, so nobody there is asked again", outside)
		}
		c.addFrame(frame{domain: domain, before: fmt.Sprintf("other domains of %s that declare it may reach ", c.app), names: missing, after: text})
	}
	databases := map[string]bool{}
	for _, a := range approved.Databases {
		databases[a.Name] = databases[a.Name] || a.Access == choristerv1alpha1.AccessWrite
	}
	for i := range counts.Databases {
		db := &counts.Databases[i]
		if db.Access == choristerv1alpha1.AccessWrite && !databases[db.Name] {
			db.Access = choristerv1alpha1.AccessRead
			if c.scope == onlyCounts {
				continue
			}
			who := redact.Join(c.reach(domain, db.Name), ", ")
			switch {
			case who == "" && outside == "":
				who = "nobody yet"
			case who != "" && outside != "":
				who += ", "
			}
			c.addFrame(frame{domain: domain, names: []string{""}, shared: c.list(outside),
				before: redact.Sprintf("whoever reaches the database %s in %s/%s may change what is in it, not only read. Those let in now: %s", db.Name, c.app, domain, who)})
		}
	}
	allowed, supplied := setOf(approved.Consumers), (*string)(nil)
	counts.Consumers = slices.DeleteFunc(counts.Consumers, func(consumer choristerv1alpha1.SupplyConsumer) bool {
		if allowed[consumer] {
			return false
		}
		if supplied == nil && c.scope != onlyCounts {
			supplied = c.list(redact.Join(wanted.Services, ", "))
		}
		c.addFrame(frame{domain: domain, names: []string{""}, shared: supplied,
			before: fmt.Sprintf("%s/%s, of another application, may reach all that %s/%s supplies (", consumer.Application, consumer.Domain, c.app, domain),
			rest:   fmt.Sprintf("), once %s declares a link that somebody approved there", consumer.Application)})
		return true
	})
	return counts
}

func (c *comparison) links(wanted, approved []choristerv1alpha1.LinkSpec) []choristerv1alpha1.LinkSpec {
	var counts []choristerv1alpha1.LinkSpec
	ways := approvedWays{}
	for _, a := range approved {
		at := target{application: a.Target, domain: a.TargetDomain, port: a.Port, login: true}
		ways.add(at, a.Consumers, a.Computes)
		if at.login = false; a.Auth == nil { // One that asks for a login stays closed today.
			ways.add(at, a.Consumers, a.Computes)
		}
	}
	for _, link := range wanted {
		c.next()
		first := len(counts)
		users := c.usersOf(link.Computes, ways[target{application: link.Target, domain: link.TargetDomain, port: link.Port, login: link.Auth != nil}])
		for _, consumer := range link.Consumers {
			of := users.of(consumer)
			if c.stops() {
				return nil
			}
			c.addUsers(consumer, of, "may reach %s/%s on port %d, once %s lets it in too. That is all that is supplied there, also what %s adds later",
				link.Target, link.TargetDomain, link.Port, link.Target, link.Target)
			if !of.ok {
				continue
			}
			if i := first + of.place; i < len(counts) {
				counts[i].Consumers = append(counts[i].Consumers, consumer)
			} else {
				one := link
				one.Consumers, one.Computes = nil, nil // They can be long, and there can be as many of these as consumers.
				one = *one.DeepCopy()
				one.Consumers, one.Computes = []string{consumer}, of.counts
				counts = append(counts, one)
			}
		}
	}
	return counts
}

func setOf[T comparable](list []T) map[T]bool {
	set := make(map[T]bool, len(list))
	for _, item := range list {
		set[item] = true
	}
	return set
}
