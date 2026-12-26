package opening

import (
	"slices"
	"strings"
	"testing"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
)

// An application wants something, it is approved, and then somebody changes it again. The request says what of it closed.
func TestClosedSince(t *testing.T) {
	type spec = choristerv1alpha1.ChoApplicationSpec
	consume := func(computes ...string) choristerv1alpha1.ConsumeRef {
		return choristerv1alpha1.ConsumeRef{Domain: "data", Port: 80, Services: []string{"books"}, Computes: computes}
	}
	login := func(user string) *choristerv1alpha1.AppNetworkPolicy {
		return &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowedIdPs: []choristerv1alpha1.IdPReference{
			{Issuer: "https://" + user + ":pw@idp.example.com/a", JWKSUri: "https://idp.example.com/keys?key=" + user}}}}
	}
	supply := func(services ...string) *choristerv1alpha1.SupplySpec {
		return &choristerv1alpha1.SupplySpec{Port: 80, Services: services, Databases: []choristerv1alpha1.SuppliedDatabase{{Name: services[0], Access: choristerv1alpha1.AccessWrite}},
			Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "bank", Domain: "ledger"}}}
	}
	web := func(change func(*choristerv1alpha1.DomainSpec)) spec {
		s := spec{Domains: []choristerv1alpha1.DomainSpec{{Name: "web", Sensitivity: "restricted"}, {Name: "data"}}}
		change(&s.Domains[0])
		return s
	}
	consumes := func(c ...choristerv1alpha1.ConsumeRef) spec {
		return web(func(d *choristerv1alpha1.DomainSpec) { d.Consumes = c })
	}
	supplies := func(s *choristerv1alpha1.SupplySpec) spec {
		return web(func(d *choristerv1alpha1.DomainSpec) { d.Supplies = s })
	}
	link := func(computes ...string) spec {
		s := web(func(*choristerv1alpha1.DomainSpec) {})
		s.Links = []choristerv1alpha1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 443, Consumers: []string{"web"}, Computes: computes}}
		return s
	}
	none := web(func(*choristerv1alpha1.DomainSpec) {})
	policy := func(compliance string, approvers int, roles ...string) spec {
		s := none
		s.Policy = choristerv1alpha1.ApplicationPolicy{Compliance: compliance, Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: approvers, AllowedRoles: roles}}
		return s
	}
	network := func(n *choristerv1alpha1.AppNetworkPolicy) spec {
		s := none
		s.Policy.Network = n
		return s
	}
	const everybodyElse = "other domains of shop that declare it may reach "
	for name, test := range map[string]struct {
		before, wanted, now spec
		closed              []string
		all                 bool
	}{
		"nothing changed":              {before: none, wanted: consumes(consume("a", "b")), now: consumes(consume("a", "b"))},
		"one of two programs":          {before: none, wanted: consumes(consume("a", "b")), now: consumes(consume("a")), closed: []string{"b in shop/web may reach books in shop/data on port 80"}},
		"one that had it before":       {before: consumes(consume("a")), wanted: consumes(consume("a", "b")), now: consumes(consume("b"))},
		"the one it was about":         {before: consumes(consume("a")), wanted: consumes(consume("a", "b")), now: consumes(consume("a")), closed: []string{"b in shop/web may reach books in shop/data on port 80"}, all: true},
		"everything, but for one":      {before: none, wanted: consumes(consume()), now: consumes(consume("a")), closed: []string{"everything in shop/web may reach books in shop/data on port 80"}},
		"everything":                   {before: none, wanted: consumes(consume()), now: none, closed: []string{"everything in shop/web may reach books in shop/data on port 80"}, all: true},
		"the domain is gone":           {before: none, wanted: consumes(consume("a")), now: spec{}, closed: []string{"a in shop/web may reach books in shop/data on port 80"}, all: true},
		"a link":                       {before: none, wanted: link(), now: none, closed: []string{"everything in shop/web may reach bank/api on port 443, once bank lets it in too"}, all: true},
		"a link of one program of two": {before: none, wanted: link("a", "b"), now: link("b"), closed: []string{"a in shop/web may reach bank/api on port 443, once bank lets it in too"}},
		"one of two services, and what stands beside it": {before: none, wanted: supplies(supply("x", "y")), now: supplies(supply("x")),
			closed: []string{everybodyElse + "y in shop/web, on port 80 if it is a ChoCompute"}},
		"all services": {before: none, wanted: supplies(supply("x", "y")), now: none, all: true, closed: []string{
			everybodyElse + "x, y in shop/web, on port 80 if it is a ChoCompute", "whoever reaches the database x in shop/web may change what is in it, not only read",
			"bank/ledger, of another application, may reach all that shop/web supplies (x, y), once bank declares a link that somebody approved there"}},
		"a login that stays":       {before: none, wanted: network(login("ann")), now: network(login("ann"))},
		"a login with a password":  {before: none, wanted: network(login("ann")), now: none, all: true, closed: []string{"a ChoNetwork of shop may let in people from the internet who log in at https://***@idp.example.com/a (keys from https://idp.example.com/keys?key=***)"}},
		"rules as they were":       {before: policy("regulated", 3, "org-admin"), wanted: policy("essential", 1, "org-admin", "viewer"), now: policy("essential", 1, "org-admin", "viewer")},
		"rules a little stricter":  {before: policy("regulated", 3, "org-admin"), wanted: policy("essential", 1, "org-admin", "viewer"), now: policy("standard", 1, "org-admin", "viewer"), closed: []string{"the compliance of shop goes down from regulated to essential"}},
		"rules stricter than ever": {before: policy("standard", 2, "org-admin"), wanted: policy("essential", 1, "org-admin", "viewer"), now: policy("regulated", 9, "org-admin"), all: true, closed: []string{"the compliance of shop goes down from standard to essential", "1 instead of 2 people have to approve what changes in shop", "everybody with the role viewer can approve what changes in shop"}},
		"a domain that is stricter": {before: none, wanted: web(func(d *choristerv1alpha1.DomainSpec) { d.Sensitivity = sensitivities[0] }), now: web(func(d *choristerv1alpha1.DomainSpec) { d.Sensitivity = "internal" }), all: true,
			closed: []string{"shop/web goes down from restricted to public, so what protects it as restricted ends"}},
	} {
		content := func(s spec) Content { return Wanted(&choristerv1alpha1.ChoApplication{Spec: s}) }
		_, opens := both("shop", content(test.wanted), content(test.before))
		req := &choristerv1alpha1.ChoOpeningRequestSpec{Application: "shop", Opens: opens, Wanted: redact.Text(content(test.wanted).Text())}
		counts, _ := both("shop", content(test.now), content(test.now))
		closed, all, err := ClosedSince(req, counts)
		if err != nil || !slices.Equal(closed, test.closed) || all != test.all {
			t.Errorf("%s: closed are %q (all: %v, %v), want %q (all: %v)", name, closed, all, err, test.closed, test.all)
		}
	}
}

// Somebody could hide what matters behind a lot that doesn't: what has no room in the request, no approver sees.
func TestNobodyApprovesWhatIsntShown(t *testing.T) {
	content := &choristerv1alpha1.PromotionContent{Changes: []choristerv1alpha1.ComponentChange{{Kind: "ChoCompute", Name: "web"}, {Kind: "ChoCompute", Name: "api"}}}
	if err := ContentTooBig(content); err != nil {
		t.Errorf("all of it is shown: %v", err)
	}
	content.Changes[0].NotShown, content.Changes[1].NotShown = 1, 2
	if err := ContentTooBig(content); err == nil || !strings.Contains(err.Error(), "3 changed fields have no room in the request") {
		t.Errorf("want how much isn't shown, got %v", err)
	}
}
