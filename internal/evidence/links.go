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

package evidence

import (
	"cmp"
	"encoding/json"
	"fmt"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Which links were declared when, and by whom, stands in the events about the applications: each has what
// the application said from then on, and when that was approved. Here they are played again, with the
// rules that chorister opens links by. So links that are gone show too, which the cluster knows nothing of any more.

const (
	partDomains, partLinks   = "domains", "links" // of a spec, in the details of an event
	actionApplicationChanged = "ApplicationChanged"
	actionApplicationEdited  = "ApplicationEdited"          // One of several changes that the next event has the result of.
	actionApplicationReread  = "ApplicationReadDifferently" // The same, as another version of chorister reads it.
	actionIsolated           = "DomainIsolated"
	actionRestored           = "DomainRestored"
	actionInForce            = "OpeningInForce" // Enough people approved what the application says.
	actionSandboxCreated     = "SandboxCreated"
	actionEditorsRefused     = "SandboxEditorsRefused"
	actionInForceRefused     = "InForceRefused"            // What was approved counts no more.
	actionInForceAgain       = "InForceAgain"              // What was approved before a refusal counts again.
	actionOtherReplaced      = "LinkedApplicationReplaced" // Links with it were approved for another one of its name.
	actionLoginMade          = "DatabaseLoginMade"
	actionLoginGone          = "DatabaseLoginGone"
)

// declaring are the events that say what an application declares, what of that is approved, and whether its domains are isolated.
var declaring = []string{actionApplicationCreated, actionApplicationChanged, actionApplicationReread, actionInForce, actionInForceRefused, actionInForceAgain, actionOtherReplaced, actionIsolated, actionRestored}

// place is a domain in production.
type place struct{ app, domain string }

func (p place) String() string { return p.app + "-" + p.domain }

// ask is one side of a link: who wants to get where.
type ask struct {
	from, to place
	program  string // the only one in from, or empty for all
	service  string // empty in a link to another application, which gets all that is offered on the port
	port     int
}

func (a ask) who() string {
	if a.program != "" {
		return a.from.String() + "/" + a.program
	}
	return a.from.String() + " (all programs)"
}

// offer is the other side: what a domain lets somebody use.
type offer struct {
	from, to place // from is empty if it is for every domain of the same application
	service  string
	writes   string // as in way
}

// way is a link that both sides declare, and that is approved at both if it is one of links.all.
type way struct {
	ask
	kind   string // of what it leads to, if that holds data
	offers string // all that is offered to another application
	writes string // the databases in which more is allowed than to read
}

func (w way) offer() offer {
	if w.service == "" {
		return offer{w.from, w.to, "", w.writes}
	}
	return offer{place{}, w.to, w.service, w.writes}
}

func (w way) what() string {
	kind := strings.ToLower(strings.TrimPrefix(w.kind, "Cho"))
	may := ""
	if w.kind == compiler.KindDatabase {
		may = " (may read)"
		if w.writes != "" {
			may = " (may read and write)"
			if w.service == "" {
				may = " (may read, and write in " + w.writes + ")"
			}
		}
	}
	if w.service == "" {
		return fmt.Sprintf("%s: what it offers on port %d, out of: %s%s", w.to, w.port, w.offers, may)
	}
	return fmt.Sprintf("%s: %s%s, port %d", w.to, strings.TrimSpace(kind+" "+w.service), may, w.port)
}

// since is the event that something was there first in. first says that the log has nothing
// about the application from before, so it can be older.
type since struct {
	*audit.Record
	first bool
}

type span struct{ from, to *audit.Record } // to is nil while it lasts

type link struct {
	way
	began          since
	asked, offered since
	approved       []*audit.Record // of each side, where the log has it
	ended          *audit.Record
	replaced       bool // something else with the same ends began when it ended
	again          bool // it was declared again before the event that ended it was written
	closings       []closing
	isolated       []span
}

// closing is when somebody took something back, by the notes of the webhook. The event can come much later.
type closing struct {
	time.Time
	by   *audit.Record
	what string
}

// closingsIn returns the closings that an event tells of.
func closingsIn(e *audit.Record) (all []closing) {
	for item := range strings.SplitSeq(e.Details["takenBack"], "; ") {
		when, what, _ := strings.Cut(item, " ")
		if t, err := time.Parse(time.RFC3339, when); err == nil {
			all = append(all, closing{t, e, what})
		}
	}
	return all
}

// stoodFor returns how many changes became one event about an application.
func stoodFor(e *audit.Record) int64 {
	now, _ := strconv.ParseInt(e.Details["generation"], 10, 64)
	before, _ := strconv.ParseInt(e.Details["previous.generation"], 10, 64)
	return now - before
}

type request struct {
	ask
	began  since
	ended  *audit.Record
	both   bool // The other side offered it.
	opened bool
}

// history of links, as the audit log has it.
type links struct {
	application string
	apps        map[string]*declaration
	all         []*link
	requests    []*request
	offers      map[offer]since
	// Since which event a side is in force.
	asksInForce   map[ask]*audit.Record
	offersInForce map[offer]*audit.Record
	// unclear says what the log can't tell.
	unclear []string
	// gaps are those of the events in unclear that aren't whole.
	gaps []*audit.Record
	// unread says which events don't say what an application declared, so that nobody can check it.
	unread []string
	// closings are those of each application that its next event has the result of.
	closings map[string][]closing
	// related are the other applications that a link ever led to, or came from.
	related map[string]bool
}

// declaration is what an application says, and what of that is approved.
type declaration struct {
	*choristerv1alpha1.ChoApplication
	approved opening.Content
}

// play takes in what an event says. d is nil for an application that the events before e don't know.
// If they should, the log begins too late, and then everything counts as approved: so nothing passes for
// closed that may have been open. lost is as in readSpec.
func (d *declaration) play(e *audit.Record) (now *declaration, lost bool) {
	if e.Unsure {
		return d, true
	}
	switch e.Action {
	case actionApplicationCreated, actionApplicationChanged, actionApplicationReread:
		known := d != nil || e.Action == actionApplicationCreated
		if d == nil {
			d = &declaration{ChoApplication: &choristerv1alpha1.ChoApplication{}}
			d.Name, d.Namespace, d.Annotations = e.Application, e.Namespace, map[string]string{}
		}
		lost = readSpec(e, &d.Spec)
		if !known {
			d.approved = opening.Wanted(d.ChoApplication)
		} else if e.Action == actionApplicationCreated { // The rules that it begins with are those it declares.
			d.approved = opening.Wanted(d.ChoApplication).Rules()
		}
		d.approved = d.approved.Kept(d.ChoApplication) // What was taken out has to be approved again.
		// Also what is declared again, if the event stands for several changes.
		if counts, err := opening.Parse(e.Details["inForce"]); err == nil {
			d.approved = d.approved.And(e.Application, counts)
		}
		d.approved.Left = nil // When its namespace went, the log doesn't say here.
	case actionApplicationDeleted, actionApplicationGone:
		return nil, false
	case actionInForce:
		if d != nil {
			d.approved = opening.AllOf(d.ChoApplication)
		}
	case actionInForceRefused:
		if d != nil && notWhole(e) == "" { // Else it counts as approved still.
			rules := d.approved.Rules()
			if counts, err := opening.Parse(e.Details["inForce"]); err == nil { // The strictest ones can hold since then.
				rules = counts
			}
			d.approved = rules
		}
	case actionInForceAgain:
		if d != nil {
			content, err := opening.Parse(e.Details["inForce"])
			if err != nil { // Nothing may pass for closed that may be open.
				content = opening.AllOf(d.ChoApplication)
			}
			d.approved = content
		}
	case actionOtherReplaced:
		if d != nil {
			d.approved = d.approved.Without(e.Details["otherApplication"])
		}
	case actionIsolated, actionRestored:
		if d != nil {
			d.Annotations[choristerv1alpha1.IsolateAnnotationPrefix+e.Domain] = fmt.Sprint(e.Action == actionIsolated)
		}
	}
	return d, lost
}

func (d *declaration) inForce() (*choristerv1alpha1.ChoApplication, []choristerv1alpha1.Opening) {
	return opening.Within(d.ChoApplication, d.approved)
}

// playLinks goes through events, the oldest first.
func playLinks(events []audit.Record, application string) *links {
	l := &links{application: application, apps: map[string]*declaration{}, offers: map[offer]since{}, related: map[string]bool{}, closings: map[string][]closing{},
		asksInForce: map[ask]*audit.Record{}, offersInForce: map[offer]*audit.Record{}}
	where := homes{}
	for i := range events {
		if e := &events[i]; e.Seq > 0 && where.about(e, e.Application) { // Anybody can write an event without a number.
			l.play(e)
		}
	}
	return l
}

func (l *links) play(e *audit.Record) {
	declares := e.Action == actionApplicationCreated || e.Action == actionApplicationChanged || e.Action == actionApplicationReread
	if (declares || e.Action == actionApplicationEdited) && !e.Unsure {
		l.closings[e.Application] = append(l.closings[e.Application], closingsIn(e)...)
	}
	if !slices.Contains(declaring, e.Action) && !isEnd(e.Action) {
		return
	}
	app := l.apps[e.Application]
	known := app != nil || e.Action != actionApplicationChanged && e.Action != actionApplicationReread
	app, lost := app.play(e)
	broken := notWhole(e)
	if broken != "" {
		l.gaps = append(l.gaps, e)
		l.unclear = append(l.unclear, fmt.Sprintf("Event %d (%s) about application %s: %s. Its links may have opened, closed or been approved then without being here.", e.Seq, words(e.Action), e.Application, broken))
	}
	if app == nil {
		delete(l.apps, e.Application)
	} else {
		l.apps[e.Application] = app
		if lost && broken == "" { // What isn't whole is named already, here and in part 1.
			l.unclear = append(l.unclear, fmt.Sprintf("Event %d doesn't say all that changed in application %s, or not so that anybody can read it. Its links may have changed then without being here.", e.Seq, app.Name))
			l.unread = append(l.unread, fmt.Sprintf("event %d about application %s", e.Seq, app.Name))
		}
		if _, err := opening.Parse(e.Details["inForce"]); err != nil && declares && stoodFor(e) > 1 {
			l.unclear = append(l.unclear, fmt.Sprintf("Event %d stands for %d changes of application %s, and doesn't say what was in force after them. "+
				"A link that one of them took back and another one declared again was closed since then, and isn't in the table as closed.", e.Seq, stoodFor(e), app.Name))
		}
		for _, to := range app.Spec.Links {
			if to.Target == l.application {
				l.related[app.Name] = true
			} else if app.Name == l.application {
				l.related[to.Target] = true
			}
		}
	}
	now := since{e, !known}
	said, inForce := applications{}, applications{}
	for name, app := range l.apps {
		counts, _ := app.inForce()
		said[name], inForce[name] = app.DeepCopy(), counts
		// Isolating a domain closes a link, but takes nothing back.
		said[name].Annotations, counts.Annotations = nil, nil
	}
	wanted, both := said.links(l.application)
	asks, ways := inForce.links(l.application)
	askedBefore, offeredBefore := maps.Clone(l.asksInForce), maps.Clone(l.offersInForce)
	noteInForce(l.asksInForce, slices.Values(asks), e)
	noteInForce(l.offersInForce, maps.Keys(inForce.offers()), e)
	for _, a := range asks { // One program can have a way while all of its domain wait for it.
		if !slices.Contains(wanted, a) {
			wanted = append(wanted, a)
		}
	}
	offers := said.offers()
	maps.Copy(offers, inForce.offers())
	if !known && slices.ContainsFunc(ways, func(w way) bool { return w.from.app == e.Application || w.to.app == e.Application }) {
		l.unclear = append(l.unclear, fmt.Sprintf("The log doesn't say what application %s declared before event %d, and whether somebody approved it.", e.Application, e.Seq))
	}
	if declares { // What isn't in force any more was taken back, also if it is declared: that is a new declaration.
		for _, r := range l.requests {
			if r.ended == nil && askedBefore[r.ask] != nil && l.asksInForce[r.ask] == nil {
				r.ended = e
			}
		}
		maps.DeleteFunc(l.offers, func(o offer, _ since) bool { return offeredBefore[o] != nil && l.offersInForce[o] == nil })
	}
	l.follow(now, wanted, offers, both, ways)
	if declares {
		for _, w := range l.all {
			if w.ended == e {
				w.again, w.closings = slices.Contains(both, w.way), l.closings[e.Application]
			}
		}
		delete(l.closings, e.Application)
	}
	l.noteIsolation(e)
}

// noteInForce keeps in known since which event each of now is in force.
func noteInForce[K comparable](known map[K]*audit.Record, now iter.Seq[K], e *audit.Record) {
	current := map[K]bool{}
	for key := range now {
		current[key] = true
		if known[key] == nil {
			known[key] = e
		}
	}
	maps.DeleteFunc(known, func(key K, _ *audit.Record) bool { return !current[key] })
}

// follow notes what began and what ended with an event, after which the applications declare this. both are
// the links that both sides declare, and ways those of them that are approved.
func (l *links) follow(now since, asks []ask, offers map[offer]bool, both, ways []way) {
	maps.DeleteFunc(l.offers, func(o offer, _ since) bool { return !offers[o] })
	for o := range offers {
		if _, ok := l.offers[o]; !ok {
			l.offers[o] = now
		}
	}
	lasting := map[ask]*request{}
	for _, r := range l.requests {
		if r.ended == nil && !slices.Contains(asks, r.ask) {
			r.ended = now.Record
		} else if r.ended == nil {
			lasting[r.ask] = r
		}
	}
	for _, a := range asks {
		if lasting[a] == nil {
			lasting[a] = &request{ask: a, began: now}
			l.requests = append(l.requests, lasting[a])
		}
	}
	var ended []*link
	for _, w := range l.all {
		if at := slices.Index(ways, w.way); w.ended == nil && at < 0 {
			w.ended = now.Record
			ended = append(ended, w)
		} else if w.ended == nil {
			ways = slices.Delete(ways, at, at+1)
		}
	}
	for _, w := range both {
		lasting[w.ask].both = true
	}
	for _, w := range ways {
		lasting[w.ask].opened = true
		one := &link{way: w, began: now, asked: lasting[w.ask].began, offered: l.offers[w.offer()]}
		for _, e := range []*audit.Record{l.asksInForce[w.ask], l.offersInForce[w.offer()]} {
			if e != nil && (e.Action == actionInForce || e.Action == actionInForceAgain) && !slices.Contains(one.approved, e) {
				one.approved = append(one.approved, e)
			}
		}
		l.all = append(l.all, one)
		for _, old := range ended {
			old.replaced = old.replaced || old.from == w.from && old.to == w.to && old.port == w.port
		}
	}
}

// noteIsolation notes which links are closed since an event, or open again, because of an isolated domain.
func (l *links) noteIsolation(e *audit.Record) {
	for _, w := range l.all {
		if w.ended != nil {
			continue
		}
		isolated := l.apps[w.from.app].IsIsolated(w.from.domain) || l.apps[w.to.app].IsIsolated(w.to.domain)
		last := len(w.isolated) - 1
		switch shut := last >= 0 && w.isolated[last].to == nil; {
		case isolated && !shut:
			w.isolated = append(w.isolated, span{from: e})
		case !isolated && shut:
			w.isolated[last].to = e
		}
	}
}

type applications map[string]*choristerv1alpha1.ChoApplication

// supplies returns what a domain offers, or nil.
func (a applications) supplies(p place) (offered *choristerv1alpha1.SupplySpec, restricted bool) {
	if app := a[p.app]; app != nil {
		for _, d := range app.Spec.Domains {
			if d.Name == p.domain {
				return d.Supplies, d.Sensitivity == "restricted"
			}
		}
	}
	return nil, false
}

// writable returns those of the services in which consumers may write.
func (a applications) writable(p place, services []string) string {
	var names []string
	if offered, _ := a.supplies(p); offered != nil {
		for _, d := range offered.Databases {
			if d.Access == choristerv1alpha1.AccessWrite && slices.Contains(services, d.Name) {
				names = append(names, d.Name)
			}
		}
	}
	return strings.Join(names, ", ")
}

// offers returns everything that the domains offer, and to whom.
func (a applications) offers() map[offer]bool {
	offers := map[offer]bool{}
	for name, app := range a {
		for _, d := range app.Spec.Domains {
			if d.Supplies == nil {
				continue
			}
			to := place{name, d.Name}
			for _, service := range d.Supplies.Services {
				offers[offer{place{}, to, service, a.writable(to, []string{service})}] = true
			}
			for _, c := range d.Supplies.Consumers {
				from := place{c.Application, c.Domain}
				offers[offer{from, to, "", ""}] = true
				offers[offer{from, to, "", a.writable(to, d.Supplies.Services)}] = true
			}
		}
	}
	return offers
}

// links returns what the applications say about links from and to application: who asks, and what both sides declare.
func (a applications) links(application string) (asks []ask, ways []way) {
	owners := ownership.Owners{}
	for _, app := range a {
		for _, d := range app.Spec.Domains {
			claim := ownership.ForDomain(app, d.Name)
			owners[claim.Namespace] = claim.Owner
		}
	}
	want := func(from, to place, programs, services []string, port int) {
		if len(programs) == 0 {
			programs = []string{""}
		}
		for _, program := range programs {
			for _, service := range services {
				if one := (ask{from, to, program, service, port}); !slices.Contains(asks, one) {
					asks = append(asks, one)
				}
			}
		}
	}
	declared := func(w way) {
		// Nobody gets into a store of a restricted domain: the rest is for HTTP.
		if _, restricted := a.supplies(w.to); (!restricted || w.kind == "") && !slices.Contains(ways, w) {
			ways = append(ways, w)
		}
	}
	if app := a[application]; app != nil {
		for _, d := range app.Spec.Domains {
			for _, c := range d.Consumes {
				from, to := place{app.Name, d.Name}, place{app.Name, c.Domain}
				want(from, to, c.Computes, c.Services, c.Port)
			}
		}
		paths, _ := compiler.ResolvePaths(app, compiler.Undiscovered)
		for _, p := range paths {
			for _, service := range p.Services {
				to := place{app.Name, p.Supplier}
				w := way{ask: ask{place{app.Name, p.Consumer}, to, p.Compute, service, p.Port}, kind: p.Kind}
				w.writes = a.writable(to, []string{service}) // Also at a port that isn't the one of the database, to find its offer.
				declared(w)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(a)) {
		app := a[name]
		for _, link := range app.Spec.Links {
			if name != application && link.Target != application {
				continue
			}
			to := place{link.Target, link.TargetDomain}
			for _, consumer := range link.Consumers {
				from := place{name, consumer}
				want(from, to, link.Computes, []string{""}, link.Port)
				if compiler.LinkProblem(app, link, consumer, a[link.Target], owners, compiler.Undiscovered) != "" {
					continue
				}
				paths, _ := compiler.LinkPaths(app, link, a[link.Target], compiler.Undiscovered)
				for _, p := range paths {
					w := way{ask: ask{from, to, p.Compute, "", link.Port}, kind: p.Kind, offers: strings.Join(p.Services, ", ")}
					if p.Kind == compiler.KindDatabase {
						w.writes = a.writable(to, p.Services)
					}
					declared(w)
				}
			}
		}
	}
	return asks, ways
}

// readSpec puts what an event says about an application into spec. If a line of it is missing in the log, or nobody
// can read what stands there, what is left of the changed parts has to do. lost says that this happened: something
// else may have changed too, so nothing may pass for right because it isn't here.
// A link with auth is left out: the versions of chorister that knew auth kept it closed. A later one says how it reads the link.
func readSpec(e *audit.Record, spec *choristerv1alpha1.ChoApplicationSpec) (lost bool) {
	var whole choristerv1alpha1.ChoApplicationSpec
	if json.Unmarshal([]byte(e.Details["spec"]), &whole) == nil {
		*spec = whole
		dropAskedForLogin([]byte(e.Details["spec"]), spec)
		return e.Details[audit.DetailLinesMissing] != "" // It can lack the middle and still be JSON.
	}
	for key, value := range e.Details {
		part, ok := strings.CutPrefix(key, "spec.")
		field, name, item := strings.Cut(strings.TrimSuffix(part, "]"), "[")
		if !ok || field != partDomains && field != partLinks {
			continue
		}
		if !item {
			_ = readPart(value, field, spec) // What it can't read is lost, as the rest is.
			continue
		}
		spec.Domains = slices.DeleteFunc(spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return field == partDomains && d.Name == name })
		spec.Links = slices.DeleteFunc(spec.Links, func(l choristerv1alpha1.LinkSpec) bool { return field == partLinks && l.Name == name })
		if value != "removed" {
			more := choristerv1alpha1.ChoApplicationSpec{}
			_ = readPart("["+value+"]", field, &more)
			spec.Domains, spec.Links = append(spec.Domains, more.Domains...), append(spec.Links, more.Links...)
		}
	}
	return true
}

func readPart(value, field string, spec *choristerv1alpha1.ChoApplicationSpec) error {
	if field == partLinks {
		spec.Links = nil
		if value == "removed" {
			return nil
		}
		err := json.Unmarshal([]byte(value), &spec.Links)
		dropAskedForLogin([]byte(`{"links":`+value+`}`), spec)
		return err
	}
	spec.Domains = nil
	return json.Unmarshal([]byte(value), &spec.Domains)
}

func dropAskedForLogin(data []byte, spec *choristerv1alpha1.ChoApplicationSpec) {
	asked, _ := opening.AskedForLogin(data)
	spec.Links = slices.DeleteFunc(spec.Links, func(l choristerv1alpha1.LinkSpec) bool { return asked[l.Name] })
}

// declarations returns the events in log.Earlier that say what an application, and those
// that it has links with, had declared when the period began.
func declarations(log *audit.Excerpt, application string) (needed []uint64) {
	before := log.EarlierRecords()
	related := playLinks(append(before, log.Records()...), application).related
	related[application] = true
	for _, name := range slices.Sorted(maps.Keys(related)) {
		var specs []uint64 // Those that it takes to know what it says and what of that is approved.
		var app *declaration
		// whole is where the last complete spec stands in specs, and approved where the last approval ends.
		whole, approved := 0, 0
		isolated, where := map[string]uint64{}, homes{}
		for i := range before {
			e := &before[i]
			if e.Seq == 0 || !where.about(e, name) {
				continue
			}
			if e.Unsure {
				continue // It says nothing for sure, see play. stillOpen keeps it if it is about the application itself.
			}
			var lost bool
			app, lost = app.play(e)
			switch e.Action {
			case actionApplicationCreated, actionApplicationChanged, actionApplicationReread:
				if !lost { // It has everything.
					if _, waits := app.inForce(); len(waits) == 0 {
						specs = specs[:approved] // This one says the same as those since then.
					}
					whole = len(specs)
				}
				specs = append(specs, e.Seq)
				if e.Action == actionApplicationCreated {
					approved = len(specs)
				}
			case actionInForce:
				specs, whole = append(specs[min(whole, len(specs)):], e.Seq), 0
				approved = len(specs)
			case actionInForceRefused, actionInForceAgain, actionOtherReplaced:
				specs = append(specs, e.Seq)
				approved = len(specs)
			case actionIsolated:
				isolated[e.Domain] = e.Seq
			case actionRestored:
				delete(isolated, e.Domain)
			case actionApplicationDeleted, actionApplicationGone:
				specs, whole, approved, isolated = nil, 0, 0, map[string]uint64{}
			}
		}
		needed = slices.AppendSeq(append(needed, specs...), maps.Values(isolated))
	}
	return needed
}

// linkHistory plays the log as far as it is about the application of the bundle, and returns the first
// event about that one.
func (s *summary) linkHistory() (l *links, first uint64) {
	if n := len(s.life.before); n > 0 {
		first = s.life.before[n-1].deleted.Seq + 1
	}
	return playLinks(s.linkEvents(), s.m.Application), first
}

// findUnread says which events nobody can read. Without that, an application whose spec isn't in the log would
// look like one that has nothing wrong.
func (s *summary) findUnread(f *findings) {
	if s.c.log == nil {
		return
	}
	if l, _ := s.linkHistory(); len(l.unread) > 0 {
		f.doubt("The audit log doesn't say what somebody declared", strings.Join(l.unread, ", ")+". What changed there can be wrong without being here. "+
			"Read those events in the log, and compare with the application", "part 2")
	}
}

// linkEvents are the events of all applications, up to the end of the one that the bundle is about.
func (s *summary) linkEvents() []audit.Record {
	events := append(s.c.log.EarlierRecords(), s.c.log.Records()...)
	if s.life.life != nil {
		events = slices.DeleteFunc(events, func(r audit.Record) bool { return r.Seq > s.life.deleted.Seq })
	}
	return events
}

// before says whether an event is from before the period.
func (s *summary) before(e *audit.Record) bool { return e.Timestamp.Before(s.c.log.From) }

// edited is when somebody did what an event is about. chorister writes the event a little later.
func edited(e *audit.Record) time.Time {
	if t, err := time.Parse(time.RFC3339, e.Details["editedAt"]); err == nil {
		return t
	}
	return e.Timestamp
}

// firstEdited is when somebody did it for the first time since the event before.
func firstEdited(e *audit.Record) time.Time {
	if t, err := time.Parse(time.RFC3339, e.Details["firstEditedAt"]); err == nil {
		return t
	}
	return edited(e)
}

// lateAfter is how much later than a change its event is written if something kept chorister from it.
const lateAfter = time.Minute

// closedAt says when a link closed that somebody took back. chorister closes it at once, also while the audit log
// takes nothing. Only if it didn't run itself was the link open until the event.
func closedAt(l *link) string {
	e := l.ended
	if e.Action != actionApplicationChanged {
		return at(e.Timestamp)
	}
	first, last := edited(e), edited(e)
	if n := len(l.closings); n > 0 {
		first, last = l.closings[0].Time, l.closings[0].Time
		for _, c := range l.closings {
			if c.Before(first) {
				first = c.Time
			} else if c.After(last) {
				last = c.Time
			}
		}
	}
	switch {
	case e.Timestamp.Sub(first) <= lateAfter:
		return at(e.Timestamp)
	case first.Equal(last):
		return fmt.Sprintf("%s or shortly after, and not after %s", at(first), at(e.Timestamp))
	}
	return fmt.Sprintf("between %s and %s or shortly after, and not after %s", at(first), at(last), at(e.Timestamp))
}

// takenBackBy says who took a link back that ended with a change of an application.
func takenBackBy(l *link) string {
	var who []string
	all := make([]string, 0, len(l.closings))
	for _, c := range l.closings {
		one := byAt(c.by, c.Time)
		if !slices.Contains(who, one) {
			who = append(who, one)
		}
		all = append(all, one+": "+text(c.what))
	}
	again := ""
	if l.again {
		again = fmt.Sprintf(", and declared again before event %d was written", l.ended.Seq)
	}
	switch len(who) {
	case 0:
		return by(l.ended) + again
	case 1:
		return who[0] + again
	}
	return "in one of these changes" + again + ": " + strings.Join(all, "; ")
}

// by says who did what an event is about, when, and which event that is.
func by(e *audit.Record) string { return byAt(e, edited(e)) }

func byAt(e *audit.Record, when time.Time) string {
	switch {
	case e.Action == actionApplicationGone:
		return fmt.Sprintf("by somebody past chorister, noticed at %s (event %s)", at(e.Timestamp), numberOf(e))
	case e.Details[actorUnknown] != "":
		return fmt.Sprintf("by somebody whom chorister didn't see at %s or shortly before (event %s)", at(e.Timestamp), numberOf(e))
	case e.Actor == edits.Controller:
		return fmt.Sprintf("by somebody who used chorister's own account at %s (event %s)", at(when), numberOf(e))
	}
	return fmt.Sprintf("by %s at %s (event %s)", text(e.Actor), at(when), numberOf(e))
}

const notProven = "not proven"

// numberOf names an event, and says so if nothing shows that chorister wrote it.
func numberOf(e *audit.Record) string {
	if e.Unsure || e.Unproven {
		return fmt.Sprintf("%d, %s", e.Seq, notProven)
	}
	return fmt.Sprint(e.Seq)
}

func (s *summary) sinceWhen(e since) string {
	switch {
	case s.before(e.Record):
		return "before the period"
	case e.first:
		return fmt.Sprintf("not known: event %d is the first that says what was declared", e.Seq)
	}
	return by(e.Record)
}

func (s *summary) declaredBy(l *link) string {
	if l.asked.Record == nil || l.offered.Record == nil {
		return s.sinceWhen(l.began)
	}
	if l.asked.Seq == l.offered.Seq {
		return s.sinceWhen(l.asked)
	}
	return "asked for " + s.sinceWhen(l.asked) + ", offered " + s.sinceWhen(l.offered)
}

// approvedBy says who approved a link, of each side that the log has it of.
func (s *summary) approvedBy(l *link) string {
	if len(l.approved) == 0 && !s.before(l.began.Record) && !l.began.first {
		return approvalNotNeeded(l.began.Record)
	} else if len(l.approved) == 0 {
		return s.sinceWhen(l.began)
	}
	all := make([]string, 0, len(l.approved))
	for _, e := range l.approved {
		who, remarks := s.approversOf(e)
		if remarks != "" {
			remarks = fmt.Sprintf("See note %d below the table", s.note(remarks))
		}
		said := fmt.Sprintf("by %s with request %s of application %s at %s (event %d)", who, text(e.Details["request"]), text(e.Application), at(e.Timestamp), e.Seq)
		if e.Action == actionInForceAgain {
			said = fmt.Sprintf("by %s with request %s of application %s, which counts again since %s (event %d)", who, text(e.Details["request"]), text(e.Application), at(e.Timestamp), e.Seq)
		}
		if remarks != "" {
			said += ". " + remarks
		}
		all = append(all, said)
	}
	return strings.Join(all, ", and ")
}

func takenBack(l *link) string {
	switch {
	case l.ended == nil:
		return "no"
	case isEnd(l.ended.Action):
		return by(l.ended) + ", with the application " + text(l.ended.Application)
	case l.ended.Action == actionInForceRefused:
		return fmt.Sprintf("no, but chorister closed it at %s (event %d): nothing trustworthy said any more what was approved in application %s", at(l.ended.Timestamp), l.ended.Seq, text(l.ended.Application))
	case l.ended.Action == actionOtherReplaced:
		return fmt.Sprintf("no, but chorister closed it at %s (event %d). %s", at(l.ended.Timestamp), l.ended.Seq, text(whoseName(l.ended)))
	case l.ended.Action == actionInForce:
		return fmt.Sprintf("no, but request %s changed it to another line here at %s (event %d)", text(l.ended.Details[ofRequest]), at(l.ended.Timestamp), l.ended.Seq)
	case l.replaced:
		return takenBackBy(l) + ", who changed it to another line here"
	}
	return takenBackBy(l)
}

// wasOpen says when a link was open, as far as the log shows it.
func (s *summary) wasOpen(l *link) string {
	from := at(l.began.Timestamp)
	if s.before(l.began.Record) || l.began.first {
		from = "before the period"
		if !s.before(l.began.Record) {
			from = "before " + at(l.began.Timestamp)
		}
	}
	said := "since " + from
	if l.ended != nil {
		said = "from " + from + " to " + closedAt(l)
	}
	shut := make([]string, 0, len(l.isolated))
	for _, span := range l.isolated {
		text := "since " + at(firstEdited(span.from)) // It closes at once. It opens only once the log has it.
		if s.before(span.from) {
			text = "since before the period"
		}
		if end := cmp.Or(span.to, l.ended); end != nil {
			text = strings.Replace(text, "since", "from", 1) + " to " + at(end.Timestamp)
		}
		if span.from.Unproven {
			text += fmt.Sprintf(" (event %s)", numberOf(span.from))
		}
		shut = append(shut, text)
	}
	if len(shut) > 0 {
		said += ", but closed " + strings.Join(shut, " and ") + ", because a domain was isolated"
	}
	if logins := s.logins(l); len(logins) > 0 {
		said += ". Login to the database " + strings.Join(logins, ", ")
	}
	for _, d := range s.differences {
		if d.first == nil || d.first.Timestamp.Before(l.began.Timestamp) {
			continue
		}
		is, perhaps := l.isIn(d)
		over := l.ended != nil && !d.first.Timestamp.Before(l.ended.Timestamp)
		what, some := "", ""
		switch {
		case d.verdict == access.Closed && !over:
			what, some = "chorister found it closed all the same", "closed"
		case d.verdict == access.NotDeclared && over:
			what, some = "chorister found something open there afterwards", "open"
		}
		switch {
		case what == "":
		case is:
			said += fmt.Sprintf(". **%s**, %s", what, d.span())
		case perhaps:
			said += fmt.Sprintf(". Event %d names only some of what chorister found %s there, so this may be among the rest", d.first.Seq, some)
		}
	}
	return said
}

// span says how long a difference was there, with its events.
func (d *difference) span() string {
	if d.end == nil && d.ended() {
		return fmt.Sprintf("from %s, and it was over when this was collected (event %d)", at(d.first.Timestamp), d.first.Seq)
	}
	if d.end == nil {
		return fmt.Sprintf("since %s (event %d)", at(d.first.Timestamp), d.first.Seq)
	}
	return fmt.Sprintf("from %s to %s (events %d and %d)", at(d.first.Timestamp), after(d.first.Timestamp, d.end.Timestamp), d.first.Seq, d.end.Seq)
}

// pathText is a path as access.Compare writes it: "from -> to, ports", and why if it is closed.
var pathText = regexp.MustCompile(`^(.+?) -> (.+?), (everything|(?:TCP|UDP|SCTP|ICMP)(?: [^:]*)?)(?:: .*)?$`)

// isIn says whether a difference is about a link: the same ends, program and port. Two domains can have
// several links. perhaps is true if it is about these ends, but has more paths than the event names.
func (l *link) isIn(d *difference) (is, perhaps bool) {
	// within says whether an end is in a domain, and can be one of these programs. An end without a
	// program is all pods there, or those that no policy tells apart.
	within := func(end string, p place, programs []string) (there, one bool) {
		name, _, _ := strings.Cut(end, " (")
		name, program, named := strings.Cut(name, "/")
		there = name == p.String()
		return there, there && (!named || len(programs) == 0 || slices.Contains(programs, program))
	}
	var from []string
	if l.program != "" {
		from = []string{l.program}
	}
	to, number := strings.Split(cmp.Or(l.service, l.offers), ", "), l.port
	if l.kind == compiler.KindDatabase {
		number = compiler.DatabasePodPort
		for i := range to {
			to[i] = l.to.domain + "-" + to[i]
		}
	}
	for path := range strings.SplitSeq(d.detail("paths"), "; ") {
		part := pathText.FindStringSubmatch(path)
		if part == nil {
			continue
		}
		fromThere, fromOne := within(part[1], l.from, from)
		toThere, toOne := within(part[2], l.to, to)
		is = is || fromOne && toOne && hasPort(part[3], number)
		perhaps = perhaps || fromThere && toThere
	}
	return is, !is && perhaps && morePaths.MatchString(d.detail("paths"))
}

// morePaths is what an event says at the end if it had no room for all paths.
var morePaths = regexp.MustCompile(`; and \d+ more$`)

// hasPort says whether the ports of a path, like "TCP 8000-9000, UDP all", have this one of TCP.
func hasPort(ports string, number int) bool {
	return slices.ContainsFunc(strings.Split(ports, ", "), func(one string) bool {
		numbers, ok := strings.CutPrefix(one, "TCP ")
		if !ok || numbers == "all" {
			return ok || one == "everything"
		}
		first, last, isRange := strings.Cut(numbers, "-")
		if !isRange {
			last = first
		}
		low, err := strconv.Atoi(first)
		high, err2 := strconv.Atoi(last)
		return err == nil && err2 == nil && low <= number && number <= high
	})
}

// logins says when a consumer could log in to the databases that a link leads to.
func (s *summary) logins(l *link) (said []string) {
	if l.kind != compiler.KindDatabase {
		return nil
	}
	for _, e := range s.c.log.Records() {
		domain, name, _ := strings.Cut(e.Details[ofDatabase], "/")
		if e.Seq < l.began.Seq || e.Application != l.to.app || domain != l.to.domain || l.service != "" && name != l.service ||
			e.Details["consumer"] != l.from.app+"/"+l.from.domain {
			continue
		}
		did := map[string]string{actionLoginMade: "made", actionLoginGone: "taken away", "DatabaseLoginChanged": "changed"}[e.Action]
		if did == "" {
			continue
		}
		if l.service == "" {
			did = text(name) + " " + did
		}
		when := at(e.Timestamp)
		if dropped := timeIn(e.Details["droppedAt"]); dropped != "" { // The event waits for the audit log.
			when = dropped
		}
		said = append(said, fmt.Sprintf("%s at %s (event %d)", did, when, e.Seq))
		if l.ended != nil && e.Seq > l.ended.Seq && e.Action == actionLoginGone {
			break
		}
	}
	return said
}

// inPeriod returns the links that somebody declared or took back in the period, and how many stayed as they were.
func (s *summary) inPeriod(l *links, first uint64) (changed []*link, stayed int) {
	for _, w := range l.all {
		switch {
		case w.ended != nil && (s.before(w.ended) || w.ended.Seq < first): // over, or of an earlier application
		case s.before(w.began.Record) && w.ended == nil:
			stayed++
		default:
			changed = append(changed, w)
		}
	}
	return changed, stayed
}

// sayChanges says at the top how many links changed.
func (s *summary) sayChanges() {
	if s.c.log == nil {
		return
	}
	changed, _ := s.inPeriod(s.linkHistory())
	said := "none"
	if len(changed) > 0 {
		said = sayTimes(changed) + ". The table of links in part 2 says by whom and when"
	}
	s.line("Links between domains that were opened or taken back in the period: %s.\n", said)
	if waits := len(s.waits()); waits > 0 {
		s.line("**%s for approval now**, and what is asked for is closed until then. Part 2 says what it is and who asked.\n", number(waits, "request waits", "requests wait"))
	}
	s.sayRemarks()
	s.sayPromotionApprovals()
}

// sayTimes counts links, and how each time ended that one was open: one that closed and was approved again has a line
// for each time.
func sayTimes(changed []*link) string {
	links := map[ask]bool{}
	var back, closed, lasting int
	for _, w := range changed {
		links[w.ask] = true
		switch {
		case w.ended == nil:
			lasting++
		case w.ended.Action == actionInForceRefused || w.ended.Action == actionOtherReplaced:
			closed++
		default:
			back++
		}
	}
	said := number(len(links), "link", "links")
	if len(changed) > len(links) {
		said += fmt.Sprintf(", opened %d times in all", len(changed))
	}
	var ends []string
	for _, one := range []struct {
		n    int
		what string
	}{{back, "ended because somebody took it back or changed it"}, {closed, "ended because chorister closed it: what was approved counted no more"}, {lasting, "not taken back"}} {
		if one.n > 0 {
			ends = append(ends, fmt.Sprintf("%d %s", one.n, one.what))
		}
	}
	return said + " (" + strings.Join(ends, "; ") + ")"
}

// note keeps something that lines of a table have in common, and returns the number that they name it by.
func (s *summary) note(about string) int {
	if at := slices.Index(s.notes, about); at >= 0 {
		return at + 1
	}
	s.notes = append(s.notes, about)
	return len(s.notes)
}

// linkApproval is said wherever the bundle says how production changes.
const linkApproval = "A link opens only after somebody else approved it too, see part 2. "

// sayApproval says what the approval of a link is worth, and what it isn't.
func (s *summary) sayApproval() {
	s.line("**A link opens only after somebody else approved it**, who has a role for that and changed nothing in the application since the last approval. " +
		"Whoever has the right to change an application can declare one alone, and until the approval it is closed. Taking one back needs nobody, and chorister follows within seconds. " +
		"Both sides of a link between two domains of this application are in the same object, so one request is about both. " +
		"A link between two applications needs an approval in both, which can be of the same person.\n\n" +
		"Fewer approvals than before, another role that can approve and a less sensitive domain wait for approval in the same way.\n\n" +
		"What chorister can't tell: whether two accounts belong to one person, and who wrote what a service account declared, for example from Git. " +
		"The right to change an application comes from an administrator of the cluster, not from chorister, and this bundle doesn't show who has it. " +
		"A way to the world outside the cluster also needs a ChoNetwork in production, and that takes a promotion.\n")
}

func (s *summary) sayWaits() {
	if waits := s.waits(); len(waits) > 0 {
		s.line("Waits for approval now, so it is closed:\n")
		s.list(waits)
	}
}

// linksSection says which links were declared or taken back in the period.
func (s *summary) linksSection() {
	s.line("### Links opened or taken back in the period\n")
	if s.c.log == nil {
		s.sayApproval()
		s.line("Not known, because the audit log is missing.\n")
		s.sayWaits()
		return
	}
	s.sayApproval()
	l, first := s.linkHistory()
	changed, stayed := s.inPeriod(l, first)
	s.line("From `%s` alone, so links that are gone today are here too. A link is there while both sides declare it and that is approved: one domain asks for something, and the other one offers it.\n", auditLogFile)
	rows := [][]string{}
	for _, w := range changed {
		rows = append(rows, []string{text(w.who()), text(w.what()), s.declaredBy(w), s.approvedBy(w), takenBack(w), s.wasOpen(w)})
	}
	if len(rows) > 0 {
		s.table([]string{"From", "To", "Declared", "Approved", "Taken back", "Open at most"}, rows)
		if len(s.notes) > 0 {
			s.line("Notes to the table. The generation of an application is the number of its version: Kubernetes counts up when somebody changes what it declares.\n")
			for i, note := range s.notes {
				s.line("%d. %s", i+1, note)
			}
			s.line("")
		}
	} else {
		s.line("No link was opened or taken back.\n")
	}
	if stayed > 0 {
		s.line("%s there before the period and stayed.\n", number(stayed, "link was", "links were"))
	}
	var alone, waited []string
	for _, r := range l.requests {
		if r.opened || s.before(r.began.Record) && r.ended == nil || r.ended != nil && (s.before(r.ended) || r.ended.Seq < first) {
			continue
		}
		said := fmt.Sprintf("%s to %s, port %d: asked for %s", text(r.who()), text(strings.TrimSuffix(r.to.String()+"/"+r.service, "/")), r.port, s.sinceWhen(r.began))
		if r.ended != nil {
			said += ", taken back " + by(r.ended)
		}
		if r.both && r.ended == nil {
			continue // It waits, see below.
		} else if r.both {
			waited = append(waited, said)
		} else {
			alone = append(alone, said)
		}
	}
	if len(alone) > 0 {
		s.line("Asked for by one side only, so it never opened:\n")
		s.list(alone)
	}
	if len(waited) > 0 {
		s.line("Declared by both sides, but not approved at both before somebody took it back, so it never opened:\n")
		s.list(waited)
	}
	s.sayWaits()
	s.sayRefused(first)
	s.sayReplaced(first)
	s.outside(first)

	s.line("What the log can't tell:\n")
	unclear := []string{
		"The moment when a link opened or closed. chorister opens one only after the event is written, " +
			"and only when what it leads to is there, so \"Open at most\" is the longest it can have been. It closes one before it writes the event, usually seconds after somebody took it back. If the audit log took nothing then, or chorister didn't run, the event comes later, and the line has both times. " +
			"It compares every minute. If twice in a row a link isn't as declared, there is an event, and the line names it.",
		"What was declared for a moment only. If somebody changes an application twice before chorister looks, or while the log takes nothing, the log has what it said in the end, what one of the changes took back, and names of the others in events of their own. " +
			"chorister opened nothing for what was in between, and what was taken back stays closed until somebody approves it again.",
	}
	if from := s.logFrom(); from.After(s.c.log.From) {
		unclear = append(unclear, "Anything before "+at(from)+", when the log begins.")
	}
	if slices.ContainsFunc(changed, func(w *link) bool {
		return slices.ContainsFunc([]*audit.Record{w.began.Record, w.asked.Record, w.offered.Record, w.ended}, func(e *audit.Record) bool {
			return e != nil && !s.before(e) && e.Details[actorUnknown] != ""
		})
	}) {
		unclear = append(unclear, "Who it was where it says \"somebody whom chorister didn't see\": the webhooks were off, and only the audit log of the Kubernetes API server can tell.")
	}
	s.list(append(unclear, safe(l.unclear)...))
}
