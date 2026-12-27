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
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/redact"
)

// Of an application that was deleted, only the audit log is left. A bundle about it says
// so in its manifest, and is worth no more than the event in its log that shows the deletion.
// That is the last thing chorister did about it, or what it wrote when it found it gone.

const (
	actionApplicationCreated = "ApplicationCreated"
	actionApplicationDeleted = audit.ActionApplicationDeleted
	// actionApplicationGone is about one that somebody took away without chorister.
	actionApplicationGone = audit.ActionApplicationGone

	// goneReason is why everything but the audit log is missing.
	goneReason = "the application was deleted, and only the cluster could show this while it was there"
)

// Deletion says how the application of a bundle ended.
type Deletion struct {
	// Event is the number of the event that shows it.
	Event uint64    `json:"event"`
	At    time.Time `json:"at"`
	By    string    `json:"by"`
	// Asked is when somebody asked for it, if chorister took more than a minute: first a production database gets its
	// last backup, for instance.
	Asked time.Time `json:"asked,omitzero"`
	// Gone is there if somebody took it away past chorister. It says when, as far as that is
	// known, and At is when chorister noticed.
	Gone string `json:"gone,omitempty"`
}

func (d *Deletion) String() string {
	if d.Gone != "" {
		return fmt.Sprintf("past chorister %s, nobody knows by whom (event %d)", d.Gone, d.Event)
	}
	asked := ""
	if !d.Asked.IsZero() {
		asked = ", asked for at " + at(d.Asked)
	}
	return fmt.Sprintf("at %s by %s (event %d%s)", at(d.At), d.By, d.Event, asked)
}

// goneFiles is what the manifest of a deleted application has to say is missing: this and nothing else.
func goneFiles() (gone []Missing) {
	for _, s := range sources {
		if s.name != auditLogFile {
			gone = append(gone, Missing{s.name, goneReason})
		}
	}
	return gone
}

// life is one application, from the event that it was made to the one that it was deleted.
// The next one can have the same name.
type life struct {
	first, created, deleted, last *audit.Record // nil if the events don't have it, but first always is there
}

func (l *life) deletion() *Deletion {
	d := &Deletion{Event: l.deleted.Seq, At: l.deleted.Timestamp, By: l.deleted.Actor}
	if l.deleted.Action == actionApplicationGone {
		d.Gone = cmp.Or(whenGone(func(key string) string { return l.deleted.Details[key] }), "before "+at(d.At))
	} else if asked, err := time.Parse(time.RFC3339, l.deleted.Details["deletedAt"]); err == nil && d.At.Sub(asked) > time.Minute {
		d.Asked = asked
	}
	return d
}

// isEnd says whether an application was gone when such an event was written about it.
func isEnd(action string) bool {
	return action == actionApplicationDeleted || action == actionApplicationGone
}

// homes says in which namespace the application with each name is, by the events so far. Only one can have
// a name at a time, and the next one can be somewhere else.
type homes map[string]*home

type home struct {
	namespace string
	over      bool // that one was deleted
	unproven  bool // only events say so that somebody can have written who took a line out, see audit.Record.Unproven
	// several is set if such events say another namespace than those that chorister wrote for sure, or than each other. Nobody
	// knows then which of them is about which application, so all count, and none ends anything.
	several bool
}

// about says whether an event is about the application itself. It has to see all events, the oldest first.
// While one has the name, a second one in another namespace can only have come past the webhook. It gets none
// of the namespaces, and whoever may make and delete that must not end the first one.
func (h homes) about(e *audit.Record, application string) bool {
	if e.Resource != "ChoApplication/"+application {
		return false
	}
	now := h[application]
	if e.Seq == 0 { // Anybody can write one, so it says nothing about where the application is.
		return now == nil || now.namespace == e.Namespace
	}
	if e.Unsure { // Anybody can have added it.
		return now == nil || now.several || now.namespace == e.Namespace
	}
	if now == nil || now.over && (e.Action == actionApplicationCreated || e.Namespace != now.namespace) {
		now = &home{namespace: e.Namespace, unproven: e.Unproven}
		h[application] = now
	}
	if now.unproven {
		now.unproven, now.several = e.Unproven, now.several || e.Namespace != now.namespace
	}
	if now.several {
		return !isEnd(e.Action)
	}
	if e.Namespace != now.namespace {
		return false
	}
	now.over = now.over || isEnd(e.Action) && !e.Unproven
	return true
}

// findPlaces names what the log has of the application from another namespace, if only events from before a gap say so.
func (s *summary) findPlaces(f *findings) {
	if s.c.log == nil {
		return
	}
	where, places, ends := homes{}, []string{}, []string{}
	for _, e := range s.linkEvents() {
		counts := where.about(&e, s.m.Application)
		if e.Seq == 0 || e.Unsure || e.Resource != "ChoApplication/"+s.m.Application {
			continue
		}
		if place := fmt.Sprintf("%q", e.Namespace); !slices.Contains(places, place) {
			places = append(places, place)
		}
		if isEnd(e.Action) && !counts {
			ends = append(ends, fmt.Sprintf("event %d (%s, by %s)", e.Seq, words(e.Action), e.Actor))
		}
	}
	if now := where[s.m.Application]; now == nil || !now.several {
		return
	}
	said := fmt.Sprintf("the log has events about application %s in the namespaces %s. Lines after some of them are missing in the log or were changed, so nothing shows which ones chorister wrote, "+
		"and this summary goes by all of them", s.m.Application, some(places, 5))
	if len(ends) > 0 {
		said += ". It leaves out that the application was deleted, says " + some(ends, 5)
	}
	f.doubt("In which namespace the application was", said, "part 7")
}

// lives returns all applications that had the name, the oldest first.
func lives(events []audit.Record, application string) (all []*life) {
	where := homes{}
	var end *audit.Record // the last event, if it says so
	for i := range events {
		e := &events[i]
		counts := where.about(e, application)
		if e.Seq == 0 || e.Unsure { // Anybody can have written one without a number.
			continue
		}
		if e.Resource == "ChoApplication/"+application {
			end = nil
			if isEnd(e.Action) && !e.Unproven {
				end = e
			}
		}
		if !counts {
			continue
		}
		if len(all) == 0 || e.Action == actionApplicationCreated || all[len(all)-1].first.Namespace != e.Namespace {
			all = append(all, &life{first: e})
		}
		now := all[len(all)-1]
		now.last, now.deleted = e, nil // What still has events isn't gone.
		switch e.Action {
		case actionApplicationCreated:
			now.created = e
		case actionApplicationDeleted, actionApplicationGone:
			now.deleted = e
		}
	}
	// Events from before a gap have it in several namespaces, and then none ends anything. But chorister wrote for sure that one was
	// deleted, and nothing about one since then.
	if now := where[application]; end != nil && now != nil && now.several && len(all) > 0 {
		all[len(all)-1].last, all[len(all)-1].deleted = end, end
	}
	return all
}

// allLives returns those that the log has, also from before the period.
func allLives(log *audit.Excerpt, application string) []*life {
	return lives(append(log.EarlierRecords(), log.Records()...), application)
}

// findDeletion returns the place in all of the application that an event says was deleted, or
// of the last one with the name if event is 0. Only an event that chorister wrote for sure and that the check of the log covers
// shows a deletion: neither one from before the period or before a gap, nor one that came in while it was read. A line that somebody
// added takes nothing from that, and no line missing before it does. Otherwise whoever gets to Loki could stop the evidence for good.
func findDeletion(log *audit.Excerpt, application string, event uint64) (all []*life, found int, err error) {
	all = allLives(log, application)
	found = len(all) - 1
	if event > 0 {
		found = slices.IndexFunc(all, func(l *life) bool { return l.deleted != nil && l.deleted.Seq == event })
	}
	broken := isBroken(log, application)
	switch {
	case event > 0 && found < 0:
		return nil, 0, fmt.Errorf("event %d of the audit log doesn't say that an application %s was deleted%s", event, application, broken)
	case found < 0:
		return nil, 0, fmt.Errorf("there is no application %s now, and the audit log, which goes back to %s, has no deletion of one%s", application, at(goesBackTo(log)), broken)
	case all[found].deleted == nil:
		last := all[found].last
		return nil, 0, fmt.Errorf("there is no application %s now, but the audit log has no deletion of it either. The last event about it is event %s at %s, %s. "+
			"Somebody may have taken it away past chorister. If chorister runs, it notices that within a minute and writes %s. Collect again then%s", application, numberOf(last), at(last.Timestamp), last.Action, actionApplicationGone, broken)
	}
	l := all[found]
	if !slices.ContainsFunc(log.Records(), func(r audit.Record) bool { return r.Seq == l.deleted.Seq }) {
		oldest := l.deleted.Timestamp
		if l.created != nil {
			oldest = l.created.Timestamp
		}
		return nil, 0, fmt.Errorf("the application %s was deleted %s. That is before the period, so this log doesn't show it safely. "+
			"Use --since %dd, or more%s", application, l.deletion(), daysSince(log, oldest), broken)
	}
	if log.Head == nil || l.deleted.Unproven {
		return nil, 0, fmt.Errorf("event %d says that an application %s was deleted, but nothing shows that chorister wrote it: "+
			"nothing leads to it from the end of the log that the cluster knows%s", l.deleted.Seq, application, broken)
	}
	if l.deleted.Seq > log.Head.Seq {
		return nil, 0, fmt.Errorf("the application %s was deleted while the audit log was being read, and event %d is not checked yet. Collect again", application, l.deleted.Seq)
	}
	return all, found, nil
}

// isBroken says what is wrong with the log, what names the application first, or nothing.
func isBroken(log *audit.Excerpt, application string) string {
	var about, others []string
	for _, p := range log.Verify().Problems {
		switch {
		case p.Kind == audit.KindExpired:
		case strings.Contains(p.Detail, fmt.Sprintf("%q", "ChoApplication/"+application)):
			about = append(about, p.Detail)
		default:
			others = append(others, p.Detail)
		}
	}
	const most = 3
	all := append(about, others...)
	if len(all) == 0 {
		return ""
	}
	said := ". The audit log is not intact either: " + strings.Join(all[:min(len(all), most)], ". ")
	if more := len(all) - most; more > 0 {
		said += fmt.Sprintf(". And %d more, see chorister admin audit verify", more)
	}
	return said
}

// daysSince is how many days a period needs to begin before a time.
func daysSince(log *audit.Excerpt, t time.Time) int { return int(log.Read.Sub(t).Hours()/24) + 1 }

// goesBackTo returns the time since when the log is there.
func goesBackTo(log *audit.Excerpt) time.Time {
	oldest := log.From
	for i, r := range append(log.EarlierRecords(), log.Records()...) {
		if r.Seq > 0 && r.Seq <= log.Head.StdoutOnly+1 && !r.Unsure {
			return log.Head.Began
		}
		if i == 0 || r.Timestamp.Before(oldest) {
			oldest = r.Timestamp
		}
	}
	return oldest
}

// CollectDeleted makes the bundle of an application that was deleted, from the audit log alone.
// event is the number of the event that says so, or 0 for the last one with the name.
func CollectDeleted(ctx context.Context, c client.Client, r Request, application string, event uint64) (*Bundle, error) {
	b, err := newBundle(ctx, c, r, application)
	if err != nil {
		return nil, err
	}
	log, err := r.AuditLog(ctx)
	if err != nil {
		return nil, fmt.Errorf("only the audit log could say something about %s: %s", application, redact.Text(err.Error()))
	}
	all, found, err := findDeletion(log, application, event)
	if err != nil {
		return nil, err
	}
	b.Manifest.Deleted, b.Manifest.Missing = all[found].deletion(), goneFiles()
	return b, b.addLog(log, nil)
}

// lifetime is where the application of a summary stands among those that had its name.
type lifetime struct {
	*life // nil if it wasn't deleted
	// next is the one that got the name after it.
	next *life
	// before were deleted before it was made.
	before []*life
	// perhaps were too, but only events from before a gap say so. Whoever could take a line out can have written that. So what was
	// before counts for this one.
	perhaps []*life
	// began is when there was first something that could be wrong for this application. It is zero if
	// nobody can say that. One that was deleted and made again keeps what was before that.
	began time.Time
}

func (s *summary) lifetime() (t lifetime) {
	if s.c.log == nil {
		return t
	}
	all := allLives(s.c.log, s.m.Application)
	if gone := s.m.Deleted; gone != nil {
		i := slices.IndexFunc(all, func(l *life) bool { return l.deleted != nil && l.deleted.Seq == gone.Event })
		if i < 0 {
			return t // Verify says so.
		}
		if t.life = all[i]; t.created != nil && !t.created.Unproven {
			t.began = t.created.Timestamp // The others have bundles of their own.
		}
		if i+1 < len(all) {
			t.next = all[i+1]
		}
		all = all[:i]
	} else if t.began = s.madeAt(); len(all) > 0 && all[0].first.Timestamp.Before(t.began) {
		made := t.began
		t.began = time.Time{}
		// What was over before that is listed apart, so only what chorister wrote for sure says so.
		if first := all[0].created; first != nil && !first.Unproven && first.Timestamp.Before(made) {
			t.began = first.Timestamp
		}
	}
	if n := len(all); s.m.Deleted == nil && n > 0 && s.c.declared != nil && s.c.declared.Application.DeletionTimestamp != nil {
		all = all[:n-1] // It is on its way out, and the last event is about itself.
	}
	t.before = slices.DeleteFunc(slices.Clone(all), func(l *life) bool { return l.deleted == nil })
	if s.m.Deleted != nil {
		for i, l := range slices.Backward(t.before) {
			if !l.deleted.Unproven {
				t.before, t.perhaps = t.before[:i+1], t.before[i+1:]
				return t
			}
		}
		t.before, t.perhaps = nil, t.before
	}
	return t
}

// inLife leaves out what isn't about an application that was deleted: the others with its
// name, and what began in the cluster when it was gone.
func (s *summary) inLife(events []audit.Record) []audit.Record {
	if s.life.life == nil {
		return events
	}
	first, last := uint64(0), ^uint64(0)
	if n := len(s.life.before); n > 0 {
		first = s.life.before[n-1].deleted.Seq + 1
	}
	if next := s.life.next; next != nil {
		last = next.first.Seq - 1
	}
	return slices.DeleteFunc(events, func(r audit.Record) bool {
		if r.Application == "" {
			return r.Seq > s.life.deleted.Seq && !beganBy(&r, s.life.deleted.Timestamp)
		}
		return r.Seq < first || r.Seq > last
	})
}

// beganBy says whether an event is about something that began, or may have begun, before a
// time. chorister can notice that its rules are off only after the application is gone.
func beganBy(e *audit.Record, t time.Time) bool {
	return slices.ContainsFunc([]string{"from", "notBefore"}, func(key string) bool {
		since, err := time.Parse(time.RFC3339, e.Details[key])
		return err == nil && since.Before(t)
	})
}

// sayDeleted writes the first lines about a deleted application. They must not read as if
// somebody had looked at more than the log.
func (s *summary) sayDeleted() {
	s.line("**The application was deleted %s. Only the audit log can still say something about it.**\n", text(s.m.Deleted.String()))
	if next := s.life.next; next != nil {
		what := "**There is a newer application with this name"
		if next.deleted != nil {
			what = "**There was a newer application with this name"
		}
		s.line("%s, made in namespace %s at %s by %s (event %d). This bundle says nothing about it.**\n", what, text(next.first.Namespace), at(next.first.Timestamp), text(next.first.Actor), next.first.Seq)
	}
	line := "The audit log has nothing that was wrong in the period"
	if n := len(s.f.holds) + len(s.f.ended); n > 0 {
		line = "**According to the audit log, " + number(n, "thing was", "things were") + " wrong in the period.** Part 1 has the list"
	}
	apart := ""
	if len(s.f.earlier) > 0 {
		apart = fmt.Sprintf(" What was wrong or not known in the cluster before the application was made is listed apart in part %d.", s.partBefore())
	}
	s.line("%s. Who could reach what, the results of the scans and the checks can't be shown any more, so this doesn't say that everything else was right.%s\n", line, apart)
}

// sayBefore names the other applications that were deleted and had the same name.
func (s *summary) sayBefore() {
	before := s.life.before
	if len(before) == 0 {
		return
	}
	said := make([]string, 0, len(before))
	for _, l := range slices.Backward(before) {
		said = append(said, "in namespace "+l.first.Namespace+" "+l.deletion().String())
	}
	what := "Another application with this name was deleted " + some(said, 3)
	if s.m.Deleted == nil {
		what += ". What was wrong with it in the period is in part 1 too, everything else is about the one that is there now"
	} else {
		what += ". This bundle is not about that one"
	}
	s.line("%s. `chorister admin evidence collect --deletion` with the number of the event makes a bundle about it.\n", text(what))
}

// findDeleted adds what the other parts say about an application that is there, as far as the
// log has it, and says what it doesn't have.
func (s *summary) findDeleted(f *findings) {
	f.doubtPath("What only the cluster could show", "the application is gone, so nobody looked at who could reach what, the network policies, the scans and the checks. "+
		"Requests and memberships are as the audit log has them", "parts 2, 5 and 6")
	if s.life.life == nil {
		return // Verify says that nothing shows the deletion.
	}
	switch created := s.life.created; {
	case created == nil:
		f.doubt("What happened before "+at(s.logFrom()), "the audit log of this bundle doesn't have the event that the application was made, so there was something before", "part 7")
	case created.Timestamp.Before(s.m.Period.From):
		f.doubt("What happened before "+at(s.m.Period.From), fmt.Sprintf("the application was made at %s, and the audit log of this bundle begins later. "+
			"One collected on the same day with --since %dd has all of it", at(created.Timestamp), daysSince(s.c.log, created.Timestamp)), "part 7")
	}
	events := s.history()
	for i, e := range events {
		if e.Action == "VulnerabilityFound" {
			f.add(finding{rank: vulnerable, title: "Critical vulnerabilities", from: e.Timestamp, until: e.Timestamp, events: []uint64{e.Seq},
				about: []string{"domain " + e.Domain}, detail: fmt.Sprintf("domain %s, a scan found %s. Nothing here says until when", e.Domain, e.Details["critical"])})
		}
		if e.Action == "PromotionFailed" {
			found := finding{rank: changeFailed, title: "A change to production failed", from: e.Timestamp, events: []uint64{e.Seq}, look: []string{"part 3"},
				detail: fmt.Sprintf("request %s for domain %s", nameIn(&e), e.Domain), about: []string{"request " + nameIn(&e)}}
			for _, later := range events[i:] {
				if later.Action == completed && later.Domain == e.Domain {
					found.until = later.Timestamp
					break
				}
			}
			f.add(found)
		}
	}
	if maybe := s.life.perhaps; len(maybe) > 0 {
		said := make([]string, 0, len(maybe))
		for _, l := range slices.Backward(maybe) {
			said = append(said, fmt.Sprintf("event %d in namespace %s by %s", l.deleted.Seq, l.deleted.Namespace, l.deleted.Actor))
		}
		f.doubt("Whether an application with this name was deleted before, and this one made after it", some(said, 3)+". Lines after that are missing in the log or were changed, so nothing shows that chorister wrote it. "+
			"This summary has all of it as one application, also what was before", "part 7")
	}
	for _, r := range s.requests() {
		if r.began != nil && r.approved && r.approval.Unproven {
			f.doubt("Whether production was changed without an approval", fmt.Sprintf("request %s for domain %s. Event %d says that it was carried out, and event %d that %s approved it. "+
				"But lines after that one are missing in the log or were changed, so nothing shows that chorister wrote it", nameIn(r.began), r.began.Domain, r.began.Seq, r.approval.Seq, r.approval.Actor), "part 3", "part 7")
		} else if r.asked != nil && r.began != nil && !r.approved && r.began.Unsure {
			f.doubt("Whether production was changed without an approval", fmt.Sprintf("request %s for domain %s. Event %d says that it was carried out, and nothing shows whether chorister wrote that",
				nameIn(r.began), r.began.Domain, r.began.Seq), "part 3", "part 7")
		} else if lost := s.lostBefore(r); lost != "" {
			f.doubt("Whether production was changed without an approval", fmt.Sprintf("request %s for domain %s. Event %d says that it was carried out, and no event says that somebody approved it. But %s, and can have said it",
				nameIn(r.began), r.began.Domain, r.began.Seq, lost), "part 3", "part 7")
		} else if r.asked != nil && r.began != nil && !r.approved && r.approvedAsOne() {
			f.doubt("Whether production was changed without an approval", fmt.Sprintf("request %s for domain %s. Event %d says that it was carried out. Somebody approved it before event %d, which says that it was asked for again, "+
				"but lines after that are missing in the log or were changed, so nothing shows that chorister wrote it", nameIn(r.began), r.began.Domain, r.began.Seq, r.asked.Seq), "part 3", "part 7")
		} else if r.asked != nil && r.began != nil && !r.approved {
			f.add(finding{rank: notApproved, title: "Production was changed, and the audit log has no approval", from: r.began.Timestamp, until: r.began.Timestamp,
				detail: fmt.Sprintf("request %s for domain %s", nameIn(r.began), r.began.Domain), look: []string{"part 3"}, events: []uint64{r.began.Seq}})
		}
	}
	for _, a := range s.accessGiven() {
		if a.end != nil && a.end.Unproven && a.end.Details[factState] != membershipActive {
			f.doubt("When access ended", fmt.Sprintf("%s as %s in domain %s. Event %d says when, but a line after it is missing in the log or was changed, so nothing shows that chorister wrote it",
				a.Details["identity"], a.Details["role"], a.Details["domain"], a.end.Seq), "part 4", "part 7")
		} else if a.end == nil {
			f.doubt("When access ended", fmt.Sprintf("%s as %s in domain %s, and no event says that it ended", a.Details["identity"], a.Details["role"], a.Details["domain"]), "part 4")
		}
	}
}

// endWithApplication ends what the log doesn't say was over when the application was deleted.
func (s *summary) endWithApplication(f *findings) {
	gone := s.m.Deleted
	if gone.Gone != "" {
		// chorister took nothing away, so what was wrong may still be there.
		f.ended = slices.DeleteFunc(f.ended, func(found finding) bool {
			open := len(found.events) > 1 && slices.Contains(found.events, gone.Event)
			if open {
				found.until = time.Time{}
				f.holds = append(f.holds, found)
			}
			return open
		})
		return
	}
	f.holds = slices.DeleteFunc(f.holds, func(found finding) bool {
		if found.rank == logBroken || found.from.After(gone.At) {
			return false
		}
		found.until = gone.At
		found.detail += ". It was still so when the application was deleted"
		f.ended = append(f.ended, found)
		return true
	})
}

func nameIn(e *audit.Record) string {
	_, name, _ := strings.Cut(e.Resource, "/")
	return name
}

// loggedRequest is a request to change production, as the log has it.
type loggedRequest struct {
	events []audit.Record
	// asked is nil if that was before the period. began is when it was carried out.
	asked, began *audit.Record
	approved     bool // before it was carried out
	// approval is the one that says so, one that chorister wrote for sure if there is such.
	approval *audit.Record
	gone     bool // says an event
	// older is the request of the same name before it, if only events from before a gap say that this is another one. Whoever
	// took a line out can have written that somebody asked again, for another sandbox.
	older *loggedRequest
}

// asOne returns what the log says if it is one request with those before it, once by each event that says that somebody asked for it.
func (r *loggedRequest) asOne() (all []*loggedRequest) {
	if r.older == nil {
		return nil
	}
	var events []audit.Record
	for o := r; o != nil; o = o.older {
		if o.asked != nil {
			all = append(all, &loggedRequest{asked: o.asked})
		}
		events = append(events, o.events...)
	}
	slices.SortStableFunc(events, func(a, b audit.Record) int { return cmp.Compare(a.Seq, b.Seq) })
	for _, one := range all {
		one.events = events
	}
	return all
}

// approvedAsOne says whether somebody approved it if it is one with those before it.
func (r *loggedRequest) approvedAsOne() bool {
	return r.older != nil && (r.older.approved || r.older.approvedAsOne())
}

// lostBefore says which lines are missing between a request and that it was carried out, if no approval is there, or nothing.
func (s *summary) lostBefore(r *loggedRequest) string {
	if r.asked == nil || r.began == nil || r.approved {
		return ""
	}
	return s.lacks(r.asked.Seq, r.began.Seq)
}

// requests returns those that the log has events about, the oldest first.
func (s *summary) requests() []*loggedRequest {
	if s.asked == nil {
		s.asked = s.findRequests()
	}
	return s.asked
}

func (s *summary) findRequests() []*loggedRequest {
	all, open := []*loggedRequest{}, map[string]*loggedRequest{}
	for _, e := range s.history() {
		if !strings.HasPrefix(e.Resource, "ChoPromotionRequest/") {
			continue
		}
		key := e.Namespace + "/" + e.Resource
		r := open[key]
		// Nobody asks twice for the same one. So if the log has that, the event that it was deleted in between is missing, or somebody wrote it.
		again := r != nil && r.asked != nil && !r.asked.Unsure
		if r == nil || (r.gone || again) && e.Action == requested && !e.Unsure {
			next := &loggedRequest{}
			if e.Unproven {
				next.older = r
			}
			r = next
			open[key], all = r, append(all, r)
		}
		r.events = append(r.events, e)
		if e.Unsure { // Anybody can have added it, so it takes nothing from what the others say.
			switch {
			case e.Action == requested && r.asked == nil:
				r.asked = &e
			case (e.Action == "PromotionExecuting" || e.Action == completed) && r.began == nil:
				r.began = &e
			}
			continue
		}
		switch e.Action {
		case requested:
			r.asked = &e
		case approved:
			if r.began == nil || r.began.Unsure {
				if r.approved = true; r.approval == nil || r.approval.Unproven {
					r.approval = &e
				}
			}
		case "PromotionExecuting", completed:
			if r.began == nil || r.began.Unsure {
				r.began = &e
			}
		case deleted: // Another one can get its name.
			if r.gone = true; !e.Unproven {
				delete(open, key)
			}
		}
	}
	return all
}

func (s *summary) loggedPromotions() {
	s.line("## 3. Who approved changes to production\n")
	s.line("From `%s` alone: the requests are gone with the application, so nothing could be compared with them.\n", auditLogFile)
	s.line("What runs in production changes only by a promotion: somebody asks to copy a sandbox there, and others approve. " + linkApproval +
		"" + ownApproval + " These are all requests that the audit log of the period has events about. Images are named with the beginning of their checksum.\n")
	requests := s.requests()
	rows := make([][]string, 0, len(requests))
	about, took := &aboutRequests{}, map[string][]string{}
	for _, r := range requests {
		content := map[string]string{}
		asked, by, state, what := "before the period", "", "waited", ""
		if r.asked != nil {
			asked, by = at(r.asked.Timestamp), fmt.Sprintf("%s (event %s)", text(r.asked.Actor), numberOf(r.asked))
		}
		decided := []string{}
		for i := range r.events {
			e := &r.events[i]
			decide := func(what string) {
				decided = append(decided, fmt.Sprintf("%s at %s (event %s)", what, at(e.Timestamp), numberOf(e)))
			}
			switch e.Action {
			case approved:
				decide(fmt.Sprintf("approved by %s (%s)", text(e.Actor), text(e.Details["role"])))
				if remark := e.Details["remarks"]; remark != "" {
					decided[len(decided)-1] += ". Remark: " + text(remark)
				}
			case ended:
				decide(fmt.Sprintf("the approval by %s ended", text(e.Details["named"])))
			case rejected:
				if e.Details["rejectedAt"] == "" {
					decide("rejected by chorister, " + text(words(e.Details["reason"])))
					break
				}
				verb := "rejected"
				if r.asked != nil && e.Actor == r.asked.Actor {
					verb = "withdrawn"
				}
				decide(verb + " by " + text(e.Actor))
			case "PromotionApprovalRefused", "PromotionRejectionRefused":
				decide(fmt.Sprintf("**not counted**: a decision in the name of %s", text(e.Details["named"])))
			case deleted:
				if e.Details["reason"] != "application deleted" {
					decide("the request was deleted by " + text(e.Actor))
				}
			}
			if phase := phaseEvents[e.Action]; phase != "" {
				if state = phase; phase == choristerv1alpha1.PromotionReplaced {
					state += ". " + text(e.Details["message"])
				}
			}
			if resources := e.Details["resources"]; resources != "" {
				what = strings.ReplaceAll(short(resources), ", ", "; ")
			}
			if e.Details["contentHash"] != "" {
				content = e.Details
			}
		}
		if r.asked != nil && r.began != nil && !r.approved {
			said := "**no approval before it was carried out**"
			if lost := s.lostBefore(r); lost != "" {
				said = "no approval before it was carried out, but " + lost
			}
			decided = append(decided, said)
		}
		e := &r.events[0]
		rows = append(rows, []string{asked, text(e.Domain), by, text(cmp.Or(noted(r), notNoted)), strings.Join(decided, "; "), text(state), text(what), text(nameIn(e))})
		about.add(nameIn(e))
		items := append(restores(content), s.restored(nameIn(e), e.Timestamp)...)
		items = append(items, besides(content, slices.ContainsFunc(r.events, func(e audit.Record) bool { return e.Action == approved }))...)
		if len(items) > 0 {
			took[nameIn(e)] = append(took[nameIn(e)], items...)
		}
	}
	if len(rows) == 0 {
		s.line("The audit log of the period has none.\n")
		return
	}
	s.table([]string{"Asked at", "Domain", "Asked by", editorsColumn, "Decided", "Last state", "What", "Request"}, rows)
	s.line(editorsLine)
	s.authorSection(about)
	if len(took) > 0 {
		s.line("What these requests restore in production, take out of it or leave there if they are carried out, and what they warned of.\n")
	}
	for name, items := range took {
		about.add(name, items...)
	}
	s.blocks(about)
}

// given is an event that gave access, and the next one about the same membership. That ends
// it, or changes it, and then it is in the list again.
type given struct {
	audit.Record
	end *audit.Record
}

func (s *summary) accessGiven() (all []given) {
	about := aboutMemberships(s.history())
	for _, key := range slices.Sorted(maps.Keys(about)) {
		said := about[key]
		for i := range said {
			if said[i].Details[factState] != membershipActive {
				continue
			}
			a := given{Record: said[i]}
			if next := slices.IndexFunc(said[i+1:], func(e audit.Record) bool { return !e.Unsure }); next >= 0 {
				a.end = &said[i+1+next]
			}
			all = append(all, a)
		}
	}
	slices.SortStableFunc(all, func(a, b given) int {
		return cmp.Or(cmp.Compare(a.Details["domain"], b.Details["domain"]), cmp.Compare(a.Details["identity"], b.Details["identity"]), a.Timestamp.Compare(b.Timestamp))
	})
	return all
}

func (s *summary) loggedMemberships() {
	s.line("## 4. Who had access\n")
	s.line("From `%s` alone: the memberships are gone with the application.\n", auditLogFile)
	s.line("Access that was given through chorister in the period or before, and when it ended. Where it was changed in between, each time has a line. " +
		"Administrators of the cluster can do everything and are not in this list.\n")
	all := s.accessGiven()
	rows, own := make([][]string, 0, len(all)), false
	shown := make([]uint64, 0, len(all))
	for _, a := range all {
		shown = append(shown, a.Seq)
		own = own || a.Details["account"] == edits.OwnAccount || a.end != nil && a.end.Details["account"] == edits.OwnAccount
		until, ending := "**no event says**", none
		if a.end != nil {
			until, ending = at(a.end.Timestamp), fmt.Sprintf("%s, %s (event %s)", text(words(strings.TrimPrefix(a.end.Action, "Membership"))), text(a.end.Actor), numberOf(a.end))
		}
		rows = append(rows, []string{text(a.Details["identity"]), text(a.Details["domain"]), text(a.Details["role"]), at(a.Timestamp),
			fmt.Sprintf("%s (event %s)", text(a.Actor), numberOf(&a.Record)), until, ending})
	}
	if len(rows) == 0 {
		s.line("The audit log of the period has none.\n")
		return
	}
	s.table([]string{"Who", "Domain", "Role", "From", "Given by", "To", "What ended it"}, rows)
	if own {
		s.line(ownAccountLine)
	}
	s.sayWebhooks(shown)
	s.comingsAndGoings()
}
