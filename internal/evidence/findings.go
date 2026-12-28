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
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/report"
)

// Part 1 of the summary is what an auditor reads first, perhaps the only part. Each cause
// is one line there, however many events and paths it has, and says where to look further.
// What happened many times is one line too, and part 8 has every single time.

// rank says how bad a finding is, the worst first.
type rank int

const (
	logBroken    rank = iota // Nothing else can be relied on then.
	notApproved              // Something says it is an approval and may be none.
	pathOpen                 // Data can get out.
	rulesOff                 // Everybody can go around chorister.
	hindered                 // chorister had not all of its rights, so nobody can rely on it.
	otherRights              // Somebody has rights that nobody gave.
	notPromoted              // Something runs that nobody approved.
	vulnerable               //
	checkFailed              //
	changeFailed             // Nobody has more access by that.
)

// finding is one line, not yet safe for Markdown.
type finding struct {
	rank          rank
	title, detail string
	// wide is higher the more can get in, for an open path.
	wide int
	// from is when it began, if that is known. until is only set if it ended.
	from, until time.Time
	look        []string
	events      []uint64
	// noStart and noEnd say that nobody knows when it began or ended.
	noStart, noEnd bool
	// again says how often it came again without an event of its own. So it can have been over between from and until.
	again again
	// about names what it is about, in a few words.
	about []string
	// advice is the same for everything of its kind. A gap has its own, see there.
	advice string
	gap    *gap
	// times are the single ones, if this stands for several with the same title.
	times []finding
	// path says from where to where, if it is an open path that nobody declared.
	path string
}

type findings struct {
	// holds are wrong now, ended were wrong in the period.
	holds, ended []finding
	unknown      []finding
	// earlier was over before the application was made, so it is about the cluster and counts for nothing.
	earlier []finding
	// allowed is within the rules, and somebody should look at it all the same.
	allowed []finding
	// stricter is declared and doesn't work. setup is what was only not ready yet.
	stricter, setup []string
}

func (f *findings) add(found finding) {
	if found.until.IsZero() {
		f.holds = append(f.holds, found)
	} else {
		f.ended = append(f.ended, found)
	}
}

func (f *findings) doubt(title, detail string, look ...string) {
	f.unknown = append(f.unknown, finding{title: title, detail: detail, look: look})
}

// doubtPath is for what leaves open whether only declared links are open. It comes before the rest.
func (f *findings) doubtPath(title, detail string, look ...string) {
	f.unknown = append(f.unknown, finding{rank: pathOpen, title: title, detail: detail, look: look})
}

// verdict is the first line of the summary.
func (f *findings) verdict() string {
	line := "**Nothing was found wrong"
	switch now, before := len(f.holds), len(f.ended); {
	case now > 0:
		line = "**" + number(now, "thing is wrong now", "things are wrong now")
		if before > 0 {
			line += fmt.Sprintf(", and %d more were for a while in the period", before)
		}
	case before > 0:
		line = "**Nothing was found wrong now, but " + number(before, "thing was", "things were") + " wrong for a while in the period"
	}
	line += ".**"
	if n := len(f.allowed); n > 0 {
		line += " " + number(n, "thing is allowed, but should be looked at.", "things are allowed, but should be looked at.")
	}
	if n := len(f.unknown); n > 0 {
		line += " " + number(n, "thing", "things") + " could not be checked."
	}
	if len(f.holds)+len(f.ended)+len(f.allowed)+len(f.unknown) > 0 {
		line += " Part 1 has the list."
	}
	return line
}

// markdown writes a finding: what, since when, and where to look.
func (f *finding) markdown() string {
	detail := f.detail
	if advice := f.whatToDo(); advice != "" {
		detail = strings.TrimPrefix(detail+". "+advice, ". ")
	}
	line := "**" + text(f.title) + "**"
	if detail != "" {
		line += ": " + text(detail)
	}
	switch {
	case len(f.times) > 0: // The detail says when.
	case !f.until.IsZero():
		until := at(f.until)
		switch {
		case f.from.IsZero():
			until = "Until " + until
		case f.from.Equal(f.until):
			until = "At " + until
		default:
			until = "From " + at(f.from) + " to " + after(f.from, f.until)
		}
		line = until + ": " + line
	case !f.from.IsZero():
		line += ". Since " + at(f.from)
	}
	look := slices.Clone(f.look)
	if len(f.events) > 0 {
		look = append(look, eventNumbers(f.events))
	}
	if len(look) > 0 {
		line += " (see " + strings.Join(safe(look), ", ") + ")"
	}
	return line
}

// after writes a time that comes after another one: without the day, if that is the same.
func after(first, then time.Time) string {
	if day := at(first)[:10]; strings.HasPrefix(at(then), day) {
		return at(then)[11:]
	}
	return at(then)
}

func eventNumbers(events []uint64) string {
	events = slices.Compact(slices.Sorted(slices.Values(events)))
	switch n := len(events); {
	case n == 1:
		return fmt.Sprintf("event %d", events[0])
	case n > 3:
		return fmt.Sprintf("%d events from %d to %d", n, events[0], events[n-1])
	}
	return "events " + some(events, 3)
}

// some names up to most of the items, and says how many more there are.
func some[T any](items []T, most int) string {
	names := make([]string, 0, most+1)
	for i, item := range items {
		if i == most-1 && len(items) > most {
			names = append(names, fmt.Sprintf("%d others", len(items)-i))
			break
		}
		names = append(names, fmt.Sprint(item))
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// maxClients is how many clients the summary names of one thing: as many as one event has.
const maxClients = 10

// moreClients is what an event says instead of the names that it had no room for.
const moreClients = "and others"

// clientNames says who wrote something, as events name them: each name once, with its first time, or where the others are.
func clientNames(clients []string) string {
	var names, said, seen []string
	times := map[string]int{}
	noRoom := false
	for _, client := range clients {
		if client == moreClients {
			noRoom = true
			continue
		}
		if client == "" || slices.Contains(seen, client) { // One write can be in several events.
			continue
		}
		seen = append(seen, client)
		name := whenWritten.ReplaceAllString(client, "")
		if times[name]++; times[name] == 1 {
			names, said = append(names, name), append(said, client)
		}
	}
	for i, name := range names {
		if more := times[name] - 1; more > 0 {
			said[i] += fmt.Sprintf(" (and %s)", number(more, "more time", "more times"))
		}
	}
	if more := len(said) - maxClients; more > 0 {
		said = append(said[:maxClients], number(more, "other who is", "others who are")+" in "+auditLogFile)
	}
	if noRoom {
		said = append(said, "others that the log had no room for")
	}
	return some(said, len(said))
}

func (s *summary) find() *findings {
	f := &findings{}
	if s.m.Deleted != nil {
		s.findDeleted(f)
	} else {
		for _, missing := range s.m.Missing {
			if slices.Contains([]string{applicationFile, accessFile, policiesFile}, missing.File) {
				f.doubtPath(missing.File+" is missing", missing.Reason)
			} else {
				f.doubt(missing.File+" is missing", missing.Reason)
			}
		}
	}
	if s.c.log != nil {
		for _, p := range s.checked().Problems {
			f.add(finding{rank: logBroken, title: "The audit log is not intact", detail: p.Detail, look: []string{"part 7"}})
		}
		var broken, unproven []*audit.Record
		for _, e := range s.history() {
			if notWhole(&e) != "" {
				broken = append(broken, &e)
			}
			if e.Unproven && !e.Unsure {
				unproven = append(unproven, &e)
			}
		}
		if n := len(unproven); n > 0 {
			f.doubt("Whether chorister wrote what the audit log has from before a gap", fmt.Sprintf("a line after event %d is missing in the log or was changed, so nothing leads from its end to that one and those before it, "+
				"%s to %s. That is %d event(s) about this application. Whoever could take a line out could also have written these. What this summary says by them is only as good as that, also about people",
				unproven[n-1].Seq, at(unproven[0].Timestamp), at(unproven[n-1].Timestamp), n), "part 7")
		}
		if len(broken) > 0 {
			f.doubt("What follows from events that aren't whole", begin(arentWhole(broken))+". What this summary says by them can be wrong, wherever it names them", "part 7")
		}
	}
	s.findPlaces(f)
	s.findForeign(f)
	s.findMemberships(f)
	s.findUnsure(f)
	for _, r := range s.d.wrong {
		f.add(finding{rank: notApproved, title: r.title, detail: r.detail, look: []string{"part 3"}})
	}
	for _, r := range s.d.unknown {
		f.doubt(r.title, r.detail, "part 3")
	}
	s.findOwnApprovals(f)
	s.findOpenings(f)
	s.findUnrecordedIsolation(f)
	s.findUnread(f)
	s.findUnknownAuthors(f)
	s.findPaths(f)
	s.findScans(f)
	s.findFailures(f)
	s.findChecks(f)
	s.findInClear(f)
	s.findLogging(f)
	s.findNodeNetwork(f)
	s.findNotCompared(f)
	s.findNotLogged(f)
	if s.c.log != nil {
		for _, r := range s.unrecorded() {
			if s.beforeIt(r.until) {
				f.earlier = append(f.earlier, finding{title: r.title, detail: r.detail, look: []string{"part 7"}})
				continue
			}
			f.doubt(r.title, r.detail, "part 7")
		}
	}
	if s.m.Deleted != nil {
		s.endWithApplication(f)
	}
	f.ended = slices.DeleteFunc(f.ended, func(f finding) bool { return f.until.Before(s.m.Period.From) })
	apart := func(found finding) bool {
		if !s.beforeIt(found.until) {
			return false
		}
		found.gap = nil // It says to look at what wasn't there yet.
		f.earlier = append(f.earlier, found)
		return true
	}
	f.ended, f.unknown = slices.DeleteFunc(f.ended, apart), slices.DeleteFunc(f.unknown, apart)
	bad := func(a, b finding) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(b.wide, a.wide), a.from.Compare(b.from))
	}
	slices.SortStableFunc(f.holds, bad)
	slices.SortStableFunc(f.ended, bad)
	slices.SortStableFunc(f.earlier, bad)
	f.holds, f.ended, f.earlier = fold(f.holds), fold(f.ended), fold(f.earlier)
	return f
}

func (f *finding) whatToDo() string {
	if f.gap != nil {
		return f.gap.advice(!f.until.IsZero())
	}
	return f.advice
}

// fold makes one line of many findings of the same kind: a list that nobody reads to the
// end hides the last ones. They have to be sorted, and a kind stands where its first one does.
func fold(all []finding) []finding {
	const most = 3
	kinds := map[string][]finding{}
	var titles, folded = []string{}, []finding{}
	for _, f := range all {
		if kinds[f.title] == nil {
			titles = append(titles, f.title)
		}
		kinds[f.title] = append(kinds[f.title], f)
	}
	for _, title := range titles {
		same := kinds[title]
		few := len(same) <= most
		if same[0].gap != nil {
			few = len(same) == 1 // What to look at takes many words.
		}
		if few || same[0].rank == pathOpen && same[0].until.IsZero() {
			folded = append(folded, same...) // An open path is never left out.
			continue
		}
		folded = append(folded, together(same))
	}
	return folded
}

// together says how often, when and for how long something happened. What it leaves out is in
// part 8.
func together(same []finding) finding {
	one := finding{rank: same[0].rank, title: same[0].title, advice: same[0].advice, times: same, look: []string{"part 8"}}
	var first, last time.Time
	var noStart, noEnd int
	var again again
	var atLeast bool
	over := !same[0].until.IsZero()
	for i := range same {
		f := &same[i]
		began := f.from
		if began.IsZero() {
			began = f.until
		}
		if first.IsZero() || !began.IsZero() && began.Before(first) {
			first = began
		}
		ended := f.until
		if !over {
			ended = f.from
		}
		if ended.After(last) {
			last = ended
		}
		if f.noStart {
			noStart++
		}
		if f.noEnd {
			noEnd++
		}
		if f.again.times > 0 {
			atLeast, again.times = true, again.times+f.again.times
			if f.again.ofItself {
				again.times--
			}
		}
		for _, name := range f.about {
			if !slices.Contains(one.about, name) {
				one.about = append(one.about, name)
			}
		}
		if f.gap != nil {
			one.gap = one.gap.and(f.gap)
		}
	}
	one.from, one.until = first, last
	if over {
		one.detail = fmt.Sprintf("%d times, the first at %s, the last until %s", len(same)+again.times, at(first), after(first, last))
		if atLeast {
			one.detail = "at least " + one.detail
		}
		if long := inAll(same); long > 0 && (atLeast || noStart+noEnd > 0) {
			one.detail += ", at least " + duration(long) + " in all"
		} else if long > 0 {
			one.detail += ", " + duration(long) + " in all"
		}
		if again.times > 0 {
			one.detail += fmt.Sprintf(". There is no event for %d of them, so nobody knows how long it lasted then", again.times)
		}
	} else {
		one.until = time.Time{}
		one.detail = fmt.Sprintf("%d of these", len(same))
		if first.Equal(last) && !first.IsZero() {
			one.detail += ", since " + at(first)
		} else if !first.IsZero() {
			one.detail += fmt.Sprintf(", the first since %s, the last since %s", at(first), after(first, last))
		}
	}
	switch noStart {
	case 0:
	case len(same) + again.times:
		one.detail += ". Nobody knows since when, for all of them"
	default:
		one.detail += fmt.Sprintf(". Nobody knows since when, for %d of them", noStart)
	}
	if noEnd > 0 {
		one.detail += fmt.Sprintf(". No event says when it ended, for %d of them", noEnd)
	}
	if len(one.about) > 0 {
		one.detail += ". It " + map[bool]string{true: "was", false: "is"}[over] + " about " + some(one.about, 5)
	} else if one.gap == nil && same[0].detail != "" {
		one.detail += ". The first: " + same[0].detail
	}
	return one
}

// inAll is how long it lasted in all, as far as that is known. Two at the same time count once.
func inAll(times []finding) (long time.Duration) {
	times = slices.SortedFunc(slices.Values(times), func(a, b finding) int { return a.from.Compare(b.from) })
	var until time.Time
	for _, f := range times {
		if f.noStart || f.noEnd || f.again.times > 0 {
			continue
		}
		from := f.from
		if from.Before(until) {
			from = until
		}
		if f.until.After(from) {
			long += f.until.Sub(from)
			until = f.until
		}
	}
	return long
}

// duration says how long in the two largest units.
func duration(d time.Duration) string {
	var parts []string
	for _, unit := range []struct {
		name string
		long time.Duration
	}{{"day", 24 * time.Hour}, {"hour", time.Hour}, {"minute", time.Minute}, {"second", time.Second}} {
		if n := int(d / unit.long); n > 0 && len(parts) < 2 {
			parts = append(parts, number(n, unit.name, unit.name+"s"))
		} else if len(parts) > 0 {
			break
		}
		d %= unit.long
	}
	if len(parts) == 0 {
		return "less than a second"
	}
	return strings.Join(parts, " ")
}

// manyTimes are the findings that stand for several.
func (s *summary) manyTimes() []finding {
	return slices.DeleteFunc(slices.Concat(s.f.holds, s.f.ended, s.f.unknown, s.f.earlier), func(f finding) bool { return len(f.times) == 0 })
}

// timesSection has every single time of what part 1 says in one line.
func (s *summary) timesSection() {
	many := s.manyTimes()
	if len(many) == 0 {
		return // Part 1 has them all.
	}
	s.line("## 8. Every single time\n")
	parts := "Part 1 has"
	if len(s.f.earlier) > 0 {
		parts = fmt.Sprintf("Parts 1 and %d have", s.partBefore())
	}
	s.line("%s one line for what happened several times. Here is each time. The events are in part 7 and in `%s`.\n", parts, auditLogFile)
	before := 0 // They are the last ones.
	for i := range s.f.earlier {
		if len(s.f.earlier[i].times) > 0 {
			before++
		}
	}
	var gaps *gap
	for _, f := range many {
		if f.gap != nil && f.gap.what == ofRules {
			gaps = gaps.and(f.gap)
		}
	}
	if gaps != nil {
		since := "are named here"
		if before > 0 {
			since = "were off since the application was made"
		}
		s.line("What each of the rules protects that %s:\n", since)
		s.list(gaps.protects())
	}
	for i := range many {
		f := &many[i]
		state := "over"
		if i >= len(many)-before {
			state = "over before the application was made"
		}
		if f.until.IsZero() {
			state = "wrong now"
		}
		s.line("### %s: %s\n", text(f.title), state)
		rows := [][]string{}
		for i := range f.times {
			one := &f.times[i]
			from, until := at(one.from), at(one.until)
			if one.noStart {
				from = "nobody knows"
			}
			if one.noEnd {
				until = "no event says, over at " + until
			} else if one.until.IsZero() {
				until = "still so"
			}
			look := slices.Clone(one.look)
			if len(one.events) > 0 {
				look = append(look, eachEvent(one.events))
			}
			rows = append(rows, []string{from, until, text(one.detail), texts(look)})
		}
		s.table([]string{"From", "To", "What", "See"}, rows)
	}
}

func eachEvent(events []uint64) string {
	events = slices.Compact(slices.Sorted(slices.Values(events)))
	if len(events) == 1 {
		return fmt.Sprintf("event %d", events[0])
	}
	return "events " + some(events, len(events))
}

func (s *summary) findingsSection() {
	f := s.f
	s.line("## 1. What is wrong, and what could not be checked\n")
	part := func(title string, found []finding) {
		if len(found) == 0 {
			return
		}
		lines := make([]string, len(found))
		for i := range found {
			lines[i] = found[i].markdown()
		}
		s.line("%s\n", title)
		s.list(lines)
	}
	now := "Wrong now, the worst first:"
	if s.m.Deleted != nil {
		now = "Not over, as far as the audit log says, the worst first:"
	}
	if len(f.holds)+len(f.ended) == 0 {
		if s.m.Deleted != nil {
			s.line("The audit log has nothing that was wrong in the period. Nobody could look at anything else.\n")
		} else {
			s.line("Nothing was found wrong.\n")
		}
	}
	part(now, f.holds)
	part("Wrong for a while in the period, and over, the worst first:", f.ended)
	s.sayNewKeys(f)
	part("Allowed, but look at it:", f.allowed)
	paths, rest := []finding{}, []finding{}
	for _, one := range f.unknown {
		if one.rank == pathOpen {
			paths = append(paths, one)
		} else {
			rest = append(rest, one)
		}
	}
	part("Not checked, so a path may be open that nobody declared:", paths)
	part("Not checked, so it may be right or wrong. This is not about open paths:", rest)
	if len(f.stricter) > 0 {
		s.line("Declared, but closed. This gives nobody more access than declared, but something may not work:\n")
		s.list(f.stricter)
	}
	if len(f.setup) > 0 {
		s.line("Good to know:\n")
		s.list(f.setup)
	}
	s.sayEarlier()
}

// abouts says in a few words what the findings of a rank are about.
var abouts = map[rank]string{
	logBroken:    "the audit log",
	notApproved:  "approvals and records that nobody can rely on",
	pathOpen:     "the network, or whether somebody watched it",
	rulesOff:     "the rules and webhooks that keep others out",
	hindered:     "the rights of chorister",
	otherRights:  "the rights of people",
	notPromoted:  "what ran in production",
	vulnerable:   "vulnerabilities",
	checkFailed:  "checks",
	changeFailed: "other changes",
}

// sayNewKeys says which findings can have one cause: chorister recognises nothing that it sealed with a key that is gone.
func (s *summary) sayNewKeys(f *findings) {
	var made []string
	for _, all := range [][]finding{f.holds, f.ended} {
		for i := range all {
			for _, one := range append(slices.Clone(all[i].times), all[i]) {
				if key := keyMade.FindStringSubmatch(one.detail); key != nil && !slices.Contains(made, key[1]) {
					made = append(made, key[1])
				}
			}
		}
	}
	if len(made) == 0 {
		return
	}
	slices.Sort(made)
	s.line("**A new key for the seals, made at %s, can be the one reason for several of these lines**: those about the audit log, records and notes that did not come from chorister, and what was approved, right after that time. "+
		"chorister makes a new key if the Secret chorister-seal-key is gone, and then recognises nothing that it sealed before. That looks the same as if somebody forged it, so it counts for nothing. "+
		"Who deleted that Secret, only the log of the Kubernetes API server can say.\n", strings.Join(made, " and at "))
}

// sayEarlier says how much was over before the application was made. The lines themselves would bury what
// is about the application, in a cluster that had a life before.
func (s *summary) sayEarlier() {
	count := map[rank]int{}
	for _, one := range s.f.earlier {
		count[one.rank]++
	}
	if len(count) == 0 {
		return
	}
	var kinds []string
	for _, r := range slices.Sorted(maps.Keys(count)) {
		kinds = append(kinds, fmt.Sprintf("%d about %s", count[r], abouts[r]))
	}
	what, them := ": "+strings.Join(kinds, ", ")+". They don't count above", "them"
	if len(s.f.earlier) == 1 {
		what, them = ". It was about "+abouts[s.f.earlier[0].rank]+", and doesn't count above", "it"
	}
	s.line("%s wrong or not known in the cluster before the application was made at %s, and over by then%s, "+
		"because nothing of this application was there yet. Part %d has %s.\n",
		number(len(s.f.earlier), "thing was", "things were"), at(s.life.began), what, s.partBefore(), them)
}

// partBefore is the number of the part with what was over before the application was made.
func (s *summary) partBefore() int {
	if len(s.manyTimes()) > 0 {
		return 9
	}
	return 8
}

func (s *summary) beforeSection() {
	if len(s.f.earlier) == 0 {
		return
	}
	s.line("## %d. Before the application was made\n", s.partBefore())
	line := "This was wrong or not known in the cluster, and over when the application was made at " + at(s.life.began) + "."
	if s.m.Deleted == nil {
		line += " The audit log of this bundle has no earlier application with this name. What somebody did to the cluster then can still be there, and the other parts show how it is now."
	}
	s.line("%s The worst first:\n", line)
	lines := make([]string, len(s.f.earlier))
	for i := range s.f.earlier {
		lines[i] = s.f.earlier[i].markdown()
	}
	s.list(lines)
}

// episode is a state that began, and perhaps ended.
type episode struct {
	// name is what the state is about, as the events and the cluster call it.
	name string
	// first and last are the events that say that it is there. They are nil if there is only
	// one that says that it is gone, or none at all.
	first, last *audit.Record
	// states are all of these that count, in their order: it can have changed since the first one.
	states []*audit.Record
	end    *audit.Record
	// over is when the cluster showed that it had ended, if no event says so.
	over time.Time
	// waits is what chorister has noted about its end, if that isn't in the log yet.
	waits    *audit.Record
	events   []uint64
	problems []string
	// still are those of problems that the newest event says, if there is one that tells.
	still string
	// again says how often it came without an event of its own each time, and clients who wrote it then, if the event for all of them doesn't say it.
	again   again
	clients []string
	// with are all clients that its events name, also those of the events that wait.
	with []string
	// says are the events that say that it is over, and that somebody can have written who took a line out.
	says []*audit.Record
	// alike says that the log has the name in another way than the cluster, so that another one can look the same there.
	alike string
	// unfiled says that the log has none of its events yet.
	unfiled bool
}

// inLog returns the name of an object, such as "RoleBinding shop-web/x", as the audit log has it: people choose the names of
// RoleBindings freely, and some names look like a secret, or like the beginning of one. The cluster has them as they are.
// So whoever compares the two has to do it by this.
func inLog(name string) string {
	i := strings.Index(name, " ") // A kind can have two words, but what is hidden is never in those.
	return audit.AsLogged(audit.Event{Details: map[string]string{"": name[:i+1] + redact.Item(name[i+1:])}}).Details[""]
}

// allInLog is inLog for several.
func allInLog(names []string) []string {
	all := make([]string, len(names))
	for i, name := range names {
		all[i] = inLog(name)
	}
	return all
}

// alikeIn says what nobody can tell about a thing from the log, because of its name. now are the names in the cluster that look like this there.
func alikeIn(name string, now []string) string {
	switch {
	case len(now) > 1:
		return fmt.Sprintf("The cluster has %d whose names look the same in the audit log, so an event can be about each of them", len(now))
	case len(now) == 0 || now[0] == name:
		return ""
	case strings.Contains(name, redact.Hidden):
		return "The audit log hides a part of this name, so an event can be about another one that looks the same there"
	}
	return "In the cluster it is " + now[0] + ". Another one can look the same in the audit log"
}

// repeatedProblems is the detail of an event that stands for several, with what was wrong by the others.
const repeatedProblems = "repeated.problems"

// repeatedClients is the detail with who wrote it by those others.
const repeatedClients = "repeated.clients"

// again is how often something came once more without an event of its own. chorister holds those back after the first ones, and says
// only how many they were, and since when.
type again struct {
	times int
	since string
	// ofItself says that the first of these is what the event itself is about, and not another one after it.
	ofItself bool
}

// and adds what the detail "repeated" of an event says, such as "3 times since 2026-01-01T00:50:00Z".
func (a again) and(repeated string) again {
	var times int
	var since string
	if n, _ := fmt.Sscanf(repeated, "%d times since %s", &times, &since); n < 2 || times < 1 {
		return a
	}
	return again{a.times + times, cmp.Or(a.since, cmp.Or(timeIn(since), since)), a.ofItself}
}

func (a again) String() string {
	return fmt.Sprintf("It came again at least %s after %s", number(a.times, "time", "times"), a.since)
}

func (e *episode) finding(rank rank, title, detail string) finding {
	f := finding{rank: rank, title: title, detail: detail, events: e.events}
	if e.first != nil {
		f.from = e.first.Timestamp
		// chorister looks a little later than it began, and the object says when that was.
		if from, _ := time.Parse(time.RFC3339, e.first.Details["from"]); !from.IsZero() && from.Before(f.from) {
			f.from = from
		}
	}
	f.noStart = e.first == nil
	if e.alike != "" {
		f.detail += ". " + e.alike
	}
	if f.again = e.again; e.again.times > 0 {
		f.detail += ". " + e.again.String() + ", and it can have been over in between: nobody knows how long it lasted in all"
	}
	if len(e.clients) > 0 {
		f.detail += ". In that time it was also written with " + some(e.clients, 5)
	}
	switch {
	case e.end != nil:
		f.until = e.end.Timestamp
		switch e.end.Action {
		case actionApplicationDeleted:
			f.detail += ". It ended when the application was deleted"
		case actionApplicationGone:
			f.detail += ". Nobody knows whether it ended: chorister noticed then that somebody had taken the application away, and looked no further"
		}
	case e.waits != nil:
		f.until = e.waits.Timestamp
		f.detail += ". It is over: chorister has noted that, and the event about it was not in the audit log yet when this was collected"
	case !e.over.IsZero():
		f.until, f.noEnd = e.over, true
		f.detail += ". It was over when this was collected, and no event says when it ended"
	case e.first == nil:
		f.detail += ". No event in the bundle says since when"
	}
	if e.unfiled {
		f.detail += ". chorister has noted that, and the audit log had no event about it yet when this was collected"
	}
	if n := len(e.says); n > 0 && e.end == nil {
		f.detail += fmt.Sprintf(". Event %d says that it was over, but a line after that one is missing in the log or was changed, so nothing shows that chorister wrote it", e.says[n-1].Seq)
	}
	return f
}

// ofTheCluster says whether it is about a ChoCluster, so about what all applications share.
func (e *episode) ofTheCluster() bool {
	r := cmp.Or(e.last, e.end)
	return r != nil && strings.HasPrefix(r.Resource, "ChoCluster/")
}

func (e *episode) ended() bool { return e.end != nil || !e.over.IsZero() }

// detail returns what the events say about one detail, the newest first.
func (e *episode) detail(name string) string {
	for _, r := range []*audit.Record{e.last, e.end} {
		if r != nil && r.Details[name] != "" {
			return r.Details[name]
		}
	}
	return ""
}

// who returns who caused what the last event about the beginning says, or nothing if nobody knows.
func (e *episode) who() string {
	if e.last == nil || e.last.Details[actorUnknown] != "" {
		return ""
	}
	return e.last.Actor
}

// notThere ends an episode that has no event about its end, because the cluster shows that
// what it is about is gone. What began while this was collected may still be there.
func (s *summary) notThere(e *episode) {
	if e.end == nil && (e.last == nil || e.last.Timestamp.Before(s.m.CollectedAt.Add(-10*time.Second))) {
		e.over = s.m.CollectedAt
	}
}

const (
	actionDiffers   = "AccessDifferenceFound"
	actionNoDiffers = "AccessDifferenceGone"

	// ofPolicy is the detail that names a policy.
	ofPolicy = "policy"
	// ofMissing stands for the detail "component" in the events about what is missing.
	ofMissing = "missing"
	// ofClaim is the detail that names the claim of a volume in production.
	ofClaim = "claim"
	// ofCluster is the detail that names the SGCluster of a database in production.
	ofCluster = "sgCluster"
	// ofDatabase is the detail that names a database in production.
	ofDatabase = "database"
	// ofChanges stands for the same detail in the events about its changes since the last backup.
	ofChanges = "changes"
	// ofPods is the detail that names pods in production that no component explains.
	ofPods = "pods"
	// ofAltered is the detail that names what chorister made in production and somebody changed.
	ofAltered = "altered"
	// ofNotCompared is the detail that names a component in production of which chorister couldn't tell whether what it made for it is still right.
	ofNotCompared = "notCompared"
	// ofLimit is the detail that names a quota, an autoscaler or the like that isn't from chorister.
	ofLimit = "limit"
	// ofStackGres is the detail that names an object of StackGres that is neither from chorister nor StackGres.
	ofStackGres = "databaseObject"
	// ofGuest is the detail that names what others put next to the audit log.
	ofGuest = "guest"
	// ofPart is the detail that names a part of the monitoring stack that somebody changed.
	ofPart = "part"
	// ofObject is the detail that names an object of chorister.
	ofObject = "object"
	// ofItself stands for the detail "problems" in the events about what chorister itself needs.
	ofItself = "itself"
)

// limitKinds are the kinds that scale or limit what runs.
var limitKinds = []string{"ResourceQuota", "LimitRange", "HorizontalPodAutoscaler", "VerticalPodAutoscaler", "PodDisruptionBudget"}

// remarkable are the events that say that something is there that chorister didn't make, or
// isn't there although it made it, by the detail that names it, and the events that say that it is gone.
var remarkable = []struct{ found, gone, detail string }{
	{"AdmissionRulesMissing", "AdmissionRulesRestored", ""},
	{"WebhooksMissing", "WebhooksRestored", ""},
	{"SchemasMissing", "SchemasRestored", ""},
	{ownRightsMissing, "OwnRightsRestored", ofItself},
	{"WebhookServiceMissing", "WebhookServiceRestored", ofItself},
	{"ForeignNetworkPolicyFound", "ForeignNetworkPolicyGone", ofPolicy},
	{"ForeignRoleBindingFound", "ForeignRoleBindingGone", "binding"},
	{"MonitoringGuestFound", "MonitoringGuestGone", ofGuest},
	{"MonitoringPartAltered", "MonitoringPartRestored", ofPart},
	{"UnpromotedComponentFound", "UnpromotedComponentGone", "component"},
	{"UnexplainedPodsFound", "UnexplainedPodsGone", ofPods},
	{"AlteredObjectFound", "AlteredObjectGone", ofAltered},
	{"ComponentNotCompared", "ComponentNotComparedOver", ofNotCompared},
	{"ForeignLimitFound", "ForeignLimitGone", ofLimit},
	{"ForeignDatabaseObjectFound", "ForeignDatabaseObjectGone", ofStackGres},
	{"PromotedComponentMissing", "PromotedComponentSettled", ofMissing},
	{"SpecChangedWithoutEdit", "SpecChangedWithoutEditOver", ofObject},
	{"ProductionVolumeLost", "ProductionVolumeSettled", ofClaim},
	{"ProductionDatabaseLost", "ProductionDatabaseSettled", ofCluster},
	{"DatabaseNotBackedUp", "DatabaseBackedUpAgain", ofDatabase},
	{"DatabaseChangesNotSaved", "DatabaseChangesSavedAgain", ofChanges},
	{"DatabaseAway", "DatabaseAwayOver", ofAway},
}

// difference is something that the controller found when it compared declared and actual
// access. While it lasts, the comparison in the bundle has it too, with the paths.
type difference struct {
	*episode
	cause   string
	verdict access.Verdict
}

// openedBy returns the policies of others that open what the difference is about, as far as they were
// there at that time.
func (d *difference) openedBy(all []stray) []stray {
	return slices.DeleteFunc(slices.Clone(all), func(s stray) bool {
		return !d.opened(s.policy) || !d.beganBefore(s.end) || !s.beganBefore(d.end)
	})
}

// opened says whether the difference is that a policy opens something.
func (d *difference) opened(policy string) bool {
	return d.verdict == access.NotDeclared && slices.Contains(strings.Split(d.cause, " and "), policy)
}

// explains says whether a path in the bundle is part of the difference.
func (d *difference) explains(r *access.Row) bool {
	return d.verdict == r.Verdict && d.cause == redact.Text(r.Cause(func(policy string) bool { return !d.opened(inLog(policy)) }))
}

func differences(events []audit.Record) (all []*difference) {
	for _, e := range episodes(events, actionDiffers, actionNoDiffers, "cause") {
		all = append(all, &difference{episode: e, cause: e.name, verdict: access.Verdict(e.detail("difference"))})
	}
	return all
}

// missed says whether the comparison in the bundle couldn't judge everything, so that it
// may have missed what the controller found.
func missed(m *access.Matrix) bool {
	return len(m.Unchecked) > 0 || slices.ContainsFunc(m.Rows, func(r access.Row) bool { return r.Verdict == access.Unknown })
}

// findDifferences adds what was open or unclear for a while and is over. A path that was
// closed for a while gave nobody more access; the event is in part 7.
func (s *summary) findDifferences(f *findings) {
	for _, d := range s.differences {
		if m := s.c.access; m != nil && d.end == nil {
			if slices.ContainsFunc(m.Rows, func(r access.Row) bool { return d.explains(&r) }) || d.verdict == access.Unknown && missed(m) {
				continue // findPaths has it.
			}
			if !missed(m) {
				s.notThere(d.episode)
			}
		}
		switch d.verdict {
		case access.NotDeclared:
			path := some(strings.Split(strings.NewReplacer(" -> ", " to ", ", everything", ", any port").Replace(d.detail("paths")), "; "), 2)
			found := d.finding(pathOpen, notDeclaredTitle, path+". The reason: "+d.cause)
			found.path = path
			if by := d.openedBy(s.strays); len(by) > 0 {
				found.detail = path + ". The reason: " + reasons(strings.Split(d.cause, " and "), by)
				s.byStrays(&found, by)
			}
			f.add(found)
		case access.Unknown:
			f.unknown = append(f.unknown, d.finding(pathOpen, "Open or not", strings.TrimPrefix(d.cause, "Not checked: ")))
		}
	}
	for _, stray := range s.strays {
		if stray.ended() && !stray.told {
			f.add(stray.finding)
		}
	}
}

func episodes(events []audit.Record, found, gone, detail string) []*episode {
	var all []*episode
	open, where := map[string]*episode{}, homes{}
	for i := range events {
		e := &events[i]
		mine := where.about(e, e.Application)
		name := e.Details[detail]
		if detail == ofMissing {
			name = e.Details["component"]
		} else if detail == ofAway || detail == ofChanges {
			name = e.Details[ofDatabase]
		}
		key := e.Resource + "\x00" + name
		now := open[key]
		if e.Unsure && (e.Action == gone || isEnd(e.Action)) {
			continue // What was wrong may be so still.
		}
		if e.Unproven && (e.Action == gone || isEnd(e.Action) && mine) && (now != nil || e.Action != gone) {
			for _, one := range open {
				if one == now || isEnd(e.Action) && one.first.Application != "" {
					one.says, one.events = append(one.says, e), append(one.events, e.Seq)
				}
			}
			continue // The same.
		}
		if isEnd(e.Action) && mine {
			// Another application with its name begins anew.
			for key, now := range open {
				if now.first.Application != "" {
					now.end, now.events = e, append(now.events, e.Seq)
					delete(open, key)
				}
			}
			continue
		}
		isFirst := now == nil
		if isFirst && (e.Action == found || e.Action == gone) {
			// The end alone means that no event here says when it began.
			now = &episode{name: name, again: again{ofItself: true}.and(e.Details["repeated"])}
			now.again.ofItself = now.again.times > 0
			all = append(all, now)
		}
		if now != nil && (e.Action == found || e.Action == gone) && !isFirst {
			now.again = now.again.and(e.Details["repeated"])
		}
		switch {
		case e.Action == found:
			if now.first == nil {
				now.first, open[key] = e, now
			}
			switch { // What anybody can have added must not say what it is, if there is something else.
			case now.last != nil && now.last.Unsure && !e.Unsure:
				now.first, now.last, now.problems, now.states, now.with = e, e, nil, nil, nil
			case now.last == nil || now.last.Unsure || !e.Unsure:
				now.last = e
			}
			if e != now.last {
				now.events = append(now.events, e.Seq)
				continue
			}
			now.still = e.Details["problems"]
			now.addProblems(e.Details["problems"])
			now.addProblems(e.Details["previous.problems"])
			now.addProblems(e.Details[repeatedProblems])
			now.addClients(e.Details[repeatedClients], e.Details["client"])
			now.events, now.states = append(now.events, e.Seq), append(now.states, e)
		case e.Action == gone:
			now.end, now.events = e, append(now.events, e.Seq)
			// With events that were held back, what was wrong at the end is in no other one.
			now.addProblems(e.Details["previous.problems"])
			now.addProblems(e.Details[repeatedProblems])
			now.addClients(e.Details[repeatedClients], e.Details["client"])
			delete(open, key)
		}
	}
	return all
}

func (e *episode) addProblems(problems string) {
	for problem := range strings.SplitSeq(problems, "; ") {
		if problem != "" && !slices.Contains(e.problems, problem) {
			e.problems = append(e.problems, problem)
		}
	}
}

// problemsNow tells what is still wrong from what was wrong only for a part of the time. Of something that is over, nothing is told apart.
func (e *episode) problemsNow() (now, back []string) {
	if e.ended() || e.still == "" {
		return e.problems, nil
	}
	still := strings.Split(e.still, "; ")
	for _, problem := range e.problems {
		// An event also names what was wrong only for a moment between two looks.
		if slices.Contains(still, problem) && !strings.HasSuffix(problem, " made again") && !strings.HasSuffix(problem, " as it should be again") {
			now = append(now, problem)
		} else {
			back = append(back, problem)
		}
	}
	if len(now) == 0 { // What there is about its end says it.
		return e.problems, nil
	}
	return now, back
}

// addClients adds who wrote it by one event, in the order of time: those of the events that it stands for, and its own.
func (e *episode) addClients(repeated, own string) {
	for client := range strings.SplitSeq(repeated, "; ") {
		if client != "" && !slices.Contains(e.clients, client) {
			e.clients = append(e.clients, client)
		}
	}
	e.with = slices.Concat(e.with, strings.Split(repeated, "; "), strings.Split(own, "; "))
}

// changedWith names all clients of e, for what has no other sentence about them.
func (e *episode) changedWith() string {
	e.clients = nil // or finding would name a part of them once more
	if with := clientNames(e.with); with != "" {
		return ". Changed with " + with
	}
	return ""
}

// losses returns an episode for each loss in e. What is missing counts as missing until a promotion has settled it, and in that time what
// came in its place can go too, or the claim whose volume went before. That is another loss, at another time, and somebody else can have done it.
func (e *episode) losses() (all []*episode) {
	mine := map[uint64]bool{}
	for _, state := range e.states {
		mine[state.Seq] = true
		i := slices.IndexFunc(all, func(one *episode) bool { return isSameLoss(one.last, state) })
		if i < 0 {
			one := *e
			one.first, one.last, one.states, one.events = state, state, []*audit.Record{state}, nil
			one.again = again{}.and(state.Details["repeated"])
			one.again.ofItself = e.again.ofItself && state == e.first
			all = append(all, &one)
			continue
		}
		one := all[i]
		one.last, one.states, one.again = sameLoss(one.last, state), append(one.states, state), one.again.and(state.Details["repeated"])
	}
	if len(all) == 0 {
		return []*episode{e}
	}
	for _, one := range all {
		for _, seq := range e.events { // Its own, and what is about all of them, as the end.
			if !mine[seq] || slices.ContainsFunc(one.states, func(state *audit.Record) bool { return state.Seq == seq }) {
				one.events = append(one.events, seq)
			}
		}
	}
	return all
}

// beingDeleted is the state of what a finalizer still kept when chorister noticed that somebody deletes it.
const beingDeleted = "is being deleted and still there"

// isSameLoss says whether two events are about the same loss: of the object with that UID, and it was gone or going each time, or lacked the same.
func isSameLoss(earlier, later *audit.Record) bool {
	what := func(r *audit.Record) string {
		if state := r.Details["state"]; state != "is gone" && state != beingDeleted && !strings.HasPrefix(state, "was deleted") {
			return state
		}
		return ""
	}
	return earlier.Details["uid"] == later.Details["uid"] && what(earlier) == what(later)
}

// sameLoss returns later with what earlier, which is about the same loss, can know better: between which times it went, as it was
// gone since then, and who did it, which chorister may have forgotten.
func sameLoss(earlier, later *audit.Record) *audit.Record {
	both := *later
	both.Details = maps.Clone(later.Details)
	take := func(names ...string) {
		for _, name := range names {
			delete(both.Details, name)
			if value := earlier.Details[name]; value != "" {
				both.Details[name] = value
			}
		}
	}
	if earlier.Details["goneBefore"] != "" || earlier.Details[askedAt] != "" {
		take("goneAfter", "goneBefore", "noticedAt")
	}
	if later.Details[actorUnknown] != "" && earlier.Details[actorUnknown] == "" {
		both.Actor = earlier.Actor
		take(actorUnknown, askedAt)
	}
	if wroteAfterDeletion(later) && !wroteAfterDeletion(earlier) && earlier.Details["client"] != "" {
		both.Details[writtenAfter] = later.Details["client"] // Older versions named whoever wrote an owner last.
		take("client")
	}
	for _, name := range []string{"client", choristerDeleted, askedAt, writtenAfter, ownerDoubt} {
		if both.Details[name] == "" {
			take(name)
		}
	}
	return &both
}

// wroteAfterDeletion says whether the owner that an event names a writer for was written after somebody had asked to delete the object.
func wroteAfterDeletion(r *audit.Record) bool {
	client := r.Details["client"]
	asked, err := time.Parse(time.RFC3339, r.Details[askedAt])
	if err != nil {
		return false
	}
	wrote, err := time.Parse(time.RFC3339, client[strings.LastIndex(client, " ")+1:])
	return err == nil && wrote.After(asked)
}

// Beginnings are the events that say that something is wrong until another says that it
// is over, and those that say that, and the events about access and about what is declared. The ones from before the
// period are needed to know what was wrong when it began, and who had access.
func Beginnings() []string {
	actions := append([]string{actionDiffers, actionNoDiffers, "ClusterCreated", actionApplicationDeleted, actionApplicationGone}, slices.Concat(declaring, asking, ending, membershipEvents, aboutEncryption, endsEncryption)...)
	for _, kind := range remarkable {
		actions = append(actions, kind.found, kind.gone)
	}
	return actions
}

// stillOpen returns the lines in log.Earlier that say what was wrong in an application when
// the period began: of each thing the first and the last. Of each membership that is there,
// or that the period has events about, it returns the last. Of applications that were deleted it
// has when they were made and deleted, and when the one after them was made. And it returns
// what was declared about links.
func stillOpen(log *audit.Excerpt, application string, memberships []choristerv1alpha1.ChoDomainMembership) (lines []audit.Line) {
	needed := neededFrom(log, application, memberships)
	unsure := map[uint64]bool{}
	for _, e := range log.EarlierRecords() {
		if e.Unsure {
			unsure[e.Seq] = true
		}
	}
	if len(unsure) > 0 {
		// Somebody can have added these, so none of them may push out another one, for example as the last that says who has
		// access. And whoever reads the bundle has to know that there are such about the application.
		sure := *log
		sure.Earlier = slices.DeleteFunc(slices.Clone(log.Earlier), func(line audit.Line) bool { return unsure[audit.NumberOf(line.Text)] })
		maps.Copy(needed, neededFrom(&sure, application, memberships))
		for _, e := range ofApplication(log.EarlierRecords(), application) {
			needed[e.Seq] = needed[e.Seq] || e.Unsure
		}
	}
	doubtful := log.Doubtful() // Whoever checks the bundle has to see these, too.
	for _, line := range log.Earlier {
		if needed[audit.NumberOf(line.Text)] || doubtful[line.Text] {
			lines = append(lines, line)
		}
	}
	return lines
}

// neededFrom returns the numbers of the events for stillOpen.
func neededFrom(log *audit.Excerpt, application string, memberships []choristerv1alpha1.ChoDomainMembership) map[uint64]bool {
	events := ofApplication(log.EarlierRecords(), application)
	all := episodes(events, actionDiffers, actionNoDiffers, "cause")
	for _, kind := range remarkable {
		all = append(all, episodes(events, kind.found, kind.gone, kind.detail)...)
	}
	needed := map[uint64]bool{}
	for i, l := range allLives(log, application) {
		if l.created != nil && (i > 0 || l.deleted != nil) {
			needed[l.created.Seq] = true
		}
		if l.deleted != nil {
			needed[l.deleted.Seq] = true
		}
	}
	for _, e := range all {
		if e.end == nil {
			for _, one := range e.losses() {
				needed[one.first.Seq], needed[one.last.Seq] = true, true
			}
			for _, change := range e.changedRights() { // Or somebody who got them in between has them since the last one.
				needed[change.seq] = true
			}
		}
	}
	for _, e := range slices.Backward(events) { // What holds when the period begins, and what ended it.
		if slices.Contains(aboutEncryption, e.Action) {
			needed[e.Seq] = true
			break
		} else if slices.Contains(endsEncryption, e.Action) {
			needed[e.Seq] = true
		}
	}
	later := aboutMemberships(ofApplication(log.Records(), application))
	for key, said := range aboutMemberships(events) {
		if later[key] != nil || slices.ContainsFunc(memberships, func(m choristerv1alpha1.ChoDomainMembership) bool { return membershipKey(&m) == key }) {
			needed[said[len(said)-1].Seq] = true
		}
	}
	for _, seq := range slices.Concat(declarations(log, application), waitingBefore(log), approvalsOfWays(log, application), lapsesBefore(log, application)) {
		needed[seq] = true
	}
	for _, seq := range (&audit.Excerpt{Lines: log.Lines, Head: log.Head, After: log.After}).Begun() { // It goes on in the period.
		needed[seq] = true
	}
	return needed
}

// stray is a network policy of somebody else.
type stray struct {
	*episode
	finding
	policy, opens string
	// told says that it is part of the finding about what it opened.
	told bool
}

// foreignNow returns what is there now that chorister didn't make, by the detail that names
// it in events, each with its name as the cluster has it. It is nil if nobody knows. The controller saves this together with the
// events, so what isn't there is gone, also if its event isn't in the log yet.
func (s *summary) foreignNow() map[string][]string {
	if s.c.declared == nil || s.c.declared.Application.Status.Rules == nil {
		return nil
	}
	all := []*choristerv1alpha1.NetworkRules{s.c.declared.Application.Status.Rules}
	for i := range s.c.declared.Sandboxes {
		all = append(all, s.c.declared.Sandboxes[i].Status.Rules)
	}
	for i := range s.c.declared.Networks {
		all = append(all, s.c.declared.Networks[i].Status.Rules)
	}
	now := map[string][]string{}
	unedited := func(kind, namespace, name string, audited *choristerv1alpha1.AuditedState) {
		if audited != nil && len(audited.Unedited) > 0 {
			now[ofObject] = append(now[ofObject], kind+" "+namespace+"/"+name)
		}
	}
	app := &s.c.declared.Application
	unedited("ChoApplication", app.Namespace, app.Name, app.Status.Audited)
	for _, name := range slices.Sorted(maps.Keys(app.Status.Databases)) {
		if app.Status.Databases[name].AwaySince != nil {
			now[ofAway] = append(now[ofAway], name)
		}
	}
	for i := range s.c.declared.Networks {
		network := &s.c.declared.Networks[i]
		unedited("ChoNetwork", network.Namespace, network.Name, network.Status.Audited)
	}
	for i := range s.c.memberships {
		m := &s.c.memberships[i]
		unedited("ChoDomainMembership", m.Namespace, m.Name, m.Status.Audited)
	}
	for _, key := range slices.Sorted(maps.Keys(s.c.declared.Application.Status.Missing)) {
		kind, name, _ := strings.Cut(key, "/")
		detail := ofMissing
		switch kind {
		case "PersistentVolumeClaim":
			detail = ofClaim
		case "SGCluster":
			detail = ofCluster
		}
		now[detail] = append(now[detail], kind+" "+name)
	}
	for _, rules := range all {
		if rules == nil {
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(rules.Foreign)) {
			kind, name, _ := strings.Cut(key, "/")
			detail := ofPolicy
			if strings.HasPrefix(kind, "Cho") {
				detail = "component"
			} else if kind == "RoleBinding" {
				detail = "binding"
			} else if slices.Contains(limitKinds, kind) {
				detail = ofLimit
			} else if strings.HasPrefix(kind, "SG") {
				detail = ofStackGres
			} else if strings.HasPrefix(kind, "Altered ") {
				detail = ofAltered
			} else if strings.HasPrefix(kind, "Not compared ") {
				detail = ofNotCompared
			} else if strings.HasPrefix(kind, "Pod") {
				detail = ofPods
			}
			if name = kind + " " + strings.TrimPrefix(name, "/"); !slices.Contains(now[detail], name) {
				now[detail] = append(now[detail], name)
			}
		}
	}
	return now
}

// policyGone says whether a policy with this name in the log isn't among those that were read for the bundle.
func (s *summary) policyGone(name string) bool {
	return s.c.policies != nil && !slices.ContainsFunc(s.c.policies, func(p unstructured.Unstructured) bool {
		return name == inLog(p.GetKind()+" "+strings.TrimPrefix(p.GetNamespace()+"/"+p.GetName(), "/"))
	})
}

// passed says whether the check with this name found everything in order.
func (s *summary) passed(check string) bool {
	return s.c.compliance != nil && slices.ContainsFunc(s.c.compliance.Checks, func(c report.ComplianceCheck) bool {
		return c.ControlID == check && c.Status == report.CheckPass
	})
}

// clusterHas returns what the ChoCluster says is there now, for the kinds of things that an event of the ChoCluster can be about. nil
// says that the bundle doesn't have it.
func (s *summary) clusterHas(detail string) []string {
	if s.c.declared == nil || s.c.declared.Cluster == nil {
		return nil
	}
	switch detail {
	case ofGuest:
		return s.c.declared.Cluster.Guests
	case ofPolicy:
		return s.c.declared.Cluster.Policies
	case ofPart:
		return s.c.declared.Cluster.Parts
	case ofObject:
		return s.c.declared.Cluster.Unedited
	}
	return nil
}

// episodesOf returns what the log and the cluster together say about one kind of
// remarkable things: the log can lack how something began, or that it is over.
func (s *summary) episodesOf(events []audit.Record, found, gone, detail string, now map[string][]string) []*episode {
	all := episodes(events, found, gone, detail)
	there := map[string][]string{} // by the name in the log
	for _, name := range now[detail] {
		there[inLog(name)] = append(there[inLog(name)], name)
	}
	inCluster := s.clusterHas(detail)
	if detail == ofGuest || detail == ofPart {
		for _, name := range inCluster {
			there[inLog(name)] = append(there[inLog(name)], name)
		}
	}
	isGone := func(e *episode) bool {
		name := e.name
		if e.ofTheCluster() && (detail == ofPolicy || detail == ofGuest || detail == ofPart || detail == ofObject) {
			return inCluster != nil && !slices.ContainsFunc(inCluster, func(there string) bool { return inLog(there) == name })
		}
		switch detail {
		case "":
			return s.passed(report.AdmissionRulesControl)
		case ofItself:
			return s.passed(report.OwnProtectionControl)
		case ofDatabase, ofChanges:
			return s.passed(report.BackupsControl)
		case ofPolicy:
			return s.policyGone(name)
		}
		return now != nil && there[name] == nil
	}
	for _, name := range slices.Sorted(maps.Keys(there)) {
		if !slices.ContainsFunc(all, func(e *episode) bool { return e.name == name && e.end == nil }) {
			all = append(all, &episode{name: name})
		}
	}
	if detail == "" || detail == ofItself {
		all = s.withWaiting(all, events, found, gone, isGone)
	}
	for _, e := range all {
		if e.end != nil || e.waits != nil {
			continue
		}
		if isGone(e) {
			s.notThere(e)
		} else {
			e.alike = alikeIn(e.name, there[e.name])
		}
	}
	return all
}

// withWaiting adds to all what the events say that chorister has noted and that aren't in the log yet: how one of all went on or ended, and
// what began since then. That can be over too, and then nothing but these events tells of it.
func (s *summary) withWaiting(all []*episode, events []audit.Record, found, gone string, isGone func(*episode) bool) []*episode {
	if s.c.declared == nil || s.c.declared.Cluster == nil {
		return all
	}
	var last time.Time
	for i := range events {
		if e := &events[i]; e.Action == found || e.Action == gone {
			last = e.Timestamp
		}
	}
	var waiting []waitingEvent
	for _, w := range s.c.declared.Cluster.Waiting {
		// Shortly after chorister wrote one into the log, its status can still have it.
		if inTheLog := slices.ContainsFunc(events, func(e audit.Record) bool { return e.Action == w.Action && e.Timestamp.Equal(w.At) }); !inTheLog &&
			(w.Action == found || w.Action == gone) && !w.At.Before(last) {
			waiting = append(waiting, w)
		}
	}
	slices.SortStableFunc(waiting, func(a, b waitingEvent) int { return a.At.Compare(b.At) })
	for _, e := range all {
		if e.end == nil && e.last != nil {
			waiting = e.goesOn(waiting, gone, isGone(e))
		}
	}
	records := make([]audit.Record, len(waiting))
	for i, w := range waiting {
		records[i].Action, records[i].Timestamp, records[i].Resource = w.Action, w.At, "ChoCluster/"
		records[i].Details = map[string]string{"until": w.Until, untilUnknown: w.UntilUnknown, "repeated": w.Repeated, "problems": cmp.Or(w.Still, w.Problems), "previous.problems": w.Problems,
			"from": w.From, "notBefore": w.NotBefore, "reason": w.Reason, "client": w.Client, repeatedClients: w.RepeatedClients}
	}
	for _, e := range episodes(records, found, gone, "") {
		e.unfiled, e.events = true, nil
		all = append(all, e)
	}
	return all
}

// goesOn takes from waiting what is still about e, which the log has the beginning of, and returns the rest.
func (e *episode) goesOn(waiting []waitingEvent, gone string, isOver bool) []waitingEvent {
	for i, w := range waiting {
		e.again = e.again.and(w.Repeated)
		e.addProblems(w.Problems)
		e.addClients(w.RepeatedClients, w.Client)
		if w.Action != gone && w.Problems != "" {
			e.still = w.Still
		}
		// If it is still there and nothing says that it began anew, only the cluster knows better.
		if w.Action == gone && (isOver || slices.ContainsFunc(waiting[i:], func(later waitingEvent) bool { return later.Action != gone })) {
			e.over, e.waits = w.At, &audit.Record{}
			e.waits.Timestamp, e.waits.Details = w.At, map[string]string{"until": w.Until, untilUnknown: w.UntilUnknown}
			return waiting[i+1:]
		}
	}
	return nil
}

// findForeign finds what did not come from chorister, and leaves the policies to findPaths and
// findDifferences: they know what each opens together with the others.
func (s *summary) findForeign(f *findings) {
	events := s.history()
	s.differences = differences(events)
	s.findUnwatched(f, events)
	defer s.findDifferences(f)
	now := s.foreignNow()
	for _, kind := range remarkable {
		if kind.detail == ofAway {
			s.findAway(f, events, s.episodesOf(events, kind.found, kind.gone, kind.detail, now))
			continue
		}
		if kind.detail == ofNotCompared {
			s.findComparedAgain(f, s.episodesOf(events, kind.found, kind.gone, kind.detail, now))
			continue
		}
		for _, e := range s.episodesOf(events, kind.found, kind.gone, kind.detail, now) {
			name, where := e.name, ""
			for _, r := range []*audit.Record{e.first, e.end} {
				if r != nil && r.Domain != "" {
					where = " in domain " + r.Domain
				}
			}
			switch kind.detail {
			case "":
				s.findRulesOff(f, e, strings.TrimSuffix(kind.found, "Missing"))
			case ofItself:
				s.findHindered(f, e, kind.found)
			case ofPolicy:
				s.addPolicy(f, e)
			case ofGuest:
				if strings.HasPrefix(name, "EndpointSlice ") || strings.HasPrefix(name, "Pod") {
					found := e.finding(pathOpen, "Who looked for the audit log, the metrics or Grafana could get somewhere else", name+e.leads()+e.runs())
					found.about = []string{name}
					found.advice = "chorister itself writes to the pod of its Loki and not there. Whoever read the log at the Service then has to read it again"
					f.add(found)
					continue
				}
				opened, advice := e.opens(), "It can let others reach them"
				if opened == access.OpensNothing {
					opened, advice = map[bool]string{false: "opens nothing now", true: "opened nothing"}[e.ended()], "Rules like this one can let others reach them, so look at who made it"
				}
				found := e.finding(pathOpen, "Something next to the audit log and the metrics that is not from chorister",
					strings.TrimSuffix(name+" "+opened, " ")+e.rights())
				found.about, found.advice = []string{name}, advice+". The check audit-log-access says whether the network is open now"
				f.add(found)
			case "binding":
				found := e.finding(otherRights, "Rights that no membership gives", name+where+e.rights())
				found.about = []string{name}
				f.add(found)
			case "component":
				found := e.finding(notPromoted, "Something in production that no promotion put there like this", name+where)
				found.about = []string{name}
				f.add(found)
			case ofPods:
				found := e.finding(notPromoted, "Something runs in production that no component explains", name+where+e.runs())
				found.about = []string{name}
				f.add(found)
			case ofAltered:
				text := strings.TrimPrefix(name, "Altered ") + where + e.differed("what was promoted")
				found := e.finding(notPromoted, "What a component in production is made of was not as promoted", text)
				found.about = []string{name}
				f.add(found)
			case ofPart:
				found := e.finding(pathOpen, "Somebody changed what the audit log and the metrics are stored or read with", name+e.differed("what chorister made"))
				found.about = []string{name}
				found.advice = "The log of this time went through something that somebody else had in their hands. Its events are in one chain, so the check of the log " +
					"finds one that is missing or changed, but not one that never got there"
				f.add(found)
			case ofLimit:
				found := e.finding(notPromoted, "Something that is not from chorister scales or limits production", name+where)
				found.about = []string{name}
				f.add(found)
			case ofStackGres:
				text := name + where
				if spec := e.detail("found"); spec != "" {
					text += ". It says " + e.start(spec, maxSaid)
				}
				found := e.finding(notPromoted, "Somebody used StackGres directly on a database in production", text)
				found.about = []string{name}
				f.add(found)
			case ofClaim, ofCluster:
				for _, one := range e.losses() {
					addDeleted(f, one, kind.detail == ofCluster, where)
				}
			case ofDatabase, ofChanges:
				title := "A database in production had no backups, or they had a problem"
				if kind.detail == ofChanges {
					title = "Changes of a database in production didn't get into the bucket in time, so a restored one could have lacked them"
				}
				text := name
				if state := e.detail("state"); state != "" {
					text += ". " + state
				}
				found := e.finding(changeFailed, title, text)
				found.about = []string{name}
				f.add(found)
			case ofObject:
				addUnedited(f, e, where)
			case ofMissing:
				e := e.losses()[0] // They are all about the component on record.
				title := "Something is missing in production that no promotion took away"
				if e.detail("state") == beingDeleted {
					title = "Somebody deleted something in production that no promotion took away"
				}
				found := e.finding(notPromoted, title, name+where+lost(e.who(), e.detail)+stillOn(e.detail))
				found.about, found.advice = []string{name}, whoDidIt
				if e.who() != "" {
					found.advice = ""
				}
				f.add(found)
			}
		}
	}
	s.findChanges(f, events, "NetworkRulesChanged", "The network rules of chorister were changed")
	s.findChanges(f, events, "MadeByChoristerChanged", "What chorister made was changed")
	s.findChanges(f, events, audit.ActionLogEndPutBack, "Somebody took the end of the audit log away or changed it")
	s.findChanges(f, events, "ForeignOwnerFound", "Kubernetes would have deleted what people declared")
	s.findRefused(f, events)
}

// differed says how something that chorister made differed from what it should be, and who changed it.
//
// It can have been like that before chorister made anything there, and chorister may not know who wrote it. So it doesn't say that somebody changed what chorister made.
func (e *episode) differed(from string) string {
	type change struct {
		Fields, By string
		Values     []alteredValue
	}
	var seen struct {
		Spec struct {
			change
			Earlier []change
		}
	}
	_ = json.Unmarshal([]byte(e.detail("found")), &seen) // Without it, the name is all there is.
	if seen.Spec.Fields == "" {
		return ""
	}
	texts := []string{" differed from " + from + " in " + e.start(seen.Spec.Fields, maxNamesShown) + ". Who did that: " + seen.Spec.By + e.became(seen.Spec.Values)}
	for _, one := range seen.Spec.Earlier {
		texts = append(texts, "Another change of it came before: it differed in "+e.start(one.Fields, maxNamesShown)+". Who did that: "+one.By+e.became(one.Values))
	}
	if others := e.otherWriters(strings.Join(texts, " ")); len(others) > 0 {
		texts = append(texts, "Earlier events about it name others too: "+some(others, 5))
	}
	return strings.Join(texts, ". ")
}

var (
	// calledItself is somebody in what an event says of who changed something. The name can be any text, so it is in quotation marks.
	calledItself = regexp.MustCompile(`who calls itself "(?:[^"\\]|\\.)*"`)
	whenWritten  = regexp.MustCompile(`,? at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`)
)

// otherWriters are all that the earlier events of the episode name for a change and that shown doesn't. A program that writes in a loop would
// push out everybody else otherwise.
func (e *episode) otherWriters(shown string) (others []string) {
	seen := calledItself.FindAllString(shown, -1)
	for _, state := range e.states {
		if state == e.last {
			continue
		}
		var says struct {
			Spec struct {
				By      string
				Earlier []struct{ By string }
			}
		}
		if err := json.Unmarshal([]byte(state.Details["found"]), &says); err != nil && state.Details["found"] != "" {
			others = append(others, fmt.Sprintf("whoever event %d names, which isn't whole here", state.Seq))
			continue
		}
		for _, by := range append([]struct{ By string }{{says.Spec.By}}, says.Spec.Earlier...) {
			names := calledItself.FindAllString(by.By, -1)
			if len(names) == 0 {
				names = []string{whenWritten.ReplaceAllString(by.By, "")}
			}
			for _, name := range names {
				if name != "" && !slices.Contains(seen, name) && !strings.Contains(shown, name) {
					seen, others = append(seen, name), append(others, fmt.Sprintf("%s (event %d)", name, state.Seq))
				}
			}
		}
	}
	return others
}

// addPolicy adds a network policy that isn't from chorister. findPaths and findDifferences go on with it.
func (s *summary) addPolicy(f *findings, e *episode) {
	name := e.name
	opened := e.opens()
	found := e.finding(pathOpen, "A network policy that is not from chorister", strings.TrimSuffix(name+" "+opened, " "))
	if fields := e.detail("altered"); fields != "" {
		found.title = "A network policy of chorister that something changed on its way into the cluster"
		var values []alteredValue
		_ = json.Unmarshal([]byte(e.detail("values")), &values) // Without them, the names are all there is.
		found.detail += ". Changed: " + e.start(fields, maxNamesShown) + e.became(values)
	}
	if held := e.detail("held"); held != "" {
		found.title = "A network policy that chorister deleted, and that something kept there"
		found.detail += ". " + held
	}
	found.about = []string{name}
	if e.ofTheCluster() {
		found.advice = "It is there to keep others out of the audit log and the metrics. The check audit-log-access says whether the network is open now"
	}
	if e.ofTheCluster() {
		f.add(found)
	} else {
		s.strays = append(s.strays, stray{episode: e, finding: found, policy: name, opens: opened})
	}
}

// addDeleted adds the volume of a component, or the SGCluster of a database, that somebody deleted.
func addDeleted(f *findings, e *episode, isCluster bool, where string) {
	name := e.name
	if component := e.detail("component"); component != "" {
		where = ", with the data of " + component
		if e.detail("dataStillOn") != "" {
			where = " of " + component
		}
	}
	text, kept := name+where+lost(e.who(), e.detail), ""
	if e.last != nil && e.last.Details["state"] == "was deleted" && e.last.Details[askedAt] != "" && e.last.Details[choristerDeleted] == "" { // An event after that can say that it went.
		kept = e.last.Details["keptBy"]
	}
	if kept != "" {
		text += ", when it was still there because of the finalizer " + kept
	} else if state := e.detail("state"); state != "" && (e.detail(choristerDeleted) == "" || state != "was deleted") {
		text += ". It " + state
	}
	client, later := e.detail("client"), e.detail(writtenAfter)
	if strings.Contains(client, "; ") {
		text += ". More than one had written an owner on it that isn't there, with " + client + ". Kubernetes deletes what only has such owners, and it isn't known for which of them it did"
	} else if client != "" && (later != "" || isInDoubt(e.detail)) {
		text += ". Somebody had written an owner on it that isn't there, with " + client + ". Kubernetes deletes what only has such owners, but it isn't known whether it did for that one"
	} else if client != "" {
		text += ". Somebody had written an owner on it that isn't there, with " + client + ", and Kubernetes deletes what only has such owners"
	}
	if later != "" {
		text += ". An owner was also written on it with " + later + " when it was being deleted already. That doesn't say whether it was there before"
	}
	text += stillOn(e.detail)
	what := "The volume of a component"
	if isCluster {
		what = "The SGCluster of a database"
	}
	title := what + " in production was deleted, or is another one"
	if kept != "" {
		title = "Somebody deleted t" + what[1:] + " in production"
	}
	found := e.finding(notPromoted, title, text)
	found.about, found.advice = []string{name}, whoDidIt
	if e.who() != "" {
		found.advice = ""
	}
	f.add(found)
}

// addUnedited adds an object that has another content without an edit.
func addUnedited(f *findings, e *episode, where string) {
	name := e.name
	text := name + where
	if changed := e.detail("changed"); changed != "" {
		text += ": " + changed
	}
	found := e.finding(changeFailed, "The content of an object changed, and nobody edited it", text)
	found.about = []string{name}
	found.advice = "Look for changes to the kinds of chorister (SchemasMissing) at that time"
	if strings.HasPrefix(name, "ChoCluster ") {
		found.rank, found.advice = rulesOff, "What changed in dns, observability, databaseBackups or withoutAuditLog counted for nothing. chorister went by the rest. "+found.advice
	} else if strings.HasPrefix(name, "ChoDomainMembership ") {
		found.advice = "The access went on, and ended, as somebody wrote it last. " + found.advice
	} else {
		found.advice = "No path opened because of it. " + found.advice
	}
	f.add(found)
}

const ownAccountLine = "\"" + edits.Controller + "\" is somebody who used chorister's own account: chorister changes nothing in a sandbox and gives nobody access by itself.\n"

const whoDidIt = "chorister can't tell who did it, only the log of the Kubernetes API server can"

// choristerDeleted is the detail that says when chorister itself deleted the SGCluster of a database, because somebody had deleted the database.
const choristerDeleted = "choristerDeletedAt"

// askedAt is the detail that says when somebody asked to delete something.
const askedAt = "deletionAskedAt"

// writtenAfter is the detail that says who wrote an owner on something when it was being deleted already.
const writtenAfter = "ownerWrittenAfter"

// ownerDoubt is the detail that says what isn't known about the owner that something was deleted for.
const ownerDoubt = "ownerDoubt"

// isInDoubt says whether it isn't known that something was deleted for the owner of the one whom an event names. Older versions said that only in "went", or
// not at all if it was in the second in which somebody asked for the deletion: the API server notes no more than seconds.
func isInDoubt(detail func(string) string) bool {
	if detail(ownerDoubt) != "" || strings.Contains(detail("went"), "it isn't known") {
		return true
	}
	client := detail("client")
	asked, err := time.Parse(time.RFC3339, detail(askedAt))
	wrote, badTime := time.Parse(time.RFC3339, client[strings.LastIndex(client, " ")+1:])
	return err == nil && badTime == nil && !wrote.Before(asked)
}

// lost says which promotion brought what is missing, who deleted it if that is known, and when it can have gone.
func lost(who string, detail func(string) string) string {
	text := ""
	if promotion := detail("promotion"); promotion != "" {
		text = ", which promotion " + promotion + " had put there"
	}
	if by := timeIn(detail(choristerDeleted)); by != "" {
		text += ". chorister deleted it at " + by + ", because " + cmp.Or(who, "somebody") + " had deleted the database"
		if asked := timeIn(detail(askedAt)); asked != "" {
			text += " at " + asked
		}
		return text
	}
	if asked := timeIn(detail(askedAt)); asked != "" {
		text += ". " + cmp.Or(who, "Somebody") + " asked to delete it at " + asked
		if noticed := timeIn(detail("noticedAt")); noticed != "" {
			text += ", and chorister noticed at " + noticed
			if detail("state") == beingDeleted {
				text += ", when it was still there"
			}
		}
		return text
	}
	if when := whenGone(detail); when != "" {
		text += ". It went " + when
	}
	return text
}

// stillOn names the volume claims that kept the data of what is missing.
func stillOn(detail func(string) string) string {
	if claims := detail("dataStillOn"); claims != "" {
		return ". Its data was still on " + claims + " when chorister noticed"
	}
	return ""
}

// whenGone says between which times something that disappeared went.
func whenGone(detail func(string) string) string {
	switch after, before := timeIn(detail("goneAfter")), timeIn(detail("goneBefore")); {
	case after != "":
		return "between " + after + " and " + before
	case before != "":
		return "before " + before
	}
	return ""
}

// timeIn returns the time in the detail of an event, or "" if there is none.
func timeIn(detail string) string {
	t, err := time.Parse(time.RFC3339, detail)
	if err != nil {
		return ""
	}
	return at(t)
}

// findRefused adds what chorister didn't recognise as its own. It counted none of that. The
// event has the reason, also whether the key for the seals was new.
func (s *summary) findRefused(f *findings, events []audit.Record) {
	if len(events) == 0 {
		return // Maybe there is no log.
	}
	told, where := map[string]bool{}, homes{}
	for _, e := range s.earlier() {
		where.about(&e, e.Application)
	}
	for i := range events {
		e := &events[i]
		mine := where.about(e, e.Application)
		found := finding{rank: notApproved, from: e.Timestamp, until: e.Timestamp, events: []uint64{e.Seq}}
		if e.Details["account"] == edits.OwnAccount {
			own := found
			own.title = "Somebody used chorister's own account"
			own.detail = usedFor(e)
			own.about, own.advice = []string{own.detail}, "chorister never does this by itself. It takes the token of chorister's pod. "+whoDidIt
			f.add(own)
		}
		_, name, _ := strings.Cut(e.Resource, "/")
		switch e.Action {
		case "PromotionApprovalRefused":
			found.title = "An approval that chorister did not count"
			found.detail = fmt.Sprintf("in the name of %s in request %s. The reason: %s", e.Details["named"], name, e.Details["reason"])
		case "PromotionRejectionRefused":
			found.title = "A rejection that chorister did not count"
			found.detail = fmt.Sprintf("in the name of %s in request %s, which ended as failed. The reason: %s", e.Details["named"], name, e.Details["reason"])
		case actionInForceRefused:
			found.title = "Nothing trustworthy said any more what was approved in an application"
			claims := e.Details["claims"]
			if strings.HasPrefix(claims, "{") {
				claims = "what \"claims\" has in the event" // It can be the whole application.
			}
			found.detail = fmt.Sprintf("The status of %s said that this is approved: %s. chorister closed all links of the application. The reason: %s", e.Resource, claims, strings.TrimSuffix(e.Details["reason"], "."))
			if why := s.whyRefused(e); why != "" {
				found.detail += ". " + why
			}
			if mine {
				found.detail += ". Part 2 says which rules held after that, and who approved easier ones"
				found.look = []string{"part 2"}
			}
			found.about, found.advice = []string{e.Resource}, whoDidIt
		case actionOpeningIgnored, actionRejectionIgnored:
			found.title = "An approval that chorister did not count"
			if e.Action == actionRejectionIgnored {
				found.title = "A rejection that chorister did not count"
			}
			found.detail = fmt.Sprintf("in the name of %s in request %s. The reason: %s", cmp.Or(e.Details["named"], e.Actor), e.Details[ofRequest], e.Details["reason"])
		case "AuditEventsRefused":
			found.title = "Events that chorister did not take into the audit log"
			found.detail = fmt.Sprintf("in %s, %s. The reason: %s", e.Resource, e.Details["claimed"], e.Details["reason"])
		case actionEditorsRefused:
			found.title = "The list of who changed a sandbox was not as chorister wrote it"
			found.detail = fmt.Sprintf("%s named %s. Somebody can have taken a name out, and those can't approve a promotion from there. Until one is completed, requests name \"unknown\" too, "+
				"and each approval has a remark about it. The reason: %s", e.Resource, cmp.Or(e.Details["claimed"], "nobody"), e.Details["reason"])
			found.about, found.advice = []string{e.Resource}, whoDidIt
		case "NamespaceSeenAgain":
			f.doubt(notComparedTitle, fmt.Sprintf("namespace %s: from %s to %s chorister looked at nothing in it, because it didn't say that it belonged to the application. "+
				"So a change of anything in it in that time can be missing in the audit log and in this summary", e.Details["namespace"], cmp.Or(timeIn(e.Details["from"]), "a time that nobody knows"), at(e.Timestamp)), eventNumbers(found.events))
			continue
		case "NamespaceRefused":
			if e.Details["left"] == "" {
				continue // For as long as it is so, findNotCompared says it. NamespaceSeenAgain is about the time when it is over.
			}
			f.doubt(notComparedTitle, e.Details["reason"]+". Then its domain or the application went, and chorister left the namespace as it is. It didn't look at anything in it any more, "+
				"so a change in it, and what became of it, is missing in the audit log and in this summary", eventNumbers(found.events))
			continue
		case "DomainNamespaceGone":
			found.rank = notPromoted
			found.title = "The namespace of a domain was deleted, and not by chorister"
			found.detail = e.Details["namespace"] + ", with everything in it" + lost("", func(name string) string { return e.Details[name] })
			found.about, found.advice = []string{e.Details["namespace"]}, whoDidIt
		case actionApplicationGone:
			if !mine {
				continue
			}
			found.rank = notPromoted
			found.title = "An application with this name was deleted, and not by chorister"
			found.detail = e.Resource + lost("", func(name string) string { return e.Details[name] }) +
				". What it had in the cluster, such as its namespaces, may still be there, and chorister didn't look after it any more"
			found.about, found.advice = []string{e.Resource}, whoDidIt
		case "ApplicationRecordRefused":
			found.title = "The end of the audit log that chorister keeps, with its list of applications, was changed, and not by chorister"
			claimed := e.Details["claimed"]
			had := "the list of applications was empty"
			if strings.Contains(claimed, ", ") {
				had = "the list had only the applications " + claimed
			} else if claimed != "" {
				had = "the list had only the application " + claimed
			}
			found.detail = had + ". chorister made a new one of those that were there. One that somebody took away before that can be missing in the log. The reason: " + e.Details["reason"]
			found.about, found.advice = []string{e.Resource}, whoDidIt
		case "DomainNamespaceDeleted", "ArchivedComponentDeleted":
			databases := e.Details["withoutBackup"]
			if databases == "" && e.Details["lastBackup"] == "" {
				continue
			}
			found.rank = changeFailed // Data is lost, but nobody has more access by that.
			went := ". What went is " + cmp.Or(e.Details["component"], "namespace "+e.Details["namespace"])
			who := ""
			if e.Details[actorUnknown] == "" {
				who = e.Actor
			}
			if asked, err := time.Parse(time.RFC3339, e.Details["deletionAskedAt"]); err == nil {
				found.from = asked // It went between that and the event.
				went += lost(who, func(name string) string { return e.Details[name] })
			} else if who != "" {
				went += ", deleted by " + who
			}
			if databases == "" {
				found.title = "Production data was deleted, and its last backup is in the bucket"
				found.detail = "database " + e.Details["lastBackup"] + went
				break
			}
			found.title = "Production data was deleted without a last backup"
			found.detail = "database " + databases + went
			if last := e.Details["lastBackup"]; last != "" {
				found.detail += ". These backups are in the bucket: database " + last
			}
		case "SandboxNamespaceGone":
			found.rank = changeFailed // It is no production, and nobody has more access by that.
			found.title = "The namespace of a sandbox was deleted, and not by chorister"
			found.detail = e.Details["namespace"] + ", with everything in it"
			if owner := e.Details["owner"]; owner != "" {
				found.detail = e.Details["namespace"] + " of " + owner + ", with everything in it"
			}
			found.detail += lost("", func(name string) string { return e.Details[name] })
			found.about, found.advice = []string{e.Details["namespace"]}, whoDidIt
		case "CiliumSettingsRefused":
			found.rank = pathOpen // Without policies in force everything is open.
			found.title = "A note about the settings of Cilium that chorister did not go by"
			found.detail = fmt.Sprintf("in %s, %s. The reason: %s", e.Resource, e.Details["claimed"], e.Details["reason"])
		case "ClusterRecordRefused", "ClusterRecordMissing":
			if isSetup(s.all, e) {
				continue // There was nothing yet that somebody could have changed.
			}
			told["AdmissionRulesRecorded"], told["WebhooksRecorded"], told["SchemasRecorded"] = true, true, true
			found.rank = rulesOff
			found.title = "What chorister had on record about its rules and webhooks can't be relied on"
			found.detail, found.noStart, found.gap = neverKnown(e), true, s.gap(ofRules, nil)
			if end := s.clusterDeletedBefore(e); end != nil {
				found.title = "The ChoCluster was deleted, and with it what chorister had on record about its rules and webhooks"
				found.from, found.noStart = end.Timestamp, false
				if asked, err := time.Parse(time.RFC3339, end.Details["deletedAt"]); err == nil {
					found.from = asked // chorister may have been down when somebody deleted it.
				}
				found.events = append(found.events, end.Seq)
				found.detail = fmt.Sprintf("%s by %s. chorister had none until there was a new one, %s. So nobody can tell whether the rules and webhooks were off in that time",
					end.Resource, end.Actor, e.Resource)
			}
		case "AdmissionRulesRecorded", "WebhooksRecorded", "SchemasRecorded":
			// A new record always comes with these.
			if again := told[e.Action]; again || isSetup(s.all, e) {
				told[e.Action] = false
				continue
			}
			found.rank = rulesOff
			what := strings.TrimSuffix(e.Action, "Recorded")
			found.title = "chorister had its rules on record only from then on"
			switch what {
			case ofWebhooks:
				found.title = "chorister had its webhooks on record only from then on"
			case ofSchemas:
				found.title = "chorister had its own kinds on record only from then on"
			}
			found.detail, found.noStart, found.gap = neverKnown(e), true, s.gap(what, nil)
		default:
			continue
		}
		f.add(found)
	}
}

// usedFor says what somebody did with chorister's own account.
func usedFor(e *audit.Record) string {
	if verb := componentVerbs[e.Action]; verb != "" {
		return fmt.Sprintf("%s %s in %s", verb, e.Resource, e.Namespace)
	}
	what := strings.ToLower(words(e.Action))
	switch d := e.Details; {
	case d["identity"] != "":
		what += fmt.Sprintf(", %s as %s", d["identity"], d["role"])
	case d["owner"] != "":
		what += ", owner " + d["owner"]
	case d["changed"] != "":
		what += ", " + d["changed"]
	}
	what = fmt.Sprintf("%s (%s)", e.Resource, what)
	if e.Domain != "" {
		what += " in domain " + e.Domain
	}
	return what
}

// clusterDeletedBefore returns the deletion of the ChoCluster if that is why a new one has no
// record. "chorister uninstall" and "chorister setup" leave this.
func (s *summary) clusterDeletedBefore(missing *audit.Record) *audit.Record {
	if missing.Action != "ClusterRecordMissing" {
		return nil
	}
	var last *audit.Record
	records := s.c.log.Records()
	for i := range records {
		if records[i].Seq >= missing.Seq {
			break
		}
		if strings.HasPrefix(records[i].Resource, "ChoCluster/") {
			last = &records[i]
		}
	}
	if last == nil || last.Action != "ClusterDeleted" || last.Unsure || last.Unproven {
		return nil
	}
	return last
}

func (e *episode) beganBefore(end *audit.Record) bool {
	return end == nil || e.first == nil || !e.first.Timestamp.After(end.Timestamp)
}

// maxSilence is how old the last sign of the controller may be. It saves one an hour.
const maxSilence = 2 * time.Hour

// findUnsure adds what the controller couldn't find out, or may not have looked at lately.
const stillLooks = "Whether chorister still looks after the application"

// Access and the checks were compared for the bundle, the rest is only known from it.
func (s *summary) findUnsure(f *findings) {
	if s.c.declared == nil {
		return // This is a finding already.
	}
	status := &s.c.declared.Application.Status
	conditions := slices.Clone(status.Conditions)
	for i := range s.c.declared.Sandboxes {
		conditions = append(conditions, s.c.declared.Sandboxes[i].Status.Conditions...)
	}
	for _, c := range conditions {
		if c.Status == metav1.ConditionUnknown && slices.Contains([]string{"RightsFromMemberships", "AsPromoted", "PodsFromComponents", "LimitsFromChorister", "NetworkIsolated"}, c.Type) {
			f.doubtPath("Whether there is something that did not come from chorister", c.Message)
		}
	}
	const title = stillLooks
	const about = "Without it, nobody notices rights that no membership gives and components that nobody promoted"
	if status.Rules == nil {
		f.doubtPath(title, "it has not compared anything yet. "+about)
	} else if status.Access == nil { // The first comparison takes a minute or two.
		return
	} else if last := status.Access.CheckedAt.Time; last.Sub(s.m.CollectedAt) > maxSilence {
		f.doubtPath(title, "nobody knows when it gave its last sign of life: its status names "+at(last)+", which was still to come. "+about)
	} else if last.Before(s.m.CollectedAt.Add(-maxSilence)) {
		f.doubtPath(title, "its last sign of life is from "+at(last)+", and there should be one every hour. "+about)
	}
}

// neverKnown says that nobody can tell what was before an event about what is on record.
func neverKnown(e *audit.Record) string {
	since := " before that"
	if right, err := time.Parse(time.RFC3339, e.Details["notBefore"]); err == nil {
		since = " since " + at(right) + ", when it last saw them in force"
	}
	return fmt.Sprintf("in %s. The reason: %s. So nobody can tell whether they were off%s", e.Resource, e.Details["reason"], since)
}

// protected names what each rule protects in the namespaces of an application, in the order
// of the text.
var protected = []struct{ rule, objects string }{
	{"chorister-network-policies", "network policies, Ingresses and routes"},
	{"chorister-rights", "Roles, RoleBindings, Secrets and pods with a service account"},
	{"chorister-namespaces", "the namespaces themselves, with their labels, and whether one was deleted and made again"},
	{"chorister-promotions", "components, such as ChoCompute and ChoDatabase"},
	{"chorister-components", "Deployments, jobs and pods"},
	{"chorister-volumes", "PersistentVolumeClaims, and whether one was deleted and made again"},
	{"chorister-parts", "Secrets, ConfigMaps and SGClusters, and whether an SGCluster was deleted and made again"},
	{"chorister-services", "Services and their endpoints"},
	{"chorister-connections", "pods, though a shell in one leaves no trace there"},
	{"chorister-schemas", "what every declaration of chorister says, because its kinds could be changed"},
	{"chorister-declarations", "whether an application, ChoNetwork, membership, sandbox or request has an owner that somebody wrote, because Kubernetes deletes it when that one is gone"},
	{"chorister-monitoring", "the metrics of its components, because somebody could pose as the collector"},
	{ownNamespaceRule, ""}, // not in the namespaces of an application
}

// What a gap can be about, as the events about it begin.
const (
	ofRules    = "AdmissionRules"
	ofWebhooks = "Webhooks"
	ofSchemas  = "Schemas"
)

const ownNamespaceRule = "chorister-own-namespace"

// gap is a time in which chorister's own protection was off, or may have been.
type gap struct {
	application string
	gone        bool   // the application, so that nobody can look at it any more
	what        string // of..., as above
	// rules are the names of those that were off, none for all of them and the webhooks.
	rules []string
}

func (s *summary) gap(what string, rules []string) *gap {
	if slices.ContainsFunc(rules, func(rule string) bool {
		return !slices.ContainsFunc(protected, func(p struct{ rule, objects string }) bool { return p.rule == rule })
	}) {
		rules = nil // One that nobody can place may have protected anything.
	}
	return &gap{application: s.m.Application, gone: s.m.Deleted != nil, what: what, rules: rules}
}

// and is what both gaps together left open. g may be nil.
func (g *gap) and(other *gap) *gap {
	if g == nil {
		return other
	}
	both := &gap{application: g.application, gone: g.gone, what: g.what}
	if len(g.rules) > 0 && len(other.rules) > 0 {
		both.rules = slices.Concat(g.rules, other.rules)
	}
	return both
}

// protects says of each rule that was off what it protects.
func (g *gap) protects() (lines []string) {
	for _, p := range protected {
		if len(g.rules) == 0 || slices.Contains(g.rules, p.rule) {
			lines = append(lines, p.rule+": "+cmp.Or(p.objects, "everything in chorister's own namespace"))
		}
	}
	return lines
}

// advice says what a gap means, and which objects somebody has to look at because of it.
func (g *gap) advice(over bool) string {
	text := "An administrator could change things in that time without a record"
	if !over {
		text = "Until they are all back, an administrator can change things without a record"
	}
	if g.gone {
		return text + ". The application is gone, so nobody can look any more whether somebody did"
	}
	own := fmt.Sprintf("the application %s, its memberships, sandboxes, ChoNetworks and promotion requests, with their status", g.application)
	const compare = ". Also compare production with the promotions in the audit log: the status of the application says what has to be there, so whoever changed that could hide that something is missing"
	switch g.what {
	case ofWebhooks:
		return text + ". Look at " + own + compare
	case ofSchemas:
		text = "In that time, chorister may have read objects with values that nobody wrote, or without some that somebody wrote"
		if !over {
			text = "Until they are, chorister may read objects with values that nobody wrote, or without some that somebody wrote"
		}
		return text + ". What was saved meanwhile keeps them. Look at " + own + ", and at the components in production and in the sandboxes, such as ChoCompute, for values that nobody knows" + compare
	}
	var places, objects []string
	for _, p := range protected {
		if len(g.rules) > 0 && !slices.Contains(g.rules, p.rule) {
			continue
		}
		if p.rule == ownNamespaceRule {
			places = append(places, "everything in chorister's own namespace")
		} else {
			objects = append(objects, p.objects)
		}
	}
	if len(objects) > 0 {
		places = slices.Insert(places, 0, fmt.Sprintf("these in the namespaces of %s: %s", g.application, strings.Join(objects, "; ")))
	}
	if len(g.rules) == 0 {
		places = slices.Insert(places, 0, own)
	}
	text += ". Look at " + strings.Join(places, ". Also at ")
	if len(g.rules) == 0 {
		text += compare
	}
	return text + ". By itself, chorister only reports network policies, RoleBindings, components, their volumes and database clusters that differ there now, and namespaces that were deleted, not the rest, and not what was undone before it looked"
}

// findNodeNetwork says which programs no network policy holds for. Every cluster has some, so
// that isn't wrong by itself, but a new one is worth a look.
func (s *summary) findNodeNetwork(f *findings) {
	if s.c.access == nil || len(s.c.access.OnNodeNetwork) == 0 {
		return
	}
	line := fmt.Sprintf("Programs on the network of a machine get past the network rules: each reaches every pod on its machine, also one of this application. "+
		"There are now %s (see part 2)", text(countPlaces(s.c.access.OnNodeNetwork)))
	var seen []string
	if s.c.log != nil {
		for _, e := range s.events() {
			if e.Action != "NodeNetworkPodsFound" {
				continue
			}
			name := text(e.Details["workload"])
			if e.Details["changed"] != "" {
				name += ", with other programs than before"
			}
			seen = append(seen, fmt.Sprintf("%s (event %d)", name, e.Seq))
		}
	}
	if len(seen) > 0 {
		line += ". First seen in the period: " + some(seen, 10)
	}
	f.setup = append(f.setup, line)
}

// findRulesOff tells the rules that somebody took away from those that weren't there yet.
func (s *summary) findRulesOff(f *findings, e *episode, what string) {
	rules := "The rules that let only chorister change the network, access and production"
	still, before := " are not all in force", " were not all in force"
	switch what {
	case ofWebhooks:
		rules = "The webhooks that check every change of applications, memberships and requests"
	case ofSchemas:
		rules = "The kinds of chorister, which say what its objects can say,"
		still, before = " are not all as chorister ships them", " were not all as chorister ships them"
	}
	if e.end != nil && isSetup(s.all, e.end) {
		f.setup = append(f.setup, fmt.Sprintf("%s were installed at %s, before there was any application (see %s). Until then everybody with rights in the cluster could change these",
			rules, at(e.end.Timestamp), eventNumbers(e.events)))
		return
	}
	names := []string{}
	name := func(problems []string) (new []string) {
		before := len(names)
		for _, problem := range problems {
			// "ValidatingAdmissionPolicyBinding chorister-rights is missing"
			if words := strings.Fields(problem); strings.Contains(problem, "ENABLE_WEBHOOKS") {
				names = append(names, "all of them, because chorister was started without them")
			} else if len(words) > 1 && !slices.Contains(names, words[1]) {
				names = append(names, words[1])
			}
		}
		return names[before:]
	}
	now, back := e.problemsNow()
	off := name(now)
	again := name(back)
	title := rules + still
	if e.ended() || s.m.Deleted != nil {
		title = rules + before
	}
	text := some(off, len(off))
	if len(again) > 0 {
		text += ". These were off too, and are right again: " + some(again, len(again))
	}
	with := e.changedWith()
	found := e.finding(rulesOff, title, text)
	found.detail += with
	found.about, found.gap = names, s.gap(what, names)
	e.asTold(&found)
	f.add(found)
}

// asTold takes over the times that the events give, if they do: chorister can notice later, for instance because it wasn't
// running.
func (e *episode) asTold(found *finding) {
	told := func(event *audit.Record, key string) time.Time {
		if event == nil {
			return time.Time{}
		}
		t, _ := time.Parse(time.RFC3339, event.Details[key])
		return t
	}
	end := cmp.Or(e.end, e.waits)
	if until := told(end, "until"); !until.IsZero() {
		found.until, found.noEnd = until, false
	} else if end != nil && end.Details[untilUnknown] != "" {
		found.noEnd = true
		found.detail += ". It was over when chorister looked at " + at(found.until) + ", and nothing says since when"
	}
	if from := told(e.first, "from"); !from.IsZero() {
		found.from, found.noStart = from, false
	} else if right := told(e.first, "notBefore"); !right.IsZero() {
		found.from, found.noStart = found.until, true
		found.detail += ". Nobody knows since when: chorister was not running then. It had last put them on record as right at " + at(right)
	}
	if !found.until.IsZero() && found.from.After(found.until) {
		found.from = found.until // Both are whole seconds.
	}
}

const ownRightsMissing = "OwnRightsMissing"

// findHindered says when chorister couldn't do all of its work, because somebody took from it what it needs. That opens
// nothing, but nobody can rely on it for that time.
func (s *summary) findHindered(f *findings, e *episode, found string) {
	over := e.ended() || s.m.Deleted != nil
	title := map[bool]string{false: "chorister doesn't have all the rights that it needs for its work", true: "chorister didn't have all the rights that it needs for its work"}[over]
	how, advice := hindered, "Nothing opens because of that, but for that time nobody can rely on chorister for what is named here: it may have closed something late, or missed something"
	if found != ownRightsMissing {
		title = map[bool]string{false: "The Service of chorister's webhooks doesn't lead only to chorister", true: "The Service of chorister's webhooks didn't lead only to chorister"}[over]
		how, advice = changeFailed, "The API server trusts only the certificate of chorister. So changes of applications, memberships and requests were refused if another server was asked, "+
			"unless that had the key in the Secret chorister-webhook-cert. Who deleted a volume claim then isn't on record"
	}
	now, back := e.problemsNow()
	text := strings.Join(now, "; ")
	if len(back) > 0 {
		text += ". This was wrong too, and is right again: " + strings.Join(back, "; ")
	}
	with := e.changedWith()
	one := e.finding(how, title, text)
	one.detail += with
	one.advice = advice + ". " + whoDidIt // Without what it is about, together says what the first was.
	e.asTold(&one)
	if e.first != nil && e.first.Details["from"] == "" && e.first.Details["reason"] != "" {
		one.noStart = true
		one.detail += ". It was like this already when chorister started, so it can have begun earlier"
	} else if e.first != nil {
		if right := timeIn(e.first.Details["notBefore"]); right != "" {
			one.detail += ". chorister saw it when it looked, and still had all of them at " + right
		}
	}
	f.add(one)
}

// isSetup says whether everything up to an event was about a cluster that chorister had
// just been told of. Nobody can say that if the log doesn't begin with that.
func isSetup(events []audit.Record, end *audit.Record) bool {
	created := false
	for i := range events {
		created = created || events[i].Action == "ClusterCreated" && !events[i].Unsure && !events[i].Unproven
		if events[i].Seq == end.Seq {
			return created
		}
		if events[i].Application != "" {
			return false
		}
	}
	return false
}

// rankOfMade says how bad it is that somebody changed something of this kind that chorister made.
func rankOfMade(kind string) rank {
	switch kind {
	case "ResourceQuota", "LimitRange", "ChoCluster", "ChoApplication", "ChoNetwork", "ChoDomainMembership", "ChoSandbox", "ChoPromotionRequest", "ChoOpeningRequest":
		return changeFailed
	case "Role", "RoleBinding", "Secret":
		return otherRights
	case "ConfigMap": // The end of the audit log.
		return hindered
	}
	return pathOpen // A network rule, or the Pod Security level of a namespace: a pod on the network of its node gets round every rule.
}

// atOnce is how long it can take to put something right at once.
const atOnce = 5 * time.Second

// findChanges finds changes of what chorister wrote, with this action. Those within a minute are
// one: whoever changes the rules of the whole application leaves an event for each domain.
func (s *summary) findChanges(f *findings, events []audit.Record, action, title string) {
	var last *finding
	var changed, domains, said, with []string
	repaired, repeated := true, again{}
	var took time.Duration // the longest from the last change until it was right again: Kubernetes keeps only the last time of each client
	timed := true          // the log has that for all of them
	flush := func() {
		if last == nil {
			return
		}
		what := some(changed, 2)
		switch len(domains) {
		case 0:
		case 1:
			what += " in domain " + domains[0]
		default:
			what += " in the domains " + some(domains, 3)
		}
		switch what += ". chorister put this right"; {
		case !repaired:
			what += ", but not all of it at once"
		case timed && took <= atOnce:
			what += " at once after the last change"
		case timed:
			what += " within " + duration(took) + " of the last change"
		}
		if repeated.times > 0 {
			what += ". " + repeated.String()
		}
		if len(said) > 0 {
			what += ". As it was changed, " + some(said, 2)
		}
		if len(with) > 0 {
			what += ". Changed with " + clientNames(with)
		}
		last.detail, last.about, last.again = what, changed, repeated
		f.add(*last)
		last, changed, domains, said, with, repaired, repeated = nil, nil, nil, nil, nil, true, again{}
		took, timed = 0, true
	}
	for i := range events {
		e := &events[i]
		if e.Action != action {
			continue
		}
		if last != nil && e.Timestamp.Sub(last.until) > time.Minute {
			flush()
		}
		if last == nil {
			last = &finding{rank: changeFailed, title: title, from: e.Timestamp}
			if from, _ := time.Parse(time.RFC3339, e.Details["from"]); !from.IsZero() && from.Before(last.from) {
				last.from = from
			}
		}
		// An event about many of the same is as late as the log takes one, and a deletion has no time.
		if from, err := time.Parse(time.RFC3339, e.Details["from"]); err != nil || e.Details["repeated"] != "" {
			timed = false
		} else {
			took = max(took, e.Timestamp.Sub(from))
		}
		if client := e.Details["client"]; client != "" {
			with = append(with, strings.Split(client, "; ")...)
		}
		if clients := e.Details[repeatedClients]; clients != "" {
			with = append(with, strings.Split(clients, "; ")...)
		}
		last.until = e.Timestamp
		last.events = append(last.events, e.Seq)
		repeated = repeated.and(e.Details["repeated"])
		for change := range strings.SplitSeq(e.Details["changed"], "; ") {
			what, then, _ := strings.Cut(change, ". ")
			for _, verb := range []string{" was changed", " was deleted", " was added", " was not as declared", " is gone", " was there", " was replaced"} {
				what, _, _ = strings.Cut(what, verb)
			}
			if strings.Contains(then, "changed it back") {
				what += " (changed back by whoever wrote there)"
			}
			kind, name, _ := strings.Cut(what, " ")
			if e.Details["altered."+kind+"."+name[strings.Index(name, "/")+1:]] == "metadata.ownerReferences" {
				what += " (somebody wrote an owner there, and Kubernetes deletes it when all its owners are gone"
				if e.Details[ownerDoubt] != "" {
					what += ", and it isn't known for whose it did"
				}
				what += ")"
			}
			if strings.Contains(then, "could not") || strings.Contains(then, "changed it again") || strings.Contains(then, "chorister leaves it") ||
				strings.Contains(then, "Another key is there") {
				repaired = false
			}
			changed = append(changed, what)
			last.rank = min(last.rank, rankOfMade(kind))
			if opened := opens(what, e.Details["found."+kind+"."+name[strings.Index(name, "/")+1:]]); opened != "" {
				said = append(said, what+" "+opened)
			}
		}
		if e.Domain != "" && !slices.Contains(domains, e.Domain) {
			domains = append(domains, e.Domain)
		}
	}
	flush()
}

// opens says in words what the policy in an event opened.
func opens(policy, found string) string {
	o := &unstructured.Unstructured{}
	if json.Unmarshal([]byte(found), &o.Object) != nil || o.Object == nil {
		return "" // The text was too long for the event.
	}
	kind, name, _ := strings.Cut(policy, " ")
	namespace, name, namespaced := strings.Cut(name, "/")
	if !namespaced {
		namespace, name = "", namespace
	}
	o.SetKind(kind)
	o.SetNamespace(namespace)
	o.SetName(name)
	return access.Opens(o)
}

// opens says what the policy in the event opened. The event says it itself if the policy had no room there.
func (e *episode) opens() string {
	return cmp.Or(opens(e.name, e.detail("found")), e.detail("opens"))
}

const (
	// maxSaid, maxNamesShown and maxValueShown are how many characters of what an event says are in the summary.
	maxSaid       = 1000
	maxNamesShown = 2000
	maxValueShown = 300
	// maxShown is how many values are there. The first ones decide what runs.
	maxShown = 10
)

// start returns the first characters of a text, and where the rest is.
func (e *episode) start(text string, most int) string {
	all := []rune(text)
	if len(all) <= most {
		return text
	}
	where := "the audit log"
	if e.last != nil {
		where = fmt.Sprintf("event %d", e.last.Seq)
	}
	return fmt.Sprintf("%s... (%d characters more in %s)", string(all[:most]), len(all)-most, where)
}

// alteredValue is what a field that somebody changed said and says, as JSON.
type alteredValue struct{ Field, Was, Is string }

// became says what the fields said and say.
func (e *episode) became(values []alteredValue) string {
	texts := make([]string, 0, maxShown)
	for _, v := range values[:min(len(values), maxShown)] {
		text := v.Field + " was " + e.start(v.Was, maxValueShown) + " and became " + e.start(v.Is, maxValueShown)
		if v.Was == "" { // chorister doesn't know
			text = v.Field + " became " + e.start(v.Is, maxValueShown) // It can be another one by now.
		}
		texts = append(texts, text)
	}
	if len(texts) == 0 {
		return ""
	}
	text := ". " + strings.Join(texts, "; ")
	if more := len(values) - maxShown; more > 0 {
		text += fmt.Sprintf("; and %d more values in the audit log", more)
		if e.last != nil {
			text += fmt.Sprintf(" (event %d)", e.last.Seq)
		}
	}
	return text
}

// rights says in words whom the RoleBinding in the event gives which role.
func (e *episode) rights() string {
	found := rightsIn(e.detail("found"))
	if found == nil {
		return ""
	}
	names := []string{}
	for _, subject := range found.Subjects {
		names = append(names, subject.Name)
	}
	text := fmt.Sprintf(" gives %s the role %s", some(names, 3), found.RoleRef.Name)
	if rules := string(found.Rules); strings.HasPrefix(rules, "[") {
		text += ", which allows " + e.start(rules, maxSaid)
	}
	changes := []string{}
	for _, change := range e.changedRights() {
		changes = append(changes, change.text)
	}
	if len(changes) > 0 {
		text += ". " + strings.Join(changes[:min(len(changes), maxChangesSaid)], "; ")
		if more := len(changes) - maxChangesSaid; more > 0 {
			text += fmt.Sprintf("; and %d more changes in the audit log", more)
		}
	}
	if e.first != nil {
		if made := timeIn(e.first.Details["made"]); made != "" {
			text += ". The RoleBinding itself is from " + made + ". The cluster says only that it gives these rights since the time here at the latest"
		}
	}
	return text
}

// maxChangesSaid is how many changes of who has rights a finding names.
const maxChangesSaid = 10

type rightsFound struct {
	RoleRef  struct{ Name string }
	Subjects []rightsOf
	Rules    json.RawMessage
}

type rightsOf struct{ Kind, Namespace, Name string }

// rightsIn reads what an event says that a RoleBinding gives. It returns nil if that isn't there, or had no room.
func rightsIn(text string) *rightsFound {
	var found struct{ Spec rightsFound }
	if json.Unmarshal([]byte(text), &found) != nil || len(found.Spec.Subjects) == 0 {
		return nil
	}
	return &found.Spec
}

type rightsChange struct {
	seq  uint64
	text string
}

// changedRights says who got rights from a RoleBinding later than others, and who lost them. Otherwise whoever was added last would
// seem to have had them from the first day, and whoever had them until then never.
func (e *episode) changedRights() (changes []rightsChange) {
	for i, r := range e.states[min(1, len(e.states)):] {
		before, now := rightsIn(e.states[i].Details["found"]), rightsIn(r.Details["found"])
		if before == nil && now == nil {
			continue // It isn't about rights.
		}
		since := r.Timestamp
		if from, _ := time.Parse(time.RFC3339, r.Details["from"]); !from.IsZero() && from.Before(since) {
			since = from
		}
		say := func(what string) {
			changes = append(changes, rightsChange{r.Seq, fmt.Sprintf("%s at %s (event %d)", what, at(since), r.Seq)})
		}
		if before == nil || now == nil {
			say("something that one of the events has no room for was changed")
			continue
		}
		for _, one := range now.Subjects {
			if !slices.Contains(before.Subjects, one) {
				say(one.Name + " was added")
			}
		}
		for _, one := range before.Subjects {
			if !slices.Contains(now.Subjects, one) {
				say(one.Name + " was taken out")
			}
		}
		if !bytes.Equal(before.Rules, now.Rules) {
			say("what the role allows was changed")
		}
	}
	return changes
}

// leads says where an EndpointSlice leads, and who wrote it as far as that is known.
func (e *episode) leads() string {
	var found struct {
		Spec struct{ Service, LeadsTo, WrittenWith string }
	}
	if json.Unmarshal([]byte(e.detail("found")), &found) != nil || found.Spec.LeadsTo == "" {
		return ""
	}
	text := fmt.Sprintf(" leads a part of what is for Service %s to %s", found.Spec.Service, found.Spec.LeadsTo)
	if found.Spec.WrittenWith != "" {
		text += ". It was written with " + found.Spec.WrittenWith
	}
	return text
}

// runs says what the event about a pod knows of it.
func (e *episode) runs() string {
	var found struct {
		Spec struct {
			Image, Account, Why string
			Since               time.Time
			Values              []alteredValue
			Runs                json.RawMessage
		}
	}
	if json.Unmarshal([]byte(e.detail("found")), &found) != nil || found.Spec.Image == "" {
		return ""
	}
	text := fmt.Sprintf(" runs %s as account %s since %s: %s", found.Spec.Image, found.Spec.Account, at(found.Spec.Since), found.Spec.Why)
	if len(found.Spec.Values) > 0 {
		return text + e.became(found.Spec.Values)
	}
	if len(found.Spec.Runs) > 0 {
		text += ". It says " + e.start(string(found.Spec.Runs), maxSaid)
	}
	return text
}

// pathGroup is all undeclared paths with one cause.
type pathGroup struct {
	cause    string
	from, to []string
	ports    []string
	limited  bool
	since    *difference // the event about it, if there is one
}

func (g *pathGroup) add(r *access.Row) {
	for _, part := range []struct {
		names *[]string
		name  string
	}{{&g.from, r.From}, {&g.to, r.To}, {&g.ports, ports(r)}} {
		if !slices.Contains(*part.names, part.name) {
			*part.names = append(*part.names, part.name)
		}
	}
	g.limited = g.limited || len(r.Only) > 0
}

// widest puts the names first that stand for the most people.
func widest(names []string) []string {
	return slices.SortedStableFunc(slices.Values(names), func(a, b string) int { return cmp.Compare(weight(a), weight(b)) })
}

// narrowest is the weight of a single place.
const narrowest = 3

func weight(name string) int {
	switch {
	case name == "anywhere":
		return 0
	case strings.HasPrefix(name, "the internet"):
		return 1
	case strings.HasPrefix(name, "any other namespace"):
		return 2
	}
	return narrowest
}

func (g *pathGroup) words(verb string) string {
	line := some(widest(g.from), 3) + " " + verb + " " + some(widest(g.to), 3)
	if len(g.ports) > 1 {
		return line + ", several ports"
	}
	if line += ", " + g.ports[0]; g.limited {
		line += ", in part only for some requests"
	}
	return line
}

const notDeclaredTitle = "Open, but nobody declared it"

// byStrays gives an open path the times of the policies of others that opened it. If one let it out and another
// one in, it was open while both were there.
func (s *summary) byStrays(found *finding, by []stray) {
	var from, until time.Time // when the last one came that it took, and the first of them went
	unsure := false
	for _, way := range []string{"lets in ", "lets out to ", ""} {
		var first, last time.Time
		var some, noStart, stays bool
		for _, one := range by {
			found.events = append(found.events, one.episode.events...)
			if said := ". " + one.alike; one.alike != "" && !strings.Contains(found.detail, said) {
				found.detail += said
			}
			if way == "" && one.opens != "" || !strings.Contains(one.opens, way) {
				continue
			}
			some, noStart, stays = true, noStart || one.noStart, stays || one.until.IsZero()
			if first.IsZero() || one.from.Before(first) {
				first = one.from
			}
			if one.until.After(last) {
				last = one.until
			}
		}
		if !some {
			continue
		}
		if unsure = unsure || noStart; first.After(from) {
			from = first
		}
		if !stays && (until.IsZero() || last.Before(until)) {
			until = last
		}
	}
	if from.Before(s.life.began) {
		from = s.life.began // Nothing of the application was there before.
	}
	if found.noStart = unsure; unsure {
		found.from = time.Time{}
	} else if found.from.IsZero() || from.Before(found.from) {
		found.from = from
	}
	if !until.IsZero() && !found.until.IsZero() && until.Before(found.until) {
		found.until = until
	}
	if !found.until.IsZero() && found.from.After(found.until) {
		found.from = found.until
	}
	for i := range s.strays {
		if slices.ContainsFunc(by, func(one stray) bool { return one.episode == s.strays[i].episode }) {
			s.strays[i].told = true
		}
	}
}

// reasons names policies, with what those of others let through.
func reasons(policies []string, by []stray) string {
	for i, policy := range policies {
		if j := slices.IndexFunc(by, func(s stray) bool { return s.policy == policy }); j >= 0 && by[j].opens != "" {
			policies[i] += ", which " + by[j].opens
		}
	}
	return strings.Join(policies, ", and ")
}

func (s *summary) findPaths(f *findings) {
	m := s.c.access
	strays := slices.DeleteFunc(slices.Clone(s.strays), func(s stray) bool { return s.ended() })
	if m == nil {
		for _, stray := range strays {
			stray.finding.detail += ". Which paths that opens is not known"
			f.add(stray.finding)
		}
		return
	}
	var open, unclear, closed []*pathGroup
	group := func(groups *[]*pathGroup, cause string, r *access.Row) {
		i := slices.IndexFunc(*groups, func(g *pathGroup) bool { return g.cause == cause })
		if i < 0 {
			i = len(*groups)
			*groups = append(*groups, &pathGroup{cause: cause})
		}
		(*groups)[i].add(r)
		for _, d := range s.differences {
			if d.end == nil && d.explains(r) {
				(*groups)[i].since = d
			}
		}
	}
	for i := range m.Rows {
		r := &m.Rows[i]
		switch r.Verdict {
		case access.NotDeclared:
			// The policies of others are the cause, not those of chorister at the other end.
			causes := slices.DeleteFunc(allInLog(r.AllowedBy), func(policy string) bool {
				return !slices.ContainsFunc(strays, func(s stray) bool { return s.policy == policy })
			})
			if len(causes) == 0 {
				causes = []string{strings.Join(r.AllowedBy, " and ")}
				if r.Why != "" {
					causes[0] = strings.TrimPrefix(causes[0]+", "+r.Why, ", ")
				}
			}
			group(&open, strings.Join(causes, " and "), r)
		case access.Closed:
			group(&closed, r.Why, r)
		case access.Unknown:
			group(&unclear, strings.TrimPrefix(strings.Join(r.AllowedBy, " and ")+", "+r.Why, ", "), r)
		}
	}
	for _, g := range open {
		found := finding{rank: pathOpen, title: notDeclaredTitle, wide: narrowest - weight(widest(g.from)[0]), detail: g.words("can reach"), look: []string{"part 2"}, path: g.words("can reach")}
		if g.cause != "" {
			found.detail += ". The reason: " + g.cause
		}
		by := slices.DeleteFunc(slices.Clone(strays), func(s stray) bool { return !slices.Contains(strings.Split(g.cause, " and "), s.policy) })
		if g.since != nil {
			found.events = slices.Clone(g.since.events)
			if g.since.first != nil {
				found.from = g.since.first.Timestamp
			}
		}
		if len(by) > 0 {
			found.detail = g.words("can reach") + ". The reason: " + reasons(strings.Split(g.cause, " and "), by)
			s.byStrays(&found, by)
		}
		f.add(found)
	}
	for _, stray := range s.strays {
		if stray.told || stray.ended() {
			continue
		}
		if stray.finding.detail += ". Part 2 shows no undeclared path because of it"; len(unclear) > 0 {
			stray.finding.detail += ", but not everything there could be judged"
		}
		f.add(stray.finding)
	}
	for _, g := range unclear {
		f.doubtPath("Open or not", strings.TrimSuffix(g.words("to")+". "+g.cause, ". "), "part 2")
	}
	for _, reason := range m.Unchecked {
		f.doubtPath("Access", reason, "part 2")
	}
	for _, g := range closed {
		f.stricter = append(f.stricter, text(strings.TrimSuffix(g.words("to")+". The reason: "+g.cause, ". The reason: "))+" (see part 2)")
	}
}

// findScans takes the last scan of each kind for what is so now. Older ones had other
// images, or the same with vulnerabilities that weren't known yet.
func (s *summary) findScans(f *findings) {
	last := map[string]int{}
	var order []string
	for i := range s.c.scans {
		r := &s.c.scans[i]
		key := r.Spec.Domain + "\x00" + r.Spec.Trigger
		before, seen := last[key]
		if !seen {
			order = append(order, key)
		}
		if !seen || scannedAt(&s.c.scans[before]).Before(scannedAt(r)) {
			last[key] = i
		}
	}
	for _, key := range order {
		now := &s.c.scans[last[key]]
		where := fmt.Sprintf("domain %s, scanned at %s", now.Spec.Domain, when(now.Status.ScannedAt))
		if s.ofEarlierApplication(now) {
			if now.Status.CriticalCount > 0 { // Its images went with it.
				f.add(finding{rank: vulnerable, title: number(now.Status.CriticalCount, "critical vulnerability", "critical vulnerabilities"), detail: where + ", in " + earlierApplication,
					from: scannedAt(now), until: s.c.declared.Application.CreationTimestamp.Time, look: []string{"part 5"}, about: []string{"domain " + now.Spec.Domain}})
			}
			continue
		}
		if now.Status.CriticalCount > 0 {
			f.add(finding{rank: vulnerable, title: number(now.Status.CriticalCount, "critical vulnerability", "critical vulnerabilities"), detail: where, look: []string{"part 5"}})
			continue // Whether there were more before doesn't matter then.
		}
		if !scanned(now) {
			f.doubt("Not every image could be scanned", where, "part 5")
			continue
		}
		var old finding
		for i := range s.c.scans {
			r := &s.c.scans[i]
			if r.Spec.Domain != now.Spec.Domain || r.Spec.Trigger != now.Spec.Trigger || r.Status.CriticalCount == 0 {
				continue
			}
			if at := scannedAt(r); old.from.IsZero() || at.Before(old.from) {
				old.from = at
			}
		}
		if !old.from.IsZero() {
			old.rank, old.title, old.look, old.about = vulnerable, "Critical vulnerabilities", []string{"part 5"}, []string{"domain " + now.Spec.Domain}
			old.detail, old.until = "domain "+now.Spec.Domain+". The last scan found none", scannedAt(now)
			f.add(old)
		}
	}
}

const earlierApplication = "an earlier application with this name"

// ofEarlierApplication tells whether a scan is older than the application. A report outlives its application.
func (s *summary) ofEarlierApplication(r *choristerv1alpha1.ChoVulnerabilityReport) bool {
	return s.c.declared != nil && scannedAt(r).Before(s.c.declared.Application.CreationTimestamp.Time)
}

func scannedAt(r *choristerv1alpha1.ChoVulnerabilityReport) time.Time {
	if r.Status.ScannedAt == nil {
		return r.CreationTimestamp.Time
	}
	return r.Status.ScannedAt.Time
}

// whyFailed returns what chorister said when a promotion failed.
func whyFailed(p *choristerv1alpha1.ChoPromotionRequest) string {
	if c := meta.FindStatusCondition(p.Status.Conditions, choristerv1alpha1.PromotionFailed); c != nil && c.Status == metav1.ConditionTrue && p.Status.Phase == c.Type {
		return c.Message
	}
	return ""
}

// findFailures finds promotions that failed. One that got through later ends that.
func (s *summary) findFailures(f *findings) {
	for i := range s.c.promotions {
		p := &s.c.promotions[i]
		if p.Status.Phase != choristerv1alpha1.PromotionFailed {
			continue
		}
		found := finding{rank: changeFailed, title: "A change to production failed", from: p.CreationTimestamp.Time,
			detail: fmt.Sprintf("request %s for domain %s. Part 3 has the reason", p.Name, p.Spec.Domain), look: []string{"part 3"}, about: []string{"request " + p.Name}}
		for j := range s.c.promotions {
			if q := &s.c.promotions[j]; q.Spec.Domain == p.Spec.Domain && q.Status.Phase == choristerv1alpha1.PromotionCompleted &&
				q.CreationTimestamp.After(p.CreationTimestamp.Time) && (found.until.IsZero() || q.CreationTimestamp.Time.Before(found.until)) {
				found.until = q.CreationTimestamp.Time
			}
		}
		if !found.until.IsZero() {
			found.detail += ". It counts as over since somebody asked for the next one for this domain that got through"
		}
		f.add(found)
	}
}

// cut leaves the first problems of a check. Part 6 has them all.
func cut(reason string) string {
	const most = 3
	all := strings.Split(short(reason), "; ")
	if len(all) > most+1 {
		all = append(all[:most], fmt.Sprintf("and %d more, see there", len(all)-most))
	}
	return strings.Join(all, "; ")
}

// remedies say what to do about a check that failed, if its reason doesn't say it. What stands second has to be in the reason.
var remedies = []struct{ control, reason, does string }{
	{report.AdmissionRulesControl, "", "One that somebody deleted stays away until an administrator runs \"chorister setup\" again"},
	{report.OwnProtectionControl, "it may not", "An administrator gives the rights back with \"chorister setup\""},
	{report.OwnProtectionControl, "EndpointSlice", "Whoever made this EndpointSlice has to say what it is for. Delete it"},
	{report.BackupsControl, "", "Look at the condition of the ChoDatabase that is named. Where backups go is in spec.databaseBackups of the ChoCluster"},
	{report.AuditStoredControl, "auditRetention", "Say in the application how long events have to stay (policy.auditRetention, such as 2y)"},
	{"audit-log-access", "lets somebody in", "Whoever made this policy has to say what it is for. Delete it if nobody needs it"},
	{"restricted-access-expires", "expiry", "Give each of these memberships an end within a year (spec.expiresAt)"},
	{"restricted-access-expires", "more than a year", "Give each of these memberships an end within a year (spec.expiresAt)"},
	{"volumes-encrypted", "turns encryption off", "A volume keeps what it was made with, so the data has to move to one of a StorageClass that encrypts"},
}

func remedy(c *report.ComplianceCheck) string {
	for _, r := range remedies {
		if r.control == c.ControlID && strings.Contains(c.Reason(), r.reason) {
			return r.does
		}
	}
	return ""
}

func (s *summary) findChecks(f *findings) {
	if s.c.compliance == nil {
		return
	}
	for i := range s.c.compliance.Checks {
		c := &s.c.compliance.Checks[i]
		look := strings.TrimSuffix("part 6, "+c.ControlID, ", ")
		switch c.Status {
		case report.CheckPass, report.CheckNotApplicable:
		case report.CheckFail:
			f.add(finding{rank: checkFailed, title: "Check failed: " + c.Description, detail: cut(c.Reason()), look: []string{look}, advice: remedy(c)})
		default:
			doubt := f.doubt
			if c.ControlID == report.DefaultDenyControl || c.ControlID == report.AdmissionRulesControl {
				doubt = f.doubtPath
			}
			doubt("Check without a result: "+c.Description, cut(c.Reason()), look)
		}
	}
}

// findLogging says that the log takes no events or fills up, unless a check does, or that it doesn't have the latest change of the
// application. The profile "essential" has no such check.
func (s *summary) findLogging(f *findings) {
	if s.c.declared == nil {
		return
	}
	app := &s.c.declared.Application
	if s.c.compliance == nil || !slices.ContainsFunc(s.c.compliance.Checks, func(c report.ComplianceCheck) bool { return c.ControlID == report.AuditStoredControl }) {
		if ready := meta.FindStatusCondition(app.Status.Conditions, "AuditReady"); ready != nil && ready.Status == metav1.ConditionFalse {
			f.add(finding{rank: checkFailed, title: "The audit log takes no events", detail: ready.Message, look: []string{applicationFile}})
		} else if room := meta.FindStatusCondition(app.Status.Conditions, choristerv1alpha1.AuditLogHasRoom); room != nil && room.Status == metav1.ConditionFalse {
			f.add(finding{rank: checkFailed, title: "The audit log fills up", detail: room.Message, look: []string{applicationFile}})
		}
	}
	generation := app.Generation
	if app.DeletionTimestamp != nil {
		generation-- // The deletion counts as one, and has an event of its own.
	}
	// Without a record, chorister hasn't looked at the application at all. findUnsure says that.
	if app.Status.Audited != nil && !app.Status.Audited.Covers(generation) {
		f.doubt("What the latest change of the application was", "the audit log doesn't have it yet, so no event here says who made it", applicationFile)
	}
}

// hole is a time that the log has nothing of. until is when it was over, if it is.
type hole struct {
	remark
	until time.Time
}

// unrecorded says from when in the period there is no log. A log that somebody began
// again would hide what happened before.
func (s *summary) unrecorded() []hole {
	head := s.c.log.Head
	if head == nil {
		return nil // Verify says so
	}
	var gaps []hole
	if head.Began.After(s.c.log.From) {
		gaps = append(gaps, hole{remark{"There is no audit log before " + at(head.Began), fmt.Sprintf("the period begins at %s, but chorister began the log then. "+
			"Either it was new in this cluster, or the old log was removed", at(s.c.log.From))}, head.Began})
	}
	if n := head.StdoutOnly; n > 0 {
		first := slices.IndexFunc(s.c.log.Records(), func(r audit.Record) bool { return r.Seq > 0 && r.Seq <= n+1 })
		if first >= 0 || head.Began.After(s.c.log.From) {
			gaps = append(gaps, hole{remark{fmt.Sprintf("Events 1 to %d are not in the audit log", n), "there was no Loki yet to store them"}, s.logFrom()})
		}
	}
	return append(gaps, s.discarded()...)
}

// offAt says that nobody recorded what happened at a time, or nothing if somebody did. chorister
// records what somebody does a few seconds later, so what is from just before is missing too.
func offAt(log *audit.Excerpt, t time.Time) string {
	const nobody = "chorister ran without its audit log then, so nobody recorded who did it"
	for _, r := range log.Records() {
		from, _ := time.Parse(time.RFC3339, r.Details[audit.DetailFrom])
		until, _ := time.Parse(time.RFC3339, r.Details[audit.DetailUntil])
		if r.Action == audit.ActionLogOff && !r.Unsure && t.After(from.Add(-time.Minute)) && t.Before(until) {
			return fmt.Sprintf("%s. See event %d", nobody, r.Seq)
		}
	}
	if head := log.Head; head != nil && !head.Without.IsZero() && t.After(head.Without.Add(-time.Minute)) {
		return nobody
	}
	return ""
}

// discarded says when chorister ran without the log, or left it behind.
func (s *summary) discarded() (gaps []hole) {
	const unseen = "chorister was started with --audit-sink=none then. Changes to production, new rights and deletions of that time are nowhere on record"
	for _, r := range s.c.log.Records() {
		see := fmt.Sprintf(". See event %d", r.Seq)
		gap, _ := r.Gap()
		switch r.Action {
		case audit.ActionLogOff:
			until, _ := time.Parse(time.RFC3339, r.Details[audit.DetailUntil])
			gaps = append(gaps, hole{remark{"Nobody recorded what happened " + gap, unseen + see}, until})
		case audit.ActionLogBegunAgain:
			since := r.Details["since"]
			if why := r.Details[audit.DetailUnproven]; why != "" {
				since += " (" + why + ")"
			}
			gaps = append(gaps, hole{remark{"The audit log was begun again", fmt.Sprintf("there was one since %s, and chorister lost its end in the cluster. "+
				"What was in it is not shown here", since) + see}, r.Timestamp})
		case audit.ActionLogMoved:
			gaps = append(gaps, hole{remark{"The audit log goes on in another Loki", fmt.Sprintf("what happened before %s is in the one at %s, and is not shown here",
				at(r.Timestamp), r.Details[audit.DetailFrom]) + see}, r.Timestamp})
		}
	}
	if head := s.c.log.Head; head != nil && !head.Without.IsZero() {
		gaps = append(gaps, hole{remark{"Nobody records what happens since " + at(head.Without), unseen}, time.Time{}})
	}
	return gaps
}
