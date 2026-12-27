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
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/chorister-dev/chorister/internal/audit"
)

// Something wrong came into force, and an honest link after it. So the cluster has only the honest one, and one line was all that said
// that the first ever came into force. Whoever takes that out, or writes it anew, is still named with the request.
func TestAnHonestLinkHidesNoneBeforeIt(t *testing.T) {
	const ben, cleo, first, second = "ben@example.com", "cleo@example.com", "shop-opens-1", "shop-opens-2"
	about := func(actor, action, name string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", name, "opens", "a way of " + name}, details...)...)
	}
	created := logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, ""))
	changes := func(who, domains string) audit.Event {
		return logged(who, actionApplicationChanged, appShop, "spec", spec(domains, ""))
	}
	other := logged("chorister", "Other", "ChoCluster/main")
	honest := func(name string) []audit.Event {
		return []audit.Event{changes(dana, webReads+","+dataSells), about(dana, actionOpeningAsked, name), about(cleo, actionOpeningApproved, name),
			about("chorister", actionInForce, name, "approvedBy", cleo, "writtenBy", dana), other, other}
	}
	own := []audit.Event{created, changes(ben, webReads+","+dataAlone), about(ben, actionOpeningAsked, first), about(ben, actionOpeningApproved, first),
		about("chorister", actionInForce, first, "approvedBy", ben, "writtenBy", ben)}
	byDana := slices.Clone(own) // The change by ben is the only thing that says that they had a part in it.
	byDana[2] = about(dana, actionOpeningAsked, first)
	asDana := slices.Clone(byDana) // Only the request says it.
	asDana[1], asDana[2] = changes(dana, webReads+","+dataAlone), about(dana+", "+ben, actionOpeningAsked, first)
	after := []audit.Event{created, changes(dana, webReads+","+dataAlone), about(dana, actionOpeningAsked, first), about(ben, actionOpeningApproved, first), changes(ben, webReads+","+dataAlone),
		about("chorister", actionInForce, first, "approvedBy", ben, "writtenBy", ben+", "+dana)}
	alone := []audit.Event{created, changes(ben, webReads+","+dataAlone), about(ben, actionOpeningAsked, first), about("chorister", actionInForce, first, "approvedBy", evil, "writtenBy", ben)}
	deletedIn := func(phase string) audit.Event {
		return about(ben, actionOpeningDeleted, first, "phase", phase, "approvedBy", ben)
	}
	for name, events := range map[string][]audit.Event{
		"own link":                              slices.Concat(own, honest(second)),
		"own link, asked for by somebody else":  slices.Concat(byDana, honest(second)),
		"own link, says only the request":       slices.Concat(asDana, honest(second)),
		"own link, changed after the approval":  slices.Concat(after, honest(second)),
		"a link without an approval":            slices.Concat(alone, honest(second)),
		"own link, and the same again later":    slices.Concat(own, honest(first)),
		"own link, and the request was deleted": slices.Concat(own, []audit.Event{deletedIn("InForce")}, honest(second)),
		"own link, closed and deleted":          slices.Concat(own, honest(second), []audit.Event{deletedIn("Closed"), other}),
		"own link, taken back by somebody else": slices.Concat(byDana, []audit.Event{changes(dana, webAlone+","+dataAlone)}, honest(second)),
		"own link, and nothing after it":        slices.Concat(own, []audit.Event{other, other}),
	} {
		end := slices.IndexFunc(events, func(e audit.Event) bool { return e.Action == actionInForce })
		for _, what := range []string{"nothing", "taken out", "changed", "written anew", "written anew, and the next one taken out", "taken out, and the period begins there", "taken out before the period", "taken out, and another end added"} {
			days := 200
			if what == "taken out, and the period begins there" {
				days = 100 - end
			} else if what == "taken out before the period" {
				if name != "own link, closed and deleted" {
					continue // The period has nothing about it.
				}
				days = 100 - end - 2
			}
			if strings.HasPrefix(what, "written anew") && name == "a link without an approval" {
				continue // Each request that was replaced has fewer approvals than it takes.
			}
			all := slices.Clone(events)
			log := chainOf(t, days, all...)
			is := func(n int) func(l audit.Line) bool {
				return func(l audit.Line) bool { return audit.NumberOf(l.Text) == uint64(n+1) }
			}
			switch {
			case strings.HasPrefix(what, "taken out"):
				log.Lines, log.Earlier = slices.DeleteFunc(log.Lines, is(end)), slices.DeleteFunc(log.Earlier, is(end))
				steps := audit.Steps{}
				for _, l := range chainOf(t, 200, all...).Lines {
					if !is(end)(l) {
						steps.Add(l.Text)
					}
				}
				log.Connect(&steps)
				if what == "taken out, and another end added" { // It has the number of the line before.
					all[end-1] = about("chorister", actionOpeningReplaced, first)
					log.Lines = append(log.Lines, chainOf(t, 200, all...).Lines[end-1])
				}
			case what == "changed":
				log.Lines[end].Text = strings.Replace(log.Lines[end].Text, actionInForce, actionOpeningReplaced, 1)
			case strings.HasPrefix(what, "written anew"):
				all[end] = about("chorister", actionOpeningReplaced, first)
				log.Lines[end] = chainOf(t, 200, all...).Lines[end]
				if what != "written anew" {
					log.Lines = slices.Delete(log.Lines, end+1, end+2)
				}
			}
			f := foundIn(log, &content{})
			said := slices.ContainsFunc(slices.Concat(f.holds, f.ended, f.unknown), func(one finding) bool {
				return strings.Contains(one.detail, first) && (strings.Contains(one.detail, ben) || what == "nothing") && one.title != "The audit log is not intact"
			})
			if strings.HasPrefix(name, "own") && what != "nothing" {
				said = named(f.unknown, "Whether somebody approved a link that they declared", ben+" approved it")
			}
			if said == (what == "taken out before the period") {
				t.Errorf("%s, %s: want %s and %s, got wrong %+v\nnot checked %+v", name, what, ben, first, slices.Concat(f.holds, f.ended), f.unknown)
			}
			if what == "taken out, and the period begins there" && !slices.ContainsFunc(f.unknown, func(one finding) bool {
				return strings.Contains(one.detail, "Nothing shows that chorister wrote event ")
			}) {
				t.Errorf("%s, %s: want that all of it is from before a gap, got %+v", name, what, f.unknown)
			}
			ends := slices.DeleteFunc(slices.Clone(f.unknown), func(one finding) bool {
				return !strings.HasPrefix(one.detail, "request "+first+" ") || !strings.Contains(one.detail, "Declared by")
			})
			if len(ends) > 1 {
				t.Errorf("%s, %s: want its end once, got %+v", name, what, ends)
			}
			if what != "nothing" && slices.ContainsFunc(slices.Concat(f.holds, f.ended), func(one finding) bool { return one.title != "The audit log is not intact" }) {
				t.Errorf("%s, %s: want no accusation but the gap, got %+v", name, what, slices.Concat(f.holds, f.ended))
			}
		}
	}
}

// Whoever approved their own link took out the line that says so, and wrote one beside it anew that would show that the request was over before
// that. Both stand before the gap, so the evidence names them and the request all the same, whatever the line says.
func TestALineBesideTheGapHidesNobody(t *testing.T) {
	const ben, cleo, first, second = "ben@example.com", "cleo@example.com", "shop-opens-1", "shop-opens-2"
	about := func(actor, action, name string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", name, "opens", "a way of " + name}, details...)...)
	}
	other := logged("chorister", "Other", "ChoCluster/main")
	changes := func(who, domains string) audit.Event {
		return logged(who, actionApplicationChanged, appShop, "spec", spec(domains, ""))
	}
	events := []audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")), changes(ben, webReads+","+dataAlone),
		about(ben, actionOpeningAsked, first), other, about(ben, actionOpeningApproved, first), other, about("chorister", actionInForce, first, "approvedBy", ben, "writtenBy", ben), other,
		changes(dana, webReads+","+dataSells), about(dana, actionOpeningAsked, second), about(cleo, actionOpeningApproved, second),
		about("chorister", actionInForce, second, "approvedBy", cleo, "writtenBy", dana), other, other}
	const end = 6
	for name, anew := range map[string]audit.Event{
		"nothing":                        other,
		"another one was asked for":      about(dana, actionOpeningAsked, second),
		"it was asked for again":         about(dana, actionOpeningAsked, first),
		"another one came into force":    about("chorister", actionInForce, second, "approvedBy", cleo, "writtenBy", dana),
		"it came into force by somebody": about("chorister", actionInForce, first, "approvedBy", cleo, "writtenBy", dana),
		"it was replaced":                about("chorister", actionOpeningReplaced, first),
		"it was deleted while it waited": about(ben, actionOpeningDeleted, first, "phase", "Pending"),
		"the application was deleted":    logged(dana, actionApplicationDeleted, appShop),
	} {
		for _, at := range []int{3, 5} { // before the approval, and beside the line that is gone
			for _, days := range []int{200, 100 - end} {
				log, all := chainOf(t, days, events...), slices.Clone(events)
				all[at] = anew
				line := chainOf(t, 200, all...).Lines[at]
				gone := func(l audit.Line) bool {
					return audit.NumberOf(l.Text) == end+1 || audit.NumberOf(l.Text) == uint64(at+1)
				}
				steps := audit.Steps{}
				for _, l := range chainOf(t, 200, events...).Lines {
					if audit.NumberOf(l.Text) != end+1 {
						steps.Add(l.Text)
					}
				}
				log.Lines, log.Earlier = slices.DeleteFunc(log.Lines, gone), slices.DeleteFunc(log.Earlier, gone)
				log.Connect(&steps)
				if days == 200 {
					log.Lines = append(log.Lines, line)
				} else {
					log.Earlier = append(log.Earlier, line)
				}
				f := foundIn(log, &content{})
				if !slices.ContainsFunc(f.unknown, func(one finding) bool {
					return one.title == "Whether somebody approved a link that they declared" && strings.Contains(one.detail, first) && strings.Contains(one.detail, ben)
				}) {
					t.Errorf("%s, event %d anew, %d days: want %s and %s, got wrong %+v\nnot checked %+v", name, at+1, days, ben, first, f.holds, f.unknown)
				}
				if slices.ContainsFunc(slices.Concat(f.holds, f.ended), func(one finding) bool {
					return one.title != "The audit log is not intact" && !strings.Contains(one.detail, "nothing shows that chorister wrote them")
				}) {
					t.Errorf("%s, event %d anew, %d days: want no accusation but the gap, got %+v", name, at+1, days, slices.Concat(f.holds, f.ended))
				}
			}
		}
	}
}

// The other side: the line about the end of an honest link is gone. What part 1 says then has no word against those who approved it, also if one of
// them changed the application afterwards, and nothing at all if the log says how it ended.
func TestALostEndSaysNothingAgainstAnybody(t *testing.T) {
	const own, open = "Whether somebody approved a link that they declared", "Whether a link came into force, and who approved it"
	events, _ := honest()
	first := slices.IndexFunc(events, func(e audit.Event) bool { return e.Action == actionInForce })
	log := chainOf(t, 200, events...)
	log.Lines = slices.Delete(log.Lines, first, first+1)
	f := foundIn(log, &content{})
	want := fmt.Sprintf("request shop-opens-1 of application shop: ben@example.com approved it (event %d), dana@example.com approved it (event %d). Declared by cleo@example.com (event %d). "+
		"The log doesn't say how it ended, but event %d is missing in the log or changed, and can have said that it came into force", first-1, first, first-2, first+1)
	if !named(f.unknown, open, want) || named(f.unknown, own, "shop-opens-1") {
		t.Errorf("want only %q, got %+v", want, f.unknown)
	}
	about := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", "shop-opens-1"}, details...)...)
	}
	other := logged("chorister", "Other", "ChoCluster/main")
	begin := []audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")),
		logged(dana, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, "")), about(dana, actionOpeningAsked), other}
	for name, end := range map[string][]audit.Event{
		"replaced":                            {about("chorister", actionOpeningReplaced)},
		"rejected":                            {about(ada, actionOpeningRejected)},
		"deleted while it waits":              {about(dana, actionOpeningDeleted, "phase", "Pending")},
		"deleted when rejected":               {about(dana, actionOpeningDeleted, "phase", "Rejected")},
		"in force":                            {about("chorister", actionInForce, "approvedBy", ada, "writtenBy", dana), about(dana, actionOpeningDeleted, "phase", "InForce")},
		"in force, and deleted after the gap": {about("chorister", actionInForce, "approvedBy", ada, "writtenBy", dana), other, about(dana, actionOpeningDeleted, "phase", "InForce")},
		"the application is gone":             {logged(dana, actionApplicationDeleted, appShop), other},
		"asked for again before the gap":      {about(dana, actionOpeningAsked), about("chorister", actionInForce, "approvedBy", ada, "writtenBy", dana)},
		"another one was asked for, and this one deleted after the gap": {logged(dana, actionOpeningAsked, appShop, "request", "shop-opens-2"), other, about(dana, actionOpeningDeleted)},
		"another one was asked for before the gap": {logged(dana, actionOpeningAsked, appShop, "request", "shop-opens-2"),
			logged("chorister", actionInForce, appShop, "request", "shop-opens-2", "writtenBy", dana)},
	} {
		// The line that is missing stands before the end, and once after it.
		at := []int{len(begin) - 1, len(begin) + len(end)}
		if strings.HasSuffix(name, "before the gap") || name == "the application is gone" {
			at = at[1:]
		} else if strings.HasSuffix(name, "after the gap") {
			at = []int{len(begin) + 1}
		}
		for _, gone := range at {
			log := chainOf(t, 200, slices.Concat(begin, end, []audit.Event{other, other})...)
			log.Lines = slices.Delete(log.Lines, gone, gone+1)
			if f := foundIn(log, &content{}); named(f.unknown, own, "shop-opens-1") || named(f.unknown, open, "shop-opens-1") {
				t.Errorf("%s, without event %d: want no doubt about its end, got %+v", name, gone+1, f.unknown)
			}
		}
	}
}

// A request is from before the period, and a line after it is gone. So nothing shows that chorister wrote it, and it isn't what waits now.
func TestWhatWaitsIsSure(t *testing.T) {
	changes := func(domains string) audit.Event {
		return logged(dana, actionApplicationChanged, appShop, "spec", spec(domains, ""))
	}
	other := logged("chorister", "Other", appShop)
	log := chainOf(t, 98, logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")), logged(dana, actionOpeningAsked, appShop, "request", "shop-opens-1"),
		logged(dana, actionOpeningAsked, appShop, "request", "shop-opens-1"), other, changes(webAlone+","+dataAlone), changes(webReads+","+dataSells), other)
	log.Lines = log.Lines[1:]
	steps := audit.Steps{}
	for _, l := range slices.Concat(log.Earlier, log.Lines) {
		steps.Add(l.Text)
	}
	log.Connect(&steps)
	s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
	if waits := strings.Join(s.waits(), "\n"); !strings.Contains(waits, "The log has no request for it yet") {
		t.Errorf("want no request, got %s", waits)
	}
}
