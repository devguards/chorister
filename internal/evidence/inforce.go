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
	"fmt"
	"slices"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/opening"
)

// What an application has in force is compared with what the log says was approved. Whoever can take a line out of the
// log can have written those before it, so what only these say was approved is named, and what only these say
// was over accuses nobody.

// standing is what the log says about what is in force in one application.
type standing struct {
	app *choristerv1alpha1.ChoApplication // as the cluster has it
	// before are the events about it from before a gap, and after those that chorister wrote for sure.
	before, after []*audit.Record
	states        []*declaration // after each of before
}

func newStanding(app *choristerv1alpha1.ChoApplication, events []audit.Record) *standing {
	s, where, now := &standing{app: app}, homes{}, (*declaration)(nil)
	for i := range events {
		e := &events[i]
		if e.Seq == 0 || !where.about(e, app.Name) || e.Unsure || !slices.Contains(declaring, e.Action) && !isEnd(e.Action) {
			continue
		}
		if !e.Unproven {
			s.after = append(s.after, e)
			continue
		}
		now, _ = now.copy().play(e)
		s.before, s.states = append(s.before, e), append(s.states, now)
	}
	return s
}

// begins says whether the log has what the application was made with, or something that was approved. If not, the first
// event about it says what was declared by then, and not since when that is in force or who approved it.
func (s *standing) begins() bool {
	return slices.ContainsFunc(slices.Concat(s.before, s.after), func(e *audit.Record) bool {
		return slices.Contains([]string{actionApplicationCreated, actionInForce, actionInForceAgain, actionInForceRefused}, e.Action)
	})
}

func (d *declaration) copy() *declaration {
	if d == nil {
		return nil
	}
	return &declaration{ChoApplication: d.DeepCopy(), approved: d.approved}
}

// missing returns what of the application isn't approved if only approved is.
func (s *standing) missing(d *declaration) []choristerv1alpha1.Opening {
	approved := opening.Content{}
	if d != nil {
		approved = d.approved
	}
	_, missing := opening.Within(s.app, approved)
	return missing
}

// proven returns what isn't approved going by what chorister wrote for sure, and whether that says which rules are in force.
func (s *standing) proven() (missing []choristerv1alpha1.Opening, rules bool) {
	d := &declaration{ChoApplication: &choristerv1alpha1.ChoApplication{}}
	if n := len(s.states); n > 0 && s.states[n-1] != nil {
		d = s.states[n-1].copy()
		d.approved = opening.Content{}
	}
	if d.Annotations == nil {
		d.Annotations = map[string]string{}
	}
	d.Name = s.app.Name
	var opened []string
	whole := false // It says itself what the application declared.
	for _, e := range s.after {
		if e.Action == actionInForce {
			opened = append(opened, e.Details["opens"])
			if !whole { // It is about what is declared, and only those before the gap say what that was.
				continue
			}
		}
		var spec choristerv1alpha1.ChoApplicationSpec
		whole = whole || e.Details["spec"] != "" && !readSpec(e, &spec)
		rules = rules || e.Action == actionInForce || e.Action == actionApplicationCreated || e.Action == actionInForceAgain
		if d, _ = d.play(e); d == nil {
			d = &declaration{ChoApplication: &choristerv1alpha1.ChoApplication{}}
			d.Name, d.Annotations = s.app.Name, map[string]string{}
		}
	}
	return slices.DeleteFunc(s.missing(d), func(o choristerv1alpha1.Opening) bool {
		return slices.ContainsFunc(opened, func(opens string) bool { return strings.Contains(opens, o.Text) })
	}), rules
}

// since returns the event from before the gap since which it says that this is approved, or the last one that did.
func (s *standing) since(o choristerv1alpha1.Opening) (since *audit.Record) {
	was := false
	for i, d := range s.states {
		is := !slices.Contains(s.missing(d), o)
		if is && !was {
			since = s.before[i]
		}
		was = is
	}
	return since
}

// onceApproved says whether this was approved by some event from before the gap, and nothing after it took it back.
func (s *standing) onceApproved(o choristerv1alpha1.Opening) bool {
	tried := map[string]bool{}
	for _, d := range s.states {
		if d == nil || slices.Contains(s.missing(d), o) || tried[d.approved.Text()] {
			continue
		}
		tried[d.approved.Text()] = true
		now := d.copy()
		for _, e := range s.after {
			now, _ = now.play(e)
		}
		if now != nil && !slices.Contains(s.missing(now), o) {
			return true
		}
	}
	return false
}

// rules returns the last event from before the gap that says which rules are in force.
func (s *standing) rules() *audit.Record {
	for _, e := range slices.Backward(s.before) {
		if e.Action == actionInForce || e.Action == actionApplicationCreated || e.Action == actionInForceAgain {
			return e
		}
	}
	return nil
}

// findUnrecordedOpenings compares what the cluster has in force with what the log says was approved. shown are the events
// that brought into force what is named already as not proven, and unproven what goes with it.
func (s *summary) findUnrecordedOpenings(f *findings, unproven []claim) {
	defer func() {
		if len(unproven) > 0 {
			f.doubt("Whether somebody else approved what is in force, as the audit log says", claims(unproven), "part 2", "part 7")
		}
	}()
	if s.c.declared == nil || s.c.declared.Application.Status.InForce == nil {
		return
	}
	app := &s.c.declared.Application
	l, _ := s.linkHistory()
	recorded, log := l.apps[app.Name], newStanding(app, s.linkEvents())
	silent := recorded == nil && (len(log.before) == 0 || len(log.after) > 0) || recorded != nil && !log.begins()
	unclear := recorded == nil && !silent // Only events from before a gap say that it is gone.
	waits := opening.MissingUnverified(app)
	inForce := func(missing []choristerv1alpha1.Opening) []choristerv1alpha1.Opening {
		return slices.DeleteFunc(missing, func(o choristerv1alpha1.Opening) bool { return slices.Contains(waits, o) })
	}
	if silent {
		recorded = nil
	}
	missing := inForce(log.missing(recorded))
	in := app.Status.InForce
	says := ". The cluster says that it is approved"
	if in.Request != "" {
		says += fmt.Sprintf(" by %s with request %s", strings.Join(in.ApprovedBy, ", "), in.Request)
	}
	if silent {
		s.nothingApproved(f, log, missing, says)
		return
	}
	if len(log.before) > 0 {
		unproven = append(unproven, s.unprovenOpenings(log, missing, inForce, says)...)
	}
	if len(missing) == 0 {
		return
	}
	over := slices.DeleteFunc(slices.Clone(missing), func(o choristerv1alpha1.Opening) bool { return !unclear && !log.onceApproved(o) })
	missing = slices.DeleteFunc(missing, func(o choristerv1alpha1.Opening) bool { return slices.Contains(over, o) })
	if len(over) > 0 {
		f.doubt("The audit log can't confirm the approval of a link", openingTexts(over)+says+". The log says that this isn't in force any more, but only in events from before a line that is missing or was changed, "+
			"the last of them event "+fmt.Sprint(log.before[len(log.before)-1].Seq), "part 2", "part 7")
	}
	if len(missing) == 0 {
		return
	}
	detail := openingTexts(missing) + ". The cluster says that it is approved"
	switch {
	case in.Since != nil && s.c.log.Read.Sub(in.Since.Time).Abs() < justNow:
		f.doubt("The audit log doesn't have the approval of a link yet", detail+", but only just before this was collected. Collect again to know", "part 2")
	case len(l.unclear) > len(l.gaps):
		f.doubt("The audit log can't confirm the approval of a link", detail+". An event had no room for all that changed", "part 2")
	case s.lostApproval(log) != "":
		f.doubt("The audit log can't confirm the approval of a link", openingTexts(missing)+says+". The log has no approval of it, but "+s.lostApproval(log)+", and can have said it", "part 2", "part 7")
	default:
		if len(l.gaps) > 0 {
			f.doubt("The audit log can't confirm the approval of a link", openingTexts(missing)+". "+begin(arentWhole(l.gaps)), "part 2", "part 7")
		}
		f.add(finding{rank: notApproved, title: "A link is in force without an approval in the audit log", detail: openingTexts(missing) + says, look: []string{"part 2"}, about: []string{"application " + app.Name},
			advice: "Take back what nobody else approved, declare it again, and find out how it came into force: chorister writes an event before it opens anything"})
	}
}

// lostApproval says which lines are missing where an event would be that says that what the cluster has in force was declared and approved, or nothing.
func (s *summary) lostApproval(log *standing) string {
	in, made := log.app.Status.InForce, uint64(0)
	for _, e := range slices.Concat(log.before, log.after) {
		if e.Action == actionApplicationCreated {
			made = e.Seq
		}
		if e.Action == actionInForce && in.Request != "" && e.Details[ofRequest] == in.Request {
			return s.lacks(made, e.Seq) // It is there. What it is about was declared before.
		}
	}
	if in.Since == nil {
		return s.lacks(made, 0)
	}
	return s.lacksAt(in.Since.Time)
}

// nothingApproved names what the cluster has in force in an application of which the log says nothing. Somebody can have taken that out,
// and from before the period no line would be missing here. That nothing speaks against a link isn't that somebody approved it.
func (s *summary) nothingApproved(f *findings, log *standing, missing []choristerv1alpha1.Opening, says string) {
	why := fmt.Sprintf("The log has no event that says that this was approved, or with what application %s was made", log.app.Name)
	if n := len(log.after); n > 0 && isEnd(log.after[n-1].Action) {
		why += fmt.Sprintf(", since event %d (%s)", log.after[n-1].Seq, words(log.after[n-1].Action))
	}
	why += ". It can be older than the log, or Loki's retention removed it, or somebody took it out"
	what := fmt.Sprintf("that a promotion takes %s", number(opening.InForceUnverified(log.app).Spec.Policy.Promotion.RequiredApprovers, "approval", "approvals"))
	if len(missing) > 0 {
		what = openingTexts(missing) + "; and " + what
	}
	if since := log.app.Status.InForce.Since; since != nil {
		says += ", in force since " + when(since)
	}
	f.doubt("The audit log doesn't say who approved what is in force", what+says+". "+why, "part 2", "part 7")
}

// unprovenOpenings names what is in force, and approved only by what the log has from before a gap, with the event that says so.
func (s *summary) unprovenOpenings(log *standing, missing []choristerv1alpha1.Opening, inForce func([]choristerv1alpha1.Opening) []choristerv1alpha1.Opening, says string) (all []claim) {
	opened, rules := log.proven()
	for _, o := range inForce(opened) {
		if slices.Contains(missing, o) {
			continue
		}
		since := cmp.Or(log.since(o), log.before[len(log.before)-1])
		all = append(all, claim{fmt.Sprintf("in application %s: %s (event %d)%s", log.app.Name, o.Text, since.Seq, says), since.Seq})
	}
	if e := log.rules(); e != nil && !rules {
		all = append(all, claim{fmt.Sprintf("in application %s: that a promotion takes %s (event %d)", log.app.Name,
			number(opening.InForceUnverified(log.app).Spec.Policy.Promotion.RequiredApprovers, "approval", "approvals"), e.Seq), e.Seq})
	}
	return all
}

// isolatedBy returns the last event that says that a domain is isolated, or nil if the log doesn't say so.
func (s *summary) isolatedBy(domain string) (by *audit.Record) {
	for _, e := range s.history() {
		switch {
		case e.Unsure:
		case e.Action == actionIsolated && e.Domain == domain:
			by = &e
		case e.Action == actionRestored && e.Domain == domain, isEnd(e.Action):
			by = nil
		}
	}
	return by
}

// findUnrecordedIsolation names the domains that the cluster has as isolated, and the log doesn't.
func (s *summary) findUnrecordedIsolation(f *findings) {
	if s.c.log == nil || s.c.declared == nil {
		return
	}
	for _, domain := range s.c.declared.Application.Spec.Domains {
		if s.c.declared.Application.IsIsolated(domain.Name) && s.isolatedBy(domain.Name) == nil {
			f.doubt("The audit log doesn't say who isolated a domain", fmt.Sprintf("domain %s is cut off from everything outside it, and the log has no event about that. "+
				"It can be older than the log, or only just written, or somebody took it out", domain.Name), applicationFile, "part 7") // It closes ways, so it leaves the answer about open ones as it is.
		}
	}
}
