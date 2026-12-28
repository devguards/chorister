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

package controller

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Two programs that each put back what the other one changed can go on for ever, with
// thousands of events an hour that all say the same. So the log gets the first ones as they
// come, and then one every ten minutes, which says how often it was:
//   - Only what was there before waits. Something new about the same thing goes to the log at
//     once, after what waits.
//   - While something comes and goes, the log says that it is there, and never that it is over
//     when it may not be.
//   - What waits is saved with the object, and goes to the log when the object is deleted.
//   - What is remembered has a limit, because somebody can write something new each second. What was quiet
//     for longest is forgotten first, and goes to the log before that if it waits. So the log can get more lines
//     than it needs, but nothing is lost.

const (
	// maxRepeats is how many events that say the same are for the log as they come.
	maxRepeats = 5
	// repeatInterval is how long the others wait, and how long something has to stay away
	// before it starts again from the beginning.
	repeatInterval = 10 * time.Minute
	// maxSeen is how many contents are remembered for each thing.
	maxSeen = 20
	// maxRemembered is how many bytes all of it can have for one object. The API server takes about 1.5 MB, and an object that doesn't
	// fit any more has no record of anything.
	maxRemembered = 256 << 10

	repeatedDetail = "repeated"
	// repeatedProblems is what was wrong in the events that waited, if the last one, which stands for all of them, doesn't say it.
	repeatedProblems = "repeated.problems"
	// repeatedClients is who wrote that by the events that waited, if the last one doesn't say it.
	repeatedClients = "repeated.clients"
	// maxClients is how many of those an event has. They are what somebody calls themselves, so there can be a new one each time.
	maxClients  = 10
	moreClients = "and others"
)

// foreignKinds are all that foreignOf can return.
var foreignKinds = []foreignKind{onlyWritten, onlyCompared, foreignPolicies, onlyPromoted, onlyMemberships, onlyComponents, onlyLimits, onlyOurDatabases, monitoringGuests}

// timesOrTime is what differs in two events about the same change of a rule.
var timesOrTime = regexp.MustCompile(`\b(once|\d+ times|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\b`)

// timeWritten is when somebody changed what chorister made, in what an event says of an AlteredObject.
var timeWritten = regexp.MustCompile(`( at |"(?:since|from)":")\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`)

// aboutThing returns what an event is about, a hash of what it says of that, and whether it
// says that it is over. Changes that were undone at once have no end.
func aboutThing(e audit.Event) (thing, content string, gone bool) {
	details := maps.Clone(e.Details)
	if e.Action == onlyWritten.found || e.Action == monitoringParts.found {
		details["found"] = timeWritten.ReplaceAllString(details["found"], "$1") // Whoever writes the same again is nothing new.
	}
	for _, group := range ruleGroups {
		if what, ok := strings.CutPrefix(e.Action, group.events); ok {
			for _, when := range []string{"from", "until", "notBefore"} {
				delete(details, when)
			}
			for key, text := range details { // One more change of the same rule is nothing new.
				parts := strings.Split(timesOrTime.ReplaceAllString(text, ""), "; ")
				slices.Sort(parts)
				details[key] = redact.Join(slices.Compact(parts), "; ")
			}
			if what == "Missing" || what == "Restored" {
				return group.events, shortHash(details), what == "Restored"
			}
		}
	}
	for _, what := range foreignKinds {
		if e.Action == what.found || e.Action == what.gone {
			delete(details, "changed") // It only says that it was there before.
			delete(details, "from")    // The same made again is nothing new.
			delete(details, madeDetail)
			delete(details, "client")
			return what.found + "/" + details[what.detail], shortHash(details), e.Action == what.gone
		}
	}
	delete(details, "from")
	delete(details, "client")
	content = shortHash(details)
	return e.Action + "/" + details["namespace"] + "/" + content, content, false
}

func (k *ruleKeeper) calm(events []audit.Event) []audit.Event {
	return calm(k.obj, &k.rules().Repeated, k.asIncident, events)
}

// calm returns the events about obj that are for the log now, and keeps those that wait in
// repeated, as asSaved returns them.
func calm(obj client.Object, repeated *map[string]choristerv1alpha1.RepeatedChange, asSaved func(audit.Event) audit.Event, events []audit.Event) []audit.Event {
	if !obj.GetDeletionTimestamp().IsZero() {
		return append(released(obj), events...)
	}
	var out []audit.Event
	for _, thing := range slices.Sorted(maps.Keys(*repeated)) {
		r := (*repeated)[thing]
		if isRecent(r.Last.Time, repeatInterval) {
			continue
		}
		if r.Held == "" {
			delete(*repeated, thing)
			continue
		}
		out = append(out, release(obj, &r))
		r.Last = metav1.Now()
		(*repeated)[thing] = r
	}
	for _, e := range events {
		thing, content, gone := aboutThing(e)
		r := (*repeated)[thing]
		isNew := !slices.Contains(r.Seen, content)
		if isNew {
			r.Seen = append(r.Seen, content)
			r.Seen = r.Seen[max(0, len(r.Seen)-maxSeen):]
		} else if !gone {
			r.Times++
		}
		// One that is over by the log has to be there again at once.
		if wait := r.Times >= maxRepeats && (gone || !isNew && !r.Gone); wait {
			hold(obj, &r, e, gone, asSaved)
		} else {
			if r.Held != "" {
				out = append(out, release(obj, &r))
			}
			out = append(out, e)
			r.Last, r.Gone = metav1.Now(), gone
		}
		if *repeated == nil {
			*repeated = map[string]choristerv1alpha1.RepeatedChange{}
		}
		(*repeated)[thing] = r
	}
	return append(forgotten(obj, *repeated), out...)
}

// forgotten takes the oldest out of repeated until the others have room, and returns the events of those that waited.
func forgotten(obj client.Object, repeated map[string]choristerv1alpha1.RepeatedChange) (events []audit.Event) {
	size, sizes := 0, map[string]int{}
	for thing, r := range repeated {
		sizes[thing] = 150 + len(thing) + len(r.Held) + len(r.Seal) // 150 for the names of the fields
		for _, content := range r.Seen {
			sizes[thing] += 3 + len(content)
		}
		size += sizes[thing]
	}
	if size <= maxRemembered {
		return nil
	}
	for _, thing := range slices.SortedFunc(maps.Keys(repeated), func(a, b string) int {
		return cmp.Or(repeated[a].Last.Compare(repeated[b].Last.Time), cmp.Compare(a, b))
	}) {
		if size <= maxRemembered {
			break
		}
		if r := repeated[thing]; r.Held != "" {
			events = append(events, release(obj, &r))
		}
		size -= sizes[thing]
		delete(repeated, thing)
	}
	return events
}

// hold keeps the event in place of an earlier one, with how often it came since the last one
// that was for the log.
func hold(obj client.Object, r *choristerv1alpha1.RepeatedChange, e audit.Event, gone bool, asSaved func(audit.Event) audit.Event) {
	if !gone {
		r.HeldTimes++
	}
	if r.HeldTimes > 0 {
		e.Details = maps.Clone(e.Details)
		e.Details[repeatedDetail] = fmt.Sprintf("%d times since %s", r.HeldTimes, r.Last.UTC().Format(time.RFC3339))
		if r.Held != "" && vouch.Good(r.Seal, heldParts(obj, r.Held)) {
			keepProblems(e.Details, eventIn(r.Held).Details)
			keepClients(e.Details, eventIn(r.Held).Details)
		}
	}
	r.Held = audit.Pack(asSaved(e))
	r.Seal = vouch.Seal(heldParts(obj, r.Held))
}

// keepProblems adds what was wrong by the event that waited until now to the details of the one that takes its place, unless they say it.
func keepProblems(details, before map[string]string) {
	problem := func(text string) string { return timesOrTime.ReplaceAllString(text, "") } // The same once more has another time.
	var says, all []string
	for _, key := range []string{"problems", "previous.problems"} {
		for one := range strings.SplitSeq(details[key], "; ") {
			says = append(says, problem(one))
		}
	}
	for _, text := range []string{before[repeatedProblems], before["previous.problems"], before["problems"]} {
		for one := range strings.SplitSeq(text, "; ") {
			if one != "" && !slices.Contains(says, problem(one)) {
				says, all = append(says, problem(one)), append(all, one)
			}
		}
	}
	if len(all) > 0 {
		details[repeatedProblems] = redact.Join(all, "; ")
	}
}

// keepClients does it for whoever wrote it. The same done by somebody else is nothing new and waits, but nobody may go unnamed for that.
func keepClients(details, before map[string]string) {
	name := func(text string) string { return timesOrTime.ReplaceAllString(text, "") }
	var says, all []string
	for one := range strings.SplitSeq(details["client"], "; ") {
		says = append(says, name(one))
	}
	for _, text := range []string{before[repeatedClients], before["client"]} {
		for one := range strings.SplitSeq(text, "; ") {
			if one != "" && one != moreClients && !slices.Contains(says, name(one)) {
				says, all = append(says, name(one)), append(all, one)
			}
		}
	}
	if len(all) > maxClients || strings.HasSuffix(before[repeatedClients], "; "+moreClients) {
		all = append(all[:min(len(all), maxClients)], moreClients)
	}
	if len(all) > 0 {
		details[repeatedClients] = redact.Join(all, "; ")
	}
}

func heldParts(obj client.Object, line string) vouch.Parts {
	return vouch.Parts{{"held event", auditSubjectOf(obj).kind, string(obj.GetUID()), line}}
}

// release returns the event that waits, or one that says that chorister didn't write it.
func release(obj client.Object, r *choristerv1alpha1.RepeatedChange) audit.Event {
	e := eventIn(r.Held)
	if !vouch.Good(r.Seal, heldParts(obj, r.Held)) {
		e = eventsRefused(obj, redact.Sprintf("%s by %s", e.Action, e.Actor), vouch.NoSeal(time.Now(), r.Seal, heldParts(obj, r.Held)))
	}
	r.Gone = slices.ContainsFunc(foreignKinds, func(what foreignKind) bool { return what.gone == e.Action }) ||
		slices.ContainsFunc(ruleGroups, func(group *ruleGroup) bool { return group.events+"Restored" == e.Action })
	r.Held, r.Seal, r.HeldTimes = "", "", 0
	return e
}

// released returns all events of obj that wait: it goes, and nobody will look again.
func released(obj client.Object) []audit.Event {
	var all []*map[string]choristerv1alpha1.RepeatedChange
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoSandbox, *choristerv1alpha1.ChoNetwork:
		all = append(all, &networkRulesOf(obj).Repeated)
	case *choristerv1alpha1.ChoDomainMembership:
		if o.Status.Audited != nil {
			all = append(all, &o.Status.Audited.Repeated)
		}
	case *choristerv1alpha1.ChoCluster:
		all = append(all, &networkRulesOf(obj).Repeated)
		if o.Status.Audited != nil {
			all = append(all, &o.Status.Audited.Repeated)
		}
	}
	var events []audit.Event
	for _, repeated := range all {
		for _, thing := range slices.Sorted(maps.Keys(*repeated)) {
			if r := (*repeated)[thing]; r.Held != "" {
				events = append(events, release(obj, &r))
			}
		}
		*repeated = nil
	}
	return events
}

// nextRelease returns in how long an event that waits is due, or 0 if none waits.
func nextRelease(repeated map[string]choristerv1alpha1.RepeatedChange) time.Duration {
	next := time.Duration(0)
	for _, r := range repeated {
		if r.Held == "" {
			continue
		}
		if in := max(time.Second, time.Until(r.Last.Add(repeatInterval))); next == 0 || in < next {
			next = in
		}
	}
	return min(next, repeatInterval)
}
