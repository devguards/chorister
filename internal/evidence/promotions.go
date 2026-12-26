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
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/opening"
)

// Nobody can approve a promotion that they asked for, or whose sandbox they changed. chorister writes
// who that was into the events about the request, and the summary goes by these.

const (
	// ownApproval is what holds now. Older requests can be from before that.
	ownApproval = "An approval takes a person who neither asked for the promotion nor is on record as having changed the sandbox since the last one from it: chorister refuses any other now."

	editorsColumn = "Changed the sandbox"
	editorsLine   = "\"" + editorsColumn + "\" has everybody who did since it was made, or since the last promotion from it was complete, as the request itself names them. " +
		"The authors named below for each request are the same people as the audit log has them, with what they did. " +
		"A change counts even if it was undone again, so a request can name somebody whose change it no longer has. " +
		"\"" + choristerv1alpha1.UnknownEditor + "\" is somebody whom chorister didn't see, because its webhooks were off.\n"
	notNoted = "the request doesn't say, see its authors below"
)

// approverCheck is what an event says about whether chorister looked at who changed the sandbox.
type approverCheck int

const (
	approverNotChecked approverCheck = iota
	editorUnknown                    // It did, and doesn't know everybody.
	approverChecked
	checkUnproven // It did, going by events that somebody can have written who took a line out of the log.
)

// noted returns who changed the sandbox, as the events about the request have it, or nothing.
func noted(r *loggedRequest) string {
	if r == nil {
		return ""
	}
	added := ""
	for i := range r.events {
		editors := r.events[i].Details[choristerv1alpha1.EditorsDetail]
		if editors != "" && !r.events[i].Unsure {
			return editors
		}
		added = cmp.Or(added, editors)
	}
	return added
}

// check tells it about e, which is an approval of r. It compares the names itself, so that it says no more than the
// log shows. If chorister read the sandbox before it looked at who changed it, the first event has no names.
func (r *loggedRequest) check(e *audit.Record) approverCheck {
	editors := e.Details[choristerv1alpha1.EditorsDetail]
	among := func(name string) bool { // Names can have a comma in them, so they aren't taken apart.
		return strings.Contains(strings.ToLower(", "+editors+", "), strings.ToLower(", "+strings.TrimSpace(name)+", "))
	}
	switch {
	case editors == "" || strings.Contains(editors, " [cut, was ") || e.Details[audit.DetailLinesMissing] != "" || among(e.Actor) || opening.IsServiceAccount(e.Actor),
		r.asked != nil && (r.asked.Details[choristerv1alpha1.EditorsDetail] == "" || notWhole(r.asked) != "" || approval.SamePerson(r.asked.Actor, e.Actor)):
		return approverNotChecked
	case among(choristerv1alpha1.UnknownEditor):
		return editorUnknown
	case e.Unsure || e.Unproven:
		return checkUnproven
	}
	return approverChecked
}

// sayPromotionApprovals says at the top what chorister checked about those who approved promotions, and for how many
// the events don't show it.
func (s *summary) sayPromotionApprovals() {
	given, remarked, count := 0, 0, map[approverCheck]int{}
	for _, r := range s.requests() {
		for i := range r.events {
			e := &r.events[i]
			if e.Action != approved || e.Seq == 0 || s.before(e) {
				continue
			}
			given++
			count[r.check(e)]++
			if e.Details["remarks"] != "" {
				remarked++
			}
		}
	}
	said := []string{fmt.Sprintf("Approvals of promotions, given in the period: %d", given)}
	if n := count[approverChecked]; n > 0 {
		of := fmt.Sprint(n)
		if n == given {
			of = "each"
		}
		said = append(said, "chorister checked for "+of+" of them that whoever approved is a person, didn't ask for it and isn't on record as having changed the sandbox since the last promotion from it")
	}
	if n := count[editorUnknown]; n > 0 {
		said = append(said, fmt.Sprintf("**For %d of them chorister doesn't know everybody who changed the sandbox**, because its webhooks were off, so whoever approved can be one of them", n))
	}
	if n := count[approverNotChecked]; n > 0 {
		said = append(said, fmt.Sprintf("**For %d of them the events don't show whether chorister looked at who changed the sandbox**, as it does now", n))
	}
	if n := count[checkUnproven]; n > 0 {
		said = append(said, fmt.Sprintf("**For %d of them only events from before a line that is missing or was changed say who had changed the sandbox**, or events that anybody can have added. So whoever approved can be one of them", n))
	}
	switch {
	case remarked > 0:
		said = append(said, fmt.Sprintf("**%s a remark about the approver**, for example that whoever asked also made them one. It stands beside the name in part 3", number(remarked, "of them has", "of them have")))
	case given > 0:
		said = append(said, "None has a remark about the approver")
	}
	s.line("%s.\n", strings.Join(said, ". "))
}
