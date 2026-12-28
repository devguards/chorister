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
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/redact"
)

// What the audit log says about encryption between the nodes, see checkEncryption in internal/controller. Each holds until the next one.
const (
	actionEncrypted         = "TrafficEncrypted"
	actionNotEncrypted      = "TrafficNotEncrypted"
	actionEncryptionUnknown = "TrafficEncryptionUnknown"
	actionOneNode           = "TrafficOnOneNode"

	encryptionControl = "traffic-encrypted"
)

var aboutEncryption = []string{actionEncrypted, actionNotEncrypted, actionEncryptionUnknown, actionOneNode}

// endsEncryption are the events after which nobody knows any more what the last one about encryption said.
var endsEncryption = []string{"ClusterDeleted", actionControllerAway, audit.ActionLogOff, audit.ActionLogBegunAgain}

// asksAgain is how long chorister can be away and still say nothing with its next answer if that is the same, see
// nobodyAskedSince in internal/controller.
const asksAgain = 30 * time.Minute

// encryptedFor is a time in which the nodes said the same about encryption. said is nil while nobody knows, and then why says why.
type encryptedFor struct {
	from, until time.Time
	said        *audit.Record
	why         string
}

// encryptedIn returns what the nodes said over the whole period, without a hole. What they said ends when nobody asked them,
// and where the log isn't whole.
func (s *summary) encryptedIn() []encryptedFor {
	if s.c.log == nil {
		return nil
	}
	const missing = "events are missing in the log or were changed"
	start := s.m.Period.From
	all := []encryptedFor{{from: start, why: "the audit log doesn't say it"}}
	last := func() *encryptedFor { return &all[len(all)-1] }
	begin := func(next encryptedFor) {
		if !next.from.After(last().from) {
			next.from = last().from // From before the period.
			all[len(all)-1] = next
			return
		}
		last().until = next.from
		all = append(all, next)
	}
	// forget ends what is known at a time, also what began after it.
	forget := func(from time.Time, why string) {
		for len(all) > 1 && !last().from.Before(from) {
			if said := last().said; said != nil && said.Timestamp.Equal(last().from) {
				from = last().from.Add(time.Second) // It was so when they said it, and only what came then isn't known.
				if !from.Before(s.m.Period.To) {
					return
				}
				break
			}
			if last().said == nil {
				why = last().why // It says more: chorister was away, and with its next answer nobody had asked for long.
			}
			all = all[:len(all)-1]
		}
		if last().said != nil {
			begin(encryptedFor{from: from, why: why})
		}
	}

	holes := slices.SortedFunc(slices.Values(s.checked().Holes), time.Time.Compare)
	before := start // when the event before was
	for _, e := range s.history() {
		if e.Unsure {
			continue
		}
		for len(holes) > 0 && holes[0].Before(e.Timestamp) && !e.Timestamp.Before(start) {
			forget(latest(holes[0], start), missing)
			holes = holes[1:]
		}
		detail := func(name string, otherwise time.Time) time.Time {
			if t, err := time.Parse(time.RFC3339, e.Details[name]); err == nil {
				return t
			}
			return otherwise
		}
		switch {
		case e.Action == "ClusterDeleted":
			forget(e.Timestamp, "nobody asked, because the ChoCluster was deleted")
		case e.Action == actionControllerAway:
			known, since, until := last().said, detail("since", before), detail("until", e.Timestamp)
			forget(since, "nobody asked, because no controller of chorister ran")
			if until.Sub(since) <= asksAgain && known != nil {
				begin(encryptedFor{from: until, said: known}) // Or the next answer would be on record.
			}
		case e.Action == audit.ActionLogOff:
			forget(detail(audit.DetailFrom, before), "nobody recorded it")
		case e.Action == audit.ActionLogBegunAgain:
			forget(before, "nobody recorded it")
		case slices.Contains(aboutEncryption, e.Action):
			if since := detail("nobodyAskedSince", time.Time{}); !since.IsZero() {
				forget(since, "nobody asked")
			}
			// It is on record again from time to time, and that is no change.
			if said := last().said; said == nil || said.Action != e.Action || said.Details["cluster"] != e.Details["cluster"] || !e.Timestamp.After(last().from) {
				begin(encryptedFor{from: e.Timestamp, said: &e})
			}
		}
		before = e.Timestamp
	}
	for _, hole := range holes {
		forget(latest(hole, start), missing)
	}
	if head := s.c.log.Head; head != nil && !head.Without.IsZero() {
		forget(latest(head.Without, start), "nobody records it")
	}
	last().until = s.m.Period.To
	return all
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// began is when it can have begun at the earliest: chorister asks every few minutes, and saw it only then.
func (one encryptedFor) began() time.Time {
	if one.said != nil && one.said.Action != actionEncrypted {
		if t, err := time.Parse(time.RFC3339, one.said.Details["notBefore"]); err == nil && t.Before(one.from) {
			return t
		}
	}
	return one.from
}

// begunIn says which promotions into production began in a time, and returns the numbers of those events. The state of the nodes
// doesn't tell: chorister asks them for each promotion, and puts on record only what it sees every five minutes.
func (s *summary) begunIn(from, until time.Time) (string, []uint64) {
	var names []string
	var events []uint64
	for _, e := range s.events() {
		if e.Action != "PromotionExecuting" || e.Unsure || e.Timestamp.Before(from) || !e.Timestamp.Before(until) {
			continue
		}
		_, name, _ := strings.Cut(e.Resource, "/")
		names, events = append(names, fmt.Sprintf("%s (event %d)", text(name), e.Seq)), append(events, e.Seq)
	}
	if len(names) == 0 {
		return "No promotion of this application into production that began then is in the log", nil
	}
	const most = 10
	if more := len(names) - most; more > 0 {
		names, events = append(names[:most], fmt.Sprintf("and %d more", more)), events[:most]
	}
	return "Promotions of this application into production that began then: " + redact.Join(names, ", "), events
}

// encryptionSection says for the whole period whether what went between nodes was encrypted, and what never is.
func (s *summary) encryptionSection() {
	if s.c.log == nil {
		return
	}
	s.line("Whether the cluster of production encrypted what goes from node to node, by what its nodes told chorister. It asks them every five minutes at most, so what was over before it asked isn't here, " +
		"and it only puts on record that a node couldn't be asked if that took 15 minutes:\n")
	elsewhere := false
	var lines []string
	for _, one := range s.encryptedIn() {
		line := fmt.Sprintf("From %s to %s: ", at(one.from), at(one.until))
		began, _ := s.begunIn(one.began(), one.until)
		if one.said == nil {
			lines = append(lines, fmt.Sprintf("%sit isn't known: %s. %s", line, one.why, began))
			continue
		}
		where := ""
		if name := one.said.Details["cluster"]; name != "" {
			where, elsewhere = " of the cluster "+text(name), true
		}
		switch one.said.Action {
		case actionEncrypted:
			line += fmt.Sprintf("each time chorister asked, every node%s encrypted", where)
		case actionOneNode:
			line += "the cluster had one node, so nothing went from node to node"
			if where != "" {
				line += ". That is about the nodes" + where
			}
		case actionNotEncrypted:
			line += fmt.Sprintf("**not encrypted**. What pods sent to pods on other nodes%s could be read on the way. When that was found: %s", where, text(one.said.Details["found"]))
		default:
			line += "it isn't known. " + begin(text(one.said.Details["found"]))
			if where != "" {
				line += ". That is about the nodes" + where
			}
		}
		if before := one.said.Details["notBefore"]; before != "" && one.said.Action != actionEncrypted {
			line += ". It can have begun after " + text(before)
		} else if reason := one.said.Details["reason"]; reason != "" {
			line += ". " + begin(text(reason))
		}
		if one.said.Action == actionNotEncrypted || one.said.Action == actionEncryptionUnknown {
			line += ". " + began
		}
		lines = append(lines, fmt.Sprintf("%s (event %d)", line, one.said.Seq))
	}
	const most = 30
	if more := len(lines) - most; more > 0 {
		lines = append(lines[:most], fmt.Sprintf("and %d more, see the events that begin with Traffic in the file %s", more, auditLogFile))
	}
	s.list(lines)
	if elsewhere {
		s.line("What the nodes of the home cluster did isn't on record while production is in another one.\n")
	}
	s.line("%s.\n", encryption.NotCovered)
}

// findInClear says when a node didn't encrypt. What is so now is in the checks already.
func (s *summary) findInClear(f *findings) {
	for _, one := range s.encryptedIn() {
		if one.said == nil || one.said.Action != actionNotEncrypted {
			continue
		}
		began, events := s.begunIn(one.began(), one.until)
		found := finding{rank: checkFailed, title: "Not every node encrypted what goes to other nodes", detail: one.said.Details["found"], from: one.from,
			look: []string{"part 2"}, events: append([]uint64{one.said.Seq}, events...),
			advice: "What pods sent to pods on other nodes in that time could be read on the way. " + began}
		if name := one.said.Details["cluster"]; name != "" {
			found.detail += ", in the cluster " + name
		}
		if one.until.Before(s.m.Period.To) {
			found.until = one.until
		} else if s.fails(encryptionControl) {
			continue
		}
		f.add(found)
	}
}
