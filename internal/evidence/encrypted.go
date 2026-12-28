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
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/encryption"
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

// encryptedFor is a time in which the nodes said the same about encryption. said is nil while the log says nothing.
type encryptedFor struct {
	from, until time.Time
	said        *audit.Record
}

// encryptedIn returns what the nodes said over the whole period, without a hole.
func (s *summary) encryptedIn() []encryptedFor {
	if s.c.log == nil {
		return nil
	}
	all := []encryptedFor{{from: s.m.Period.From}}
	for _, e := range s.history() {
		said := &e
		if e.Action == "ClusterDeleted" {
			said = nil // Nobody asks the nodes after that, before there is another ChoCluster.
		} else if e.Unsure || !slices.Contains(aboutEncryption, e.Action) {
			continue
		}
		last := &all[len(all)-1]
		if !e.Timestamp.After(last.from) {
			last.said = said // From before the period.
			continue
		}
		last.until = e.Timestamp
		all = append(all, encryptedFor{from: e.Timestamp, said: said})
	}
	all[len(all)-1].until = s.m.Period.To
	return all
}

// encryptionSection says for the whole period whether what went between nodes was encrypted, and what never is.
func (s *summary) encryptionSection() {
	if s.c.log == nil {
		return
	}
	s.line("Whether this cluster encrypted what goes from node to node, by what its nodes told chorister. It asks every five minutes, so what was over before it asked isn't here, " +
		"and it only puts on record that a node couldn't be asked if that took 15 minutes:\n")
	all := s.encryptedIn()
	var lines []string
	for _, one := range all {
		line := fmt.Sprintf("From %s to %s: ", at(one.from), at(one.until))
		if one.said == nil {
			lines = append(lines, line+"the audit log doesn't say it, so it isn't known")
			continue
		}
		switch one.said.Action {
		case actionEncrypted:
			line += "every node encrypted"
		case actionOneNode:
			line += "the cluster had one node, so nothing went from node to node"
		case actionNotEncrypted:
			line += "**not encrypted**. What pods sent to pods on other nodes could be read on the way. When that was found: " + text(one.said.Details["found"])
		default:
			line += "it isn't known. " + begin(text(one.said.Details["found"]))
		}
		if before := one.said.Details["notBefore"]; before != "" && one.said.Action != actionEncrypted {
			line += ". It can have begun after " + text(before)
		} else if reason := one.said.Details["reason"]; reason != "" {
			line += ". " + begin(text(reason))
		}
		lines = append(lines, fmt.Sprintf("%s (event %d)", line, one.said.Seq))
	}
	const most = 30
	if more := len(lines) - most; more > 0 {
		lines = append(lines[:most], fmt.Sprintf("and %d more, see the events that begin with Traffic in the file %s", more, auditLogFile))
	}
	s.list(lines)
	s.line("%s.\n", encryption.NotCovered)
}

// findInClear says when a node didn't encrypt. What is so now is in the checks already.
func (s *summary) findInClear(f *findings) {
	for _, one := range s.encryptedIn() {
		if one.said == nil || one.said.Action != actionNotEncrypted {
			continue
		}
		found := finding{rank: checkFailed, title: "Not every node encrypted what goes to other nodes", detail: one.said.Details["found"], from: one.from,
			look: []string{"part 2"}, events: []uint64{one.said.Seq},
			advice: "What pods sent to pods on other nodes in that time could be read on the way. Nothing began to go into production then, but what ran went on"}
		if one.until.Before(s.m.Period.To) {
			found.until = one.until
		} else if s.fails(encryptionControl) {
			continue
		}
		f.add(found)
	}
}
