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
)

// Much of what the summary holds against somebody rests on what the log does not have: nobody else approved it, the sandbox was
// not made anew in between, no event gives that access. If a line is missing where that would stand, the log can have said it.
// Then the summary says that nobody knows, about whom and what it is, and which line is missing. Somebody who takes a line out
// gets no more than that for it, and one who did nothing isn't accused because a log lost a line.

// writtenWithin is how long after something, or after chorister wrote again, the event about it is in the log.
const writtenWithin = time.Hour

// gaps returns the lines that are missing in the log or were changed.
func (s *summary) gaps() []audit.Gap {
	if s.lines == nil && s.c.log != nil {
		s.lines = append([]audit.Gap{}, s.c.log.Gaps()...)
	}
	return s.lines
}

// lacks says which events between two others aren't in the log as chorister wrote them, or nothing. With 0 for the last one it goes up to the end.
func (s *summary) lacks(after, until uint64) string { return lostLines(s.lost(after, until)) }

func (s *summary) lost(after, until uint64) (lost []audit.Gap) {
	for _, g := range s.gaps() {
		g.First = max(g.First, after+1)
		if until > 0 {
			g.Last = min(g.Last, until-1)
		}
		if g.First <= g.Last {
			lost = append(lost, g)
		}
	}
	return lost
}

// lacksAt is the same for an event about something that was then. chorister writes it soon after, or once it can write again.
func (s *summary) lacksAt(t time.Time) string {
	next := t
	for _, e := range s.all {
		if e.Seq > 0 && !e.Unsure && !e.Timestamp.Before(t) {
			next = e.Timestamp
			break
		}
	}
	return lostLines(slices.DeleteFunc(slices.Clone(s.gaps()), func(g audit.Gap) bool {
		return g.After.After(next.Add(writtenWithin)) || !g.Until.IsZero() && g.Until.Before(t.Add(-readWithin))
	}))
}

func lostLines(lost []audit.Gap) string {
	if len(lost) == 0 {
		return ""
	}
	all := make([]string, 0, len(lost))
	for _, g := range lost {
		if g.First == g.Last {
			all = append(all, fmt.Sprintf("event %d", g.First))
		} else {
			all = append(all, fmt.Sprintf("events %d to %d", g.First, g.Last))
		}
	}
	verb := "is"
	if len(lost) > 1 || lost[0].First < lost[0].Last {
		verb = "are"
	}
	return fmt.Sprintf("%s %s missing in the log or changed", some(all, 3), verb)
}
