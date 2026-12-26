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

package audit

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chorister-dev/chorister/internal/redact"
)

// Whoever makes a change decides how long the event about it is. So nothing in an event may be
// left out because it is long: that would hide the change. An event that has no room in one line
// takes several. Each has a number and a hash of its own in the chain, so that a missing one is
// noticed like any other. Each names who did what to what, and has a part of the details:
//
//	{... "details":{"changed":"policy","spec":"{\"dom"}, ... "seq":17,"part":1,"parts":3,"prev": ...}
//	{... "details":{"spec":"ains\":["}, ... "seq":18,"part":2,"parts":3,"first":17,"prev": ...}
//
// A detail that goes on in the next line has the same name there, and its text is all of them in
// a row. The number of the event is that of its first line. Events of others can stand in between.

const (
	// maxLineLen is about how long a line gets. Loki refuses those above 256 KB by default
	// (max_line_size), and one that is refused would block all later ones.
	maxLineLen = 64 << 10
	// maxNameLen is how much of the actor and the other names each line has. What is longer is
	// in the details as a whole.
	maxNameLen = 4 << 10
	// maxBatchLen is about how much is saved and sent at once. The end of the chain has it in a
	// ConfigMap, which holds 1 MiB with twice the quotation marks.
	maxBatchLen = 128 << 10

	// inFull and the name of a field is the detail with all of a name that is too long.
	inFull = "in full: "
	// longNamed is the detail with those details whose own names are too long, as JSON.
	longNamed = inFull + "details"

	// DetailLinesMissing is a detail that no event has in the log. It says that some of its
	// lines are missing there, so that nothing may rely on what the others say.
	DetailLinesMissing = "linesMissing"

	// DetailOmitted is all that an event of an older version says if it was too long for one line.
	DetailOmitted = "omitted"

	// packed is what an event in a status begins with that is stored in little room.
	packed = "gzip:"
	// maxUnpacked is far more than any event can have, because an object has 1.5 MiB at most.
	maxUnpacked = 32 << 20
)

// Unfinished is an event of which only the first lines are in the chain. It goes on when it is
// tried again.
type Unfinished struct {
	Event string    `json:"event"` // a hash of it
	Time  time.Time `json:"time"`  // its timestamp, which can be another one at each try
	First uint64    `json:"first"` // the number of its first line
	Lines int       `json:"lines"` // how many of its lines there are
}

// AsLogged returns the event as the log has it: without what may be a secret, because nobody can
// take anything out of the log again. Every event goes through this, also on its way into a
// status. Doing it again changes nothing. A secret in one string takes away nothing of the others: a
// detail that is JSON stays JSON.
func AsLogged(event Event) Event {
	if event.Details != nil {
		details := make(map[string]string, len(event.Details))
		for k, v := range event.Details {
			details[strings.ToValidUTF8(k, "\ufffd")] = strings.ToValidUTF8(v, "\ufffd")
		}
		event.Details = redact.Details(details)
	}
	return event
}

// names are the fields that each line of an event has.
func (e *Event) names() map[string]*string {
	return map[string]*string{"actor": &e.Actor, "action": &e.Action, "resource": &e.Resource, "namespace": &e.Namespace,
		"application": &e.Application, "domain": &e.Domain, "result": &e.Result}
}

// split returns the event as it stands in each of its lines. Short details come first, so that
// the first line has as many of them as possible.
func split(event Event) []Event {
	for name, value := range event.names() {
		*value = strings.ToValidUTF8(*value, "\ufffd")
		if jsonLen(*value) > maxNameLen {
			if event.Details = maps.Clone(event.Details); event.Details == nil {
				event.Details = map[string]string{}
			}
			mark := fmt.Sprintf(" [cut, was %d bytes]", len(*value))
			event.Details[inFull+name] = *value
			*value = (*value)[:fits(*value, maxNameLen-len(mark))] + mark
		}
	}
	long := map[string]string{}
	for key, value := range event.Details {
		if jsonLen(key) > maxNameLen {
			long[key] = value
		}
	}
	if len(long) > 0 {
		event.Details = maps.Clone(event.Details)
		maps.DeleteFunc(event.Details, func(key, _ string) bool { return jsonLen(key) > maxNameLen })
		data, _ := json.Marshal(long) // plain values can't fail
		event.Details[longNamed] = string(data)
	}
	keys := slices.SortedFunc(maps.Keys(event.Details), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(event.Details[a]), len(event.Details[b])), cmp.Compare(a, b))
	})
	line := event
	line.Details = nil
	empty, _ := json.Marshal(line) // plain values can't fail
	most := maxLineLen - len(empty)
	const quotes = len(`"":"",`)
	var lines []Event
	line.Details, line.Timestamp = map[string]string{}, event.Timestamp
	room := most
	next := func() {
		lines = append(lines, line)
		line.Details, room = map[string]string{}, most
	}
	for _, key := range keys {
		name := jsonLen(key) + quotes
		for text := event.Details[key]; ; {
			size := name + jsonLen(text)
			if size <= room {
				line.Details[key] = text
				room -= size
				break
			}
			if len(line.Details) > 0 && size <= most || room < name+maxNameLen && len(line.Details) > 0 {
				next()
				continue
			}
			end := max(fits(text, room-name), utf8.UTFMax)
			line.Details[key], text = text[:end], text[end:]
			next()
		}
	}
	if len(line.Details) > 0 || len(lines) == 0 {
		lines = append(lines, line)
	}
	if event.Details == nil {
		lines[0].Details = nil
	}
	return lines
}

// fits returns how many bytes of text have room in size bytes of JSON.
func fits(text string, size int) int {
	end := min(len(text), max(size, 0))
	for end > 0 {
		for end < len(text) && end > 0 && !utf8.RuneStart(text[end]) {
			end--
		}
		// What counts is the length in the line, where a control character takes 6 bytes.
		is := jsonLen(text[:end])
		if is <= size {
			break
		}
		end = min(end-1, end*size/is)
	}
	return end
}

// jsonLen is the length of s in a JSON text.
func jsonLen(s string) int {
	b, _ := json.Marshal(s) // a string can't fail
	return len(b)
}

// written is an event as it goes into the chain. Making it takes a while for a big one, so that
// happens once and not for each of its lines.
type written struct {
	event *Event
	hash  string
	lines []Event
}

func write(event *Event) *written {
	if event == nil {
		return nil
	}
	is := AsLogged(*event)
	is.Timestamp = time.Time{}  // It can be another one at each try, see Unfinished.
	data, _ := json.Marshal(is) // plain values can't fail
	sum := sha256.Sum256(data)
	return &written{event, hex.EncodeToString(sum[:]), split(is)}
}

// begun says that some lines of this event are in the chain, and the next ones have to follow.
func (h *Head) begun(w *written) bool {
	return w != nil && h.Unfinished != nil && h.Unfinished.Event == w.hash
}

// add seals the event as the next in the chain and returns its lines. If there is no room for all
// of them at once, h.Unfinished says so, and the same event again adds the next ones. size is how long the lines are
// that go with them.
func (h *Head) add(w *written, size int) ([]string, error) {
	at := w.event.Timestamp
	if at.IsZero() {
		at = time.Now()
	}
	rest := &Unfinished{Event: w.hash, Time: at, First: h.Seq + 1}
	if h.begun(w) {
		rest = h.Unfinished
	}
	var lines []string
	for ; rest.Lines < len(w.lines) && size < maxBatchLen; rest.Lines++ {
		e := chained{Event: w.lines[rest.Lines], Chain: h.Chain, Seq: h.Seq + 1, Prev: h.Hash}
		e.Timestamp = rest.Time
		if len(w.lines) > 1 {
			e.Part, e.Parts = rest.Lines+1, len(w.lines)
			if e.Part > 1 {
				e.First = rest.First
			}
		}
		body, err := json.Marshal(e)
		if err != nil {
			return nil, fmt.Errorf("marshal audit event: %w", err)
		}
		line, hash := seal(body)
		if h.Seq == 0 {
			h.Began = time.Now().UTC()
		}
		h.Seq, h.Hash, h.Time = e.Seq, hash, time.Now().UTC()
		lines, size = append(lines, line), size+len(line)
	}
	h.Pending = append(h.Pending, lines...)
	if rest.Lines < len(w.lines) {
		h.Unfinished = rest
		return lines, nil
	}
	if len(w.lines) > 1 {
		h.Unfinished = nil
	}
	if id := w.event.ID; id != "" {
		h.RecentIDs = append(h.RecentIDs, id)
		h.RecentIDs = h.RecentIDs[max(0, len(h.RecentIDs)-maxRecent):]
	}
	return lines, nil
}

// number is that of the event that the line belongs to.
func (c *chained) number() uint64 { return cmp.Or(c.First, c.Seq) }

// NumberOf returns the number of the event that a line belongs to, or 0 if it has none.
func NumberOf(line string) uint64 {
	var c chained
	if json.Unmarshal([]byte(line), &c) != nil {
		return 0
	}
	return c.number()
}

// IsRest says that the line goes on with an event that began in an earlier line.
func IsRest(line string) bool {
	var c chained
	return json.Unmarshal([]byte(line), &c) == nil && c.First > 0
}

// notWhole says what is wrong with an event of which lines are missing or were changed.
func notWhole(missing, total int) string {
	if total == 1 {
		return "the log doesn't have it as chorister wrote it, so nobody knows what it said"
	}
	return fmt.Sprintf("the log has %d of its %d lines as chorister wrote them, so nobody knows all that it said", max(0, total-missing), total)
}

// together makes one event of its lines, which can be in any order. missing is how many are
// missing, or don't belong together.
func together(lines []link) (event Event, missing int) {
	lines = slices.Clone(lines)
	slices.SortStableFunc(lines, func(a, b link) int { return cmp.Compare(a.Part, b.Part) })
	event = lines[0].Event
	if event.Details != nil || len(lines) > 1 {
		event.Details = map[string]string{}
	}
	there := map[int]bool{}
	for _, l := range lines {
		if there[l.Part] || l.Parts != lines[0].Parts {
			missing++ // There are two of it, and nothing here says which one is right.
			continue
		}
		there[l.Part] = true
		for key, text := range l.Details {
			event.Details[key] += text
		}
	}
	missing += max(1, lines[0].Parts) - len(there)
	for name, value := range event.names() {
		if text, ok := event.Details[inFull+name]; ok {
			*value = text
			delete(event.Details, inFull+name)
		}
	}
	if text, ok := event.Details[longNamed]; ok {
		long := map[string]string{}
		if json.Unmarshal([]byte(text), &long) == nil { // else a line is missing
			delete(event.Details, longNamed)
			maps.Copy(event.Details, long)
		}
	}
	if missing > 0 {
		if event.Details == nil {
			event.Details = map[string]string{}
		}
		event.Details[DetailLinesMissing] = notWhole(missing, max(1, lines[0].Parts))
	}
	return event, missing
}

// Pack returns the event as a text for a status, as the log will have it. A long one takes a
// tenth of its length there or less, unless somebody made it of random letters.
func Pack(event Event) string {
	data, _ := json.Marshal(AsLogged(event)) // plain values can't fail
	if len(data) < maxNameLen {
		return string(data)
	}
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write(data) // a buffer takes everything
	_ = w.Close()
	return packed + base64.StdEncoding.EncodeToString(b.Bytes())
}

// Unpack undoes Pack.
func Unpack(text string) (event Event, err error) {
	data := []byte(text)
	if in, ok := strings.CutPrefix(text, packed); ok {
		r, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(in)))
		if err != nil {
			return Event{}, fmt.Errorf("read an event that waits: %w", err)
		}
		if data, err = io.ReadAll(io.LimitReader(r, maxUnpacked)); err != nil {
			return Event{}, fmt.Errorf("read an event that waits: %w", err)
		}
	}
	if err := json.Unmarshal(data, &event); err != nil {
		return Event{}, fmt.Errorf("read an event that waits: %w", err)
	}
	return event, nil
}
