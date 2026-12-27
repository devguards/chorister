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
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/redact"
)

// Who changed something is who wrote the fields that differ, and not who wrote the object last: that one can have put a label on it.
// The API server keeps who wrote which field, in metadata.managedFields. What it doesn't keep:
//   - who took a field away, and who only changed an order
//   - that chorister didn't write a value: what a webhook makes of it on its way in is noted for chorister
//
// For these nobody is named. The name is what the writer calls itself.

const (
	uidPath        = "metadata.uid"
	generationPath = "metadata.generation"
	// versionPath is for the kinds that have no generation.
	versionPath = "metadata.resourceVersion"
)

// author is somebody else than chorister who wrote fields that differ.
type author struct {
	entry  metav1.ManagedFieldsEntry
	fields []changedField
	// doubt says why that can't be true, see doubtful.
	doubt string
}

func (a author) String() string {
	return redact.Sprintf("who calls itself %q, at %s%s", a.entry.Manager, a.entry.Time.UTC().Format(time.RFC3339), a.doubt)
}

// writerOf is who a note of the API server on an object names. since is for doubtful.
func writerOf(object client.Object, note metav1.ManagedFieldsEntry, since *metav1.Time) author {
	return author{entry: note, doubt: doubtful(object, note.Time, since)}
}

// clocksDiffer is how much later one machine can say that it is than another.
var clocksDiffer = time.Minute

// doubtful says why nobody can have written at that time what an object says now, or nothing if somebody can. Whoever writes an object can also
// write there who wrote it and when, and only what chorister knows itself shows that. since is when chorister last wrote all that this is
// about, nil if it doesn't know. It doesn't say who chose that name and time: a backup that was restored can have them too.
func doubtful(object client.Object, at, since *metav1.Time) string {
	made := object.GetCreationTimestamp()
	isBefore := func(other *metav1.Time) bool { return !other.IsZero() && at.Add(clocksDiffer).Before(other.Time) }
	why := ""
	switch {
	case at == nil:
		return ""
	case at.After(time.Now().Add(clocksDiffer)):
		why = "that is still to come"
	case isBefore(&made):
		why = "before this object was made, at " + made.UTC().Format(time.RFC3339)
	case isBefore(since) && !since.After(time.Now().Add(clocksDiffer)): // Somebody can have forged that one instead.
		why = "before chorister itself wrote this, at " + since.UTC().Format(time.RFC3339)
	default:
		return ""
	}
	return " (" + why + notRelied
}

const notRelied = ", so neither the name nor the time can be relied on)"

// authorship is who wrote the fields that differ, the last one at the end. left are those that nobody else is noted for, and taken those of them
// that weren't like this when chorister had written the object.
type authorship struct {
	named []author
	left  []changedField
	taken []changedField
}

// authorsOf looks up who wrote these fields as they are now.
func authorsOf(object client.Object, changed []changedField) (all authorship) {
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		return authorship{left: changed}
	}
	tree := &heldField{says: content}
	var ours, others []noteOfFields
	for i, entry := range object.GetManagedFields() {
		note := noteOfFields{at: i, entry: entry}
		if entry.Subresource == ofStatus || entry.FieldsV1 == nil || json.Unmarshal(entry.FieldsV1.Raw, &note.fields) != nil {
			continue
		}
		if entry.Manager == ourName() {
			ours = append(ours, note)
		} else if entry.Time != nil { // Without a time, somebody claimed what was there already and changed nothing.
			others = append(others, note)
		}
		tree.add(i, note.fields)
	}
	slices.SortStableFunc(others, func(a, b noteOfFields) int { return a.entry.Time.Compare(b.entry.Time.Time) })
	places := map[int]int{} // in named, by the place of the note
	add := func(note noteOfFields, field changedField) {
		at, there := places[note.at]
		if !there {
			at, all.named = len(all.named), append(all.named, writerOf(object, note.entry, nil))
			places[note.at] = at
		}
		all.named[at].fields = append(all.named[at].fields, field)
	}
	isAnother := slices.ContainsFunc(changed, func(f changedField) bool { return f.path == uidPath })
	for _, field := range changed {
		var wrote []noteOfFields
		whole, part := tree.holders(field)
		if isOtherOrder(field) {
			part = nil
		}
		if !slices.ContainsFunc(ours, func(n noteOfFields) bool { return slices.Contains(whole, n.at) }) {
			for _, note := range others {
				if slices.Contains(whole, note.at) || slices.Contains(part, note.at) {
					wrote = append(wrote, note)
				}
			}
		}
		// Whoever changes a value takes it from everybody who had it. Next to somebody who did that with an update, others can only
		// have applied what was there by then.
		if at := slices.IndexFunc(wrote, func(n noteOfFields) bool { return n.entry.Operation == metav1.ManagedFieldsOperationUpdate }); at >= 0 {
			wrote = wrote[at : at+1]
		}
		if len(wrote) == 0 && !field.onlyIfNoted && isAnother { // Whoever made it chose also what it lacks.
			wrote = makerOf(object, ours, others)
		} else if !field.onlyIfNoted && field.path == generationPath { // It says the same as before, so it isn't known which field it was.
			for _, note := range others {
				if note.hasContent() || note.fields["f:status"] != nil { // Without a subresource, a status counts here as well.
					wrote = []noteOfFields{note}
				}
			}
		}
		for _, note := range wrote {
			add(note, field)
		}
		if len(wrote) == 0 {
			all.left = append(all.left, field)
		}
	}
	slices.SortStableFunc(all.named, func(a, b author) int { return a.entry.Time.Compare(b.entry.Time.Time) })
	return all
}

// since says for whom it can't be true, if chorister wrote all of the object at that time. nil says that it doesn't know.
func (a authorship) since(object client.Object, at *metav1.Time) authorship {
	for i, one := range a.named {
		if slices.ContainsFunc(one.fields, func(f changedField) bool { return !slices.Contains(leftAlone, f.path) }) {
			a.named[i].doubt = doubtful(object, one.entry.Time, at)
		}
	}
	return a
}

// makerOf returns who else made an object, or nothing if that isn't sure.
func makerOf(object client.Object, ours, others []noteOfFields) []noteOfFields {
	atOnce := func(n noteOfFields) bool {
		return n.entry.Time != nil && n.entry.Time.Equal(ptr.To(object.GetCreationTimestamp()))
	}
	if slices.ContainsFunc(ours, atOnce) {
		return nil
	}
	pick := func(is func(noteOfFields) bool) (some []noteOfFields) {
		for _, note := range others {
			if is(note) {
				some = append(some, note)
			}
		}
		return some
	}
	for _, some := range [][]noteOfFields{
		pick(func(n noteOfFields) bool { return atOnce(n) && n.hasContent() }), pick(atOnce), pick(noteOfFields.hasContent)} {
		if len(some) == 1 {
			return some
		} else if len(some) > 1 {
			return nil
		}
	}
	return nil
}

// text says it. unknown is who it was if the object doesn't say it. With onlyNamed it says nothing of the rest if somebody is named.
func (a authorship) text(unknown string, onlyNamed bool) string {
	if len(a.named) == 0 && len(a.taken) == 0 {
		return unknown
	}
	if len(a.named) == 0 && len(a.left) == 0 {
		return whoTook(a.taken)
	}
	if len(a.named) == 1 && len(a.left)+len(a.taken) == 0 {
		return a.named[0].String()
	}
	onlyNamed = onlyNamed && len(a.named) > 0
	var texts []string
	named := a.named
	if more := len(named) - maxWriters; more > 0 {
		texts, named = append(texts, fmt.Sprintf("%d who wrote before these", more)), named[more:]
	}
	for _, one := range named {
		texts = append(texts, redact.Sprintf("%s (%s)", one, shownFields(one.fields)))
	}
	if len(a.left) > 0 && !onlyNamed {
		texts = append(texts, redact.Sprintf("%s (%s)", unknown, shownFields(a.left)))
	}
	if len(a.taken) > 0 && !onlyNamed {
		texts = append(texts, redact.Sprintf("%s (%s)", somebodyUnknown, shownFields(a.taken)))
	}
	return redact.Join(texts, "; ")
}

// whoTook is who changed something after chorister had written it, if nobody is noted for that.
func whoTook(fields []changedField) string {
	if len(fields) == 1 && fields[0].path == ownersPath && fields[0].is == nil {
		return tookOwnerOff
	}
	return somebodyUnknown
}

// clientsOf says it for the details of an event, with when the first of them did it: which programs wrote these fields, and if no field is
// known, or nobody else wrote one, whoever wrote last. That can have been somebody who took the name of chorister's program: chorister asks
// this only about what it has no record of. Nothing is known if somebody else wrote last, but none of these fields.
// isPerhapsOurs says that chorister stopped before it could save what it wrote. since is for doubtful. from is nil if no time can be relied on.
func clientsOf(object client.Object, changed []changedField, last metav1.ManagedFieldsEntry, isPerhapsOurs bool, since *metav1.Time) (by string, from *metav1.Time) {
	if last.Time == nil {
		return "", nil
	}
	fields := slices.Clone(changed)
	for i := range fields {
		if label, ok := strings.CutPrefix(fields[i].path, "label["); ok { // See changedLabel.
			fields[i].path = labelsPath + "[" + label
		}
	}
	wrote, doubt := authorsOf(object, fields).since(object, since), doubtful(object, last.Time, since)
	if from = last.Time; doubt != "" {
		from = nil
	}
	switch {
	case len(wrote.named) == 0 && last.Manager == ourName() && isPerhapsOurs:
		return perhapsOurs + " at " + last.Time.UTC().Format(time.RFC3339) + doubt, from
	case len(wrote.named) == 0 && last.Manager == ourName():
		return "somebody " + underOurName + " at " + last.Time.UTC().Format(time.RFC3339) + doubt, from
	case len(wrote.named) == 0 && len(changed) > 0:
		return "", nil
	case len(wrote.named) == 0:
		return clientOf(last, doubt), from
	case len(wrote.named) == 1:
		return clientOf(wrote.named[0].entry, wrote.named[0].doubt), wrote.from()
	}
	texts := make([]string, 0, len(wrote.named))
	for _, one := range wrote.named[max(0, len(wrote.named)-maxWriters):] {
		texts = append(texts, redact.Sprintf("%s (%s)", clientOf(one.entry, one.doubt), shownFields(one.fields)))
	}
	return redact.Join(texts, "; "), wrote.from()
}

func clientOf(entry metav1.ManagedFieldsEntry, doubt string) string {
	return redact.Sprintf("%s at %s%s", entry.Manager, entry.Time.UTC().Format(time.RFC3339), doubt)
}

func shownFields(fields []changedField) string {
	return cutTo(redact.Join(shorten(namesOf(inOrder(fields)), "in fields"), ", "), maxWritten)
}

// from is when the first of those who are named wrote it, of whom that can be true.
func (a authorship) from() *metav1.Time {
	for _, one := range a.named {
		if one.doubt == "" {
			return one.entry.Time
		}
	}
	return nil
}

// noteOfFields is what the API server notes of one who wrote an object.
type noteOfFields struct {
	at     int // its place among all
	entry  metav1.ManagedFieldsEntry
	fields map[string]any
}

// hasContent says whether that is more than metadata and how it is going. Whoever writes a status says nothing about what it is, and
// not each kind has a subresource for that: the API server notes StackGres' program for an SGBackup like whoever made it.
func (n noteOfFields) hasContent() bool {
	for name := range n.fields {
		if name != "f:metadata" && name != "f:status" {
			return true
		}
	}
	return false
}

// hasState says whether that is something that ruleState goes by.
func (n noteOfFields) hasState() bool {
	metadata, _ := n.fields["f:metadata"].(map[string]any)
	return n.hasContent() || metadata["f:labels"] != nil || metadata["f:ownerReferences"] != nil
}

// heldField is a field of an object, or an entry of a map or a list, with the places of the notes that have it. An object can have thousands of
// fields, and all of them can differ, so all notes are read into one tree, and each entry of a list is looked up only once.
type heldField struct {
	says any
	kids map[string]*heldField
	// whole are those that have it and nothing in it, and part those that have something in it.
	whole, part []int
	// byKey are the entries of a list by what the notes call them, and byName by what compareValues calls them.
	byKey  map[string]map[string]int
	byName map[string]int
}

// add puts what one note has into the tree.
func (h *heldField) add(note int, set map[string]any) {
	for name, value := range set {
		if name == "." {
			continue
		}
		step, says, ok := h.find(name)
		if !ok {
			continue
		}
		kid := h.kids[step]
		if kid == nil {
			if h.kids == nil {
				h.kids = map[string]*heldField{}
			}
			kid = &heldField{says: says}
			h.kids[step] = kid
		}
		if inner, _ := value.(map[string]any); len(inner) > 0 {
			kid.part = append(kid.part, note)
			kid.add(note, inner)
		} else {
			kid.whole = append(kid.whole, note)
		}
	}
}

// find returns the step to what the API server calls name, and what is there: f:NAME is a field, or an entry of a map, and k:KEYS, v:VALUE and
// i:NUMBER are entries of a list, which have their number as their step.
func (h *heldField) find(name string) (step string, says any, ok bool) {
	how, rest, _ := strings.Cut(name, ":")
	if how == "f" {
		fields, _ := h.says.(map[string]any)
		return rest, fields[rest], true
	}
	list, _ := h.says.([]any)
	at := -1
	switch how {
	case "i":
		if number, err := strconv.Atoi(rest); err == nil {
			at = number
		}
	case "k", "v":
		var want any
		if json.Unmarshal([]byte(rest), &want) != nil {
			return "", nil, false
		}
		keys, _ := want.(map[string]any)
		names := slices.Sorted(maps.Keys(keys))
		if how == "v" {
			names = nil
		}
		by := fmt.Sprintf("%s%q", how, names)
		says := func(entry any) string {
			if how == "v" {
				return fmt.Sprint(entry)
			}
			fields, _ := entry.(map[string]any)
			values := make([]string, len(names))
			for i, name := range names {
				values[i] = fmt.Sprint(fields[name])
			}
			return fmt.Sprintf("%q", values)
		}
		if h.byKey[by] == nil {
			if h.byKey == nil {
				h.byKey = map[string]map[string]int{}
			}
			h.byKey[by] = map[string]int{}
			for i, entry := range list {
				if _, there := h.byKey[by][says(entry)]; !there {
					h.byKey[by][says(entry)] = i
				}
			}
		}
		if i, there := h.byKey[by][says(want)]; there {
			at = i
		}
	}
	if at < 0 || at >= len(list) {
		return "", nil, false
	}
	return strconv.Itoa(at), list[at], true
}

// holders returns the notes that have a field, or what it is in, as a whole, and those that have something in it.
func (h *heldField) holders(field changedField) (whole, part []int) {
	steps := stepsOf(field.path)
	for i := 0; i < len(steps); i++ {
		step := steps[i]
		if list, ok := h.says.([]any); ok {
			if h.byName == nil {
				h.byName = map[string]int{}
				for i, name := range itemNames(list) {
					h.byName[name] = i
				}
			}
			if at, ok := h.byName[step]; ok {
				step = strconv.Itoa(at)
			}
		}
		// The name of a limit has dots, and a path doesn't show where it ends: spec.hard.limits.cpu.
		for end := i + 1; h.kids[step] == nil && end < len(steps); end++ {
			if step += "." + steps[end]; h.kids[step] != nil {
				i = end
			}
		}
		if h = h.kids[step]; h == nil {
			return whole, nil
		}
		// The API server writes {} for what nobody can write in parts, and also for a list or a map of which this one has no entry. Those have
		// entries that somebody has.
		if isAbove := i < len(steps)-1; len(h.part) == 0 && (!isAbove || field.is != nil || !isEmpty(h.says)) {
			whole = append(whole, h.whole...)
		}
	}
	return whole, h.part
}

// stepsOf splits a path as compareValues writes it: name.name[entry]["another entry"].
func stepsOf(path string) (steps []string) {
	for path != "" {
		switch {
		case path[0] == '.':
			path = path[1:]
		case strings.HasPrefix(path, `["`):
			quoted, err := strconv.QuotedPrefix(path[1:])
			if err != nil {
				return append(steps, path)
			}
			name, _ := strconv.Unquote(quoted)
			steps, path = append(steps, name), strings.TrimPrefix(path[1+len(quoted):], "]")
		case path[0] == '[':
			name, rest, _ := strings.Cut(path[1:], "]")
			steps, path = append(steps, name), rest
		default:
			end := strings.IndexAny(path, ".[")
			if end < 0 {
				end = len(path)
			}
			steps, path = append(steps, path[:end]), path[end:]
		}
	}
	return steps
}

// isOtherOrder says whether a list has the same entries as before, in another order.
func isOtherOrder(field changedField) bool {
	was, isList := field.was.([]any)
	is, isToo := field.is.([]any)
	if !isList || !isToo || len(was) != len(is) {
		return false
	}
	sorted := func(list []any) []string {
		texts := make([]string, len(list))
		for i, one := range list {
			texts[i] = fmt.Sprint(one)
		}
		slices.Sort(texts)
		return texts
	}
	return slices.Equal(sorted(was), sorted(is))
}

// doubt is what a finding says next to the names of those who wrote the fields.
type doubt struct {
	// by is for a finding that isn't about who wrote something.
	by string
	// owners are those that the finding is about, if it is about nothing else.
	owners []metav1.OwnerReference
	// unknown is who it was if the object doesn't say it. Without it, it was somebody whom nobody knows, or something that changed what chorister
	// wrote on its way into the cluster, if cameBack says so about a field.
	unknown  string
	cameBack func(changedField) bool
	// after comes at the end.
	after string
	// onlyNamed says that what nobody is noted for needs no other explanation, if there is somebody.
	onlyNamed bool
	// since is when chorister last wrote all of the object, nil if that says nothing about what was found.
	since *metav1.Time
}

// joinBy puts who is known already before who was found now. Each look finds the last ones again, in another order and with other fields: whoever
// wrote after them took some over. So it goes name by name, and one is named again only for another time or for fields that aren't there yet.
func joinBy(last, by string) string {
	if last == "" || cutOff.MatchString(last) { // What is cut off has no room for more, and says so.
		return cmp.Or(last, by)
	}
	all := splitOutside(last, "; ")
	known := make([]namedBy, 0, len(all))
	writers := 0
	for _, text := range all {
		one := readNamed(text)
		known, writers = append(known, one), writers+one.before
		if one.isWriter {
			writers++
		}
	}
	for _, text := range splitOutside(by, "; ") {
		one := readNamed(text)
		if one.before > 0 && one.before <= writers || slices.ContainsFunc(known, one.isIn) {
			continue
		}
		all = append(all, text)
	}
	return cutTo(redact.Join(all, "; "), maxBy)
}

var (
	cutOff  = regexp.MustCompile(`\.\.\. \(cut off, \d+ bytes more\)$`)
	unnamed = regexp.MustCompile(`^(\d+) who wrote before these$`)
)

// namedBy is one of those that a finding says wrote something, see authorship.text.
type namedBy struct {
	text string
	// isWriter says that it names one with a time. who is that without the rest.
	isWriter bool
	who      string
	fields   []string
	// after is what comes behind that.
	after string
	// before is how many it stands for that aren't named.
	before int
}

func readNamed(text string) namedBy {
	one := namedBy{text: text}
	if found := unnamed.FindStringSubmatch(text); found != nil {
		one.before, _ = strconv.Atoi(found[1])
		return one
	}
	who, after, hasMore := text, "", false
	if parts := splitOutside(text, ". "); len(parts) > 1 {
		who, after = parts[0], text[len(parts[0]):]
	}
	one.who = splitOutside(who, " (")[0]
	fields := strings.TrimPrefix(who, one.who)
	if at := strings.Index(fields, notRelied); at >= 0 {
		fields = fields[at+len(notRelied):]
	}
	if fields, hasMore = strings.CutPrefix(fields, " ("); hasMore {
		one.fields = splitOutside(strings.TrimSuffix(fields, ")"), ", ")
	}
	one.after, one.isWriter = after, strings.HasPrefix(who, "who calls itself ")
	return one
}

// isIn says whether the other one says the same or more. One without fields is for all that differed then.
func (n namedBy) isIn(other namedBy) bool {
	return n.text == other.text || n.isWriter && n.who == other.who && (n.after == "" || n.after == other.after) &&
		(len(other.fields) == 0 || !slices.ContainsFunc(n.fields, func(f string) bool { return !slices.Contains(other.fields, f) }))
}

// splitOutside splits a text where it isn't in quotation marks: everybody chooses the name themselves, and it can look like the text between two.
func splitOutside(text, between string) (parts []string) {
	start, quoted := 0, false
	for i := 0; i < len(text); i++ {
		switch {
		case quoted && text[i] == '\\':
			i++
		case text[i] == '"':
			quoted = !quoted
		case !quoted && strings.HasPrefix(text[i:], between):
			parts = append(parts, text[start:i])
			start = i + len(between)
			i = start - 1
		}
	}
	return append(parts, text[start:])
}
