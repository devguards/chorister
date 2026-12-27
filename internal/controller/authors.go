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
	"encoding/json"
	"fmt"
	"reflect"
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
)

// author is somebody else than chorister who wrote fields that differ.
type author struct {
	entry  metav1.ManagedFieldsEntry
	fields []changedField
}

func (a author) String() string {
	return redact.Sprintf("who calls itself %q, at %s", a.entry.Manager, a.entry.Time.UTC().Format(time.RFC3339))
}

// authorship is who wrote the fields that differ, the last one at the end. left are those that nobody else is noted for.
type authorship struct {
	named []author
	left  []changedField
}

// authorsOf looks up who wrote these fields as they are now.
func authorsOf(object client.Object, changed []changedField) (all authorship) {
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		return authorship{left: changed}
	}
	var ours, others []noteOfFields
	for _, entry := range object.GetManagedFields() {
		note := noteOfFields{entry: entry}
		if entry.Subresource == ofStatus || entry.FieldsV1 == nil || json.Unmarshal(entry.FieldsV1.Raw, &note.fields) != nil {
			continue
		}
		if entry.Manager == ourName() {
			ours = append(ours, note)
		} else if entry.Time != nil { // Without a time, somebody claimed what was there already and changed nothing.
			others = append(others, note)
		}
	}
	slices.SortStableFunc(others, func(a, b noteOfFields) int { return a.entry.Time.Compare(b.entry.Time.Time) })
	notes := slices.Concat(ours, others)
	add := func(note noteOfFields, field changedField) {
		at := slices.IndexFunc(all.named, func(a author) bool { return reflect.DeepEqual(a.entry, note.entry) })
		if at < 0 {
			at, all.named = len(all.named), append(all.named, author{entry: note.entry})
		}
		all.named[at].fields = append(all.named[at].fields, field)
	}
	isAnother := slices.ContainsFunc(changed, func(f changedField) bool { return f.path == uidPath })
	for _, field := range changed {
		var wrote []noteOfFields
		holds := func(n noteOfFields) holding { return holdsOf(n, notes, content, field) }
		if !slices.ContainsFunc(ours, func(n noteOfFields) bool { return holds(n) == holdsAll }) {
			for _, note := range others {
				if has := holds(note); has == holdsAll || has == holdsPart && !isOtherOrder(field) {
					wrote = append(wrote, note)
				}
			}
		}
		// Whoever changes a value takes it from everybody who had it. Next to somebody who did that with an update, others can only
		// have applied what was there by then.
		if at := slices.IndexFunc(wrote, func(n noteOfFields) bool { return n.entry.Operation == metav1.ManagedFieldsOperationUpdate }); at >= 0 {
			wrote = wrote[at : at+1]
		}
		if len(wrote) == 0 && isAnother { // Whoever made it chose also what it lacks.
			wrote = makerOf(object, ours, others)
		} else if field.path == generationPath { // It says the same as before, so it isn't known which field it was.
			for _, note := range others {
				if note.hasContent() {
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
	if len(a.named) == 0 {
		return unknown
	}
	if len(a.named) == 1 && len(a.left) == 0 {
		return a.named[0].String()
	}
	fields := func(some []changedField) string {
		return cutTo(redact.Join(shorten(namesOf(inOrder(some)), "in fields"), ", "), maxWritten)
	}
	var texts []string
	named := a.named
	if more := len(named) - maxWriters; more > 0 {
		texts, named = append(texts, fmt.Sprintf("%d who wrote before these", more)), named[more:]
	}
	for _, one := range named {
		texts = append(texts, redact.Sprintf("%s (%s)", one, fields(one.fields)))
	}
	if len(a.left) > 0 && !onlyNamed {
		texts = append(texts, redact.Sprintf("%s (%s)", unknown, fields(a.left)))
	}
	return redact.Join(texts, "; ")
}

// from is when the first of those who are named wrote it.
func (a authorship) from() *metav1.Time {
	if len(a.named) == 0 {
		return nil
	}
	return a.named[0].entry.Time
}

// noteOfFields is what the API server notes of one who wrote an object.
type noteOfFields struct {
	entry  metav1.ManagedFieldsEntry
	fields map[string]any
}

// hasContent says whether that is more than metadata.
func (n noteOfFields) hasContent() bool {
	for name := range n.fields {
		if name != "f:metadata" {
			return true
		}
	}
	return false
}

type holding int

const (
	holdsNothing holding = iota
	// holdsPart is for somebody who wrote something in the field.
	holdsPart
	// holdsAll is for somebody who wrote the field, or something that it is a part of and that nobody can write in parts.
	holdsAll
)

// holdsOf says whether that one wrote a field of the object with this content. all are the notes of the object.
func holdsOf(n noteOfFields, all []noteOfFields, content map[string]any, field changedField) holding {
	part, whole := holdsIn(n.fields, content, "", field.path)
	if part {
		return holdsPart
	}
	for _, one := range whole {
		// The API server writes {} for what nobody can write in parts, and also for a list or a map of which this one has no entry. Those
		// have entries that somebody has.
		inParts := one.path != field.path && field.is == nil && isEmpty(one.says) || slices.ContainsFunc(all, func(other noteOfFields) bool {
			has, _ := holdsIn(other.fields, content, "", one.path)
			return has
		})
		if !inParts {
			return holdsAll
		}
	}
	return holdsNothing
}

type heldWhole struct {
	path string
	says any
}

// holdsIn says whether a set of fields has some in this field, and lists those that this field is, or is in.
func holdsIn(set map[string]any, object any, path, field string) (part bool, whole []heldWhole) {
	for name, value := range set {
		inner, _ := value.(map[string]any)
		child, paths := entryIn(object, path, name)
		for _, p := range paths {
			switch {
			case isUnder(field, p) && len(inner) == 0:
				whole = append(whole, heldWhole{p, child})
			case isUnder(p, field):
				part = true
			case isUnder(field, p):
				has, more := holdsIn(inner, child, p, field)
				part, whole = part || has, append(whole, more...)
			}
		}
	}
	return part, whole
}

// isUnder says whether a path is another one or goes on after it.
func isUnder(path, of string) bool {
	rest, ok := strings.CutPrefix(path, of)
	return ok && (rest == "" || rest[0] == '.' || rest[0] == '[')
}

// entryIn returns what the API server calls name in an object, and the paths that compareValues can have for it: f:NAME is a field, or an
// entry of a map, and k:KEYS, v:VALUE and i:NUMBER are entries of a list.
func entryIn(object any, path, name string) (child any, paths []string) {
	how, rest, _ := strings.Cut(name, ":")
	if how == "f" {
		return writtenIn(object, name), []string{strings.TrimPrefix(path+"."+rest, "."), path + itemName(rest)}
	}
	list, _ := object.([]any)
	for i, item := range list {
		if how == "i" && rest != strconv.Itoa(i) || how != "i" && writtenIn([]any{item}, name) == nil {
			continue
		}
		paths = []string{fmt.Sprintf("%s[%d]", path, i)}
		if names := itemNames(list); names != nil {
			paths = append(paths, path+itemName(names[i]))
		}
		return item, paths
	}
	return nil, nil
}

// isOtherOrder says whether a list has the same entries as before, in another order.
func isOtherOrder(field changedField) bool {
	was, isList := field.was.([]any)
	is, isToo := field.is.([]any)
	if !isList || !isToo || len(was) != len(is) {
		return false
	}
	return !slices.ContainsFunc(was, func(one any) bool {
		return !slices.ContainsFunc(is, func(other any) bool { return reflect.DeepEqual(one, other) })
	})
}

// doubt is what a finding says next to the names of those who wrote the fields.
type doubt struct {
	// by is for a finding that isn't about who wrote something.
	by string
	// owners are those that the finding is about, if it is about nothing else.
	owners []metav1.OwnerReference
	// unknown is who it was if the object doesn't say it. Without it, something changed it on its way into the cluster.
	unknown string
	// after comes at the end.
	after string
	// onlyNamed says that what nobody is noted for needs no other explanation, if there is somebody.
	onlyNamed bool
}

// joinBy puts who is known already before who was found now. Each look finds the last one again.
func joinBy(last, by string) string {
	between := func(text string) string { return redact.Join([]string{"", text, ""}, "; ") }
	if last == "" {
		return by
	}
	if strings.Contains(between(last), between(by)) {
		return last
	}
	return cutTo(redact.Join([]string{last, by}, "; "), maxBy)
}
