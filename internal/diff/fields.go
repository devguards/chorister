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

package diff

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
)

const (
	// maxValue is how many characters of a value people get to see.
	maxValue = 4000
	// longValue is from how many characters on what stays the same in a value is left out.
	longValue = 300
	// around is how much of it stays, before and after what changes.
	around = 40
)

// Fields returns every field that differs between two objects, with the old and the new value
// as JSON and without secrets. before is nil if there was nothing: then it returns all fields.
// It knows no field by name, so none can be forgotten.
func Fields(before, after any) ([]choristerv1alpha1.FieldChange, error) {
	return compare(before, after, false)
}

// Paths returns only which fields differ, in the order of Fields. It doesn't look for secrets in the values, because
// that takes seconds for a megabyte, and a webhook has ten.
func Paths(before, after any) ([]string, error) {
	changes, err := compare(before, after, true)
	paths := make([]string, 0, len(changes))
	for _, change := range changes {
		paths = append(paths, change.Path)
	}
	return paths, err
}

func compare(before, after any, onlyPaths bool) ([]choristerv1alpha1.FieldChange, error) {
	was, err := flatten(before, onlyPaths)
	if err != nil {
		return nil, err
	}
	is, err := flatten(after, onlyPaths)
	if err != nil {
		return nil, err
	}
	var changes []choristerv1alpha1.FieldChange
	add := func(path string, a, b field) {
		if a == b {
			return
		}
		if onlyPaths {
			changes = append(changes, choristerv1alpha1.FieldChange{Path: path})
			return
		}
		from, to := Brief(a.shown, b.shown, maxValue)
		if from == to {
			to += " (another value, but not shown)"
		}
		changes = append(changes, choristerv1alpha1.FieldChange{Path: path, From: from, To: to, Private: a.private || b.private})
	}
	for path, a := range was.fields {
		add(path, a, is.fields[path])
	}
	for path, b := range is.fields {
		if _, both := was.fields[path]; !both {
			add(path, field{}, b)
		}
	}
	for path, names := range was.orders {
		// A variable can use those before it, so the order counts too.
		a, b := common(names, is.orders[path]), common(is.orders[path], names)
		add(path+" (order)", field{raw: a, shown: a}, field{raw: b, shown: b})
	}
	// Any number of items can be in a list, so they come after the rest.
	slices.SortFunc(changes, func(a, b choristerv1alpha1.FieldChange) int {
		return cmp.Or(cmp.Compare(strings.Count(a.Path, "["), strings.Count(b.Path, "[")), cmp.Compare(a.Path, b.Path))
	})
	return changes, nil
}

// field is one value as it is, to compare, and as approvers may see it. private is true if
// it is one of those that the audit log and the evidence always leave out.
type field struct {
	raw, shown string
	private    bool
}

type fields struct {
	fields map[string]field
	orders map[string][]string // the names in each list of things with names
}

func flatten(object any, onlyPaths bool) (fields, error) {
	f := fields{map[string]field{}, map[string][]string{}}
	if object == nil {
		return f, nil
	}
	data, err := json.Marshal(object)
	if err != nil {
		return f, fmt.Errorf("compare: %w", err)
	}
	var tree any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber() // A float would make two large numbers the same.
	if err := decoder.Decode(&tree); err != nil {
		return f, fmt.Errorf("compare: %w", err)
	}
	shown, logged := tree, tree
	if !onlyPaths {
		shown, logged = redact.Secrets(tree), redact.Fields(tree)
	}
	f.walk("", tree, shown, logged)
	return f, nil
}

var (
	simpleName = regexp.MustCompile(`^\w+$`)
	plainName  = regexp.MustCompile(`^[\w./-]+$`)
)

// walk adds value under path. shown is the same value as approvers may see it, and logged as
// the audit log may have it, where *** can stand for all of it.
func (f fields) walk(path string, value, shown, logged any) {
	switch v := value.(type) {
	case map[string]any:
		if len(v) == 0 {
			break
		}
		for key := range v {
			under := path + "." + key
			if !simpleName.MatchString(key) {
				under = path + "[" + quoted(key) + "]"
			}
			f.walk(strings.TrimPrefix(under, "."), v[key], shown.(map[string]any)[key], within(logged, key))
		}
		return
	case []any:
		names := namesOf(v)
		if names == nil {
			break
		}
		f.orders[path] = names
		for i, name := range names {
			item, seen, inLog := v[i].(map[string]any), shown.([]any)[i].(map[string]any), logged
			if all, ok := logged.([]any); ok {
				inLog = all[i]
			}
			under := path + "[" + quoted(name) + "]"
			delete(item, "name")
			delete(seen, "name")
			if content, ok := item["value"]; ok && len(item) == 1 {
				f.walk(under, content, seen["value"], within(inLog, "value"))
			} else {
				f.walk(under, item, seen, inLog)
			}
		}
		return
	}
	if path == "" {
		return // The object itself, without any fields.
	}
	seen := text(shown)
	f.fields[path] = field{text(value), printable(seen), logged == redact.Hidden || seen != text(logged)}
}

// within returns a field of an object. If *** stands for the object, it does for the field, and
// also if the name of the field has a secret in it, so that it has another one there.
func within(object any, key string) any {
	if fields, ok := object.(map[string]any); ok {
		if field, ok := fields[key]; ok {
			return field
		}
		return redact.Hidden
	}
	return object
}

// quoted returns a name so that it can't look like the text around it.
func quoted(name string) string {
	if plainName.MatchString(name) {
		return name
	}
	return strconv.Quote(name)
}

// namesOf returns the names of the items of a list, or nil if not each has one of its own. A webhook
// compares lists before the schema limits how long they are, so nothing here goes over a list for each item.
func namesOf(list []any) []string {
	var names []string
	seen := make(map[string]bool, len(list))
	for _, item := range list {
		fields, _ := item.(map[string]any)
		name, _ := fields["name"].(string)
		if name == "" || seen[name] {
			return nil
		}
		seen[name] = true
		names = append(names, name)
	}
	return names
}

func common(names, others []string) string {
	isOther := make(map[string]bool, len(others))
	for _, name := range others {
		isOther[name] = true
	}
	var both []string
	for _, name := range names {
		if isOther[name] {
			both = append(both, quoted(name))
		}
	}
	return strings.Join(both, ", ")
}

func text(value any) string {
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value) // It was JSON before.
	return strings.TrimSuffix(b.String(), "\n")
}

// printable shows characters that a terminal obeys or that nobody sees, such as those that
// turn the direction of a text around.
func printable(text string) string {
	var b strings.Builder
	for _, r := range text {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
	}
	return b.String()
}

// Brief shortens two long values to what differs, to most characters each, and says how much it left out.
func Brief(from, to string, most int) (string, string) {
	a, b := []rune(from), []rune(to)
	start, end := 0, 0
	if len(a) > longValue || len(b) > longValue {
		for start < min(len(a), len(b)) && a[start] == b[start] {
			start++
		}
		for end < min(len(a), len(b))-start && a[len(a)-1-end] == b[len(b)-1-end] {
			end++
		}
		start, end = max(start-around, 0), max(end-around, 0)
	}
	cut := func(value []rune) string {
		if len(value) == 0 {
			return ""
		}
		middle, after := value[start:len(value)-end], ""
		if len(middle) > most {
			middle, after = middle[:most], fmt.Sprintf(" [%d more characters]", len(middle)-most)
		}
		short := string(middle) + after
		if start > 0 {
			short = fmt.Sprintf("[%d characters that stay] ", start) + short
		}
		if end > 0 {
			short += fmt.Sprintf(" [%d characters that stay]", end)
		}
		return short
	}
	return cut(a), cut(b)
}
