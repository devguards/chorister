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
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// Some webhooks put something else into each pod, such as a volume token-x7k2p, and in the next one it is token-9fk4d. chorister asks for two
// pods without making them, and goes on with a third one, which runs, only if it fits both: where the two are the same it has to be the same too,
// and where they differ it has to look like them. Whatever else is in it isn't from that webhook, such as a variable that loads a library.

// variation is what differs between pods that something changes in the same way.
type variation struct {
	// fields are those of the third pod, and lists what is another one in each: the list for an entry with another name, or the field.
	fields, lists map[string]bool
}

func newVariation() *variation {
	return &variation{fields: map[string]bool{}, lists: map[string]bool{}}
}

// fits says whether c is what a and b are, all of them from podContent.
func (v *variation) fits(path string, a, b, c any) bool {
	if isSame(path, a, b) {
		return isSame(path, a, c)
	}
	switch a := a.(type) {
	case map[string]any:
		b, isMap := b.(map[string]any)
		c, isToo := c.(map[string]any)
		if !isMap || !isToo {
			return false
		}
		names := maps.Clone(a)
		maps.Copy(names, b)
		maps.Copy(names, c)
		for name := range names {
			if !v.fits(strings.TrimPrefix(path+"."+name, "."), a[name], b[name], c[name]) {
				return false
			}
		}
		return true
	case []any:
		b, isList := b.([]any)
		c, isToo := c.([]any)
		return isList && isToo && len(a) == len(b) && len(a) == len(c) && v.fitLists(path, a, b, c)
	case string:
		b, isText := b.(string)
		c, isToo := c.(string)
		if !isText || !isToo || saysWhatRuns(path) || !looksLike(a, b, c, !strings.HasSuffix(path, ".value")) {
			return false
		}
		v.fields[path], v.lists[path] = true, true
		return true
	}
	return false
}

// fitLists takes the entries in their order, because that says which one has another name: init containers run in it, and a variable can use those before it.
func (v *variation) fitLists(path string, a, b, c []any) bool {
	names, others, thirds := itemNames(a), itemNames(b), itemNames(c)
	for i := range a {
		at, inside := fmt.Sprintf("%s[%d]", path, i), v
		if names != nil && others != nil && thirds != nil {
			at = path + itemName(thirds[i])
			if names[i] != others[i] || names[i] != thirds[i] {
				if saysWhatRuns(at) {
					return false
				}
				v.fields[at], v.lists[path] = true, true
				inside = newVariation() // It is one that differs, and not each of its fields.
			}
		}
		if !inside.fits(at, a[i], b[i], c[i]) {
			return false
		}
	}
	return true
}

// isSame asks compareValues, which knows what an empty value means and what the API server writes there by itself. For that it needs the name of the field.
func isSame(path string, a, b any) bool {
	same := true
	differs := func(string, any, any) { same = false }
	names := withoutNames(path)
	if name := names[len(names)-1]; name != "" && strings.HasSuffix(path, name) && (!isObject(a) || !isObject(b)) {
		compareValues(strings.TrimSuffix(strings.TrimSuffix(path, name), "."), map[string]any{name: a}, map[string]any{name: b}, differs)
	} else {
		compareValues(path, a, b, differs)
	}
	return same
}

// looksLike says whether c has what a and b have in common at their beginning and end, and in between the same kind of text. A part that is the same only by
// chance doesn't count, so what they have in common ends at a separator. needsCommon says that there has to be something: otherwise every name would do.
func looksLike(a, b, c string, needsCommon bool) bool {
	begin := commonBegin(a, b)
	a, b = a[len(begin):], b[len(begin):]
	end := commonEnd(a, b)
	middles := a[:len(a)-len(end)] + b[:len(b)-len(end)]
	if needsCommon && !strings.ContainsFunc(begin+end, isLetterOrDigit) || len(c) <= len(begin)+len(end) || !strings.HasPrefix(c, begin) || !strings.HasSuffix(c, end) {
		return false
	}
	isNumber := !strings.ContainsFunc(middles, func(r rune) bool { return !unicode.IsDigit(r) })
	return !strings.ContainsFunc(c[len(begin):len(c)-len(end)], func(r rune) bool {
		switch {
		case unicode.IsDigit(r):
			return false
		case isNumber:
			return true
		case unicode.IsLower(r):
			return !strings.ContainsFunc(middles, unicode.IsLower)
		case unicode.IsUpper(r):
			return !strings.ContainsFunc(middles, unicode.IsUpper)
		}
		return !strings.ContainsRune(middles, r)
	})
}

func isLetterOrDigit(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// commonBegin returns what both begin with, up to the last separator, or up to a number.
func commonBegin(a, b string) string {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	begin := strings.TrimRightFunc(a[:n], unicode.IsDigit)
	isNumber := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	if isNumber(a[len(begin):]) && isNumber(b[len(begin):]) {
		return begin
	}
	return strings.TrimRightFunc(begin, isLetterOrDigit)
}

// commonEnd returns what both end with, from the first separator on.
func commonEnd(a, b string) string {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	return strings.TrimLeftFunc(a[len(a)-n:], isLetterOrDigit)
}

// isLikeNew says whether an entry of a list that a pod got on its way in is like one that both new pods have there, with another name.
func isLikeNew(had changedField, next, another []changedField) bool {
	if had.was != nil || !inLastBrackets.MatchString(had.path) || saysWhatRuns(had.path) {
		return false
	}
	added := func(fields []changedField) (values []any) {
		for _, field := range fields {
			if field.was == nil && inLastBrackets.MatchString(field.path) && listOf(field.path) == listOf(had.path) {
				values = append(values, field.is)
			}
		}
		return values
	}
	return slices.ContainsFunc(added(next), func(a any) bool {
		return slices.ContainsFunc(added(another), func(b any) bool { return newVariation().fits(had.path, a, b, had.is) })
	})
}

// fieldsIn returns the paths of all fields in value, without what they say.
func fieldsIn(path string, value any) []string {
	var all []string
	switch v := value.(type) {
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(v)) {
			all = append(all, path+"."+name)
			all = append(all, fieldsIn(path+"."+name, v[name])...)
		}
	case []any:
		for _, item := range v {
			all = append(all, fieldsIn(path+"[]", item)...)
		}
	}
	return all
}
