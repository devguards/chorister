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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/chorister-dev/chorister/internal/redact"
)

// An event has room for a small part of a large spec only. So the spec is split
// into parts, and an event about a change names the parts that changed and shows
// each on its own. The hash over the whole spec tells even where a part is cut.

const (
	// maxPartLen is about where the audit package cuts a text.
	maxPartLen = 8 << 10
	// maxPartsLen limits all parts in one event, well below the length at which
	// the audit package drops the details altogether.
	maxPartsLen = 32 << 10

	// wholeSpec is the name of the hash over the whole spec among those of its parts. No
	// field has a space in its name.
	wholeSpec = "whole spec"
)

// specParts splits a spec into its fields, and a list of things with names into
// those things: policy, owners, domains[payments].
func specParts(spec []byte) (map[string]string, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(spec, &fields); err != nil {
		return nil, fmt.Errorf("split spec for the audit log: %w", err)
	}
	parts := map[string]string{}
	for field, value := range fields {
		items := namedItems(value)
		if items == nil {
			parts[field] = string(value)
		}
		for name, item := range items {
			parts[field+"["+name+"]"] = item
		}
	}
	return parts, nil
}

// namedItems returns the items of a JSON list by name, or nil if it isn't a list
// or its items have no names of their own.
func namedItems(value json.RawMessage) map[string]string {
	var list []json.RawMessage
	if json.Unmarshal(value, &list) != nil {
		return nil
	}
	items := map[string]string{}
	for _, item := range list {
		var named struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(item, &named) != nil || named.Name == "" || items[named.Name] != "" {
			return nil // Two items with one name would hide one of them.
		}
		items[named.Name] = string(item)
	}
	return items
}

// isField tells whether a name among the hashes of a spec is that of a field in a part,
// such as domains[payments]/consumes.
func isField(name string) bool {
	return strings.Contains(name[strings.LastIndex(name, "]")+1:], "/")
}

// hashParts returns the hashes of the parts of a spec, of the fields in them, and of all of it.
func hashParts(spec []byte) (map[string]string, error) {
	parts, err := specParts(spec)
	if err != nil {
		return nil, err
	}
	hashes := map[string]string{wholeSpec: hashText(string(spec))}
	for name, value := range parts {
		hashes[name] = hashText(value)
		fields := map[string]json.RawMessage{}
		if json.Unmarshal([]byte(value), &fields) == nil {
			for field, value := range fields {
				hashes[name+"/"+field] = hashText(string(value))
			}
		}
	}
	return hashes, nil
}

// changedParts returns the parts that differ, or with fields the fields in them, sorted.
func changedParts(known, hashes map[string]string, fields bool) []string {
	var changed []string
	for name := range hashes {
		if known[name] != hashes[name] && name != wholeSpec && isField(name) == fields {
			changed = append(changed, name)
		}
	}
	for name := range known {
		if _, ok := hashes[name]; !ok && name != wholeSpec && isField(name) == fields {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed
}

func hashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// specDetails describes a spec in the details of an event: the whole, as far as it
// fits, its hash, and the parts whose hashes differ from those on record.
func specDetails(spec []byte, hashes, known map[string]string) (details map[string]string, err error) {
	parts, err := specParts(spec)
	if err != nil {
		return nil, err
	}
	// The hash is of what the event shows. One over a secret would let people try guesses.
	shown := redact.Text(string(spec))
	details = map[string]string{"spec": shown, "specHash": hashText(shown)}
	changed := changedParts(known, hashes, false)
	if known == nil && len(spec) < maxPartLen/2 {
		return details, nil // New, and it certainly fits as a whole.
	}
	// Short ones first, so that nobody can push one out by making another one long.
	// Items of a list come last, because there can be any number of them.
	slices.SortFunc(changed, func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.Count(a, "["), strings.Count(b, "[")),
			cmp.Compare(len(parts[a]), len(parts[b])), cmp.Compare(a, b))
	})
	left, room := 0, maxPartsLen
	for _, name := range changed {
		value, ok := parts[name]
		if _, left := hashes[name]; !ok && left {
			value = "a default of the kind"
		} else if !ok {
			value = "removed"
		}
		quoted, _ := json.Marshal(value) // a string can't fail
		size := min(len(quoted), maxPartLen) + len(name) + len(`"spec.":,`)
		if size > room {
			left++
			continue
		}
		room -= size
		details["spec."+name] = value
	}
	if left > 0 {
		details["partsNotShown"] = fmt.Sprintf("%d of %d changed parts had no room", left, len(changed))
	}
	switch {
	case known == nil:
	case len(changed) > 0:
		details["changed"] = strings.Join(changed, ", ")
		if fields := changedParts(known, hashes, true); len(fields) > 0 {
			details["changedFields"] = strings.Join(fields, ", ")
		}
	case known[wholeSpec] == hashes[wholeSpec]:
		details[undoneDetail] = undoneReason
	default:
		details["changed"] = "only the order of a list"
	}
	return details, nil
}
