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
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// The status of an object has hashes of what the audit log says about its spec. So chorister can tell
// later which part changed, without a second copy of the spec.

// WholeSpec is the name of the hash over a whole spec among those of its parts. No field has a
// space in its name.
const WholeSpec = "whole spec"

// Parts splits a spec into its fields, and a list of things with names into
// those things: policy, owners, domains[payments].
func Parts(spec []byte) (map[string]string, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(spec, &fields); err != nil {
		return nil, fmt.Errorf("split a spec into its parts: %w", err)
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

// PartHashes returns the hashes of the parts of a spec by their names, and of all of it. After the hash of
// a part come those of its fields, as in "HASH?consumes=HASH&supplies=HASH". An application can have thousands
// of links, and all this has to find room in its status. So a hash is no longer than it has to be:
// with 128 bits, nobody finds two texts with the same one.
func PartHashes(spec []byte) (map[string]string, error) {
	parts, err := Parts(spec)
	if err != nil {
		return nil, err
	}
	hashes := map[string]string{WholeSpec: hash(string(spec))}
	for name, value := range parts {
		hashes[name] = hash(value)
		fields, each := map[string]json.RawMessage{}, url.Values{}
		if json.Unmarshal([]byte(value), &fields) != nil {
			continue
		}
		for field, value := range fields {
			if field != "name" || !strings.HasSuffix(name, "]") { // With another one it is another item.
				each.Set(field, hash(string(value)))
			}
		}
		if len(each) > 0 {
			hashes[name] += "?" + each.Encode()
		}
	}
	return hashes, nil
}

// HashFormat changes when PartHashes writes the hashes of the same spec in another way. Then those that an earlier
// version of chorister wrote say nothing about whether a spec changed.
func HashFormat() string {
	hashes, err := PartHashes([]byte(`{"plain":"a","object":{"field":1},"list":[{"name":"b","field":2}]}`))
	if err != nil {
		panic(err)
	}
	return fmt.Sprint(hashes)
}

func hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// ChangedParts returns the names of the parts whose hashes differ, sorted.
func ChangedParts(known, hashes map[string]string) (changed []string) {
	for name := range hashes {
		if known[name] != hashes[name] && name != WholeSpec {
			changed = append(changed, name)
		}
	}
	for name := range known {
		if _, ok := hashes[name]; !ok && name != WholeSpec {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed
}

// ChangedFields returns the fields in those parts, such as domains[payments]/consumes.
func ChangedFields(known, hashes map[string]string) (changed []string) {
	for _, part := range ChangedParts(known, hashes) {
		before, now := fieldHashes(known[part]), fieldHashes(hashes[part])
		names := maps.Clone(now)
		maps.Copy(names, before)
		for name := range names {
			if before[name] != now[name] {
				changed = append(changed, part+"/"+name)
			}
		}
	}
	slices.Sort(changed)
	return changed
}

// fieldHashes doesn't use url.ParseQuery, which takes 10,000 fields at most.
func fieldHashes(of string) map[string]string {
	hashes := map[string]string{}
	_, fields, _ := strings.Cut(of, "?")
	for field := range strings.SplitSeq(fields, "&") {
		if name, hash, ok := strings.Cut(field, "="); ok {
			name, _ = url.QueryUnescape(name) // PartHashes wrote it.
			hashes[name] = hash
		}
	}
	return hashes
}
