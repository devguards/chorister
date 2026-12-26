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

	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/redact"
)

// An event has all of a spec. Nobody finds a change in a large one, so the spec is split
// into parts, and an event about a change names the parts that changed and shows
// each on its own, too.

const (
	// maxPartLen is how long a list in an event gets before the next event goes on with it.
	maxPartLen = 8 << 10
	// maxPartsLen limits all parts that an event shows besides the whole spec, so that it takes few lines.
	maxPartsLen = 32 << 10
)

func hashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// specDetails describes a spec in the details of an event: the whole, its hash, and the parts
// whose hashes differ from those on record.
func specDetails(spec []byte, hashes, known map[string]string) (details map[string]string, err error) {
	parts, err := diff.Parts(spec)
	if err != nil {
		return nil, err
	}
	// The hash is of what the event shows. One over a secret would let people try guesses.
	shown := redact.Text(string(spec))
	details = map[string]string{"spec": shown, "specHash": hashText(shown)}
	changed := diff.ChangedParts(known, hashes)
	if known == nil {
		return details, nil // Everything is new.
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
		size := len(quoted) + len(name) + len(`"spec.":,`)
		if size > room {
			left++
			continue
		}
		room -= size
		details["spec."+name] = value
	}
	if left > 0 {
		details["onlyInSpec"] = fmt.Sprintf("%d of %d changed parts are too long to be here twice, and stand in spec only", left, len(changed))
	}
	switch {
	case len(changed) > 0:
		details["changed"] = strings.Join(changed, ", ")
		if fields := diff.ChangedFields(known, hashes); len(fields) > 0 {
			details["changedFields"] = strings.Join(fields, ", ")
		}
	case known[diff.WholeSpec] == hashes[diff.WholeSpec]:
		details[undoneDetail] = undoneReason
	default:
		details["changed"] = "only the order of a list"
	}
	return details, nil
}
