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
	"regexp"
	"slices"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/redact"
)

// What somebody else changed goes on record with the names of all fields, and with what they said and
// say. Whoever changes something decides how many fields that are and how long they are, so there are
// limits: a status that is too big can't be saved, and then nothing is put right. But whoever fills the
// room must not hide anything with that:
//   - What decides what runs and what it may do comes first, see deciding.
//   - Names that have no room are counted, by what they are names of.
//   - Long values share the room, so none takes away that of another, and each says what it lacks.

const (
	// maxNames and maxValues are how many bytes the names and the values of one object take. A database
	// has ten objects, and all of them are in its status, which has to stay below 1.5 MiB.
	maxNames  = 16 << 10
	maxValues = 24 << 10
	// maxBy is how many bytes there are at most about who changed one object. whoWrote takes about 13000.
	maxBy = 16 << 10
	// leastValue is how much of each value there is at least, as long as there is room.
	leastValue = 200
	// maxGroups is how many groups of names without room are told apart.
	maxGroups = 20

	notThere = "not there"
	// configData is the field of a ConfigMap with its settings.
	configData = "data"
)

// changedField is one field that somebody else changed. A value is nil if the field wasn't or isn't there.
type changedField struct {
	path string
	// shown is the path for people, if a value is in the path. Else it is empty.
	shown   string
	was, is any
	// wasUnknown says that chorister doesn't know what it was.
	wasUnknown bool
	// onlyIfNoted says that whoever made the object, or wrote it last, isn't named for this field: only somebody who is noted for it.
	onlyIfNoted bool
}

// shownNames returns the path of each without what may be a secret.
func shownNames(changed []changedField) []string {
	paths := make([]string, len(changed))
	for i, field := range changed {
		paths[i] = cmp.Or(field.shown, field.path)
	}
	return redact.Paths(paths)
}

// arguments are those of a container with its command, which says what they mean: after sh -c they are a script.
type arguments struct{ command, are any }

func argumentsAfter(command, are any) any {
	if are == nil {
		return nil
	}
	return arguments{command, are}
}

var (
	// deciding are the fields that say what runs and what it may do, the first ones before all others.
	deciding = [][]string{
		{"image", "command", "args", "containers", "initContainers", "ephemeralContainers"},
		{"serviceAccountName", "serviceAccount", "automountServiceAccountToken", "securityContext", "hostNetwork", "hostPID", "hostIPC", "hostUsers", "shareProcessNamespace",
			"runtimeClassName", "volumes", "volumeMounts", "volumeDevices", "volumeClaimTemplates", "envFrom", "valueFrom", "lifecycle", "hostAliases", "dnsConfig",
			"subjects", "roleRef", "rules", "ingress", "egress", "ingressDeny", "egressDeny", "specs"},
	}
	// madeUp are maps whose names anybody can make up.
	madeUp = []string{"labels", "annotations"}

	inBrackets = regexp.MustCompile(`\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\]`)
	plainName  = regexp.MustCompile(`^[\w./:-]+$`)
)

// itemName returns the name of an entry of a list or a map so that it can't look like the path around it.
func itemName(name string) string {
	if plainName.MatchString(name) {
		return "[" + name + "]"
	}
	return fmt.Sprintf("[%q]", name)
}

// withoutNames is a path without the names of entries, and split.
func withoutNames(path string) []string {
	return strings.Split(inBrackets.ReplaceAllString(path, ""), ".")
}

func isMadeUp(path []string) bool {
	return slices.ContainsFunc(path, func(part string) bool { return slices.Contains(madeUp, part) })
}

// weight is lower for what comes first.
func (f changedField) weight() int {
	path := withoutNames(f.path)
	switch {
	case isMadeUp(path):
		return len(deciding) + 2
	case slices.Contains(deciding[0], path[len(path)-1]):
		return 0
	case slices.ContainsFunc(path, func(part string) bool { return slices.Contains(deciding[1], part) }):
		return 1
	case slices.Contains(path, "env"):
		return len(deciding) + 1
	}
	return len(deciding)
}

// inOrder sorts the fields by weight and name, and leaves out those that are there twice.
func inOrder(changed []changedField) []changedField {
	slices.SortStableFunc(changed, func(a, b changedField) int {
		return cmp.Or(cmp.Compare(a.weight(), b.weight()), cmp.Compare(a.path, b.path))
	})
	return slices.CompactFunc(changed, func(a, b changedField) bool { return a.path == b.path })
}

// namesOf returns the names of the fields, which are inOrder.
func namesOf(changed []changedField) []string {
	names, shown := make([]string, 0, len(changed)), shownNames(changed)
	room := maxNames
	for i, field := range changed {
		if room -= len(field.path); room < 0 && i > 0 {
			return append(names, others(changed[i:]))
		}
		names = append(names, shown[i])
	}
	return names
}

const andMore = "and "

// others says how many fields these are, and of what.
func others(changed []changedField) string {
	var order []string
	count := map[string]int{}
	for _, field := range changed {
		what := strings.Join(withoutNames(field.path), ".")
		if count[what] == 0 && len(order) == maxGroups {
			what = "others"
		}
		if count[what]++; count[what] == 1 && what != "others" {
			order = append(order, what)
		}
	}
	if count["others"] > 0 {
		order = append(order, "others")
	}
	texts := make([]string, 0, len(order))
	for _, what := range order {
		name := what
		if len(name) > 200 {
			name = name[:200] + "..."
		}
		texts = append(texts, fmt.Sprintf("%d %s", count[what], name))
	}
	return fmt.Sprintf("%s%d more (%s)", andMore, len(changed), redact.Join(texts, ", "))
}

// shorten is for conditions: it names the first fields, and says where all of them are.
func shorten(fields []string, where string) []string {
	more := len(fields) - maxFields
	if more <= 0 {
		return fields
	}
	text := fmt.Sprintf("%s%d more", andMore, more)
	if strings.HasPrefix(fields[len(fields)-1], andMore) {
		text = andMore + "more"
	}
	return append(slices.Clone(fields[:maxFields]), text+", all "+where)
}

// loggedValue returns what the log may have of a field, or false if that is nothing.
func loggedValue(path string, value any) (string, bool) {
	if value == nil {
		return "", true
	}
	parts := withoutNames(path)
	last := parts[len(parts)-1]
	text, isText := value.(string)
	switch {
	case parts[0] == "metadata" && isMadeUp(parts): // It says whether it is there.
		value = redact.Hidden
	case isMadeUp(parts), slices.Contains(parts, "l7"), last == "value" && isText: // of a variable or a header
		return "", false
	case parts[0] == "binaryData":
		return "", false
	case len(parts) == 1 && strings.HasPrefix(path, last+"[") && isText: // an entry of a ConfigMap
		value = redact.Setting(strings.Trim(strings.TrimPrefix(path, last), `["]`), text)
	case path == configData: // all of them
		entries, _ := value.(map[string]any)
		clean := make(map[string]any, len(entries))
		for name, entry := range entries {
			clean[name] = redact.Setting(name, fmt.Sprint(entry))
		}
		value = clean
	default:
		object := map[string]any{last: value}
		if args, ok := value.(arguments); ok {
			object = map[string]any{"command": args.command, last: args.are}
		}
		if redacted, ok := redact.RunsIn(parts[:len(parts)-1], object).(map[string]any)[last]; ok {
			value = redacted
		}
	}
	data, err := json.Marshal(value)
	return string(data), err == nil
}

// notShown is after a value that is hidden, if it differs.
const notShown = " (another value, but not shown)"

// keepShown leaves the values as they are on record if this version of chorister only shows more of them than the one that
// wrote them down, such as {"auth":"scram"} for {"auth":"***"}. Else the update would be one more change by somebody.
func keepShown(last, one *choristerv1alpha1.AlteredObject) {
	same := func(a, b choristerv1alpha1.AlteredValue) bool {
		return a.Field == b.Field && redact.CanBe(a.Was, b.Was) && redact.CanBe(strings.TrimSuffix(a.Is, notShown), strings.TrimSuffix(b.Is, notShown))
	}
	if slices.Equal(last.Fields, one.Fields) && slices.EqualFunc(last.Values, one.Values, same) {
		one.Values = last.Values
	}
}

// valuesOf returns what the fields said and say, for the status and the log.
func valuesOf(changed []changedField) []choristerv1alpha1.AlteredValue {
	var all []choristerv1alpha1.AlteredValue
	var lengths []int
	names, unknown := shownNames(changed), map[string]bool{}
	for i, field := range changed {
		unknown[names[i]] = field.wasUnknown
		was, shown := loggedValue(field.path, field.was)
		is, alsoShown := loggedValue(field.path, field.is)
		if !shown || !alsoShown {
			continue
		}
		all = append(all, choristerv1alpha1.AlteredValue{Field: names[i], Was: was, Is: is})
		// Without what stays the same. The names take room too.
		was, is = diff.Brief(was, is, maxValues)
		lengths = append(lengths, len(was)+len(field.path), len(is))
	}
	most, room := max(share(lengths, maxValues), leastValue), maxValues
	for i := range all {
		one := &all[i]
		one.Was, one.Is = diff.Brief(one.Was, one.Is, most)
		if one.Was == one.Is && !unknown[one.Field] {
			one.Is += notShown
		}
		if one.Was == "" && !unknown[one.Field] {
			one.Was = notThere
		}
		if one.Is == "" {
			one.Is = notThere
		}
		// Brief says what it left out, which takes about a hundred bytes more.
		if room -= min(len(one.Field)+len(one.Was)+len(one.Is), len(one.Field)+2*most); room < 0 && i > 0 {
			return append(all[:i], choristerv1alpha1.AlteredValue{Field: fmt.Sprintf("%s%d more", andMore, len(all)-i), Is: "without room for their values"})
		}
	}
	return all
}

// share returns how long each of these may be, so that all of them together have room: the short ones stay whole.
func share(lengths []int, room int) int {
	all := room
	lengths = slices.Sorted(slices.Values(lengths))
	for i, length := range lengths {
		if each := room / (len(lengths) - i); length > each {
			return each
		}
		room -= length
	}
	return all
}

// valuesForLog returns the values as they are in an event, which is read from JSON.
func valuesForLog(values []choristerv1alpha1.AlteredValue) []any {
	all := make([]any, 0, len(values))
	for _, one := range values {
		says := map[string]any{"field": one.Field, "is": one.Is}
		if one.Was != "" {
			says["was"] = one.Was
		}
		all = append(all, says)
	}
	return all
}

// valuesText is the JSON of the values, for a detail of an event.
func valuesText(changed []changedField) string {
	data, _ := json.Marshal(valuesForLog(valuesOf(changed))) // plain values can't fail
	return string(data)
}
