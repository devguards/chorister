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

// Package edits keeps, on an object itself, who changed it. The webhook writes the
// notes at admission, where the API server says who is asking, and the controller
// turns them into audit events.
package edits

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Annotation holds the notes as JSON. The webhook lets nobody else write it.
const Annotation = "chorister.dev/edits"

// What was changed. Isolated and RemovedDomain are followed by the name of a domain, and
// WithoutBackup and NewPassword by that of a database: one that may be deleted without a last
// backup, and one that gets a new password.
const (
	Spec          = "spec"
	Creation      = "creation" // of a component in a sandbox
	Deletion      = "deletion"
	Isolated      = "isolated:"
	Restored      = "restored:"
	RemovedDomain = "removed-domain:"
	WithoutBackup = "without-backup:"
	NewPassword   = "new-password:"
)

// Controller is the name for what the controller does by itself.
const Controller = "system:chorister-controller"

// OwnAccount is in the detail "account" of an event about something that has Controller as its
// author and that chorister never does by itself: somebody used the token of its pod.
const OwnAccount = "chorister never does this by itself: somebody used its account"

// WebhooksDetail is the detail of an event that has the Webhooks of a note.
const WebhooksDetail = "mutatingWebhooks"

// maxNotes limits the notes that no audit event tells of yet. One is one person
// and one kind of change, so this only matters when the controller can't write
// events for long.
const maxNotes = 100

// maxFields and maxFieldLen limit the names of fields and webhooks in a note: all annotations of an
// object have to fit into 256 KiB. After them comes how many there are besides, see short. Notes of older versions have moreFields.
const (
	maxFields   = 20
	maxFieldLen = 100
	moreFields  = "and more"
)

// maxWhole is how many bytes the notes can take before one that can't wait gets shorter. After it, they still have room
// for the names of many people. Whether the annotations have room for a note that can wait, the webhook says.
const maxWhole = 32 << 10

// maxWholeDomains is after how many notes about isolated and removed domains the next ones get shorter: one request
// can have hundreds of them, and all say the same.
const maxWholeDomains = 10

// maxClosed and maxClosedLen are the same for what the changes took back.
const (
	maxClosed    = 10
	maxClosedLen = 300
)

// ErrTooMany refuses a change, because dropping a name isn't an option.
var ErrTooMany = errors.New("too many changes by different people are not in the audit log yet, " +
	"see condition AuditReady of the object: try again when the log can be written")

// Edit is a note about one or more changes of the same kind by the same person.
type Edit struct {
	// Seq grows with every change. status.audited.edits says up to which one the
	// changes are on record.
	Seq  int64  `json:"seq"`
	User string `json:"user"`
	What string `json:"what"`
	// At and Generation are those of the last of the changes, First is the time of the first.
	At         time.Time `json:"at"`
	First      time.Time `json:"first"`
	Generation int64     `json:"generation,omitempty"`
	Count      int       `json:"count"`
	// Fields are the names of what the changes of a component in a sandbox touched.
	Fields []string `json:"fields,omitempty"`
	// Closed is what the changes took back, each with its time before it, see Closing: a way that was open, or a right
	// that somebody had. If somebody declares it again before chorister looks, nothing else tells of it.
	Closed []string `json:"closed,omitempty"`
	// Webhooks are the mutating webhooks of others that the API server asks about such an object, and
	// the MutatingAdmissionPolicies that it applies.
	// They can have made something else of what the person sent. Nothing tells chorister whether
	// they did: some are asked before it, and it doesn't know what the object was before them.
	Webhooks []string `json:"webhooks,omitempty"`
	// Closes says to Add that this takes back a way or a right, so it can't wait until the log can be written.
	Closes bool `json:"-"`
	// UIDs are of the ChoDatabase that WithoutBackup is about, of its SGCluster and of its volume claims.
	// Another database that gets its name later isn't given up.
	UIDs []string `json:"uids,omitempty"`
	// Seal is by the webhook, over this note and the object that it is on. Without it, somebody could write a note with
	// another name while the webhooks are off, and approve what they changed themselves.
	Seal string `json:"seal,omitempty"`
}

// Closing returns what to put into Closed when somebody takes this back at a time.
func Closing(at time.Time, what string) string {
	return at.UTC().Format(time.RFC3339) + " " + strings.ReplaceAll(what, "; ", ", ")
}

// Access is what a membership gives, as Closing and the evidence say it.
func Access(identity, role, application, domain string) string {
	return redact.Sprintf("%s as %s in domain %s/%s", identity, role, application, domain)
}

// Ownership is the same for the owner of a sandbox.
func Ownership(owner, sandbox, application, domain string) string {
	return redact.Sprintf("%s as owner of sandbox %s in domain %s/%s", owner, sandbox, application, domain)
}

// sealLen is about how long a seal is.
const sealLen = 80

// maxSingly is how many notes about a component there can be before those of one person
// become one.
const maxSingly = 20

// Typed is the metadata of an object together with its kind, for whoever has no more of it. Of all else, the
// functions here find out the kind themselves.
type Typed struct {
	metav1.Object
	Kind string
}

func kindOf(obj metav1.Object) string {
	if t, ok := obj.(Typed); ok {
		return t.Kind
	}
	if o, ok := obj.(runtime.Object); ok {
		if kind := o.GetObjectKind().GroupVersionKind().Kind; kind != "" {
			return kind
		}
	}
	return reflect.Indirect(reflect.ValueOf(obj)).Type().Name() // An object from a client doesn't say what it is.
}

// parts has all of a note, so that a new field in there can't be forgotten. See vouch.Parts for how to add one.
func parts(obj metav1.Object, uid, name string, e Edit) vouch.Parts {
	e.Seal = ""
	note, _ := json.Marshal(e) // plain values can't fail
	return vouch.Parts{{"edit", kindOf(obj), uid, obj.GetNamespace(), obj.GetGenerateName(), name, string(note)}}
}

// sealed tells whether the webhook made this note, about this object. The first one comes before the API server gives
// the object a UID, and a name if it has generateName. So an old one could be put on another object of the same name.
func sealed(obj metav1.Object, e Edit) bool {
	if vouch.Good(e.Seal, parts(obj, string(obj.GetUID()), obj.GetName(), e)) {
		return true
	}
	return opening.Created(obj, e.At) && (vouch.Good(e.Seal, parts(obj, "", obj.GetName(), e)) ||
		obj.GetGenerateName() != "" && vouch.Good(e.Seal, parts(obj, "", "", e)))
}

// Of returns the notes on obj that have a good seal, oldest first. The command line has no key for the seals and
// returns all of them.
func Of(obj metav1.Object) []Edit {
	return slices.DeleteFunc(OfNotes(obj.GetAnnotations()[Annotation]), func(e Edit) bool { return vouch.HasKey() && !sealed(obj, e) })
}

// Refused returns the notes on obj that Of leaves out, and why.
func Refused(obj metav1.Object) (list []Edit, why string) {
	for _, e := range OfNotes(obj.GetAnnotations()[Annotation]) {
		if vouch.HasKey() && !sealed(obj, e) {
			list = append(list, e)
			why = vouch.NoSeal(time.Now(), e.Seal, parts(obj, string(obj.GetUID()), obj.GetName(), e))
		}
	}
	return list, why
}

// OfNotes reads the value of the annotation. It doesn't look at the seals.
func OfNotes(notes string) []Edit {
	var list []Edit
	// Only the webhook writes this. If it can't be read after all, the controller
	// says that it doesn't know who it was.
	_ = json.Unmarshal([]byte(notes), &list)
	return list
}

// Encode returns the notes as the value of the annotation of obj, and seals those that are new. A note has to come from Of
// or Add: whatever else is in list gets a seal too.
func Encode(obj metav1.Object, list []Edit) string {
	list = slices.Clone(list)
	for i, e := range list {
		if e.Seal == "" {
			list[i].Seal = vouch.Seal(parts(obj, string(obj.GetUID()), obj.GetName(), e))
		}
	}
	data, _ := json.Marshal(list) // plain values can't fail
	return string(data)
}

// Last returns the sequence number of the last note, or 0.
func Last(list []Edit) int64 {
	if len(list) == 0 {
		return 0
	}
	return list[len(list)-1].Seq
}

// Add notes another change. recorded is status.audited.edits.
func Add(list []Edit, recorded int64, edit Edit) ([]Edit, error) {
	edit.Seq = max(Last(list), recorded) + 1
	edit.At = edit.At.UTC().Truncate(time.Second)
	edit.First, edit.Count, edit.Seal = edit.At, 1, ""
	list = slices.Clone(list)
	if i := slices.IndexFunc(list, func(e Edit) bool {
		return e.Seq > recorded && e.User == edit.User && e.What == edit.What
	}); i >= 0 {
		edit.First = list[i].First
		edit.Count += list[i].Count
		edit.Fields = append(slices.Clone(list[i].Fields), edit.Fields...)
		edit.Webhooks = append(slices.Clone(list[i].Webhooks), edit.Webhooks...)
		edit.Closed = append(slices.Clone(list[i].Closed), edit.Closed...)
		list = slices.Delete(list, i, i+1)
	}
	edit.Fields, edit.Webhooks = shortFields(edit.Fields), shortNames(edit.Webhooks)
	edit.Closed = short(edit.Closed, maxClosed, maxClosedLen, func(string) string { return "" })
	// A deletion always gets through: it is the last thing that can happen here. To close something and to isolate a domain
	// does too: an emergency can't wait for the log. Then the name counts, and there may be no room for all the rest.
	domains := 0
	for _, e := range list {
		if e.OfDomain() {
			domains++
		}
	}
	switch {
	case edit.OfDomain():
		if domains >= maxWholeDomains {
			edit = edit.brief()
		}
	case edit.Closes || edit.What == Deletion:
		if Size(append(slices.Clone(list), edit)) > maxWhole {
			edit = edit.brief()
		}
	case len(list)-domains >= maxNotes:
		return nil, ErrTooMany
	}
	return append(list, edit), nil
}

// OfDomain tells whether the note is about a whole domain that is isolated or gone. One request can make hundreds of
// them, and an application may only have as many domains as it has room for these notes.
func (e Edit) OfDomain() bool {
	return strings.HasPrefix(e.What, Isolated) || strings.HasPrefix(e.What, RemovedDomain)
}

// brief keeps who and when of a note, and says of the rest that there is more.
func (e Edit) brief() Edit {
	for _, names := range []*[]string{&e.Webhooks, &e.Closed} {
		if len(*names) > 1 {
			*names = short(*names, 1, maxClosedLen, func(string) string { return "" })
		}
	}
	if len(e.Fields) > 1 {
		e.Fields = short(e.Fields, 1, maxFieldLen, func(string) string { return "" })
	}
	return e
}

// Size returns how many bytes the notes take that aren't about whole domains.
func Size(list []Edit) int {
	size := 0
	for _, e := range list {
		if !e.OfDomain() {
			data, _ := json.Marshal(e) // plain values can't fail
			size += len(data) + len(",")
			if e.Seal == "" {
				size += sealLen
			}
		}
	}
	return size
}

// AddSingly notes another change with a note of its own, as long as there are not too many. So
// it does no harm if recorded is out of date, and an event tells only of changes since the last one.
func AddSingly(list []Edit, recorded int64, edit Edit) ([]Edit, error) {
	if len(list) >= maxSingly {
		return Add(list, recorded, edit)
	}
	added, err := Add(nil, max(Last(list), recorded), edit)
	return append(slices.Clone(list), added...), err
}

// Merge makes one note of those about the same kind of change by the same person, in the
// place of the last of them.
func Merge(list []Edit) []Edit {
	var merged []Edit
	for _, e := range list {
		if i := slices.IndexFunc(merged, func(m Edit) bool { return m.User == e.User && m.What == e.What }); i >= 0 {
			e.First = merged[i].First
			e.Count += merged[i].Count
			e.Fields = shortFields(append(slices.Clone(merged[i].Fields), e.Fields...))
			e.Webhooks = shortNames(append(slices.Clone(merged[i].Webhooks), e.Webhooks...))
			e.Closed = short(append(slices.Clone(merged[i].Closed), e.Closed...), maxClosed, maxClosedLen, func(string) string { return "" })
			merged = slices.Delete(merged, i, i+1)
		}
		e.Seal = "" // It was for one of them.
		merged = append(merged, e)
	}
	return merged
}

// shortNames returns the names once each, as many and as long as a note has room for.
func shortNames(names []string) []string {
	return short(names, maxFields, maxFieldLen, func(string) string { return "" })
}

// shortFields does it for fields. If there are too many, those of the object itself come before items of its lists, so that nobody can
// push a new image out of the note with twenty variables, and the note says for each part of the object how many more changed in it.
func shortFields(fields []string) []string {
	if len(fields) > maxFields {
		fields = slices.Clone(fields)
		slices.SortStableFunc(fields, func(a, b string) int { return strings.Count(a, "[") - strings.Count(b, "[") })
	}
	return short(fields, maxFields, maxFieldLen, func(field string) string {
		part, _, _ := strings.Cut(field, " ") // "command (order)"
		if i := strings.IndexAny(part, ".["); i >= 0 {
			part = part[:i]
		}
		return part
	})
}

// besides is what stands after the names: "and 3 more", "3 more in env", or "at least" that many.
var besides = regexp.MustCompile(`^(?:and )?(at least )?(\d+) more(?: in (.*))?$`)

// short returns the first names once each, and then how many more there are in each place. When it gets lists that are short already, nobody
// knows whether they left out the same names, so it is "at least" the most that one of them says.
func short(names []string, most, length int, placeOf func(string) string) []string {
	type others struct {
		names   map[string]bool
		atLeast int
	}
	var kept, places []string
	left := map[string]*others{}
	at := func(place string) *others {
		if left[place] == nil && len(places) >= maxFields {
			place = "other fields"
		}
		if left[place] == nil {
			left[place], places = &others{names: map[string]bool{}}, append(places, place)
		}
		return left[place]
	}
	shortened := func(name string) string {
		if runes := []rune(name); len(runes) > length {
			return string(runes[:length]) + "..."
		}
		return name
	}
	for _, name := range names {
		if name == moreFields {
			at("").atLeast = max(at("").atLeast, 1)
		} else if said := besides.FindStringSubmatch(name); said != nil {
			n, _ := strconv.Atoi(said[2])
			at(said[3]).atLeast = max(at(said[3]).atLeast, n)
		} else if cut := shortened(name); slices.Contains(kept, cut) {
			continue
		} else if len(kept) == most {
			at(shortened(placeOf(name))).names[name] = true
		} else {
			kept = append(kept, cut)
		}
	}
	for _, place := range places {
		o := left[place]
		text := fmt.Sprintf("%d more", max(o.atLeast, len(o.names)))
		if o.atLeast > 0 {
			text = "at least " + text
		}
		if place != "" {
			text += " in " + place
		} else {
			text = "and " + text
		}
		kept = append(kept, text)
	}
	return kept
}
