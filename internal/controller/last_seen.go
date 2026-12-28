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
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/chorister-dev/chorister/internal/redact"
)

// While the admission rules are off, Kubernetes' garbage collector is faster than chorister: whoever writes an owner that isn't there on an
// object has it deleted within a tenth of a second, so there is nothing left to take the owner off. But a watch gives the last state
// of an object with its deletion, and that has the owner, and who wrote it. So chorister keeps it for a while, for whoever
// misses the object.
//
// This is only in memory. What was deleted while chorister wasn't running, or while the watch was interrupted, isn't here.

// lastState is what a deleted object said about its owners.
type lastState struct {
	meta *metav1.PartialObjectMetadata
	at   time.Time
	// guessed says that the watch was interrupted, so this is only the last that chorister saw, and an owner can have come later.
	guessed bool
	// told are those that have put on record already for whose owner it was deleted.
	told *sync.Map
}

type lastStates struct {
	mu  sync.Mutex
	all map[types.UID]lastState
	// freed are the states before chorister took an owner off, see takesOff.
	freed map[types.UID]lastState
	// going are the states at the first look of chorister when Kubernetes had begun to delete it. Whoever writes there later takes the name of who wrote before.
	going map[types.UID]lastState
}

const (
	lastStateKept = time.Hour
	// lastStateRoom is from how many on those that are too old are thrown away.
	lastStateRoom = 1000
	// lastStateWait is how long to wait for the deletion of an object that is gone already: the cache knows it a moment before.
	lastStateWait = 500 * time.Millisecond
	// freedTooLate is how long after chorister took an owner off Kubernetes can still delete the object for it: it looks, and deletes at once.
	freedTooLate = 10 * time.Second
)

// deleted is one for all controllers, because each of them can be the one that hears of it.
var deleted lastStates

// seesDeletions lets everything through. As the first predicate it keeps the last state before anybody is woken.
var seesDeletions = predicate.Funcs{DeleteFunc: func(e event.DeleteEvent) bool {
	deleted.keep(e.Object, e.DeleteStateUnknown)
	return true
}}

func (s *lastStates) keep(o client.Object, guessed bool) {
	if o.GetUID() == "" {
		return
	}
	one := *stateOf(o)
	one.at, one.guessed = time.Now(), guessed
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all = withState(s.all, one)
}

func withState(all map[types.UID]lastState, one lastState) map[types.UID]lastState {
	if all == nil {
		all = map[types.UID]lastState{}
	}
	if len(all) >= lastStateRoom {
		for uid, old := range all {
			if time.Since(old.at) > lastStateKept {
				delete(all, uid)
			}
		}
	}
	all[one.meta.UID] = one
	return all
}

// takesOff keeps what an object says right before chorister takes an owner off. Kubernetes can have begun to delete it for that one, and then the
// last state that the watch gives has no owner any more. undo is for when chorister couldn't take it off.
func (s *lastStates) takesOff(there client.Object) (undo func()) {
	one := *stateOf(there)
	one.at = time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	before, had := s.freed[one.meta.UID]
	s.freed = withState(s.freed, one)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if delete(s.freed, one.meta.UID); had {
			s.freed[one.meta.UID] = before
		}
	}
}

// freedLate returns the state of an object before chorister took these foreign owners off, if Kubernetes can have deleted it for one of them all
// the same. going is when somebody asked to delete it. An owner that was written after that has nothing to do with it.
func (s *lastStates) freedLate(uid string, going time.Time, may belongs) (*lastState, cause) {
	s.mu.Lock()
	defer s.mu.Unlock()
	one, ok := s.freed[types.UID(uid)]
	if !ok || going.Sub(one.at) > freedTooLate {
		return nil, cause{}
	}
	why := one.causeSince(foreignOwners(one.meta, may), &metav1.Time{Time: going})
	if len(why.owners) == 0 {
		return nil, cause{}
	}
	return &one, why
}

// stateOf returns what an object says about its owners. Nothing of the content: it can be a Secret.
func stateOf(o client.Object) *lastState {
	one := lastState{told: &sync.Map{}, meta: &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{Kind: kindNameOf(o)},
		ObjectMeta: metav1.ObjectMeta{Namespace: o.GetNamespace(), Name: o.GetName(), UID: o.GetUID(), OwnerReferences: o.GetOwnerReferences(),
			CreationTimestamp: o.GetCreationTimestamp(), DeletionTimestamp: o.GetDeletionTimestamp()}}}
	for _, entry := range o.GetManagedFields() {
		var fields struct {
			Metadata struct {
				Owners json.RawMessage `json:"f:ownerReferences"`
			} `json:"f:metadata"`
		}
		if entry.FieldsV1 != nil && json.Unmarshal(entry.FieldsV1.Raw, &fields) == nil && fields.Metadata.Owners != nil {
			one.meta.ManagedFields = append(one.meta.ManagedFields, *entry.DeepCopy())
		}
	}
	one.meta = one.meta.DeepCopy()
	return &one
}

func kindNameOf(o client.Object) string {
	if kind := o.GetObjectKind().GroupVersionKind().Kind; kind != "" {
		return kind
	}
	return reflect.TypeOf(o).Elem().Name() // Typed objects from the cache don't say it.
}

// of returns the last state of the object with this UID, or without one of the last object with that kind and name.
func (s *lastStates) of(ctx context.Context, kind, namespace, name, uid string) *lastState {
	for end := time.Now().Add(lastStateWait); ; {
		if one := s.find(kind, namespace, name, uid); one != nil || time.Now().After(end) {
			return one
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(lastStateWait / 10):
		}
	}
}

// gone says whether the object is gone, and not only being deleted.
func (s *lastState) gone() bool { return !s.at.IsZero() }

// owned returns the last states in a namespace of objects that had an owner, the oldest first.
func (s *lastStates) owned(namespace string) (all []lastState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, one := range s.all {
		if one.meta.Namespace == namespace && len(one.meta.OwnerReferences) > 0 {
			all = append(all, one)
		}
	}
	slices.SortFunc(all, func(a, b lastState) int { return a.at.Compare(b.at) })
	return all
}

// deletedFor is how it goes on after who wrote an owner there.
const deletedFor = "Kubernetes has deleted it for that owner"

const (
	severalOwners = "More than one had written an owner there, and it isn't known for whose it was deleted"
	// sameSecond is for a writer of the second in which the deletion began. The API server notes no more than seconds.
	sameSecond = "That was in the same second in which its deletion began, so it isn't known what was first. Perhaps " + deletedFor
	// writtenAgain is for owners that are noted only for a later time. That doesn't say that they weren't there before: the API server keeps only
	// the last time for each writer, and any other change by the same one renews it.
	writtenAgain = "Somebody wrote an owner there, or wrote it there again, when it was being deleted already. The API server notes only the last time, " +
		"so it isn't known whether that owner was there before and " + deletedFor
)

// cause is for whose owner Kubernetes can have deleted an object. Whoever names somebody for that asks this: a finalizer can keep an object
// for long, and who writes an owner on it then, also the same one again, isn't why it goes.
type cause struct {
	// owners were there when the deletion began, as far as the API server notes.
	owners []metav1.OwnerReference
	// by are those who had written one of them by then, the last one at the end.
	by []author
	// later are those who are noted for a foreign owner only after that.
	later []author
	// unnoted are those of owners of whom the API server doesn't say who wrote them.
	unnoted []metav1.OwnerReference
	// unsure says that all of by wrote in the second in which the deletion began.
	unsure bool
	// guessed is that of the lastState.
	guessed bool
}

// causeOf sorts these foreign owners and who wrote them by when the deletion began.
func (s *lastState) causeOf(foreign []metav1.OwnerReference) cause {
	return s.causeSince(foreign, s.meta.DeletionTimestamp)
}

func (s *lastState) causeSince(foreign []metav1.OwnerReference, began *metav1.Time) cause {
	// A time that can't be true says nothing about when it was.
	isLater := func(note metav1.ManagedFieldsEntry) bool {
		return !began.IsZero() && note.Time.After(began.Time) && doubtful(s.meta, note.Time, nil) == ""
	}
	why := cause{guessed: s.guessed}
	for _, owner := range foreign {
		all := ownerWriters(s.meta, []metav1.OwnerReference{owner})
		if len(all) == 0 || slices.ContainsFunc(all, func(note metav1.ManagedFieldsEntry) bool { return !isLater(note) }) {
			why.owners = append(why.owners, owner)
		}
		if len(all) == 0 {
			why.unnoted = append(why.unnoted, owner)
		}
	}
	for _, note := range ownerWriters(s.meta, foreign) {
		if one := writerOf(s.meta, note, nil); isLater(note) {
			why.later = append(why.later, one)
		} else {
			why.by = append(why.by, one)
		}
	}
	why.unsure = len(why.by) > 0 && !began.IsZero() && !slices.ContainsFunc(why.by, func(one author) bool {
		return one.doubt != "" || !one.entry.Time.Time.Truncate(time.Second).Equal(began.Truncate(time.Second))
	})
	return why
}

// and is c with what another state of the same object says. Who wrote there last can have taken the note about an earlier one away.
func (c cause) and(other cause) cause {
	add := func(to, more []metav1.OwnerReference, unless []metav1.OwnerReference) []metav1.OwnerReference {
		for _, owner := range more {
			if !slices.ContainsFunc(slices.Concat(to, unless), func(o metav1.OwnerReference) bool { return o.UID == owner.UID }) {
				to = append(slices.Clip(to), owner)
			}
		}
		return to
	}
	join := func(to, more []author, unless []author) []author {
		for _, one := range more {
			if !slices.ContainsFunc(slices.Concat(to, unless), func(a author) bool { return a.entry.Manager == one.entry.Manager }) {
				to = append(slices.Clip(to), one)
			}
		}
		return to
	}
	c.unsure = (c.unsure || len(c.by) == 0) && (other.unsure || len(other.by) == 0) && len(c.by)+len(other.by) > 0
	c.unnoted = add(c.unnoted, other.unnoted, c.owners)
	c.owners = add(c.owners, other.owners, nil)
	c.by = join(c.by, other.by, nil)
	c.later = join(c.later, other.later, c.by)
	c.guessed = c.guessed || other.guessed
	return c
}

// doubt says what isn't known about that, or nothing. Nobody is named without it but the only one who is noted for a foreign owner at all, and who wrote
// that in an earlier second than the one in which the deletion began. That the garbage collector deleted it proves nothing about the one
// who is noted: in the same second, that one can have put the right owner in place of the one that it went for.
func (c cause) doubt() string {
	noted := map[string]bool{}
	for _, one := range slices.Concat(c.by, c.later) {
		noted[one.entry.Manager] = true
	}
	switch {
	case len(c.owners) == 0 && len(c.later) > 0:
		return writtenAgain
	case len(noted) > 1, len(noted) == 1 && len(c.unnoted) > 0:
		return severalOwners
	case c.unsure:
		return sameSecond
	}
	return ""
}

// ownerDoubt is the detail of an event with what isn't known about the owner that something was deleted for. The evidence reads it.
const ownerDoubt = "ownerDoubt"

// note adds to the details of an event all who are noted for these owners, and what isn't known about that.
func (c cause) note(details map[string]string) {
	if len(c.by) > 0 {
		details["client"] = redact.Join(clientTexts(c.by), "; ")
	}
	if len(c.later) > 0 {
		details["ownerWrittenAfter"] = redact.Join(clientTexts(c.later), "; ")
	}
	if doubt := c.doubt(); doubt != "" {
		details[ownerDoubt] = doubt
	}
}

func clientTexts(all []author) (texts []string) {
	for _, one := range all[max(0, len(all)-maxWriters):] {
		if one.entry.Manager == ourName() {
			texts = append(texts, "somebody "+underOurName+" at "+one.entry.Time.UTC().Format(time.RFC3339)+one.doubt)
		} else {
			texts = append(texts, clientOf(one.entry, one.doubt))
		}
	}
	return texts
}

// from is when the first of them wrote, of whom that can be true.
func (c cause) from() *metav1.Time { return authorship{named: c.by}.from() }

// who is how the status names them, or else the one who is given.
func (c cause) who(otherwise string) string {
	if len(c.owners) == 0 {
		if doubt := c.doubt(); doubt != "" {
			return otherwise + ". " + doubt
		}
		return otherwise
	}
	by := cmp.Or(c.names(), nameless)
	if c.guessed {
		by += ", as the last state says that chorister saw"
	}
	return redact.Sprintf("%s. %s", by, cmp.Or(c.doubt(), deletedFor))
}

// names is how the status names those who wrote the owners, and who of them is noted only for when it was being deleted already.
func (c cause) names() string {
	var names []string
	add := func(all []author, when string) {
		for _, one := range all[max(0, len(all)-maxWriters):] {
			if one.entry.Manager == ourName() { // Something added it to what chorister wrote.
				names = append(names, itsWayOrNot+when)
			} else {
				names = append(names, redact.Sprintf("%s%s", one.String(), when))
			}
		}
	}
	add(c.by, "")
	add(c.later, ", when it was being deleted already")
	return redact.Join(names, "; ")
}

// text says how an object went that had foreign owners, with what isn't known about that.
func (c cause) text() string {
	if len(c.owners) == 0 {
		return c.doubt()
	}
	text := "It had an owner that somebody wrote there, and Kubernetes deletes an object when all its owners are gone"
	if doubt := c.doubt(); doubt != "" {
		text += ". " + doubt
	}
	return text
}

// trapped is that for an object that is gone, if somebody had written an owner there that isn't in declared.
func trapped(kind string, declared client.Object, uid string) (last *lastState, why cause) {
	if last = deleted.find(kind, declared.GetNamespace(), declared.GetName(), uid); last == nil {
		return nil, cause{}
	}
	return last, last.causeOf(undeclaredOwners(declared, last.meta))
}

// firstLook returns what an object that is being deleted said when chorister looked first, and keeps it.
func (s *lastStates) firstLook(there client.Object) *lastState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if one, ok := s.going[there.GetUID()]; ok {
		return &one
	}
	one := *stateOf(there)
	kept := one
	kept.at = time.Now() // so that it is thrown away one day
	s.going = withState(s.going, kept)
	return &one
}

// atFirstLook returns that for an object that is gone now, or nil.
func (s *lastStates) atFirstLook(uid string) *lastState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if one, ok := s.going[types.UID(uid)]; ok {
		return &one
	}
	return nil
}

// wentWithOwner lets through that something is gone that had an owner.
var wentWithOwner = predicate.And(goes, predicate.NewPredicateFuncs(func(o client.Object) bool { return len(o.GetOwnerReferences()) > 0 }))

func (s *lastStates) find(kind, namespace, name, uid string) *lastState {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last *lastState
	for _, one := range s.all {
		if one.meta.Kind == kind && one.meta.Namespace == namespace && one.meta.Name == name && (uid == "" || string(one.meta.UID) == uid) &&
			(last == nil || one.at.After(last.at)) {
			last = &one
		}
	}
	return last
}

// goneText says how an object went that chorister misses, as far as it knows, and for whose owner that can have been. What isn't known about that is in it.
func (s *lastState) goneText(may belongs) (text string, why cause) {
	if s == nil {
		return "chorister didn't see it go, so nobody knows whether it had an owner that Kubernetes deleted it for", cause{}
	}
	why = s.causeOf(foreignOwners(s.meta, may))
	switch {
	case len(why.owners) > 0 || len(why.later) > 0:
		return why.text(), why
	case s.guessed:
		return "The watch was interrupted then, so nobody knows whether it had an owner at the end that Kubernetes deleted it for", why
	case len(s.meta.OwnerReferences) > 0:
		return "It had only the owner that belongs there. Kubernetes deletes it when that one is gone. If that one wasn't, somebody deleted it who left no name", why
	}
	return "It had no owner that Kubernetes would have deleted it for. So somebody deleted it who left no name", why
}
