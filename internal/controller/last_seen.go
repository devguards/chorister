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
func (s *lastStates) freedLate(uid string, going time.Time, may belongs) (*lastState, []metav1.OwnerReference) {
	s.mu.Lock()
	defer s.mu.Unlock()
	one, ok := s.freed[types.UID(uid)]
	if !ok || going.Sub(one.at) > freedTooLate {
		return nil, nil
	}
	foreign := foreignOwners(one.meta, may)
	if by := ownerWriter(one.meta, foreign); len(foreign) == 0 || by != nil && by.Time.After(going) && doubtful(one.meta, by.Time, nil) == "" {
		return nil, nil
	}
	return &one, foreign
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

// whoTrapped names who wrote an owner there that Kubernetes deleted the object for.
func (s *lastState) whoTrapped(foreign []metav1.OwnerReference) string {
	by, _ := whoWroteOwners(s.meta, foreign, nil)
	if s.guessed {
		by += ", as the last state says that chorister saw"
	}
	return redact.Sprintf("%s. %s", by, deletedFor)
}

// trapped is that for an object that is gone, if somebody had written an owner there that isn't in declared.
func trapped(kind string, declared client.Object, uid string) (last *lastState, foreign []metav1.OwnerReference) {
	if last = deleted.find(kind, declared.GetNamespace(), declared.GetName(), uid); last == nil {
		return nil, nil
	}
	foreign, _ = last.inTime(undeclaredOwners(declared, last.meta))
	return last, foreign
}

// inTime returns which of these owners were there when Kubernetes began to delete the object, as far as the API server notes, and which somebody
// wrote only after that, while a finalizer kept it. It isn't deleted for those.
func (s *lastState) inTime(owners []metav1.OwnerReference) (inTime, later []metav1.OwnerReference) {
	for _, owner := range owners {
		all := ownerWriters(s.meta, []metav1.OwnerReference{owner})
		if len(all) > 0 && !slices.ContainsFunc(all, s.wroteInTime) {
			later = append(later, owner)
		} else {
			inTime = append(inTime, owner)
		}
	}
	return inTime, later
}

func (s *lastState) wroteInTime(note metav1.ManagedFieldsEntry) bool {
	began := s.meta.DeletionTimestamp
	return began == nil || !note.Time.After(began.Time) || doubtful(s.meta, note.Time, nil) != ""
}

// writtenBefore says whether somebody wrote one of these owners in an earlier second than this one. The API server notes no more than seconds.
func (s *lastState) writtenBefore(owners []metav1.OwnerReference, going time.Time) bool {
	return slices.ContainsFunc(ownerWriters(s.meta, owners), func(note metav1.ManagedFieldsEntry) bool { return note.Time.Time.Before(going.Truncate(time.Second)) })
}

// writers says who wrote these owners, those in time or those who came later, the last one at the end.
func (s *lastState) writers(owners []metav1.OwnerReference, inTime bool) (texts []string) {
	for _, note := range ownerWriters(s.meta, owners) {
		if s.wroteInTime(note) == inTime {
			texts = append(texts, clientOf(note, doubtful(s.meta, note.Time, nil)))
		}
	}
	return texts[max(0, len(texts)-maxWriters):]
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

// goneText says how an object went that chorister misses, as far as it knows, and which owners somebody had written there.
func (s *lastState) goneText(may belongs) (text string, foreign []metav1.OwnerReference) {
	if s == nil {
		return "chorister didn't see it go, so nobody knows whether it had an owner that Kubernetes deleted it for", nil
	}
	foreign, later := s.inTime(foreignOwners(s.meta, may))
	switch {
	case len(foreign) == 0 && len(later) > 0:
		return "Somebody wrote an owner there, but only when it was being deleted already, so it wasn't deleted for that one. " +
			"chorister doesn't know whether it had another one before", nil
	case len(foreign) > 0:
		return "It had an owner that somebody wrote there, and Kubernetes deletes an object when all its owners are gone", foreign
	case s.guessed:
		return "The watch was interrupted then, so nobody knows whether it had an owner at the end that Kubernetes deleted it for", nil
	case len(s.meta.OwnerReferences) > 0:
		return "It had only the owner that belongs there. Kubernetes deletes it when that one is gone. If that one wasn't, somebody deleted it who left no name", nil
	}
	return "It had no owner that Kubernetes would have deleted it for. So somebody deleted it who left no name", nil
}
