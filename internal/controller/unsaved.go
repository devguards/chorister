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
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The API server can refuse to save a status for a while, for instance while it can't reach
// chorister's webhooks. What others did to the network rules is undone all the same, and
// then nothing shows it any more. So that it has exactly one event nevertheless:
//   - unsaved keeps what a look found until it can be saved, and the next look goes on from
//     there.
//   - Its events, called incidents here, go to the log unsaved. If chorister dies before it
//     can save them, the next one finds the same again and gives it the same ID.
//   - A rule that was put back can't be found again. It carries what was wrong with it in an
//     annotation, which is written in the same step.

// unsaved has an unsavedLook by the UID of the object.
var unsaved sync.Map

type unsavedLook struct {
	obj client.Object // with the status that could not be saved
	// base is the version of the object when saving first failed. It is part of the IDs, and
	// the API server gives it out, so an old status that somebody puts back has another one.
	base string
	// saved is what status.rules.written said in the cluster then.
	saved map[string]string
}

const incidentPrefix = "incident-"

func isIncident(e audit.Event) bool { return strings.HasPrefix(e.ID, incidentPrefix) }

// recall takes up what the last look could not save.
func (k *ruleKeeper) recall() {
	k.saved, k.base = maps.Clone(k.rules().Written), k.obj.GetResourceVersion()
	value, ok := unsaved.Load(k.obj.GetUID())
	if !ok {
		return
	}
	last := value.(unsavedLook)
	k.base = last.base
	found := last.obj.DeepCopyObject().(client.Object)
	if found.GetResourceVersion() == k.obj.GetResourceVersion() {
		reflect.ValueOf(k.obj).Elem().Set(reflect.ValueOf(found).Elem())
		return
	}
	// Somebody else has saved something. What isn't taken over is found again, with the same ID.
	*k.rules() = *networkRulesOf(found)
	// chorister may have done that itself: a write can arrive although its answer gets lost, and a later
	// step of the same round can save. What it wrote since then is no change by others.
	written := k.rules().Written
	for key := range last.saved {
		if _, still := k.saved[key]; !still {
			delete(written, key)
		}
	}
	for key, entry := range k.saved {
		if was, known := last.saved[key]; !known || was != entry {
			written[key] = entry
		}
	}
	subject, pending := auditSubjectOf(k.obj), *auditSubjectOf(found).audited
	if pending == nil {
		return
	}
	if *subject.audited == nil {
		*subject.audited = &choristerv1alpha1.AuditedState{}
	}
	audited, isOurs := *subject.audited, isOurRecord(k.obj)
	for i, line := range pending.Pending {
		if isIncident(eventIn(line)) && i < len(pending.PendingSeals) && !slices.Contains(audited.Pending, line) {
			audited.Pending, audited.PendingSeals = append(audited.Pending, line), append(audited.PendingSeals, pending.PendingSeals[i])
		}
	}
	if isOurs { // Never one that somebody else wrote.
		sealRecord(k.obj)
	}
}

// remember keeps what a look found if saving it failed with err, which it returns.
func (k *ruleKeeper) remember(err error) error {
	switch {
	case err == nil:
		unsaved.Delete(k.obj.GetUID())
	case !errors.IsConflict(err): // What an old version finds may be on record already.
		unsaved.Store(k.obj.GetUID(), unsavedLook{k.obj.DeepCopyObject().(client.Object), k.base, k.saved})
	}
	return err
}

// asIncident gives an event an ID that it gets again when it is found again. The same thing can
// happen twice before anything can be saved, and then the second one gets another ID.
func (k *ruleKeeper) asIncident(e audit.Event) audit.Event {
	if isIncident(e) {
		return e
	}
	e.ID = incidentPrefix + eventID(k.base, e.ID)
	last, recalled := unsaved.Load(k.obj.GetUID())
	if !recalled || last.(unsavedLook).obj.GetResourceVersion() != k.obj.GetResourceVersion() {
		return e
	}
	for _, line := range (*auditSubjectOf(k.obj).audited).Pending { // in the order they came
		if eventIn(line).ID == e.ID {
			e.ID = incidentPrefix + eventID(k.base, e.ID)
		}
	}
	return e
}

const (
	// putBackAnnotation is on a rule that chorister put back. It counts until the status has
	// what it says.
	putBackAnnotation = "chorister.dev/put-back"
	// maxPutBack is how many changes it has room for. A full one must not keep a rule open.
	maxPutBack = 10
	// maxPutBackLen is about how long their texts are together. Kubernetes takes 256 KiB of annotations.
	maxPutBackLen = 64 << 10
)

// putBackNote is what others did to a rule since its state was last on record.
type putBackNote struct {
	Record  string
	Changes []ruleChange
	Seal    string `json:",omitempty"`
}

func (k *ruleKeeper) putBackParts(key string, p putBackNote) vouch.Parts {
	p.Seal = ""
	data, _ := json.Marshal(p)                                                      // plain values can't fail
	return vouch.Parts{{"put back", string(k.obj.GetUID()), key, string(data)}, {}} // Changes have Fields and Values since the second version.
}

// putBackOn returns the changes in the annotation of a rule that the saved status doesn't have.
func (k *ruleKeeper) putBackOn(key string, found *unstructured.Unstructured) []ruleChange {
	var p putBackNote
	if found == nil || json.Unmarshal([]byte(found.GetAnnotations()[putBackAnnotation]), &p) != nil {
		return nil
	}
	if !vouch.Good(p.Seal, k.putBackParts(key, p)) || p.Record != k.saved[key] {
		return nil
	}
	for i := range p.Changes {
		p.Changes[i].key = key
	}
	return p.Changes
}

func (k *ruleKeeper) notePutBack(key string, object *unstructured.Unstructured, changes []ruleChange) {
	p := putBackNote{Record: k.saved[key], Changes: slices.Clone(changes[max(0, len(changes)-maxPutBack):])}
	texts := make([]*string, 0, 3*len(p.Changes))
	for i := range p.Changes {
		texts = append(texts, &p.Changes[i].Spec, &p.Changes[i].Fields, &p.Changes[i].Values)
	}
	limitTexts(texts, maxPutBackLen)
	p.Seal = vouch.Seal(k.putBackParts(key, p))
	data, _ := json.Marshal(p)
	annotations := maps.Clone(object.GetAnnotations())
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[putBackAnnotation] = string(data)
	object.SetAnnotations(annotations)
}

// isAs asks the API server whether writing object would change found.
func (k *ruleKeeper) isAs(ctx context.Context, object, found *unstructured.Unstructured) bool {
	object = object.DeepCopy()
	object.SetResourceVersion(found.GetResourceVersion())
	object.SetAnnotations(found.GetAnnotations())
	return k.target.Update(ctx, object, client.DryRunAll) == nil && ruleState(object) == ruleState(found)
}
