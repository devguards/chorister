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
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// What chorister wrote last is in status.written of the component, where the admission rules let nobody
// else write. The object itself can't say it: whoever changes it can take off chorister's note in
// the same step, and kubectl replace does that without being asked. For chorister that looked
// like something it hadn't written yet.
//
//   - Something else is declared now (a promotion, an edit, a new version of chorister), and the object is
//     as chorister left it: nobody did anything.
//   - Something else is declared, and the object isn't as chorister left it either: somebody changed it
//     just before that. chorister no longer knows what the fields said then, and says so.
//   - An object is as chorister left it if its generation is the same (a new version of Kubernetes
//     may fill in more, without anybody writing) or its content (Kubernetes itself writes in annotations and
//     scales, and some kinds have no generation).
//   - Before chorister writes something else than before, it saves that it is about to. So a crash in
//     between never becomes a line that blames somebody. That is also so before it makes something again. Another
//     object in the place of chorister's is from somebody else, unless chorister had saved that it is about to.
//   - Without a record, after a restore from a backup, only the note on the object is left to go by.

// declaredMeanwhile is what the log says when a field can also differ because of the new declaration.
const declaredMeanwhile = ". Something else was declared at the same time, so a field that is named here can also differ because of that"

// recordsIn returns status.written. A ChoDatabase has none: StackGres makes what it consists of, see stackgres_made.go.
func recordsIn(component client.Object) *[]choristerv1alpha1.WrittenObject {
	field := reflect.ValueOf(component).Elem().FieldByName("Status").FieldByName("Written")
	if !field.IsValid() {
		return &[]choristerv1alpha1.WrittenObject{}
	}
	return field.Addr().Interface().(*[]choristerv1alpha1.WrittenObject)
}

// record returns what chorister wrote last, or nil if it doesn't know.
func (m *maker) record(kind, name string) *choristerv1alpha1.WrittenObject {
	if one := m.anyRecord(kind, name); one != nil && !isPlan(*one) {
		return one
	}
	return nil
}

func (m *maker) anyRecord(kind, name string) *choristerv1alpha1.WrittenObject {
	for _, one := range m.records {
		if one.Kind == kind && one.Name == name {
			return &one
		}
	}
	return nil
}

// isPlan says that a record only tells what chorister was about to do: make an object, which has no UID yet, or delete one that
// isn't declared any more. If chorister stops then, or something fails, drop takes neither for something of somebody else.
func isPlan(record choristerv1alpha1.WrittenObject) bool {
	return record.UID == "" || record.Declared == ""
}

// plansToMake saves that chorister is about to make an object for the first time. Only for what can be undeclared later, see drop.
func (m *maker) plansToMake(ctx context.Context, kind schema.GroupVersionKind, name, hash string) error {
	if m.ofCluster() || slices.Contains([]string{kindSecret, "ConfigMap", kindClaim}, kind.Kind) {
		return nil
	}
	m.setRecord(choristerv1alpha1.WrittenObject{Kind: kind.Kind, Name: name, Declared: hash, Writing: true})
	return m.save(ctx)
}

// noteUndeclared keeps that something is in the place of an object that chorister makes for others of this kind, but that this component
// doesn't declare. Its owner says that it is from chorister, and anybody can write that.
func (m *maker) noteUndeclared(ctx context.Context, kind schema.GroupVersionKind, object client.Object) error {
	if !slices.ContainsFunc(m.records, func(r choristerv1alpha1.WrittenObject) bool { return !isPlan(r) }) {
		return nil // An earlier version of chorister kept no record.
	}
	there, err := m.live(ctx, kind, object) // The cache can be behind what chorister itself deleted.
	if err != nil || there == nil || !there.GetDeletionTimestamp().IsZero() {
		return err
	}
	note := there.GetAnnotations()[writtenAnnotation]
	if plan := m.anyRecord(kind.Kind, there.GetName()); plan != nil && (plan.UID == string(there.GetUID()) || plan.UID == "" && plan.Declared == note) {
		return nil
	}
	nothing := reflect.New(reflect.TypeOf(object).Elem()).Interface().(client.Object)
	fields, err := alteredValues(nothing, there)
	if err != nil {
		return err
	}
	fields = append([]changedField{{path: uidPath, is: string(there.GetUID())}}, fields...)
	says := doubt{unknown: somebodyUnknown}
	if note != "" {
		says.unknown = earlierOrNot
	}
	if err := m.note(ctx, kind, there.GetName(), fields, there, metav1.Now(), says); err != nil {
		return err
	}
	m.found[len(m.found)-1].PutBack = true
	return nil
}

func (m *maker) setRecord(record choristerv1alpha1.WrittenObject) {
	m.forgetRecord(record.Kind, record.Name)
	m.records = append(m.records, record)
	slices.SortFunc(m.records, func(a, b choristerv1alpha1.WrittenObject) int {
		return strings.Compare(a.Kind+"/"+a.Name, b.Kind+"/"+b.Name)
	})
	m.see(record.Kind, record.Name)
}

func (m *maker) forgetRecord(kind, name string) {
	m.records = slices.DeleteFunc(slices.Clone(m.records), func(r choristerv1alpha1.WrittenObject) bool { return r.Kind == kind && r.Name == name })
}

func (m *maker) see(kind, name string) { m.seen[kind+"/"+name] = true }

// recordsSeen are those of what is still declared.
func (m *maker) recordsSeen() []choristerv1alpha1.WrittenObject {
	return slices.DeleteFunc(slices.Clone(m.records), func(r choristerv1alpha1.WrittenObject) bool { return !m.seen[r.Kind+"/"+r.Name] })
}

// keep records an object as it is there now, written for the declaration with this hash.
func (m *maker) keep(kind schema.GroupVersionKind, declared, there client.Object, hash string) error {
	content, err := m.contentHash(there)
	if err != nil {
		return err
	}
	record := choristerv1alpha1.WrittenObject{Kind: kind.Kind, Name: declared.GetName(), Declared: hash, UID: string(there.GetUID()), Version: versionOf(there), Content: content}
	if isJob(declared) {
		record.Run = declared.GetAnnotations()[jobRunAnnotation]
	}
	for name := range declared.GetLabels() {
		if value, is := there.GetLabels()[name]; is {
			if record.Labels == nil {
				record.Labels = map[string]string{}
			}
			record.Labels[name] = value
		}
	}
	if old := m.record(record.Kind, record.Name); old != nil {
		record.Repaired = old.Repaired
		if old.UID == record.UID {
			record.At = old.At
		}
	}
	// Some kinds get another resourceVersion all the time, and that alone is no reason to save.
	if old := m.record(record.Kind, record.Name); old != nil && there.GetGeneration() == 0 && old.UID == record.UID && old.Content == record.Content {
		record.Version = old.Version
	}
	m.setRecord(record)
	return nil
}

// keepWritten is keep for what chorister has just written itself, all of it.
func (m *maker) keepWritten(kind schema.GroupVersionKind, declared, answer client.Object, hash string) error {
	if err := m.keep(kind, declared, answer, hash); err != nil {
		return err
	}
	if last := lastWriteOf(answer, func(n noteOfFields) bool { return n.entry.Manager == ourName() }); last.Manager == ourName() {
		record := *m.anyRecord(kind.Kind, declared.GetName()) // Without an UID, as in some tests, it looks like a plan.
		record.At = last.Time
		m.setRecord(record)
	}
	return nil
}

// about saves that chorister is about to write an object, and what it says until then, with what was found.
func (m *maker) about(ctx context.Context, kind schema.GroupVersionKind, declared, there, written client.Object, hash string) error {
	if err := m.keep(kind, declared, there, hash); err != nil {
		return err
	}
	record := *m.record(kind.Kind, declared.GetName())
	record.Writing = true
	maps.DeleteFunc(record.Labels, func(name, value string) bool { return written.GetLabels()[name] != value }) // It is about to say something else.
	// An API server fills in more than what is declared, so only it can say what will be there. If it doesn't (a webhook of others
	// can refuse such a question, and a Deployment can need another one in its place), the next look can't be sure, see compare.
	if asked := written.DeepCopyObject().(client.Object); m.Update(ctx, asked, client.DryRunAll) == nil {
		var err error
		if record.Next, err = m.contentHash(asked); err != nil {
			return err
		}
		if kind.Kind == kindSecret { // When chorister will claim it, nobody knows yet.
			record.Next, _, _ = strings.Cut(record.Next, ".")
		}
	}
	m.setRecord(record)
	return m.save(ctx)
}

// aboutToMake saves that chorister is about to make again what isn't there any more. Without that, chorister
// couldn't tell its own object from one that somebody else put there, if it can't save what it made.
func (m *maker) aboutToMake(ctx context.Context, record choristerv1alpha1.WrittenObject, hash string) error {
	record.Declared, record.Writing = hash, true
	m.setRecord(record)
	return m.save(ctx)
}

func versionOf(object client.Object) string {
	if generation := object.GetGeneration(); generation != 0 {
		return strconv.FormatInt(generation, 10)
	}
	return object.GetResourceVersion()
}

// contentHash is for WrittenObject.Content.
func (m *maker) contentHash(object client.Object) (string, error) {
	content, err := contentOf(object)
	if err != nil {
		return "", err
	}
	if secret, ok := object.(*corev1.Secret); ok {
		content["data"] = secretContent(secret)
		claimed := "not claimed" // Somebody took an entry of it, perhaps under chorister's name.
		if isAllClaimed(secret) {
			claimed = claimedAt(secret)
		}
		return shortHash(content) + "." + claimed, nil
	}
	// `kubectl rollout restart` only starts new pods.
	if annotations, _, _ := unstructured.NestedMap(content, "spec", "template", "metadata", "annotations"); len(annotations) > 0 {
		if delete(annotations, restartedAnnotation); len(annotations) > 0 {
			_ = unstructured.SetNestedMap(content, annotations, "spec", "template", "metadata", "annotations")
		} else {
			unstructured.RemoveNestedField(content, "spec", "template", "metadata", "annotations")
		}
	}
	replicas, _, _ := unstructured.NestedInt64(content, "spec", "replicas")
	unstructured.RemoveNestedField(content, "spec", "replicas")
	if m.scaled {
		return contentHashOf(object, content) + ".", nil
	}
	return fmt.Sprintf("%s.%d", contentHashOf(object, content), replicas), nil
}

// asLeft says whether an object is as it was when the record was made.
func (m *maker) asLeft(record *choristerv1alpha1.WrittenObject, there client.Object) (bool, error) {
	if record.UID != string(there.GetUID()) {
		return false, nil
	}
	if record.Version == versionOf(there) {
		return true, nil
	}
	now, err := m.contentHash(there)
	return isSameContent(record.Content, now), err
}

// relabeled returns which labels that chorister gave an object don't say any more what they said when the record was made.
func relabeled(record *choristerv1alpha1.WrittenObject, there client.Object) (fields []changedField) {
	for _, name := range slices.Sorted(maps.Keys(record.Labels)) {
		if value := record.Labels[name]; there.GetLabels()[name] != value {
			fields = append(fields, changedEntry("labels", name, value, there.GetLabels()))
		}
	}
	return fields
}

// hasNext says whether chorister can tell what it was about to write. It can't with a hash that takes a key which it doesn't have any more.
func hasNext(record *choristerv1alpha1.WrittenObject) bool {
	return record.Next != "" && !hasOtherKey(record.Next)
}

// asMeant says whether an object is as chorister was about to write it when the record was made.
func (m *maker) asMeant(record *choristerv1alpha1.WrittenObject, there client.Object) (bool, error) {
	if !record.Writing || !hasNext(record) {
		return false, nil
	}
	as := *record
	as.Version, as.Content = "", record.Next
	return m.asLeft(&as, there)
}

// isOurs says whether an object is as chorister left it, or as it was about to write it.
func (m *maker) isOurs(record *choristerv1alpha1.WrittenObject, there client.Object) (bool, error) {
	if left, err := m.asLeft(record, there); err != nil || left {
		return left, err
	}
	return m.asMeant(record, there)
}

// difference is what a look at an object found.
type difference struct {
	fields []changedField
	// content says that some of these are in what the object says, and not only in its metadata.
	content bool
	// foreign says that somebody else did it, or a part of it.
	foreign bool
	// deleted says that somebody deleted what chorister had made, and this one has its name.
	deleted bool
	// meanwhile says that something else is declared than what chorister wrote last.
	meanwhile bool
	// unnamed says that chorister compared it with its record, which has no fields, see held_look.go.
	unnamed bool
	// named says that somebody else is noted for a part of the content.
	named bool
	// after is more to say at the end, such as changedAgain.
	after string
	// by is who it can have been if the object doesn't name a writer, or nothing for the usual.
	by string
}

const (
	// oursOrNot is for an object that has chorister's note, while chorister doesn't know what it would have looked like.
	oursOrNot = "chorister itself, which was about to write it and could not save that it did, or somebody who left its note there. Nobody knows"
	// earlierOrNot is for an object that chorister has no record of, and that says it is from an earlier component with this name.
	earlierOrNot = "chorister for an earlier component with this name, or somebody else. Nobody knows"
)

// compare says what differs between what is declared and what is there, and whether that is from somebody else.
func (m *maker) compare(declared, there client.Object, record *choristerv1alpha1.WrittenObject, hash string) (difference, error) {
	fields, err := alteredValues(declared, there)
	found := difference{fields: fields, content: slices.ContainsFunc(fields, func(f changedField) bool { return !strings.HasPrefix(f.path, "metadata.") })}
	note := there.GetAnnotations()[writtenAnnotation]
	if err != nil {
		return found, err
	}
	if record == nil {
		// One without a note isn't from chorister. Without the labels alone it is nothing to tell of. And anybody can write a note, but
		// what chorister makes for a component always has it as its owner.
		owner := metav1.GetControllerOf(declared)
		strange := owner != nil && !isOwnedBy(there, owner)
		found.foreign = len(fields) > 0 && note == hash || found.content && (strange || note == "" && !m.first)
		if strange {
			found.by = somebodyUnknown
			if has := metav1.GetControllerOf(there); has != nil && has.Name == owner.Name && has.Kind == owner.Kind && has.APIVersion == owner.APIVersion {
				found.by = earlierOrNot
			}
		}
		return found, nil
	}
	left, err := m.asLeft(record, there)
	if err != nil {
		return found, err
	}
	if secret, ok := there.(*corev1.Secret); ok && !left {
		at := ""
		if !record.Writing && record.UID == string(there.GetUID()) {
			_, at, _ = strings.Cut(record.Content, ".")
		}
		if again := changedBack(secret, at, fields); len(again) > 0 {
			fields = inOrder(append(fields, again...))
			found.fields, found.content = fields, true
		}
	}
	found.deleted = record.UID != string(there.GetUID())
	found.meanwhile = record.Declared != hash
	labels := relabeled(record, there)
	onlyLabels := func() (difference, error) { // The rest is from chorister.
		if len(labels) > 0 {
			found.fields, found.foreign, found.meanwhile = labels, true, false
		}
		return found, nil
	}
	if record.Writing {
		// It is as before, or as chorister was about to write it. If yet something else is declared
		// now, the note has to say the latter. Whoever changes it can leave the note, so the content has to be right as well.
		if left || !found.deleted && len(fields) == len(labels) && !found.meanwhile { // The labels are among the fields then.
			return onlyLabels()
		}
		if !found.deleted && found.meanwhile && note == record.Declared {
			if written, err := m.asMeant(record, there); err != nil {
				return found, err
			} else if written {
				return onlyLabels()
			}
			if !hasNext(record) {
				found.by = oursOrNot
			}
		}
		found.meanwhile = true
	} else if !found.deleted {
		found.fields = append(append(found.fields, m.lostMetadata(declared, there, record)...), labels...)
		if len(found.fields) == len(fields) && (found.meanwhile && left || !found.meanwhile && len(fields) == 0) {
			return found, nil
		}
		if found.meanwhile && left { // Only the metadata is from somebody else.
			found.fields, found.meanwhile = found.fields[len(fields):], false
			fields = nil
		}
	}
	found.foreign = true
	if found.meanwhile {
		for i := range fields {
			found.fields[i].was, found.fields[i].wasUnknown = nil, true
		}
		if !found.deleted { // What these said is on record.
			known := func(f changedField) bool {
				return slices.ContainsFunc(labels, func(l changedField) bool { return l.path == f.path })
			}
			found.fields = append(slices.DeleteFunc(found.fields, known), labels...)
		}
	}
	if found.deleted {
		found.fields = append(found.fields, changedField{path: uidPath, was: record.UID, is: string(there.GetUID())})
	} else if len(found.fields) == 0 { // It says what is declared since.
		if found.fields, err = changedSomehow(there, record); err != nil {
			return found, err
		}
		found.unnamed = true
	}
	found.fields = inOrder(found.fields)
	return found, nil
}

// lookAt compares an object, and asks the API server before it says that somebody else changed it: the
// cache may not have yet what chorister wrote last.
func (m *maker) lookAt(ctx context.Context, kind schema.GroupVersionKind, declared, there client.Object, hash string) (client.Object, difference, error) {
	record := m.record(kind.Kind, declared.GetName())
	found, err := m.compare(declared, there, record, hash)
	if err != nil || !found.foreign || record == nil {
		return there, found, err
	}
	now, err := m.live(ctx, kind, there)
	if err != nil {
		return nil, found, err
	}
	if now == nil {
		return nil, found, errOvertaken
	}
	found, err = m.compare(declared, now, record, hash)
	return now, found, err
}

// lostMetadata names what isn't there any more of the notes that chorister goes by, and of its owner:
// without that one, nothing wakes chorister when somebody changes the object the next time.
func (m *maker) lostMetadata(declared, there client.Object, record *choristerv1alpha1.WrittenObject) (fields []changedField) {
	notes := map[string]string{writtenAnnotation: record.Declared}
	if isJob(declared) && record.Run != "" {
		notes[jobRunAnnotation] = record.Run
	}
	for name, value := range notes {
		if there.GetAnnotations()[name] != value {
			fields = append(fields, changedEntry("annotations", name, value, there.GetAnnotations()))
		}
	}
	if hasOtherOwners(declared, there) {
		fields = append(fields, changedOwner(declared, there))
	}
	return fields
}

// changedOwner says whose an object is, and whose it should be.
func changedOwner(declared, there client.Object) changedField {
	return changedField{path: ownersPath, was: shownOwners(declared.GetOwnerReferences()), is: shownOwners(there.GetOwnerReferences())}
}

// hasOtherOwners says whether an object lacks the owner that chorister declares, or has one that it doesn't.
func hasOtherOwners(declared, there client.Object) bool {
	owner := metav1.GetControllerOf(declared)
	return owner != nil && !isOwnedBy(there, owner) || len(undeclaredOwners(declared, there)) > 0
}

// lastDeclared is for an object that nobody can change, so that it stays as an earlier declaration made it.
func (m *maker) lastDeclared(record *choristerv1alpha1.WrittenObject, there client.Object) string {
	if record != nil {
		return record.Declared
	}
	return there.GetAnnotations()[writtenAnnotation]
}

// live reads an object from the API server and not from the cache, or returns nil if it is gone.
func (m *maker) live(ctx context.Context, kind schema.GroupVersionKind, object client.Object) (client.Object, error) {
	now := &unstructured.Unstructured{}
	now.SetGroupVersionKind(kind)
	if err := m.Get(ctx, client.ObjectKeyFromObject(object), now); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	typed := reflect.New(reflect.TypeOf(object).Elem()).Interface().(client.Object)
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(now.Object, typed)
	if set, ok := typed.(*appsv1.StatefulSet); ok { // Typed reads don't have these.
		for i := range set.Spec.VolumeClaimTemplates {
			set.Spec.VolumeClaimTemplates[i].TypeMeta = metav1.TypeMeta{}
		}
	}
	return typed, err
}

// notOurs keeps that something is in the place of what chorister makes, which isn't from chorister and which it doesn't touch. With
// a record, somebody deleted what chorister had made there.
func (m *maker) notOurs(ctx context.Context, declared, there client.Object, record *choristerv1alpha1.WrittenObject) error {
	kind, err := apiutil.GVKForObject(declared, m.Scheme())
	if err != nil {
		return err
	}
	hash, err := m.declaredBy(declared)
	if err != nil {
		return err
	}
	if record != nil {
		hash = record.Declared
	}
	found, err := m.compare(declared, there, record, hash)
	if err != nil {
		return err
	}
	if len(found.fields) == 0 { // It says the same as chorister's would.
		found.fields = []changedField{changedOwner(declared, there)}
	}
	m.see(kind.Kind, declared.GetName())
	return m.noteFound(ctx, kind, declared.GetName(), found, there, there.GetCreationTimestamp())
}

// noteFound keeps what a look found.
func (m *maker) noteFound(ctx context.Context, kind schema.GroupVersionKind, name string, found difference, there client.Object, written metav1.Time) error {
	record := m.record(kind.Kind, name)
	// Only if chorister was about to make it, and it says nothing else, chorister made this one and couldn't
	// save that. Who wrote it says nothing here: whoever writes an object chooses that too.
	if found.deleted && record.Writing && len(found.fields) == 1 && len(authorsOf(there, found.fields).named) == 0 {
		return m.noteDeleted(ctx, kind, record, there)
	}
	says := doubt{unknown: found.by, onlyNamed: found.meanwhile}
	if record == nil {
		says.unknown = cmp.Or(found.by, itsWayOrNot)
	} else if found.by == "" {
		left, err := m.asLeft(record, there)
		if err != nil {
			return err
		}
		says.cameBack = m.cameBack(record, there, left)
		// What is as chorister left it, or also differs because something else is declared, can be from before.
		if !found.deleted && !found.meanwhile && (!left || !found.content) {
			says.since = record.At
		}
	}
	if len(found.fields) == 1 && found.fields[0].path == ownersPath {
		says.owners = foreignOwners(there, only(m.Scheme(), m.component))
	}
	if found.deleted {
		says.after = ". Somebody had deleted the one that chorister made"
	}
	if found.meanwhile {
		says.after += declaredMeanwhile
	}
	if found.unnamed {
		says.after += notAllNamed
	}
	says.after += found.after
	return m.note(ctx, kind, name, found.fields, there, written, says)
}

// cameBack says which fields were like this when chorister had written an object, so that something changed them on their way into the cluster. left
// says that its content is as chorister left it. The rest has changed since, and the API server doesn't note who takes something away.
func (m *maker) cameBack(record *choristerv1alpha1.WrittenObject, there client.Object, left bool) func(changedField) bool {
	since, last := namesOf(relabeled(record, there)), m.last(record.Kind, record.Name)
	return func(field changedField) bool {
		switch {
		case strings.HasPrefix(field.path, labelsPath+"["):
			return left && !slices.Contains(since, field.path)
		case strings.HasPrefix(field.path, "metadata."): // The record has nothing of these, but what chorister found when it wrote is on record.
			return last != nil && !last.PutBack && slices.Contains(last.Fields, field.path) && strings.Contains(last.By, onTheWay(nil)) && !strings.Contains(last.By, somebodyUnknown)
		}
		return left
	}
}

// noteDeleted keeps that somebody deleted an object, after chorister has made it again.
func (m *maker) noteDeleted(ctx context.Context, kind schema.GroupVersionKind, record *choristerv1alpha1.WrittenObject, there client.Object) error {
	_, why := trapped(kind.Kind, there, record.UID)
	by := why.who(somebodyDeleted())
	if last := m.last(kind.Kind, record.Name); last != nil && isGoneFinding(*last, record.UID) { // chorister saw it while it made nothing.
		by = last.By
	}
	if err := m.note(ctx, kind, record.Name, []changedField{{path: uidPath, was: record.UID, is: string(there.GetUID())}}, there, metav1.Now(),
		doubt{by: by, after: ". chorister made it again"}); err != nil {
		return err
	}
	m.found[len(m.found)-1].PutBack = true
	return nil
}

// wroteFor says whether chorister wrote an object last for this very declaration, so that a difference is
// from somebody else.
func (m *maker) wroteFor(declared, there client.Object) (bool, error) {
	kind, err := apiutil.GVKForObject(declared, m.Scheme())
	if err != nil {
		return false, err
	}
	hash, err := m.declaredBy(declared)
	if record := m.record(kind.Kind, declared.GetName()); record != nil {
		return record.Declared == hash && !record.Writing, err
	}
	return there.GetAnnotations()[writtenAnnotation] == hash, err
}

// drop deletes an object that isn't declared any more, or has to be made anew. The record goes first, or
// the next look would say that somebody else deleted it. One that chorister has no record of is from somebody else, and
// on record before it goes.
func (m *maker) drop(ctx context.Context, object client.Object, options ...client.DeleteOption) error {
	kind, err := apiutil.GVKForObject(object, m.Scheme())
	if err != nil {
		return err
	}
	record := m.record(kind.Kind, object.GetName())
	if record == nil {
		// Who deleted it can be chorister, and Kubernetes takes it away in a moment, unless somebody keeps it.
		if kept, err := m.isKept(ctx, kind, object); err != nil {
			return err
		} else if kept && isHeld(object) {
			m.noteHeld(ctx, kind, object, nil)
			return nil
		}
		if err := m.noteUndeclared(ctx, kind, object); err != nil {
			return err
		}
	} else {
		ours, err := m.isOurs(record, object)
		if err != nil {
			return err
		}
		ours = ours && len(relabeled(record, object)) == 0
		if !ours {
			now, err := m.live(ctx, kind, object)
			if err != nil {
				return err
			}
			if now != nil {
				if ours, err = m.isOurs(record, now); err != nil {
					return err
				}
				if labels := relabeled(record, now); ours && len(labels) > 0 {
					if err := m.noteFound(ctx, kind, object.GetName(), difference{fields: labels}, now, metav1.Now()); err != nil {
						return err
					}
					m.found[len(m.found)-1].PutBack = true
				} else if !ours {
					found := difference{meanwhile: true, deleted: record.UID != string(now.GetUID())}
					if found.deleted {
						found.fields = []changedField{{path: uidPath, was: record.UID, is: string(now.GetUID())}}
					} else {
						if found.fields, err = changedSomehow(now, record); err != nil {
							return err
						}
						found.unnamed = true
						found.fields = inOrder(append(found.fields, labels...))
						if record.Writing && !hasNext(record) {
							found.by = oursOrNot
						}
					}
					if err := m.noteFound(ctx, kind, object.GetName(), found, now, metav1.Now()); err != nil {
						return err
					}
					m.found[len(m.found)-1].PutBack = true
				}
			}
		}
	}
	m.setRecord(choristerv1alpha1.WrittenObject{Kind: kind.Kind, Name: object.GetName(), UID: string(object.GetUID()), Writing: true})
	delete(m.seen, kind.Kind+"/"+object.GetName()) // Once it is deleted, the plan goes too.
	if err := m.save(ctx); err != nil {
		return err
	}
	return client.IgnoreNotFound(m.Delete(ctx, object, options...))
}

// forgetWritten is drop for whoever has no maker: it takes the record away before the object goes.
func forgetWritten(ctx context.Context, c client.Client, component client.Object, kind, name string) error {
	m := newMaker(c, component)
	if m.record(kind, name) == nil {
		return nil
	}
	m.forgetRecord(kind, name)
	if err := m.save(ctx); errors.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	*recordsIn(component) = m.records
	return nil
}
