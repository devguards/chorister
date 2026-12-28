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
	goerrors "errors"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
)

// There are looks at a component after which chorister changes nothing: it isn't as promoted, it is archived, its disk or a Secret is refused. What
// chorister made for it before goes on running, and somebody can change that all the same. maker.put compares it with what is declared, and here
// that isn't what chorister wrote. So it is compared with status.written. That has only hashes: it shows that somebody changed something, and the
// API server says who wrote which fields. chorister says it, and puts nothing right: what a field said before it doesn't know, and it keeps no copy,
// because that would show what is in variables. It does take foreign owners off, else what runs would go with them.

const (
	readySaysWhy = ", and Ready says why"
	heldMessage  = "What chorister made for this is as chorister left it. It changes nothing of that now" + readySaysWhy
	// notComparedMessage is for what an earlier version of chorister made, and for what chorister never made anything for.
	notComparedMessage = "chorister changes nothing because of this now" + readySaysWhy + ". It has no record of what it made for this, or not of all of it, " +
		"so nobody knows whether that still says what it should"
	heldAlteredMessage = "Somebody else changed what chorister made for this, or StackGres for it. chorister changes nothing because of this now" + readySaysWhy +
		", so it doesn't put that right before it goes on. Look at what these say, and put it right by hand if that can't wait: "

	// ofLogins comes after heldMessage for a database.
	ofLogins = ". It doesn't look at what the Secrets with the logins say while that is so"
	// failedMessage and failedAlteredMessage are for a look that ended with an error.
	failedMessage        = "What chorister made for this is as chorister left it, but it couldn't do all that it wanted to. Its log says why, and it tries again"
	failedAlteredMessage = "Somebody else changed what chorister made for this. chorister couldn't do all that it wanted to, so perhaps not all of that is put " +
		"right. Its log says why, and it tries again. Look at what these say, and take away what changes them: "

	failedNotCompared = "chorister couldn't do all that it wanted to. Its log says why, and it tries again. It has no record of what it made for this, or not of all of it, " +
		"so nobody knows whether that still says what it should"

	reasonAsLeft      = "AsLeft"
	reasonNotCompared = "NotCompared"
	// reasonGone is for what isn't there any more, and nobody is accused of that here: something else says who did it, or it goes with the component.
	reasonGone = "Gone"
	// heldGoneMessage is for changes in what is gone, see alteredMessageOf.
	heldGoneMessage = "Somebody else changed what chorister made for this, or StackGres for it, and what these are about is gone since. So nobody can put that right there any more, " +
		"and chorister changes nothing because of this now" + readySaysWhy + ": "
	// notAllNamed is what the log says about fields that are found without what they said before.
	// changedAgain is what it says when it finds other content than at the last look, and nobody who is noted for that.
	changedAgain = ". Somebody changed it again after the last finding about it, and chorister doesn't know which fields"
	// rightPerhaps is what it says of such a change when somebody with a name changed something after that: chorister has only hashes.
	rightPerhaps = ". What nobody is noted for may have been put right again since. chorister can't tell"
	// perhapsAgain is what it says when chorister lost the key of the hash of what it found.
	perhapsAgain = ". It is another version now than at the last finding about it, from when chorister had another key. So nobody knows what was changed in between"
	notAllNamed  = ". chorister doesn't know what these fields said before, and names none that was taken away"
)

// lookHeld looks at what chorister made for a component of which it changes nothing now, and puts what it finds into its status, which the caller
// saves. again says when the next look has to come at the latest: nothing wakes chorister about an object that lost its owner.
func lookHeld(ctx context.Context, c client.Client, component client.Object) (again time.Duration, err error) {
	again = uneditedInterval
	db, isDatabase := component.(*choristerv1alpha1.ChoDatabase)
	if l := lifecycleOf(component); !isDatabase && (l == nil || !l.archived()) && component.GetDeletionTimestamp().IsZero() {
		if err := goOn(ctx, takeOwnersOffHeld(ctx, c, component), &again); err != nil {
			return 0, err
		}
	}
	m := newMaker(c, component)
	if isDatabase {
		compared, gone, err := (&ChoDatabaseReconciler{Client: c}).lookHeld(ctx, db)
		if err != nil {
			return 0, err
		}
		m = &maker{Client: c, found: db.Status.Altered, compared: compared, gone: gone}
	} else if err := m.lookAtRest(ctx); err != nil {
		return 0, err
	}
	m.held = true
	m.finish(ctx, component, conditionsIn(component), ctrl.Result{})
	return again, nil
}

// lookWhileItGoes is finishDeletion, and compares what still runs while the component waits for the audit log, or somebody else's finalizer keeps it.
func lookWhileItGoes(ctx context.Context, c client.Client, component client.Object, finalizer string) (ctrl.Result, error) {
	result, err := finishDeletion(ctx, c, component, finalizer)
	if err != nil || len(component.GetFinalizers()) == 0 {
		return result, err
	}
	again, err := lookHeld(ctx, c, component)
	if err != nil {
		return ctrl.Result{}, err
	}
	if result.RequeueAfter == 0 || again < result.RequeueAfter {
		result.RequeueAfter = again
	}
	return result, client.IgnoreNotFound(c.Status().Update(ctx, component))
}

func conditionsIn(component client.Object) *[]metav1.Condition {
	return reflect.ValueOf(component).Elem().FieldByName("Status").FieldByName("Conditions").Addr().Interface().(*[]metav1.Condition)
}

// giveUp is for a look that ends with an error: what it didn't get to is compared too, or AsWritten would say of it what it said before. It returns err.
func (m *maker) giveUp(ctx context.Context, err error) error {
	if err == nil || m.finished || errors.IsConflict(err) || goerrors.Is(err, errOvertaken) { // The next look comes at once.
		return err
	}
	m.failed = true
	if also := m.lookAtRest(ctx); also != nil {
		return goerrors.Join(err, also)
	}
	m.finish(ctx, m.component, conditionsIn(m.component), ctrl.Result{})
	return goerrors.Join(err, client.IgnoreNotFound(m.Status().Update(ctx, m.component)))
}

// lookAtRest compares all that chorister has a record of and hasn't looked at yet with that record.
func (m *maker) lookAtRest(ctx context.Context) error {
	for _, record := range slices.Clone(m.records) {
		if m.seen[record.Kind+"/"+record.Name] {
			m.compared = true
			continue
		}
		m.see(record.Kind, record.Name)
		if isPlan(record) {
			continue
		}
		m.compared = true
		if err := m.lookAtRecord(ctx, &record); err != nil {
			return err
		}
	}
	for _, last := range m.before {
		if !last.PutBack && !m.seen[last.Kind+"/"+last.Name] && m.isOnlyFoundBefore(last) {
			m.found = append(m.found, last)
		}
	}
	return nil
}

// madeKind returns the kind that a record is about, and an empty object of it.
func madeKind(scheme *runtime.Scheme, name string) (kind schema.GroupVersionKind, empty client.Object, err error) {
	for _, group := range []schema.GroupVersion{corev1.SchemeGroupVersion, appsv1.SchemeGroupVersion, batchv1.SchemeGroupVersion,
		autoscalingv2.SchemeGroupVersion, policyv1.SchemeGroupVersion} {
		if kind = group.WithKind(name); scheme.Recognizes(kind) {
			object, err := scheme.New(kind)
			if err != nil {
				return kind, nil, err
			}
			return kind, object.(client.Object), nil
		}
	}
	return kind, nil, goerrors.New("chorister doesn't know the kind " + name)
}

func (m *maker) lookAtRecord(ctx context.Context, record *choristerv1alpha1.WrittenObject) error {
	kind, there, err := madeKind(m.Scheme(), record.Kind)
	if err != nil {
		return err
	}
	there.SetNamespace(m.component.GetNamespace())
	there.SetName(record.Name)
	last := m.last(kind.Kind, record.Name)
	asBefore := func() {
		if last != nil && (!last.PutBack || time.Since(last.Written.Time) < uneditedInterval || staysThere(ctx, m.Client, m.component, *last)) {
			m.found = append(m.found, *last)
		}
	}
	found := difference{}
	for _, live := range []bool{false, true} { // The cache may not have yet what chorister wrote last.
		if !live {
			err = m.Get(ctx, client.ObjectKeyFromObject(there), there)
		} else if now, liveErr := m.live(ctx, kind, there); liveErr != nil {
			err = liveErr
		} else if there, err = now, nil; now == nil {
			return m.noteGone(ctx, kind, record, last)
		}
		if errors.IsNotFound(err) {
			continue
		} else if err != nil {
			return err
		}
		if err = m.renew(record, last, there, live); err != nil {
			return err
		}
		if found, err = m.compareRecord(there, record); err != nil {
			return err
		} else if !found.foreign {
			break
		}
	}
	if goes, err := m.isKept(ctx, kind, there); err != nil {
		return err
	} else if goes {
		if found.foreign {
			_, err = m.noteHeldFinding(ctx, kind, record, last, found, there)
		}
		m.noteHeld(ctx, kind, there, record)
		return err
	}
	if found.foreign {
		if isNew, err := m.noteHeldFinding(ctx, kind, record, last, found, there); err != nil {
			return err
		} else if isNew {
			m.withRetention(ctx, last)
		}
		return nil
	}
	if last != nil && !last.PutBack && !isOwnerFinding(*last) {
		// chorister was about to put it right and couldn't: its record is of what somebody else wrote.
		if meant, err := m.asMeant(record, there); err != nil {
			return err
		} else if !record.Writing || meant {
			last.PutBack, last.Content, last.Version = true, "", ""
		}
	}
	asBefore()
	return nil
}

// renew is for a record that has a hash with a key that chorister doesn't have any more. If the object is still the version that it was, the record gets
// a hash with the key of now, or no later change would ever be found. If it is another one, nobody can tell what changed: the record says so, and is of
// what is there now. If there is a finding about it already, that one says that it isn't right, see noteHeldFinding. live is false for what
// comes from the cache, which may not have yet what chorister wrote last.
func (m *maker) renew(record *choristerv1alpha1.WrittenObject, last *choristerv1alpha1.AlteredObject, there client.Object, live bool) error {
	if !hasOtherKey(record.Content) && !hasOtherKey(record.Next) || record.UID != string(there.GetUID()) || record.Kind == kindClaim {
		return nil
	}
	content, err := m.contentHash(there)
	if err != nil {
		return err
	}
	if record.Version != versionOf(there) && (hasOtherKey(record.Content) || !isSameContent(record.Content, content)) {
		if !live || !record.Writing && isAboutContent(last) {
			return nil // compareRecord takes it as changed.
		}
		record.Writing = record.Writing && there.GetAnnotations()[writtenAnnotation] != record.Declared
		if record.NotCompared == nil {
			record.NotCompared = &metav1.Time{Time: time.Now().Truncate(time.Second)}
		}
	}
	record.Content, record.Next, record.Version = likeRecord(record, content), "", versionOf(there)
	m.setRecord(*record)
	return nil
}

// isAboutContent says whether a finding is about what an object says, and not only about its labels, notes or owners, and still holds.
func isAboutContent(last *choristerv1alpha1.AlteredObject) bool {
	return last != nil && !last.PutBack && slices.ContainsFunc(last.Fields, func(name string) bool {
		return !strings.HasPrefix(name, "metadata.") || name == generationPath || name == versionPath
	})
}

// likeRecord is a hash of contentHash without how many run, if the record says that an autoscaler decides that.
func likeRecord(record *choristerv1alpha1.WrittenObject, content string) string {
	if hash, _, _ := strings.Cut(content, "."); strings.HasSuffix(record.Content, ".") {
		return hash + "."
	}
	return content
}

// noteHeldFinding is noteFound for what was compared with the record. The API server keeps nobody who takes something away, and a value can be one that
// chorister doesn't show. So what is noted on the object can say the same after another change. The finding knows which content it is about: with
// another one it is another finding, and with the same one it is still the last one, whatever somebody wrote on the object that doesn't count.
func (m *maker) noteHeldFinding(ctx context.Context, kind schema.GroupVersionKind, record *choristerv1alpha1.WrittenObject, last *choristerv1alpha1.AlteredObject,
	found difference, there client.Object) (isNew bool, err error) {
	content, err := m.heldContent(record, there)
	if err != nil {
		return false, err
	}
	version := versionOf(there)
	changed := func(was, is string) { // It comes first, so that there is always room for it.
		found.fields = append([]changedField{{path: versionFieldOf(there), was: was, is: is, onlyIfNoted: true}}, found.fields...)
	}
	saidBefore := func() (was, is string, said bool) {
		if last == nil {
			return "", "", false
		}
		at := slices.IndexFunc(last.Values, func(v choristerv1alpha1.AlteredValue) bool { return v.Field == versionFieldOf(there) })
		said = at >= 0 && json.Unmarshal([]byte(last.Values[at].Was), &was) == nil && json.Unmarshal([]byte(last.Values[at].Is), &is) == nil
		return was, is, said
	}
	// An entry about owners that are off again can still say which content was found before, see withFinding.
	foundBefore := last != nil && (!last.PutBack || last.Content != "") && (!found.deleted || isAboutUID(*last, there.GetUID()))
	switch {
	case foundBefore && last.Content == "" && found.deleted: // An earlier version of chorister didn't keep it.
		m.found = append(m.found, *last)
		m.found[len(m.found)-1].Content, m.found[len(m.found)-1].Version = content, version
		return false, nil
	case !foundBefore || last.Content == "":
		if found.content && !found.deleted && !found.named {
			changed(record.Version, version)
		}
	case hasOtherKey(last.Content) && last.Version != version:
		was, is, said := saidBefore()
		if !said {
			was, is = last.Version, version
		}
		changed(was, is)
		found.after = saidAfter(last.By, perhapsAgain)
	case isSameContent(last.Content, content):
		if was, is, said := saidBefore(); said && found.content {
			version = is
			changed(was, is)
			found.after = saidAfter(last.By)
		}
		if saysAll(*last, found, authorsOf(there, found.fields)) {
			m.found = append(m.found, *last)
			m.found[len(m.found)-1].Content = content // It can have been with another key.
			return false, nil
		}
	case found.content && !namesAnother(*last, found, there):
		was, _, said := saidBefore() // There can be one before that, which nobody is noted for either.
		if !said {
			was = last.Version
		}
		changed(was, version)
		found.after = saidAfter(last.By, changedAgain)
	case found.content: // Somebody else has a name now. What nobody is noted for before that, such as a field that was taken away, is still not put right.
		if was, is, said := saidBefore(); said {
			changed(was, is)
			found.after = saidAfter(last.By, rightPerhaps)
		}
	}
	// Nothing says any more what chorister made: the record has a hash of that with the key that is lost, or see renew. So whoever wrote this may just as
	// well have put it right.
	if found.content && !found.deleted && (record.NotCompared != nil || foundBefore && hasOtherKey(record.Content) &&
		(strings.Contains(last.By, perhapsRight) || hasOtherKey(last.Content) && last.Version != version || !isSameContent(last.Content, content))) {
		found.after += perhapsRight
	}
	if err := m.noteFound(ctx, kind, record.Name, found, there, *cmpTime(record.At, there)); err != nil {
		return false, err
	}
	one := &m.found[len(m.found)-1]
	one.Content, one.Version = content, version
	return true, nil
}

// heldContent is contentHash for AlteredObject.Content: without what others may decide, or what chorister also puts right now, see keepClaims.
func (m *maker) heldContent(record *choristerv1alpha1.WrittenObject, there client.Object) (string, error) {
	if set, ok := there.(*appsv1.StatefulSet); ok {
		set = set.DeepCopy()
		set.Spec.PersistentVolumeClaimRetentionPolicy = nil
		there = set
	}
	content, err := m.contentHash(there)
	return likeRecord(record, content), err
}

func isSameContent(noted, now string) bool {
	was, replicas, _ := strings.Cut(noted, ".")
	is, replicasNow, _ := strings.Cut(now, ".")
	return isSameHash(was, is) && (replicas == replicasNow || replicas == "" || replicasNow == "")
}

// versionFieldOf is the field that shows that somebody changed something, if nothing says what.
func versionFieldOf(there client.Object) string {
	if there.GetGeneration() == 0 {
		return versionPath
	}
	return generationPath
}

func isAboutUID(one choristerv1alpha1.AlteredObject, uid types.UID) bool {
	return slices.ContainsFunc(one.Values, func(v choristerv1alpha1.AlteredValue) bool {
		return v.Field == uidPath && strings.Contains(v.Is, string(uid))
	})
}

// isRetention says whether a field is no part of what heldContent goes by.
func isRetention(field changedField) bool { return strings.HasPrefix(field.path, retentionPath) }

// saidAfter is what by says at its end about changes that nobody is noted for, and more.
func saidAfter(by string, more ...string) (after string) {
	for _, text := range []string{changedAgain, rightPerhaps, perhapsAgain} {
		if strings.Contains(by, text) || slices.Contains(more, text) {
			after += text
		}
	}
	return after
}

// callsItself is how a finding names whoever is noted with this name.
func callsItself(manager string) string { return redact.Sprintf("who calls itself %q,", manager) }

// saysAll says whether the last finding has all that was found now, of an object whose content is still the same. Somebody can have written the
// same there at another time, or only a note: the API server keeps one time for both, so that alone is nothing new.
func saysAll(last choristerv1alpha1.AlteredObject, found difference, wrote authorship) bool {
	names := namesOf(found.fields)
	return !slices.ContainsFunc(names, func(name string) bool { return !slices.Contains(last.Fields, name) }) &&
		!slices.ContainsFunc(last.Fields, func(name string) bool {
			return strings.HasPrefix(name, "metadata.") && !slices.Contains([]string{generationPath, versionPath, deletedPath}, name) && !slices.Contains(names, name)
		}) &&
		!slices.ContainsFunc(wrote.named, func(a author) bool {
			return !strings.Contains(last.By, callsItself(a.entry.Manager)) ||
				slices.ContainsFunc(a.fields, isRetention) && wroteSince(last, choristerv1alpha1.AlteredObject{By: a.String()})
		})
}

// namesAnother says whether what is noted on an object that was changed again shows a part of that: somebody wrote since, and had written nothing
// there before, or another field or value. It can be that somebody else took something away at the same time. notAllNamed says so.
func namesAnother(last choristerv1alpha1.AlteredObject, found difference, there client.Object) bool {
	values := valuesOf(found.fields)
	if _, isSecret := there.(*corev1.Secret); isSecret {
		values = secretValues(found.fields, there, nil)
	}
	counts := func(field changedField) bool { return !isRetention(field) }
	isNew := func(field changedField) bool {
		name := shownNames([]changedField{field})[0]
		return counts(field) && (!slices.Contains(last.Fields, name) || slices.ContainsFunc(values, func(v choristerv1alpha1.AlteredValue) bool {
			return v.Field == name && !slices.Contains(last.Values, v)
		}))
	}
	return slices.ContainsFunc(authorsOf(there, found.fields).named, func(a author) bool {
		return wroteSince(last, choristerv1alpha1.AlteredObject{By: a.String()}) &&
			(!strings.Contains(last.By, callsItself(a.entry.Manager)) && slices.ContainsFunc(a.fields, counts) || slices.ContainsFunc(a.fields, isNew))
	})
}

// cmpTime is when chorister last wrote an object, as far as it knows.
func cmpTime(at *metav1.Time, there client.Object) *metav1.Time {
	if at != nil {
		return at
	}
	made := there.GetCreationTimestamp()
	return &made
}

// compareRecord says what is there that chorister didn't leave there.
func (m *maker) compareRecord(there client.Object, record *choristerv1alpha1.WrittenObject) (found difference, err error) {
	if found.deleted = record.UID != string(there.GetUID()); found.deleted {
		if found.fields, err = everyField(there); err != nil {
			return found, err
		}
		if record.Writing && there.GetAnnotations()[writtenAnnotation] == record.Declared && len(authorsOf(there, found.fields).named) == 0 {
			found.fields = nil // chorister made it again and couldn't save that.
		}
		for _, label := range relabeled(record, there) { // Perhaps somebody took it off after somebody else had made this one.
			label.onlyIfNoted = true
			found.fields = append(found.fields, label)
		}
		found.fields = inOrder(append(found.fields, changedField{path: uidPath, was: record.UID, is: string(there.GetUID())}))
		found.content = true
		found.foreign, found.unnamed = true, true
		return found, nil
	}
	ours := record.Kind == kindClaim // Its size grows, and nobody can change the rest.
	if !ours {
		if ours, err = m.isOurs(record, there); err != nil {
			return found, err
		}
		ours = ours && (record.Version == versionOf(there) || !hasOtherKey(record.Content)) // See renew.
		if ours && !record.Writing && (there.GetGeneration() != 0 || strings.Contains(record.Content, contentKey)) {
			// Whoever changed it back made another version of it, and with another key only that says that it is right. Some kinds get another one all the time.
			record.Version = versionOf(there)
			m.setRecord(*record)
		}
	}
	found.fields = relabeled(record, there)
	if !record.Writing && !isWithoutNote(record.Kind) {
		found.fields = append(found.fields, m.lostMetadata(there, there, record)...) // Of the owners it says nothing then.
	}
	if ours {
		found.foreign = len(found.fields) > 0
		return found, nil
	}
	written, err := writtenByOthers(there, record)
	if err != nil {
		return found, err
	}
	found.named = len(written) > 0
	found.fields = inOrder(append(found.fields, written...))
	found.content, found.foreign, found.unnamed = true, true, true
	if record.Writing && !hasNext(record) && there.GetAnnotations()[writtenAnnotation] == record.Declared {
		found.by = oursOrNot
	}
	return found, nil
}

// writtenByOthers returns which fields somebody else is noted for, for an object of which chorister only knows that it isn't as it was. Whoever only
// started new pods, or decides how many run, isn't named for what somebody else took away, which the API server notes for nobody.
func writtenByOthers(there client.Object, record *choristerv1alpha1.WrittenObject) (written []changedField, err error) {
	all, err := everyField(there)
	if err != nil {
		return nil, err
	}
	for _, one := range authorsOf(there, all).named {
		written = append(written, one.fields...)
	}
	if strings.HasSuffix(record.Content, ".") { // An autoscaler decides how many run.
		written = slices.DeleteFunc(written, func(f changedField) bool { return f.path == "spec.replicas" })
	}
	return written, nil
}

// changedSomehow is writtenByOthers, or if there is nobody, that it is another version than chorister left.
func changedSomehow(there client.Object, record *choristerv1alpha1.WrittenObject) ([]changedField, error) {
	written, err := writtenByOthers(there, record)
	if len(written) == 0 {
		written = []changedField{{path: versionFieldOf(there), was: record.Version, is: versionOf(there)}}
	}
	return written, err
}

func isWithoutNote(kind string) bool { return kind == kindClaim }

// everyField returns each field of an object by its own, as if all of them had changed. What they said before isn't known.
func everyField(there client.Object) (fields []changedField, err error) {
	content, err := contentOf(there)
	if err != nil {
		return nil, err
	}
	unstructured.RemoveNestedField(content, "spec", "template", "metadata", "annotations", restartedAnnotation)
	compareValues("", unlike("", content), content, func(field string, _, is any) {
		fields = append(fields, changedField{path: field, is: is, wasUnknown: true})
	})
	if _, isSecret := there.(*corev1.Secret); isSecret {
		for i := range fields { // Only whether it is there.
			fields[i].is = ""
		}
	}
	return inOrder(fields), nil
}

// unlike returns a value of which each part says something else, but for the names by which the entries of a list are told apart.
func unlike(name string, value any) any {
	switch v := value.(type) {
	case map[string]any:
		other := map[string]any{}
		for name, child := range v {
			other[name] = unlike(name, child)
		}
		return other
	case []any:
		other := make([]any, len(v))
		for i := range v {
			other[i] = unlike("", v[i])
		}
		return other
	case string:
		if name == "name" { //nolint:goconst // the field
			return v
		}
		return v + "\x00"
	case bool:
		return !v
	case int64:
		return v + 1
	case float64:
		return v + 1
	}
	return value
}

// ofDeleted ends AlteredObject.Version of an object of StackGres that was being deleted at the last look.
const ofDeleted = " deleted"

// madeVersion is AlteredObject.Version of an object of StackGres.
func madeVersion(there client.Object) string {
	if there.GetDeletionTimestamp().IsZero() {
		return versionOf(there)
	}
	return versionOf(there) + ofDeleted
}

// noteGone keeps that something chorister made isn't there any more, while chorister doesn't make it again.
func (m *maker) noteGone(ctx context.Context, kind schema.GroupVersionKind, record *choristerv1alpha1.WrittenObject, last *choristerv1alpha1.AlteredObject) error {
	if kind.Kind == kindClaim || !m.component.GetDeletionTimestamp().IsZero() { // missing.go tells of those, and Kubernetes deletes what belongs to it.
		m.gone = append(m.gone, kind.Kind+" "+record.Name)
		return nil
	}
	if goes, err := isGoing(ctx, m.Client, m.component.GetNamespace()); err != nil || goes {
		m.gone = append(m.gone, kind.Kind+" "+record.Name)
		return err
	}
	if last != nil && isGoneFinding(*last, record.UID) {
		m.found = append(m.found, *last)
		return nil
	}
	_, there, err := madeKind(m.Scheme(), kind.Kind)
	if err != nil {
		return err
	}
	there.SetNamespace(m.component.GetNamespace())
	there.SetName(record.Name)
	_, why := trapped(kind.Kind, there, record.UID)
	by := why.who(somebodyDeleted())
	return m.note(ctx, kind, record.Name, []changedField{{path: uidPath, was: record.UID}}, there, metav1.Now(), doubt{by: by})
}

func somebodyDeleted() string {
	return "somebody who deleted it, before " + time.Now().UTC().Format(time.RFC3339) + ". Kubernetes doesn't keep who that was"
}

// isGoneFinding says whether a finding says that the object with this UID is gone, and that chorister hasn't made it again.
func isGoneFinding(one choristerv1alpha1.AlteredObject, uid string) bool {
	return !one.PutBack && len(one.Fields) == 1 && one.Fields[0] == uidPath && len(one.Values) == 1 && one.Values[0].Is == notThere &&
		strings.Contains(one.Values[0].Was, uid)
}

// filledInKey is what compareMade adds to the name for what StackGres filled in.
const filledInKey = " (what StackGres filled in)"

// leftKey is the key of status.stackGres under which chorister keeps an object of StackGres that it made as it was after its last look, all of it.
const leftKey = " (as chorister left it)"

// goesKey is the key of status.stackGres that says that chorister is about to delete an object of StackGres that it made.
const goesKey = " (chorister deletes it)"

// unknownKey is the key of status.stackGres that says since when nobody knows whether an object of StackGres that chorister made is as chorister left it,
// as WrittenObject.NotCompared does for others. The generation doesn't show that nobody changed it: StackGres writes the status there, and that counts too.
const unknownKey = " (not compared since)"

// noteUnknown is for a look at an object of StackGres of which chorister can't compare all, because it has another key since it noted what it left. It has
// to come before anything takes what is there as right, with hashes that take the key of now.
func noteUnknown(db *choristerv1alpha1.ChoDatabase, key string) {
	if _, noted := db.Status.StackGres[key+unknownKey]; !noted && isLost(db, key+leftKey) {
		setStackGres(db, key+unknownKey, time.Now().UTC().Format(time.RFC3339))
	}
}

// isLost says whether what is noted here has a hash that takes a key which chorister doesn't have any more.
func isLost(db *choristerv1alpha1.ChoDatabase, key string) bool {
	noted, _, _ := strings.Cut(strings.TrimPrefix(db.Status.StackGres[key], byFields), " ") // Or a UID that has no dot.
	return slices.ContainsFunc(strings.Split(noted, orLeft), isOtherKey) || slices.ContainsFunc(slices.Collect(maps.Values(db.Status.StackGresFields[key])), hasLost)
}

// hasLost is isLost for the hashes of one field.
func hasLost(noted string) bool { return slices.ContainsFunc(strings.Split(noted, orLeft), isOtherKey) }

// perhapsRight is what a finding says at its end when nothing shows any more whether that was put right.
const perhapsRight = ". chorister has another key since then, so it can't tell whether that is right again"

// staysOpen says whether a finding about an object of StackGres that says now what is noted here is still not settled: chorister lost the key of the hash
// of a field that it is about. It has to be asked before the note is replaced.
func staysOpen(db *choristerv1alpha1.ChoDatabase, key, kind, name string) bool {
	last := alteredEntry(db, kind, name)
	if last == nil || last.PutBack {
		return false
	}
	if strings.Contains(last.By, perhapsRight) {
		return true
	}
	hashes := db.Status.StackGresFields[key]
	if !isLost(db, key) || !slices.ContainsFunc(last.Fields, func(field string) bool {
		return hashes == nil && !strings.HasPrefix(field, "metadata.") || hasLost(hashes[field]) || strings.HasPrefix(field, andMore)
	}) {
		return false
	}
	last.By = cutTo(last.By, maxBy-len(perhapsRight)) + perhapsRight
	return true
}

// forgetMade forgets an object that chorister doesn't want any more. Whoever deletes it now, or did, that is no change.
func forgetMade(db *choristerv1alpha1.ChoDatabase, key string) {
	for _, of := range []string{"", leftKey, goesKey, labelsKey, unknownKey, filledInKey, filledInKey + lostKey} {
		delete(db.Status.StackGres, key+of)
		delete(db.Status.StackGresFields, key+of)
	}
}

// setLeft notes that. The hashes of the single fields show which ones somebody changes later. An SGScript gets none: a hash of a text with a password
// in it would be one of that password.
func setLeft(db *choristerv1alpha1.ChoDatabase, key string, there *unstructured.Unstructured) {
	content := map[string]any{"spec": there.Object["spec"]}
	setMade(db, key+leftKey, leftHash(there), content)
	if there.GetKind() == sgScriptGVK.Kind {
		delete(db.Status.StackGresFields, key+leftKey)
	}
}

// labelsKey is the key of status.stackGresFields for the labels that chorister wrote on such an object. Others can put more of them there.
const labelsKey = " (its labels)"

func setLabels(db *choristerv1alpha1.ChoDatabase, key string, labels map[string]string) {
	hashes := map[string]string{}
	for name, value := range labels {
		hashes[name] = shortHash(value)
	}
	if db.Status.StackGresFields == nil {
		db.Status.StackGresFields = map[string]map[string]string{}
	}
	db.Status.StackGresFields[key+labelsKey] = hashes
}

// changedLabels returns which of these labels say something else now, or are gone. An earlier version of chorister didn't keep them.
func changedLabels(db *choristerv1alpha1.ChoDatabase, key string, there *unstructured.Unstructured) (changed []changedField) {
	for name, hash := range db.Status.StackGresFields[key+labelsKey] {
		value, has := there.GetLabels()[name]
		if has && shortHash(value) == hash {
			continue
		}
		field := changedField{path: labelsPath + itemName(name), wasUnknown: true}
		if has {
			field.is = value
		}
		changed = append(changed, field)
	}
	return changed
}

// writeSettings writes a part of an SGCluster as ensureOwnFields does, for what isn't part of what ensureMade declares.
func (r *ChoDatabaseReconciler) writeSettings(ctx context.Context, db *choristerv1alpha1.ChoDatabase, own *unstructured.Unstructured, keep func(there, own *unstructured.Unstructured)) error {
	return r.noteOwnWrite(ctx, db, own, func(first func(before, after *unstructured.Unstructured) error) (*unstructured.Unstructured, error) {
		return r.writeOwnFields(ctx, own, keep, first)
	})
}

// orLeft is between two hashes: what was there, and what chorister was about to write. Until chorister knows what became of that, both are right. It is
// in status.stackGres (see leftHash), and in status.stackGresFields for each field that chorister was about to write, where a field that isn't there has
// no hash. byFields comes before a UID in status.stackGres: the object isn't as chorister left it, but what the hashes of its fields say is right.
const (
	orLeft   = ","
	byFields = "by its fields, "
	// unanswered or refused comes after both, with the time of the last attempt in seconds. refused says that chorister knows that it wrote nothing. Both hashes
	// stay all the same, because a write that is refused for good would else change the status twice at each look, and each of these changes has
	// chorister look again. For the same reason the time can be half of askedFor too early.
	unanswered = ",asked "
	refused    = ",refused "
	// askedFor is how long a write can still be on its way. The API server gives up after a minute. If the object says by then what it said before,
	// chorister doesn't want that write any more, or it would have tried it again, and only what is there is right. See dropPending.
	askedFor = 5 * time.Minute
	// writtenOrNot is for an object that is neither.
	writtenOrNot = "chorister itself, which was about to write it and doesn't know what became of that, or somebody else. Nobody knows"
)

// noteOwnWrite has chorister write something into an object of StackGres outside of ensureMade. A look that comes later compares the object with
// what chorister left there, so chorister's own change has to be in the record too, or it would be one of somebody else. What somebody else changed
// before stays a change of somebody else. write calls first before it writes, with what is there and what it will be.
func (r *ChoDatabaseReconciler) noteOwnWrite(ctx context.Context, db *choristerv1alpha1.ChoDatabase, object *unstructured.Unstructured,
	write func(first func(before, after *unstructured.Unstructured) error) (*unstructured.Unstructured, error)) error {
	key := object.GetKind() + "/" + object.GetName()
	left, known := db.Status.StackGres[key+leftKey]
	var before *unstructured.Unstructured
	var hashes map[string]string
	pending, at, wasLeft, isUnknown := "", "", false, false
	there, err := write(func(was, after *unstructured.Unstructured) error {
		if was == nil || !known {
			return nil
		}
		noteUnknown(db, key)
		settlePending(db, key, was)
		before, wasLeft = was.DeepCopy(), isLeft(db, key, was)
		if !wasLeft {
			r.lookAtMade(ctx, db, object.GroupVersionKind(), was)
		}
		last := partsOf(left)
		isUnknown = !last.isRefused && stillPending(db, key, was) && time.Since(last.at) <= askedFor // Another write can still be on its way.
		// If chorister can't save what became of this, the next look can still tell.
		hashes = maps.Clone(db.Status.StackGresFields[key+leftKey])
		switch {
		case wasLeft:
			pending = leftHash(was) + orLeft + leftHash(after)
		case hashes != nil:
			pending = byFields + string(was.GetUID())
		default:
			pending = last.hashes // Nobody can tell its fields apart, and it isn't as chorister left it.
		}
		at = strconv.FormatInt(time.Now().Unix(), 10)
		if last.hashes == pending && time.Since(last.at) < askedFor/2 {
			at = strconv.FormatInt(last.at.Unix(), 10)
		}
		mark := unanswered
		if last.hashes == pending && last.isRefused {
			mark = refused
		}
		setStackGres(db, key+leftKey, pending+mark+at)
		for field, hash := range writtenHashes(was, after) {
			if hashes != nil && !isOneOf(hashes[field], hash) {
				db.Status.StackGresFields[key+leftKey][field] = hashes[field] + orLeft + hash
			}
		}
		return r.Status().Update(ctx, db)
	})
	switch {
	case before == nil:
	case err == nil && wasLeft:
		setLeft(db, key, there)
	case err == nil && hashes != nil:
		setStackGres(db, key+leftKey, pending)
		for field, hash := range writtenHashes(before, there) {
			setField(db.Status.StackGresFields[key+leftKey], field, hash)
		}
	case err != nil && (wasLeft || hashes != nil):
		if setStackGres(db, key+leftKey, pending+unanswered+at); isRefused(err) && !isUnknown {
			setStackGres(db, key+leftKey, pending+refused+at)
		}
	}
	if last := alteredEntry(db, object.GetKind(), object.GetName()); err == nil && before != nil && last != nil && last.Version == madeVersion(before) {
		last.Version = madeVersion(there)
	}
	return err
}

// writtenHashes returns the hashes of the fields that differ between two versions of an object, as they are in the later one.
func writtenHashes(before, after *unstructured.Unstructured) map[string]string {
	hashes := map[string]string{}
	was, is := endsOf("", map[string]any{"spec": before.Object["spec"]}), endsOf("", map[string]any{"spec": after.Object["spec"]})
	for field, value := range is {
		if shortHash(was[field]) != shortHash(value) {
			hashes[field] = fieldHash(after.GetKind(), field, value)
		}
	}
	for field := range was {
		if _, stays := is[field]; !stays {
			hashes[field] = ""
		}
	}
	return hashes
}

// newest returns what chorister was about to write, see orLeft, or what is noted if there is nothing pending.
func newest(noted string) (last string, isPending bool) {
	at := strings.LastIndex(noted, orLeft)
	return noted[at+1:], at >= 0
}

// ownAttempt is what status.stackGres says of an object as chorister left it, see orLeft.
type ownAttempt struct {
	hashes    string
	isRefused bool
	at        time.Time // of the last attempt to write it, or nothing if an earlier version of chorister made it
}

func partsOf(left string) (parts ownAttempt) {
	parts.hashes = left
	for _, mark := range []string{unanswered, refused, strings.TrimSpace(refused)} { // An earlier version of chorister kept no time.
		if hashes, at, is := strings.Cut(left, mark); is {
			parts.hashes, parts.isRefused = hashes, mark != unanswered
			if seconds, err := strconv.ParseInt(at, 10, 64); err == nil {
				parts.at = time.Unix(seconds, 0)
			}
			break
		}
	}
	return parts
}

// dropPending notes that only what is there now is right, of an object that chorister was about to write and doesn't want to write any more. What says
// what chorister was about to write is its own, and what somebody else changed before stays that.
func dropPending(db *choristerv1alpha1.ChoDatabase, key string, there *unstructured.Unstructured) {
	settlePending(db, key, there)
	if isLeft(db, key, there) {
		setLeft(db, key, there)
		return
	}
	left, hashes := partsOf(db.Status.StackGres[key+leftKey]).hashes, db.Status.StackGresFields[key+leftKey]
	if hashes == nil {
		return // Nobody can tell its fields apart.
	}
	ends, wrote := endsOf("", map[string]any{"spec": there.Object["spec"]}), true
	for field, noted := range hashes {
		halves := strings.Split(noted, orLeft)
		if len(halves) == 1 {
			continue
		}
		value, has := ends[field]
		at := slices.IndexFunc(halves, func(hash string) bool { return has && isHashOf(hash, value) || !has && hash == "" })
		wrote = wrote && at > 0
		setField(hashes, field, halves[max(at, 0)])
	}
	if halves := strings.Split(left, orLeft); !strings.HasPrefix(left, byFields) {
		if left = halves[0]; wrote {
			left = halves[len(halves)-1]
		}
	}
	setStackGres(db, key+leftKey, left)
}

// stillPending says whether chorister was about to write an object, and it doesn't say yet what it would then.
func stillPending(db *choristerv1alpha1.ChoDatabase, key string, there *unstructured.Unstructured) bool {
	left, hashes := partsOf(db.Status.StackGres[key+leftKey]).hashes, db.Status.StackGresFields[key+leftKey]
	for _, noted := range hashes {
		if _, isPending := newest(noted); isPending {
			return true
		}
	}
	last, isPending := newest(left)
	return isPending && !strings.HasPrefix(left, byFields) && !isHashOf(last, map[string]any{"spec": there.Object["spec"]}, string(there.GetUID()))
}

// setField notes the hash of a field, which is empty if the field isn't there.
func setField(hashes map[string]string, field, hash string) {
	if hashes[field] = hash; hash == "" {
		delete(hashes, field)
	}
}

// isOneOf says whether hash is one of those that were noted, see orLeft.
func isOneOf(noted, hash string) bool { return slices.Contains(strings.Split(noted, orLeft), hash) }

// settlePending notes of each field that says what chorister was about to write that only this is right now. One that says what it did before stays as it
// is: a write without an answer can still be on its way. If a field shows that chorister did write, the next version of the object after the last finding is its own.
func settlePending(db *choristerv1alpha1.ChoDatabase, key string, there *unstructured.Unstructured) {
	hashes, ends, wrote := db.Status.StackGresFields[key+leftKey], endsOf("", map[string]any{"spec": there.Object["spec"]}), false
	for field, noted := range hashes {
		value, has := ends[field]
		if last, isPending := newest(noted); !isPending || has && !isHashOf(last, value) || !has && last != "" {
			continue
		}
		if wrote = true; has {
			hashes[field] = fieldHash(there.GetKind(), field, value)
		} else {
			delete(hashes, field)
		}
	}
	last := alteredEntry(db, there.GetKind(), there.GetName())
	if !wrote || last == nil {
		return
	}
	seen, wasGoing := strings.CutSuffix(last.Version, ofDeleted)
	if was, err := strconv.ParseInt(seen, 10, 64); err == nil && versionOf(there) == strconv.FormatInt(was+1, 10) && wasGoing == !there.GetDeletionTimestamp().IsZero() {
		last.Version = madeVersion(there)
	}
}

// isRefused says whether the API server, or a webhook of StackGres, answered that it wrote nothing. After any other error it can have done it.
func isRefused(err error) bool {
	var answer errors.APIStatus
	if isLocked(err) || !goerrors.As(err, &answer) {
		return isLocked(err)
	}
	code := answer.Status().Code
	return code >= http.StatusBadRequest && code < http.StatusInternalServerError && code != http.StatusRequestTimeout
}

// isLeft says whether an object is as chorister left it, or as it was about to write it.
func isLeft(db *choristerv1alpha1.ChoDatabase, key string, there *unstructured.Unstructured) bool {
	left := partsOf(db.Status.StackGres[key+leftKey]).hashes
	if uid, is := strings.CutPrefix(left, byFields); is {
		hashes := db.Status.StackGresFields[key+leftKey]
		return uid == string(there.GetUID()) && hashes != nil && len(changedSince(hashes, map[string]any{"spec": there.Object["spec"]})) == 0
	}
	return isHashOfAll(left, db.Status.StackGresFields[key+leftKey], map[string]any{"spec": there.Object["spec"]}, string(there.GetUID()))
}

func leftHash(there *unstructured.Unstructured) string {
	return wholeHash(there.GetKind(), map[string]any{"spec": there.Object["spec"]}, string(there.GetUID()))
}

// lookHeld is lookHeld for what StackGres runs a database from. It returns whether chorister could compare all that it made.
func (r *ChoDatabaseReconciler) lookHeld(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (compared bool, gone []string, err error) {
	compared = true
	some := false
	for _, kind := range madeForDatabases {
		for key, value := range db.Status.StackGres {
			name, is := strings.CutPrefix(key, kind.Kind+"/")
			if !is || strings.Contains(name, " ") || strings.Contains(value, " ") {
				continue
			}
			_, known := db.Status.StackGres[key+leftKey]
			compared, some = compared && known, some || known // An earlier version of chorister didn't keep that.
			there := &unstructured.Unstructured{}
			there.SetGroupVersionKind(kind)
			if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: name}, there); isNoMatchError(err) {
				compared = false // StackGres itself is away.
				continue
			} else if errors.IsNotFound(err) {
				settleAltered(ctx, r.Client, db, kind.Kind, name+pausedKey)
				_, isMine := db.Status.StackGres[key+goesKey]
				if isMine {
					forgetMade(db, key)
				}
				if last := alteredEntry(db, kind.Kind, name); isMine || last != nil && last.PutBack { // Nobody comes back to one that was right again.
					settleAltered(ctx, r.Client, db, kind.Kind, name)
				}
				told := false
				if _, known = db.Status.StackGres[key+leftKey]; known {
					if told, err = r.noteMadeGone(ctx, db, kind.Kind, name); err != nil {
						return false, nil, err
					}
				}
				if _, made := db.Status.StackGres[key]; made && !told {
					gone = append(gone, kind.Kind+" "+name)
				}
				continue
			} else if err != nil {
				return false, nil, err
			}
			if notePause(ctx, r.Client, db, there); known {
				r.lookAtMade(ctx, db, kind, there)
			}
		}
	}
	slices.Sort(gone)
	return compared && some, gone, r.compareDefaults(ctx, db)
}

// lookAtMade compares an object of StackGres with how chorister left it.
func (r *ChoDatabaseReconciler) lookAtMade(ctx context.Context, db *choristerv1alpha1.ChoDatabase, kind schema.GroupVersionKind, there *unstructured.Unstructured) {
	key := kind.Kind + "/" + there.GetName()
	noteUnknown(db, key)
	open := staysOpen(db, key+leftKey, kind.Kind, there.GetName())
	if last := partsOf(db.Status.StackGres[key+leftKey]); stillPending(db, key, there) && time.Since(last.at) > askedFor {
		dropPending(db, key, there)
	}
	left := partsOf(db.Status.StackGres[key+leftKey])
	isPending := strings.Contains(left.hashes, orLeft) && !strings.HasPrefix(left.hashes, byFields)
	settlePending(db, key, there)
	labels := changedLabels(db, key, there)
	var changed []changedField
	if isLeft(db, key, there) {
		if !stillPending(db, key, there) { // It also replaces hashes of an earlier version of chorister, or with another key.
			setLeft(db, key, there)
		}
		isPending = false
		if len(labels) == 0 {
			if !open {
				settleAltered(ctx, r.Client, db, kind.Kind, there.GetName())
			}
			return
		}
	} else if changed = changedSince(db.Status.StackGresFields[key+leftKey], map[string]any{"spec": there.Object["spec"]}); len(changed) == 0 {
		changed = []changedField{{path: "spec", is: there.Object["spec"], wasUnknown: true}}
	}
	isPending = !left.isRefused && (isPending || slices.ContainsFunc(changed, func(field changedField) bool {
		return strings.Contains(db.Status.StackGresFields[key+leftKey][field.path], orLeft)
	}))
	changed = inOrder(append(changed, labels...))
	one := choristerv1alpha1.AlteredObject{Kind: kind.Kind, Name: there.GetName(), Fields: namesOf(changed), Values: valuesOf(changed), By: whoWrote(there, changed), Written: metav1.Now()}
	last := alteredEntry(db, kind.Kind, there.GetName())
	if one.By == nameless {
		if one.By = writtenOrNot; !isPending && (last == nil || last.PutBack || !hasAll(one, *last)) { // Or it said that before, and chorister wrote since.
			one.By = nameless
		}
	}
	_, had, _ := strings.Cut(db.Status.StackGres[sgClusterGVK.Kind+"/"+sgClusterName(db)+filledInKey], " ")
	if version := there.GetAnnotations()[versionAnnotation]; version != "" && had != "" && version != had {
		one.By += ". It may have been StackGres, which has version " + version + " since and had " + had
	}
	if _, unknown := db.Status.StackGres[key+unknownKey]; unknown || open { // As noteHeldFinding does.
		one.By = cutTo(one.By, maxBy-len(perhapsRight)) + perhapsRight
	}
	one.By, one.Version = cutTo(one.By, maxBy), madeVersion(there)
	if last == nil || !isSameMade(last, &one, there) {
		noteAltered(ctx, r.Client, db, one)
	}
}

// isSameMade says whether one, what was found now, is what last says already. If the object is another version since and nothing else shows it, one
// says that, see noteHeldFinding. Here the generation is enough: nobody starts new pods or decides how many run by changing these.
//
// The version of what is being deleted ends with ofDeleted, so that the next look knows that it has counted the deletion.
func isSameMade(last, one *choristerv1alpha1.AlteredObject, there client.Object) bool {
	if last.PutBack {
		return false
	}
	seen := *last
	isVersion := func(field string) bool { return field == versionFieldOf(there) }
	seen.Fields = slices.DeleteFunc(slices.Clone(last.Fields), isVersion)
	seen.Values = slices.DeleteFunc(slices.Clone(last.Values), func(v choristerv1alpha1.AlteredValue) bool { return isVersion(v.Field) })
	seen.By = one.By
	if !strings.Contains(last.By, one.By) || !hasAll(*one, *last) || !hasAll(seen, *one) {
		return false
	}
	was, wasGoing := strings.CutSuffix(last.Version, ofDeleted)
	is, goes := strings.CutSuffix(one.Version, ofDeleted)
	if before, err := strconv.ParseInt(was, 10, 64); err == nil && goes && !wasGoing && there.GetGeneration() == before+1 {
		was = is // Its deletion makes one more version, and that changes nothing in it. Another one after that is a change.
	}
	if last.Version == "" || was == is { // An earlier version of chorister didn't keep it.
		last.Version = one.Version
		return true
	}
	changed := []changedField{{path: versionFieldOf(there), was: was, is: is}}
	one.Fields, one.Values = append(namesOf(changed), one.Fields...), append(valuesOf(changed), one.Values...)
	one.By = cutTo(redact.Sprintf("%s; %s (%s)%s", one.By, somebodyUnknown, changed[0].path, changedAgain), maxBy)
	return false
}

// holds ends a look after which chorister changes nothing of what StackGres runs the database from.
func (r *ChoDatabaseReconciler) holds(ctx context.Context, db *choristerv1alpha1.ChoDatabase, next time.Duration) (ctrl.Result, error) {
	again, err := lookHeld(ctx, r.Client, db)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := r.Status().Update(ctx, db); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: min(again, next)}, r.sayTakenOver(ctx, db)
}

// sayTakenOver is recordTakenOver after a look at a database that chorister leaves as it is. Its status is saved, so that nothing gets lost if the log is down.
func (r *ChoDatabaseReconciler) sayTakenOver(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	if !hasTakenOver(db) {
		return nil
	}
	production, err := r.planOf(ctx, db)
	if err != nil {
		return err
	}
	if err := r.recordTakenOver(ctx, production.app, db); err != nil {
		return err
	}
	return r.Status().Update(ctx, db)
}

// compareAllTheSame is for a look at an archived database, or one that is being deleted, that ends with an error, which it returns. The error can last, for
// example as long as a webhook of StackGres is away, and until then nobody would compare what StackGres runs the database from.
func (r *ChoDatabaseReconciler) compareAllTheSame(ctx context.Context, db *choristerv1alpha1.ChoDatabase, err error) error {
	if !lifecycleOf(db).archived() && db.DeletionTimestamp.IsZero() || !controllerutil.ContainsFinalizer(db, dbFinalizerName) {
		return err
	}
	if _, also := r.holds(ctx, db, 0); also != nil && !errors.IsConflict(also) && !errors.IsNotFound(also) {
		return goerrors.Join(err, also)
	}
	return err
}

func alteredEntry(db *choristerv1alpha1.ChoDatabase, kind, name string) *choristerv1alpha1.AlteredObject {
	at := slices.IndexFunc(db.Status.Altered, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == kind && o.Name == name })
	if at < 0 {
		return nil
	}
	return &db.Status.Altered[at]
}

// noteMadeGone keeps that something of StackGres isn't there any more, and says whether that is a finding.
func (r *ChoDatabaseReconciler) noteMadeGone(ctx context.Context, db *choristerv1alpha1.ChoDatabase, kind, name string) (told bool, err error) {
	if kind == sgClusterGVK.Kind || !db.DeletionTimestamp.IsZero() { // It has an event of its own, and chorister deletes the others with the database.
		return false, nil
	}
	if goes, err := isGoing(ctx, r.Client, db.Namespace); err != nil || goes {
		return false, err
	}
	one := choristerv1alpha1.AlteredObject{Kind: kind, Name: name, Fields: []string{allDeleted}, By: nameless, Written: metav1.Now()}
	if last := alteredEntry(db, kind, name); last == nil || last.PutBack || !slices.Equal(last.Fields, one.Fields) {
		noteAltered(ctx, r.Client, db, one)
	}
	return true, nil
}
