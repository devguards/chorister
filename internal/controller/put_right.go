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
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
)

// What chorister makes beside network rules (drift.go) and components (written_record.go) goes through
// putRight: namespaces with their Pod Security level, quotas and the like. status.audited.objects says for
// each one what was declared when chorister wrote it, and what the API server noted about who wrote it.
//
//   - Another note is a write by somebody else, also after a restart. The content alone could not say that:
//     it differs too when something else is declared, and it doesn't after a change that was changed back. Nor
//     could the version, which also changes when the API server stores everything anew.
//   - Only what chorister declares counts. Whoever adds a label of their own to a namespace did nothing.
//   - A note is about all that a program wrote, and its time about the last. So it isn't taken for a change while
//     chorister still has every value it declares. After one that was changed back it takes them over again.
//   - What was found is saved, together with the note that chorister is about to write, before it writes. So
//     a crash in between neither hides a change nor blames anybody for what chorister did.
//   - Who wrote says a name that anybody can choose, also that of chorister's program. So the time of chorister's own last note is on
//     record too: with another one, somebody else wrote under that name, unless chorister had saved that it is about to write.
//   - Of a Secret there are the names of its entries, and never a value or a hash of one.

const (
	actionPutRight = "MadeByChoristerChanged"

	// The third part of an entry. isWriting says that the state is the one before chorister writes,
	// and isAltered that something changes on its way in what chorister writes.
	isWriting = "writing"
	isAltered = "altered"
	// isRemoving says that chorister deletes it, perhaps to make it anew.
	isRemoving = "removing"

	wasDeleted = "was deleted"

	kindNamespace = "Namespace"

	labelPrefix    = "chorister.dev/"
	podSecurityKey = "pod-security.kubernetes.io/"
)

// objectRecord is an entry of status.audited.objects.
type objectRecord struct{ declared, state, mark string }

func (r objectRecord) String() string {
	return strings.TrimSuffix(r.declared+"/"+r.state+"/"+r.mark, "/")
}

// isFromBefore says whether this is from a version of chorister that didn't record yet when it wrote last.
func (r objectRecord) isFromBefore() bool { return !strings.Contains(r.state, "@") }

// isState says whether the API server notes the same about the object as when this was recorded.
func (r objectRecord) isState(now string) bool {
	if r.isFromBefore() {
		now, _, _ = strings.Cut(now, "@")
	}
	return r.state == now
}

// isOurTime says whether nothing was written under chorister's name since then, as far as the record says when that was.
func (r objectRecord) isOurTime(now string) bool {
	_, was, _ := strings.Cut(r.state, "@")
	_, is, _ := strings.Cut(now, "@")
	return r.isFromBefore() || was == is
}

// at is when chorister wrote it last, nil if the record doesn't say.
func (r objectRecord) at() *metav1.Time {
	_, at, _ := strings.Cut(r.state, "@")
	if last, err := time.Parse(oursAtFormat, at); err == nil {
		return &metav1.Time{Time: last}
	}
	return nil
}

func recordedObject(obj client.Object, key string) (r objectRecord, known bool) {
	entry, known := (*auditSubjectOf(obj).audited).Objects[key]
	r.declared, r.state, _ = strings.Cut(entry, "/")
	r.state, r.mark, _ = strings.Cut(r.state, "/")
	return r, known
}

func recordObject(obj client.Object, key string, r objectRecord) {
	audited := *auditSubjectOf(obj).audited
	if audited.Objects == nil {
		audited.Objects = map[string]string{}
	}
	audited.Objects[key] = r.String()
	sealRecord(obj)
}

// forgetObjects drops the entries about objects that chorister doesn't look after any more.
func forgetObjects(obj client.Object, drop func(kind, namespace, name string) bool) {
	audited := *auditSubjectOf(obj).audited
	if audited == nil {
		return
	}
	before := len(audited.Objects)
	maps.DeleteFunc(audited.Objects, func(key, _ string) bool {
		parts := strings.SplitN(key, "/", 3)
		return len(parts) == 3 && drop(parts[0], parts[1], parts[2])
	})
	if len(audited.Objects) != before {
		sealRecord(obj)
	}
}

func objectKey(kind string, o client.Object) string {
	return kind + "/" + o.GetNamespace() + "/" + o.GetName()
}

// madeContent is contentOf, also with what a Role allows.
func madeContent(o client.Object) (map[string]any, error) {
	content, err := contentOf(o)
	if role, ok := o.(*rbacv1.Role); ok && err == nil {
		var object map[string]any
		object, err = runtime.DefaultUnstructuredConverter.ToUnstructured(role)
		content["rules"] = object["rules"]
	}
	return content, err
}

// declaredObject tells one declaration of an object from another. Of a Secret it knows only the names of the entries.
func declaredObject(declared client.Object) (string, error) {
	content, err := madeContent(declared)
	if secret, ok := declared.(*corev1.Secret); ok {
		content = map[string]any{"names": slices.Sorted(maps.Keys(secret.Data))}
	}
	return shortHash(declared.GetLabels(), declared.GetOwnerReferences(), content), err
}

// isDeciding says whether a label counts that is on an object that chorister declares.
func isDeciding(declared client.Object, label string) bool {
	if _, ok := declared.GetLabels()[label]; ok {
		return true
	}
	// The admission rules, for instance, take a namespace with chorister.dev/sandbox for a sandbox.
	if _, isNamespace := declared.(*corev1.Namespace); !isNamespace || label == LabelRevision { // Administrators set that one.
		return false
	}
	// That of the monitoring stack has no owner, and chorister sets no level there.
	isOwned := declared.GetAnnotations()[ownership.Annotation] != ""
	return strings.HasPrefix(label, labelPrefix) || isOwned && strings.HasPrefix(label, podSecurityKey)
}

// differences names what isn't as declared in what is there.
func differences(declared, there client.Object) ([]changedField, error) {
	fields, err := alteredValues(declared, there)
	if err != nil {
		return nil, err
	}
	if _, isNamespace := declared.(*corev1.Namespace); isNamespace { // Its spec is from Kubernetes.
		fields = slices.DeleteFunc(fields, func(f changedField) bool { return !strings.HasPrefix(f.path, "metadata.") })
	}
	for i := range fields {
		if label, ok := labelIn(fields[i].path); ok {
			fields[i] = changedLabel(label, declared.GetLabels()[label], valueOf(there.GetLabels(), label))
		}
	}
	for label, value := range there.GetLabels() {
		if _, ok := declared.GetLabels()[label]; !ok && isDeciding(declared, label) {
			fields = append(fields, changedLabel(label, nil, value))
		}
	}
	if owner := declared.GetAnnotations()[ownership.Annotation]; owner != "" && owner != there.GetAnnotations()[ownership.Annotation] {
		field := changedEntry("annotations", ownership.Annotation, owner, there.GetAnnotations())
		field.shown = field.path
		fields = append(fields, field)
	}
	if hasOtherOwners(declared, there) {
		fields = append(fields, changedOwner(declared, there))
	}
	if role, ok := declared.(*rbacv1.Role); ok {
		want, err := madeContent(role)
		if err != nil {
			return nil, err
		}
		got, err := madeContent(there)
		if err != nil {
			return nil, err
		}
		if !equality.Semantic.DeepEqual(want["rules"], got["rules"]) {
			fields = append(fields, changedField{path: "rules", was: want["rules"], is: got["rules"]})
		}
	}
	return inOrder(fields), nil
}

// changedLabel shows what a label says that Kubernetes or chorister goes by. What people call their own labels
// and write there stays out of the log.
func changedLabel(label string, was, is any) changedField {
	path := "metadata.labels[" + label + "]"
	if strings.HasPrefix(label, labelPrefix) || strings.HasPrefix(label, podSecurityKey) {
		return changedField{path: "label[" + label + "]", shown: path, was: was, is: is}
	}
	return changedField{path: path, was: was, is: is}
}

func labelIn(path string) (string, bool) {
	label, ok := strings.CutPrefix(path, "metadata.labels[")
	return strings.TrimSuffix(label, "]"), ok
}

func valueOf(labels map[string]string, label string) any {
	if value, ok := labels[label]; ok {
		return value
	}
	return nil
}

// noted returns the notes of the API server about who wrote what chorister declares, as the state of an
// object, and the last one of them.
func noted(declared, there client.Object) (state string, last metav1.ManagedFieldsEntry) {
	var notes []any
	for _, entry := range there.GetManagedFields() {
		var fields map[string]any
		if entry.Subresource == "status" || entry.FieldsV1 == nil || json.Unmarshal(entry.FieldsV1.Raw, &fields) != nil {
			continue
		}
		about := map[string]any{}
		if _, isNamespace := declared.(*corev1.Namespace); !isNamespace {
			maps.Copy(about, fields)
			delete(about, "f:metadata")
			delete(about, "f:status")
		}
		metadata, _ := fields["f:metadata"].(map[string]any)
		labels, _ := metadata["f:labels"].(map[string]any)
		for name := range labels {
			if label := strings.TrimPrefix(name, "f:"); isDeciding(declared, label) {
				about["label "+label] = true
			}
		}
		if owners := metadata["f:ownerReferences"]; owners != nil {
			about["owners"] = owners
		}
		if len(about) == 0 {
			continue
		}
		notes = append(notes, []any{entry.Manager, entry.Operation, entry.Time, about})
		if entry.Time != nil && (last.Time == nil || last.Time.Before(entry.Time) || last.Time.Equal(entry.Time) && last.Manager == ourName()) {
			last = entry
		}
	}
	return shortHash(there.GetUID(), notes) + "@" + oursAt(notes), last
}

// oursAt is when something was written last under the name of chorister's program, by the notes that noted has chosen.
func oursAt(notes []any) string {
	var last *metav1.Time
	for _, note := range notes {
		one := note.([]any)
		if at, _ := one[2].(*metav1.Time); one[0] == ourName() && at != nil && (last == nil || last.Before(at)) {
			last = at
		}
	}
	if last == nil {
		return ""
	}
	return last.UTC().Format(oursAtFormat)
}

const oursAtFormat = "20060102T150405Z"

// isAccess is for what put_right_access.go looks after. It saves not each time that it is about to write.
func isAccess(o client.Object) bool {
	switch o.(type) {
	case *rbacv1.Role, *rbacv1.RoleBinding:
		return true
	}
	return false
}

// isOurs says whether the API server notes for all that is declared that chorister wrote it, perhaps with others.
func isOurs(declared, there client.Object) bool {
	want, err := declaredParts(declared)
	if err != nil {
		return false
	}
	var ours []map[string]any
	for _, entry := range there.GetManagedFields() {
		var fields map[string]any
		if entry.Manager == ourName() && entry.Subresource == "" && entry.FieldsV1 != nil && json.Unmarshal(entry.FieldsV1.Raw, &fields) == nil {
			ours = append(ours, fields)
		}
	}
	return covers(ours, want)
}

// covers says whether one of these notes, which look like {"f:spec": {"f:hard": {}}}, has each part of what is wanted.
func covers(notes []map[string]any, want map[string]any) bool {
	for key, value := range want {
		var below []map[string]any
		whole := false
		for _, fields := range notes {
			if note, ok := fields["f:"+key].(map[string]any); ok {
				below, whole = append(below, note), whole || len(note) == 0
			}
		}
		parts, _ := value.(map[string]any)
		if len(below) == 0 || !whole && !covers(below, parts) {
			return false
		}
	}
	return true
}

// declaredParts is what chorister looks after in an object, as the object has it. Of a namespace that is only the metadata.
func declaredParts(declared client.Object) (map[string]any, error) {
	parts := map[string]any{}
	if _, isNamespace := declared.(*corev1.Namespace); !isNamespace {
		var err error
		if parts, err = madeContent(declared); err != nil {
			return nil, err
		}
	}
	labels := map[string]any{}
	for name, value := range declared.GetLabels() {
		labels[name] = value
	}
	parts["metadata"] = map[string]any{"labels": labels}
	return parts, nil
}

// reclaim makes chorister the one who wrote what is declared, without a change: somebody else changed it and
// changed it back. Without this their next write about something of their own would look like one more change.
func reclaim(ctx context.Context, c client.Client, declared client.Object, kind schema.GroupVersionKind) (client.Object, error) {
	parts, err := declaredParts(declared)
	if err != nil {
		return nil, err
	}
	object := &unstructured.Unstructured{Object: parts}
	object.SetGroupVersionKind(kind)
	object.SetNamespace(declared.GetNamespace())
	object.SetName(declared.GetName())
	return object, c.Apply(ctx, client.ApplyConfigurationFromUnstructured(object), client.FieldOwner(ourName()), client.ForceOwnership)
}

// underOurName is who wrote something when the note has the name of chorister's program, and chorister doesn't have it on record: somebody
// else, or chorister itself if a restored backup lacks the record.
const underOurName = "who wrote under the name of chorister's program, of which chorister has no record, so nobody knows who,"

// perhapsOurs is who it was if chorister had saved that it is about to write, and not what became of that.
const perhapsOurs = "chorister itself, which couldn't save what it wrote, or somebody who wrote under its name, so nobody knows who,"

// ourName is what chorister calls itself when it writes, as client-go does it.
func ourName() string { return filepath.Base(os.Args[0]) }

// lookedAt is what a look at an object found.
type lookedAt struct {
	fields []changedField
	state  string
	last   metav1.ManagedFieldsEntry
	// did is what somebody else did, or empty.
	did string
	// why is for whose owner Kubernetes deleted it, if it did.
	why cause
	// write says that chorister has to write it.
	write bool
	// meanwhile says that something else is declared than chorister wrote last.
	meanwhile bool
	// perhapsOurs says that chorister can have written it itself.
	perhapsOurs bool
	// since is when chorister last wrote all of it, nil if that says nothing about who changed it. See doubtful.
	since *metav1.Time
}

func lookAtObject(declared, there client.Object, r objectRecord, known bool, hash string) (look lookedAt, err error) {
	if there == nil {
		look.write = true
		if known && r.state != "" && r.mark != isRemoving {
			look.did = wasDeleted
		}
		return look, nil
	}
	if look.fields, err = differences(declared, there); err != nil {
		return look, err
	}
	look.state, look.last = noted(declared, there)
	look.write, look.meanwhile = len(look.fields) > 0, known && r.declared != hash
	ours := look.last.Manager == ourName()
	switch {
	case !known:
		if look.write && (!ours || !isAccess(declared)) {
			look.did = "was not as declared, and chorister has no record of what it wrote there"
		}
	case r.isState(look.state) && (r.mark != "" || look.meanwhile || !look.write): // chorister didn't get to it, or something else is declared.
	case !look.write && isOurs(declared, there) && (isAccess(declared) || r.isOurTime(look.state)): // Whoever changes a value takes it over. This is about something else.
	case ours && (r.mark != "" || isAccess(declared)) && (!look.write || look.meanwhile && (r.mark == isWriting || r.mark == isRemoving)): // chorister wrote it and could not save that.
	default:
		look.did, look.perhapsOurs = "was changed", ours && r.mark != "" // Something can have changed it on its way in before chorister stopped.
	}
	if known && r.mark == "" && !look.meanwhile {
		look.since = r.at()
	}
	if isTakenAway(look.fields, there) {
		look.last = metav1.ManagedFieldsEntry{}
	}
	return look, nil
}

// isTakenAway says whether somebody only took something out of what chorister wrote. The API server doesn't note
// who did that, and the last note is about something else, perhaps by chorister.
func isTakenAway(fields []changedField, there client.Object) bool {
	return len(fields) > 0 && !slices.ContainsFunc(fields, func(f changedField) bool { return f.is != nil || f.path == "metadata.ownerReferences" }) &&
		slices.ContainsFunc(there.GetManagedFields(), func(e metav1.ManagedFieldsEntry) bool { return e.Manager == ourName() })
}

// lookFor reads what is there of what is declared, and compares it. It returns nil if there is nothing.
func lookFor(ctx context.Context, target client.Client, declared client.Object, kind schema.GroupVersionKind, r objectRecord, known bool, hash string) (client.Object, lookedAt, error) {
	there := reflect.New(reflect.TypeOf(declared).Elem()).Interface().(client.Object)
	if err := target.Get(ctx, client.ObjectKeyFromObject(declared), there); errors.IsNotFound(err) {
		there = nil
	} else if err != nil {
		return nil, lookedAt{}, err
	}
	look, err := lookAtObject(declared, there, r, known, hash)
	if err != nil || look.did == "" && !look.write {
		return there, look, err
	}
	// The cache may not have yet what chorister wrote last.
	if there, err = (&maker{Client: target}).live(ctx, kind, declared); err != nil {
		return nil, look, err
	}
	if _, ok := declared.(*corev1.Namespace); ok && there != nil && !isStillOurs(declared, there) {
		return nil, look, errors.NewConflict(corev1.Resource("namespaces"), declared.GetName(), goerrors.New("the cache has another one"))
	}
	look, err = lookAtObject(declared, there, r, known, hash)
	return there, look, err
}

// isStillOurs says whether there, a namespace as it is now, is one that chorister may write to. The claim to it was checked with the cache. Somebody can
// have deleted that one since and made another with its name, so one without an owner has to be the very same, which declared has the UID of.
func isStillOurs(declared, there client.Object) bool {
	owner := there.GetAnnotations()[ownership.Annotation]
	return owner == declared.GetAnnotations()[ownership.Annotation] || owner == "" && declared.GetUID() != "" && there.GetUID() == declared.GetUID()
}

// putRight writes what chorister declares for obj into the target cluster, and puts on record what somebody
// else did to it. home is the cluster of obj.
func putRight(ctx context.Context, home, target client.Client, obj, declared client.Object) error {
	target = placedFor(target, obj)
	kind, err := apiutil.GVKForObject(declared, target.Scheme())
	if err != nil {
		return err
	}
	hash, err := declaredObject(declared)
	if err != nil {
		return err
	}
	key, isOnRecord := objectKey(kind.Kind, declared), *auditSubjectOf(obj).audited != nil
	var r objectRecord
	var known bool
	if isOnRecord {
		r, known = recordedObject(obj, key)
	}
	if known && kind.Kind == kindNamespace && r.isFromBefore() {
		expectLimits(obj, declared.GetName())
	}
	there, look, err := lookFor(ctx, target, declared, kind, r, known, hash)
	if err != nil {
		return err
	}
	// One that is being deleted counts for as long as a finalizer keeps it, so it is put right like any other.
	switch {
	case !isOnRecord: // Nothing about obj is, so chorister can't say that somebody else did something.
		if look.write {
			_, err = writeObject(ctx, target, declared, there)
		}
		return err
	case look.did == "" && !look.write:
		recordObject(obj, key, objectRecord{declared: hash, state: look.state})
		return nil
	}

	if err := checkPlace(ctx, target, obj, declared.GetNamespace()); err != nil {
		return err // What is missing there was in another namespace, and nobody touched it here.
	}
	if look.did == wasDeleted {
		// Kubernetes deletes everything in a namespace that goes, and the cache may not know yet that it does.
		if goes, err := isGoing(ctx, target, declared.GetNamespace()); err != nil {
			return err
		} else if goes {
			look.did = ""
		}
	}

	next := objectRecord{declared: hash, state: look.state}
	if look.write {
		if next.mark = isWriting; there != nil && isFixed(declared, there) {
			next.mark = isRemoving
		}
	} else if look.did != "" {
		next.mark = isWriting // See reclaim.
	}
	// Each look writes it once more, and the log has it already that something changes it on its way in.
	retried := look.did == "" && r.mark == isAltered && !look.meanwhile
	if !retried {
		recordObject(obj, key, next)
	}
	if look.did != "" {
		err = savePutRight(ctx, home, obj, declared, there, kind, look, saysThen(look, there))
	} else if !retried && r != next { // Also before it makes one: only so chorister knows afterwards that it was the one.
		err = home.Status().Update(ctx, obj)
	}
	if err != nil {
		return err
	}
	if !look.write {
		if there, err = reclaim(ctx, target, declared, kind); err != nil {
			return err
		}
		next.state, _ = noted(declared, there)
		next.mark = ""
		recordObject(obj, key, next)
		return nil
	}

	answer, err := writeObject(ctx, target, declared, there)
	if err != nil {
		return err
	}
	if look.fields, err = differences(declared, answer); err != nil {
		return err
	}
	next.state, _ = noted(declared, answer)
	next.mark = ""
	if len(look.fields) > 0 {
		next.mark = isAltered
	}
	recordObject(obj, key, next)
	if len(look.fields) == 0 || retried {
		return nil
	}
	look = lookedAt{fields: look.fields, did: "was changed"} // Whoever wrote last before chorister has nothing to do with this.
	return savePutRight(ctx, home, obj, declared, nil, kind, look, changedOnItsWay)
}

// expectLimits is for an application from a version of chorister that recorded its namespaces but not yet the quota and the default limits in
// them. Without a record, chorister would take those that it made itself for somebody else's as soon as something else is
// declared. So they are on record like something that chorister was about to write.
func expectLimits(obj client.Object, namespace string) {
	if _, ok := obj.(*choristerv1alpha1.ChoApplication); !ok {
		return
	}
	for _, key := range []string{"ResourceQuota/" + namespace + "/" + domainQuotaName, "LimitRange/" + namespace + "/" + domainLimitRangeName} {
		if _, known := recordedObject(obj, key); !known {
			recordObject(obj, key, objectRecord{mark: isWriting})
		}
	}
}

const changedOnItsWay = "chorister wrote it as declared, but something changed it again on its way into the cluster"

func saysThen(look lookedAt, there client.Object) string {
	switch {
	case there == nil:
		return "chorister makes it again"
	case !look.write:
		return "It says what chorister declares, so whoever wrote there changed it back"
	case look.meanwhile:
		return "chorister puts it right" + declaredMeanwhile
	}
	return "chorister puts it back"
}

// putRightEvent is about what somebody did to an object. there is nil if nothing says who wrote it.
func putRightEvent(obj, declared, there client.Object, kind schema.GroupVersionKind, look lookedAt, then string) audit.Event {
	if there == nil && look.did == wasDeleted {
		last, why := trapped(kind.Kind, declared, "")
		if look.why = why; len(why.owners) > 0 { // Kubernetes was faster than chorister with that owner.
			look.fields = []changedField{{path: ownersPath, was: shownOwners(declared.GetOwnerReferences()), is: shownOwners(last.meta.GetOwnerReferences())}}
		}
		if doubt := why.doubt(); doubt != "" {
			then += ". " + doubt
		}
	}
	name := strings.TrimPrefix(declared.GetNamespace()+"/"+declared.GetName(), "/")
	namespace := declared.GetNamespace()
	if _, ok := declared.(*corev1.Namespace); ok {
		namespace = declared.GetName()
	}
	details := map[string]string{"namespace": namespace, "changed": redact.Sprintf("%s %s %s. %s", kind.Kind, name, look.did, then), actorUnknownDetail: actorNotSeenReason}
	if len(look.fields) > 0 {
		if look.meanwhile {
			for i := range look.fields {
				look.fields[i].was, look.fields[i].wasUnknown = nil, true
			}
		}
		at := kind.Kind + "." + declared.GetName()
		details["altered."+at], details["values."+at] = redact.Join(namesOf(look.fields), ", "), valuesText(look.fields)
	}
	if there != nil {
		if held := heldText(there, bySomebody); held != "" {
			details[heldDetail] = held
		}
	}
	if look.why.note(details); len(look.why.by) > 0 { // Kubernetes deleted it for an owner, and these wrote one.
		if look.why.from() != nil {
			details["from"] = look.why.from().UTC().Format(time.RFC3339)
		}
	} else if there != nil {
		fields := look.fields
		if len(fields) == 1 && fields[0].path == ownersPath {
			fields = nil // Who wrote the owner that doesn't belong there is known already.
		}
		if by, from := clientsOf(there, fields, look.last, look.perhapsOurs, look.since); by != "" {
			if details["client"] = by; from != nil {
				details["from"] = from.UTC().Format(time.RFC3339)
			}
		}
	}
	event := newAuditEvent(obj, actionPutRight, auditActorUnknown, auditResultSuccess, details)
	if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok {
		event.Domain = strings.TrimPrefix(namespace, app.Name+"-")
	}
	return event
}

// savePutRight saves that event, which is written later.
func savePutRight(ctx context.Context, home client.Client, obj, declared, there client.Object, kind schema.GroupVersionKind, look lookedAt, then string) error {
	return saveRepeated(ctx, home, obj, putRightEvent(obj, declared, there, kind, look, then))
}

// saveRepeated saves an event about obj, which is written later, or not yet if it came many times.
func saveRepeated(ctx context.Context, home client.Client, obj client.Object, event audit.Event) error {
	next := *(*auditSubjectOf(obj).audited).DeepCopy()
	repeated := &next.Repeated
	switch obj.(type) {
	case *choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoSandbox: // inspect looks when these are due.
		repeated = &networkRulesOf(obj).Repeated
	}
	return saveChange(ctx, home, obj, next, calm(obj, repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{event})...)
}

// isGoing says whether a namespace is gone or goes, by the API server.
func isGoing(ctx context.Context, c client.Client, name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	ns, err := (&maker{Client: c}).live(ctx, corev1.SchemeGroupVersion.WithKind(kindNamespace), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
	return err == nil && (ns == nil || !ns.GetDeletionTimestamp().IsZero()), err
}

// dropRight deletes what isn't declared for obj any more, and puts on record what somebody else did to it before.
// The labels of undeclared are what chorister takes it for its own by.
func dropRight(ctx context.Context, home, target client.Client, obj, undeclared client.Object) error {
	target = placedFor(target, obj)
	kind, err := apiutil.GVKForObject(undeclared, target.Scheme())
	if err != nil {
		return err
	}
	key, isOnRecord := objectKey(kind.Kind, undeclared), *auditSubjectOf(obj).audited != nil
	var r objectRecord
	var known bool
	if isOnRecord {
		r, known = recordedObject(obj, key)
	}
	if !known {
		cached := reflect.New(reflect.TypeOf(undeclared).Elem()).Interface().(client.Object)
		if err := target.Get(ctx, client.ObjectKeyFromObject(undeclared), cached); err != nil || !hasLabels(cached, undeclared.GetLabels()) {
			return client.IgnoreNotFound(err)
		}
	}
	there, err := (&maker{Client: target}).live(ctx, kind, undeclared)
	if err != nil {
		return err
	}
	isOurs, held := there != nil && hasLabels(there, undeclared.GetLabels()), there != nil && !there.GetDeletionTimestamp().IsZero()
	if !known && !isOurs {
		return nil
	}
	if isOnRecord {
		look, err := lookAtLeft(undeclared, there, r)
		if err != nil {
			return err
		}
		if there != nil && isOurs && !known && look.did == "" { // chorister saves it before it makes one.
			look.did = "was there"
		}
		if held && look.did == "" && known && r.state != "" && r.mark != isRemoving { // chorister says that first.
			look.did = wasDeleted
		}
		if look.did != "" && (there == nil || look.did == wasDeleted) {
			if goes, err := isGoing(ctx, target, undeclared.GetNamespace()); err != nil {
				return err
			} else if goes {
				look.did = ""
			}
		}
		then := "It isn't declared any more"
		switch {
		case there == nil:
		case !isOurs:
			for label, value := range undeclared.GetLabels() {
				if valueOf(there.GetLabels(), label) != value {
					look.fields = append(look.fields, changedLabel(label, value, valueOf(there.GetLabels(), label)))
				}
			}
			then += ", and doesn't say any more that it is from chorister, so chorister leaves it"
		case !known && look.did != "":
			look.did, then = "was there, and chorister has no record that it made it", "It isn't declared, so chorister deletes it"
		case held:
			then += ", so chorister takes out what it limits"
		default:
			then += ", so chorister deletes it"
		}
		next := objectRecord{declared: r.declared, state: look.state, mark: isRemoving}
		recordObject(obj, key, next)
		if look.did != "" {
			err = savePutRight(ctx, home, obj, undeclared, there, kind, look, then)
		} else if there != nil && r != next {
			err = home.Status().Update(ctx, obj)
		}
		if err != nil {
			return err
		}
	}
	if isOurs && !held {
		if err := deleteAsSeen(ctx, target, there); err != nil {
			return err
		}
		if there, err = (&maker{Client: target}).live(ctx, kind, undeclared); err != nil {
			return err
		}
		held = there != nil && !there.GetDeletionTimestamp().IsZero()
	}
	if isOurs && held { // It limits the pods for as long as a finalizer keeps it.
		if err := takeLimitsOut(ctx, target, there); err != nil {
			return client.IgnoreNotFound(err)
		}
		if isOnRecord {
			state, _ := noted(undeclared, there)
			recordObject(obj, key, objectRecord{declared: r.declared, state: state, mark: isRemoving})
		}
		return nil
	}
	if isOnRecord {
		forgetObjects(obj, func(k, namespace, name string) bool { return k+"/"+namespace+"/"+name == key })
	}
	return nil
}

// takeLimitsOut leaves nothing in a quota or a LimitRange that would limit anything. takeAway does that with what allows something.
func takeLimitsOut(ctx context.Context, c client.Client, there client.Object) error {
	switch o := there.(type) {
	case *corev1.ResourceQuota:
		if len(o.Spec.Hard) == 0 {
			return nil
		}
		o.Spec.Hard = nil
	case *corev1.LimitRange:
		if len(o.Spec.Limits) == 0 {
			return nil
		}
		o.Spec.Limits = []corev1.LimitRangeItem{}
	default:
		return nil
	}
	return c.Update(ctx, there)
}

// deleteAsSeen deletes an object only if it is still what chorister looked at.
func deleteAsSeen(ctx context.Context, c client.Client, there client.Object) error {
	return client.IgnoreNotFound(c.Delete(ctx, there, client.Preconditions{UID: ptr.To(there.GetUID()), ResourceVersion: ptr.To(there.GetResourceVersion())}))
}

// isFixed says whether there differs in something that nobody can change, so that chorister has to make it anew.
func isFixed(declared, there client.Object) bool {
	quota, ok := there.(*corev1.ResourceQuota)
	return ok && !equality.Semantic.DeepEqual(quota.Spec.Scopes, declared.(*corev1.ResourceQuota).Spec.Scopes)
}

// writeObject makes there say what declared says, or creates it if there is none, and returns what the API server has then.
func writeObject(ctx context.Context, c client.Client, declared, there client.Object) (client.Object, error) {
	if there != nil && isFixed(declared, there) {
		if held := heldText(there, bySomebody); held != "" {
			return nil, redact.Errorf("nobody can change what the ResourceQuota %s/%s counts, and there can't be another one: %s", there.GetNamespace(), there.GetName(), held)
		}
		if err := deleteAsSeen(ctx, c, there); err != nil {
			return nil, err
		}
		there = nil
	}
	if there == nil {
		made := declared.DeepCopyObject().(client.Object)
		return made, c.Create(ctx, made)
	}
	now := there.DeepCopyObject().(client.Object)
	labels := maps.Clone(now.GetLabels())
	maps.DeleteFunc(labels, func(label, _ string) bool { return isDeciding(declared, label) })
	now.SetLabels(labels)
	setMetadata(now, declared)
	switch n := now.(type) {
	case *corev1.Namespace:
	case *corev1.ResourceQuota:
		declared.(*corev1.ResourceQuota).Spec.DeepCopyInto(&n.Spec)
	case *corev1.LimitRange:
		declared.(*corev1.LimitRange).Spec.DeepCopyInto(&n.Spec)
	case *rbacv1.Role:
		n.Rules = declared.(*rbacv1.Role).DeepCopy().Rules
	case *corev1.Secret:
		n.Data = declared.(*corev1.Secret).DeepCopy().Data
	default:
		return nil, redact.Errorf("chorister can't put right a %T", declared)
	}
	return now, c.Update(ctx, now)
}
