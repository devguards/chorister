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
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
)

// What somebody changed in a Secret that chorister makes is on record with the names of its entries, and never with a value or
// a hash of one, not even of an address: whoever writes there can put a password into it. The API server keeps who wrote which
// entry last, so chorister goes by that. An entry that is noted for chorister alone is as chorister wrote it.

const (
	kindSecret = "Secret"
	// maxSecretValues is how many changes of one Secret its component keeps, the last ones.
	maxSecretValues = 20
	// moreBefore stands for the names of entries that have no room.
	moreBefore = andMore + "more before these"
)

// hasWritten says whether this note of the API server has what is called name in a part of an object, such as "data" or
// "metadata/labels".
func hasWritten(entry metav1.ManagedFieldsEntry, part, name string) bool {
	var fields map[string]any
	if entry.Subresource != "" || entry.FieldsV1 == nil || json.Unmarshal(entry.FieldsV1.Raw, &fields) != nil {
		return false
	}
	for step := range strings.SplitSeq(part, "/") {
		if fields, _ = fields["f:"+step].(map[string]any); fields == nil {
			return false
		}
	}
	_, has := fields["f:"+name]
	return has
}

// isWrittenByUs says whether the API server has chorister as one of those who wrote this. Whoever changes it takes it over.
func isWrittenByUs(object client.Object, part, name string) bool {
	return slices.ContainsFunc(object.GetManagedFields(), func(e metav1.ManagedFieldsEntry) bool { return e.Manager == ourName() && hasWritten(e, part, name) })
}

// claimedAt is when chorister last claimed all that is in a Secret, see claimSecret. Nobody else can write there without another note: whoever
// changes an entry takes it out of this one, also under chorister's name, and whoever claims it under that name leaves another time.
// It is empty if chorister never did. So chorister keeps this time in a status, where nobody else writes.
func claimedAt(secret client.Object) string {
	for _, e := range secret.GetManagedFields() {
		if e.Manager == ourName() && e.Operation == metav1.ManagedFieldsOperationApply && e.Subresource == "" {
			if e.Time == nil { // The API server notes none for a claim that changed no value.
				return "claimed"
			}
			return e.Time.UTC().Format("20060102T150405Z")
		}
	}
	return ""
}

// isClaimed says whether this is as chorister claimed it at this time. If chorister doesn't know when that was, or was about to
// write, it goes by the name.
func isClaimed(object client.Object, at, part, name string) bool {
	if at == "" {
		return isWrittenByUs(object, part, name)
	}
	return claimedAt(object) == at && slices.ContainsFunc(object.GetManagedFields(), func(e metav1.ManagedFieldsEntry) bool {
		return e.Manager == ourName() && e.Operation == metav1.ManagedFieldsOperationApply && hasWritten(e, part, name)
	})
}

// strangerOf is lastWriterOf, also for somebody who took chorister's name.
func strangerOf(object client.Object, part, name string, since *metav1.Time) string {
	if by := lastWriterOf(object, part, name, since); by != "" || !isWrittenByUs(object, part, name) {
		return by
	}
	return underOurName + redact.Sprintf(" before version %s of the Secret", object.GetResourceVersion())
}

// lastWriterOf names who else wrote this last and when, or returns nothing. since is for doubtful.
func lastWriterOf(object client.Object, part, name string, since *metav1.Time) string {
	if last := lastStranger(object, part, name); last.Time != nil {
		return writerOf(object, last, since).String()
	}
	return ""
}

// lastStranger is the note of the API server about who else wrote this last, without a time if there is none.
func lastStranger(object client.Object, part, name string) metav1.ManagedFieldsEntry {
	var last metav1.ManagedFieldsEntry
	for _, e := range object.GetManagedFields() {
		if e.Manager != ourName() && e.Time != nil && (last.Time == nil || !e.Time.Before(last.Time)) && hasWritten(e, part, name) {
			last = e
		}
	}
	return last
}

// secretContent stands for what is in a Secret, in a hash: the names of its entries, and who wrote them if that isn't chorister.
func secretContent(secret *corev1.Secret) map[string]any {
	entries := map[string]any{}
	for name := range secret.Data {
		entries[name] = "chorister"
		if !isWrittenByUs(secret, "data", name) {
			entries[name] = ""
			if last := lastStranger(secret, "data", name); last.Time != nil { // Without any doubt about it: this has to stay the same.
				entries[name] = author{entry: last}.String()
			}
		}
	}
	return entries
}

// isChangedBack is what an entry says that somebody else wrote, and that is as chorister declares it.
type isChangedBack struct{}

// changedBack, with when chorister claimed the Secret, returns the entries that somebody else wrote and that aren't among the fields that differ.
func changedBack(secret *corev1.Secret, at string, differ []changedField) (fields []changedField) {
	for _, name := range slices.Sorted(maps.Keys(secret.Data)) {
		field := changedField{path: "data" + itemName(name), was: "", is: isChangedBack{}}
		if !isClaimed(secret, at, "data", name) && !slices.ContainsFunc(differ, func(f changedField) bool { return isPartOf(field.path, f.path) }) {
			fields = append(fields, field)
		}
	}
	return fields
}

// isAllClaimed says whether chorister needn't claim a Secret.
func isAllClaimed(secret *corev1.Secret) bool {
	at := claimedAt(secret)
	for part, entries := range map[string]map[string]string{"labels": secret.Labels, "annotations": secret.Annotations} {
		for name := range entries {
			if strings.HasPrefix(name, labelPrefix) && !isPasswordNote(name) && !isClaimed(secret, at, "metadata/"+part, name) {
				return false
			}
		}
	}
	for name := range secret.Data {
		if !isClaimed(secret, at, "data", name) {
			return false
		}
	}
	return at != ""
}

// claimSecret makes chorister the one who wrote all that it looks after in a Secret, without changing it: writing what is there
// already doesn't do that. Otherwise the next look, or the next note of somebody's own, would look like one more change.
func claimSecret(ctx context.Context, c client.Client, secret *corev1.Secret) error {
	if isAllClaimed(secret) {
		return nil
	}
	metadata := map[string]any{"resourceVersion": secret.ResourceVersion} // Only if nobody was faster.
	for part, entries := range map[string]map[string]string{"labels": secret.Labels, "annotations": secret.Annotations} {
		says := map[string]any{}
		for name, value := range entries {
			if strings.HasPrefix(name, labelPrefix) {
				says[name] = value
			}
		}
		metadata[part] = says
	}
	data := map[string]any{}
	for name, value := range secret.Data {
		data[name] = base64.StdEncoding.EncodeToString(value)
	}
	object := &unstructured.Unstructured{Object: map[string]any{"metadata": metadata, "data": data}}
	object.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind(kindSecret))
	object.SetNamespace(secret.Namespace)
	object.SetName(secret.Name)
	if err := c.Apply(ctx, client.ApplyConfigurationFromUnstructured(object), client.FieldOwner(ourName()), client.ForceOwnership); err != nil {
		return redact.Errorf("take over the Secret %s: %w", secret.Name, err)
	}
	return runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, secret)
}

// secretEntry returns the name of the entry of a Secret that a field is about.
func secretEntry(field string) (string, bool) {
	name, isEntry := strings.CutPrefix(field, "data[")
	return strings.Trim(strings.TrimSuffix(name, "]"), `"`), isEntry
}

// secretValues is valuesOf for a Secret. Who wrote it and when is in there too: two changes of the same entry would look the
// same without that, and the second one would be nothing new for the log. there is nil if chorister has just written it.
func secretValues(changed []changedField, there client.Object, since *metav1.Time) []choristerv1alpha1.AlteredValue {
	var all []choristerv1alpha1.AlteredValue
	for _, field := range changed {
		part, name, known := partOf(field.path)
		if !known || part != configData && there == nil {
			all = append(all, valuesOf([]changedField{field})...)
			continue
		}
		says := func(value any) string {
			if value == nil {
				return notThere
			}
			return redact.Hidden
		}
		one := choristerv1alpha1.AlteredValue{Field: shownNames([]changedField{field})[0], Was: says(field.was), Is: says(field.is)}
		if field.was == nil && field.wasUnknown { // Perhaps it was there all the time.
			one.Was = ""
		}
		if _, taken := field.is.(isTaken); taken {
			one.Is = redact.Sprintf("%s (from somebody %s. chorister can't know the one before, so it can't put that back)", itCounts, cmp.Or(strangerOf(there, part, name, since), "without a name"))
		} else if _, back := field.is.(isChangedBack); back {
			by := strangerOf(there, part, name, since)
			one.Is += redact.Sprintf(" (what chorister wrote, so whoever wrote there changed it back: somebody %s)", cmp.Or(by, "without a name"))
		} else if there != nil {
			if by := strangerOf(there, part, name, since); by != "" {
				one.Is += redact.Sprintf(" (another value, but not shown, from somebody %s)", by)
			} else {
				one.Is += redact.Sprintf(" (seen in version %s of the Secret)", there.GetResourceVersion())
			}
		}
		all = append(all, one)
	}
	return all
}

// addSecretChange puts what is known already about a Secret before what was found now. The log has one entry for
// each Secret, so a second change could take the place of the first one before the log has that.
func addSecretChange(one *choristerv1alpha1.AlteredObject, last *choristerv1alpha1.AlteredObject) {
	if last == nil || one.Kind != kindSecret {
		return
	}
	// They come one after the other, and each time all of those before are taken over, so there is a limit.
	room, more := maxNames, false
	for _, field := range one.Fields {
		room -= len(field)
	}
	for _, field := range last.Fields {
		if slices.Contains(one.Fields, field) {
			continue
		}
		if room -= len(field); room < 0 || field == moreBefore {
			more = true
			continue
		}
		one.Fields = append(one.Fields, field)
	}
	slices.Sort(one.Fields)
	if more {
		one.Fields = append(one.Fields, moreBefore)
	}
	values := slices.Clone(last.Values)
	for _, value := range one.Values {
		if !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	one.Values = values[max(0, len(values)-maxSecretValues):]
	// Who wrote those before belongs to them, with when the first one did.
	if one.By = joinBy(last.By, one.By); last.From != nil && (one.From == nil || last.From.Before(one.From)) {
		one.From = last.From
	}
}
