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
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// What a login says about its password goes by status.passwordNotes, where chorister keeps what it wrote. The Secret alone doesn't
// tell: whoever writes there can take a note off, which leaves no name at all, write one under the name of chorister's
// program, or put back one of last month, with its seal.

var passwordNotes = []string{passwordChangedAnnotation, passwordWorksAnnotation, passwordAskedByAnnotation}

// isPasswordNote is for what chorister writes on a login after it has claimed it.
func isPasswordNote(annotation string) bool {
	return slices.Contains(passwordNotes, annotation)
}

// noteIn is the place in notes of what this annotation says.
func noteIn(notes *choristerv1alpha1.PasswordNotes, annotation string) *string {
	switch annotation {
	case passwordChangedAnnotation:
		return &notes.Changed
	case passwordWorksAnnotation:
		return &notes.Works
	default:
		return &notes.AskedBy
	}
}

func notesOn(secret *corev1.Secret) (notes choristerv1alpha1.PasswordNotes) {
	for _, name := range passwordNotes {
		*noteIn(&notes, name) = secret.Annotations[name]
	}
	return notes
}

func putNotes(secret *corev1.Secret, notes choristerv1alpha1.PasswordNotes) {
	for _, name := range passwordNotes {
		if value := *noteIn(&notes, name); value != "" {
			metav1.SetMetaDataAnnotation(&secret.ObjectMeta, name, value)
		} else {
			delete(secret.Annotations, name)
		}
	}
}

// keptNotes returns what chorister wrote on a Secret last: two if it was about to write the second one and nobody knows whether
// it did, and nil if it has no record of this Secret.
func keptNotes(db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret) []choristerv1alpha1.PasswordNotes {
	if secret.ResourceVersion != "" && !isSameSecret(db, secret) {
		return nil
	}
	if kept := db.Status.PasswordNotes[secretName(db, secret)]; len(kept) > 0 {
		return kept
	}
	return []choristerv1alpha1.PasswordNotes{{}}
}

// keepNotes keeps what chorister wrote on a Secret, or before and after it writes there.
func keepNotes(db *choristerv1alpha1.ChoDatabase, name string, notes ...choristerv1alpha1.PasswordNotes) {
	if notes = slices.Compact(notes); len(notes) == 1 && notes[0] == (choristerv1alpha1.PasswordNotes{}) {
		delete(db.Status.PasswordNotes, name)
		return
	}
	if db.Status.PasswordNotes == nil {
		db.Status.PasswordNotes = map[string][]choristerv1alpha1.PasswordNotes{}
	}
	db.Status.PasswordNotes[name] = notes
}

func isKept(kept []choristerv1alpha1.PasswordNotes, name, value string) bool {
	return slices.ContainsFunc(kept, func(notes choristerv1alpha1.PasswordNotes) bool { return *noteIn(&notes, name) == value })
}

// trueNotes returns what a Secret would say if nobody but chorister had written there.
func trueNotes(kept []choristerv1alpha1.PasswordNotes, there *corev1.Secret) choristerv1alpha1.PasswordNotes {
	notes := notesOn(there)
	for _, name := range passwordNotes {
		note := noteIn(&notes, name)
		if kept != nil {
			if !isKept(kept, name, *note) {
				*note = *noteIn(&kept[0], name)
			}
			continue
		}
		// This goes into a status. So it must not be anything that somebody wrote there, such as a password.
		if _, err := time.Parse(time.RFC3339, *note); err != nil && name != passwordAskedByAnnotation {
			*note = ""
		} else if _, claimed := passwordAsker(there); name == passwordAskedByAnnotation && claimed != "" && !isWrittenByUs(there, "metadata/annotations", name) {
			*note = ""
		}
	}
	return notes
}

// foreignNotes returns the notes that aren't what chorister wrote.
func foreignNotes(kept []choristerv1alpha1.PasswordNotes, there *corev1.Secret) (fields []changedField) {
	for _, name := range passwordNotes {
		value := there.Annotations[name]
		if kept == nil || isKept(kept, name, value) {
			continue
		}
		field := changedField{path: "metadata.annotations" + itemName(name)}
		if *noteIn(&kept[0], name) != "" {
			field.was = ""
		}
		if value != "" {
			field.is = ""
		}
		fields = append(fields, field)
	}
	return fields
}

// noteOf returns the annotation if the field is one of these notes.
func noteOf(field string) (string, bool) {
	for _, name := range passwordNotes {
		if field == "metadata.annotations"+itemName(name) {
			return name, true
		}
	}
	return "", false
}

// writeNotes writes notes on a Secret, and before that puts on record what somebody else wrote or took off there.
func (r *ChoDatabaseReconciler) writeNotes(ctx context.Context, db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret, notes choristerv1alpha1.PasswordNotes) error {
	kept, name := keptNotes(db, secret), secretName(db, secret)
	settle := func() error {
		if len(kept) == 1 && kept[0] == notes {
			return nil
		}
		keepNotes(db, name, notes)
		return r.saveSecrets(ctx, db)
	}
	if secret.ResourceVersion == "" { // Somebody deleted it. That is on record already, or comes there with the next one.
		return settle()
	}
	if fields := foreignNotes(kept, secret); len(fields) > 0 {
		one := alteredSecret(db, secret, fields)
		last := alteredBefore(db, name)
		if last == nil || slices.ContainsFunc(one.Values, func(v choristerv1alpha1.AlteredValue) bool { return !slices.Contains(last.Values, v) }) {
			if err := r.noteSecret(ctx, db, one); err != nil {
				return err
			}
		}
	}
	if notesOn(secret) == notes {
		return settle()
	}
	keepNotes(db, name, trueNotes(kept, secret), notes)
	if err := r.saveSecrets(ctx, db); err != nil {
		return err
	}
	before := secret.DeepCopy()
	putNotes(secret, notes)
	// Only if nobody was faster, or their note would be gone without a trace.
	if err := r.Patch(ctx, secret, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return err
	}
	kept = nil
	return settle()
}

// partOf splits a field of a Secret into where it is, such as "data" or "metadata/labels", and the name of the entry there.
func partOf(field string) (part, name string, ok bool) {
	if name, isEntry := secretEntry(field); isEntry {
		return configData, name, true
	}
	if name, isNote := noteOf(field); isNote {
		return "metadata/annotations", name, true
	}
	return "", "", false
}
