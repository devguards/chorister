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

package edits

import (
	"encoding/json"
	"slices"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// What is deleted can't keep a note about who did it. So the webhook writes that into the status of the sandbox or the
// application, with a seal over the whole note, a new field included.

func deletionParts(sandbox *choristerv1alpha1.ChoSandbox, d choristerv1alpha1.ComponentDeletion) vouch.Parts {
	d.Seal = ""
	note, _ := json.Marshal(d) // plain values can't fail
	return vouch.Parts{{"deletion in a sandbox", string(sandbox.UID), string(note)}}
}

// SealDeletion seals a note about who deletes a component. Its Notes have to come from Of.
func SealDeletion(sandbox *choristerv1alpha1.ChoSandbox, d *choristerv1alpha1.ComponentDeletion) {
	d.Seal = vouch.Seal(deletionParts(sandbox, *d))
}

// DeletionSealed tells whether the webhook made this note.
func DeletionSealed(sandbox *choristerv1alpha1.ChoSandbox, d choristerv1alpha1.ComponentDeletion) bool {
	return vouch.Good(d.Seal, deletionParts(sandbox, d))
}

// WhyDeletionRefused says why d has no good seal.
func WhyDeletionRefused(sandbox *choristerv1alpha1.ChoSandbox, d choristerv1alpha1.ComponentDeletion) string {
	return vouch.NoSeal(time.Now(), d.Seal, deletionParts(sandbox, d))
}

func productionParts(app *choristerv1alpha1.ChoApplication, d choristerv1alpha1.ProductionDeletion) vouch.Parts {
	d.Seal = ""
	note, _ := json.Marshal(d) // plain values can't fail
	return vouch.Parts{{"deletion in production", string(app.UID), string(note)}}
}

// SealProduction seals a note about who deletes something in production.
func SealProduction(app *choristerv1alpha1.ChoApplication, d *choristerv1alpha1.ProductionDeletion) {
	d.Seal = vouch.Seal(productionParts(app, *d))
}

func productionSealed(app *choristerv1alpha1.ChoApplication, d choristerv1alpha1.ProductionDeletion) bool {
	return vouch.Good(d.Seal, productionParts(app, d))
}

// InProduction returns the notes of app about who deletes something in production that have a good seal.
func InProduction(app *choristerv1alpha1.ChoApplication) []choristerv1alpha1.ProductionDeletion {
	return slices.DeleteFunc(slices.Clone(app.Status.Deletions), func(d choristerv1alpha1.ProductionDeletion) bool { return !productionSealed(app, d) })
}

// RefusedInProduction returns the others, and why.
func RefusedInProduction(app *choristerv1alpha1.ChoApplication) (list []choristerv1alpha1.ProductionDeletion, why string) {
	for _, d := range app.Status.Deletions {
		if !productionSealed(app, d) {
			list, why = append(list, d), vouch.NoSeal(time.Now(), d.Seal, productionParts(app, d))
		}
	}
	return list, why
}
