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

package v1alpha1

import (
	"context"
	"encoding/json"

	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
)

// On a dry run nothing is saved, but whoever asks gets the object as it would be. A good seal in there
// would vouch for something that never happened, and could be written later, past the webhooks. So
// this stands in its place. It is never a good seal.
const dryRunSeal = "none, this is a dry run"

func isDryRun(req admission.Request) bool { return req.DryRun != nil && *req.DryRun }

// sealFor returns what to give out for seal. An empty one says that there is no key.
func sealFor(req admission.Request, seal string) string {
	if isDryRun(req) && seal != "" {
		return dryRunSeal
	}
	return seal
}

// wouldHaveSeal tells whether seal is what the other webhook put there on this dry run. The real one
// would be good then, and if that webhook is missing, there isn't any.
func wouldHaveSeal(req admission.Request, seal string) bool {
	return isDryRun(req) && seal == dryRunSeal
}

// noteFor is sealFor for a note with a seal in it.
func noteFor(req admission.Request, note string) (string, error) {
	if !isDryRun(req) {
		return note, nil
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(note), &fields); err != nil {
		return "", err
	}
	fields["seal"] = dryRunSeal
	data, err := json.Marshal(fields)
	return string(data), err
}

// asSaved returns app as it is about to be saved. On a dry run, the notes in there about what is approved and who
// changed something have no seal, so they wouldn't count. Then this one makes them again, for itself.
func asSaved(ctx context.Context, before, app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication {
	req, err := admission.RequestFromContext(ctx)
	if err != nil || !isDryRun(req) {
		return app
	}
	app = app.DeepCopy()
	var note struct {
		Seal string `json:"seal"`
	}
	if json.Unmarshal([]byte(app.Annotations[opening.Annotation]), &note) == nil && wouldHaveSeal(req, note.Seal) {
		app.Annotations[opening.Annotation] = opening.Note(before, app, req.UserInfo.Username)
	}
	if notes := edits.OfNotes(app.Annotations[edits.Annotation]); len(notes) > 0 {
		for i := range notes {
			if wouldHaveSeal(req, notes[i].Seal) {
				notes[i].Seal = ""
			} else if notes[i].Seal == "" {
				notes[i].Seal = "none" // Encode would seal it.
			}
		}
		app.Annotations[edits.Annotation] = edits.Encode(app, notes)
	}
	return app
}
