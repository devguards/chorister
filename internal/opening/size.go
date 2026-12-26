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

package opening

import (
	"encoding/json"
	"fmt"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// maxRequest is how big a request may be. etcd takes 1.5 MiB, and the approvals come into it later.
const maxRequest = 1 << 20

// RequestSize is how many bytes a request takes. Each of its lines names all programs that get the way, so it can
// be a hundred times as big as the application.
func RequestSize(req choristerv1alpha1.ChoOpeningRequestSpec) int {
	data, _ := json.Marshal(req) // plain values can't fail
	return len(data)
}

func mebibytes(bytes int) string { return fmt.Sprintf("%.1f MiB", float64(bytes)/(1<<20)) }

// ContentTooBig says why nobody could store what a promotion shows to its approvers, and what helps. Other applications
// decide about some of it: each service that they supply is a line for each program that uses the link.
func ContentTooBig(content *choristerv1alpha1.PromotionContent) error {
	notShown := 0
	for i := range content.Changes {
		notShown += int(content.Changes[i].NotShown)
	}
	if notShown > 0 { // Somebody could hide what matters behind a lot that doesn't.
		return fmt.Errorf("what it changes is more than the approvers can be shown: %d changed fields have no room in the request. Promote fewer changes at once, or shorter ones", notShown)
	}
	data, _ := json.Marshal(content) // plain values can't fail
	if len(data) <= maxRequest {
		return nil
	}
	ways, _ := json.Marshal(content.Ways)
	return fmt.Errorf("what the approvers have to see of this promotion would take %s, and a request can have %s. %s of it are the %d ways to programs in other domains, one line for each service and each program that uses it. "+
		"Name fewer services or programs in consumes and in what the other application supplies, or let the whole domain use a way instead of many programs by name. If the ways aren't most of it, promote fewer changes at once",
		mebibytes(len(data)), mebibytes(maxRequest), mebibytes(len(ways)), len(content.Ways))
}

// TooBig says why nobody could store a request, and what helps.
func TooBig(req choristerv1alpha1.ChoOpeningRequestSpec) error {
	return tooBig(RequestSize(req), len(req.Opens))
}

func tooBig(size, lines int) error {
	if size <= maxRequest {
		return nil
	}
	return fmt.Errorf("somebody has to approve what this opens, and the request for that would take %s. It can have %s: it has %d lines, and each names all programs that it is about. "+
		"Name fewer programs or services at once, and add the others when these are approved", mebibytes(size), mebibytes(maxRequest), lines)
}

// Waiting is what of an application waits for an approval, for a webhook. It doesn't make the whole request, which
// can be a thousand times as long as the application.
type Waiting struct {
	c *comparison
	// size is what a request for it takes, and texts is about how much of that are its lines.
	size, texts int
}

// WaitsIn returns what of app waits.
func WaitsIn(app *choristerv1alpha1.ChoApplication) Waiting {
	w := Waiting{c: compare(app.Name, Wanted(app), standing(app, !Broken(app)).content, onlyMissing)}
	for _, f := range w.c.frames {
		w.texts += f.len() + len(f.domain) + len(`{"domain":"","text":""},`)
	}
	var opens []choristerv1alpha1.Opening
	if w.texts <= maxTexts {
		opens = w.c.openings()
	}
	if w.size = RequestSize(request(app, opens)); opens == nil {
		w.size += w.texts
	}
	return w
}

// Lines is how many lines the request has.
func (w Waiting) Lines() int { return len(w.c.frames) }

// First returns the first of the lines, up to so many.
func (w Waiting) First(lines int) []choristerv1alpha1.Opening {
	c := comparison{frames: w.c.frames[:min(lines, len(w.c.frames))]}
	return c.first(maxTexts)
}

// TooBig says why nobody could store a request for w, and what helps. If nobody could before the change either, that is
// only a problem if it is even bigger now: whoever takes something back must not have to wait for it.
func (w Waiting) TooBig(before *Waiting) error {
	if before != nil && (before.c.full || !w.c.full && w.texts <= before.texts) {
		return nil
	}
	return tooBig(w.size, w.Lines())
}
