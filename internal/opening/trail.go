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
	"slices"
	"strconv"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Annotation says what became of an application since nothing waited for approval the last time.
// The webhook writes it with every change of the spec, so nothing gets lost between two looks of the
// controller, and nobody else can: it has a seal for this generation and this content. An old one is
// worth nothing, and so is an old status.inForce, because what was taken back since isn't in here.
const Annotation = "chorister.dev/since-approval"

// trail is the content of the annotation.
type trail struct {
	Generation int64 `json:"generation"`
	// Kept is what was in force before, as far as every version since then still wanted it.
	Kept Content `json:"kept"`
	// Authors are those who changed the spec since.
	Authors []string `json:"authors"`
	// Unknown says that somebody else did, too.
	Unknown bool   `json:"unknown,omitempty"`
	Seal    string `json:"seal"`
}

func (t *trail) parts(app *choristerv1alpha1.ChoApplication) []string {
	authors, _ := json.Marshal(t.Authors)
	uid := string(app.UID)
	if t.Generation == 1 { // The API server gives it one only after the webhook. Nothing is kept from before then.
		uid = ""
	}
	return []string{"since approval", uid, app.Namespace, app.Name, strconv.FormatInt(t.Generation, 10),
		Wanted(app).Text(), t.Kept.Text(), string(authors), strconv.FormatBool(t.Unknown)}
}

// trailOf returns what the annotation of app says. It isn't good if it is about another version of
// the spec, or, if sealed, when the webhook didn't write it.
func trailOf(app *choristerv1alpha1.ChoApplication, sealed bool) (t trail, good bool) {
	if err := json.Unmarshal([]byte(app.Annotations[Annotation]), &t); err != nil || t.Generation != generation(app) {
		return trail{}, false
	}
	return t, !sealed || vouch.Good(t.Seal, t.parts(app)...)
}

func (c *Content) hasWays() bool {
	return len(c.Links) > 0 || c.Policy.Network != nil && (c.Policy.Network.Egress != nil && len(c.Policy.Network.Egress.Allowlist) > 0 ||
		c.Policy.Network.Ingress != nil && (c.Policy.Network.Ingress.AllowAnonymousRoutes || len(c.Policy.Network.Ingress.AllowedIdPs) > 0)) ||
		slices.ContainsFunc(c.Domains, func(d choristerv1alpha1.DomainSpec) bool {
			return len(d.Consumes) > 0 || d.Supplies != nil && (len(d.Supplies.Services) > 0 || len(d.Supplies.Consumers) > 0)
		})
}

// Rules returns c without any way.
func (c Content) Rules() Content {
	c.Links, c.Policy.Network, c.Domains = nil, nil, slices.Clone(c.Domains)
	for i := range c.Domains {
		c.Domains[i].Consumes, c.Domains[i].Supplies = nil, nil
	}
	return c
}

// stand is what of an application was approved, and what is known about the changes since.
type stand struct {
	content Content
	authors []string
	unknown bool
}

// standing returns where app stands. sealed is false if status.inForce isn't chorister's: then no
// way is approved, and the rules in it only count where they are stricter than those of the spec.
// For a program without the key, see InForceUnverified, it is true and nothing is checked.
func standing(app *choristerv1alpha1.ChoApplication, sealed bool) stand {
	in := app.Status.InForce
	// The rules that an application begins with are those it declares itself.
	none := stand{content: Wanted(app).Rules(), unknown: true}
	if in != nil {
		var content Content
		if err := json.Unmarshal([]byte(in.Spec), &content); err != nil {
			return none
		}
		if sealed && in.Generation == generation(app) {
			return stand{content: content}
		}
		none.content, _ = both(app.Name, none.content, content.Rules())
	}
	if !sealed || in != nil && in.Refused >= app.Generation {
		return none
	}
	t, good := trailOf(app, vouch.HasKey())
	if !good {
		return none
	}
	return stand{content: t.Kept, authors: t.Authors, unknown: t.Unknown}
}

// Note returns the annotation for after, which user makes of before. before is nil for a new
// application. after must have the generation that it gets.
func Note(before, after *choristerv1alpha1.ChoApplication, user string) string {
	was := stand{content: Wanted(after).Rules()}
	if before != nil {
		was = standing(before, !Broken(before))
	}
	t := trail{Generation: after.Generation, Authors: slices.Clone(was.authors), Unknown: was.unknown}
	t.Kept, _ = both(after.Name, Wanted(after), was.content)
	if !slices.Contains(t.Authors, user) {
		t.Authors = append(t.Authors, user)
		slices.Sort(t.Authors)
	}
	t.Seal = vouch.Seal(t.parts(after)...)
	data, _ := json.Marshal(t) // plain values can't fail
	return string(data)
}

// Authors returns who changed the spec of app since nothing waited for approval the last time.
// known is false if somebody did while chorister's webhook was off, or if what is in force was
// changed or the key for the seals is lost.
func Authors(app *choristerv1alpha1.ChoApplication) (authors []string, known bool) {
	was := standing(app, !Broken(app))
	return was.authors, !was.unknown
}
