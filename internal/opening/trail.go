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
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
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
	// Since is when the first of them did.
	Since time.Time `json:"since"`
	// Unknown says that somebody else did, too.
	Unknown bool `json:"unknown,omitempty"`
	// Others are those of the Authors who didn't change this application, only made or changed another one that it
	// has a link with, and which one. The first version of the seal has none: then all count as having changed this one.
	Others map[string]string `json:"others,omitempty"`
	// Made is who made the application. Unlike the Authors, who begin anew with each approval, it stays: for another
	// application that has a link with this one, whoever made this one is an author at any time. It is empty if nobody
	// knows, because a version since the first one has no good note.
	Made string `json:"made,omitempty"`
	Seal string `json:"seal"`
}

func (t *trail) parts(app *choristerv1alpha1.ChoApplication) vouch.Parts {
	authors, _ := json.Marshal(t.Authors)
	uid, name := Identity(app, t.Generation)
	others := "" // as in a note from before there was this list
	if len(t.Others) > 0 {
		data, _ := json.Marshal(t.Others)
		others = string(data)
	}
	return vouch.Parts{{"since approval", uid, app.Namespace, name, strconv.FormatInt(t.Generation, 10),
		Wanted(app).Text(), t.Kept.Text(), string(authors), t.Since.UTC().Format(time.RFC3339Nano), strconv.FormatBool(t.Unknown)}, {others}, {t.Made},
		{}} // Since the fourth version, links have no auth, rateLimit and circuitBreaker.
}

// trailOf returns what the annotation of app says. It isn't good if it is about another version of
// the spec, or, if sealed, when the webhook didn't write it.
func trailOf(app *choristerv1alpha1.ChoApplication, sealed bool) (t trail, good bool) {
	if err := json.Unmarshal([]byte(app.Annotations[Annotation]), &t); err != nil || t.Generation != generation(app) || t.Generation == 1 && !Created(app, t.Since) {
		return trail{}, false
	}
	return t, !sealed || vouch.Good(t.Seal, t.parts(app))
}

// Identity returns the UID and the name of obj that a note about generation goes with. The webhook writes
// the first note before the API server gives obj a UID, and a name if it is made with generateName.
func Identity(obj metav1.Object, generation int64) (uid, name string) {
	if generation == 1 {
		return "", cmp.Or(obj.GetGenerateName(), obj.GetName())
	}
	return string(obj.GetUID()), obj.GetName()
}

// Created tells whether a note from at, about the first version of obj, can be about this obj. The note
// can't name its UID, so an old one, of another object with the same name, looks the same.
func Created(obj metav1.Object, at time.Time) bool {
	created := obj.GetCreationTimestamp()
	return created.IsZero() || created.Sub(at).Abs() < 5*time.Minute // Two clocks, and they may differ.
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
	// authors can't approve what waits. others are those of them who didn't change the application itself, with
	// the name of the one that they made or changed.
	authors []string
	others  map[string]string
	since   time.Time
	unknown bool
	// strangers have the name of an application that a way was approved for. The ways to them aren't in content.
	strangers []Stranger
}

// standing returns where app stands. sealed is false if status.inForce isn't chorister's: then no
// way is approved. For a program without the key, see InForceUnverified, it is true and nothing is checked.
func standing(app *choristerv1alpha1.ChoApplication, sealed bool) stand {
	in := app.Status.InForce
	var content Content
	if in != nil && json.Unmarshal([]byte(in.Spec), &content) != nil {
		content, sealed = Content{}, false
	}
	if in != nil && sealed && in.Generation == generation(app) {
		// A link that was approved with auth waits again, and nothing says any more who wrote it.
		asked, _ := AskedForLogin([]byte(in.Spec))
		return stand{content: content, unknown: len(asked) > 0}.know(in)
	}
	t, good := trailOf(app, vouch.HasKey())
	refused := in != nil && in.Refused >= generation(app)
	none := stand{unknown: true}
	switch {
	case refused && sealed: // chorister put down which rules hold.
		none.content, _ = both(app.Name, Wanted(app).Rules(), content.Rules())
	case good: // What was in force before this version. That can be stricter than what was approved since.
		none.content = t.Kept.Rules()
	case generation(app) <= 1: // An application begins with the rules that it declares itself, and this spec is its first.
		none.content = Wanted(app).Rules()
	default: // An old status.inForce with a good seal says nothing: somebody can have put it back.
		none.content = strictest(Wanted(app), content.Left)
	}
	if !sealed || !good || refused {
		return none
	}
	return stand{content: t.Kept, authors: t.Authors, others: t.Others, since: t.Since, unknown: t.Unknown}.know(in)
}

// StrictRules says what strictest is, for people.
const StrictRules = "every domain is restricted, the compliance is regulated, promotions wait for a scan of their images, and at least 2 people with the role org-admin approve"

// strictest returns the rules that hold if nothing says any more which ones did. The spec can't say
// it: whoever took that away can have changed the spec, too. A second person has to approve then
// whatever is easier. An application can declare all of this, and then it is known again what holds, so
// nobody has to mend a seal to go on. With 1 approver, one friend would be enough where 2 were asked for
// before. With 3 or more, many teams would never get out of it: 2 are always to be found, because an
// administrator can make somebody org-admin for a day.
// left are the domains that were taken out, as far as anything says so.
func strictest(wanted Content, left []choristerv1alpha1.DomainSpec) Content {
	c := wanted.Rules()
	c.Policy.Compliance = compliances[len(compliances)-1]
	c.Policy.Promotion.RequiredApprovers, c.Approvers = max(c.Policy.Promotion.RequiredApprovers, 2), 2
	c.Policy.Promotion.AllowedRoles = []string{"org-admin"}
	c.Policy.Promotion.RequireSecurityScan = true
	for i := range c.Domains {
		c.Domains[i].Sensitivity = sensitivities[len(sensitivities)-1]
	}
	for _, d := range left {
		c.Left = append(c.Left, Restricted(d.Name))
	}
	return c
}

// Restricted returns a domain that somebody took out, if nothing says how sensitive it was.
func Restricted(name string) choristerv1alpha1.DomainSpec {
	return choristerv1alpha1.DomainSpec{Name: name, Sensitivity: sensitivities[len(sensitivities)-1]}
}

// Note returns the annotation for after, which user makes of before. before is nil for a new
// application. after must have the generation that it gets.
func Note(before, after *choristerv1alpha1.ChoApplication, user string) string {
	note, _ := TryNote(before, after, user)
	return note
}

// TryNote is Note for a webhook: it says why nobody could store the annotation if what is kept is much too long. Somebody
// who takes something back never hears that, because then not more is kept than before.
func TryNote(before, after *choristerv1alpha1.ChoApplication, user string) (string, error) {
	was, made := stand{content: Wanted(after).Rules()}, user
	if before != nil {
		was = standing(before, !Broken(before))
		noted, _ := trailOf(before, true)
		made = noted.Made
	}
	t := trail{Generation: after.Generation, Authors: slices.Clone(was.authors), Since: was.since, Unknown: was.unknown, Others: maps.Clone(was.others), Made: made}
	delete(t.Others, user)
	if t.Since.IsZero() {
		t.Since = time.Now().UTC()
	}
	c := compare(after.Name, Wanted(after), was.content, onlyCounts)
	if c.full {
		return "", fmt.Errorf("what of %s is approved already names so many programs, each once for every way of its own, that nobody could store it. "+
			"Let the whole domain use a way instead of many programs by name, or change fewer ways at once", redact.Item(after.Name))
	}
	t.Kept = c.counts
	if !slices.Contains(t.Authors, user) {
		t.Authors = append(t.Authors, user)
		slices.Sort(t.Authors)
	}
	t.Seal = vouch.Seal(t.parts(after))
	data, _ := json.Marshal(t) // plain values can't fail
	return string(data), nil
}

// ChangedBy returns those of the Authors who changed app itself.
func ChangedBy(app *choristerv1alpha1.ChoApplication) []string {
	return Look(app).ChangedBy()
}

// ChangedOther returns those of the Authors who didn't change app itself, with the name of the application that
// they made or changed, at the other end of a link.
func ChangedOther(app *choristerv1alpha1.ChoApplication) map[string]string {
	return standing(app, !Broken(app)).others
}

// Authors returns who changed the spec of app since nothing waited for approval the last time.
// known is false if somebody did while chorister's webhook was off, or if what is in force was
// changed or the key for the seals is lost.
func Authors(app *choristerv1alpha1.ChoApplication) (authors []string, known bool) {
	was := standing(app, !Broken(app))
	return was.authors, !was.unknown
}

// View is what a program sees of an application: what is in force, and who changed it since.
type View struct {
	App *choristerv1alpha1.ChoApplication
	// Checked tells whether seals count here. The command line has no key and takes the notes as they are.
	Checked bool
	// InForce, Authors and Others are what the functions with these names say. Known is false if Authors aren't all.
	InForce *choristerv1alpha1.ChoApplication
	Authors []string
	Others  map[string]string
	Since   time.Time
	Known   bool
	needed  int
}

// Look returns what is certain about app.
func Look(app *choristerv1alpha1.ChoApplication) View { return view(app, true) }

// LookUnverified is Look for a program that doesn't have the key, as in InForceUnverified. Nothing may be decided by it.
func LookUnverified(app *choristerv1alpha1.ChoApplication) View { return view(app, false) }

func view(app *choristerv1alpha1.ChoApplication, checked bool) View {
	was := standing(app, !checked || !Broken(app))
	inForce, _ := Within(app, was.content)
	counts, _ := both(app.Name, Wanted(app), was.content)
	return View{App: app, Checked: checked, InForce: inForce, Authors: was.authors, Others: was.others, Since: was.since, Known: !was.unknown, needed: counts.Needed(app)}
}

// Approvers returns how many people have to approve what waits.
func (v View) Approvers() int { return v.needed }

// ChangedBy returns those of the Authors who changed the application itself.
func (v View) ChangedBy() []string {
	return slices.DeleteFunc(slices.Clone(v.Authors), func(author string) bool { return v.Others[author] != "" })
}
