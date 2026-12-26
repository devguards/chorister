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

// Package opening says what of an application counts. The spec says what somebody wants. A way
// opens in production, and approving gets easier, only after a second person has approved that.
// What they approved stands in status.inForce, with a seal.
//
// Everything that opens ways, or compares them with the cluster, takes the application from
// InForce. What a person took out of the spec is never in there, whatever the status says.
package opening

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Content is the part of a spec that needs approval to grow.
type Content struct {
	Policy  choristerv1alpha1.ApplicationPolicy `json:"policy"`
	Domains []choristerv1alpha1.DomainSpec      `json:"domains,omitempty"`
	Links   []choristerv1alpha1.LinkSpec        `json:"links,omitempty"`
	// Left are the domains that somebody took out, with their sensitivity, while their namespaces
	// may be there. One that comes back is still as sensitive as it was. chorister forgets it when the namespace is gone.
	Left []choristerv1alpha1.DomainSpec `json:"left,omitempty"`
}

// Approved returns what is in force once somebody approved all that app wants.
func Approved(app *choristerv1alpha1.ChoApplication) Content {
	counts, _ := Counts(app)
	content := Wanted(app)
	content.Left = counts.Left
	return content
}

// Text returns the content as it is approved and sealed.
func (c Content) Text() string {
	data, _ := json.Marshal(c) // plain values can't fail
	return string(data)
}

// Wanted returns what the spec of app asks for.
func Wanted(app *choristerv1alpha1.ChoApplication) Content {
	spec := app.Spec.DeepCopy()
	content := Content{Links: spec.Links, Policy: choristerv1alpha1.ApplicationPolicy{
		Compliance: spec.Policy.Compliance, Promotion: spec.Policy.Promotion, Network: spec.Policy.Network}}
	for _, d := range spec.Domains {
		content.Domains = append(content.Domains, choristerv1alpha1.DomainSpec{
			Name: d.Name, Sensitivity: d.Sensitivity, Consumes: d.Consumes, Supplies: d.Supplies})
	}
	return content
}

// generation is the one that the spec of app got with its last change. A deletion counts one up, too.
func generation(app *choristerv1alpha1.ChoApplication) int64 {
	if !app.DeletionTimestamp.IsZero() {
		return app.Generation - 1
	}
	return app.Generation
}

func parts(app *choristerv1alpha1.ChoApplication, in *choristerv1alpha1.InForce) []string {
	since := ""
	if in.Since != nil {
		since = strconv.FormatInt(in.Since.Unix(), 10)
	}
	approvers, _ := json.Marshal(in.ApprovedBy)
	return []string{"in force", strconv.FormatInt(in.Refused, 10), string(app.UID), app.Namespace, app.Name, in.Spec, strconv.FormatInt(in.Generation, 10), in.Request, string(approvers), since}
}

// Seal puts the seal on in, which app is about to get.
func Seal(app *choristerv1alpha1.ChoApplication, in *choristerv1alpha1.InForce) error {
	if in.Seal = vouch.Seal(parts(app, in)...); in.Seal == "" {
		return fmt.Errorf("there is no key for the seal on what is in force")
	}
	return nil
}

// Broken tells whether app has something in force that chorister didn't put there. Then nothing
// of it counts.
func Broken(app *choristerv1alpha1.ChoApplication) bool {
	if app.Status.InForce == nil {
		t, good := trailOf(app, true) // Something was in force, and somebody took it out of the status.
		return good && t.Kept.hasWays()
	}
	return !vouch.Good(app.Status.InForce.Seal, parts(app, app.Status.InForce)...)
}

// InForce returns app with the spec that counts: what is in force and still wanted. The rest of
// the spec, which opens nothing, is as somebody wrote it.
func InForce(app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication {
	return inForce(app, !Broken(app))
}

// InForceUnverified is InForce for a program that doesn't have the key, like the command line. It
// can't tell whether the seal is good. The controller can, and closes what has a bad one.
func InForceUnverified(app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication {
	return inForce(app, true)
}

func inForce(app *choristerv1alpha1.ChoApplication, sealed bool) *choristerv1alpha1.ChoApplication {
	app, _ = Within(app, standing(app, sealed).content)
	return app
}

// Within returns app with what of its spec counts if only approved is, and what is missing for the rest.
func Within(app *choristerv1alpha1.ChoApplication, approved Content) (*choristerv1alpha1.ChoApplication, []choristerv1alpha1.Opening) {
	counts, missing := both(app.Name, Wanted(app), approved)
	app = app.DeepCopy()
	app.Spec.Links = counts.Links
	for i := range counts.Domains {
		d := &app.Spec.Domains[i]
		d.Sensitivity, d.Consumes, d.Supplies = counts.Domains[i].Sensitivity, counts.Domains[i].Consumes, counts.Domains[i].Supplies
	}
	app.Spec.Policy.Compliance = counts.Policy.Compliance
	app.Spec.Policy.Promotion = counts.Policy.Promotion
	app.Spec.Policy.Network = counts.Policy.Network
	return app, missing
}

// InForceAll does it for all of apps.
func InForceAll(apps []choristerv1alpha1.ChoApplication, inForce func(*choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication) []choristerv1alpha1.ChoApplication {
	all := make([]choristerv1alpha1.ChoApplication, len(apps))
	for i := range apps {
		all[i] = *inForce(&apps[i])
	}
	return all
}

// Counts returns what is in force of what app wants, and in plain words what is missing for the
// rest. Without anything missing, InForce returns the spec as it is.
func Counts(app *choristerv1alpha1.ChoApplication) (Content, []choristerv1alpha1.Opening) {
	return both(app.Name, Wanted(app), standing(app, !Broken(app)).content)
}

// Missing is what Counts says is missing.
func Missing(app *choristerv1alpha1.ChoApplication) []choristerv1alpha1.Opening {
	_, missing := Counts(app)
	return missing
}

// MissingUnverified is Missing for a program that doesn't have the key, as in InForceUnverified.
func MissingUnverified(app *choristerv1alpha1.ChoApplication) []choristerv1alpha1.Opening {
	_, missing := both(app.Name, Wanted(app), standing(app, true).content)
	return missing
}

// Request returns what has to be approved of app. It opens nothing if nothing is missing. More
// people may read it than the application, and the audit log keeps it, so no secret is in it. The
// checksum is of all, but with the key: nobody can try out with it what is hidden.
func Request(app *choristerv1alpha1.ChoApplication) choristerv1alpha1.ChoOpeningRequestSpec {
	wanted := Wanted(app).Text()
	return choristerv1alpha1.ChoOpeningRequestSpec{Application: app.Name, Opens: Missing(app), Wanted: redact.Text(wanted), Checksum: vouch.Seal("wanted", wanted)}
}

// IsServiceAccount tells whether user is no person.
func IsServiceAccount(user string) bool { return strings.HasPrefix(user, "system:serviceaccount:") }

// Remarks says what an approver of what app wants should know, or nothing.
func Remarks(app *choristerv1alpha1.ChoApplication) string {
	var remarks []string
	authors, _ := Authors(app)
	for _, author := range authors {
		if IsServiceAccount(author) {
			remarks = append(remarks, WrittenByAccount(author))
		}
	}
	wanted, rules := app.Spec.Policy.Promotion.AllowedRoles, InForce(app).Spec.Policy.Promotion.AllowedRoles
	if len(rules) > 0 && !slices.ContainsFunc(wanted, func(role string) bool { return slices.Contains(rules, role) }) {
		remarks = append(remarks, fmt.Sprintf("None of the roles that %s wants for approvals (%s) is approved yet, so those from before approve: %s.",
			app.Name, strings.Join(wanted, ", "), strings.Join(rules, ", ")))
	}
	return strings.Join(remarks, " ")
}

// WrittenByAccount says what chorister can't know if a service account wrote something.
func WrittenByAccount(account string) string {
	return fmt.Sprintf("Written by the service account %s: chorister can't tell whether the approver wrote it.", account)
}

// UnknownAuthors says what to do if Authors doesn't know them all.
func UnknownAuthors(app *choristerv1alpha1.ChoApplication) string {
	return fmt.Sprintf("chorister doesn't know everybody who changed application %q since the last approval, so nobody counts as somebody else. "+
		"Take out of it what isn't in force, wait until the condition %s is True, and declare it again", app.Name, Condition)
}

// Condition of a ChoApplication says whether everything it wants to open is approved.
const Condition = "OpeningsApproved"
