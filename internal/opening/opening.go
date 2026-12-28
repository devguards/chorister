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
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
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
	// Approvers is how many people had to approve when somebody approved the last time, or 0 if nobody ever
	// did. The policy can ask for more since then: that takes nobody's approval.
	Approvers int `json:"approvers,omitempty"`
	// Others has the UID of each other application that a way leads to or comes from. The ways are approved for these.
	Others map[string]string `json:"others,omitempty"`
}

// Approved returns what is in force once somebody approved all that app wants.
func Approved(app *choristerv1alpha1.ChoApplication) Content {
	counts, _ := Counts(app)
	content := AllOf(app)
	content.Left = counts.Left
	if in := app.Status.InForce; in != nil {
		others := make(map[string]string, len(in.Others))
		for _, other := range in.Others {
			others[other.Name] = other.UID
		}
		content.approve(others)
	}
	return content
}

// AllOf returns what counts of app if somebody approved the whole spec.
func AllOf(app *choristerv1alpha1.ChoApplication) Content {
	content := Wanted(app)
	content.Approvers = max(content.Policy.Promotion.RequiredApprovers, 1)
	return content
}

// Kept returns what of c is still wanted by app.
func (c Content) Kept(app *choristerv1alpha1.ChoApplication) Content {
	counts, _ := both(app.Name, Wanted(app), c)
	return counts
}

// And returns what is in force by both c and other, of the same application.
func (c Content) And(app string, other Content) Content {
	counts, _ := both(app, c, other)
	return counts
}

// Closes returns in words what is in force of before and isn't any more once somebody makes after of it, also if they
// declare it again later. It isn't about rules: to make one stricter closes nothing. Of very many or very long ones, it
// names the first of each domain, and the others by their number.
func Closes(before, after *choristerv1alpha1.ChoApplication) (closed []string) {
	was := compare(before.Name, Wanted(before), standing(before, !Broken(before)).content, onlyCounts).counts
	c := compare(after.Name, Wanted(after), was, onlyCounts)
	if c.full {
		return nil // TryNote refuses this change, so nothing closes.
	}
	kept := c.counts
	was.Policy.Compliance, was.Policy.Promotion = kept.Policy.Compliance, kept.Policy.Promotion
	sensitivity := make(map[string]string, len(was.Domains))
	for _, d := range slices.Concat(kept.Domains, kept.Left) {
		sensitivity[d.Name] = d.Sensitivity
	}
	for i := range was.Domains {
		if now, there := sensitivity[was.Domains[i].Name]; there {
			was.Domains[i].Sensitivity = now
		}
	}
	c = compare(before.Name, was, kept, onlyMissing)
	for _, way := range c.firstOfEach(maxTexts) {
		text, _, _ := strings.Cut(way.Text, ". ") // What follows helps who has to approve it.
		closed = append(closed, text)
	}
	if more := len(c.frames) + c.unnamed - len(closed); more > 0 {
		closed = append(closed, fmt.Sprintf("%d more ways", more))
	}
	return closed
}

// Needed returns how many people have to approve what app wants, if c is in force. Whoever may edit an
// application can ask for 1000. To take that back, as many are enough as people approved the last time:
// otherwise nobody could ever do it. It still takes them, because somebody may have asked for more with a reason.
func (c Content) Needed(app *choristerv1alpha1.ChoApplication) int {
	if app.Spec.Policy.Promotion.RequiredApprovers < c.Policy.Promotion.RequiredApprovers {
		return max(c.Approvers, 1)
	}
	return max(c.Policy.Promotion.RequiredApprovers, 1)
}

// Approvers returns how many people have to approve what app wants to open.
func Approvers(app *choristerv1alpha1.ChoApplication) int {
	counts, _ := Counts(app)
	return counts.Needed(app)
}

// Text returns the content as it is approved and sealed.
func (c Content) Text() string {
	data, _ := json.Marshal(c) // plain values can't fail
	return string(data)
}

// Parse returns the content that Text made text of.
func Parse(text string) (c Content, err error) {
	err = json.Unmarshal([]byte(text), &c)
	return c, err
}

// UnmarshalJSON leaves out each link that was approved with auth. An older version of chorister knew that field and kept
// such a link closed. Read without it, the link would look like an open one that somebody approved.
func (c *Content) UnmarshalJSON(data []byte) error {
	type plain Content // without this method
	if err := json.Unmarshal(data, (*plain)(c)); err != nil {
		return err
	}
	asked, err := AskedForLogin(data)
	c.Links = slices.DeleteFunc(c.Links, func(link choristerv1alpha1.LinkSpec) bool { return asked[link.Name] })
	if len(c.Links) == 0 {
		c.Links = nil
	}
	return err
}

// AskedForLogin returns the names of the links with auth in the JSON of a spec, or of a Content.
func AskedForLogin(data []byte) (map[string]bool, error) {
	var with struct {
		Links []struct {
			Name string           `json:"name"`
			Auth *json.RawMessage `json:"auth"`
		} `json:"links"`
	}
	err := json.Unmarshal(data, &with)
	names := map[string]bool{}
	for _, link := range with.Links {
		if link.Auth != nil {
			names[link.Name] = true
		}
	}
	return names, err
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

func parts(app *choristerv1alpha1.ChoApplication, in *choristerv1alpha1.InForce) vouch.Parts {
	since := ""
	if in.Since != nil {
		since = strconv.FormatInt(in.Since.Unix(), 10)
	}
	approvers, _ := json.Marshal(in.ApprovedBy)
	others, _ := json.Marshal(in.Others)
	return vouch.Parts{{"in force", strconv.FormatInt(in.Refused, 10), string(app.UID), app.Namespace, app.Name, in.Spec, strconv.FormatInt(in.Generation, 10), in.Request, string(approvers), since, string(others)}}
}

// Seal puts the seal on in, which app is about to get.
func Seal(app *choristerv1alpha1.ChoApplication, in *choristerv1alpha1.InForce) error {
	if in.Seal = vouch.Seal(parts(app, in)); in.Seal == "" {
		return redact.Errorf("there is no key for the seal on what is in force")
	}
	return nil
}

// Broken tells whether nothing trustworthy says what of app is in force. Then nothing of it counts.
// Only the first version of an application needs nobody's word for that. For each later one, chorister
// said so in the status, or the webhook noted what was kept.
func Broken(app *choristerv1alpha1.ChoApplication) bool {
	in := app.Status.InForce
	t, noted := trailOf(app, true)
	noted = noted || generation(app) <= 1
	if in == nil { // Maybe chorister hasn't looked yet, and maybe somebody took it out of the status.
		return !noted || t.Kept.hasWays()
	}
	return !vouch.Good(in.Seal, parts(app, in)) || !noted && in.Generation != generation(app) && in.Refused < generation(app)
}

// OfLater tells whether a seal on what is in force of app, or on the note about the last changes, says that it is by
// a later version of chorister. Then this one can't check it.
func OfLater(app *choristerv1alpha1.ChoApplication) bool {
	seal, parts := laterSeal(app)
	return vouch.NamesLater(seal, parts)
}

// laterSeal returns the seal that OfLater is about, or else the one on what is in force.
func laterSeal(app *choristerv1alpha1.ChoApplication) (string, vouch.Parts) {
	if t, ok := trailOf(app, false); ok && vouch.NamesLater(t.Seal, t.parts(app)) {
		return t.Seal, t.parts(app)
	}
	if in := app.Status.InForce; in != nil {
		return in.Seal, parts(app, in)
	}
	return "", nil
}

// WhyBroken says what it can mean that app is Broken.
func WhyBroken(app *choristerv1alpha1.ChoApplication) string {
	seal, parts := laterSeal(app)
	return vouch.NoSeal(time.Now(), seal, parts)
}

// Again returns what was in force of app before an older version of chorister refused it, if all its seals are good for
// this one, and nobody changed the spec or approved anything since the refusal. Else it returns nil. Whoever writes
// something else there gets no further than with the same thing in status.inForce: the same check decides.
func Again(app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.InForce {
	in, before := app.Status.InForce, app.Status.InForceOfLater
	if in == nil || before == nil || in.Refused == 0 || in.Refused != generation(app) {
		return nil
	}
	was := app.DeepCopy()
	was.Status.InForce = before.DeepCopy()
	if Broken(was) {
		return nil
	}
	return was.Status.InForce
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
	return request(app, Missing(app))
}

func request(app *choristerv1alpha1.ChoApplication, opens []choristerv1alpha1.Opening) choristerv1alpha1.ChoOpeningRequestSpec {
	wanted := Wanted(app).Text()
	return choristerv1alpha1.ChoOpeningRequestSpec{Application: app.Name, Opens: opens, Wanted: redact.Text(wanted), Checksum: vouch.Checksum("wanted", wanted)}
}

// IsServiceAccount tells whether user is no person.
func IsServiceAccount(user string) bool { return strings.HasPrefix(user, "system:serviceaccount:") }

// Some joins the first of texts, each shortened, and says how many more there are. Everything that goes into a status
// and whose number or length somebody else decides needs it: a status that is too big can't be saved, and then
// nothing goes on for the application.
func Some(texts []string, between string) string {
	const most, longest = 10, 1000
	some := redact.Items(texts[:min(len(texts), most)]) // before anything is cut
	for i, text := range some {
		if runes := []rune(text); len(runes) > longest {
			some[i] = redact.Sprintf("%s... (%d characters more)", string(runes[:longest]), len(runes)-longest)
		}
	}
	text := redact.Join(some, between)
	if len(texts) > most {
		text += redact.Sprintf(" and %d more", len(texts)-most)
	}
	return text
}

// Remarks says what an approver of what app wants should know, or nothing.
func Remarks(app *choristerv1alpha1.ChoApplication) string {
	var remarks, accounts []string
	authors, _ := Authors(app)
	for _, author := range authors {
		if IsServiceAccount(author) {
			accounts = append(accounts, WrittenByAccount(author))
		}
	}
	if len(accounts) > 0 {
		remarks = append(remarks, Some(accounts, " "))
	}
	if in := app.Status.InForce; in != nil && in.Refused > 0 { // Until the next approval.
		remarks = append(remarks, redact.Sprintf("chorister doesn't know what was approved for %s before its generation %d, because its webhooks were off, or its record was changed, or its key is new. "+
			"So it asks for all of it again, and took the strictest rules where nothing trustworthy says which ones held.", app.Name, in.Refused))
	}
	if needed, holds := Approvers(app), InForce(app).Spec.Policy.Promotion.RequiredApprovers; needed < holds {
		remarks = append(remarks, redact.Sprintf("%s asks for %d approvals since somebody raised that, which took nobody's approval. To lower it, as many are enough as before: %d.", app.Name, holds, needed))
	}
	for _, other := range Replaced(app) {
		remarks = append(remarks, other.Reason())
	}
	others := map[string][]string{}
	for author, name := range ChangedOther(app) {
		others[name] = append(others[name], author)
	}
	for _, name := range slices.Sorted(maps.Keys(others)) {
		slices.Sort(others[name])
		remarks = append(remarks, redact.Sprintf("%s made or changed %s and can't approve this.", Some(others[name], ", "), name))
	}
	for _, name := range Wanted(app).names() {
		if in := app.Status.InForce; in == nil || !slices.ContainsFunc(in.Others, func(o choristerv1alpha1.OtherApplication) bool { return o.Name == name }) {
			remarks = append(remarks, redact.Sprintf("There is no application %s yet. As soon as there is one, chorister asks again: an approval is for an application that is there, and not for its name.", name))
		}
	}
	wanted, rules := app.Spec.Policy.Promotion.AllowedRoles, InForce(app).Spec.Policy.Promotion.AllowedRoles
	if len(rules) > 0 && !slices.ContainsFunc(wanted, func(role string) bool { return slices.Contains(rules, role) }) {
		remarks = append(remarks, redact.Sprintf("None of the roles that %s wants for approvals (%s) is approved yet, so those from before approve: %s.",
			app.Name, redact.Join(wanted, ", "), redact.Join(rules, ", ")))
	}
	return redact.Join(remarks, " ")
}

// WrittenByAccount says what chorister can't know if a service account wrote something.
func WrittenByAccount(account string) string {
	return redact.Sprintf("Written by the service account %s: chorister can't tell whether the approver wrote it.", account)
}

// UnknownAuthors says what to do if Authors doesn't know them all. Whoever reads it can't see the
// next refusal coming, so it names everything that the way out takes.
func UnknownAuthors(app *choristerv1alpha1.ChoApplication) string {
	stricter, expires := stricterRules(app)
	rules := InForce(app).Spec.Policy.Promotion
	who := redact.Sprintf("%d people", rules.RequiredApprovers)
	if rules.RequiredApprovers <= 1 {
		who = "1 person"
	}
	text := redact.Sprintf("chorister doesn't know everybody who changed application %q since the last approval, so nobody counts as somebody else, and nobody can approve this request. "+
		"Save what %s declares. Take out of it what isn't in force%s, wait until the condition %s is True, and declare it again. That makes a new request. "+
		"To approve it takes %s with the role %s who didn't change %s", app.Name, app.Name, stricter, Condition, who, redact.Join(rules.AllowedRoles, " or "), app.Name)
	if app.Status.InForceOfLater != nil {
		text = redact.Sprintf("A later version of chorister may have sealed what was approved, and this one can't check that. If an older version was installed before this, "+
			"install the later one again and change nothing in %s until then: what was open then counts again without an approval. What still waited then has lost the approvals that it had, and needs all of them again. Otherwise: ", app.Name) + text
	}
	if expires {
		text += ". Their ChoDomainMemberships need an expiresAt, as a restricted domain or a regulated application asks for one"
	}
	return text
}

// stricterRules names the rules in force that app doesn't declare, with the values to declare. expires
// tells whether a membership in one of its domains needs an end, also if app declares by now what asks for that.
func stricterRules(app *choristerv1alpha1.ChoApplication) (text string, expires bool) {
	inForce := InForce(app)
	wanted, counts := app.Spec, inForce.Spec
	var set []string
	if counts.Policy.Compliance != wanted.Policy.Compliance {
		set = append(set, "compliance: "+counts.Policy.Compliance)
	}
	rules, asked := counts.Policy.Promotion, wanted.Policy.Promotion
	if rules.RequiredApprovers != asked.RequiredApprovers {
		set = append(set, redact.Sprintf("requiredApprovers: %d", rules.RequiredApprovers))
	}
	if !slices.Equal(rules.AllowedRoles, asked.AllowedRoles) {
		set = append(set, "allowedRoles: ["+redact.Join(rules.AllowedRoles, ", ")+"]")
	}
	if rules.RequireSecurityScan != asked.RequireSecurityScan {
		set = append(set, "requireSecurityScan: true")
	}
	for i, d := range counts.Domains {
		expires = expires || validation.EndRequired(inForce, d.Name) != ""
		if d.Sensitivity != wanted.Domains[i].Sensitivity {
			set = append(set, redact.Sprintf("sensitivity: %s for %s", d.Sensitivity, d.Name))
		}
	}
	if len(set) == 0 {
		return "", expires
	}
	return " and declare the rules that are (" + redact.Join(set, ", ") + ")", expires
}

// Condition of a ChoApplication says whether everything it wants to open is approved.
const Condition = "OpeningsApproved"
