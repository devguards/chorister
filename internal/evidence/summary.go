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

package evidence

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/report"
)

const (
	// maxEvents is how many events the summary shows. The file has them all.
	maxEvents = 200
	// maxDetails is about how much of the details of an event it shows.
	maxDetails = 120

	none = "-"

	// actorUnknown is the detail of an event that nobody knows who caused.
	actorUnknown = "actorUnknown"
	// untilUnknown is the detail of an event that nobody knows since when something is over.
	untilUnknown = "untilUnknown"
	// actorNobody is the actor of an event if nobody knows who it was.
	actorNobody = "unknown"
)

// summary writes Markdown. Whatever comes from the cluster has to go through text.
type summary struct {
	strings.Builder
	m *Manifest
	c *content
	d *decisions
	f *findings
	// life says whether the application was deleted, and which others had its name.
	life lifetime
	// differences are what the audit log says about access that wasn't as declared.
	differences []*difference
	// strays are the network policies of others, those that are gone too.
	strays []stray
	// lines are those that are missing in the log, see gaps.
	lines []audit.Gap
	// all are the events of the log, and past those of history. It takes long to put them together, and much asks for them.
	all, past []audit.Record
	// asked are the requests of history, made what authorships returns, and basics what they are found by.
	asked  []*loggedRequest
	made   []*authorship
	basics *basis
	// chain is what the check of the log found, see checked.
	chain *audit.ChainReport
	// notes are what lines of the table of links have in common.
	notes []string
}

// render makes the summary from the other files and nothing else, so that anybody can
// make it again and compare.
func render(m *Manifest, files map[string][]byte) ([]byte, error) {
	c, err := read(files)
	if err != nil {
		return nil, err
	}
	s := newSummary(m, c)
	s.head()
	s.findingsSection()
	s.accessSection()
	s.promotionSection()
	s.membershipSection()
	s.scanSection()
	s.complianceSection()
	s.logSection()
	s.timesSection()
	s.beforeSection()
	s.about()
	s.howToCheck()
	return []byte(s.String()), nil
}

// checked returns what the check of the log found. It reads every line, so it is done once.
func (s *summary) checked() *audit.ChainReport {
	if s.chain == nil {
		s.chain = s.c.log.Verify()
	}
	return s.chain
}

func newSummary(m *Manifest, c *content) *summary {
	s := &summary{m: m, c: c}
	s.life = s.lifetime()
	if c.log != nil {
		s.all, s.past = c.log.Records(), s.history()
	}
	s.d = s.decisions()
	s.f = s.find()
	return s
}

func (s *summary) line(format string, args ...any) { _, _ = fmt.Fprintf(s, format+"\n", args...) }

// text makes a value safe to put into Markdown: people choose names and messages, and
// one of them must not be able to look like a finding or a heading.
func text(value string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`, "*", `\*`, "`", "\\`", "&", "&amp;").
		Replace(report.SafeText(value))
}

func safe(values []string) []string {
	safe := make([]string, len(values))
	for i := range values {
		safe[i] = text(values[i])
	}
	return safe
}

func texts(values []string) string {
	if len(values) == 0 {
		return none
	}
	return strings.Join(safe(values), "; ")
}

var digest = regexp.MustCompile("(@sha256:[0-9a-f]{12})[0-9a-f]{52}")

// short leaves enough of the checksums of images to tell them apart.
func short(value string) string { return digest.ReplaceAllString(value, "$1") }

// countPlaces counts names like "kube-system/etcd-a on a" by the part before the slash.
func countPlaces(names []string) string {
	count := map[string]int{}
	for _, name := range names {
		place, _, _ := strings.Cut(name, "/")
		count[place]++
	}
	all := make([]string, 0, len(count))
	for _, place := range slices.Sorted(maps.Keys(count)) {
		all = append(all, fmt.Sprintf("%d in %s", count[place], place))
	}
	return strings.Join(all, ", ")
}

func at(t time.Time) string {
	if t.IsZero() {
		return none
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func when(t *metav1.Time) string {
	if t == nil {
		return none
	}
	return at(t.Time)
}

// table writes a table. The cells have to be safe already.
func (s *summary) table(headers []string, rows [][]string) {
	s.line("| %s |", strings.Join(headers, " | "))
	s.line("|%s", strings.Repeat("---|", len(headers)))
	for _, row := range rows {
		for i := range row {
			if row[i] == "" {
				row[i] = none
			}
		}
		s.line("| %s |", strings.Join(row, " | "))
	}
	s.line("")
}

func (s *summary) list(items []string) {
	for _, item := range items {
		s.line("- %s", item)
	}
	s.line("")
}

// section starts a section and says whether there is something to write.
func (s *summary) section(title, file string, present bool) bool {
	s.line("## %s\n", title)
	if !present && s.m.Deleted != nil {
		s.line("The application is gone, and only the cluster could show this while it was there. Nothing can be shown here any more, and nobody looked at it for this bundle.\n")
		return false
	}
	if !present {
		s.line("Could not be collected, see the top. Nothing is known here.\n")
		return false
	}
	s.line("From `%s`.\n", file)
	return true
}

func (s *summary) head() {
	if s.m.Deleted != nil {
		s.line("# Evidence for the application %s, which was deleted\n", text(s.m.Application))
		s.sayDeleted()
	} else {
		s.line("# Evidence for the application %s\n", text(s.m.Application))
		s.line("%s\n", s.f.verdict())
		s.sayLinks()
	}
	s.sayLimits()
	s.sayChanges()
	s.sayBefore()
	s.line("Collected at %s by %s. All times are UTC.\n", at(s.m.CollectedAt), text(s.m.CollectedBy))
	s.line("- What happened: from %s to %s.", at(s.m.Period.From), at(s.m.Period.To))
	if made := s.madeAt(); made.After(s.m.Period.From) {
		s.line("- The application was made at %s, so there is nothing about it from before. Entries from before are about the cluster.", at(made))
	}
	if s.m.Deleted == nil {
		s.line("- Everything else: as it was at the time of collection, not over the whole period.")
	} else if l := s.life.life; l != nil && l.created != nil {
		s.line("- The application was made at %s by %s (event %s).", at(l.created.Timestamp), text(l.created.Actor), numberOf(l.created))
	}
	s.line("- Cluster: `%s`. Made by chorister %s.", text(s.m.Cluster), text(s.m.Tool))
	s.line("- **This bundle holds personal data**: names and addresses of people who asked, approved or have access. Pass it on with care.\n")
	s.line("An application is divided into domains, and nothing gets from one to another unless it is declared. " +
		"A sandbox is a closed place of one person for trying things out, and it begins empty. A pod is a running program. " +
		"A network policy is a rule that opens or closes paths between pods, and a RoleBinding gives somebody rights.\n")
	s.line("Part 1 is the result. The other parts are for looking things up, and each says which file it is from.\n")
	app := text(s.m.Application)
	s.line("In names of places, `%s-x` is the domain x of this application, `%s-x-sandbox-y` is its sandbox y, and what follows a slash is one program there. "+
		"Other names are other parts of the cluster or outside it.\n", app, app)
}

// madeAt is when the application that is there now was made, or zero.
func (s *summary) madeAt() time.Time {
	if s.m.Deleted != nil || s.c.declared == nil {
		return time.Time{}
	}
	return s.c.declared.Application.CreationTimestamp.Time
}

// beforeIt says whether something that was over at a time can't have been about this application, because
// nothing of it was there yet.
func (s *summary) beforeIt(over time.Time) bool { return !over.IsZero() && over.Before(s.life.began) }

// notRecordedBefore is the time that the audit log says nothing about the application before, or zero
// if it goes back far enough.
func (s *summary) notRecordedBefore() time.Time {
	made := s.madeAt()
	for _, l := range allLives(s.c.log, s.m.Application) {
		if l.created != nil && l.deleted == nil {
			return time.Time{} // It has the beginning.
		}
	}
	if from := s.logFrom(); from.After(s.c.log.From) && from.After(made) {
		return from
	}
	return time.Time{}
}

// sayLinks answers what the bundle is collected for: whether only declared links were open. It says yes only
// for what somebody compared.
func (s *summary) sayLinks() {
	s.line("Were only declared links open?\n")
	is := func(want rank) func(finding) bool { return func(f finding) bool { return f.rank == want } }
	about := func(part string) bool {
		return slices.ContainsFunc(s.f.unknown, func(f finding) bool { return slices.Contains(f.look, part) })
	}
	now := "**yes**, going by the network policies."
	if m := s.c.access; m == nil {
		now = "**not known**, because " + accessFile + " is missing."
	} else {
		open := 0
		for i := range m.Rows {
			if m.Rows[i].Verdict == access.NotDeclared {
				open++
			}
		}
		if open > 0 {
			now = "**no**."
			if ways := openWays(s.f.holds, s.m.CollectedAt); ways != "" {
				now += " " + ways + "."
			}
			now += fmt.Sprintf(" Part 2 has %s open and that nobody declared.", number(open, "path that is", "paths that are"))
		} else if about("part 2") || slices.ContainsFunc(s.f.holds, is(pathOpen)) {
			now = "**not known for everything**. Nothing was found open that nobody declared, but part 1 has what could not be checked."
		}
	}
	s.line("- When this was collected: %s", now)

	if s.c.log == nil {
		s.line("- In the period: **not known**, because the audit log is missing.\n")
		return
	}
	var gaps []string
	if from := s.notRecordedBefore(); !from.IsZero() {
		gaps = append(gaps, "the time before "+at(from)+", when the audit log begins")
	}
	if slices.ContainsFunc(s.f.holds, is(logBroken)) || slices.ContainsFunc(s.discarded(), func(r hole) bool { return !s.beforeIt(r.until) }) {
		gaps = append(gaps, "what is missing in the audit log")
	}
	if slices.ContainsFunc(slices.Concat(s.f.holds, s.f.ended), is(rulesOff)) || s.fails(report.AdmissionRulesControl) {
		gaps = append(gaps, "the time when the rules that let only chorister change the network were not all in force")
	}
	if slices.ContainsFunc(slices.Concat(s.f.holds, s.f.ended), is(hindered)) || s.lacksRights() {
		gaps = append(gaps, "the time when chorister didn't have all of its rights")
	}
	unknown := func(title string) bool {
		return slices.ContainsFunc(s.f.unknown, func(f finding) bool { return f.title == title })
	}
	if unknown(wasAway) {
		gaps = append(gaps, "the time when chorister was away")
	}
	if unknown(stillLooks) {
		gaps = append(gaps, "the time when chorister didn't look after the application")
	}
	if slices.ContainsFunc(s.differences, func(d *difference) bool {
		return d.verdict == access.Unknown && (d.end == nil || !s.beforeIt(d.end.Timestamp))
	}) {
		gaps = append(gaps, "the time when chorister couldn't check every path")
	}
	nobody := ""
	if len(gaps) > 0 {
		nobody = "nobody can say it for " + strings.Join(gaps, ", nor for ")
	}
	period := "**yes**, as far as chorister recorded."
	if slices.ContainsFunc(slices.Concat(s.f.holds, s.f.ended), is(pathOpen)) {
		period = "**not all the time**."
		if ways := openWays(s.f.ended, s.m.CollectedAt); ways != "" {
			period += " Open for a while: " + ways + "."
		}
		if period += " Part 1 names what was or could be open, and when."; nobody != "" {
			period += " Beyond that " + nobody + "."
		}
	} else if nobody != "" {
		period = "chorister recorded nothing else, but " + nobody + "."
	}
	if len(s.f.earlier) > 0 {
		period += " The application was made at " + at(s.madeAt()) + fmt.Sprintf(". What was wrong or not known in the cluster before that is listed apart in part %d, because nothing of this application was there yet.", s.partBefore())
	}
	s.line("- In the period: %s\n", period)
}

// openWays names the open paths among these findings that nobody declared, and for how long each was open.
func openWays(all []finding, collected time.Time) string {
	var ways []string
	for _, f := range all {
		for _, one := range append([]finding{f}, f.times...) {
			if one.path == "" {
				continue
			}
			way, until := text(one.path), one.until
			switch {
			case one.from.IsZero() && until.IsZero():
				way += ", nobody knows since when"
			case one.from.IsZero():
				way += ", until " + at(until)
			case until.IsZero():
				way += ", since " + at(one.from) + ", for " + duration(collected.Sub(one.from).Truncate(time.Second)) + " so far"
			default:
				way += ", from " + at(one.from) + " to " + after(one.from, until) + ", for " + duration(until.Sub(one.from).Truncate(time.Second))
			}
			ways = append(ways, way)
		}
	}
	const most = 3
	if len(ways) > most {
		return strings.Join(ways[:most], "; ") + fmt.Sprintf("; and %d more", len(ways)-most)
	}
	return strings.Join(ways, "; ")
}

// sayLimits says what "as far as chorister recorded" is worth, and what no bundle has.
func (s *summary) sayLimits() {
	s.line("How often chorister looks: while it runs, it compares what is open with what is declared about once a minute, in a very large cluster less often, " +
		"and records a difference that it finds twice in a row, so one that was over within two minutes can be missing here, " +
		"unless it came from a network policy that somebody else made or changed: those it records at once.\n")
	before := "anything from before the period"
	if s.c.log != nil && len(s.c.log.Earlier) > 0 {
		before += ", except what was still wrong, who had access and what was declared when it began"
	}
	s.line("What this bundle can't show: who used a path, whether the cluster told the truth, what administrators did past chorister unless an event says so, "+
		"and %s. Nor who read a Secret (the login of a database, for instance) or used `kubectl exec`: "+
		"look for that in the audit log of the Kubernetes API server, if it is on.\n", before)
}

// fails tells whether a check has no good result.
func (s *summary) fails(check string) bool {
	return s.c.compliance != nil && slices.ContainsFunc(s.c.compliance.Checks, func(c report.ComplianceCheck) bool {
		return c.ControlID == check && c.Status != report.CheckPass
	})
}

// lacksRights tells whether chorister lacked rights when this was collected, or nobody could look.
func (s *summary) lacksRights() bool {
	return s.c.compliance != nil && slices.ContainsFunc(s.c.compliance.Checks, func(c report.ComplianceCheck) bool {
		return c.ControlID == report.OwnProtectionControl && (c.Status == report.CheckUnknown || c.Status == report.CheckFail && strings.Contains(c.Reason(), "chorister can't"))
	})
}

func scanned(r *choristerv1alpha1.ChoVulnerabilityReport) bool {
	return r.Status.ScannedAt != nil && slices.Contains([]string{"Clean", "Passed", "FindingsPresent", "Blocked"}, r.Status.Phase)
}

func number(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func ports(r *access.Row) string {
	if r.Ports == "everything" {
		return "any port"
	}
	return r.Ports
}

func portsText(r *access.Row) string {
	if len(r.Only) > 0 {
		return text(ports(r)) + " (only " + texts(r.Only) + ")"
	}
	return text(ports(r))
}

func (s *summary) accessSection() {
	s.accessNow()
	s.encryptionSection()
	s.linksSection()
}

func (s *summary) accessNow() {
	if !s.section("2. Who can reach what", accessFile, s.c.access != nil) {
		return
	}
	m := s.c.access
	s.line("Every path that is open or declared, into, out of and inside the application. What is not in these tables is closed. " +
		"This is what the network policies allow. It says nothing about who used a path.\n")
	s.pathTables(m)
	if len(m.NotAgreed) > 0 {
		s.line("Asked for by one side only, or not valid, so not open:\n")
		s.list(safe(m.NotAgreed))
	}
	if len(m.OnNodeNetwork) > 0 {
		s.line("These programs use the network of the machine they run on. No network policy applies to them, and each reaches every pod on that machine. "+
			"Those in kube-system usually belong to the cluster itself. There are %s, and the file has their names.\n", text(countPlaces(m.OnNodeNetwork)))
	}
	if len(m.Notes) > 0 {
		s.line("To know when reading this:\n")
		s.list(safe(m.Notes))
	}
	if d := s.c.declared; d != nil {
		for _, domain := range d.Application.Spec.Domains {
			if d.Application.IsIsolated(domain.Name) {
				who := "The audit log doesn't say who did it."
				if s.isolatedBy(domain.Name) != nil {
					who = "The audit log says who did it."
				}
				s.line("Domain %s is isolated: somebody cut it off on purpose from everything outside it. Its own programs still reach each other, as the tables say. %s\n", text(domain.Name), who)
			}
		}
	}
}

func (s *summary) promotionSection() {
	if s.m.Deleted != nil && s.c.log != nil {
		s.loggedPromotions()
		return
	}
	if !s.section("3. Who approved changes to production", promotionsFile, s.c.promotions != nil) {
		return
	}
	s.line("What runs in production changes only by a promotion: somebody asks to copy a sandbox there, and others approve. " + linkApproval +
		"These are all requests that still exist, also older ones. Requests that were deleted are only in the audit log.\n")
	if d := s.c.declared; d != nil {
		rule := opening.InForceUnverified(&d.Application).Spec.Policy.Promotion
		s.line("The application now asks for %s, by somebody with one of these roles: %s. "+ownApproval+"\n",
			number(rule.RequiredApprovers, "approval", "approvals"), texts(rule.AllowedRoles))
	}
	if len(s.c.promotions) == 0 {
		s.line("There are none.\n")
		return
	}
	s.line("Each request is compared with the audit log: who asked, who approved in which role, the checksum of the change and its images. " +
		"The number of the event stands behind each decision. Where there is none, the top says why. Images are named with the beginning of their checksum.\n")
	slices.SortStableFunc(s.c.promotions, func(a, b choristerv1alpha1.ChoPromotionRequest) int {
		return a.CreationTimestamp.Compare(b.CreationTimestamp.Time)
	})
	rows := [][]string{}
	logged := map[string]*loggedRequest{}
	for _, r := range s.requests() { // Another one can have had the name before.
		logged[r.events[0].Namespace+"/"+nameIn(&r.events[0])] = r
	}
	for i := range s.c.promotions {
		p := &s.c.promotions[i]
		editors := noted(logged[p.Namespace+"/"+p.Name])
		if p.Status.Content != nil && len(p.Status.Content.Editors) > 0 {
			editors = p.Status.Content.EditorsText()
		}
		decided := []string{}
		for _, a := range p.Status.Approvals {
			said := fmt.Sprintf("approved by %s (%s) at %s%s", text(a.Approver), text(a.Role), when(&a.ApprovedAt), s.d.event(p, approved, a.Approver))
			if approval.OfLater(p, a) {
				said = fmt.Sprintf("an approval in the name of %s that doesn't count, because it names a later version of chorister", text(a.Approver))
			}
			if a.Remark != "" {
				said += ". Remark: " + text(a.Remark)
			}
			decided = append(decided, said)
		}
		if r := p.Status.Rejection; r != nil {
			verb := "rejected"
			if r.RejectedBy == p.Spec.RequestedBy {
				verb = "withdrawn"
			}
			decided = append(decided, fmt.Sprintf("%s by %s at %s%s", verb, text(r.RejectedBy), when(&r.RejectedAt), s.d.event(p, rejected, r.RejectedBy)))
		}
		what := []string{}
		if p.Status.Content != nil {
			for _, r := range p.Status.Content.Resources {
				what = append(what, short(r.String()))
			}
		}
		state := text(p.Status.Phase)
		if c := meta.FindStatusCondition(p.Status.Conditions, choristerv1alpha1.PromotionReplaced); c != nil && p.Status.Phase == c.Type {
			state += ". " + text(c.Message)
		}
		if failed := whyFailed(p); failed != "" {
			state += ". The reason: " + text(failed)
		}
		asker := text(p.Spec.RequestedBy) + s.d.event(p, requested, p.Spec.RequestedBy)
		if event := s.d.event(p, requested, choristerv1alpha1.UnknownEditor); event != "" && p.Spec.RequestedBy != choristerv1alpha1.UnknownEditor {
			asker = choristerv1alpha1.UnknownEditor + event + ", the request names " + text(p.Spec.RequestedBy)
		}
		rows = append(rows, []string{at(p.CreationTimestamp.Time), text(p.Spec.Domain), asker,
			text(cmp.Or(editors, notNoted)), strings.Join(decided, "; "), state, texts(what), text(p.Name)})
	}
	s.table([]string{"Asked at", "Domain", "Asked by", editorsColumn, "Decided", "State", "What", "Request"}, rows)
	s.line(editorsLine)
	about := &aboutRequests{}
	for i := range s.c.promotions { // the order of the table
		about.add(s.c.promotions[i].Name)
	}
	if s.c.log != nil {
		s.authorSection(about)
	}
	s.changes(about)
	s.blocks(about)
}

// aboutRequests has what part 3 says about each request below its table.
type aboutRequests struct {
	names []string
	items map[string][]string
}

func (a *aboutRequests) add(request string, items ...string) {
	if _, there := a.items[request]; !there {
		if a.items == nil {
			a.items = map[string][]string{}
		}
		a.names = append(a.names, request)
	}
	a.items[request] = append(a.items[request], items...)
}

func (s *summary) blocks(about *aboutRequests) {
	for _, name := range about.names {
		if items := about.items[name]; len(items) > 0 {
			s.line("### Request %s\n", text(name))
			s.list(items)
		}
	}
}

// maxShownChanges is how many fields of one request the summary has room for.
const maxShownChanges = 20

// changes adds what each request says that it changes in production.
func (s *summary) changes(about *aboutRequests) {
	some := false
	for i := range s.c.promotions {
		content := s.c.promotions[i].Status.Content
		if content == nil {
			continue
		}
		items := append(restores(content.Details()), s.restored(s.c.promotions[i].Name, s.c.promotions[i].CreationTimestamp.Time)...)
		room := maxShownChanges
		left := 0
		for j := range content.Changes {
			change := &content.Changes[j]
			lines := change.Logged()
			shown := lines[:min(len(lines), room)]
			room -= len(shown)
			left += len(lines) - len(shown) + int(change.NotShown)
			item := begin(change.What())
			if len(shown) > 0 {
				item += ": " + short(strings.Join(shown, "; "))
			}
			items = append(items, text(item))
		}
		if left > 0 {
			items = append(items, text(fmt.Sprintf("And %s, see %s", number(left, "more field", "more fields"), promotionsFile)))
		}
		items = append(items, besides(content.Details(), len(s.c.promotions[i].Status.Approvals) > 0)...)
		about.add(s.c.promotions[i].Name, items...)
		some = some || len(items) > 0
	}
	if some {
		s.line("What these requests change in production if they are carried out, as they show it to those who decide. They also show the values of variables, commands and labels, which are left out here.\n")
	}
}

// begin writes the first letter as at the beginning of a sentence.
func begin(sentence string) string { return strings.ToUpper(sentence[:1]) + sentence[1:] }

// restores says with which backups a request lets databases begin, or nothing.
func restores(details map[string]string) []string {
	if backups := details["restores"]; backups != "" {
		return []string{text(backups)}
	}
	return nil
}

// databaseRestored is the event about a database that runs with its backup.
const databaseRestored = "DatabaseRestored"

// restored says with which backups databases began because of a request made at that time. The request can't say it if the bucket was away then.
func (s *summary) restored(request string, made time.Time) (items []string) {
	for _, e := range s.basis().restored[request] {
		if e.Timestamp.Before(made) {
			continue // Another one can have had the name before.
		}
		_, name, _ := strings.Cut(e.Details["database"], "/")
		began := " with the backup " + e.Details["backup"]
		if at := e.Details["asItWasAt"]; at != "" {
			began = " as it was at " + at + " with " + e.Details["tookBackup"] + " in " + e.Details["backup"]
		}
		items = append(items, text(fmt.Sprintf("ChoDatabase/%s began%s (event %d)", name, began, e.Seq)))
	}
	return items
}

// besides says what a request does in production apart from changing components, and what it warned of, going by the
// details that its events have. Only somebody who approved it is known to have been warned.
func besides(details map[string]string, approved bool) (items []string) {
	for _, what := range []struct{ detail, does string }{
		{"archives", "Archives "}, {"removes", "Removes "}, {"leaves", "Doesn't use any more: "}, {"startsWith", ""},
	} {
		if value := details[what.detail]; value != "" {
			items = append(items, text(what.does+short(value)))
		}
	}
	if warnings := details["warnings"]; warnings != "" {
		who := "The request warned: "
		if approved {
			who = "The approvers were warned: "
		}
		items = append(items, text(who+short(warnings)))
	}
	return items
}

func (s *summary) membershipSection() {
	if s.m.Deleted != nil && s.c.log != nil {
		s.loggedMemberships()
		return
	}
	if !s.section("4. Who has access", membershipsFile, s.c.memberships != nil) {
		return
	}
	s.line("Access that was given through chorister. Administrators of the cluster can do everything and are not in this list.\n")
	about := map[string][]audit.Record{}
	if s.c.log == nil {
		s.line("Without the audit log nobody can say who gave it.\n")
	} else {
		about = aboutMemberships(s.history())
	}
	if len(s.c.memberships) == 0 {
		s.line("Nobody has any.\n")
		s.comingsAndGoings()
		return
	}
	slices.SortStableFunc(s.c.memberships, func(a, b choristerv1alpha1.ChoDomainMembership) int {
		return cmp.Or(cmp.Compare(a.Spec.Domain, b.Spec.Domain), cmp.Compare(a.Spec.Identity, b.Spec.Identity))
	})
	rows, own := [][]string{}, false
	var shown []uint64
	for i := range s.c.memberships {
		m := &s.c.memberships[i]
		last := none
		if said := about[membershipKey(m)]; len(said) > 0 {
			e := &said[len(said)-1]
			own, shown = own || e.Details["account"] == edits.OwnAccount, append(shown, e.Seq)
			last = text(fmt.Sprintf("%s, %s (event %s)", words(strings.TrimPrefix(e.Action, "Membership")), e.Actor, numberOf(e)))
		}
		rows = append(rows, []string{text(m.Spec.Identity), text(m.Spec.Domain), text(m.Spec.Role), text(m.Status.Phase),
			at(m.CreationTimestamp.Time), when(m.Spec.ExpiresAt), last})
	}
	s.table([]string{"Who", "Domain", "Role", "State", "Since", "Until", "Last event"}, rows)
	if own {
		s.line(ownAccountLine)
	}
	s.sayWebhooks(shown)
	s.comingsAndGoings()
}

func (s *summary) scanSection() {
	if !s.section("5. Scans for vulnerabilities", scansFile, s.c.scans != nil) {
		return
	}
	if len(s.c.scans) == 0 {
		s.line("There are no scans.\n")
		return
	}
	slices.SortStableFunc(s.c.scans, func(a, b choristerv1alpha1.ChoVulnerabilityReport) int { return scannedAt(&a).Compare(scannedAt(&b)) })
	if s.ofEarlierApplication(&s.c.scans[0]) {
		s.line("The application was made at %s. What was scanned before that belonged to %s.\n", when(&s.c.declared.Application.CreationTimestamp), earlierApplication)
	}
	rows := [][]string{}
	for i := range s.c.scans {
		r := &s.c.scans[i]
		result := "no critical ones"
		if r.Status.CriticalCount > 0 {
			result = fmt.Sprintf("**%d critical**", r.Status.CriticalCount)
		}
		if !scanned(r) {
			result += ", **not every image was scanned**"
		}
		if s.ofEarlierApplication(r) {
			result += " (of " + earlierApplication + ")"
		}
		rows = append(rows, []string{when(r.Status.ScannedAt), text(r.Spec.Domain), text(r.Spec.Trigger), short(texts(r.Spec.Images)), text(r.Status.Scanner), result})
	}
	s.table([]string{"Scanned at", "Domain", "Reason", "Images", "Scanner", "Result"}, rows)
}

func (s *summary) complianceSection() {
	if !s.section("6. Checks", complianceFile, s.c.compliance != nil) {
		return
	}
	s.line("The application has the compliance level \"%s\", which decides which checks there are.\n", text(s.c.compliance.Profile))
	s.line("%s\n", text(report.ControlsNote))
	rows := [][]string{}
	for i, row := range report.ComplianceCheckTableReport(s.c.compliance).Rows {
		c := &s.c.compliance.Checks[i]
		result := text(c.Status)
		if c.Status != report.CheckPass && c.Status != report.CheckNotApplicable {
			result = "**" + result + "**"
		}
		rows = append(rows, []string{text(c.ControlID), text(c.Description), result, text(row[3]), text(short(c.Evidence))})
	}
	s.table([]string{"Check", "What it is about", "Result", "Supports", "What was looked at"}, rows)
}

// events are those about the application and about the whole cluster.
func (s *summary) events() []audit.Record {
	return s.inLife(ofApplication(s.c.log.Records(), s.m.Application))
}

// earlier are the events that say what was wrong already when the period began.
func (s *summary) earlier() []audit.Record {
	return s.inLife(ofApplication(s.c.log.EarlierRecords(), s.m.Application))
}

// history is both, or nothing without a log.
func (s *summary) history() []audit.Record {
	if s.c.log == nil {
		return nil
	}
	if s.past != nil {
		return slices.Clip(s.past) // Nobody changes these: thousands of questions go through them.
	}
	return append(s.earlier(), s.events()...)
}

func ofApplication(events []audit.Record, application string) []audit.Record {
	return slices.DeleteFunc(events, func(r audit.Record) bool { return r.Application != "" && r.Application != application })
}

func (s *summary) logSection() {
	if !s.section("7. What happened", auditLogFile, s.c.log != nil) {
		return
	}
	chain := s.checked()
	s.line("chorister numbers its events and puts into each a checksum of the one before, so that a change or a gap shows. "+
		"%s an intact checksum.\n", number(chain.Verified, "event has", "events have"))
	switch {
	case len(chain.Problems) > 0:
		s.line("**The log is not intact**, see the top.\n")
	case len(s.discarded()) > 0:
		s.line("No event that chorister recorded in the period is missing or was changed, up to the last one the cluster knows of. " +
			"**It did not record everything**, see the top.\n")
	default:
		s.line("No event of the period is missing or was changed, up to the last one the cluster knows of.\n")
	}
	for _, note := range chain.Notes {
		s.line("- %s", text(note))
	}
	if len(chain.Notes) > 0 {
		s.line("")
	}
	events := s.events()
	shown := events
	if len(shown) > maxEvents {
		shown = shown[len(shown)-maxEvents:]
		s.line("The table has the newest %d of %d events.\n", maxEvents, len(events))
	}
	where := homes{}
	earlier := slices.DeleteFunc(s.earlier(), func(r audit.Record) bool {
		return where.about(&r, s.m.Application) && (slices.Contains(declaring, r.Action) || isEnd(r.Action)) || slices.Contains(membershipEvents, r.Action)
	})
	if len(earlier) > 0 {
		s.line("The first %s from before the period, and about what was still wrong when it began.\n", number(len(earlier), "event is", "events are"))
		shown = append(earlier, shown...)
	}
	if len(shown) == 0 {
		s.line("Nothing happened that chorister records.\n")
		return
	}
	gone := ""
	if s.m.Deleted != nil {
		gone = "What began in the cluster after the application was deleted isn't shown here, but is in the file. "
	}
	s.line("Only events about this application and about the whole cluster are shown. The file has those of other applications too, " +
		"because the check needs all of them. " + gone + "It also has all details of each event, such as what was declared or found; the table only has the most important ones, and says only once what all events of a promotion have in common.\n")
	rows := [][]string{}
	var numbers []uint64
	say := newDetailer()
	for i := range shown {
		r := &shown[i]
		numbers = append(numbers, r.Seq)
		nr := none
		if r.Seq > 0 {
			nr = fmt.Sprint(r.Seq)
		}
		what := text(words(r.Action))
		if r.Result == "failure" {
			what += ", **failed**"
		}
		rows = append(rows, []string{nr, at(r.Timestamp), what, text(r.Actor), text(r.Domain), text(r.Resource), text(say.of(r))})
	}
	if slices.ContainsFunc(shown, func(r audit.Record) bool { return r.Details[actorUnknown] != "" }) {
		s.line("Where it says \"unknown\", chorister sees that something changed, but not who did it. Only the audit log of the Kubernetes API server says that, if it is turned on.\n")
	}
	if slices.ContainsFunc(shown, func(r audit.Record) bool { return strings.HasPrefix(r.Action, "AdmissionRules") }) {
		s.line("Admission rules let only chorister change the network, access and production.\n")
	}
	if slices.ContainsFunc(shown, func(r audit.Record) bool { return strings.HasPrefix(r.Action, "Webhooks") }) {
		s.line("The webhooks check and note who changes applications, memberships and requests.\n")
	}
	if slices.ContainsFunc(shown, func(r audit.Record) bool { return strings.HasPrefix(r.Action, "Schemas") }) {
		s.line("The schemas are the kinds of chorister: which fields its objects have, and what the API server puts into them by itself.\n")
	}
	s.sayWebhooks(numbers)
	s.table([]string{"Nr", "Time", "What", "Who", "Domain", "Object", "Details"}, rows)
}

// notShown are details that say again what stands in another column, or that nobody can
// read: those are in the file.
var notShown = regexp.MustCompile("^(spec|spec\\..*|specHash|inForce|contentHash|checksum|changes|found|found\\..*|previous\\..*|generation|source|state|" +
	"rules|" + edits.WebhooksDetail + "|editedAt|firstEditedAt|readAt|since|requestedAt|requestedBy|approvedAt|rejectedAt|application|domain|namespace|appliesTo|" + actorUnknown + ")$")

// byRules is the end of a message that says which version of the application's rules counted. The file has it.
var byRules = regexp.MustCompile(`, by the rules in generation \d+ of application \S+$`)

// detailer says the most important details of each event in a few words. It knows what it has said about a promotion:
// each of its events has again what it copies. The same with a request to open something.
type detailer struct{ said map[string]string }

func newDetailer() *detailer { return &detailer{said: map[string]string{}} }

func (d *detailer) of(e *audit.Record) string {
	var all []string
	size, full := 0, false
	for _, key := range slices.Sorted(maps.Keys(e.Details)) {
		// Who did it is never cut: another reader wouldn't know that there was somebody else.
		if clients := clientNames(strings.Split(e.Details[key], "; ")); clients != "" && (key == "client" || key == repeatedClients) {
			all = append(all, map[bool]string{true: "client: ", false: "the same before that, by: "}[key == "client"]+clients)
			continue
		}
		if full {
			continue
		}
		if notShown.MatchString(key) || e.Details[key] == "" || key == "reason" && e.Details["message"] != "" {
			continue
		}
		ofOpening := slices.Contains(asking, e.Action) || slices.Contains(ending, e.Action)
		if ofOpening && key != ofRequest || strings.HasPrefix(e.Action, "Promotion") {
			about := e.Resource + " " + key
			if ofOpening {
				about = e.Resource + " " + e.Details[ofRequest] + " " + key
			}
			if d.said[about] == e.Details[key] {
				continue
			}
			d.said[about] = e.Details[key]
		}
		value := byRules.ReplaceAllString(short(e.Details[key]), "")
		if value == "true" {
			all = append(all, "it was "+words(key))
			continue
		}
		for _, separator := range []string{"; ", ", "} {
			if items := strings.Split(value, separator); len(items) > 2 {
				value = fmt.Sprintf("%s, and %d more", items[0], len(items)-1)
				break
			}
		}
		if runes := []rune(value); len(runes) > maxDetails {
			// To the end of the word: nobody can use half a path.
			end := maxDetails
			for end < len(runes) && end < 2*maxDetails && runes[end] != ' ' {
				end++
			}
			if value = string(runes[:end]); end < len(runes) {
				value += "..."
			}
		}
		if size += len(key) + len(value); size > 2*maxDetails {
			all, full = append(all, "more in the file"), true
			continue
		}
		all = append(all, words(key)+": "+value)
	}
	return strings.Join(all, ". ")
}

// words turns a name like DomainIsolated into words.
func words(name string) string {
	var out strings.Builder
	for i, r := range name {
		if i > 0 && unicode.IsUpper(r) {
			out.WriteByte(' ')
			r = unicode.ToLower(r)
		}
		out.WriteRune(r)
	}
	return out.String()
}

// afterEvents numbers the parts at the end. Those with every single time and with what was before the
// application aren't always there.
func (s *summary) afterEvents(n int) int {
	if len(s.f.earlier) > 0 {
		return s.partBefore() + n
	}
	return s.partBefore() - 1 + n
}

func (s *summary) about() {
	s.line("## %d. About this bundle\n", s.afterEvents(1))
	rows := make([][]string, 0, len(sources)+1)
	for _, source := range sources {
		about := text(source.about)
		if slices.ContainsFunc(s.m.Missing, func(m Missing) bool { return m.File == source.name }) {
			about = "**Missing.** " + about
			if s.m.Deleted != nil {
				about = "**Gone with the application.** " + text(source.about)
			}
		}
		rows = append(rows, []string{"`" + source.name + "`", about})
	}
	rows = append(rows, []string{"`" + ManifestFile + "`", "The checksums of all other files, where the bundle is from, and what is missing"})
	s.table([]string{"File", "What is in it"}, rows)
	s.line("This summary is made from those files and adds nothing. It is there twice: `%s` is for a browser, and `%s` is the same as plain text.\n", PageFile, SummaryFile)
	s.line("What may be secret is not in here, and `%s` stands in its place: the values of environment variables, of HTTP headers and of annotations and labels "+
		"that people made up, commands with their arguments, logins and parameters in addresses, and the description that somebody wrote for a change. "+
		"Secrets were not read. From all other texts chorister takes out what looks like a password or a token. It can't recognise every one: "+
		"a password that somebody used as a name or in a path is in here. In the audit log this happened before each event was written. "+
		"Lines that somebody else put there are as they wrote them, and the check of the log reports them.\n", redact.Hidden)
}

// howToCheck stands at the end of the page, because the page alone proves nothing. It can't have the digest: that
// comes from the checksum of this page, too.
func (s *summary) howToCheck() {
	s.line("## %d. How to check that this bundle is genuine\n", s.afterEvents(2))
	s.line("This page alone proves nothing: whoever passes it on can change it. Checking takes the whole bundle, and one thing that you got in another way than the bundle, " +
		"such as by phone, from whoever collected it: its digest, which is a checksum of everything in it, or the public key that belongs to its signature. Then one of these says whether it is genuine:\n")
	s.list([]string{
		"With the digest: `chorister admin evidence verify BUNDLE --digest DIGEST`",
		"With the public key, if the bundle is signed: `chorister admin evidence verify BUNDLE --public-key FILE`",
	})
	s.line("BUNDLE is the file or folder you were given. This needs no access to the cluster and no network. The check fails if a file was changed, added or removed, if this page says something else than the other files, "+
		"or if an event in the audit log is missing or was changed. Get the program chorister from its makers and not from whoever gave you the bundle. It has to know format %d of bundles, as the version named at the top does.\n", format)
	s.line("Without chorister: the SHA-256 checksum of `%s` has to be the digest, and that file has the checksum of every other one. This shows that nobody changed the files since, but not that this page says what is in them.", ManifestFile)
}
