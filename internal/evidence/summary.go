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
	"slices"
	"strings"
	"time"
	"unicode"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/report"
)

const (
	// maxEvents is how many events the summary shows. The file has them all.
	maxEvents = 200
	// maxDetails is how much of the details of an event it shows.
	maxDetails = 300

	none = "-"

	// actorUnknown is the detail of an event that nobody knows who caused.
	actorUnknown = "actorUnknown"
)

// summary writes Markdown. Whatever comes from the cluster has to go through text.
type summary struct {
	strings.Builder
	m *Manifest
	c *content
	d *decisions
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
	s.findings()
	s.accessSection()
	s.promotionSection()
	s.membershipSection()
	s.scanSection()
	s.complianceSection()
	s.logSection()
	s.about()
	return []byte(s.String()), nil
}

func newSummary(m *Manifest, c *content) *summary {
	s := &summary{m: m, c: c}
	s.d = s.decisions()
	return s
}

func (s *summary) line(format string, args ...any) { _, _ = fmt.Fprintf(s, format+"\n", args...) }

// text makes a value safe to put into Markdown: people choose names and messages, and
// one of them must not be able to look like a finding or a heading.
func text(value string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`, "*", `\*`, "`", "\\`", "&", "&amp;").
		Replace(report.SafeText(value))
}

func texts(values []string) string {
	if len(values) == 0 {
		return none
	}
	safe := make([]string, len(values))
	for i := range values {
		safe[i] = text(values[i])
	}
	return strings.Join(safe, "; ")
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
	if !present {
		s.line("Could not be collected, see the top. Nothing is known here.\n")
		return false
	}
	s.line("From `%s`.\n", file)
	return true
}

func (s *summary) head() {
	s.line("# Evidence for the application %s\n", text(s.m.Application))
	s.line("Collected at %s by %s. All times are UTC.\n", at(s.m.CollectedAt), text(s.m.CollectedBy))
	s.line("- What happened: from %s to %s.", at(s.m.Period.From), at(s.m.Period.To))
	s.line("- Everything else: as it was at the time of collection, not over the whole period.")
	s.line("- Cluster: `%s`. Made by chorister %s.", text(s.m.Cluster), text(s.m.Tool))
	s.line("- **This bundle holds personal data**: names and addresses of people who asked, approved or have access. Pass it on with care.\n")
	s.line("An application is divided into domains, and nothing gets from one to another unless it is declared. " +
		"A sandbox is a copy of a domain for trying things out. A pod is a running program.\n")
	app := text(s.m.Application)
	s.line("In names of places, `%s-x` is the domain x of this application, `%s-x-sandbox-y` is its sandbox y, and what follows a slash is one program there. "+
		"Other names are other parts of the cluster or outside it.\n", app, app)
}

// findings says first what is wrong and what nobody could check.
func (s *summary) findings() {
	var wrong, stricter, unknown []string
	for _, missing := range s.m.Missing {
		unknown = append(unknown, fmt.Sprintf("**`%s` is missing**: %s", missing.File, text(missing.Reason)))
	}
	if m := s.c.access; m != nil {
		for i := range m.Rows {
			switch r := &m.Rows[i]; r.Verdict {
			case access.NotDeclared:
				wrong = append(wrong, "**Open, but nobody declared it**: "+pathText(r))
			case access.Closed:
				stricter = append(stricter, pathText(r))
			case access.Unknown:
				unknown = append(unknown, "**Open or not**: "+pathText(r))
			}
		}
		for _, reason := range m.Unchecked {
			unknown = append(unknown, "**Access**: "+text(reason))
		}
	}
	for i := range s.c.promotions {
		if p := &s.c.promotions[i]; p.Status.Phase == choristerv1alpha1.PromotionFailed {
			wrong = append(wrong, fmt.Sprintf("**A change to production failed**: request %s for domain %s", text(p.Name), text(p.Spec.Domain)))
		}
	}
	for _, r := range s.d.wrong {
		wrong = append(wrong, r.markdown())
	}
	for _, r := range s.d.unknown {
		unknown = append(unknown, r.markdown())
	}
	for i := range s.c.scans {
		r := &s.c.scans[i]
		switch where := fmt.Sprintf("domain %s, scanned at %s", text(r.Spec.Domain), when(r.Status.ScannedAt)); {
		case r.Status.CriticalCount > 0:
			wrong = append(wrong, fmt.Sprintf("**%d critical vulnerabilities**: %s", r.Status.CriticalCount, where))
		case !scanned(r):
			unknown = append(unknown, "**Not every image could be scanned**: "+where)
		}
	}
	if c := s.c.compliance; c != nil {
		for i := range c.Checks {
			line := fmt.Sprintf("**%s**: %s", text(c.Checks[i].Description), text(c.Checks[i].Evidence))
			switch c.Checks[i].Status {
			case report.CheckPass, report.CheckNotApplicable:
			case report.CheckFail:
				wrong = append(wrong, "Check failed. "+line)
			default:
				unknown = append(unknown, "Check without a result. "+line)
			}
		}
	}
	if s.c.log != nil {
		for _, p := range s.c.log.Verify().Problems {
			wrong = append(wrong, fmt.Sprintf("**The audit log is not intact** (%s): %s", text(p.Kind), text(p.Detail)))
		}
		wrong = append(wrong, s.remarkableEvents()...)
		unknown = append(unknown, s.unrecorded()...)
	}

	s.line("## 1. What is wrong, and what could not be checked\n")
	s.line("**%s found wrong, %s.**\n", number(len(wrong), "thing was", "things were"), number(len(unknown), "could not be checked", "could not be checked"))
	if len(wrong) > 0 {
		s.line("Wrong:\n")
		s.list(wrong)
	}
	if len(unknown) > 0 {
		s.line("Not checked, so it may be right or wrong:\n")
		s.list(unknown)
	}
	if len(stricter) > 0 {
		s.line("Declared, but closed. This gives nobody more access than declared, but something may not work:\n")
		s.list(stricter)
	}
}

// unrecorded says from when in the period there is no log. A log that somebody began
// again would hide what happened before.
func (s *summary) unrecorded() []string {
	head := s.c.log.Head
	if head == nil {
		return nil // Verify says so
	}
	var gaps []string
	if head.Began.After(s.c.log.From) {
		gaps = append(gaps, fmt.Sprintf("**There is no audit log before %s**, though the period begins at %s. chorister began it then: "+
			"because it was new in this cluster, or because somebody removed the old one", at(head.Began), at(s.c.log.From)))
	}
	if n := head.StdoutOnly; n > 0 {
		first := slices.IndexFunc(s.c.log.Records(), func(r audit.Record) bool { return r.Seq > 0 && r.Seq <= n+1 })
		if first >= 0 || head.Began.After(s.c.log.From) {
			gaps = append(gaps, fmt.Sprintf("**Events 1 to %d are not in the audit log**, because there was no Loki yet to store them", n))
		}
	}
	return gaps
}

// remarkable are the events that mean that somebody went around chorister, and the ones
// that end that. They stay a finding when it was put right since.
var remarkable = map[string]struct{ about, end string }{
	"NetworkRulesChanged":       {about: "Somebody changed the network rules by hand"},
	"ForeignNetworkPolicyFound": {"Somebody added a network policy by hand", "ForeignNetworkPolicyGone"},
	"AdmissionRulesMissing":     {"Rules were missing that let only chorister change the network, access and production", "AdmissionRulesRestored"},
}

func (s *summary) remarkableEvents() []string {
	var lines []string
	events := s.events()
	for i := range events {
		e := events[i].Event
		kind, found := remarkable[e.Action]
		if !found {
			continue
		}
		end := ""
		if kind.end != "" {
			end = ". It had not ended when this was collected"
			for _, later := range events[i+1:] {
				if later.Action == kind.end && later.Resource == e.Resource && later.Details["policy"] == e.Details["policy"] {
					end = fmt.Sprintf(". It ended at %s, see event %d", at(later.Timestamp), later.Seq)
					break
				}
			}
		}
		e.Details = maps.Clone(e.Details)
		maps.DeleteFunc(e.Details, func(key, _ string) bool { return strings.HasPrefix(key, "previous.") })
		lines = append(lines, fmt.Sprintf("**%s** at %s%s, see event %d in the audit log%s: %s",
			kind.about, at(e.Timestamp), inDomain(e.Domain), events[i].Seq, end, details(&e)))
	}
	return lines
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

func inDomain(domain string) string {
	if domain == "" {
		return ""
	}
	return " in domain " + text(domain)
}

func pathText(r *access.Row) string {
	verb := "to"
	if r.Verdict == access.NotDeclared {
		verb = "can reach"
	}
	line := fmt.Sprintf("%s %s %s, %s", text(r.From), verb, text(r.To), portsText(r))
	if len(r.AllowedBy) > 0 {
		line += ". Allowed by " + texts(r.AllowedBy)
	}
	if r.Why != "" {
		line += ". " + text(r.Why)
	}
	return line
}

func portsText(r *access.Row) string {
	ports := text(r.Ports)
	if r.Ports == "everything" {
		ports = "any port"
	}
	if len(r.Only) > 0 {
		ports += " (only " + texts(r.Only) + ")"
	}
	return ports
}

func (s *summary) accessSection() {
	if !s.section("2. Who can reach what", accessFile, s.c.access != nil) {
		return
	}
	m := s.c.access
	verdicts := map[access.Verdict]string{access.Open: "yes, as declared", access.NotDeclared: "**YES, NOT DECLARED**",
		access.Closed: "**no, though declared**", access.Unknown: "**unknown**"}
	s.line("Every path that is open or declared, into, out of and inside the application. What is not in this table is closed. " +
		"This is what the network policies allow. It says nothing about who used a path.\n")
	rows := [][]string{}
	for i := range m.Rows {
		r := &m.Rows[i]
		rows = append(rows, []string{text(r.From), text(r.To), portsText(r), verdicts[r.Verdict], texts(r.DeclaredBy)})
	}
	s.table([]string{"From", "To", "Port", "Open", "Declared by"}, rows)
	for _, part := range []struct {
		title string
		items []string
	}{
		{"Asked for by one side only, or not valid, so not open:", m.NotAgreed},
		{"These programs use the network of the machine they run on. No network policy applies to them, and each reaches every pod on that machine:", m.OnNodeNetwork},
		{"To know when reading this:", m.Notes},
	} {
		if len(part.items) > 0 {
			s.line("%s\n", part.title)
			for _, item := range part.items {
				s.line("- %s", text(item))
			}
			s.line("")
		}
	}
	if d := s.c.declared; d != nil {
		for _, domain := range d.Application.Spec.Domains {
			if d.Application.IsIsolated(domain.Name) {
				s.line("Domain %s is isolated: somebody cut it off from everything on purpose. The audit log says who.\n", text(domain.Name))
			}
		}
	}
}

func (s *summary) promotionSection() {
	if !s.section("3. Who approved changes to production", promotionsFile, s.c.promotions != nil) {
		return
	}
	s.line("Production changes only by a promotion: somebody asks to copy a sandbox there, and others approve. " +
		"These are all requests that still exist, also older ones. Requests that were deleted are only in the audit log.\n")
	if d := s.c.declared; d != nil {
		rule := d.Application.Spec.Policy.Promotion
		s.line("The application now asks for %s, by somebody with one of these roles: %s. Nobody can approve their own request.\n",
			number(rule.RequiredApprovers, "approval", "approvals"), texts(rule.AllowedRoles))
	}
	if len(s.c.promotions) == 0 {
		s.line("There are none.\n")
		return
	}
	s.line("Each request is compared with the audit log: who asked, who approved in which role, the checksum of the change and its images. " +
		"The number of the event stands behind each decision. Where there is none, the top says why.\n")
	slices.SortStableFunc(s.c.promotions, func(a, b choristerv1alpha1.ChoPromotionRequest) int {
		return a.CreationTimestamp.Compare(b.CreationTimestamp.Time)
	})
	rows := [][]string{}
	for i := range s.c.promotions {
		p := &s.c.promotions[i]
		decided := []string{}
		for _, a := range p.Status.Approvals {
			decided = append(decided, fmt.Sprintf("approved by %s (%s) at %s%s", text(a.Approver), text(a.Role), when(&a.ApprovedAt), s.d.event(p, approved, a.Approver)))
		}
		if r := p.Status.Rejection; r != nil {
			decided = append(decided, fmt.Sprintf("rejected by %s at %s%s", text(r.RejectedBy), when(&r.RejectedAt), s.d.event(p, rejected, r.RejectedBy)))
		}
		what := []string{}
		if p.Status.Content != nil {
			for _, r := range p.Status.Content.Resources {
				what = append(what, r.String())
			}
		}
		rows = append(rows, []string{at(p.CreationTimestamp.Time), text(p.Spec.Domain), text(p.Spec.RequestedBy) + s.d.event(p, requested, p.Spec.RequestedBy),
			strings.Join(decided, "; "), text(p.Status.Phase), texts(what), text(p.Name)})
	}
	s.table([]string{"Asked at", "Domain", "Asked by", "Decided", "State", "What", "Request"}, rows)
}

func (s *summary) membershipSection() {
	if !s.section("4. Who has access", membershipsFile, s.c.memberships != nil) {
		return
	}
	s.line("Access that was given through chorister. Administrators of the cluster can do everything and are not in this list.\n")
	if len(s.c.memberships) == 0 {
		s.line("Nobody has any.\n")
		return
	}
	slices.SortStableFunc(s.c.memberships, func(a, b choristerv1alpha1.ChoDomainMembership) int {
		return cmp.Or(cmp.Compare(a.Spec.Domain, b.Spec.Domain), cmp.Compare(a.Spec.Identity, b.Spec.Identity))
	})
	rows := [][]string{}
	for i := range s.c.memberships {
		m := &s.c.memberships[i]
		rows = append(rows, []string{text(m.Spec.Identity), text(m.Spec.Domain), text(m.Spec.Role), text(m.Status.Phase),
			at(m.CreationTimestamp.Time), when(m.Spec.ExpiresAt)})
	}
	s.table([]string{"Who", "Domain", "Role", "State", "Since", "Until"}, rows)
}

func (s *summary) scanSection() {
	if !s.section("5. Scans for vulnerabilities", scansFile, s.c.scans != nil) {
		return
	}
	if len(s.c.scans) == 0 {
		s.line("There are no scans.\n")
		return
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
		rows = append(rows, []string{when(r.Status.ScannedAt), text(r.Spec.Domain), text(r.Spec.Trigger), texts(r.Spec.Images), text(r.Status.Scanner), result})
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
		rows = append(rows, []string{text(c.ControlID), text(c.Description), result, text(row[3]), text(c.Evidence)})
	}
	s.table([]string{"Check", "What it is about", "Result", "Supports", "What was looked at"}, rows)
}

// events are those about the application and about the whole cluster.
func (s *summary) events() []audit.Record {
	return slices.DeleteFunc(s.c.log.Records(), func(r audit.Record) bool {
		return r.Application != "" && r.Application != s.m.Application
	})
}

func (s *summary) logSection() {
	if !s.section("7. What happened", auditLogFile, s.c.log != nil) {
		return
	}
	chain := s.c.log.Verify()
	s.line("chorister numbers its events and puts into each a checksum of the one before, so that a change or a gap shows. "+
		"%s an intact checksum.\n", number(chain.Verified, "event has", "events have"))
	if len(chain.Problems) == 0 {
		s.line("No event of the period is missing or was changed, up to the last one the cluster knows of.\n")
	} else {
		s.line("**The log is not intact**, see the top.\n")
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
	if len(shown) == 0 {
		s.line("Nothing happened that chorister records.\n")
		return
	}
	s.line("Only events about this application and about the whole cluster are shown. The file has those of other applications too, " +
		"because the check needs all of them.\n")
	rows := [][]string{}
	for i := range shown {
		r := &shown[i]
		nr := none
		if r.Seq > 0 {
			nr = fmt.Sprint(r.Seq)
		}
		rows = append(rows, []string{nr, at(r.Timestamp), text(words(r.Action)), text(r.Actor), text(r.Domain), text(r.Resource), text(r.Result), details(&r.Event)})
	}
	if slices.ContainsFunc(shown, func(r audit.Record) bool { return r.Details[actorUnknown] != "" }) {
		s.line("Where it says \"unknown\", chorister sees that something changed, but not who did it. Only the audit log of the Kubernetes API server says that, if it is turned on.\n")
	}
	s.table([]string{"Nr", "Time", "What", "Who", "Domain", "Object", "Result", "Details"}, rows)
}

func details(e *audit.Event) string {
	all := []string{}
	for _, key := range slices.Sorted(maps.Keys(e.Details)) {
		if key != actorUnknown { // The same long sentence each time, see logSection.
			all = append(all, key+"="+e.Details[key])
		}
	}
	line := []rune(strings.Join(all, ", "))
	if len(line) > maxDetails {
		return text(string(line[:maxDetails])) + "... (more in the file)"
	}
	return text(string(line))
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

func (s *summary) about() {
	s.line("## 8. About this bundle\n")
	rows := make([][]string, 0, len(sources)+1)
	for _, source := range sources {
		about := text(source.about)
		if slices.ContainsFunc(s.m.Missing, func(m Missing) bool { return m.File == source.name }) {
			about = "**Missing.** " + about
		}
		rows = append(rows, []string{"`" + source.name + "`", about})
	}
	rows = append(rows, []string{"`" + ManifestFile + "`", "The checksums of all other files, where the bundle is from, and what is missing"})
	s.table([]string{"File", "What is in it"}, rows)
	s.line("This summary is made from those files and adds nothing.\n")
	s.line("What may be secret is not in here, and `%s` stands in its place: the values of environment variables, of HTTP headers and of annotations and labels "+
		"that people made up, commands with their arguments, logins and parameters in addresses, and the description that somebody wrote for a change. "+
		"Secrets were not read. From all other texts chorister takes out what looks like a password or a token. It can't recognise every one: "+
		"a password that somebody used as a name or in a path is in here. In the audit log this happened before each event was written. "+
		"Lines that somebody else put there are as they wrote them, and the check of the log reports them.\n", redact.Hidden)
	s.line("What this bundle can't show: that the cluster told the truth, what administrators did past chorister unless an event says so, " +
		"and anything from before the period.")
}
