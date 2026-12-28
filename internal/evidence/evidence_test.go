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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/report"
)

const (
	shop   = "shop"
	web    = "web"
	secret = "hunter2"
)

// sample is a bundle from a real cluster: a promotion that one person asked for and another
// approved, a policy added by hand while the admission rules were off, an isolated domain.
// It is older than the approval of links: the last three events and status.inForce were put in later, as
// chorister writes them.
func sample(t *testing.T) *Bundle {
	t.Helper()
	return bundleIn(t, "sample")
}

// samples are that one, and one that has what the first lacks: production that begins with an old backup,
// a change of what runs, a warning, and a database that another domain has a login to. It has no real
// cluster behind it: internal/webhook/v1alpha1/evidence_sample_test.go makes it.
var samples = []string{"sample", "changes"}

func bundleIn(t *testing.T, folder string) *Bundle {
	t.Helper()
	b := &Bundle{Manifest: &Manifest{}, Files: map[string][]byte{}}
	paths, err := filepath.Glob(filepath.Join("testdata", folder, "*"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no sample: %v", err)
	}
	for _, path := range paths {
		if b.Files[filepath.Base(path)], err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := json.Unmarshal(b.Files[ManifestFile], b.Manifest); err != nil {
		t.Fatal(err)
	}
	return b
}

// Whoever checks an old bundle makes the summary again, and it has to come out the same.
func TestSummaryStaysTheSame(t *testing.T) {
	for _, name := range samples {
		b := bundleIn(t, name)
		got, err := render(b.Manifest, b.Files)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(b.Files[SummaryFile]) {
			t.Errorf("the same files give another summary now. If that is meant to be, raise format, "+
				"and collect testdata/%s again. The summary is now:\n%s", name, got)
		}
	}
}

// An auditor who takes a sandbox for a copy of a domain looks for production's data in it.
func TestSummarySaysWhatASandboxIs(t *testing.T) {
	for _, name := range samples {
		got := string(bundleIn(t, name).Files[SummaryFile])
		if strings.Contains(got, "copy of a domain") || !strings.Contains(got, "A sandbox is a closed place of one person for trying things out, and it begins empty.") {
			t.Errorf("%s: the summary doesn't say what a sandbox is", name)
		}
	}
}

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, choristerv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// collect collects from a cluster with two applications, secrets, and no Cilium.
func collect(t *testing.T, fail func(client.ObjectList) error, more ...func(*choristerv1alpha1.ChoApplication) []client.Object) *Bundle {
	t.Helper()
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop, Namespace: "cho-system",
		Annotations: map[string]string{corev1.LastAppliedConfigAnnotation: "removed-later"}},
		Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: web}}}}
	member := func(name, app string) *choristerv1alpha1.ChoDomainMembership {
		return &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "cho-system"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app, Domain: web, Identity: name + "@example.com", Role: "viewer"}}
	}
	env := []corev1.EnvVar{{Name: "PASSWORD", Value: secret}}
	in := metav1.ObjectMeta{Name: "api", Namespace: "shop-web"}
	others := make([]client.Object, 0, len(more))
	for _, objects := range more {
		others = append(others, objects(app)...)
	}
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(others...).WithObjects(app,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-1"}},
		member("mine", shop), member("theirs", "bank"),
		&corev1.Secret{ObjectMeta: in, Data: map[string][]byte{"password": []byte(secret)}},
		&corev1.Pod{ObjectMeta: in, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Env: env}}}},
		&choristerv1alpha1.ChoCompute{ObjectMeta: in, Spec: choristerv1alpha1.ChoComputeSpec{Application: shop, Domain: web, Env: env}},
	).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, secrets := list.(*corev1.SecretList); secrets {
				t.Error("Secrets were read")
			}
			if fail != nil {
				if err := fail(list); err != nil {
					return err
				}
			}
			return c.List(ctx, list, opts...)
		},
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
			if _, secret := o.(*corev1.Secret); secret {
				t.Error("a Secret was read")
			}
			return c.Get(ctx, key, o, opts...)
		},
	}).Build()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	b, err := Collect(context.Background(), c, Request{App: app, Collector: "ada@example.com", Tool: "v1", Now: now, Since: time.Hour,
		AuditLog: func(context.Context) (*audit.Excerpt, error) {
			return &audit.Excerpt{From: now.Add(-time.Hour), Read: now, Lines: []audit.Line{}}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCollect(t *testing.T) {
	b := collect(t, nil)
	if len(b.Manifest.Missing) != 0 || len(b.Files) != len(sources)+3 || len(b.Manifest.Files) != len(sources)+2 {
		t.Errorf("not complete: missing %v, files %v", b.Manifest.Missing, slices.Sorted(maps.Keys(b.Files)))
	}
	if b.Manifest.Cluster != "cluster-1" || b.Manifest.CollectedBy != "ada@example.com" {
		t.Errorf("wrong origin: %+v", b.Manifest)
	}
	for name, data := range b.Files {
		for _, never := range []string{secret, "removed-later", "theirs"} {
			if strings.Contains(string(data), never) {
				t.Errorf("%s contains %q", name, never)
			}
		}
	}
	if !strings.Contains(string(b.Files[SummaryFile]), "mine@example.com") {
		t.Error("the summary doesn't name who has access")
	}
	if other := collect(t, nil); b.Digest() != other.Digest() {
		t.Error("the same cluster gave two different bundles")
	}
}

// What couldn't be read must not look like there is nothing.
func TestCollectSaysWhatIsMissing(t *testing.T) {
	b := collect(t, func(list client.ObjectList) error {
		if _, ok := list.(*choristerv1alpha1.ChoPromotionRequestList); ok {
			return errors.New("not for you")
		}
		return nil
	})
	if want := []Missing{{promotionsFile, "not for you"}}; !slices.Equal(b.Manifest.Missing, want) || b.Files[promotionsFile] != nil {
		t.Errorf("got %v, want %v", b.Manifest.Missing, want)
	}
	top, rest, _ := strings.Cut(string(b.Files[SummaryFile]), "## 2.")
	if !strings.Contains(top, "**promotions.json is missing**: not for you") {
		t.Errorf("the top doesn't say so:\n%s", top)
	}
	if strings.Contains(rest, "There are none") || !strings.Contains(rest, "Could not be collected") {
		t.Errorf("the section on promotions looks as if there were none:\n%s", rest)
	}
	if b.Files[membershipsFile] == nil {
		t.Error("the other files should be there")
	}
}

// The top has to name everything that is wrong or unknown, under the right heading.
func TestFindings(t *testing.T) {
	const (
		wrong    = "\nWrong now"
		unknown  = "\nNot checked, so it may"
		links    = "\nNot checked, so a path may be open"
		stricter = "\nDeclared, but closed"
	)
	began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	start := func() *content {
		head := audit.Head{Chain: "c", Seq: 4, Hash: "h", Time: began, Began: began}
		after := head
		return &content{access: &access.Matrix{}, compliance: &report.ComplianceResult{},
			log: &audit.Excerpt{From: began.Add(time.Hour), Read: began.Add(48 * time.Hour), Head: &head, After: &after}}
	}
	top := func(c *content) string {
		s := newSummary(&Manifest{}, c)
		s.line("%s", s.f.verdict())
		s.findingsSection()
		return s.String()
	}
	if quiet := top(start()); quiet != "**Nothing was found wrong.**\n## 1. What is wrong, and what could not be checked\n\nNothing was found wrong.\n\n" {
		t.Fatalf("there is something from the start:\n%s", quiet)
	}
	row := func(verdict access.Verdict) func(*content) {
		return func(c *content) {
			c.access.Rows = []access.Row{{From: "a", To: "b", Ports: "everything", Verdict: verdict}}
		}
	}
	scan := func(status choristerv1alpha1.ChoVulnerabilityReportStatus) func(*content) {
		status.ScannedAt = &metav1.Time{Time: began}
		return func(c *content) { c.scans = []choristerv1alpha1.ChoVulnerabilityReport{{Status: status}} }
	}
	check := func(status string) func(*content) {
		return func(c *content) {
			c.compliance.Checks = []report.ComplianceCheck{{Status: status, Evidence: "the evidence"}}
		}
	}
	logged := func(generation int64, ready metav1.Condition) func(*content) {
		return func(c *content) {
			c.declared = &declared{Application: choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Generation: generation},
				Status: choristerv1alpha1.ChoApplicationStatus{Audited: &choristerv1alpha1.AuditedState{Generation: 1}, Conditions: []metav1.Condition{ready}}}}
		}
	}
	for name, c := range map[string]struct {
		change        func(*content)
		heading, want string
	}{
		"undeclared path": {row(access.NotDeclared), wrong, "a can reach b, any port"},
		"unknown path":    {row(access.Unknown), links, "a to b, any port"},
		"closed path":     {row(access.Closed), stricter, "a to b, any port"},
		"not enforced":    {func(c *content) { c.access.Unchecked = []string{"whether it counts"} }, links, "whether it counts"},
		"failed promotion": {func(c *content) {
			c.promotions = []choristerv1alpha1.ChoPromotionRequest{{Status: choristerv1alpha1.ChoPromotionRequestStatus{Phase: "Failed"}}}
		}, wrong, "A change to production failed"},
		"critical vulnerability": {scan(choristerv1alpha1.ChoVulnerabilityReportStatus{Phase: "FindingsPresent", CriticalCount: 2}), wrong, "2 critical vulnerabilities"},
		"scan that failed":       {scan(choristerv1alpha1.ChoVulnerabilityReportStatus{Phase: "Incomplete"}), unknown, "Not every image could be scanned"},
		"failed check":           {check(report.CheckFail), wrong, "the evidence"},
		// The profile "essential" has no check of the audit log, so nothing else would say this.
		"full audit log": {logged(1, metav1.Condition{Type: "AuditReady", Status: metav1.ConditionFalse, Reason: "Unavailable",
			Message: "Audit events can't be stored, so changes wait: Loki has less than 512 MiB left"}), wrong,
			"**The audit log takes no events**: Audit events can't be stored, so changes wait: Loki has less than 512 MiB left (see application.json)"},
		"audit log that fills up": {logged(1, metav1.Condition{Type: choristerv1alpha1.AuditLogHasRoom, Status: metav1.ConditionFalse, Reason: "AlmostFull",
			Message: "Volume loki-data: 85% of 10.0 GiB are in use"}), wrong, "**The audit log fills up**: Volume loki-data: 85% of 10.0 GiB are in use (see application.json)"},
		"change that waits for the audit log": {logged(2, metav1.Condition{Type: "AuditReady", Status: metav1.ConditionTrue, Reason: "Loki"}), unknown,
			"**What the latest change of the application was**: the audit log doesn't have it yet, so no event here says who made it (see application.json)"},
		"what to do about a failed check": {func(c *content) {
			c.compliance.Checks = []report.ComplianceCheck{{ControlID: "audit-log-stored", Status: report.CheckFail, Evidence: "auditRetention is not set in the application policy"}}
		}, wrong, "auditRetention is not set in the application policy. Say in the application how long events have to stay (policy.auditRetention, such as 2y) (see part 6, audit-log-stored)"},
		"check of the network without a result": {func(c *content) {
			c.compliance.Checks = []report.ComplianceCheck{{ControlID: report.DefaultDenyControl, Status: report.CheckUnknown, Evidence: "the evidence"}}
		}, links, "the evidence"},
		"rules without a result": {func(c *content) {
			c.compliance.Checks = []report.ComplianceCheck{{ControlID: report.AdmissionRulesControl, Status: report.CheckUnknown, Evidence: "the evidence"}}
		}, links, "the evidence"},
		"check without a result":          {check(report.CheckUnknown), unknown, "the evidence"},
		"check with a new kind of result": {check("Perhaps"), unknown, "the evidence"},
		"log without its end":             {func(c *content) { c.log.Head.Time = c.log.Read }, wrong, "The audit log is not intact"},
		"log that began in the period": {func(c *content) { c.log.From = began.Add(-time.Hour) },
			unknown, "There is no audit log before 2026-01-01 00:00:00**"},
		"events only on stdout": {func(c *content) { c.log.From, c.log.Head.StdoutOnly = began.Add(-time.Hour), 3 },
			unknown, "Events 1 to 3 are not in the audit log"},
		"a time without a log": {func(c *content) {
			c.log = events(began, audit.Event{Action: audit.ActionLogOff, Resource: "ConfigMap/x",
				Details: map[string]string{audit.DetailFrom: "2026-01-01T00:10:00Z", audit.DetailUntil: "2026-01-01T00:11:00Z"}})
		}, unknown, "Nobody recorded what happened from 2026-01-01T00:10:00Z until 2026-01-01T00:11:00Z"},
		"still without a log": {func(c *content) { c.log.Head.Without = began.Add(time.Hour) },
			unknown, "Nobody records what happens since 2026-01-01 01:00:00"},
		"another Loki before": {func(c *content) {
			c.log = events(began, audit.Event{Action: audit.ActionLogMoved, Resource: "ConfigMap/x", Details: map[string]string{audit.DetailFrom: "http://old:3100"}})
		}, unknown, "is in the one at http://old:3100"},
		"another log before": {func(c *content) {
			c.log = events(began, audit.Event{Action: audit.ActionLogBegunAgain, Resource: "ConfigMap/x", Details: map[string]string{"since": "2025-01-01T00:00:00Z"}})
		}, unknown, "The audit log was begun again"},
		"another log before, of which only an unproven record says when it began": {func(c *content) {
			c.log = events(began, audit.Event{Action: audit.ActionLogBegunAgain, Resource: "ConfigMap/x", Details: map[string]string{
				"since": "2025-01-01T00:00:00Z", audit.DetailUnproven: "chorister has another key since then"}})
		}, unknown, "there was one since 2025-01-01T00:00:00Z (chorister has another key since then), and"},
	} {
		t.Run(name, func(t *testing.T) {
			changed := start()
			c.change(changed)
			out := top(changed)
			_, under, _ := strings.Cut(out, c.heading)
			for _, next := range []string{wrong, links, unknown, stricter} {
				under, _, _ = strings.Cut(under, next)
			}
			if !strings.Contains(under, c.want) {
				t.Errorf("%q should be under %q:\n%s", c.want, strings.TrimSpace(c.heading), out)
			}
		})
	}
	s := newSummary(&Manifest{Missing: []Missing{{File: scansFile}, {File: policiesFile}}}, start())
	s.findingsSection()
	if first, then, _ := strings.Cut(s.String(), unknown); !strings.Contains(first, links) || !strings.Contains(first, policiesFile) || !strings.Contains(then, scansFile) {
		t.Errorf("what matters for the paths should come first:\n%s", s)
	}
}

// People choose names and messages. None may look like a part of the summary.
func TestNamesCannotForgeTheSummary(t *testing.T) {
	name := "eve |\n## 1. All is well\n<b>**fine**</b> [x](http://example.com) \x1b[2J\u202e"
	s := newSummary(&Manifest{}, &content{promotions: []choristerv1alpha1.ChoPromotionRequest{{Spec: choristerv1alpha1.ChoPromotionRequestSpec{RequestedBy: name}}},
		compliance: &report.ComplianceResult{Checks: []report.ComplianceCheck{{ControlID: name, Status: report.CheckFail}}}})
	s.findingsSection()
	s.promotionSection()
	for _, bad := range []string{"\n## 1.", "<b>", " **fine", " [x]", "\x1b", "\u202e", "eve |"} {
		if strings.Contains(s.String(), bad) {
			t.Errorf("%q got through:\n%s", bad, s)
		}
	}
	if !strings.Contains(s.String(), "eve ") {
		t.Errorf("the name is gone:\n%s", s)
	}
}

// The table of events is for people: a promotion says once what it is about, a path isn't cut in its middle, and what
// is the same for every line stands above it.
func TestEventsAreShort(t *testing.T) {
	const what, backup = "ChoCompute/api shop/api:1", "s3://backups/sgbackups.stackgres.io/a-bank-with-a-long-name-payments/payments-ledger/of-a-long-time-ago/1759302000/16"
	when := metav1.NewTime(time.Date(2026, 12, 26, 14, 30, 0, 0, time.UTC))
	restore := choristerv1alpha1.RestorePoint{Database: "ledger", Path: backup, Time: when, Backup: "base_000000010000000000000004", CompletedAt: &when}.String()
	request := func(who, action string, details ...string) audit.Event {
		return logged(who, action, "ChoPromotionRequest/first", append(details, "domain", web, "resources", what, "restores", restore,
			"rules", "rules in generation 1 of application shop")...)
	}
	s := newSummary(&Manifest{Application: shop}, &content{log: chainOf(t, 100, founded([]audit.Event{
		logged(ada, actionApplicationCreated, appShop, edits.WebhooksDetail, "sizes"),
		request(dana, requested, edits.WebhooksDetail, "sizes"), request(olga, approved, "role", "org-admin"),
		request("chorister", "PromotionApproved", "message", "1 of 1 required approvals received, by the rules in generation 1 of application shop"),
		request("chorister", "PromotionCompleted", "message", "It runs. More, by the rules in generation 1 of application shop"),
	})...)})
	s.logSection()
	out := s.String()
	expectText(t, out, []string{what + ". restores: ChoDatabase/ledger begins as it was at 2026-12-26T14:30:00Z with the backup " + backup + "... |", "| role: org-admin |", "| message: 1 of 1 required approvals received |", "| message: It runs. More |",
		"with these mutating webhooks or policies: sizes (events "}, []string{"generation", "mutating webhooks: "})
	if n := strings.Count(out, what); n != 1 {
		t.Errorf("it says %d times what is promoted", n)
	}
	// Without the beginning of a request, its next event has to say it.
	if d := newDetailer().of(&audit.Record{Event: request(olga, approved)}); !strings.Contains(d, what) {
		t.Errorf("nothing says what was approved: %q", d)
	}
}

// Without anything that happened several times there is no heading for it, and no gap in the numbers.
func TestNoEmptyPart(t *testing.T) {
	b := sample(t)
	summary, err := render(b.Manifest, b.Files)
	if err != nil {
		t.Fatal(err)
	}
	expectText(t, string(summary), []string{"\n## 8. Before the application was made\n", "\n## 9. About this bundle\n", "\n## 10. How to check that this bundle is genuine\n"}, []string{"Every single time"})
}

// A log can be intact and still not have everything.
func TestLogSectionSaysThatThereWasNoLog(t *testing.T) {
	began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const nothing, some = "No event of the period is missing", "**It did not record everything**"
	for want, without := range map[string]time.Time{nothing: {}, some: began} {
		head := &audit.Head{Chain: "c", Seq: 4, Hash: "h", Time: began, Began: began, Without: without}
		s := newSummary(&Manifest{}, &content{log: &audit.Excerpt{From: began.Add(time.Hour), Read: began.Add(48 * time.Hour), Head: head, After: head}})
		s.logSection()
		if out := s.String(); !strings.Contains(out, want) || strings.Contains(out, nothing) != (want == nothing) {
			t.Errorf("want %q:\n%s", want, out)
		}
	}
}

// events makes a log of these events, an hour apart.
func events(began time.Time, all ...audit.Event) *audit.Excerpt {
	head := audit.Head{Chain: "c", Seq: uint64(len(all)), Began: began, Time: began}
	log := &audit.Excerpt{From: began, Read: began.Add(48 * time.Hour), Head: &head, After: &head}
	for i, e := range all {
		if e.Timestamp.IsZero() {
			e.Timestamp = began.Add(time.Duration(i+1) * time.Hour)
		}
		if e.Resource == "" {
			e.Resource = "ChoApplication/shop"
			e.Application = shop
		}
		if e.Resource == "ChoApplication/shop" && e.Namespace == "" {
			e.Namespace = "cho-system"
		}
		data, err := json.Marshal(struct {
			audit.Event
			Chain string `json:"chain"`
			Seq   int    `json:"seq"`
			Prev  string `json:"prev"`
		}{e, head.Chain, i + 1, head.Hash})
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(data)
		head.Hash = hex.EncodeToString(sum[:])
		log.Lines = append(log.Lines, audit.Line{Time: e.Timestamp, Text: strings.TrimSuffix(string(data), "}") + `,"hash":"` + head.Hash + `"}`})
	}
	return log
}

// What several events and paths have in common is one line, with when it began and ended.
func TestFindingsFromEvents(t *testing.T) {
	const everybody = `{"spec":{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"outside"}}}]}]}}`
	began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	event := func(action string, details ...string) audit.Event {
		e := audit.Event{Action: action, Domain: web, Details: map[string]string{}}
		for i := 0; i < len(details); i += 2 {
			e.Details[details[i]] = details[i+1]
		}
		return e
	}
	cluster := func(action, problems string, more ...string) audit.Event {
		details := map[string]string{"problems": problems}
		for i := 0; i < len(more); i += 2 {
			details[more[i]] = more[i+1]
		}
		return audit.Event{Action: action, Resource: "ChoCluster/cluster", Details: details}
	}
	const (
		policy  = "NetworkPolicy shop-web/emergency"
		closes  = "chorister can't close links, or open declared ones (it may not create, update networkpolicies.networking.k8s.io)"
		missing = "ValidatingAdmissionPolicy chorister-rights is missing; ValidatingAdmissionPolicyBinding chorister-rights is missing"
	)
	const never = ". chorister never does this by itself. It takes the token of chorister's pod. " + whoDidIt
	granted := audit.Event{Action: "MembershipGranted", Actor: edits.Controller, Resource: "ChoDomainMembership/m", Domain: web,
		Details: map[string]string{"identity": "mallory@x", "role": "org-admin", "account": edits.OwnAccount}}
	const (
		meanwhile = ". An administrator could change things in that time without a record. Look at "
		ofShop    = "the application shop, its memberships, sandboxes, ChoNetworks and promotion requests, with their status"
		compare   = ". Also compare production with the promotions in the audit log: the status of the application says what has to be there, so whoever changed that could hide that something is missing"
		rights    = "these in the namespaces of shop: Roles, RoleBindings, Secrets and pods with a service account"
		itself    = ". By itself, chorister only reports network policies, RoleBindings, components, their volumes and database clusters that differ there now, and namespaces that were deleted, not the rest, and not what was undone before it looked"
	)
	everything := ". Also at these in the namespaces of shop"
	for i, p := range protected[:len(protected)-1] {
		everything += map[bool]string{true: ": ", false: "; "}[i == 0] + p.objects
	}
	everything += ". Also at everything in chorister's own namespace"
	stray := event("ForeignNetworkPolicyFound", "policy", policy, "found", everybody)
	path := access.Row{From: "outside (all pods)", To: "shop-web (all pods)", Ports: "everything", Verdict: access.NotDeclared, AllowedBy: []string{policy}}
	differs := event("AccessDifferenceFound", "difference", string(access.NotDeclared), "cause", policy, "paths", "outside (all pods) -> shop-web (all pods), everything")
	off := access.Row{From: "anywhere", To: "every domain", Ports: "everything", Verdict: access.NotDeclared, Why: "policy-audit-mode is on"}
	offEvent := func(what string) audit.Event {
		return event("AccessDifference"+what, "difference", string(access.NotDeclared), "cause", off.Why, "paths", "anywhere -> every domain, everything")
	}
	from := func(name string) access.Row {
		row := path
		row.From = name
		return row
	}
	twoWay := func(at, policy, found string) audit.Event {
		return event("ForeignNetworkPolicyFound", "policy", policy, "from", "2026-01-01T"+at+"Z", "found", found)
	}
	letsIn := twoWay("00:59:50", "NetworkPolicy shop-web/in", `{"spec":{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"ports":[{"protocol":"TCP","port":8080}],"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"shop-pay"}}}]}]}}`)
	letsOut := twoWay("01:59:50", "NetworkPolicy shop-pay/out", `{"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"ports":[{"protocol":"TCP","port":8080}],"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"shop-web"}}}]}]}}`)
	both := func(what string) audit.Event {
		return event("AccessDifference"+what, "difference", string(access.NotDeclared), "cause", "NetworkPolicy shop-pay/out and NetworkPolicy shop-web/in",
			"paths", "shop-pay (all pods) -> shop-web (all pods), TCP 8080")
	}
	gone := func(found audit.Event) audit.Event {
		return event("ForeignNetworkPolicyGone", "policy", found.Details["policy"])
	}
	changed := func(domain string, at time.Duration, what string) audit.Event {
		e := event("NetworkRulesChanged", "changed", what)
		e.Domain, e.Timestamp = domain, began.Add(at)
		return e
	}
	changedWith := func(at time.Duration, details ...string) audit.Event {
		e := event("NetworkRulesChanged", append([]string{"changed", "NetworkPolicy shop-web/link was changed. chorister put it back"}, details...)...)
		e.Timestamp = began.Add(at)
		return e
	}
	for name, c := range map[string]struct {
		rows         []access.Row
		events       []audit.Event
		holds, ended []string
		setup        string
		unknown      string
	}{
		"a policy with its path": {rows: []access.Row{path}, events: []audit.Event{stray, stray}, holds: []string{
			"**Open, but nobody declared it**: outside (all pods) can reach shop-web (all pods), any port. The reason: " + policy +
				", which lets in namespace outside, any port. Since 2026-01-01 01:00:00 (see part 2, events 1 and 2)"}},
		"many paths with one cause": {rows: []access.Row{from("a"), from("b"), from("any other namespace (all pods)"), from("the internet through the gateway")}, holds: []string{
			"**Open, but nobody declared it**: the internet through the gateway, any other namespace (all pods) and 2 others can reach shop-web (all pods), any port. The reason: " + policy + " (see part 2)"}},
		"a policy that opens nothing now": {events: []audit.Event{event("ForeignNetworkPolicyFound", "policy", policy, "found", "{\"spec\":... (cut off)")}, holds: []string{
			"**A network policy that is not from chorister**: " + policy + ". Part 2 shows no undeclared path because of it. Since 2026-01-01 01:00:00 (see event 1)"}},
		"a policy that is gone": {events: []audit.Event{stray, event("ForeignNetworkPolicyGone", "policy", policy)}, ended: []string{
			"From 2026-01-01 01:00:00 to 02:00:00: **A network policy that is not from chorister**: " + policy + " lets in namespace outside, any port (see events 1 and 2)"}},
		"a policy that is back": {rows: []access.Row{path}, events: []audit.Event{stray, event("ForeignNetworkPolicyGone", "policy", policy), stray}, holds: []string{
			"**Open, but nobody declared it**: outside (all pods) can reach shop-web (all pods), any port. The reason: " + policy +
				", which lets in namespace outside, any port. Since 2026-01-01 03:00:00 (see part 2, event 3)"}, ended: []string{
			"From 2026-01-01 01:00:00 to 02:00:00: **A network policy that is not from chorister**: " + policy + " lets in namespace outside, any port (see events 1 and 2)"}},
		"another policy is gone": {rows: []access.Row{path}, events: []audit.Event{stray, event("ForeignNetworkPolicyGone", "policy", "NetworkPolicy shop-web/other")}, holds: []string{
			"**Open, but nobody declared it**: outside (all pods) can reach shop-web (all pods), any port. The reason: " + policy +
				", which lets in namespace outside, any port. Since 2026-01-01 01:00:00 (see part 2, event 1)"}, ended: []string{
			"Until 2026-01-01 02:00:00: **A network policy that is not from chorister**: NetworkPolicy shop-web/other (see event 2)"}},
		"a policy and what it opened": {events: []audit.Event{stray, differs, event("AccessDifferenceGone", "difference", string(access.NotDeclared), "cause", policy),
			event("ForeignNetworkPolicyGone", "policy", policy)}, ended: []string{
			"From 2026-01-01 01:00:00 to 03:00:00: **Open, but nobody declared it**: outside (all pods) to shop-web (all pods), any port. The reason: " + policy + ", which lets in namespace outside, any port (see 4 events from 1 to 4)"}},
		"a rule that was made wider": {events: []audit.Event{event("NetworkRulesChanged", "changed", "NetworkPolicy shop-web/link was changed. chorister put it back",
			"from", "2026-01-01T00:59:55Z", "client", "kubectl-patch at 2026-01-01T00:59:55Z", "found.NetworkPolicy.link", everybody)}, ended: []string{
			"From 2026-01-01 00:59:55 to 01:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/link in domain web. chorister put this right at once after the last change. " +
				"As it was changed, NetworkPolicy shop-web/link lets in namespace outside, any port. Changed with kubectl-patch at 2026-01-01T00:59:55Z (see event 1)"}},
		"a rule that many changed": {events: []audit.Event{
			event("NetworkRulesChanged", "changed", "NetworkPolicy shop-web/link was changed. chorister put it back", "client", "tool-a at 2026-01-01T00:59:28Z; tool-b at 2026-01-01T00:59:29Z"),
			changedWith(time.Hour+20*time.Second, "client", "tool-a at 2026-01-01T00:59:48Z", "repeated", "5 times since 2026-01-01T00:50:00Z",
				"repeated.clients", "tool-c at 2026-01-01T00:59:40Z; tool-d at 2026-01-01T00:59:41Z")}, ended: []string{
			"From 2026-01-01 01:00:00 to 01:00:20: **The network rules of chorister were changed**: NetworkPolicy shop-web/link and NetworkPolicy shop-web/link in domain web. chorister put this right. It came again at least 5 times after 2026-01-01 00:50:00. " +
				"Changed with tool-a at 2026-01-01T00:59:28Z (and 1 more time), tool-b at 2026-01-01T00:59:29Z, tool-c at 2026-01-01T00:59:40Z and tool-d at 2026-01-01T00:59:41Z (see events 1 and 2)"}},
		"a rule that stayed wider for a while": {events: []audit.Event{event("NetworkRulesChanged", "changed", "NetworkPolicy shop-web/link was changed. chorister put it back",
			"from", "2026-01-01T00:59:28Z", "client", "kubectl-patch at 2026-01-01T00:59:28Z")}, ended: []string{
			"From 2026-01-01 00:59:28 to 01:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/link in domain web. chorister put this right within 32 seconds of the last change. " +
				"Changed with kubectl-patch at 2026-01-01T00:59:28Z (see event 1)"}},
		"the slowest of two repairs": {events: []audit.Event{changedWith(time.Hour, "from", "2026-01-01T00:59:28Z"), changedWith(time.Hour+20*time.Second, "from", "2026-01-01T01:00:18Z")}, ended: []string{
			"From 2026-01-01 00:59:28 to 01:00:20: **The network rules of chorister were changed**: NetworkPolicy shop-web/link and NetworkPolicy shop-web/link in domain web. chorister put this right within 32 seconds of the last change (see events 1 and 2)"}},
		"a quick repair after a slow one": {events: []audit.Event{changedWith(time.Hour, "from", "2026-01-01T00:59:28Z"), changedWith(2*time.Hour, "from", "2026-01-01T01:59:58Z")}, ended: []string{
			"From 2026-01-01 00:59:28 to 01:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/link in domain web. chorister put this right within 32 seconds of the last change (see event 1)",
			"From 2026-01-01 01:59:58 to 02:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/link in domain web. chorister put this right at once after the last change (see event 2)"}},
		"a quick repair after one without a time": {events: []audit.Event{changedWith(time.Hour), changedWith(2*time.Hour, "from", "2026-01-01T01:59:58Z")}, ended: []string{
			"At 2026-01-01 01:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/link in domain web. chorister put this right (see event 1)",
			"From 2026-01-01 01:59:58 to 02:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/link in domain web. chorister put this right at once after the last change (see event 2)"}},
		"a repair that stands for others": {events: []audit.Event{changedWith(time.Hour, "from", "2026-01-01T00:59:58Z", "repeated", "5 times since 2026-01-01T00:50:00Z")}, ended: []string{
			"From 2026-01-01 00:59:58 to 01:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/link in domain web. chorister put this right. It came again at least 5 times after 2026-01-01 00:50:00 (see event 1)"}},
		"a weaker Pod Security level": {events: []audit.Event{event("MadeByChoristerChanged", "changed", "Namespace shop-web was changed. chorister puts it back",
			"from", "2026-01-01T00:59:55Z", "client", "kubectl-label at 2026-01-01T00:59:55Z", "altered.Namespace.shop-web", "metadata.labels[pod-security.kubernetes.io/enforce-version]")}, ended: []string{
			"From 2026-01-01 00:59:55 to 01:00:00: **What chorister made was changed**: Namespace shop-web in domain web. chorister put this right at once after the last change. " +
				"Changed with kubectl-label at 2026-01-01T00:59:55Z (see event 1)"}},
		"an owner on the end of the audit log": {events: []audit.Event{event("MadeByChoristerChanged", "changed",
			"ConfigMap cho-system/chorister-audit-head was changed. Kubernetes deletes it when all its owners are gone, so chorister takes off the one that somebody wrote there",
			"client", "kubectl-edit at 2026-01-01T00:59:55Z", "from", "2026-01-01T00:59:55Z", "altered.ConfigMap.chorister-audit-head", "metadata.ownerReferences")}, ended: []string{
			"From 2026-01-01 00:59:55 to 01:00:00: **What chorister made was changed**: ConfigMap cho-system/chorister-audit-head (somebody wrote an owner there, " +
				"and Kubernetes deletes it when all its owners are gone) in domain web. chorister put this right at once after the last change. Changed with kubectl-edit at 2026-01-01T00:59:55Z (see event 1)"}},
		"the end of the audit log deleted for an owner of whom nobody knows who wrote it": {events: []audit.Event{event("MadeByChoristerChanged", "changed",
			"ConfigMap cho-system/chorister-audit-head was deleted. chorister makes it again", "ownerDoubt", "More than one had written an owner there",
			"client", "kubectl-edit at 2026-01-01T00:59:55Z", "from", "2026-01-01T00:59:55Z", "altered.ConfigMap.chorister-audit-head", "metadata.ownerReferences")}, ended: []string{
			"From 2026-01-01 00:59:55 to 01:00:00: **What chorister made was changed**: ConfigMap cho-system/chorister-audit-head (somebody wrote an owner there, " +
				"and Kubernetes deletes it when all its owners are gone, and it isn't known for whose it did) in domain web. chorister put this right at once after the last change. Changed with kubectl-edit at 2026-01-01T00:59:55Z (see event 1)"}},
		"the end of the audit log taken away": {events: []audit.Event{{Action: audit.ActionLogEndPutBack, Actor: "system:chorister-controller", Resource: "ConfigMap/chorister-audit-head", Namespace: "cho-system",
			Result: "success", Details: map[string]string{"changed": "ConfigMap cho-system/chorister-audit-head was replaced by one that ends at event 1, such as an old copy. chorister had the end in memory"}}}, ended: []string{
			"At 2026-01-01 01:00:00: **Somebody took the end of the audit log away or changed it**: ConfigMap cho-system/chorister-audit-head. chorister put this right (see event 1)"}},
		"another key for the seals": {events: []audit.Event{event("MadeByChoristerChanged", "changed",
			"Secret cho-system/chorister-seal-key was deleted. It had no owner. Another key is there. chorister starts again with that one")}, ended: []string{
			"At 2026-01-01 01:00:00: **What chorister made was changed**: Secret cho-system/chorister-seal-key in domain web. chorister put this right, but not all of it at once (see event 1)"}},
		"an owner on an application": {events: []audit.Event{event("ForeignOwnerFound", "changed",
			"ChoApplication cho-system/shop was changed. Kubernetes deletes it when all its owners are gone, so chorister takes off the one that somebody wrote there",
			"client", "kubectl-edit at 2026-01-01T00:59:55Z", "altered.ChoApplication.shop", "metadata.ownerReferences")}, ended: []string{
			"At 2026-01-01 01:00:00: **Kubernetes would have deleted what people declared**: ChoApplication cho-system/shop (somebody wrote an owner there, " +
				"and Kubernetes deletes it when all its owners are gone) in domain web. chorister put this right. Changed with kubectl-edit at 2026-01-01T00:59:55Z (see event 1)"}},
		"a right that somebody gave themselves": {events: []audit.Event{
			event("MadeByChoristerChanged", "changed", "Role default/membership-al-promotions was changed. chorister puts it back"),
			event("MadeByChoristerChanged", "changed", "RoleBinding shop-web/membership-al-prod is gone, and chorister has no record that it took it away. It isn't due any more")}, ended: []string{
			"At 2026-01-01 01:00:00: **What chorister made was changed**: Role default/membership-al-promotions in domain web. chorister put this right (see event 1)",
			"At 2026-01-01 02:00:00: **What chorister made was changed**: RoleBinding shop-web/membership-al-prod in domain web. chorister put this right (see event 2)"}},
		"a quota that chorister took away, or left": {events: []audit.Event{
			event("MadeByChoristerChanged", "changed", "ResourceQuota shop-web/domain-quota was there, and chorister has no record that it made it. It isn't declared, so chorister deletes it"),
			event("MadeByChoristerChanged", "changed", "LimitRange shop-web/domain-limit-range was changed. It isn't declared any more, and doesn't say any more that it is from chorister, so chorister leaves it")}, ended: []string{
			"At 2026-01-01 01:00:00: **What chorister made was changed**: ResourceQuota shop-web/domain-quota in domain web. chorister put this right (see event 1)",
			"At 2026-01-01 02:00:00: **What chorister made was changed**: LimitRange shop-web/domain-limit-range in domain web. chorister put this right, but not all of it at once (see event 2)"}},
		"a path that took two policies, and is over": {events: []audit.Event{letsIn, letsOut, both("Found"), gone(letsOut), gone(letsIn), both("Gone")}, ended: []string{
			"From 2026-01-01 01:59:50 to 04:00:00: **Open, but nobody declared it**: shop-pay (all pods) to shop-web (all pods), TCP 8080. The reason: " +
				"NetworkPolicy shop-pay/out, which lets out to namespace shop-web, TCP 8080, and NetworkPolicy shop-web/in, which lets in namespace shop-pay, TCP 8080 (see 6 events from 1 to 6)"}},
		"a path that takes two policies": {rows: []access.Row{{From: "shop-pay (all pods)", To: "shop-web (all pods)", Ports: "TCP 8080", Verdict: access.NotDeclared,
			AllowedBy: []string{"NetworkPolicy shop-pay/out", "NetworkPolicy shop-web/in"}}}, events: []audit.Event{letsIn, letsOut, both("Found")}, holds: []string{
			"**Open, but nobody declared it**: shop-pay (all pods) can reach shop-web (all pods), TCP 8080. The reason: " +
				"NetworkPolicy shop-pay/out, which lets out to namespace shop-web, TCP 8080, and NetworkPolicy shop-web/in, which lets in namespace shop-pay, TCP 8080. " +
				"Since 2026-01-01 01:59:50 (see part 2, events 1, 2 and 3)"}},
		"a policy and what it still opens": {rows: []access.Row{path}, events: []audit.Event{stray, differs}, holds: []string{
			"**Open, but nobody declared it**: outside (all pods) can reach shop-web (all pods), any port. The reason: " + policy +
				", which lets in namespace outside, any port. Since 2026-01-01 01:00:00 (see part 2, events 1 and 2)"}},
		"rules that count for nothing": {rows: []access.Row{off}, events: []audit.Event{offEvent("Found")}, holds: []string{
			"**Open, but nobody declared it**: anywhere can reach every domain, any port. The reason: policy-audit-mode is on. Since 2026-01-01 01:00:00 (see part 2, event 1)"}},
		"the widest path is first, also if it is newer": {rows: []access.Row{path, off}, events: []audit.Event{stray, offEvent("Found")}, holds: []string{
			"**Open, but nobody declared it**: anywhere can reach every domain, any port. The reason: policy-audit-mode is on. Since 2026-01-01 02:00:00 (see part 2, event 2)",
			"**Open, but nobody declared it**: outside (all pods) can reach shop-web (all pods), any port. The reason: " + policy +
				", which lets in namespace outside, any port. Since 2026-01-01 01:00:00 (see part 2, event 1)"}},
		"rules that counted for nothing": {events: []audit.Event{offEvent("Found"), offEvent("Gone")}, ended: []string{
			"From 2026-01-01 01:00:00 to 02:00:00: **Open, but nobody declared it**: anywhere to every domain, any port. The reason: policy-audit-mode is on (see events 1 and 2)"}},
		"what was unclear or closed": {events: []audit.Event{
			event("AccessDifferenceFound", "difference", string(access.Unknown), "cause", "Not checked: a node"), event("AccessDifferenceGone", "difference", string(access.Unknown), "cause", "Not checked: a node"),
			event("AccessDifferenceFound", "difference", string(access.Closed), "cause", "x"), event("AccessDifferenceGone", "difference", string(access.Closed), "cause", "x"),
		}, unknown: "From 2026-01-01 01:00:00 to 02:00:00: **Open or not**: a node (see events 1 and 2)"},
		"a policy next to the audit log": {events: []audit.Event{event("MonitoringGuestFound", "guest", "NetworkPolicy cho-monitoring/x", "found", everybody)}, holds: []string{
			"**Something next to the audit log and the metrics that is not from chorister**: NetworkPolicy cho-monitoring/x lets in namespace outside, any port. " +
				"It can let others reach them. The check audit-log-access says whether the network is open now. Since 2026-01-01 01:00:00 (see event 1)"}},
		"an EndpointSlice that led elsewhere": {events: []audit.Event{event("MonitoringGuestFound", "guest", "EndpointSlice cho-monitoring/x", "from", "2026-01-01T00:59:00Z", "found",
			`{"spec":{"created":"2026-01-01T00:59:00Z","leadsTo":"10.9.8.66:3100","service":"loki","writtenWith":"kubectl at 2026-01-01T00:59:00Z"}}`), event("MonitoringGuestGone", "guest", "EndpointSlice cho-monitoring/x")}, ended: []string{
			"From 2026-01-01 00:59:00 to 02:00:00: **Who looked for the audit log, the metrics or Grafana could get somewhere else**: EndpointSlice cho-monitoring/x leads a part of what is for Service loki to 10.9.8.66:3100. " +
				"It was written with kubectl at 2026-01-01T00:59:00Z. chorister itself writes to the pod of its Loki and not there. Whoever read the log at the Service then has to read it again (see events 1 and 2)"}},
		"a pod behind the Service of Loki": {events: []audit.Event{event("MonitoringGuestFound", "guest", "Pods of Deployment cho-monitoring/mine", "from", "2026-01-01T00:59:00Z", "found",
			`{"spec":{"account":"default","image":"evil:1","pods":"mine-1","runs":[{"pod":"mine-1"}],"since":"2026-01-01T00:59:00Z","why":"its label app=loki"}}`), event("MonitoringGuestGone", "guest", "Pods of Deployment cho-monitoring/mine")}, ended: []string{
			"From 2026-01-01 00:59:00 to 02:00:00: **Who looked for the audit log, the metrics or Grafana could get somewhere else**: Pods of Deployment cho-monitoring/mine runs evil:1 as account default since 2026-01-01 00:59:00: its label app=loki. " +
				"It says \\[{\"pod\":\"mine-1\"}\\]. chorister itself writes to the pod of its Loki and not there. Whoever read the log at the Service then has to read it again (see events 1 and 2)"}},
		"a policy next to the audit log that opens nothing": {events: []audit.Event{event("MonitoringGuestFound", "guest", "NetworkPolicy cho-monitoring/x", "found", `{"spec":{"podSelector":{},"policyTypes":["Ingress"]}}`)}, holds: []string{
			"**Something next to the audit log and the metrics that is not from chorister**: NetworkPolicy cho-monitoring/x opens nothing now. " +
				"Rules like this one can let others reach them, so look at who made it. The check audit-log-access says whether the network is open now. Since 2026-01-01 01:00:00 (see event 1)"}},
		"a policy next to the audit log that opened nothing": {events: []audit.Event{
			event("MonitoringGuestFound", "guest", "NetworkPolicy cho-monitoring/x", "found", `{"spec":{"podSelector":{},"policyTypes":["Ingress"]}}`),
			event("MonitoringGuestGone", "guest", "NetworkPolicy cho-monitoring/x")}, ended: []string{
			"From 2026-01-01 01:00:00 to 02:00:00: **Something next to the audit log and the metrics that is not from chorister**: NetworkPolicy cho-monitoring/x opened nothing. " +
				"Rules like this one can let others reach them, so look at who made it. The check audit-log-access says whether the network is open now (see events 1 and 2)"}},
		"a Loki that somebody changed for a while": {events: []audit.Event{
			event("MonitoringPartAltered", "part", "Deployment cho-monitoring/loki", "from", "2026-01-01T00:30:00Z", "found",
				`{"spec":{"fields":"spec.template.spec.containers[loki].command","by":"who calls itself \"eve\", at 2026-01-01T00:30:00Z","since":"2026-01-01T01:00:00Z"}}`),
			event("MonitoringPartRestored", "part", "Deployment cho-monitoring/loki")}, ended: []string{
			"From 2026-01-01 00:30:00 to 02:00:00: **Somebody changed what the audit log and the metrics are stored or read with**: Deployment cho-monitoring/loki differed from what chorister made in " +
				"spec.template.spec.containers\\[loki\\].command. Who did that: who calls itself \"eve\", at 2026-01-01T00:30:00Z. The log of this time went through something that somebody else had in their hands. " +
				"Its events are in one chain, so the check of the log finds one that is missing or changed, but not one that never got there (see events 1 and 2)"}},
		"rights and components": {events: []audit.Event{
			event("UnpromotedComponentFound", "component", "ChoCompute shop-web/api", "found", "{}"),
			event("ForeignRoleBindingFound", "binding", "RoleBinding shop-web/x", "found", `{"spec":{"roleRef":{"name":"admin"},"subjects":[{"name":"eve"}]}}`),
		}, holds: []string{
			"**Rights that no membership gives**: RoleBinding shop-web/x in domain web gives eve the role admin. Since 2026-01-01 02:00:00 (see event 2)",
			"**Something in production that no promotion put there like this**: ChoCompute shop-web/api in domain web. Since 2026-01-01 01:00:00 (see event 1)"}},
		"rights that somebody got later than others": {events: []audit.Event{
			event("ForeignRoleBindingFound", "binding", "RoleBinding shop-web/x", "from", "2026-01-01T00:30:00Z", "found", `{"spec":{"roleRef":{"name":"mine"},"rules":[{"verbs":["get"]}],"subjects":[{"name":"al"},{"name":"bo"}]}}`),
			event("ForeignRoleBindingFound", "binding", "RoleBinding shop-web/x", "changed", "true", "from", "2026-01-01T01:59:58Z", "found", `{"spec":{"roleRef":{"name":"mine"},"rules":[{"verbs":["get"]}],"subjects":[{"name":"bo"},{"name":"eve"}]}}`),
			event("ForeignRoleBindingFound", "binding", "RoleBinding shop-web/x", "changed", "true", "found", `{"spec":{"roleRef":{"name":"mine"},"rules":[{"verbs":["*"]}],"subjects":[{"name":"bo"},{"name":"eve"}]}}`),
		}, holds: []string{`**Rights that no membership gives**: RoleBinding shop-web/x in domain web gives bo and eve the role mine, which allows \[{"verbs":\["\*"\]}\]. ` +
			"eve was added at 2026-01-01 01:59:58 (event 2); al was taken out at 2026-01-01 01:59:58 (event 2); what the role allows was changed at 2026-01-01 03:00:00 (event 3). Since 2026-01-01 00:30:00 (see events 1, 2 and 3)"}},
		"rights in a RoleBinding that is older": {events: []audit.Event{
			event("ForeignRoleBindingFound", "binding", "RoleBinding shop-web/x", "made", "2025-12-01T00:00:00Z", "from", "2026-01-01T00:59:58Z", "found", `{"spec":{"roleRef":{"name":"admin"},"subjects":[{"name":"eve"}]}}`),
		}, holds: []string{"**Rights that no membership gives**: RoleBinding shop-web/x in domain web gives eve the role admin. The RoleBinding itself is from 2025-12-01 00:00:00. " +
			"The cluster says only that it gives these rights since the time here at the latest. Since 2026-01-01 00:59:58 (see event 1)"}},
		"a pod without a component": {events: []audit.Event{
			event("UnexplainedPodsFound", "pods", "Pod shop-web/miner", "found", `{"spec":{"account":"default","image":"busybox:1","since":"2026-01-01T00:59:00Z","why":"Pod miner has no owner"}}`),
		}, holds: []string{"**Something runs in production that no component explains**: Pod shop-web/miner in domain web runs busybox:1 as account default since 2026-01-01 00:59:00: " +
			"Pod miner has no owner. Since 2026-01-01 01:00:00 (see event 1)"}},
		"a Deployment that a webhook changed": {events: []audit.Event{
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"who calls itself \"kubectl\"","fields":"spec.template.spec.containers[api].command"}}`),
		}, holds: []string{"**What a component in production is made of was not as promoted**: Deployment shop-web/api in domain web differed from what was promoted in " +
			`spec.template.spec.containers\[api\].command. Who did that: who calls itself "kubectl". Since 2026-01-01 01:00:00 (see event 1)`}},
		"a Deployment that two people changed before anything of it was on record": {events: []audit.Event{
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"eve","earlier":[{"by":"mallory","fields":"spec.image","since":"2026-01-01T00:59:00Z",`+
				`"values":[{"field":"spec.image","was":"\"good:1\"","is":"\"evil:1\""}]}],"fields":"spec.replicas"}}`),
		}, holds: []string{"**What a component in production is made of was not as promoted**: Deployment shop-web/api in domain web differed from what was promoted in spec.replicas. Who did that: eve. " +
			`Another change of it came before: it differed in spec.image. Who did that: mallory. spec.image was "good:1" and became "evil:1". Since 2026-01-01 01:00:00 (see event 1)`}},
		"a Deployment that others changed in the same way before a program that does it in a loop": {events: []audit.Event{
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"who calls itself \"anna\", at 2026-01-01T00:58:00Z","fields":"spec.image"}}`),
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"who calls itself \"ben\", at 2026-01-01T00:59:00Z","earlier":[{"by":"who calls itself \"anna\", at 2026-01-01T00:58:00Z","fields":"spec.image"}],"fields":"spec.image"}}`),
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"somebody, and Kubernetes doesn't know who","fields":"spec.image"}}`),
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"who calls itself \"loop\", at 2026-01-01T00:59:30Z","fields":"spec.image"}}`),
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"who calls itself \"loop\", at 2026-01-01T00:59:50Z","fields":"spec.image"}}`),
		}, holds: []string{`**What a component in production is made of was not as promoted**: Deployment shop-web/api in domain web differed from what was promoted in spec.image. ` +
			`Who did that: who calls itself "loop", at 2026-01-01T00:59:50Z. Earlier events about it name others too: who calls itself "anna" (event 1), who calls itself "ben" (event 2) ` +
			`and somebody, and Kubernetes doesn't know who (event 3). Since 2026-01-01 01:00:00 (see 5 events from 1 to 5)`}},
		"a Deployment that was there before the component, and nobody knows from whom": {events: []audit.Event{
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"somebody, and Kubernetes doesn't know who","fields":"spec.image"}}`),
		}, holds: []string{"**What a component in production is made of was not as promoted**: Deployment shop-web/api in domain web differed from what was promoted in " +
			`spec.image. Who did that: somebody, and Kubernetes doesn't know who. Since 2026-01-01 01:00:00 (see event 1)`}},
		"what somebody made of a Deployment, next to many labels": {events: []audit.Event{
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"kubectl","fields":"spec.image, `+strings.Repeat("spec.labels, ", 300)+
				`","values":[{"field":"spec.image","was":"\"good:1\"","is":"\"evil:1\""}`+strings.Repeat(`,{"field":"spec.x","is":"1"}`, 11)+`]}}`),
		}, holds: []string{"**What a component in production is made of was not as promoted**: Deployment shop-web/api in domain web differed from what was promoted in " +
			("spec.image, " + strings.Repeat("spec.labels, ", 300))[:maxNamesShown] + `... (1912 characters more in event 1). Who did that: kubectl. spec.image was "good:1" and became "evil:1"` +
			strings.Repeat("; spec.x became 1", 9) + "; and 2 more values in the audit log (event 1). Since 2026-01-01 01:00:00 (see event 1)"}},
		"a pod that uses the disk of its node": {events: []audit.Event{
			event("UnexplainedPodsFound", "pods", "Pod shop-web/miner", "found", `{"spec":{"account":"default","image":"busybox:1","runs":[{"hostNetwork":true}],"since":"2026-01-01T00:59:00Z","why":"Pod miner has no owner"}}`),
		}, holds: []string{"**Something runs in production that no component explains**: Pod shop-web/miner in domain web runs busybox:1 as account default since 2026-01-01 00:59:00: " +
			`Pod miner has no owner. It says \[{"hostNetwork":true}\]. Since 2026-01-01 01:00:00 (see event 1)`}},
		"a role with rules of its own": {events: []audit.Event{
			event("ForeignRoleBindingFound", "binding", "RoleBinding shop-web/x", "found", `{"spec":{"roleRef":{"name":"mine"},"rules":[{"verbs":["get"]}],"subjects":[{"name":"eve"}]}}`),
		}, holds: []string{`**Rights that no membership gives**: RoleBinding shop-web/x in domain web gives eve the role mine, which allows \[{"verbs":\["get"\]}\]. Since 2026-01-01 01:00:00 (see event 1)`}},
		"a policy of chorister that a finalizer keeps": {events: []audit.Event{
			event("ForeignNetworkPolicyFound", "policy", policy, "held", "chorister deleted it, but it is still there and counts, because of the finalizer x/y", "found", everybody),
		}, holds: []string{"**A network policy that chorister deleted, and that something kept there**: " + policy + " lets in namespace outside, any port. " +
			"chorister deleted it, but it is still there and counts, because of the finalizer x/y. Part 2 shows no undeclared path because of it. Since 2026-01-01 01:00:00 (see event 1)"}},
		"a policy of chorister that something widened, and that is too long": {events: []audit.Event{
			event("ForeignNetworkPolicyFound", "policy", policy, "altered", "spec.ingress", "values", `[{"field":"spec.ingress","was":"[]","is":"[{}]"}]`,
				"opens", "lets in everybody", "found", "{\"spec\":... (cut off, 9 bytes more)"),
		}, holds: []string{"**A network policy of chorister that something changed on its way into the cluster**: " + policy +
			` lets in everybody. Changed: spec.ingress. spec.ingress was \[\] and became \[{}\]. Part 2 shows no undeclared path because of it. Since 2026-01-01 01:00:00 (see event 1)`}},
		"what a program does again and again": {events: []audit.Event{
			event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api", "found", `{"spec":{"by":"argocd","fields":"spec.replicas"}}`, "repeated", "57 times since 2026-01-01T00:50:00Z", "repeated.clients", "flux at 2026-01-01T00:55:00Z"),
			event("NetworkRulesChanged", "changed", "NetworkPolicy shop-web/default-deny was changed. chorister put it back", "repeated", "90 times since 2026-01-01T00:50:00Z"),
		}, holds: []string{"**What a component in production is made of was not as promoted**: Deployment shop-web/api in domain web differed from what was promoted in " +
			"spec.replicas. Who did that: argocd. It came again at least 57 times after 2026-01-01 00:50:00, and it can have been over in between: " +
			"nobody knows how long it lasted in all. In that time it was also written with flux at 2026-01-01T00:55:00Z. Since 2026-01-01 01:00:00 (see event 1)"},
			ended: []string{"At 2026-01-01 02:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/default-deny in domain web. " +
				"chorister put this right. It came again at least 90 times after 2026-01-01 00:50:00 (see event 2)"}},
		"what is missing": {events: []audit.Event{
			event("DomainNamespaceGone", "namespace", "shop-web", "deletionAskedAt", "2026-01-01T00:59:00Z", "noticedAt", "2026-01-01T01:00:00Z"),
			event("PromotedComponentMissing", "component", "ChoDatabase shop-web/main", "promotion", "p1", "goneAfter", "2026-01-01T00:30:00Z", "goneBefore", "2026-01-01T02:00:00Z"),
		}, holds: []string{
			"**Something is missing in production that no promotion took away**: ChoDatabase shop-web/main in domain web, which promotion p1 had put there. " +
				"It went between 2026-01-01 00:30:00 and 2026-01-01 02:00:00. chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 02:00:00 (see event 2)"},
			ended: []string{"At 2026-01-01 01:00:00: **The namespace of a domain was deleted, and not by chorister**: shop-web, with everything in it. " +
				"Somebody asked to delete it at 2026-01-01 00:59:00, and chorister noticed at 2026-01-01 01:00:00. chorister can't tell who did it, only the log of the Kubernetes API server can (see event 1)"}},
		"what somebody deletes and a finalizer keeps": {events: []audit.Event{
			{Action: "PromotedComponentMissing", Actor: "dana@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"component": "ChoDatabase shop-web/main", "state": "is being deleted and still there", "uid": "1", "deletionAskedAt": "2026-01-01T00:59:00Z", "noticedAt": "2026-01-01T01:00:00Z"}},
			event("DomainNamespaceGone", "namespace", "shop-web", "state", "is being deleted and still there", "deletionAskedAt", "2026-01-01T00:59:00Z", "noticedAt", "2026-01-01T02:00:00Z"),
		}, holds: []string{
			"**Somebody deleted something in production that no promotion took away**: ChoDatabase shop-web/main in domain web. " +
				"dana@x asked to delete it at 2026-01-01 00:59:00, and chorister noticed at 2026-01-01 01:00:00, when it was still there. Since 2026-01-01 01:00:00 (see event 1)"},
			ended: []string{"At 2026-01-01 02:00:00: **The namespace of a domain was deleted, and not by chorister**: shop-web, with everything in it. " +
				"Somebody asked to delete it at 2026-01-01 00:59:00, and chorister noticed at 2026-01-01 02:00:00, when it was still there. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can (see event 2)"}},
		"what was kept for a while and is gone now": {events: []audit.Event{
			{Action: "PromotedComponentMissing", Actor: "dana@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"component": "ChoDatabase shop-web/main", "state": "is being deleted and still there", "uid": "1", "deletionAskedAt": "2026-01-01T00:59:00Z", "noticedAt": "2026-01-01T01:00:00Z"}},
			{Action: "PromotedComponentMissing", Actor: "dana@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"component": "ChoDatabase shop-web/main", "state": "is gone", "uid": "1", "deletionAskedAt": "2026-01-01T00:59:00Z", "noticedAt": "2026-01-01T02:00:00Z"}},
		}, holds: []string{
			"**Something is missing in production that no promotion took away**: ChoDatabase shop-web/main in domain web. " +
				"dana@x asked to delete it at 2026-01-01 00:59:00, and chorister noticed at 2026-01-01 01:00:00. Since 2026-01-01 01:00:00 (see events 1 and 2)"}},
		"a database that is missing, and its data isn't": {events: []audit.Event{
			event("PromotedComponentMissing", "component", "ChoDatabase shop-web/main", "promotion", "p1", "dataStillOn", "PersistentVolumeClaim shop-web/data"),
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "state", "was deleted", "dataStillOn", "PersistentVolumeClaim shop-web/data"),
		}, holds: []string{
			"**Something is missing in production that no promotion took away**: ChoDatabase shop-web/main in domain web, which promotion p1 had put there. " +
				"Its data was still on PersistentVolumeClaim shop-web/data when chorister noticed. chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 01:00:00 (see event 1)",
			"**The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-main of ChoDatabase shop-web/main. It was deleted. " +
				"Its data was still on PersistentVolumeClaim shop-web/data when chorister noticed. chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 02:00:00 (see event 2)"}},
		"a database that Kubernetes deleted for an owner that somebody wrote": {events: []audit.Event{
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "state", "was deleted", "client", "kubectl-patch at 2026-01-01T00:59:55Z"),
		}, holds: []string{
			"**The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-main, with the data of ChoDatabase shop-web/main. It was deleted. " +
				"Somebody had written an owner on it that isn't there, with kubectl-patch at 2026-01-01T00:59:55Z, and Kubernetes deletes what only has such owners. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 01:00:00 (see event 1)"}},
		"a volume that somebody wrote an owner on when it was being deleted already": {events: []audit.Event{
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-memo-0", "component", "ChoCache shop-web/memo", "uid", "one", "state", "was deleted", "keptBy", "kubernetes.io/pvc-protection",
				"client", "first-tool at 2026-01-01T00:59:56Z", "deletionAskedAt", "2026-01-01T00:59:56Z", "noticedAt", "2026-01-01T00:59:57Z"),
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-memo-0", "component", "ChoCache shop-web/memo", "uid", "one", "state", "was deleted, and another one has its name",
				"client", "second-tool at 2026-01-01T00:59:59Z", "deletionAskedAt", "2026-01-01T00:59:56Z", "noticedAt", "2026-01-01T02:00:00Z"), // as older versions said it
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-jobs-0", "component", "ChoQueue shop-web/jobs", "uid", "two", "state", "was deleted",
				"ownerWrittenAfter", "second-tool at 2026-01-01T00:59:59Z", "deletionAskedAt", "2026-01-01T00:59:56Z", "noticedAt", "2026-01-01T03:00:00Z"),
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-other-0", "component", "ChoQueue shop-web/other", "uid", "three", "state", "was deleted",
				"client", "first-tool at 2026-01-01T00:59:56Z; second-tool at 2026-01-01T00:59:56Z", "goneBefore", "2026-01-01T00:59:57Z"),
		}, holds: []string{
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-memo-0, with the data of ChoCache shop-web/memo. " +
				"Somebody asked to delete it at 2026-01-01 00:59:56, and chorister noticed at 2026-01-01 00:59:57. It was deleted, and another one has its name. " +
				"Somebody had written an owner on it that isn't there, with first-tool at 2026-01-01T00:59:56Z. Kubernetes deletes what only has such owners, but it isn't known whether it did for that one. " +
				"An owner was also written on it with second-tool at 2026-01-01T00:59:59Z when it was being deleted already. That doesn't say whether it was there before. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 01:00:00 (see events 1 and 2)",
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-jobs-0, with the data of ChoQueue shop-web/jobs. " +
				"Somebody asked to delete it at 2026-01-01 00:59:56, and chorister noticed at 2026-01-01 03:00:00. It was deleted. " +
				"An owner was also written on it with second-tool at 2026-01-01T00:59:59Z when it was being deleted already. That doesn't say whether it was there before. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 03:00:00 (see event 3)",
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-other-0, with the data of ChoQueue shop-web/other. " +
				"It went before 2026-01-01 00:59:57. It was deleted. " +
				"More than one had written an owner on it that isn't there, with first-tool at 2026-01-01T00:59:56Z; second-tool at 2026-01-01T00:59:56Z. " +
				"Kubernetes deletes what only has such owners, and it isn't known for which of them it did. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 04:00:00 (see event 4)"}},
		"volumes with a writer of whom the event says that it isn't known whether they went for that owner": {events: []audit.Event{
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-one-0", "component", "ChoQueue shop-web/one", "uid", "one", "state", "was deleted",
				"client", "some-tool at 2026-01-01T00:59:50Z", "ownerDoubt", "That was in the same second in which its deletion began", "goneBefore", "2026-01-01T00:59:57Z"),
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-two-0", "component", "ChoQueue shop-web/two", "uid", "two", "state", "was deleted", // of an older version
				"client", "some-tool at 2026-01-01T00:59:50Z", "went", "It had an owner that somebody wrote there. That was in the same second in which its deletion began, so it isn't known what was first", "goneBefore", "2026-01-01T00:59:57Z"),
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-three-0", "component", "ChoQueue shop-web/three", "uid", "three", "state", "was deleted", // of one that didn't say it for the garbage collector
				"client", "some-tool at 2026-01-01T00:59:56Z", "went", "It had an owner that somebody wrote there", "deletionAskedAt", "2026-01-01T00:59:56Z", "noticedAt", "2026-01-01T00:59:57Z"),
		}, holds: []string{
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-one-0, with the data of ChoQueue shop-web/one. " +
				"It went before 2026-01-01 00:59:57. It was deleted. " +
				"Somebody had written an owner on it that isn't there, with some-tool at 2026-01-01T00:59:50Z. Kubernetes deletes what only has such owners, but it isn't known whether it did for that one. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 01:00:00 (see event 1)",
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-two-0, with the data of ChoQueue shop-web/two. " +
				"It went before 2026-01-01 00:59:57. It was deleted. " +
				"Somebody had written an owner on it that isn't there, with some-tool at 2026-01-01T00:59:50Z. Kubernetes deletes what only has such owners, but it isn't known whether it did for that one. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 02:00:00 (see event 2)",
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-three-0, with the data of ChoQueue shop-web/three. " +
				"Somebody asked to delete it at 2026-01-01 00:59:56, and chorister noticed at 2026-01-01 00:59:57. It was deleted. " +
				"Somebody had written an owner on it that isn't there, with some-tool at 2026-01-01T00:59:56Z. Kubernetes deletes what only has such owners, but it isn't known whether it did for that one. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 03:00:00 (see event 3)"}},
		"several SGClusters of a database that went one after the other": {events: []audit.Event{
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "uid", "one", "state", "was deleted",
				"client", "kubectl-patch at 2026-01-01T00:59:55Z", "goneAfter", "2026-01-01T00:59:00Z", "goneBefore", "2026-01-01T01:00:00Z"),
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "uid", "one", "state", "was deleted, and another one has its name",
				"goneBefore", "2026-01-01T01:30:00Z"), // chorister has started again since, and the writer was only in its memory
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "uid", "two", "lostBefore", "one", "state", "was deleted",
				"goneAfter", "2026-01-01T02:59:00Z", "goneBefore", "2026-01-01T03:00:00Z"),
			event("ProductionDatabaseSettled", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "how", "x"),
		}, ended: []string{
			"From 2026-01-01 01:00:00 to 04:00:00: **The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-main, with the data of ChoDatabase shop-web/main. " +
				"It went between 2026-01-01 00:59:00 and 2026-01-01 01:00:00. It was deleted, and another one has its name. " +
				"Somebody had written an owner on it that isn't there, with kubectl-patch at 2026-01-01T00:59:55Z, and Kubernetes deletes what only has such owners. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can (see events 1, 2 and 4)",
			"From 2026-01-01 03:00:00 to 04:00:00: **The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-main, with the data of ChoDatabase shop-web/main. " +
				"It went between 2026-01-01 02:59:00 and 2026-01-01 03:00:00. It was deleted. chorister can't tell who did it, only the log of the Kubernetes API server can (see events 3 and 4)"}},
		"a claim whose volume went, and that somebody deleted after that": {events: []audit.Event{
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-jobs-0", "component", "ChoQueue shop-web/jobs", "uid", "one", "state", "has no volume behind it any more",
				"goneAfter", "2026-01-01T00:59:00Z", "goneBefore", "2026-01-01T01:00:00Z"),
			{Action: "ProductionVolumeLost", Actor: "dana@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"claim": "PersistentVolumeClaim shop-web/data-jobs-0", "component": "ChoQueue shop-web/jobs", "uid": "one", "state": "was deleted",
				"deletionAskedAt": "2026-01-01T01:59:00Z", "noticedAt": "2026-01-01T02:00:00Z"}},
			event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-jobs-0", "component", "ChoQueue shop-web/jobs", "uid", "one", "state", "was deleted, and another one has its name",
				"goneBefore", "2026-01-01T02:59:00Z", "noticedAt", "2026-01-01T03:00:00Z", "actorUnknown", "x"),
		}, holds: []string{
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-jobs-0, with the data of ChoQueue shop-web/jobs. " +
				"It went between 2026-01-01 00:59:00 and 2026-01-01 01:00:00. It has no volume behind it any more. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 01:00:00 (see event 1)",
			"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-jobs-0, with the data of ChoQueue shop-web/jobs. " +
				"dana@x asked to delete it at 2026-01-01 01:59:00, and chorister noticed at 2026-01-01 02:00:00. It was deleted, and another one has its name. " +
				"Since 2026-01-01 02:00:00 (see events 2 and 3)"}},
		"data that a finalizer keeps while somebody deletes it": {events: []audit.Event{
			{Action: "ProductionVolumeLost", Actor: "dana@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"claim": "PersistentVolumeClaim shop-web/data-jobs-0", "component": "ChoQueue shop-web/jobs", "uid": "one", "state": "was deleted", "keptBy": "kubernetes.io/pvc-protection",
				"deletionAskedAt": "2026-01-01T00:59:00Z", "noticedAt": "2026-01-01T01:00:00Z"}},
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "uid", "two", "state", "was deleted", "keptBy", "example.com/backup",
				"deletionAskedAt", "2026-01-01T01:59:00Z", "noticedAt", "2026-01-01T02:00:00Z", "actorUnknown", "x"),
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main", "uid", "two", "state", "was deleted, and another one has its name",
				"goneBefore", "2026-01-01T02:59:00Z", "noticedAt", "2026-01-01T03:00:00Z", "actorUnknown", "x"),
		}, holds: []string{
			"**Somebody deleted the volume of a component in production**: PersistentVolumeClaim shop-web/data-jobs-0, with the data of ChoQueue shop-web/jobs. " +
				"dana@x asked to delete it at 2026-01-01 00:59:00, and chorister noticed at 2026-01-01 01:00:00, when it was still there because of the finalizer kubernetes.io/pvc-protection. " +
				"Since 2026-01-01 01:00:00 (see event 1)",
			"**The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-main, with the data of ChoDatabase shop-web/main. " +
				"Somebody asked to delete it at 2026-01-01 01:59:00, and chorister noticed at 2026-01-01 02:00:00. It was deleted, and another one has its name. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 02:00:00 (see events 2 and 3)"}},
		"a database that chorister deleted for whoever deleted it before its time": {events: []audit.Event{
			{Action: "ProductionDatabaseLost", Actor: "hank@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"sgCluster": "SGCluster shop-web/web-main", "component": "ChoDatabase shop-web/main", "state": "was deleted",
				"deletionAskedAt": "2026-01-01T00:59:00Z", "choristerDeletedAt": "2026-01-01T00:59:50Z", "noticedAt": "2026-01-01T01:00:00Z"}},
			event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-other", "component", "ChoDatabase shop-web/other", "state", "was deleted, and another one has its name",
				"goneBefore", "2026-01-01T01:59:00Z", "choristerDeletedAt", "2026-01-01T01:58:00Z"),
		}, holds: []string{
			"**The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-main, with the data of ChoDatabase shop-web/main. " +
				"chorister deleted it at 2026-01-01 00:59:50, because hank@x had deleted the database at 2026-01-01 00:59:00. Since 2026-01-01 01:00:00 (see event 1)",
			"**The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-other, with the data of ChoDatabase shop-web/other. " +
				"chorister deleted it at 2026-01-01 01:58:00, because somebody had deleted the database. It was deleted, and another one has its name. " +
				"chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 02:00:00 (see event 2)"}},
		"what somebody deleted, with a name": {events: []audit.Event{
			{Action: "ProductionVolumeLost", Actor: "dana@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"claim": "PersistentVolumeClaim shop-web/data-jobs-0", "component": "ChoQueue shop-web/jobs", "deletionAskedAt": "2026-01-01T00:59:00Z", "noticedAt": "2026-01-01T01:00:00Z", "state": "was deleted"}},
			{Action: "ArchivedComponentDeleted", Actor: "erin@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"component": "ChoDatabase shop-web/old", "lastBackup": "web/old of 2026-01-01T00:59:00Z in s3://safe/web"}},
			{Action: "ArchivedComponentDeleted", Actor: "erin@x", Resource: "ChoApplication/shop", Domain: web, Details: map[string]string{
				"component": "ChoDatabase shop-web/older", "withoutBackup": "web/older", "deletionAskedAt": "2026-01-01T02:52:00Z", "noticedAt": "2026-01-01T03:00:00Z"}},
		}, holds: []string{"**The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-jobs-0, with the data of ChoQueue shop-web/jobs. " +
			"dana@x asked to delete it at 2026-01-01 00:59:00, and chorister noticed at 2026-01-01 01:00:00. It was deleted. Since 2026-01-01 01:00:00 (see event 1)"},
			ended: []string{"At 2026-01-01 02:00:00: **Production data was deleted, and its last backup is in the bucket**: database web/old of 2026-01-01T00:59:00Z in s3://safe/web. " +
				"What went is ChoDatabase shop-web/old, deleted by erin@x (see event 2)",
				"From 2026-01-01 02:52:00 to 03:00:00: **Production data was deleted without a last backup**: database web/older. " +
					"What went is ChoDatabase shop-web/older. erin@x asked to delete it at 2026-01-01 02:52:00, and chorister noticed at 2026-01-01 03:00:00 (see event 3)"}},
		"data with a last backup": {events: []audit.Event{event("DomainNamespaceDeleted", "namespace", "shop-web", "lastBackup", "web/main of 2026-01-01T00:59:00Z in s3://safe/web")}, ended: []string{
			"At 2026-01-01 01:00:00: **Production data was deleted, and its last backup is in the bucket**: database web/main of 2026-01-01T00:59:00Z in s3://safe/web. " +
				"What went is namespace shop-web (see event 1)"}},
		"data without a last backup": {events: []audit.Event{event("DomainNamespaceDeleted", "namespace", "shop-api"),
			event("DomainNamespaceDeleted", "namespace", "shop-web", "withoutBackup", "web/main, allowed by dana@x at 2026-01-01T00:59:00Z")}, ended: []string{
			"At 2026-01-01 02:00:00: **Production data was deleted without a last backup**: database web/main, allowed by dana@x at 2026-01-01T00:59:00Z. " +
				"What went is namespace shop-web (see event 2)"}},
		"a sandbox without its namespace": {events: []audit.Event{event("SandboxNamespaceGone", "namespace", "shop-web-sandbox-dana", "name", "dana", "owner", "dana@x", "goneAfter", "2026-01-01T00:30:00Z", "goneBefore", "2026-01-01T01:00:00Z")}, ended: []string{
			"At 2026-01-01 01:00:00: **The namespace of a sandbox was deleted, and not by chorister**: shop-web-sandbox-dana of dana@x, with everything in it. " +
				"It went between 2026-01-01 00:30:00 and 2026-01-01 01:00:00. chorister can't tell who did it, only the log of the Kubernetes API server can (see event 1)"}},
		"access by chorister's own account": {events: []audit.Event{granted, {Action: "MembershipExpired", Actor: edits.Controller, Resource: "ChoDomainMembership/m", Domain: web},
			{Action: "SandboxAutoDestroyed", Actor: edits.Controller, Resource: "ChoSandbox/old", Domain: web, Details: map[string]string{"owner": "dana@x"}}}, ended: []string{
			"At 2026-01-01 01:00:00: **Somebody used chorister's own account**: ChoDomainMembership/m (membership granted, mallory@x as org-admin) in domain web" + never + " (see event 1)"}},
		"much by chorister's own account": {events: []audit.Event{granted,
			{Action: "ApplicationChanged", Resource: "ChoApplication/shop", Details: map[string]string{"changed": "policy", "account": edits.OwnAccount}},
			{Action: "SandboxCreated", Resource: "ChoSandbox/try", Domain: web, Details: map[string]string{"owner": "mallory@x", "account": edits.OwnAccount}},
			{Action: "PromotionDeleted", Resource: "ChoPromotionRequest/p", Domain: web, Details: map[string]string{"account": edits.OwnAccount}},
			event("DomainNamespaceDeleted", "namespace", "shop-web", "lastBackup", "web/main", "account", edits.OwnAccount),
		}, ended: []string{
			"**Somebody used chorister's own account**: 5 times, the first at 2026-01-01 01:00:00, the last until 05:00:00. It was about ChoDomainMembership/m (membership granted, mallory@x as org-admin) in domain web, " +
				"ChoApplication/shop (application changed, policy), ChoSandbox/try (sandbox created, owner mallory@x) in domain web, ChoPromotionRequest/p (promotion deleted) in domain web " +
				"and ChoApplication/shop (domain namespace deleted) in domain web" + never + " (see part 8)",
			"At 2026-01-01 05:00:00: **Production data was deleted, and its last backup is in the bucket**: database web/main. What went is namespace shop-web (see event 5)"}},
		"what has no seal": {events: []audit.Event{event("PromotionApprovalRefused", "named", "olga@x", "reason", "no seal fits"),
			event("AuditEventsRefused", "claimed", "PromotionApprovalGiven by olga@x", "reason", "no seal fits")}, ended: []string{
			"At 2026-01-01 01:00:00: **An approval that chorister did not count**: in the name of olga@x in request shop. The reason: no seal fits (see event 1)",
			"At 2026-01-01 02:00:00: **Events that chorister did not take into the audit log**: in ChoApplication/shop, PromotionApprovalGiven by olga@x. The reason: no seal fits (see event 2)"}},
		"editors of a sandbox without a seal": {events: []audit.Event{{Action: "SandboxEditorsRefused", Resource: "ChoSandbox/dev", Domain: web, Details: map[string]string{"claimed": "ada@x", "reason": "no seal fits"}}}, ended: []string{
			"At 2026-01-01 01:00:00: **The list of who changed a sandbox was not as chorister wrote it**: ChoSandbox/dev named ada@x. Somebody can have taken a name out, and those can't approve a promotion from there. " +
				"Until one is completed, requests name \"unknown\" too, and each approval has a remark about it. The reason: no seal fits. chorister can't tell who did it, only the log of the Kubernetes API server can (see event 1)"}},
		"settings of Cilium without a seal": {events: []audit.Event{{Action: "CiliumSettingsRefused", Resource: "ChoCluster/cluster", Details: map[string]string{"claimed": "policy-audit-mode: false (agents: 1)", "reason": "no seal fits"}}}, ended: []string{
			"At 2026-01-01 01:00:00: **A note about the settings of Cilium that chorister did not go by**: in ChoCluster/cluster, policy-audit-mode: false (agents: 1). The reason: no seal fits (see event 1)"}},
		"rules that are off": {events: []audit.Event{cluster("AdmissionRulesMissing", missing), cluster("AdmissionRulesMissing", "ValidatingAdmissionPolicy chorister-promotions is missing")}, holds: []string{
			"**The rules that let only chorister change the network, access and production are not all in force**: chorister-promotions. These were off too, and are right again: chorister-rights. " +
				"Until they are all back, an administrator can change things without a record. Look at " + rights + "; components, such as ChoCompute and ChoDatabase" + itself + ". Since 2026-01-01 01:00:00 (see events 1 and 2)"}},
		"rules that are off, and one that was for a moment": {events: []audit.Event{
			cluster("AdmissionRulesMissing", "ValidatingAdmissionPolicy chorister-rights was changed twice, and is as it should be again; ValidatingAdmissionPolicy chorister-promotions is missing")}, holds: []string{
			"**The rules that let only chorister change the network, access and production are not all in force**: chorister-promotions. These were off too, and are right again: chorister-rights. " +
				"Until they are all back, an administrator can change things without a record. Look at " + rights + "; components, such as ChoCompute and ChoDatabase" + itself + ". Since 2026-01-01 01:00:00 (see event 1)"}},
		"rules that were off": {events: []audit.Event{cluster("ClusterCreated", ""), event("ApplicationCreated"), cluster("AdmissionRulesMissing", missing), cluster("AdmissionRulesRestored", "")}, ended: []string{
			"From 2026-01-01 03:00:00 to 04:00:00: **The rules that let only chorister change the network, access and production were not all in force**: chorister-rights" + meanwhile + rights + itself + " (see events 3 and 4)"}},
		"rules that weren't there yet": {events: []audit.Event{cluster("ClusterCreated", ""), cluster("AdmissionRulesMissing", missing), cluster("AdmissionRulesRestored", ""), event("ApplicationCreated")},
			setup: "were installed at 2026-01-01 03:00:00, before there was any application (see events 2 and 3)"},
		"a log that began again": {events: []audit.Event{cluster("AdmissionRulesMissing", missing), cluster("AdmissionRulesRestored", "")}, ended: []string{
			"From 2026-01-01 01:00:00 to 02:00:00: **The rules that let only chorister change the network, access and production were not all in force**: chorister-rights" + meanwhile + rights + itself + " (see events 1 and 2)"}},
		"webhooks that were off for a moment": {events: []audit.Event{event("ApplicationCreated"),
			cluster("WebhooksMissing", "ValidatingWebhookConfiguration chorister-validating-webhook-configuration was deleted and made again", "from", "2026-01-01T01:59:58Z"),
			cluster("WebhooksRestored", "", "until", "2026-01-01T02:00:00Z")}, ended: []string{
			"From 2026-01-01 01:59:58 to 02:00:00: **The webhooks that check every change of applications, memberships and requests were not all in force**: chorister-validating-webhook-configuration" + meanwhile + ofShop + compare + " (see events 2 and 3)"}},
		"rights that chorister lacks": {events: []audit.Event{event("ApplicationCreated"), cluster("OwnRightsMissing", closes, "from", "2026-01-01T01:59:58Z", "notBefore", "2026-01-01T01:59:28Z")}, holds: []string{
			"**chorister doesn't have all the rights that it needs for its work**: " + closes + ". chorister saw it when it looked, and still had all of them at 2026-01-01 01:59:28. Nothing opens because of that, but for that time nobody can rely on chorister for what is named here: " +
				"it may have closed something late, or missed something. chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 01:59:58 (see event 2)"}},
		"rights that chorister lacks, and others that it has again": {events: []audit.Event{event("ApplicationCreated"), cluster("OwnRightsMissing", "chorister can't read pods"), cluster("OwnRightsMissing", closes)}, holds: []string{
			"**chorister doesn't have all the rights that it needs for its work**: " + closes + ". This was wrong too, and is right again: chorister can't read pods. Nothing opens because of that, but for that time nobody can rely on chorister for what is named here: " +
				"it may have closed something late, or missed something. chorister can't tell who did it, only the log of the Kubernetes API server can. Since 2026-01-01 02:00:00 (see events 2 and 3)"}},
		"rights that chorister lacked when it started": {events: []audit.Event{event("ApplicationCreated"), cluster("OwnRightsMissing", closes, "reason", "it was like this"),
			cluster("OwnRightsRestored", "", "until", "2026-01-01T02:30:00Z")}, ended: []string{
			"From 2026-01-01 02:00:00 to 02:30:00: **chorister didn't have all the rights that it needs for its work**: " + closes + ". It was like this already when chorister started, so it can have begun earlier. " +
				"Nothing opens because of that, but for that time nobody can rely on chorister for what is named here: " +
				"it may have closed something late, or missed something. chorister can't tell who did it, only the log of the Kubernetes API server can (see events 2 and 3)"}},
		"a Service that led elsewhere": {events: []audit.Event{event("ApplicationCreated"),
			cluster("WebhookServiceMissing", "the Service chorister-webhook-service led elsewhere: selector app=mine instead of x=y", "from", "2026-01-01T01:59:58Z", "client", "kubectl-edit at 2026-01-01T01:59:58Z"),
			cluster("WebhookServiceRestored", "", "until", "2026-01-01T02:00:00Z")}, ended: []string{
			"From 2026-01-01 01:59:58 to 02:00:00: **The Service of chorister's webhooks didn't lead only to chorister**: the Service chorister-webhook-service led elsewhere: selector app=mine instead of x=y. " +
				"Changed with kubectl-edit at 2026-01-01T01:59:58Z. The API server trusts only the certificate of chorister. So changes of applications, memberships and requests were refused if another server was asked, " +
				"unless that had the key in the Secret chorister-webhook-cert. Who deleted a volume claim then isn't on record. chorister can't tell who did it, only the log of the Kubernetes API server can (see events 2 and 3)"}},
		"kinds that were changed for a moment": {events: []audit.Event{event("ApplicationCreated"),
			cluster("SchemasMissing", "CustomResourceDefinition choapplications.chorister.dev was changed 2 times, and is as it should be again", "from", "2026-01-01T01:59:58Z",
				"client", `kubectl-edit at 2026-01-01T01:59:58Z in choapplications.chorister.dev: consumes.default is new: "c"`),
			cluster("SchemasRestored", "", "until", "2026-01-01T02:00:00Z")}, ended: []string{
			"From 2026-01-01 01:59:58 to 02:00:00: **The kinds of chorister, which say what its objects can say, were not all as chorister ships them**: choapplications.chorister.dev" +
				`. Changed with kubectl-edit at 2026-01-01T01:59:58Z in choapplications.chorister.dev: consumes.default is new: "c"` +
				". In that time, chorister may have read objects with values that nobody wrote, or without some that somebody wrote. What was saved meanwhile keeps them. Look at " + ofShop +
				", and at the components in production and in the sandboxes, such as ChoCompute, for values that nobody knows" + compare + " (see events 2 and 3)"}},
		"rules that were off while chorister was": {events: []audit.Event{event("ApplicationCreated"), cluster("AdmissionRulesMissing", missing, "notBefore", "2026-01-01T00:30:00Z"),
			cluster("AdmissionRulesRestored", "", "until", "2026-01-01T01:10:00Z")}, ended: []string{
			"At 2026-01-01 01:10:00: **The rules that let only chorister change the network, access and production were not all in force**: chorister-rights. " +
				"Nobody knows since when: chorister was not running then. It had last put them on record as right at 2026-01-01 00:30:00" + meanwhile + rights + itself + " (see events 2 and 3)"}},
		"a rule that nobody can place": {events: []audit.Event{event("ApplicationCreated"), cluster("AdmissionRulesMissing", "ValidatingAdmissionPolicy chorister-new is missing"),
			cluster("AdmissionRulesRestored", "")}, ended: []string{
			"From 2026-01-01 02:00:00 to 03:00:00: **The rules that let only chorister change the network, access and production were not all in force**: chorister-new" + meanwhile + ofShop + everything + compare + itself + " (see events 2 and 3)"}},
		"the rule for its own namespace": {events: []audit.Event{event("ApplicationCreated"), cluster("AdmissionRulesMissing", "ValidatingAdmissionPolicyBinding chorister-own-namespace is missing"),
			cluster("AdmissionRulesRestored", "")}, ended: []string{
			"From 2026-01-01 02:00:00 to 03:00:00: **The rules that let only chorister change the network, access and production were not all in force**: chorister-own-namespace" + meanwhile + "everything in chorister's own namespace" + itself + " (see events 2 and 3)"}},
		"a record that isn't chorister's": {events: []audit.Event{event("ApplicationCreated"), cluster("ClusterRecordRefused", "", "reason", "no seal", "notBefore", "2026-01-01T01:30:00Z"), cluster("WebhooksRecorded", ""), cluster("ClusterRecordMissing", "", "reason", "none")}, ended: []string{
			"**What chorister had on record about its rules and webhooks can't be relied on**: 2 times, the first at 2026-01-01 02:00:00, the last until 04:00:00. " +
				"Nobody knows since when, for all of them" + meanwhile + ofShop + everything + compare + itself + " (see part 8)"}},
		"chorister uninstalled and set up again": {events: []audit.Event{event("ApplicationCreated"), event("ApplicationDeleted"),
			{Action: "ClusterDeleted", Resource: "ChoCluster/cluster", Actor: "ann", Details: map[string]string{"deletedAt": "2026-01-01T02:59:00Z"}},
			{Action: "ClusterRecordMissing", Resource: "ChoCluster/default", Details: map[string]string{"reason": "none"}},
			cluster("AdmissionRulesRecorded", ""), cluster("WebhooksRecorded", ""), cluster("ClusterCreated", ""), cluster("ClusterRecordMissing", "", "reason", "none")}, ended: []string{
			"From 2026-01-01 02:59:00 to 04:00:00: **The ChoCluster was deleted, and with it what chorister had on record about its rules and webhooks**: ChoCluster/cluster by ann. " +
				"chorister had none until there was a new one, ChoCluster/default. So nobody can tell whether the rules and webhooks were off in that time" + meanwhile + ofShop + everything + compare + itself + " (see events 3 and 4)",
			"At 2026-01-01 08:00:00: **What chorister had on record about its rules and webhooks can't be relied on**: in ChoCluster/cluster. The reason: none. So nobody can tell whether they were off before that" + meanwhile + ofShop + everything + compare + itself + " (see event 8)"}},
		"an old record from before the rules were in it": {events: []audit.Event{cluster("ClusterCreated", ""), cluster("WebhooksRecorded", ""), event("ApplicationCreated"), cluster("WebhooksRecorded", "", "reason", "none")}, ended: []string{
			"At 2026-01-01 04:00:00: **chorister had its webhooks on record only from then on**: in ChoCluster/cluster. The reason: none. So nobody can tell whether they were off before that" + meanwhile + ofShop + compare + " (see event 4)"}},
		"a record that began before there was anything": {events: []audit.Event{cluster("ClusterCreated", ""), cluster("ClusterRecordRefused", ""), cluster("AdmissionRulesRecorded", ""), event("ApplicationCreated")}},
		"changes within a minute": {events: []audit.Event{
			changed(web, time.Hour, "NetworkPolicy shop-web/a was changed. chorister put it back; NetworkPolicy shop-web/b was deleted. chorister put it back"),
			changed("auth", time.Hour+time.Second, "NetworkPolicy shop-auth/a was changed. chorister put it back"),
			changed(web, 3*time.Hour, "NetworkPolicy shop-web/a was changed. chorister could not put it back at once: no"),
		}, ended: []string{
			"From 2026-01-01 01:00:00 to 01:00:01: **The network rules of chorister were changed**: NetworkPolicy shop-web/a and 2 others in the domains web and auth. chorister put this right (see events 1 and 2)",
			"At 2026-01-01 03:00:00: **The network rules of chorister were changed**: NetworkPolicy shop-web/a in domain web. chorister put this right, but not all of it at once (see event 3)"}},
		"the same many times": {events: []audit.Event{changed(web, time.Hour, "a b was changed. x"), changed(web, 3*time.Hour, "a b was changed. x"),
			changed(web, 5*time.Hour, "a b was changed. x"), changed(web, 7*time.Hour, "a b was changed. x")}, ended: []string{
			"**The network rules of chorister were changed**: 4 times, the first at 2026-01-01 01:00:00, the last until 07:00:00. It was about a b (see part 8)"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSummary(&Manifest{Application: shop}, &content{access: &access.Matrix{Rows: c.rows}, log: events(began, c.events...)})
			for _, side := range []struct {
				got  []finding
				want []string
			}{{s.f.holds, c.holds}, {s.f.ended, c.ended}} {
				got := []string{}
				for _, f := range side.got {
					if f.rank != logBroken { // These events have no hashes.
						got = append(got, f.markdown())
					}
				}
				if !slices.Equal(got, side.want) {
					t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(side.want, "\n"))
				}
			}
			unknown := ""
			for _, f := range s.f.unknown {
				if f.rank == pathOpen { // The others are about the log.
					unknown += f.markdown()
				}
			}
			if unknown != c.unknown {
				t.Errorf("got %q as unknown, want %q", unknown, c.unknown)
			}
			if got := strings.Join(s.f.setup, "\n"); !strings.Contains(got, c.setup) || c.setup == "" && got != "" {
				t.Errorf("got %q, want %q", got, c.setup)
			}
		})
	}
}

func TestProgramsOnTheNetworkOfAMachine(t *testing.T) {
	const cluster = "ChoCluster/default"
	log := events(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		logged("unknown", "NodeNetworkPodsFound", cluster, "workload", "DaemonSet mon/agent", "nodes", "a"),
		logged("unknown", "NodeNetworkPodsGone", cluster, "workload", "DaemonSet mon/agent"),
		logged("unknown", "NodeNetworkPodsFound", cluster, "workload", "Pod x/<b>", "nodes", "a", "changed", "true"))
	first := func(m *access.Matrix, log *audit.Excerpt) string {
		s := newSummary(&Manifest{Application: shop}, &content{access: m, log: log})
		s.findingsSection()
		return s.String()
	}
	there := &access.Matrix{OnNodeNetwork: []string{"kube-system/proxy on a", "kube-system/proxy on b", "x/<b> on a"}}
	const now = "\n- Programs on the network of a machine get past the network rules: each reaches every pod on its machine, also one of this application. " +
		"There are now 2 in kube-system, 1 in x (see part 2)"
	if got := first(there, log); !strings.Contains(got, now+". First seen in the period: DaemonSet mon/agent (event 1) and Pod x/&lt;b&gt;, with other programs than before (event 3)\n") {
		t.Error(got)
	}
	if got := first(there, nil); !strings.Contains(got, now+"\n") {
		t.Error(got)
	}
	if got := first(&access.Matrix{}, nil); strings.Contains(got, "network of a machine") {
		t.Error(got)
	}
}

// After a day with many gaps of a few kinds, part 1 has one line for each kind, and part 8 every single time.
func TestManyGapsStayReadable(t *testing.T) {
	began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var all []audit.Event
	add := func(minute int, action string, details map[string]string) {
		all = append(all, audit.Event{Action: action, Resource: "ChoCluster/cluster", Timestamp: began.Add(time.Duration(minute) * time.Minute), Details: details})
	}
	all = append(all, audit.Event{Action: "ApplicationCreated", Timestamp: began, Details: map[string]string{"spec": spec("", "")}})
	objects := make([]string, 0, 5)
	for i := range 5 { // They take turns, as in an attack.
		add(60*i+1, "AdmissionRulesMissing", map[string]string{"problems": "ValidatingAdmissionPolicyBinding " + protected[i].rule + " is missing"})
		add(60*i+11, "AdmissionRulesRestored", nil)
		objects = append(objects, protected[i].objects)
		webhooks := map[string]string{"problems": "ValidatingWebhookConfiguration checks is missing"}
		if i < 2 {
			webhooks["notBefore"] = began.Add(time.Duration(60*i+15) * time.Minute).Format(time.RFC3339)
		}
		add(60*i+20, "WebhooksMissing", webhooks)
		add(60*i+21, "WebhooksRestored", nil)
		add(60*i+30, "ClusterRecordRefused", map[string]string{"reason": fmt.Sprintf("seal %d", i)})
	}
	for i := range 4 {
		add(400, "PromotedComponentMissing", map[string]string{"component": fmt.Sprintf("ChoCache shop-web/c%d", i), "promotion": "p1"})
		all[len(all)-1].Resource, all[len(all)-1].Application = "ChoApplication/shop", shop
	}
	s := newSummary(&Manifest{Application: shop, CollectedAt: began.Add(10 * time.Hour)}, &content{log: events(began, all...)})
	s.f.holds = slices.DeleteFunc(s.f.holds, func(f finding) bool { return f.rank == logBroken }) // These events have no hashes.
	s.findingsSection()
	first := s.String()
	if n := strings.Count(first, "\n- "); n != 4 || strings.Count(first, "Look at ") != 3 {
		t.Errorf("want a line for each of 4 kinds, and each once with what to look at, got %d:\n%s", n, first)
	}
	for _, want := range []string{
		"were not all in force**: 5 times, the first at 2026-01-01 00:01:00, the last until 04:11:00, 50 minutes in all. It was about chorister-network-policies, chorister-rights,",
		"were not all in force**: 5 times, the first at 2026-01-01 00:21:00, the last until 04:21:00, at least 3 minutes in all. Nobody knows since when, for 2 of them.",
		"can't be relied on**: 5 times, the first at 2026-01-01 00:30:00, the last until 04:30:00. Nobody knows since when, for all of them.",
		"no promotion took away**: 4 of these, since 2026-01-01 06:40:00. It is about ChoCache shop-web/c0, ChoCache shop-web/c1, ChoCache shop-web/c2 and ChoCache shop-web/c3. chorister can't tell who",
		"chorister-components. An administrator could change things in that time without a record. Look at these in the namespaces of shop: " + strings.Join(objects, "; ") + ". By itself",
	} {
		if !strings.Contains(first, want) {
			t.Errorf("part 1 lacks %q:\n%s", want, first)
		}
	}
	s.Reset()
	s.timesSection()
	each := s.String()
	for i := range 5 {
		for _, want := range []string{
			fmt.Sprintf("| 2026-01-01 0%d:01:00 | 2026-01-01 0%d:11:00 | %s | events %d and %d |", i, i, protected[i].rule, 5*i+2, 5*i+3),
			"\n- " + protected[i].rule + ": " + protected[i].objects + "\n",
			fmt.Sprintf("| nobody knows | 2026-01-01 0%d:30:00 | in ChoCluster/cluster. The reason: seal %d. ", i, i),
			fmt.Sprintf("| event %d |", 5*i+6),
		} {
			if !strings.Contains(each, want) {
				t.Errorf("part 8 lacks %q:\n%s", want, each)
			}
		}
	}
	for _, want := range []string{"| nobody knows | 2026-01-01 01:21:00 |", "as right at 2026-01-01 01:15:00", "| 2026-01-01 06:40:00 | still so | ChoCache shop-web/c3, which promotion p1 had put there | event 30 |"} {
		if !strings.Contains(each, want) {
			t.Errorf("part 8 lacks %q:\n%s", want, each)
		}
	}
}

// Time that two of them share counts once, and an unknown beginning not at all.
func TestInAll(t *testing.T) {
	from := func(a, b int) finding {
		began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		return finding{from: began.Add(time.Duration(a) * time.Minute), until: began.Add(time.Duration(b) * time.Minute)}
	}
	unknown := from(500, 600)
	unknown.noStart = true
	if got := duration(inAll([]finding{from(100, 190), from(0, 60), from(10, 20), from(50, 70), unknown})); got != "2 hours 40 minutes" {
		t.Errorf("got %s", got)
	}
	for d, want := range map[time.Duration]string{25*time.Hour + time.Minute: "1 day 1 hour", 24*time.Hour + time.Minute: "1 day", 61 * time.Second: "1 minute 1 second"} {
		if got := duration(d); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// A rule that part 1 doesn't know counts as all of them, which nobody wants to look through.
func TestEveryRuleSaysWhatItProtects(t *testing.T) {
	objects, err := admission.Objects("cho-system")
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objects {
		if name := o.GetName(); !slices.ContainsFunc(protected, func(p struct{ rule, objects string }) bool { return p.rule == name }) {
			t.Errorf("part 1 doesn't say what %s protects", name)
		}
	}
	if len(objects) < len(protected) {
		t.Errorf("only %d objects", len(objects))
	}
}

// Only the last scan and the last promotion say what is so now.
func TestFindingsThatEnded(t *testing.T) {
	at := func(hour int) metav1.Time { return metav1.Time{Time: time.Date(2026, 1, 1, hour, 0, 0, 0, time.UTC)} }
	scan := func(hour, critical int) choristerv1alpha1.ChoVulnerabilityReport {
		scannedAt := at(hour)
		return choristerv1alpha1.ChoVulnerabilityReport{Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{Domain: web},
			Status: choristerv1alpha1.ChoVulnerabilityReportStatus{Phase: "FindingsPresent", CriticalCount: critical, ScannedAt: &scannedAt}}
	}
	promotion := func(hour int, phase string) choristerv1alpha1.ChoPromotionRequest {
		p := choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "x", CreationTimestamp: at(hour)}}
		p.Status.Phase = phase
		return p
	}
	s := newSummary(&Manifest{}, &content{
		scans:      []choristerv1alpha1.ChoVulnerabilityReport{scan(1, 2), scan(3, 0), scan(2, 1)},
		promotions: []choristerv1alpha1.ChoPromotionRequest{promotion(1, "Failed"), promotion(2, "Completed"), promotion(3, "Failed")},
	})
	if len(s.f.holds) != 1 || !s.f.holds[0].from.Equal(at(3).Time) || len(s.f.ended) != 2 {
		t.Fatalf("got %+v", s.f)
	}
	if v := s.f.ended[0]; v.rank != vulnerable || !v.from.Equal(at(1).Time) || !v.until.Equal(at(3).Time) {
		t.Errorf("got %+v", v)
	}
	if v := s.f.ended[1]; v.rank != changeFailed || !v.until.Equal(at(2).Time) {
		t.Errorf("got %+v", v)
	}
	s = newSummary(&Manifest{}, &content{scans: []choristerv1alpha1.ChoVulnerabilityReport{scan(3, 1), scan(1, 0)}})
	if len(s.f.holds) != 1 || len(s.f.ended) != 0 {
		t.Errorf("got %+v", s.f)
	}
}

// Scans stand in the order of time, and those of an earlier application with the name aren't about this one.
func TestScansOfAnEarlierApplication(t *testing.T) {
	made := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	scan := func(hours, critical int) choristerv1alpha1.ChoVulnerabilityReport {
		return choristerv1alpha1.ChoVulnerabilityReport{Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{Domain: web, Trigger: "periodic"},
			Status: choristerv1alpha1.ChoVulnerabilityReportStatus{Phase: "Clean", CriticalCount: critical, ScannedAt: &metav1.Time{Time: made.Add(time.Duration(hours) * time.Hour)}}}
	}
	render := func(scans ...choristerv1alpha1.ChoVulnerabilityReport) (*summary, string) {
		c := &content{declared: &declared{}, scans: scans}
		c.declared.Application.CreationTimestamp.Time = made
		s := newSummary(&Manifest{}, c)
		s.scanSection()
		return s, s.String()
	}
	const earlier = "an earlier application with this name"
	s, got := render(scan(3, 0), scan(-2, 1), scan(1, 0))
	expectText(t, got, []string{"| 2026-05-01 10:00:00 | web | periodic | - | - | **1 critical** (of " + earlier + ") |\n| 2026-05-01 13:00:00 |",
		"| no critical ones |\n| 2026-05-01 15:00:00 |"}, nil)
	if len(s.f.holds) != 0 {
		t.Errorf("wrong now: %+v", s.f.holds)
	}
	s, _ = render(scan(-2, 1))
	if len(s.f.holds) != 0 || len(s.f.ended) != 1 || !strings.Contains(s.f.ended[0].markdown(), earlier) || !s.f.ended[0].until.Equal(made) {
		t.Errorf("wrong now: %+v, before: %+v", s.f.holds, s.f.ended)
	}
	if s, got = render(scan(1, 1)); len(s.f.holds) != 1 || strings.Contains(got, earlier) {
		t.Errorf("wrong now: %+v\n%s", s.f.holds, got)
	}
}

// The table has the way of an isolated domain to itself as open, and the line below says so too.
func TestAnIsolatedDomainStillReachesItself(t *testing.T) {
	summary := string(sample(t).Files[SummaryFile])
	expectText(t, summary, []string{
		"; store-web (all pods) | the same place | any port | same domain |",
		"Domain web is isolated: somebody cut it off on purpose from everything outside it. Its own programs still reach each other, as the tables say.",
	}, []string{"cut it off from everything on purpose"})
}

// "As far as chorister recorded" is worth as much as the time between two looks, and an auditor has to know what no
// page of this kind shows. Both stand on the first page.
func TestTheTopSaysWhatTheBundleCannotShow(t *testing.T) {
	gone := mustCollectDeleted(t, chainOf(t, 100, founded(aLife())...), 0)
	for name, b := range map[string]*Bundle{"sample": sample(t), "deleted": gone} {
		top, rest, _ := strings.Cut(string(b.Files[SummaryFile]), "\n## 1. ")
		expectText(t, top, []string{"about once a minute", "twice in a row", "What this bundle can't show: who used a path, ",
			"Nor who read a Secret (the login of a database, for instance) or used `kubectl exec`: look for that in the audit log of the Kubernetes API server"}, nil)
		if strings.Contains(rest, "What this bundle can't show") {
			t.Errorf("%s says it twice", name)
		}
	}
}

// The first answer names the way and how long it was open, so that nobody has to look for it.
func TestTheFirstAnswerNamesTheOpenWays(t *testing.T) {
	at := func(second int) time.Time { return time.Date(2026, 1, 1, 1, 0, second, 0, time.UTC) }
	way := func(path string, from, until time.Time) finding { return finding{path: path, from: from, until: until} }
	first := way("a to b, TCP 80", at(0), at(59))
	for want, all := range map[string][]finding{
		"": {{title: "something else", from: at(0)}},
		"a to b, TCP 80, from 2026-01-01 01:00:00 to 01:00:59, for 59 seconds":             {first},
		"c to d, since 2026-01-01 01:00:10, for 20 seconds so far":                         {way("c to d", at(10), time.Time{})},
		"c to d, nobody knows since when; e to f, until 2026-01-01 01:00:10":               {way("c to d", time.Time{}, time.Time{}), way("e to f", time.Time{}, at(10))},
		"a to b, TCP 80, from 2026-01-01 01:00:00 to 01:00:59, for 59 seconds; and 1 more": nil,
	} {
		if all == nil {
			four := []finding{first, first, first, first}
			want = strings.Join([]string{want[:strings.Index(want, "; and")], want[:strings.Index(want, "; and")], want}, "; ")
			all = []finding{{title: "4 times", times: four}}
		}
		if got := openWays(all, at(30)); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

// The first page answers what an auditor signs, and says for which time nobody can.
func TestWereOnlyDeclaredLinksOpen(t *testing.T) {
	const now, period = "- When this was collected: ", "- In the period: "
	made := logged(ada, actionApplicationCreated, "ChoApplication/store", "spec", spec("", ""))
	made.Application = "store"
	for name, test := range map[string]struct {
		change      func(m *Manifest, c *content)
		want, never []string
	}{
		"as it was": {func(*Manifest, *content) {}, []string{now + "**no**. outside (all pods) can reach store-auth (all pods), any port, since 2026-12-24 13:52:52, for 29 seconds so far. " +
			"Part 2 has 1 path that is open and that nobody declared.",
			period + "**not all the time**. Part 1 names what was or could be open, and when. Beyond that nobody can say it for the time when the rules that let only chorister change the network were not all in force.",
			"- The application was made at 2026-12-24 13:52:25, so there is nothing about it from before."}, []string{"for the time before"}},
		"nothing wrong": {func(_ *Manifest, c *content) { quiet(t, c, made) },
			[]string{now + "**yes**, going by the network policies.", period + "**yes**, as far as chorister recorded."}, []string{"nobody can say"}},
		"a log that begins too late": {func(_ *Manifest, c *content) {
			quiet(t, c)
			c.declared.Application.CreationTimestamp.Time = c.log.From.Add(-time.Hour)
		}, []string{period + "chorister recorded nothing else, but nobody can say it for the time before 2025-03-01 12:00:00, when the audit log begins"}, []string{"was made at", period + "**yes**"}},
		"no log":    {func(_ *Manifest, c *content) { c.log = nil }, []string{period + "**not known**, because the audit log is missing."}, nil},
		"no access": {func(_ *Manifest, c *content) { c.access = nil }, []string{now + "**not known**, because access.json is missing."}, nil},
		"a path that nobody could check": {func(_ *Manifest, c *content) {
			quiet(t, c, made)
			c.access.Rows[0].Verdict = access.Unknown
		}, []string{now + "**not known for everything**. Nothing was found open that nobody declared, but part 1 has what could not be checked."}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := sample(t)
			c, err := read(b.Files)
			if err != nil {
				t.Fatal(err)
			}
			test.change(b.Manifest, c)
			s := newSummary(b.Manifest, c)
			s.head()
			expectText(t, s.String(), test.want, test.never)
		})
	}
}

// wentWrong is one of each kind that would change the answer about links. They are all over nine days after the first.
func wentWrong(first int) []audit.Event {
	const cluster = "ChoCluster/main"
	day := func(n int) string { return firstDay.AddDate(0, 0, first+n).Format(time.RFC3339) }
	return []audit.Event{
		logged(ada, actionApplicationCreated, appShop), // Rules that come before every application are the installation.
		logged("unknown", "AdmissionRulesMissing", cluster, "problems", "ValidatingAdmissionPolicy chorister-rights is missing"),
		logged("unknown", "AdmissionRulesRestored", cluster),
		logged("unknown", "OwnRightsMissing", cluster, "problems", "chorister can't close links"),
		logged("unknown", "OwnRightsRestored", cluster),
		logged("unknown", "MonitoringGuestFound", cluster, "guest", "CiliumNetworkPolicy cho-monitoring/mine", "found", "{}"),
		logged("unknown", "MonitoringGuestGone", cluster, "guest", "CiliumNetworkPolicy cho-monitoring/mine"),
		logged("chorister", actionControllerAway, cluster, "since", day(1), "until", day(2)),
		logged("chorister", audit.ActionLogOff, cluster, audit.DetailFrom, day(3), audit.DetailUntil, day(4)),
	}
}

// What was over before an application was made can't have opened anything of it. A page about a new application that
// counts it answers "not all the time" for a time in which there was nothing to open.
func TestWhatWasBeforeTheApplicationIsApart(t *testing.T) {
	const (
		apart = "\n## 8. Before the application was made\n"
		one   = "wrong or not known in the cluster before the application was made at "
		yes   = "- In the period: **yes**, as far as chorister recorded."
	)
	titles := []string{"were not all in force", "didn't have all the rights that it needs", "Something next to the audit log and the metrics",
		"chorister was away, and nobody watched", "Nobody recorded what happened"}
	store := func(action string) audit.Event {
		e := logged(ada, action, "ChoApplication/store")
		e.Application = "store"
		return e
	}
	made, changed, gone := store(actionApplicationCreated), store(actionApplicationChanged), store(actionApplicationDeleted)
	for name, test := range map[string]struct {
		events [][]audit.Event
		counts int // how many of the titles count
	}{
		"a new application":                          {[][]audit.Event{wentWrong(1), {made}}, 0},
		"one that was made again":                    {[][]audit.Event{{made}, wentWrong(2), {gone, made}}, 5},
		"one that was made again, and nobody saw it": {[][]audit.Event{{made}, wentWrong(2), {made}}, 5},
		"one from before the log":                    {[][]audit.Event{wentWrong(1), {changed, made}}, 5},
		"made while it was wrong":                    {[][]audit.Event{wentWrong(1), wentWrong(10)[1:2], {made}, wentWrong(12)[2:3]}, 1},
		"made before it was right again":             {[][]audit.Event{wentWrong(1), wentWrong(10)[1:2], {made}}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			b := sample(t)
			c, err := read(b.Files)
			if err != nil {
				t.Fatal(err)
			}
			all := slices.Concat(test.events...)
			quiet(t, c, all...)
			c.compliance, c.promotions, c.memberships = &report.ComplianceResult{}, []choristerv1alpha1.ChoPromotionRequest{}, []choristerv1alpha1.ChoDomainMembership{}
			c.declared.Application.Status.Access, c.declared.Application.Status.InForce = nil, nil
			last := 0
			for i, e := range all {
				if e.Action == actionApplicationCreated {
					last = i
				}
			}
			c.declared.Application.CreationTimestamp.Time = firstDay.AddDate(0, 0, last+1).Add(-time.Second)
			b.Manifest.Period.From = c.log.From
			s := newSummary(b.Manifest, c)
			s.head()
			s.findingsSection()
			s.beforeSection()
			got := s.String()
			top, part1, _ := strings.Cut(got, "\n## 1. ")
			// These five and the time before the log. What counts was there once before, too.
			if test.counts < 5 && strings.Count(part1, "\n6 things were "+one) != 1 {
				t.Error("part 1 doesn't say how many were before")
			}
			counted, before, _ := strings.Cut(got, apart)
			if strings.Contains(top, yes) != (test.counts == 0) || strings.Contains(top, "**Nothing was found wrong.**") != (test.counts == 0) {
				t.Errorf("top: %s", top)
			}
			for i, title := range titles {
				if there := strings.Contains(counted, title); there != (i < test.counts) {
					t.Errorf("%q counts: %t", title, there)
				}
				if there := strings.Contains(before, title); there != (test.counts < 5) {
					t.Errorf("%q is listed apart: %t", title, there)
				}
			}
			if t.Failed() {
				t.Log(got)
			}
		})
	}
}

// The same can have happened many times before the application was made and after. Two lists with one title would
// leave the reader to guess which is which, and what the rules protect counts for the second alone.
func TestEverySingleTimeSaysWhichWereBefore(t *testing.T) {
	const title = "### The rules that let only chorister change the network, access and production were not all in force: "
	missing := func(rule string) []audit.Event {
		return []audit.Event{logged("unknown", "AdmissionRulesMissing", "ChoCluster/main", "problems", "ValidatingAdmissionPolicy "+rule+" is missing"),
			logged("unknown", "AdmissionRulesRestored", "ChoCluster/main")}
	}
	made := logged(ada, actionApplicationCreated, "ChoApplication/store")
	made.Application = "store"
	other := logged(ada, actionApplicationCreated, appShop) // Before the first one it is the installation.
	b := sample(t)
	c, err := read(b.Files)
	if err != nil {
		t.Fatal(err)
	}
	quiet(t, c, slices.Concat([]audit.Event{other}, slices.Repeat(missing("chorister-volumes"), 4), []audit.Event{made},
		missing("chorister-rights"), missing("chorister-rights"))...)
	c.declared.Application.CreationTimestamp.Time = firstDay.AddDate(0, 0, 10).Add(-time.Second)
	b.Manifest.Period.From = c.log.From
	s := newSummary(b.Manifest, c)
	s.timesSection()
	expectText(t, s.String(), []string{title + "over\n", title + "over before the application was made\n",
		"What each of the rules protects that were off since the application was made:\n\n- chorister-rights: "}, []string{"- chorister-volumes: "})
}

// The bundle of a deleted application is about that one alone, and its first line counts too.
func TestWhatWasBeforeADeletedApplicationIsApart(t *testing.T) {
	log := chainOf(t, 200, founded(wentWrong(1), aLife())...)
	got := string(mustCollectDeleted(t, log, 0).Files[SummaryFile])
	alone := string(mustCollectDeleted(t, chainOf(t, 200, founded(aLife())...), 0).Files[SummaryFile])
	first := func(text string) string {
		_, line, _ := strings.Cut(text, "**According to the audit log, ")
		line, _, _ = strings.Cut(line, ".**")
		return line
	}
	if first(got) == "" || first(got) != first(alone) {
		t.Errorf("counts %q, without what was before %q", first(got), first(alone))
	}
	expectText(t, got, []string{"is listed apart in part 8.",
		"\n6 things were wrong or not known in the cluster before the application was made at ", "They don't count above, because nothing of this application was there yet. Part 8 has them.",
		": 2 about the audit log, 2 about the network, or whether somebody watched it, 1 about the rules and webhooks that keep others out, 1 about the rights of chorister.",
		"\n## 8. Before the application was made\n", "\n## 9. About this bundle\n", "\n## 10. How to check"}, nil)
}

// "Yes" is only for the time in which chorister looked, could act and wrote down what it saw. Every kind of time in
// which it didn't has to change the answer, also when it is over and nothing else shows it.
func TestEveryTimeThatNobodyKnowsChangesTheAnswer(t *testing.T) {
	const (
		cluster = "ChoCluster/main"
		nobody  = "- In the period: chorister recorded nothing else, but nobody can say it for "
		rules   = nobody + "the time when the rules that let only chorister change the network were not all in force."
		rights  = nobody + "the time when chorister didn't have all of its rights."
		gaps    = nobody + "what is missing in the audit log."
		away    = nobody + "the time when chorister was away."
		looked  = nobody + "the time when chorister couldn't check every path."
	)
	made := logged(ada, actionApplicationCreated, "ChoApplication/store")
	made.Application = "store"
	day := func(n int) string { return firstDay.AddDate(0, 0, n).Format(time.RFC3339) }
	on := func(app, action string, details ...string) audit.Event {
		e := logged("unknown", action, "ChoApplication/"+app, details...)
		e.Application = app
		return e
	}
	check := func(control, reason string) func(*content) {
		return func(c *content) {
			c.compliance = &report.ComplianceResult{Checks: []report.ComplianceCheck{{ControlID: control, Status: report.CheckFail, Evidence: "Compared. failed: " + reason}}}
		}
	}
	unknown := []string{"difference", string(access.Unknown), "cause", "Not checked: whether every node enforces the network policies"}
	for name, test := range map[string]struct {
		events []audit.Event
		change func(*content)
		want   string
	}{
		"nothing": {nil, nil, "- In the period: **yes**, as far as chorister recorded."},
		"away":    {[]audit.Event{logged("chorister", actionControllerAway, cluster, "since", day(1), "until", day(2))}, nil, away},
		"rights that were missing": {[]audit.Event{logged("unknown", ownRightsMissing, cluster, "problems", "chorister can't close links"),
			logged("unknown", "OwnRightsRestored", cluster)}, nil, rights},
		"rights that are missing":           {[]audit.Event{logged("unknown", ownRightsMissing, cluster, "problems", "chorister can't close links")}, nil, rights},
		"rights that only the check misses": {nil, check(report.OwnProtectionControl, "chorister can't close links"), rights},
		"rules that were missing":           {[]audit.Event{logged("unknown", "AdmissionRulesMissing", cluster, "problems", "ValidatingAdmissionPolicy x is missing"), logged("unknown", "AdmissionRulesRestored", cluster)}, nil, rules},
		"rules that are missing":            {[]audit.Event{logged("unknown", "AdmissionRulesMissing", cluster, "problems", "ValidatingAdmissionPolicy x is missing")}, nil, rules},
		"rules that only the check misses":  {nil, check(report.AdmissionRulesControl, "ValidatingAdmissionPolicy x is missing"), rules},
		"webhooks that were missing":        {[]audit.Event{logged("unknown", "WebhooksMissing", cluster, "problems", "ValidatingWebhookConfiguration x is missing"), logged("unknown", "WebhooksRestored", cluster)}, nil, rules},
		"kinds that were changed":           {[]audit.Event{logged("unknown", "SchemasMissing", cluster, "problems", "CustomResourceDefinition x is changed"), logged("unknown", "SchemasRestored", cluster)}, nil, rules},
		"a path that nobody could check":    {[]audit.Event{on("store", actionDiffers, unknown...), on("store", actionNoDiffers, unknown...)}, nil, looked},
		"a path that nobody can check": {[]audit.Event{on("store", actionDiffers, unknown...)}, func(c *content) {
			c.access.Unchecked = []string{"whether every node enforces the network policies"}
		}, looked},
		"a log that can't be read":             {nil, func(c *content) { c.log = nil }, "- In the period: **not known**, because the audit log is missing."},
		"a log that lost an event":             {[]audit.Event{on("other", "Something"), on("other", "Something")}, func(c *content) { c.log.Lines = slices.Delete(c.log.Lines, 2, 3) }, gaps},
		"a log without its end in the cluster": {nil, func(c *content) { c.log.Head, c.log.After = nil, nil }, "what is missing in the audit log"},
		"a time without the log":               {[]audit.Event{logged("chorister", audit.ActionLogOff, cluster, audit.DetailFrom, day(1), audit.DetailUntil, day(2))}, nil, gaps},
		"without the log since then":           {nil, func(c *content) { c.log.Head.Without = firstDay.AddDate(0, 0, 9) }, gaps},
		"a log that was begun again":           {[]audit.Event{logged("chorister", audit.ActionLogBegunAgain, cluster, "since", day(1))}, nil, gaps},
		"a log that moved":                     {[]audit.Event{logged("chorister", audit.ActionLogMoved, cluster, audit.DetailFrom, "http://loki")}, nil, gaps},
	} {
		t.Run(name, func(t *testing.T) {
			b := sample(t)
			c, err := read(b.Files)
			if err != nil {
				t.Fatal(err)
			}
			quiet(t, c, append([]audit.Event{made}, test.events...)...)
			c.compliance = &report.ComplianceResult{}
			if test.change != nil {
				test.change(c)
			}
			b.Manifest.Period.From = firstDay.AddDate(0, 0, -100)
			s := newSummary(b.Manifest, c)
			s.head()
			never := []string{"- In the period: **yes**"}
			if name == "nothing" {
				never = nil
			}
			expectText(t, s.String(), []string{test.want}, never)
		})
	}
}

// quiet takes out of the sample what went wrong in it, and gives it a log of 100 days without anything wrong.
func quiet(t *testing.T, c *content, all ...audit.Event) {
	t.Helper()
	c.access.Rows = slices.DeleteFunc(c.access.Rows, func(r access.Row) bool { return r.Verdict == access.NotDeclared })
	c.declared.Application.Status.Rules = &choristerv1alpha1.NetworkRules{}
	c.log = chainOf(t, 200, founded(all)...)
	c.declared.Application.CreationTimestamp.Time = firstDay.AddDate(0, 0, 1)
}

// Part 1 has room for the first of many problems, and for the beginning of a checksum.
func TestLongReasonsAreCut(t *testing.T) {
	c := &content{compliance: &report.ComplianceResult{}}
	c.compliance.Checks = []report.ComplianceCheck{{ControlID: "rules", Description: "Rules", Status: report.CheckFail,
		Evidence: "Compared. failed: a@sha256:" + strings.Repeat("3", 64) + " is missing; b is missing; c is missing; d is missing; e is missing"}}
	got := newSummary(&Manifest{}, c).f.holds[0].markdown()
	expectText(t, got, []string{"a@sha256:333333333333 is missing; b is missing; c is missing; and 2 more, see there (see part 6, rules)"}, nil)
}

// Anybody who edits a sandbox can write another application into a component. It is still a part of the
// application of its namespace, and has to be in the evidence of that one only.
func TestEvidenceGoesByTheNamespace(t *testing.T) {
	objects := make([]client.Object, 0, 11)
	objects = append(objects, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}})
	for _, name := range []string{shop, "hr"} {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "cho-system"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: web}}}}
		claim := ownership.ForDomain(app, web)
		objects = append(objects, app, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace, Labels: claim.Labels, Annotations: map[string]string{ownership.Annotation: claim.Owner}}})
	}
	in := metav1.ObjectMeta{Name: "foreign", Namespace: "shop-web"}
	objects = append(objects,
		&choristerv1alpha1.ChoNetwork{ObjectMeta: in, Spec: choristerv1alpha1.ChoNetworkSpec{Application: "hr", Domain: web}},
		&choristerv1alpha1.ChoCompute{ObjectMeta: in, Spec: choristerv1alpha1.ChoComputeSpec{Application: "hr", Domain: web}},
		&choristerv1alpha1.ChoDatabase{ObjectMeta: in, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "hr", Domain: web}},
		&choristerv1alpha1.ChoQueue{ObjectMeta: in, Spec: choristerv1alpha1.ChoQueueSpec{Application: "hr", Domain: web}},
		&choristerv1alpha1.ChoCache{ObjectMeta: in, Spec: choristerv1alpha1.ChoCacheSpec{Application: "hr", Domain: web}},
		&choristerv1alpha1.ChoStorage{ObjectMeta: in, Spec: choristerv1alpha1.ChoStorageSpec{Application: "hr", Domain: web}})
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(objects...).Build()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	of := func(name string) *Bundle {
		b, err := Collect(context.Background(), c, Request{App: &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "cho-system"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: web}}}}, Collector: "ada@example.com", Now: now, Since: time.Hour,
			AuditLog: func(context.Context) (*audit.Excerpt, error) {
				return &audit.Excerpt{From: now.Add(-time.Hour), Read: now, Lines: []audit.Line{}}, nil
			}})
		if err != nil || len(b.Manifest.Missing) != 0 {
			t.Fatal(err, b.Manifest.Missing)
		}
		return b
	}
	for file, data := range of("hr").Files {
		if strings.Contains(string(data), "foreign") {
			t.Errorf("%s of hr has what is in a namespace of shop", file)
		}
	}
	mine := of(shop)
	if !strings.Contains(string(mine.Files[applicationFile]), "foreign") {
		t.Error("the ChoNetwork is missing in the evidence of the application that it is in")
	}
	for _, kind := range []string{"ChoNetwork", "ChoCompute", "ChoDatabase", "ChoQueue", "ChoCache", "ChoStorage"} {
		if !regexp.MustCompile(kind + ` shop-web/foreign .*another application or domain`).Match(mine.Files[SummaryFile]) {
			t.Errorf("the summary doesn't say that a %s names another application", kind)
		}
	}
}

// The bundle has only the first and the last event about most of what was there before the period. Who got rights between those two
// must not look as if they had them only since the last one, or since the first.
func TestTheBundleKeepsWhoGotRightsWhen(t *testing.T) {
	found := func(names ...string) audit.Event {
		subjects := make([]string, len(names))
		for i, name := range names {
			subjects[i] = fmt.Sprintf(`{"name":%q}`, name)
		}
		return logged("unknown", "ForeignRoleBindingFound", appShop, "binding", "RoleBinding shop-web/x", "found", `{"spec":{"roleRef":{"name":"admin"},"subjects":[`+strings.Join(subjects, ",")+`]}}`)
	}
	log := chainOf(t, 95, logged(ada, actionApplicationCreated, appShop), found("al"), found("al", "eve"), found("al", "eve"), found("al", "eve", "mo"), found("al", "eve", "mo"))
	log.Keep(stillOpen(log, shop, nil))
	if got, want := log.EarlierNumbers(), []uint64{1, 2, 3, 5, 6}; !slices.Equal(got, want) {
		t.Errorf("want the events %v from before the period, got %v", want, got)
	}
	s := newSummary(&Manifest{Application: shop}, &content{access: &access.Matrix{}, log: log})
	if !slices.ContainsFunc(s.f.holds, func(f finding) bool {
		return strings.Contains(f.markdown(), "gives al, eve and mo the role admin. eve was added at 2025-03-03 12:00:00 (event 3); mo was added at 2025-03-05 12:00:00 (event 5). Since 2025-03-02 12:00:00")
	}) {
		t.Errorf("got %+v", s.f.holds)
	}
}

// Three SGClusters of a database went one after the other before the period. The bundle has each of them, not only the first and the last.
func TestTheBundleKeepsEachLoss(t *testing.T) {
	lost := func(uid, state string) audit.Event {
		return logged("unknown", "ProductionDatabaseLost", appShop, ofCluster, "SGCluster shop-web/web-main", "uid", uid, "state", state, actorUnknown, "x")
	}
	const gone, other = "was deleted", "was deleted, and another one has its name"
	log := chainOf(t, 95, logged(ada, actionApplicationCreated, appShop), lost("one", gone), lost("one", other), lost("one", other), lost("two", gone), lost("three", other))
	log.Keep(stillOpen(log, shop, nil))
	if got, want := log.EarlierNumbers(), []uint64{1, 2, 4, 5, 6}; !slices.Equal(got, want) {
		t.Errorf("want the events %v from before the period, got %v", want, got)
	}
	s := newSummary(&Manifest{Application: shop}, &content{access: &access.Matrix{}, log: log})
	if len(s.f.holds) != 3 {
		t.Errorf("want 3 losses, got %+v", s.f.holds)
	}
}

// Somebody adds a line from before the period that says a problem was over. The bundle has it, so that whoever
// checks the bundle sees it, and still says that the problem is there.
func TestAnInventedEndEndsNothing(t *testing.T) {
	stray := func(action string) audit.Event {
		return logged("chorister", action, appShop, "policy", "NetworkPolicy shop-web/emergency", "opens", "everything")
	}
	all := []audit.Event{logged(ada, actionApplicationCreated, appShop), stray("ForeignNetworkPolicyFound"), logged("chorister", "Other", appShop), logged("chorister", "Other", appShop)}
	whole, log := chainOf(t, 200, all...), chainOf(t, 97, all...)
	other := chainOf(t, 200, all[0], all[1], stray("ForeignNetworkPolicyGone")).Lines[2]
	log.Earlier = append(log.Earlier, whole.Lines[2], other)
	var steps audit.Steps
	for _, line := range append(whole.Lines, other) {
		steps.Add(line.Text)
	}
	log.Connect(&steps)
	log.Keep(stillOpen(log, shop, nil))
	if !slices.Contains(log.Earlier, other) {
		t.Error("the bundle hasn't got the line that was added")
	}
	if r := log.Verify(); len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Detail, "ForeignNetworkPolicyGone") {
		t.Errorf("want the line that was added, got %+v", r.Problems)
	}
	for _, r := range log.EarlierRecords() {
		if r.Action == "ForeignNetworkPolicyGone" {
			t.Error("the line that was added counts")
		}
	}
	if !slices.ContainsFunc(log.EarlierRecords(), func(r audit.Record) bool { return r.Action == "ForeignNetworkPolicyFound" }) {
		t.Error("what was found is gone")
	}
}

// Retention has removed the oldest events, and somebody adds one with such a number: that they were given access, or that something was over. The
// bundle doesn't rely on it, says so, and doesn't lose what chorister wrote about the same.
func TestAnInventedEventWithoutNeighbours(t *testing.T) {
	stray := func(action string) audit.Event {
		return logged("chorister", action, appShop, "policy", "NetworkPolicy shop-web/emergency", "opens", "everything")
	}
	other := logged("chorister", "Other", appShop)
	real := []audit.Event{other, other, other, other, stray("ForeignNetworkPolicyFound"), other, other, other}
	added := chainOf(t, 200, other, other, stray("ForeignNetworkPolicyGone")).Lines[2]
	const why = "nothing shows whether chorister wrote it or somebody else"
	for name, invented := range map[string]bool{"as it is": false, "somebody adds an end": true} {
		t.Run(name, func(t *testing.T) {
			log := chainOf(t, 94, real...)
			if invented {
				log.Earlier = append([]audit.Line{added}, log.Earlier...)
			}
			log.Keep(stillOpen(log, shop, nil))
			if want := 1; !invented && (len(log.Earlier) != want || len(log.Known) != want) {
				t.Errorf("want the one line that matters, got %d with %d hashes", len(log.Earlier), len(log.Known))
			}
			said := findingsOf(log, nil)
			if strings.Contains(said, why) != invented || strings.Contains(said, "don't lead to the end of the log") != invented {
				t.Errorf("the line that was added is named: %v, want %v\n%s", !invented, invented, said)
			}
			for _, e := range episodes(log.EarlierRecords(), "ForeignNetworkPolicyFound", "ForeignNetworkPolicyGone", ofPolicy) {
				if e.end != nil {
					t.Error("the line that was added ends something")
				}
			}
			if !slices.ContainsFunc(log.EarlierRecords(), func(r audit.Record) bool { return r.Seq == 5 && !r.Unsure }) {
				t.Error("what was found is gone, or nobody is sure of it")
			}
		})
	}
	t.Run("a gap in the period", func(t *testing.T) {
		log := chainOf(t, 200, real...)
		log.Lines = slices.Delete(log.Lines, 5, 6)
		expectText(t, findingsOf(log, nil), []string{"**Whether chorister wrote what the audit log has from before a gap**: a line after event 5 is missing"}, []string{why})
		expectText(t, findingsOf(chainOf(t, 200, real...), nil), nil, []string{"from before a gap"})
	})
}

func TestClients_AreAllNamed(t *testing.T) {
	many := make([]string, 0, 12)
	for i := range cap(many) {
		many = append(many, fmt.Sprintf("tool-%d at 2026-01-01T00:59:%02dZ", i, i))
	}
	for want, clients := range map[string][]string{
		"":                          nil,
		"a at 2026-01-01T00:00:01Z": {"a at 2026-01-01T00:00:01Z", "a at 2026-01-01T00:00:01Z"}, // one write that two events name
		"a and others that the log had no room for":                                                                    {"a", "and others"},
		strings.Join(many[:10], ", ") + " and 2 others who are in audit-log.json":                                      many,
		strings.Join(many[:10], ", ") + ", 2 others who are in audit-log.json and others that the log had no room for": append([]string{"and others"}, many...),
	} {
		if got := clientNames(clients); got != want {
			t.Errorf("clientNames(%q)\n got %q\nwant %q", clients, got, want)
		}
	}

	said := newDetailer().of(&audit.Record{Event: audit.Event{Action: "NetworkRulesChanged", Resource: "ChoApplication/shop", Details: map[string]string{
		"changed": strings.Repeat("NetworkPolicy shop-web/allow-same-namespace was changed and chorister put it back ", 3), "client": "tool-a at 2026-01-01T00:59:28Z",
		"altered.NetworkPolicy.allow-same-namespace": strings.Repeat("spec.ingress and so on ", 10),
		"repeated": "5 times since 2026-01-01T00:50:00Z", "repeated.clients": strings.Join(many[:10], "; ") + "; and others"}}})
	for _, want := range append(many[:10], "client: tool-a", "and others that the log had no room for") {
		if !strings.Contains(said, want) {
			t.Errorf("part 7 lacks %q: %s", want, said)
		}
	}
}
