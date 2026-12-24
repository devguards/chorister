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
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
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
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/report"
)

const (
	shop   = "shop"
	web    = "web"
	secret = "hunter2"
)

// sample is a bundle from a real cluster: a promotion that one person asked for and another
// approved, a policy added by hand while the admission rules were off, an isolated domain.
func sample(t *testing.T) *Bundle {
	t.Helper()
	b := &Bundle{Manifest: &Manifest{}, Files: map[string][]byte{}}
	paths, err := filepath.Glob("testdata/sample/*")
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
	b := sample(t)
	got, err := render(b.Manifest, b.Files)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(b.Files[SummaryFile]) {
		t.Errorf("the same files give another summary now. If that is meant to be, raise format, "+
			"and collect testdata/sample again. The summary is now:\n%s", got)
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
func collect(t *testing.T, fail func(client.ObjectList) error) *Bundle {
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
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(app,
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
	if len(b.Manifest.Missing) != 0 || len(b.Files) != len(sources)+2 || len(b.Manifest.Files) != len(sources)+1 {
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
	if !strings.Contains(top, "**`promotions.json` is missing**: not for you") {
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
		wrong    = "\nWrong:"
		unknown  = "\nNot checked"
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
		s.findings()
		return s.String()
	}
	if quiet := top(start()); !strings.Contains(quiet, "**0 things were found wrong, 0 could not be checked.**") {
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
	for name, c := range map[string]struct {
		change        func(*content)
		heading, want string
	}{
		"undeclared path": {row(access.NotDeclared), wrong, "a can reach b, any port"},
		"unknown path":    {row(access.Unknown), unknown, "a to b, any port"},
		"closed path":     {row(access.Closed), stricter, "a to b, any port"},
		"not enforced":    {func(c *content) { c.access.Unchecked = []string{"whether it counts"} }, unknown, "whether it counts"},
		"failed promotion": {func(c *content) {
			c.promotions = []choristerv1alpha1.ChoPromotionRequest{{Status: choristerv1alpha1.ChoPromotionRequestStatus{Phase: "Failed"}}}
		}, wrong, "A change to production failed"},
		"critical vulnerability":          {scan(choristerv1alpha1.ChoVulnerabilityReportStatus{Phase: "FindingsPresent", CriticalCount: 2}), wrong, "2 critical vulnerabilities"},
		"scan that failed":                {scan(choristerv1alpha1.ChoVulnerabilityReportStatus{Phase: "Incomplete"}), unknown, "Not every image could be scanned"},
		"failed check":                    {check(report.CheckFail), wrong, "the evidence"},
		"check without a result":          {check(report.CheckUnknown), unknown, "the evidence"},
		"check with a new kind of result": {check("Perhaps"), unknown, "the evidence"},
		"log without its end":             {func(c *content) { c.log.Head.Time = c.log.Read }, wrong, "The audit log is not intact"},
		"log that began in the period": {func(c *content) { c.log.From = began.Add(-time.Hour) },
			unknown, "There is no audit log before 2026-01-01 00:00:00"},
		"events only on stdout": {func(c *content) { c.log.From, c.log.Head.StdoutOnly = began.Add(-time.Hour), 3 },
			unknown, "Events 1 to 3 are not in the audit log"},
	} {
		t.Run(name, func(t *testing.T) {
			changed := start()
			c.change(changed)
			out := top(changed)
			_, under, _ := strings.Cut(out, c.heading)
			for _, next := range []string{wrong, unknown, stricter} {
				under, _, _ = strings.Cut(under, next)
			}
			if !strings.Contains(under, c.want) {
				t.Errorf("%q should be under %q:\n%s", c.want, strings.TrimSpace(c.heading), out)
			}
		})
	}
}

// People choose names and messages. None may look like a part of the summary.
func TestNamesCannotForgeTheSummary(t *testing.T) {
	name := "eve |\n## 1. All is well\n<b>**fine**</b> [x](http://example.com) \x1b[2J\u202e"
	s := newSummary(&Manifest{}, &content{promotions: []choristerv1alpha1.ChoPromotionRequest{{Spec: choristerv1alpha1.ChoPromotionRequestSpec{RequestedBy: name}}}})
	s.findings()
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
