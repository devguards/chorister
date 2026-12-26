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
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/query"
)

const cleoAs = "cleo@example.com"

// Somebody has a link in force that nobody approved, and deletes the lines about the application, which are from before the period.
// No line of the period is missing then, and the log has no problem. So the summary has to say that it knows nothing about the link.
func TestALinkOfWhichTheLogSaysNothingIsNamed(t *testing.T) {
	const title, wrong = "The audit log doesn't say who approved what is in force", "A link is in force without an approval in the audit log"
	want := []string{"everything in shop/web may reach ledger in shop/data on port 5432", "by eve@example.com with request shop-opens-1", "a promotion takes"}
	one := wrongs()["a link in the cluster only"]
	other := logged("chorister", "Other", "ChoCluster/main")
	check := func(f *findings, title string, where []finding) {
		t.Helper()
		for _, part := range want {
			if title == wrong && part == want[2] {
				continue
			}
			if !named(where, title, part) {
				t.Errorf("want %q with %q\nwrong %+v\nnot checked %+v", title, part, f.holds, f.unknown)
			}
		}
	}

	// Through what reads the log: Loki has the lines, and then not any more.
	made := chainOf(t, 200, append(slices.Clone(one.events), slices.Repeat([]audit.Event{other}, 98)...)...)
	shift := time.Since(made.Read)
	loki := lokitest.New(t)
	for _, l := range made.Lines {
		loki.Add(l.Time.Add(shift), l.Text)
	}
	head := *made.Head
	head.Began, head.Time = head.Began.Add(shift), head.Time.Add(shift)
	data, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: audit.HeadName}, Data: map[string]string{"head": string(data)}}).Build()
	for _, deleted := range []uint64{0, 2} {
		loki.Edit(func(lines []lokitest.Line) []lokitest.Line {
			return slices.DeleteFunc(lines, func(l lokitest.Line) bool { return audit.NumberOf(l.Text) <= deleted })
		})
		log, err := query.NewQuerier(c).ReadAuditLog(context.Background(), loki.URL, 80*24*time.Hour, Beginnings()...)
		if err != nil {
			t.Fatal(err)
		}
		if problems := log.Verify().Problems; len(problems) > 0 {
			t.Fatalf("this is about a log without a problem, got %+v", problems)
		}
		f := foundIn(log, one.content())
		if deleted == 0 {
			check(f, wrong, f.holds)
		} else {
			check(f, title, f.unknown)
		}
	}

	// The last that the log has is that the application was deleted, and the cluster has it.
	f := foundIn(chainOf(t, 200, append(slices.Clone(one.events), logged(ada, actionApplicationDeleted, appShop), other)...), one.content())
	check(f, title, f.unknown)
	if !named(f.unknown, title, "since event 3") {
		t.Errorf("want since when it says nothing, got %+v", f.unknown)
	}
	// Nothing is in force yet, so there is nothing to say.
	content := one.content()
	content.declared.Application.Status.InForce = nil
	if f := foundIn(chainOf(t, 200, other), content); slices.ContainsFunc(f.unknown, func(f finding) bool { return strings.Contains(f.title, title) }) {
		t.Errorf("nothing is in force, got %+v", f.unknown)
	}
}

// The cluster has a domain as isolated. If the log has nothing about that, the summary says so, and doesn't send the reader to the log.
func TestAnIsolatedDomainOfWhichTheLogSaysNothingIsNamed(t *testing.T) {
	const title = "The audit log doesn't say who isolated a domain"
	one := wrongs()["a link in the cluster only"]
	shut := logged(cleoAs, actionIsolated, appShop, "domain", web)
	open := logged(cleoAs, actionRestored, appShop, "domain", web)
	for name, test := range map[string]struct {
		events []audit.Event
		said   string
		silent bool
	}{
		"nothing":             {one.events, "The audit log doesn't say who did it.", true},
		"it was isolated":     {append(slices.Clone(one.events), shut), "The audit log says who did it.", false},
		"and it was restored": {append(slices.Clone(one.events), shut, open), "The audit log doesn't say who did it.", true},
	} {
		c := one.content()
		c.declared.Application.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + web: "true"}
		c.access = &access.Matrix{}
		c.log = chainOf(t, 200, test.events...)
		s := newSummary(&Manifest{Application: shop, CollectedAt: c.log.Read, Period: Period{From: c.log.From, To: c.log.Read}}, c)
		if named(s.f.unknown, title, "domain web is cut off") != test.silent {
			t.Errorf("%s: want a doubt: %v, got %+v", name, test.silent, s.f.unknown)
		}
		s.accessNow()
		if !strings.Contains(s.String(), test.said) {
			t.Errorf("%s: want %q in\n%s", name, test.said, s.String())
		}
	}
}
