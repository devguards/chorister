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
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// Somebody makes a change so big that its event takes many lines. The bundle has all of it, and
// one line less is noticed by whoever checks the bundle.
func TestBundleHasBigEventsWhole(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-1"}}).Build()
	loki := lokitest.New(t)
	logger := audit.NewChainLogger(c, audit.NewLokiLogger(loki.URL))
	padding := strings.Repeat(`{"name":"web","description":"nothing to see here"},`, 10_000)
	const target = "evil.example.com"
	spec := `{"owners":["` + strings.ReplaceAll(padding, `"`, `'`) + `"],"domains":[{"name":"web"}],"links":[{"name":"out","target":"` + target + `"}]}`
	for _, e := range []audit.Event{
		logged(ada, actionApplicationCreated, appShop),
		logged(dana, "ApplicationChanged", appShop, "changed", "links[out]", "spec", spec),
		logged(ada, actionApplicationDeleted, appShop),
	} {
		if err := logger.Log(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	head, err := audit.ReadHead(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	excerpt := func(texts []string) *audit.Excerpt {
		now := time.Now().UTC().Add(time.Second)
		log := &audit.Excerpt{From: now.Add(-time.Hour), Whole: true, Read: now, Head: head, After: head}
		for _, text := range texts {
			log.Lines = append(log.Lines, audit.Line{Time: now.Add(-time.Second), Text: text})
		}
		return log
	}
	texts := loki.Texts()
	if len(texts) < 10 {
		t.Fatalf("want an event with many lines, got %d", len(texts))
	}

	b := mustCollectDeleted(t, excerpt(texts), 0)
	if r := Verify(b.Files, Trust{Digest: b.Digest()}); len(r.Problems) != 0 {
		t.Errorf("got %q", r.Problems)
	}
	read, err := read(b.Files)
	if err != nil {
		t.Fatal(err)
	}
	records := read.log.Records()
	if len(records) != 3 || records[1].Details["spec"] != spec {
		t.Errorf("the bundle hasn't got the whole event: %d events", len(records))
	}

	// The period begins in the middle of it. The lines from before are needed too, though nothing was wrong when it began.
	late := excerpt(texts[4:])
	late.Whole = false
	for _, text := range texts[:4] {
		late.Earlier = append(late.Earlier, audit.Line{Time: late.From.Add(-time.Second), Text: text})
	}
	late.Connect(&audit.Steps{})
	late.Keep(stillOpen(late, shop, nil))
	if records := late.Records(); len(records) != 2 || records[0].Details["spec"] != spec {
		t.Errorf("the bundle hasn't got the event whole that goes on in the period: %d events", len(records))
	}

	less := excerpt(append(texts[:4:4], texts[5:]...))
	if text := string(mustCollectDeleted(t, less, 0).Files[SummaryFile]); !strings.Contains(text, "event 5 is not in the log") {
		t.Errorf("a line is missing, and nothing says so:\n%s", text)
	}
	// Somebody puts the shorter log into the bundle, with all checksums made anew.
	if b.Files[auditLogFile], err = encode(less); err != nil {
		t.Fatal(err)
	}
	reseal(t, b)
	if r := Verify(b.Files, Trust{Digest: b.Digest()}); !strings.Contains(strings.Join(r.Problems, "\n"), "event 2 (\"ApplicationChanged\" on \""+appShop+"\") has") {
		t.Errorf("a line is missing, and nothing says so: %q", r.Problems)
	}
}

// An event from before the period lacks a line, and what is left of its spec can be read. It doesn't say all that the
// application declared then, so the whole one before it is needed, too.
func TestAnEventWithAGapPushesOutNoWholeOne(t *testing.T) {
	for name, gap := range map[string]string{"whole": "", "a line is missing": "the log has 2 of its 3 lines"} {
		declares := logged(dana, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, ""))
		if gap != "" {
			declares.Details[audit.DetailLinesMissing] = gap
		}
		log := chainOf(t, 97, logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")), declares, inForce("shop-opens-1"),
			logged("NothingElse", "NothingElse", appShop), logged("NothingElse", "NothingElse", appShop))
		log.Keep(stillOpen(log, shop, nil))
		want := []uint64{2, 3}
		if gap != "" {
			want = []uint64{1, 2, 3}
		}
		if got := log.EarlierNumbers(); !slices.Equal(got, want) {
			t.Errorf("%s: want the events %v from before the period, got %v", name, want, got)
		}
	}
}
