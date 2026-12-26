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

package query

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

func withChorister(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, choristerv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// chorister writes an event just after the check has read the end of the chain.
func TestVerifyAuditLog_WhileEventsComeIn(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	loki.Add(time.Now().Add(-300*24*time.Hour), `{"action":"old"}`)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	if err := logger.Log(ctx, audit.Event{Action: "a"}); err != nil {
		t.Fatal(err)
	}
	reads := 0
	busy := interceptor.NewClient(cluster, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			err := c.Get(ctx, key, obj, opts...)
			if reads++; reads == 1 {
				if err := logger.Log(ctx, audit.Event{Action: "b"}); err != nil {
					t.Error(err)
				}
			}
			return err
		},
	})

	r, err := NewQuerier(busy).VerifyAuditLog(ctx, loki.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(r.Notes, "\n")
	if len(r.Problems) != 0 || r.Verified != 1 || !strings.Contains(notes, "event 2 was written while") ||
		!strings.Contains(notes, "1 event(s) without a hash") {
		t.Errorf("want no problem, and notes on the new event and the old one, got %+v", r)
	}
	r, err = NewQuerier(busy).VerifyAuditLog(ctx, loki.URL, time.Hour)
	if err != nil || len(r.Problems) != 0 || r.Verified != 2 || len(r.Notes) != 0 {
		t.Errorf("want both events checked and nothing older, got %+v, %v", r, err)
	}
}

// What was wrong before the period may still be. Its events come with the period, and
// each is checked.
func TestReadAuditLog_Earlier(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for _, action := range []string{"Found", "Other", "Gone"} {
		if err := logger.Log(ctx, audit.Event{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	log, err := NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, 10*time.Millisecond, "Found", "Gone")
	if err != nil {
		t.Fatal(err)
	}
	earlier := log.EarlierRecords()
	got := make([]string, 0, len(earlier))
	for _, r := range earlier {
		got = append(got, r.Action)
	}
	if !slices.Equal(got, []string{"Found", "Gone"}) || len(log.Lines) != 0 {
		t.Errorf("got %q from before, and %d lines", got, len(log.Lines))
	}
	if r := log.Verify(); len(r.Problems) != 0 || !strings.Contains(strings.Join(r.Notes, "\n"), "2 event(s) from before the period") {
		t.Errorf("got %+v", r)
	}
	for i := range log.Earlier {
		log.Earlier[i].Text = strings.Replace(log.Earlier[i].Text, `"action":"`, `"action":"No`, 1)
	}
	if r := log.Verify(); len(r.Problems) != 2 {
		t.Errorf("two events were changed, got %+v", r.Problems)
	}
	if log, err = NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, 0, "Found"); err != nil || len(log.Earlier) != 0 || len(log.Lines) != 3 {
		t.Errorf("nothing is earlier than the whole log: %+v, %v", log, err)
	}
}

// An event with many lines is one event for whoever reads the log, whatever Loki sends at once.
func TestReadAuditLog_BigEvents(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	spec := strings.Repeat("0123456789 ", 300<<10/11)
	const big = 20 // with 100 lines, more than Loki sends at once
	for i := range big {
		if err := logger.Log(ctx, audit.Event{Action: "Big", Actor: "mallory", Resource: fmt.Sprint(i), Details: map[string]string{"spec": spec}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Log(ctx, audit.Event{Action: "Small"}); err != nil {
		t.Fatal(err)
	}
	q := NewQuerier(cluster)
	for limit, filter := range map[int]AuditFilter{3: {Limit: 3}, 4: {Limit: 4, Actor: "mallory"}, big + 1: {}} {
		entries, more, err := q.QueryAuditLog(ctx, loki.URL, filter)
		if err != nil || len(entries) != limit || more != (filter.Limit > 0) {
			t.Fatalf("want %d events, got %d, more=%v, %v", limit, len(entries), more, err)
		}
		if last := entries[len(entries)-1]; last.Details["spec"] != spec || len(last.Details) != 1 {
			t.Errorf("the event isn't whole: %d bytes", len(last.Details["spec"]))
		}
	}

	// A period that begins in the middle of the last big one.
	var cut time.Time
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		last := stored[len(stored)-3:]
		cut = time.Unix(0, last[0].Time+(last[1].Time-last[0].Time)/2)
		return stored
	})
	for _, earlier := range [][]string{nil, {"Small"}, {"Big"}} {
		log, err := q.ReadAuditLog(ctx, loki.URL, time.Since(cut), earlier...)
		if err != nil {
			t.Fatal(err)
		}
		if got := log.Records(); len(log.Lines) != 2 || len(got) != 2 || got[0].Details["spec"] != spec {
			t.Errorf("want 2 events in 2 lines, got %d in %d, %.200q", len(got), len(log.Lines), got[0].Details[audit.DetailLinesMissing])
		}
		if r := log.Verify(); len(r.Problems) != 0 {
			t.Errorf("got %+v", r)
		}
	}
}
