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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// A period begins in the middle of the log, so its first line isn't event 1. Whoever takes out the first lines of it must
// not get away with that. The last line from before the period shows it.
func TestReadAuditLog_FirstOfPeriodMissing(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for i := range 10 {
		action := "Now"
		if i == 6 {
			action = audit.ActionLogMoved
		}
		if err := logger.Log(ctx, audit.Event{Action: action, Actor: fmt.Sprint("person", i+1)}); err != nil {
			t.Fatal(err)
		}
	}
	var real []lokitest.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for i := range stored {
			stored[i].Time = time.Now().Add(time.Duration(i-10) * time.Minute).UnixNano()
		}
		stored[0].Time -= (40 * 24 * time.Hour).Nanoseconds()
		real = slices.Clone(stored)
		return stored
	})
	from := time.Unix(0, real[4].Time).Add(30 * time.Second) // The first line of the period is event 6.
	// invented is a line that somebody added, with a hash that fits.
	invented := func(seq int, prev string, at time.Time) lokitest.Line {
		body := fmt.Sprintf(`{"timestamp":"2026-12-26T00:00:00Z","actor":"eve","action":"Now","resource":"x","result":"success","chain":"prod","seq":%d,"prev":%q`, seq, prev)
		sum := sha256.Sum256([]byte(body + "}"))
		return lokitest.Line{Time: at.UnixNano(), Labels: real[0].Labels, Text: body + `,"hash":"` + hex.EncodeToString(sum[:]) + `"}`}
	}
	changed := func(line lokitest.Line) lokitest.Line {
		line.Text = strings.Replace(line.Text, "person", "nobody", 1)
		return line
	}
	// Loki's retention goes by the day and begins with the newest one that is due. If it is stopped in between, or can't read one,
	// older lines are left while newer ones are gone.
	aged := func(lines []lokitest.Line, by time.Duration) []lokitest.Line {
		lines = slices.Clone(lines)
		for i := range lines {
			lines[i].Time -= by.Nanoseconds()
		}
		return lines
	}
	const day, short = 24 * time.Hour, 30 * time.Minute
	for name, tc := range map[string]struct {
		lines    []lokitest.Line
		began    time.Duration // how old the log is
		problems string
		says     string
	}{
		"nobody did anything":                   {real, 50 * day, "", "event 5, is in the log, so nothing is missing between it and the period"},
		"the first two are gone":                {slices.Concat(real[:5], real[7:]), 50 * day, "missing", `event 7, which has to stand before event 8`},
		"the one before is gone":                {slices.Concat(real[:4], real[5:]), 50 * day, "missing", `The newest one from before the period is the line filed at`},
		"only a very old one is left":           {slices.Concat(real[:1], real[7:]), 50 * day, "unproven", `says it is event 1 (`},
		"retention stopped halfway":             {slices.Concat(aged(real[:3], 2*day), real[5:]), 50 * day, "unproven", "Either Loki's retention removed them, or somebody took them out: this check can't tell"},
		"gone since less than a day":            {slices.Concat(aged(real[:3], day-time.Hour), real[5:]), 50 * day, "missing", "Loki keeps everything for a day, so it wasn't its retention"},
		"somebody adds the one before":          {slices.Concat(real[:5], []lokitest.Line{invented(7, "x", from.Add(-time.Second))}, real[7:]), 50 * day, "missing", `says it is event 7 ("Now" on "x" by "eve")`},
		"somebody adds one that goes on":        {slices.Concat(real[:5], []lokitest.Line{invented(6, hashIn(real[4].Text), from.Add(time.Second))}, real[7:]), 50 * day, "missing", `event 7 is not in the log`},
		"one with its number, and nothing else": {slices.Concat([]lokitest.Line{invented(5, "x", from.Add(-time.Second))}, real), 50 * day, "", "event 5, is in the log"},
		"retention":                             {real[7:], 50 * day, "expired", "events 1 to 7 are not in the log, although the log began at"},
		"retention removes nothing so young":    {real[7:], short, "missing", "Loki keeps everything for a day"},
		"the log came from another Loki":        {real[5:], 50 * day, "", "event 7 says that chorister went on in another Loki"},
		"the first one was changed":             {slices.Concat(real[:5], []lokitest.Line{changed(real[5])}, real[6:]), 50 * day, "changed", "events before 6 were not checked"},
		"and the one before is gone":            {slices.Concat(real[:4], []lokitest.Line{changed(real[5])}, real[6:]), 50 * day, "changed missing", "event 5, which has to stand before event 6"},
	} {
		t.Run(name, func(t *testing.T) {
			ageOf(t, cluster, tc.began)
			loki.Edit(func([]lokitest.Line) []lokitest.Line { return slices.Clone(tc.lines) })
			log, err := NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, time.Since(from))
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				r := log.Verify()
				if got := kindsOf(r); got != tc.problems {
					t.Errorf("want problems %q, got %+v", tc.problems, r.Problems)
				}
				if says := fmt.Sprint(r.Problems, r.Notes); !strings.Contains(says, tc.says) {
					t.Errorf("want %q in %s", tc.says, says)
				}
				if slices.ContainsFunc(log.Records(), func(r audit.Record) bool { return r.Seq < 6 }) || len(log.EarlierRecords()) != 0 {
					t.Error("the line before the period is there to compare, and no event of the period")
				}
				// The same from the bundle, which has it as JSON.
				data, err := json.Marshal(log)
				if err != nil {
					t.Fatal(err)
				}
				log = &audit.Excerpt{}
				if err := json.Unmarshal(data, log); err != nil {
					t.Fatal(err)
				}
			}
			// A bundle from before chorister looked for that line is as good as it was.
			log.Before = nil
			if r := log.Verify(); !strings.Contains(fmt.Sprint(r.Notes), "this check can't tell which") {
				t.Errorf("an old bundle doesn't have that line, and says so: %+v", r)
			}
		})
	}
}

// The clock of chorister was fast and was set back while the period began. So the lines after that are filed before the first ones of the period.
// Nobody took them out, and they are in the period. If one really is gone, the check still says so.
func TestReadAuditLog_ClockSetBackAsThePeriodBegins(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for i := range 10 {
		e := audit.Event{Action: "Now", Actor: fmt.Sprint("person", i+1)}
		if i == 6 { // It takes lines 7 to 9.
			e.Details = map[string]string{"spec": strings.Repeat("0123456789", 15000)}
		}
		if err := logger.Log(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	var real []lokitest.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		real = slices.Clone(stored)
		return stored
	})
	if len(real) != 12 {
		t.Fatalf("want 12 lines, got %d", len(real))
	}
	ageOf(t, cluster, 50*24*time.Hour)
	now := time.Now()
	for name, tc := range map[string]struct {
		minutes  [12]int // how long ago each was filed. The period begins 60 minutes ago.
		gone     []int
		problems string
		events   int
	}{
		"the clock was right":                        {[12]int{100, 90, 80, 70, 50, 45, 40, 35, 30, 20, 10, 5}, nil, "", 6},
		"set back once":                              {[12]int{100, 90, 80, 55, 65, 62, 40, 35, 30, 20, 10, 5}, nil, "", 7},
		"set back in the middle of an event":         {[12]int{100, 90, 80, 70, 55, 50, 45, 65, 62, 20, 10, 5}, nil, "", 6},
		"set back twice":                             {[12]int{100, 90, 58, 65, 55, 65, 40, 35, 30, 20, 10, 5}, nil, "", 8},
		"the last ones are filed before it":          {[12]int{100, 95, 92, 90, 88, 86, 84, 82, 80, 50, 65, 61}, nil, "", 3},
		"one of them is gone":                        {[12]int{100, 90, 80, 55, 65, 62, 40, 35, 30, 20, 10, 5}, []int{6}, "missing", 5},
		"one is gone that has nothing to do with it": {[12]int{100, 90, 80, 55, 65, 62, 40, 35, 30, 20, 10, 5}, []int{11}, "missing", 6},
	} {
		t.Run(name, func(t *testing.T) {
			loki.Edit(func([]lokitest.Line) (lines []lokitest.Line) {
				for i, line := range real {
					if line.Time = now.Add(-time.Duration(tc.minutes[i]) * time.Minute).UnixNano(); !slices.Contains(tc.gone, i+1) {
						lines = append(lines, line)
					}
				}
				return lines
			})
			log, err := NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, time.Since(now)+time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				r := log.Verify()
				if got := kindsOf(r); got != tc.problems {
					t.Errorf("want problems %q, got %+v", tc.problems, r.Problems)
				}
				if n := len(log.Records()); n != tc.events {
					t.Errorf("want %d events in the period, got %d", tc.events, n)
				}
				data, err := json.Marshal(log) // The same from the bundle.
				if err != nil {
					t.Fatal(err)
				}
				log = &audit.Excerpt{}
				if err := json.Unmarshal(data, log); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func kindsOf(r *audit.ChainReport) string {
	kinds := make([]string, 0, len(r.Problems))
	for _, p := range r.Problems {
		kinds = append(kinds, p.Kind)
	}
	slices.Sort(kinds)
	return strings.Join(kinds, " ")
}

// hashIn returns the hash of a line.
func hashIn(text string) string {
	var line struct{ Hash string }
	_ = json.Unmarshal([]byte(text), &line)
	return line.Hash
}
