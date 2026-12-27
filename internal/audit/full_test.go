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

package audit_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// A Loki with a full disk says that it took an event and forgets it when it ends. Later ones are
// lost too, even after there is room again, until it has written its own log anew.
func TestFullLokiLosesNoEvent(t *testing.T) {
	for name, then := range map[string]func(*lokitest.Server){
		"there is room again":                 func(l *lokitest.Server) { l.Fill(false) },
		"there is room and it starts again":   func(l *lokitest.Server) { l.Fill(false); l.Kill() },
		"it starts again, then there is room": func(l *lokitest.Server) { l.Kill(); l.Fill(false) },
	} {
		loki, cluster := lokitest.New(t), newCluster("prod")
		logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
		tries := func() error {
			// Whoever starts chorister again must not make it forget that.
			logger = audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
			return logger.Log(context.Background(), audit.Event{ID: "b", Action: "b"})
		}
		mustLog(t, logger, audit.Event{ID: "a", Action: "a"})

		loki.Fill(true)
		if err := logger.Log(context.Background(), audit.Event{ID: "b", Action: "b"}); err == nil || !strings.Contains(err.Error(), "full") {
			t.Errorf("%s: an event that only the memory of Loki has is not written, got %v", name, err)
		}
		if state := stateOf(logger, 0); state != audit.StateUnavailable {
			t.Errorf("%s: want state Unavailable, got %s", name, state)
		}
		loki.Checkpoint()
		loki.Checkpoint()
		if err := tries(); err == nil {
			t.Errorf("%s: it is still full", name)
		}

		then(loki)
		if err := tries(); err == nil {
			t.Errorf("%s: what Loki writes now is lost with its next end", name)
		}
		loki.Checkpoint() // This one may have begun before.
		if err := tries(); err == nil {
			t.Errorf("%s: nothing shows that a checkpoint is complete", name)
		}
		loki.Checkpoint()
		if err := tries(); err != nil {
			t.Errorf("%s: Loki has room and a new log, got %v", name, err)
		}
		mustLog(t, logger, audit.Event{ID: "c", Action: "c"})
		loki.Kill()
		if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 3 {
			t.Errorf("%s: want 3 events and no gap, got %+v", name, r)
		}
		mustLog(t, logger, audit.Event{ID: "d", Action: "d"}) // A new start alone is no reason to wait.
	}
}

// Others can decide where the name of Loki leads, with an EndpointSlice or in the DNS. So whatever goes there and is asked
// there takes the address of the pod.
func TestEventsGoToThePodOfLoki(t *testing.T) {
	const name = "http://loki.cho-monitoring.svc:3100"
	loki, elsewhere, cluster := lokitest.New(t), lokitest.New(t), newCluster("prod")
	pod, missing := strings.TrimPrefix(loki.URL, "http://"), error(nil)
	at := func(_ context.Context, url string) (string, error) {
		if url != name {
			return "", nil
		}
		return pod, missing
	}
	made, err := audit.NewLogger("loki", name, cluster, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	mustLog(t, made, audit.Event{ID: "a", Action: "a"})
	missing = errors.New("no pod")
	if err := made.Log(t.Context(), audit.Event{ID: "b", Action: "b"}); !errors.Is(err, missing) {
		t.Errorf("got %v", err)
	}
	missing = nil
	mustLog(t, made, audit.Event{ID: "b", Action: "b"})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 2 {
		t.Errorf("want 2 events and no gap, got %+v", r)
	}

	// Another Loki of the same name isn't asked whether it has the log, nor is this one if it moves.
	made, err = audit.NewLogger("loki", elsewhere.URL, cluster, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := made.Log(t.Context(), audit.Event{ID: "c", Action: "c"}); err == nil || !strings.Contains(err.Error(), "doesn't have the last audit event") {
		t.Errorf("got %v", err)
	}
	if made, err = audit.NewLogger("loki", name, cluster, nil, at); err != nil {
		t.Fatal(err)
	}
	mustLog(t, made, audit.Event{ID: "c", Action: "c"})
	if n := len(elsewhere.Texts()); n != 0 {
		t.Errorf("%d events went elsewhere", n)
	}
}

// Before the disk is full nothing is sent any more, and the event is kept.
func TestNoRoomForEvents(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	var full error
	made, err := audit.NewLogger("loki", loki.URL, cluster, func(_ context.Context, url string) error {
		if url != loki.URL {
			t.Errorf("asked for the room of %q", url)
		}
		return full
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mustLog(t, made, audit.Event{ID: "a", Action: "a"})
	full = errors.New("no room")
	if err := made.Log(context.Background(), audit.Event{ID: "b", Action: "b"}); !errors.Is(err, full) {
		t.Errorf("got %v", err)
	}
	if state, err := audit.Check(context.Background(), made, 0); state != audit.StateUnavailable || !errors.Is(err, full) {
		t.Errorf("got %s, %v", state, err)
	}
	if n := len(loki.Texts()); n != 1 {
		t.Errorf("want nothing sent, got %d events", n)
	}
	full = nil
	mustLog(t, made, audit.Event{ID: "c", Action: "c"})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 3 {
		t.Errorf("want 3 events and no gap, got %+v", r)
	}
}

// Another Loki may not have these numbers. That is no reason to stop, but it is said.
func TestLokiThatDoesNotSayWhetherItCouldWrite(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	loki.HideMetrics()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	mustLog(t, logger, audit.Event{ID: "a", Action: "a"})
	if state, err := audit.Check(context.Background(), logger, 0); state != audit.StateLoki || !errors.Is(err, audit.ErrUnsaid) {
		t.Errorf("got %s, %v", state, err)
	}
	if head, err := audit.ReadHead(context.Background(), cluster); err != nil || !head.Disk.Unsaid {
		t.Errorf("the evidence has to know that, got %+v, %v", head, err)
	}
}

// What is missing may be from any time between its neighbours, and people have to know which.
func TestMissingEventsHaveATime(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	at := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	for i := range 4 {
		mustLog(t, logger, audit.Event{Action: "a", Timestamp: at.Add(time.Duration(i) * time.Hour)})
	}
	drop := func(i int) {
		loki.Edit(func(l []lokitest.Line) []lokitest.Line { return slices.Delete(l, i, i+1) })
	}
	drop(1)
	if r := verify(t, cluster, loki); len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Detail, "from 2026-12-26T08:00:00Z, the one after from 2026-12-26T10:00:00Z") {
		t.Errorf("one from the middle: got %+v", r.Problems)
	}
	drop(2)
	if r := verify(t, cluster, loki); len(r.Problems) != 2 || !strings.Contains(r.Problems[1].Detail, "The one before is from 2026-12-26T10:00:00Z, and the last of them from") {
		t.Errorf("the last one: got %+v", r.Problems)
	}
	// Loki's retention can only be the reason if they are older than a day.
	const retention = "Loki's retention can leave such a hole"
	if r := verify(t, cluster, loki); strings.Contains(fmt.Sprint(r.Problems), retention) {
		t.Errorf("Loki keeps everything for a day, got %+v", r.Problems)
	}
	loki.Edit(func(l []lokitest.Line) []lokitest.Line {
		for i := range l {
			l[i].Time -= (25 * time.Hour).Nanoseconds()
		}
		return l
	})
	if r := verify(t, cluster, loki); len(r.Problems) != 2 || strings.Count(fmt.Sprint(r.Problems), retention) != 2 {
		t.Errorf("want both to say that it can be the retention, got %+v", r.Problems)
	}
}
