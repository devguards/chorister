package opening

import (
	"encoding/json"
	"strings"
	"testing"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/cputime"
	"github.com/chorister-dev/chorister/internal/opening/openingtest"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The API server waits 10 seconds for a webhook. If this took the square of what an application says, nobody could take
// back a way of a long one: to take 10 of 13,000 domains out took 14 seconds.
func TestLongApplicationsInTime(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for _, long := range openingtest.All() {
		t.Run(long.Name, func(t *testing.T) {
			// approved returns the application with n of them in force, and the one that somebody makes of it.
			approved := func(n int) (before, after *v1.ChoApplication) {
				before, after = long.App(n, false), long.App(n, true)
				if data, _ := json.Marshal(before.Spec); len(data) > 256<<10 {
					t.Fatalf("%d make %d KiB, and nobody can save more than 256", n, len(data)>>10)
				}
				before.Annotations = map[string]string{Annotation: Note(nil, before, "ann")}
				approve(t, before)
				after.Status, after.Generation = before.Status, 2
				return before, after
			}
			for what, prepare := range map[string]func(n int) func(){
				"what it closes": func(n int) func() {
					before, after := approved(n)
					return func() { Closes(before, after) }
				},
				"the note": func(n int) func() {
					before, after := approved(n)
					return func() {
						if _, err := TryNote(before, after, "ann"); err != nil {
							t.Error(err)
						}
					}
				},
				"what waits": func(n int) func() {
					app := long.App(n, false)
					app.Annotations = map[string]string{Annotation: Note(nil, app, "ann")}
					return func() { WaitsIn(app) }
				},
				"what waits for more": func(n int) func() {
					more, app := approved(n) // now the other way round
					app.Generation = 1
					app.Annotations = map[string]string{Annotation: Note(nil, app, "ann")}
					approve(t, app)
					more.Generation, more.Status = 2, app.Status
					more.Annotations = map[string]string{Annotation: Note(app, more, "ann")}
					return func() { WaitsIn(more) }
				},
			} {
				t.Run(what, func(t *testing.T) {
					cputime.NotTheSquare(t, long.Most, prepare)
				})
			}
		})
	}
}

// What is said about each service and each program can be a thousand times as long as the application. A webhook doesn't
// make all of it, and still lets everybody take something back.
func TestMoreThanAnybodyCanStore(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	var long openingtest.Long
	for _, l := range openingtest.All() {
		if l.Name == "services with programs of their own" {
			long = l
		}
	}
	before := long.App(long.Most, false)
	before.Annotations = map[string]string{Annotation: Note(nil, before, "ann")}
	approve(t, before)

	// Now the whole domain wants each way. For each service, other programs have it already: 2,000 times 8,000 names.
	after := before.DeepCopy()
	after.Generation = 2
	all := &after.Spec.Domains[0].Consumes
	(*all)[len(*all)-1].Computes = nil
	if _, err := TryNote(before, after, "ann"); err == nil || !strings.Contains(err.Error(), "nobody could store it") {
		t.Errorf("a webhook makes a note of what nobody can store: %v", err)
	}
	if closed := Closes(before, after); len(closed) > 0 {
		t.Errorf("more programs get in, and it closes %d ways", len(closed))
	}

	// All of it waits. Nobody can ask for that much, but who takes some of it back doesn't have to wait.
	fresh := long.App(long.Most, false)
	fresh.Annotations = map[string]string{Annotation: Note(nil, fresh, "ann")}
	much := WaitsIn(fresh)
	if err := much.TooBig(nil); err == nil || !strings.Contains(err.Error(), "the request for that would take 1") {
		t.Errorf("a request for it: %v", err)
	}
	less := fresh.DeepCopy()
	less.Generation = 2
	less.Spec.Domains[0].Consumes = less.Spec.Domains[0].Consumes[1:]
	less.Annotations = map[string]string{Annotation: Note(fresh, less, "ann")}
	fewer := WaitsIn(less)
	if err := fewer.TooBig(&much); err != nil {
		t.Errorf("somebody who takes something back has to wait: %s", err)
	}
	if err := much.TooBig(&fewer); err == nil {
		t.Error("a request that is too long can get longer")
	}
	if first := much.First(5); len(first) != 5 || much.Lines() < long.Most {
		t.Errorf("%d of %d lines", len(first), much.Lines())
	}
}
