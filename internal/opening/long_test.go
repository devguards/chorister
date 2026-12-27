package opening

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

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

// One domain loses so many ways that the names take all the room, and very many links leave the next domain little of its own. That one is
// named all the same when 600 of its programs lose their way, with those that fit and the number of the others.
func TestWhatClosesIsNamedForEachDomain(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	const lost, many = 600, 1000
	programs, services, users := make([]string, 0, 1+lost), make([]string, 0, 1+many), make([]string, 0, many)
	programs, services = append(programs, "lion"), append(services, "api")
	for i := range lost {
		programs = append(programs, fmt.Sprintf("payroll-%d", i))
	}
	for i := range many {
		services, users = append(services, fmt.Sprintf("s%d", i)), append(users, fmt.Sprintf("program-%d", i))
	}
	all := []v1.ConsumeRef{{Domain: "pay", Port: 80, Services: services, Computes: users}}
	each := make([]v1.ConsumeRef, 0, many)
	for i := range many {
		each = append(each, v1.ConsumeRef{Domain: "pay", Port: 80, Services: services[i : i+1], Computes: users[i : i+1]})
	}
	app := func(generation int64, greedy []v1.ConsumeRef, programs []string) *v1.ChoApplication {
		app := &v1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", UID: "u1", Generation: generation}}
		app.Spec.Domains = []v1.DomainSpec{{Name: "pay", Supplies: &v1.SupplySpec{Port: 80, Services: services}}, {Name: "user"}, {Name: "greedy", Consumes: greedy},
			{Name: "web", Consumes: []v1.ConsumeRef{{Domain: "pay", Port: 80, Services: []string{"api"}, Computes: programs}}}}
		for i := range 900 {
			app.Spec.Links = append(app.Spec.Links, v1.LinkSpec{Name: fmt.Sprintf("l%d", i), Target: "bank", TargetDomain: "api", Port: 1000 + i, Consumers: []string{"user"}})
		}
		app.Annotations = map[string]string{Annotation: Note(nil, app, "ann")}
		return app
	}
	much, less := app(1, all, programs), app(2, each, programs[:1])
	approve(t, much)
	less.Status = much.Status
	closed := Closes(much, less)
	at := slices.IndexFunc(closed, func(way string) bool {
		return strings.Contains(way, " in shop/web may reach api in shop/pay on port 80")
	})
	if at < 0 {
		t.Fatalf("want what shop/web loses, got %d ways, the last %.200q", len(closed), closed[len(closed)-1])
	}
	way := closed[at]
	names, found := strings.CutSuffix(way, " more programs in shop/web may reach api in shop/pay on port 80")
	list := strings.Split(names, ", ")
	if more, err := strconv.Atoi(list[len(list)-1]); !found || err != nil || more < 1 || len(list) < 2 || list[0] != "payroll-0" || len(list)-1+more != lost {
		t.Errorf("want the first programs and the number of the others, together %d, got %.80q ... %.120q", lost, way, way[max(0, len(way)-120):])
	}
}

// One entry of an application let 1500 programs in to 1500 services, and now each service is for one of them. The names of the programs that
// lose a way are more than a webhook takes together. It says how many ways it doesn't name, and what each other domain loses.
func TestWhatClosesBesideVeryMuchElse(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	const n = 1500
	names := func(format string) (all []string) {
		for i := range n {
			all = append(all, fmt.Sprintf(format, i))
		}
		return all
	}
	services, programs := names("s%d"), names("program-%d")
	pay := func(port int, services []string, programs ...string) v1.ConsumeRef {
		return v1.ConsumeRef{Domain: "pay", Port: port, Services: services, Computes: programs}
	}
	app := func(generation int64, zoo, all, web []v1.ConsumeRef, users ...string) *v1.ChoApplication {
		app := &v1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", UID: "u1", Generation: generation}, Spec: v1.ChoApplicationSpec{
			Domains: []v1.DomainSpec{{Name: "zoo", Consumes: zoo}, {Name: "all", Consumes: all}, {Name: "pay", Supplies: &v1.SupplySpec{Port: 80, Services: services}}, {Name: "user"}, {Name: "web", Consumes: web}},
			Links:   []v1.LinkSpec{{Name: "bank", Target: "bank", TargetDomain: "api", Port: 443, Consumers: []string{"user"}, Computes: users}}}}
		app.Annotations = map[string]string{Annotation: Note(nil, app, "ann")}
		return app
	}
	some := []v1.ConsumeRef{pay(80, services[:1], programs...)} // It keeps all but one that no other service has.
	for i := 1; i < n; i++ {
		some = append(some, pay(80, services[i:i+1], programs[i]))
	}
	some = append(some, pay(81, services[:1], programs...), pay(81, services[1:2], "program-1")) // The first of these keeps all.
	much := app(1, []v1.ConsumeRef{pay(80, services[:1], "lion", "bear")}, []v1.ConsumeRef{pay(80, services[:3], programs...)},
		[]v1.ConsumeRef{pay(80, services, append(slices.Clone(programs), "ghost")...), pay(81, services[:2], programs...)}, "lion", "bear")
	less := app(2, []v1.ConsumeRef{pay(80, services[:1], "lion")}, nil, some, "lion")
	approve(t, much)
	less.Status = much.Status
	if _, err := TryNote(much, less, "ann"); err != nil {
		t.Fatalf("the webhook refuses that, so nobody asks what it closes: %v", err)
	}
	const ways = n + 1 + 1 + 3 + 1
	closed := Closes(much, less)
	for _, want := range []string{"bear in shop/zoo may reach s0 in shop/pay on port 80", "program-1499 in shop/all may reach s0 in shop/pay on port 80", "bear in shop/user may reach bank/api on port 443, once bank lets it in too"} {
		if !slices.ContainsFunc(closed, func(way string) bool { return strings.HasSuffix(way, want) }) {
			t.Errorf("want %q too", want)
		}
	}
	more, size := 0, 0
	if _, err := fmt.Sscanf(closed[len(closed)-1], "%d more ways", &more); err != nil || len(closed)-1+more != ways {
		t.Errorf("want %d ways, named or counted, got %d and %.80q (%v)", ways, len(closed)-1, closed[len(closed)-1], err)
	}
	for _, way := range closed {
		size += len(way)
	}
	if size > 2*maxNamed {
		t.Errorf("it takes %d bytes to say it", size)
	}

	// The other way round, as many wait.
	less.Generation, much.Generation = 1, 2
	approve(t, less)
	much.Status, much.Annotations = less.Status, map[string]string{Annotation: Note(less, much, "ann")}
	if lines := WaitsIn(much).Lines(); lines != ways {
		t.Errorf("%d lines wait, want %d", lines, ways)
	}
}
