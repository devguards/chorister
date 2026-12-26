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

package controller

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	actionDatabaseAway     = "DatabaseAway"
	actionDatabaseAwayOver = "DatabaseAwayOver"
	actionPrimaryChanged   = "DatabasePrimaryChanged"

	awayNotAsked = "chorister didn't ask for a restart. It sees that a database is away, not what made it go"
)

// recordAway puts on record when a database in production can't be used any more, when it can again, and when
// another instance took over in between. The state and the events are saved together in the application,
// whose controller writes them to the log. So each comes once, and none is lost while the log is away too.
// restarts says that chorister has it start again.
func (r *ChoDatabaseReconciler) recordAway(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, restarts bool) error {
	if app == nil || app.Status.Audited == nil {
		return nil
	}
	// chorister takes a database away together with its application or its domain, and has that on record.
	if !app.DeletionTimestamp.IsZero() {
		return nil
	}
	if !slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return app.Name+"-"+d.Name == db.Namespace }) {
		namespace := &corev1.Namespace{}
		if err := r.Get(ctx, client.ObjectKey{Name: db.Namespace}, namespace); err != nil {
			return client.IgnoreNotFound(err)
		} else if !namespace.DeletionTimestamp.IsZero() {
			return nil
		}
	}
	domain := strings.TrimPrefix(db.Namespace, app.Name+"-")
	name := domain + "/" + db.Name
	was, known := app.Status.Databases[name]
	if known && was.UID != string(db.UID) {
		return nil // forgetDatabases comes first.
	}
	problem, noted, err := awayNow(ctx, r.Client, db)
	if err == nil && known && (problem == "") == (was.AwaySince != nil) {
		// That is news, and it goes on record for good. So look again, and not into the cache.
		problem, noted, err = awayNow(ctx, liveClient{liveReader{r.Client}}, db)
	}
	if err != nil {
		return err
	}
	now, next := metav1.Now().Rfc3339Copy(), was
	var events []audit.Event
	if restarts && was.Restart == "" {
		next.Restart = whyRestart(app, db, domain)
	}
	switch {
	case problem != "" && !known:
		return nil // It never ran.
	case problem != "" && was.AwaySince == nil:
		next.AwaySince, next.Problem = lastSign(noted, was, &now), redact.Text(problem)
		events = append(events, databaseEvent(app, name, actionDatabaseAway, next, nil))
	case strings.Contains(problem, startFailed):
		next.Problem = redact.Text(problem) // It says more than what came first: that PostgreSQL is starting.
	case problem == "":
		next.UID, next.Primary, next.PrimarySince = string(db.UID), noted["leader"], noteTime(noted["acquireTime"])
		since := next.PrimarySince
		if was.AwaySince != nil {
			if since == nil || since.Before(was.AwaySince) {
				since = &now // The same one went on.
			}
			next.AwaySince, next.Problem = nil, ""
			was.Restart = next.Restart
			events = append(events, databaseEvent(app, name, actionDatabaseAwayOver, was, map[string]string{
				"until": since.UTC().Format(time.RFC3339), "primary": next.Primary, "previous.primary": was.Primary}))
		} else if known && since != nil && (was.Primary != next.Primary || !since.Equal(was.PrimarySince)) {
			events = append(events, databaseEvent(app, name, actionPrimaryChanged, next, map[string]string{
				"since": since.UTC().Format(time.RFC3339), "previous.primary": was.Primary}))
		}
		if !restarts {
			next.Restart = ""
		}
	}
	if known && equality.Semantic.DeepEqual(was, next) && len(events) == 0 {
		return nil
	}
	if app.Status.Databases == nil {
		app.Status.Databases = map[string]choristerv1alpha1.DatabaseState{}
	}
	app.Status.Databases[name] = next
	return saveChange(ctx, r.Client, app, *app.Status.Audited.DeepCopy(), events...)
}

// awayNow returns why nobody can use db, or nothing, and what its primary instance noted.
func awayNow(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (problem string, noted map[string]string, err error) {
	if problem, _, err = awayProblem(ctx, c, db); err != nil {
		return "", nil, err
	}
	if noted, err = primaryNote(ctx, c, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}); err != nil {
		return "", nil, err
	}
	if problem == "" && noted["leader"] == "" {
		problem = "no instance is the primary one any more" // It gave that up between the two looks above.
	}
	problem, _, _ = strings.Cut(problem, howToLook)
	return problem, noted, nil
}

// lastSign returns when the primary instance last said that it is one, or now if that isn't known.
func lastSign(noted map[string]string, was choristerv1alpha1.DatabaseState, now *metav1.Time) *metav1.Time {
	last := noteTime(noted["renewTime"])
	if last == nil || !last.Before(now) || was.PrimarySince != nil && last.Before(was.PrimarySince) {
		return now
	}
	return last
}

// noteTime reads a time that Patroni wrote down. It is nil if there is none.
func noteTime(noted string) *metav1.Time {
	at, err := time.Parse(time.RFC3339, noted)
	if err != nil {
		return nil
	}
	return &metav1.Time{Time: at.Truncate(time.Second)}
}

// whyRestart says why chorister has db start again, and which promotion wanted that.
func whyRestart(app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, domain string) string {
	why := "chorister has it start again to get the size " + validation.DatabaseSize(db)
	for _, c := range app.Status.Promoted[domain].Resources {
		if c.Kind == kindDatabase && c.Name == db.Name && c.Request != "" {
			return why + ", which promotion " + c.Request + " brought"
		}
	}
	return why
}

// databaseEvent is an event about the database with this name in production, of which state is known.
func databaseEvent(app *choristerv1alpha1.ChoApplication, name, action string, state choristerv1alpha1.DatabaseState, more map[string]string) audit.Event {
	details := map[string]string{databaseDetail: name, "primary": state.Primary}
	if state.AwaySince != nil {
		details["since"], details["state"] = state.AwaySince.UTC().Format(time.RFC3339), state.Problem
	}
	actor, result := auditActorController, auditResultSuccess
	if state.Restart != "" {
		details["reason"] = state.Restart
	} else {
		actor, details[actorUnknownDetail] = auditActorUnknown, awayNotAsked
	}
	if action == actionDatabaseAway {
		result = auditResultFailure
	}
	maps.Copy(details, more)
	about := newAuditEvent(app, action, actor, result, details, state.UID, details["since"])
	about.Domain, _, _ = strings.Cut(name, "/")
	return about
}

// forgetDatabases ends what the application says about databases that were archived or are gone.
func (r *ChoApplicationReconciler) forgetDatabases(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	if app.Status.Audited == nil {
		return nil
	}
	var events []audit.Event
	left := len(app.Status.Databases)
	for _, name := range slices.Sorted(maps.Keys(app.Status.Databases)) {
		domain, own, _ := strings.Cut(name, "/")
		db, how := &choristerv1alpha1.ChoDatabase{}, ""
		if err := r.Get(ctx, client.ObjectKey{Namespace: app.Name + "-" + domain, Name: own}, db); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("read the database %s: %w", name, err)
		} else if state := app.Status.Databases[name]; errors.IsNotFound(err) || string(db.UID) != state.UID {
			how = "it was deleted"
		} else if lifecycleOf(db).archived() {
			how = "it was archived"
		}
		if how == "" {
			continue
		}
		if state := app.Status.Databases[name]; state.AwaySince != nil {
			events = append(events, databaseEvent(app, name, actionDatabaseAwayOver, state, map[string]string{
				"until": time.Now().UTC().Format(time.RFC3339), "ended": how}))
		}
		delete(app.Status.Databases, name)
	}
	if left == len(app.Status.Databases) {
		return nil
	}
	return saveChange(ctx, r.Client, app, *app.Status.Audited.DeepCopy(), events...)
}

// postgresGoes wakes a database when PostgreSQL in one of its pods stops, runs again or doesn't start.
var postgresGoes = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc:  func(e event.UpdateEvent) bool { return postgresState(e.ObjectOld) != postgresState(e.ObjectNew) },
}

// databasesGo wakes the applications with a link to one when a database of it goes away or comes back.
var databasesGo = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		away := func(o client.Object) (names []string) {
			for name, state := range o.(*choristerv1alpha1.ChoApplication).Status.Databases {
				if state.AwaySince != nil {
					names = append(names, name)
				}
			}
			slices.Sort(names)
			return names
		}
		return !slices.Equal(away(e.ObjectOld), away(e.ObjectNew))
	},
}
