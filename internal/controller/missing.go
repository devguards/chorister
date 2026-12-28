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
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Whoever may switch the rules off, or write into etcd, can delete a database in production
// without asking chorister. So status.promoted has each component with its UID, and
// status.namespaceUIDs the namespaces, and what isn't there any more gets an event. That
// works however it went, also if chorister wasn't running. What chorister takes away itself
// leaves these records first: a promotion that removes or archives, a domain that leaves the
// application, the end of the application.

const (
	actionMissing        = "PromotedComponentMissing"
	actionSettled        = "PromotedComponentSettled"
	actionArchiveDeleted = "ArchivedComponentDeleted"
	actionNamespaceGone  = "DomainNamespaceGone"
	actionSandboxGone    = "SandboxNamespaceGone"

	missingGone = "is gone"
	// missingGoing is that of what a finalizer keeps, which can take as long as the last backup of a database. What runs for it runs on until then.
	missingGoing    = "is being deleted and still there"
	missingReplaced = "was deleted, and another one has its name"

	// completeSaveInterval is how old status.completeAt gets at least before it is saved
	// again. The access monitor wakes the controller once an hour.
	completeSaveInterval = accessSaveInterval / 2

	// cacheLag is how far behind the cluster the cache may be that a look goes by.
	cacheLag = time.Minute
)

// loss is a component on record that isn't in production as the promotion left it.
type loss struct {
	component choristerv1alpha1.PromotedComponent
	domain    string
	state     string // as in status.missing
	expired   bool   // It was archived, and everybody who may delete such things may have done it.
	deleted   *metav1.Time
	replaced  *metav1.Time
	volume    *choristerv1alpha1.PromotedVolume // if it is about a volume of the component
	claims    []string                          // that chorister deletes with it
	backup    *choristerv1alpha1.DatabaseBackup // the last one of an expired database
	last      string                            // the UID of what came in place of volume and is what went now
	there     client.Object                     // the volume or SGCluster if it is being deleted and a finalizer still keeps it
	keeps     []string                          // the finalizers of the component, if it is being deleted
	again     bool                              // That went and something else came, so the state is the same.
}

// componentsLost is what a look at production found, by the keys of status.missing.
type componentsLost struct {
	losses map[string]loss
	// changing are those that a promotion works on right now.
	changing map[string]bool
	// volumes is what status.volumes should be.
	volumes map[string]choristerv1alpha1.PromotedVolume
	// going says since when a component is being deleted that is still there, by its UID.
	going map[string]*metav1.Time
	// marks are the claims that need the mark that their time is over.
	marks []*corev1.PersistentVolumeClaim
	// elsewhere are the domains whose production is in another cluster, with its name.
	elsewhere []string
}

func componentKey(app, domain string, r choristerv1alpha1.PromotedResource) string {
	return r.Kind + "/" + app + "-" + domain + "/" + r.Name
}

func (l *componentsLost) states() map[string]string {
	states := map[string]string{}
	for key, one := range l.losses {
		if !one.expired {
			states[key] = one.state
		}
	}
	return states
}

func (l *componentsLost) anyExpired() bool {
	for _, one := range l.losses {
		if one.expired {
			return true
		}
	}
	return false
}

// findLost compares production with the record of what promotions put there.
func findLost(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) (*componentsLost, error) {
	lost, err := lookForLost(ctx, c, app)
	if err != nil || maps.Equal(lost.states(), app.Status.Missing) && !lost.anyExpired() {
		return lost, err
	}
	// The cache can know about a promotion and not yet about what it copied.
	return lookForLost(ctx, liveReader{c}, app)
}

func lookForLost(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication) (*componentsLost, error) {
	// The record is read before and after production, so that only what was on record all the
	// time counts, and the requests before the record: a promotion takes something off the
	// record before it is Copied.
	_, before, err := readRecord(ctx, c, app)
	if err != nil {
		return nil, err
	}
	content := map[string]promotionContent{}
	for domain := range before {
		if before[domain].Cluster == "" {
			if content[domain], err = readPromotionContent(ctx, c, app.Name+"-"+domain); err != nil {
				return nil, err
			}
		}
	}
	executing, after, err := readRecord(ctx, c, app)
	if err != nil {
		return nil, err
	}
	lost := &componentsLost{losses: map[string]loss{}, changing: map[string]bool{}, volumes: map[string]choristerv1alpha1.PromotedVolume{}, going: map[string]*metav1.Time{}}
	for _, pr := range executing {
		if !isCopied(pr) {
			for _, r := range pr.Status.Content.Resources {
				lost.changing[componentKey(app.Name, pr.Spec.Domain, r)] = true
			}
		} // What it removes can go after that, see goingOut.
		for _, r := range pr.Status.Content.Removes {
			lost.changing[componentKey(app.Name, pr.Spec.Domain, r)] = true
		}
	}
	for _, domain := range slices.Sorted(maps.Keys(after)) {
		if cluster := after[domain].Cluster; cluster != "" {
			lost.elsewhere = append(lost.elsewhere, fmt.Sprintf("%s in %s", domain, cluster))
			continue
		}
		for _, component := range after[domain].Resources {
			key := componentKey(app.Name, domain, component.PromotedResource)
			if lost.changing[key] || !slices.ContainsFunc(before[domain].Resources, component.Same) {
				continue
			}
			obj := content[domain].get(component.Kind, component.Name)
			if one := lossOf(component, obj); one != nil {
				one.domain = domain
				if one.expired && one.deleted != nil {
					claims, err := content[domain].claimsOf(ctx, c, obj)
					if err != nil {
						return nil, err
					}
					for _, claim := range claims {
						one.claims = append(one.claims, claim.Name)
					}
					slices.Sort(one.claims)
				}
				lost.losses[key] = *one
			}
			if component.UID != "" && obj != nil && component.UID == string(obj.GetUID()) && obj.GetDeletionTimestamp() != nil {
				lost.going[component.UID] = obj.GetDeletionTimestamp()
			}
		}
		if err := lost.findVolumes(ctx, c, app, domain, before[domain].Resources, after[domain].Resources, content[domain]); err != nil {
			return nil, err
		}
	}
	return lost, nil
}

// lossOf returns nil if obj, which is what has the name of component now, is that component.
func lossOf(component choristerv1alpha1.PromotedComponent, obj client.Object) *loss {
	one := &loss{component: component, state: missingGone,
		expired: over(component.DeletableAfter)}
	switch {
	case obj == nil:
	case component.UID != "" && component.UID != string(obj.GetUID()):
		created := obj.GetCreationTimestamp()
		one.state, one.replaced = missingReplaced, &created
	// If its time is over, its controller waits for the event, and deletes the data then. That
	// of a database does that differently.
	case obj.GetDeletionTimestamp() != nil && (!one.expired || component.Kind != kindDatabase):
		one.state, one.deleted, one.keeps = missingGoing, obj.GetDeletionTimestamp(), obj.GetFinalizers()
	default:
		return nil
	}
	return one
}

// get returns the resource with this kind and name, or nil.
func (content promotionContent) get(kind, name string) client.Object {
	for _, r := range content {
		if r.kind == kind && r.object.GetName() == name {
			return r.object
		}
	}
	return nil
}

// checkComplete puts on record what is missing in production, and what isn't missing any
// more. It returns the events and what the condition should name. The caller saves both.
func (r *ChoApplicationReconciler) checkComplete(ctx context.Context, app *choristerv1alpha1.ChoApplication) (events []audit.Event, missing, elsewhere []string, err error) {
	seen := metav1.NewTime(time.Now().Add(-cacheLag))
	if events, err = r.checkNamespaces(ctx, app); err != nil {
		return nil, nil, nil, err
	}
	lost, err := findLost(ctx, r.Client, app)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, claim := range lost.marks {
		if err := switchMark(ctx, r.Client, claim); err != nil {
			return nil, nil, nil, err
		}
	}
	for _, last := range app.Status.Promoted {
		for i := range last.Resources {
			if one := &last.Resources[i]; one.DeletedAt == nil {
				one.DeletedAt = lost.going[one.UID]
			}
		}
	}
	next := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(lost.losses)) {
		one := lost.losses[key]
		if one.expired {
			if one.volume == nil && one.component.Kind == kindDatabase {
				if one.backup, err = lastBackupOf(ctx, r.Client, app, one.domain, one.component.Name, types.UID(one.component.UID)); err != nil {
					return nil, nil, nil, err
				}
			}
			if with := wentWithDatabase(key, &one); collected(app, &one) || with && !r.staysWithout(lost, &one) {
				continue // The event about the database has it, or will.
			} else if with {
				events = append(events, r.clusterEvent(app, lost, key, &one))
				maps.DeleteFunc(lost.volumes, func(volume string, _ choristerv1alpha1.PromotedVolume) bool {
					other, gone := lost.losses[volume]
					return volume == key || gone && other.component.UID == one.component.UID && collected(app, &other)
				})
				continue
			}
			event := r.lossEvent(app, actionArchiveDeleted, key, &one)
			if one.volume == nil && one.component.Kind == kindDatabase {
				if err := r.noteGone(ctx, app, lost, key, &one, event.Details); err != nil {
					return nil, nil, nil, err
				}
			}
			events = append(events, event)
			if one.volume != nil {
				delete(lost.volumes, key)
				continue
			}
			last := app.Status.Promoted[one.domain]
			last.Resources = slices.DeleteFunc(slices.Clone(last.Resources), one.component.Same)
			app.Status.Promoted[one.domain] = last
			maps.DeleteFunc(lost.volumes, func(_ string, volume choristerv1alpha1.PromotedVolume) bool { return volume.Component == key })
			continue
		}
		if one.volume == nil && one.component.Kind == kindDatabase && one.deleted == nil { // Its last backup can be from when it was being deleted.
			if err := r.noteGone(ctx, app, lost, key, &one, nil); err != nil {
				return nil, nil, nil, err
			}
		}
		next[key] = one.state
		owner := key
		if one.volume != nil {
			owner = one.volume.Component
		}
		still := lost.claimsStill(owner)
		if app.Status.Missing[key] != one.state || one.again {
			action := actionMissing
			if one.volume != nil {
				action = actionVolumeLost
				if strings.HasPrefix(key, sgClusterGVK.Kind+"/") {
					action = actionDatabaseLost
				}
			}
			event := r.lossEvent(app, action, key, &one)
			if still != "" {
				event.Details["dataStillOn"] = still
			}
			if action == actionDatabaseLost && one.last == "" && wentWithDatabase(key, &one) {
				r.byDatabase(app, lost, &event, &one)
			} else if action != actionMissing && (one.state == volumeDeleted || one.state == missingReplaced) {
				noteWent(ctx, &event, key, &one)
			}
			events = append(events, event)
		}
		name := ruleName(key) + " " + one.state
		if one.volume != nil && still != "" {
			name = ruleName(key) + " of " + ruleName(owner) + " " + one.state
		} else if one.volume != nil {
			name = ruleName(key) + ", with the data of " + ruleName(owner) + ", " + one.state
		}
		if one.component.Request != "" {
			name += " (from promotion " + one.component.Request + ")"
		}
		if still != "" {
			name += ", and its data is still on " + still
		}
		missing = append(missing, name)
	}
	for _, key := range slices.Sorted(maps.Keys(app.Status.Missing)) {
		if _, still := next[key]; still {
			continue
		}
		if lost.changing[key] {
			next[key] = app.Status.Missing[key]
			missing = append(missing, ruleName(key)+" "+next[key])
			continue
		}
		if !app.DeletionTimestamp.IsZero() {
			continue
		}
		if was, ok := app.Status.Volumes[key]; ok {
			now, there := lost.volumes[key]
			events = append(events, volumeSettledEvent(app, key, was, now, there))
			continue
		}
		events = append(events, settledEvent(app, key))
	}
	if len(next) == 0 {
		next = nil
	}
	app.Status.Missing = next
	app.Status.Volumes = lost.volumes
	if len(lost.volumes) == 0 {
		app.Status.Volumes = nil
	}
	lost.forgetDeletions(app)

	if len(events) == 0 { // Or they would say so if they have to be made again.
		r.complete.Store(app.UID, seen)
	}
	if at := app.Status.CompleteAt; at == nil || isAhead(*at) || seen.Sub(at.Time) > completeSaveInterval {
		app.Status.CompleteAt = &seen
	}
	return events, missing, lost.elsewhere, nil
}

// lastComplete is when chorister last saw everything that is on record, but for what it has
// reported since. This process may know it better than the status does.
func (r *ChoApplicationReconciler) lastComplete(app *choristerv1alpha1.ChoApplication) *metav1.Time {
	last := app.Status.CompleteAt
	if last != nil && isAhead(*last) {
		last = nil // Nothing was seen then.
	}
	if at, ok := r.complete.Load(app.UID); ok {
		if at := at.(metav1.Time); last.Before(&at) {
			last = &at
		}
	}
	return last
}

const (
	// askedDetail is when somebody asked to delete something. It goes later than that, for a
	// database once its last backup is ready.
	askedDetail = "deletionAskedAt"
	// noticedDetail is when chorister saw it, which is later still if it wasn't running.
	noticedDetail = "noticedAt"
)

// goneDetails says when chorister noticed that something disappeared, and when somebody asked
// for that if the object says so, or else between which times it went.
func goneDetails(after, deleted, replaced *metav1.Time) map[string]string {
	details := map[string]string{actorUnknownDetail: actorNotSeenReason}
	text := func(at *metav1.Time) string { return at.UTC().Format(time.RFC3339) }
	now := metav1.Now()
	details[noticedDetail] = text(&now)
	if deleted != nil {
		details[askedDetail] = text(deleted)
		return details
	}
	before := &now
	if replaced != nil {
		before = replaced
	}
	details["goneBefore"] = text(before)
	if after != nil && !before.Before(after) {
		details["goneAfter"] = text(after)
	}
	return details
}

// claimsStill names the volume claims on record of a component, by its key, that are still there
// with their volume. The rule "volumes" keeps them when somebody deletes only the component.
func (l *componentsLost) claimsStill(owner string) string {
	var names []string
	for _, key := range slices.Sorted(maps.Keys(l.volumes)) {
		if _, gone := l.losses[key]; !gone && l.volumes[key].Component == owner && strings.HasPrefix(key, kindClaim+"/") {
			names = append(names, ruleName(key))
		}
	}
	return redact.Join(names, ", ")
}

func (r *ChoApplicationReconciler) lossEvent(app *choristerv1alpha1.ChoApplication, action, key string, one *loss) audit.Event {
	return newLossEvent(app, action, key, one, r.lastComplete(app))
}

// wasGone tells whether what the loss is about was gone already when chorister said state about it. What came in place of the one on
// record was still there when that state was that another one has its name.
func (one *loss) wasGone(state string) bool {
	return state == missingGone || state == volumeDeleted || state == missingReplaced && one.last == ""
}

// newLossEvent takes the time when everything was still there. What was put there later was
// seen then.
func newLossEvent(app *choristerv1alpha1.ChoApplication, action, key string, one *loss, after *metav1.Time) audit.Event {
	seen := one.component.SeenAt
	if one.volume != nil {
		seen = one.volume.SeenAt // The component can have stayed without it.
	}
	if after == nil || after.Before(seen) {
		after = seen
	}
	deleted := one.deleted
	if deleted == nil && one.volume == nil {
		deleted = one.component.DeletedAt // It was still there then, for its last backup.
	}
	if one.wasGone(app.Status.Missing[key]) {
		after = nil // chorister has looked since, and that one was gone already. The event about that says since when.
	}
	details := goneDetails(after, deleted, one.replaced)
	details["component"] = ruleName(key)
	details["state"] = one.state
	for name, value := range map[string]string{"promotion": one.component.Request, "uid": one.component.UID, "image": one.component.Image} {
		if value != "" {
			details[name] = value
		}
	}
	if len(one.keeps) > 0 {
		details["went"] = redact.Sprintf("It is still there because of the finalizer %s", redact.Join(one.keeps, ", "))
	}
	if len(one.claims) > 0 {
		details["claimsDeleted"] = redact.Join(one.claims, ", ")
	}
	if one.volume != nil {
		details[holderDetail(key)], details["component"] = ruleName(key), ruleName(one.volume.Component)
		details["uid"] = one.volume.UID
		if one.last != "" {
			details["uid"], details["lostBefore"] = one.last, one.volume.UID
		}
		if one.volume.Volume != "" {
			details["volume"] = one.volume.Volume
		}
	}
	until := one.component.DeletableAfter
	if one.volume != nil && one.volume.DeletableAfter != nil {
		until = one.volume.DeletableAfter
	}
	if until != nil {
		details["archivedUntil"] = until.UTC().Format(time.RFC3339)
	}
	if action == actionArchiveDeleted && one.volume == nil && one.component.Kind == kindDatabase {
		// It is let go only with a last backup, or if an administrator gave it up.
		name, uid := one.domain+"/"+one.component.Name, types.UID(one.component.UID)
		lastbackup.Note(details, app, lastbackup.Database{Name: name, UID: uid, Backup: one.backup, Saved: one.backup != nil && !lastbackup.Allowed(app, name, uid)})
	}
	actor := auditActorUnknown
	if one.state == missingGone || one.state == missingGoing || one.state == missingReplaced || one.state == volumeDeleted {
		if app.Status.Missing[key] != "" {
			after = nil // It was missing already then.
		}
		actor = destroyer(app, types.UID(details["uid"]), deleted, after, details)
	}
	event := newAuditEvent(app, action, actor, auditResultSuccess, details, key, details["uid"], one.state)
	event.Domain = one.domain
	return event
}

// noteWent adds to an event how the SGCluster or volume claim with the UID in its details went, as far as chorister knows, and who had written an
// owner there that Kubernetes deleted it for. That one is what the writer calls itself, and so not the actor. If somebody is on record who
// asked to delete a claim, that is how it went. For an owner, that is the garbage collector.
func noteWent(ctx context.Context, event *audit.Event, key string, one *loss) {
	details := event.Details
	kept := one.there != nil && string(one.there.GetUID()) == details["uid"]
	if kept {
		details["keptBy"] = redact.Join(one.there.GetFinalizers(), ", ") // the evidence says by this that it wasn't gone yet
	}
	if event.Actor != auditActorUnknown && event.Actor != garbageCollector {
		return
	}
	object := strings.SplitN(key, "/", 3)
	var last, first *lastState
	if kept {
		last, first = stateOf(one.there), deleted.firstLook(one.there)
	} else {
		last, first = deleted.of(ctx, object[0], object[1], object[2], details["uid"]), deleted.atFirstLook(details["uid"])
	}
	may := ownersOfLost(object[0], one)
	how, why := last.goneText(may)
	if first != nil {
		if _, before := first.goneText(may); len(before.owners) > 0 { // Somebody can have written there since.
			why = before.and(why)
			how = why.text()
		}
	}
	if before, off := deleted.freedLate(details["uid"], goingSince(last, details), may); before != nil && len(why.owners) == 0 {
		why = off.and(why)
		how = redact.Sprintf("It had an owner that somebody wrote there. chorister took that one off at %s, but Kubernetes deletes an object when all its owners are gone, "+
			"and can have begun with that before", before.at.UTC().Format(time.RFC3339))
		if doubt := why.doubt(); doubt != "" {
			how += ". " + doubt
		}
	} else if before != nil {
		why = off.and(why)
		how = redact.Sprintf("It had an owner that somebody wrote there. chorister took that one off at %s, and then it had another one. Kubernetes deletes an object when all its owners are gone, "+
			"and it isn't known for which of them it did", before.at.UTC().Format(time.RFC3339))
	}
	if kept {
		how = redact.Sprintf("It is being deleted, and it is still there because of the finalizer %s. %s", redact.Join(one.there.GetFinalizers(), ", "), how)
	}
	if event.Actor == auditActorUnknown || len(why.owners) > 0 || len(why.later) > 0 {
		details["went"] = how
	}
	why.note(details)
	if len(why.owners) == 0 {
		return
	}
	shown, _ := json.Marshal(shownOwners(why.owners)) // plain values can't fail
	details["owners"] = string(shown)
}

// goingSince returns when somebody asked to delete what is lost, or else when it was gone. The API server's own time is best: it also notes the
// writers with that clock.
func goingSince(last *lastState, details map[string]string) time.Time {
	if last != nil && !last.meta.DeletionTimestamp.IsZero() {
		return last.meta.DeletionTimestamp.Time
	}
	if asked, err := time.Parse(time.RFC3339, details[askedDetail]); err == nil {
		return asked
	}
	if last != nil && last.gone() {
		return last.at
	}
	return time.Now()
}

// ownersOfLost says who may own what a component has lost. An SGCluster and the volume of a queue or a cache have no owner.
func ownersOfLost(kind string, one *loss) belongs {
	if kind != kindClaim {
		return nobody
	}
	return func(owner metav1.OwnerReference) bool {
		group, _, _ := strings.Cut(owner.APIVersion, "/")
		switch one.component.Kind {
		case kindStorage:
			return owner.Kind == kindStorage && group == choristerv1alpha1.GroupVersion.Group && owner.Name == one.component.Name &&
				(one.component.UID == "" || one.component.UID == string(owner.UID))
		case kindDatabase:
			return owner.Name == one.domain+"-"+one.component.Name &&
				(owner.Kind == kindStatefulSet && group == statefulSetGVK.Group || owner.Kind == sgClusterGVK.Kind && group == sgClusterGVK.Group)
		}
		return false
	}
}

const actorNotAskedReason = "chorister has no note about who did this. The webhook that makes such notes may not have been running, or not asked. " +
	"The audit log of the Kubernetes API server says who it was, if it is turned on"

// destroyer returns who deleted what had uid in production, and adds when to the details. deleted
// is when that began, if the object says so or said so while it was there, and after is when chorister last saw it.
func destroyer(app *choristerv1alpha1.ChoApplication, uid types.UID, deleted, after *metav1.Time, details map[string]string) string {
	about := func(d choristerv1alpha1.ProductionDeletion) bool {
		// An older note is about a deletion that something else refused.
		return d.UID != "" && d.UID == uid && (deleted == nil || deleted.Sub(d.At.Time).Abs() <= maxDeletionTime) &&
			(deleted != nil || after == nil || !d.At.Before(after))
	}
	var notes []choristerv1alpha1.ProductionDeletion
	for _, d := range edits.InProduction(app) {
		if about(d) {
			notes = append(notes, d)
		}
	}
	if len(notes) == 0 {
		if details["sgCluster"] == "" { // chorister is never asked about those.
			details[actorUnknownDetail] = actorNotAskedReason
		}
		var claimed []string
		refused, why := edits.RefusedInProduction(app)
		for _, d := range refused {
			if about(d) {
				claimed = append(claimed, d.User)
			}
		}
		noteClaimed(details, claimed, why)
		return auditActorUnknown
	}
	last := notes[len(notes)-1]
	for _, name := range []string{actorUnknownDetail, "goneBefore", "goneAfter"} {
		delete(details, name)
	}
	details[askedDetail] = last.At.UTC().Format(time.RFC3339)
	var others []string
	for _, d := range notes[:len(notes)-1] {
		others = append(others, d.User)
	}
	if len(others) > 0 {
		details["alsoAskedToDelete"] = redact.Join(others, ", ")
	}
	byOwnAccount(app, last.User, details) // chorister deletes only what a promotion or its end on record took away.
	return last.User
}

// forgetDeletions drops the notes about deletions that didn't happen or are on record. Those about
// what counts as missing stay: there can be another event about that, when another one has its name.
// So do those about what is going and not gone yet, which can take hours.
func (l *componentsLost) forgetDeletions(app *choristerv1alpha1.ChoApplication) {
	if len(l.changing) > 0 {
		return // What a promotion works on is looked at later.
	}
	needed := map[string]bool{}
	for _, one := range l.losses {
		if one.volume != nil {
			needed[one.volume.UID], needed[one.last] = !one.expired, !one.expired
		} else {
			needed[one.component.UID] = !one.expired
		}
	}
	going := map[string]*metav1.Time{}
	for _, last := range app.Status.Promoted {
		for _, one := range last.Resources {
			going[one.UID] = one.DeletedAt
		}
	}
	app.Status.Deletions = slices.DeleteFunc(app.Status.Deletions, func(d choristerv1alpha1.ProductionDeletion) bool {
		if at := going[string(d.UID)]; at != nil && at.Sub(d.At.Time).Abs() <= maxDeletionTime {
			return false
		}
		return !needed[string(d.UID)] && time.Since(d.At.Time) > maxDeletionTime
	})
	if len(app.Status.Deletions) == 0 {
		app.Status.Deletions = nil
	}
}

// settledEvent says why a component doesn't count as missing any more.
func settledEvent(app *choristerv1alpha1.ChoApplication, key string) audit.Event {
	return settledBy(app, key, howSettled(app, key))
}

func howSettled(app *choristerv1alpha1.ChoApplication, key string) string {
	kind, name, _ := strings.Cut(key, "/")
	namespace, name, _ := strings.Cut(name, "/")
	domain := strings.TrimPrefix(namespace, app.Name+"-")
	how := "the domain isn't part of the application any more"
	if last, ok := app.Status.Promoted[domain]; ok {
		how = "promotion " + last.Request + " left it out"
		if i := slices.IndexFunc(last.Resources, func(c choristerv1alpha1.PromotedComponent) bool { return c.Kind == kind && c.Name == name }); i >= 0 {
			how = "it is there as promotion " + last.Resources[i].Request + " put it there"
		}
	}
	return how
}

func settledBy(app *choristerv1alpha1.ChoApplication, key, how string) audit.Event {
	event := newAuditEvent(app, actionSettled, auditActorController, auditResultSuccess,
		map[string]string{"component": ruleName(key), "how": how}, key, how)
	event.Domain = strings.TrimPrefix(strings.Split(key, "/")[1], app.Name+"-")
	return event
}

// checkNamespaces puts on record that somebody else deleted the namespace of a domain, and
// notes the UIDs of the ones that are there.
func (r *ChoApplicationReconciler) checkNamespaces(ctx context.Context, app *choristerv1alpha1.ChoApplication) ([]audit.Event, error) {
	var events []audit.Event
	known, vouched := maps.Clone(app.Status.NamespaceUIDs), map[string]string{}
	for _, domain := range slices.Sorted(maps.Keys(known)) {
		name := app.Name + "-" + domain
		ns := &corev1.Namespace{}
		if err := r.Get(ctx, client.ObjectKey{Name: name}, ns); client.IgnoreNotFound(err) != nil {
			return nil, err
		}
		if string(ns.UID) == known[domain] && ns.DeletionTimestamp.IsZero() {
			continue
		}
		ns = &corev1.Namespace{}
		if err := r.live().Get(ctx, client.ObjectKey{Name: name}, ns); client.IgnoreNotFound(err) != nil {
			return nil, err
		}
		details := lostNamespace(name, known[domain], ns, r.lastComplete(app))
		if details == nil {
			continue
		}
		event := newAuditEvent(app, actionNamespaceGone, auditActorUnknown, auditResultSuccess, details, known[domain])
		event.Domain = domain
		events = append(events, event)
		delete(known, domain)
	}
	if app.DeletionTimestamp.IsZero() {
		for _, domain := range app.Spec.Domains {
			if known[domain.Name] != "" && (isVouched(app, domain.Name) || !vouch.HasKey()) {
				continue
			}
			// Not from the cache: that can still have the one that chorister is deleting, if the domain was gone in between.
			// Its end would look like the work of somebody else then.
			ns := &corev1.Namespace{}
			if err := r.live().Get(ctx, client.ObjectKey{Name: app.Name + "-" + domain.Name}, ns); apierrors.IsNotFound(err) {
				continue
			} else if err != nil {
				return nil, err
			}
			if ns.DeletionTimestamp.IsZero() && ownership.ForDomain(app, domain.Name).Check(ns) == nil {
				if known == nil {
					known = map[string]string{}
				}
				known[domain.Name] = string(ns.UID) // It is the same if there was one: see above.
				vouched[domain.Name] = known[domain.Name]
				if app.Status.DeletedNamespaces[domain.Name] == known[domain.Name] {
					delete(app.Status.DeletedNamespaces, domain.Name) // Its deletion failed in the end, and it is declared again.
				}
			}
		}
	}
	if len(known) == 0 {
		known = nil
	}
	for domain := range known {
		if isVouched(app, domain) {
			vouched[domain] = known[domain]
		}
	}
	app.Status.NamespaceUIDs, app.Status.NamespaceSeals = known, sealNamespaces(app, vouched)
	return events, nil
}

// lostNamespace describes for an event what became of the namespace that had the UID known.
// It returns nil if ns, which is empty if there is none, is that namespace.
func lostNamespace(name, known string, ns *corev1.Namespace, after *metav1.Time) map[string]string {
	one := loss{state: missingGone}
	switch {
	case ns.UID == "":
	case string(ns.UID) != known:
		created := ns.CreationTimestamp
		one.state, one.replaced = missingReplaced, &created
	case !ns.DeletionTimestamp.IsZero():
		one.state, one.deleted = missingGoing, ns.DeletionTimestamp
	default:
		return nil
	}
	details := goneDetails(after, one.deleted, one.replaced)
	details["namespace"], details["uid"], details["state"] = name, known, one.state
	return details
}

// checkSandboxNamespace puts on record that somebody else deleted the namespace of a sandbox.
// The event waits in the status for the log, so nothing else has to.
func checkSandboxNamespace(ctx context.Context, home, target client.Client, sandbox *choristerv1alpha1.ChoSandbox, name string) error {
	known := sandbox.Status.NamespaceUID
	if known == "" {
		return nil
	}
	ns := &corev1.Namespace{}
	if err := target.Get(ctx, client.ObjectKey{Name: name}, ns); client.IgnoreNotFound(err) != nil {
		return err
	}
	if lostNamespace(name, known, ns, nil) == nil {
		return nil
	}
	ns, err := liveNamespace(ctx, target, name)
	if err != nil {
		return err
	}
	details := lostNamespace(name, known, ns, nil)
	if details == nil {
		return nil
	}
	details["name"], details["owner"] = sandbox.Spec.Name, sandbox.Spec.Owner
	sandbox.Status.NamespaceUID = ""
	var next choristerv1alpha1.AuditedState
	if audited := sandbox.Status.Audited; audited != nil {
		next = *audited.DeepCopy()
	}
	return saveChange(ctx, home, sandbox, next, newAuditEvent(sandbox, actionSandboxGone, auditActorUnknown, auditResultSuccess, details, known))
}

// noteSandboxNamespace keeps the UID of the namespace, once there is one. The caller saves it.
func noteSandboxNamespace(ctx context.Context, target client.Client, sandbox *choristerv1alpha1.ChoSandbox, name string) error {
	if sandbox.Status.NamespaceUID != "" {
		return nil
	}
	ns, err := liveNamespace(ctx, target, name)
	if err == nil && ns.UID != "" && ns.DeletionTimestamp.IsZero() && ownership.ForSandbox(sandbox).Check(ns) == nil {
		sandbox.Status.NamespaceUID = string(ns.UID)
	}
	return err
}

// liveNamespace reads a namespace past the cache, see liveReader. It is empty if there is none.
func liveNamespace(ctx context.Context, c client.Client, name string) (*corev1.Namespace, error) {
	ns := &corev1.Namespace{}
	return ns, client.IgnoreNotFound(liveGet(ctx, c, client.ObjectKey{Name: name}, ns))
}

// live reads past the cache.
func (r *ChoApplicationReconciler) live() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// letGo takes a domain off the record of what has to be there. It comes after the event that
// chorister deletes its namespace, and before the deletion.
func (r *ChoApplicationReconciler) letGo(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain string) error {
	_, promoted := app.Status.Promoted[domain]
	if !promoted && app.Status.NamespaceUIDs[domain] == "" {
		return nil
	}
	if uid := app.Status.NamespaceUIDs[domain]; uid != "" {
		if app.Status.DeletedNamespaces == nil {
			app.Status.DeletedNamespaces = map[string]string{}
		}
		app.Status.DeletedNamespaces[domain] = uid
	}
	delete(app.Status.Promoted, domain)
	delete(app.Status.NamespaceUIDs, domain)
	delete(app.Status.NamespaceSeals, domain)
	return saveLast(ctx, r.Client, app)
}
