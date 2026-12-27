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
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/redact"
)

// When a database goes, what StackGres made for it goes a moment later, or stays: its last pods,
// the pods of its backups, which have ended, and its RoleBindings. Each exception here rests on
// something that chorister saw itself, by UID, and holds for a short time only or for what has ended.

// leftOverTime is how long what belonged to a database may outlive it.
const leftOverTime = 10 * time.Minute

// wentWithDatabase tells whether one is only that chorister deleted the SGCluster of a database itself,
// because somebody had deleted the database. chorister does that when there is a last
// backup or somebody gave that up, and has noted the UID of the SGCluster before.
func wentWithDatabase(key string, one *loss) bool {
	return one.volume != nil && one.volume.DeletedAt != nil && strings.HasPrefix(key, sgClusterGVK.Kind+"/")
}

// garbageCollector is the name under which Kubernetes deletes what belonged to something that is gone.
const garbageCollector = "system:serviceaccount:kube-system:generic-garbage-collector"

// collected tells whether one is only that Kubernetes deleted a volume claim of a database after
// chorister had deleted the SGCluster that it belonged to. The webhook has noted, with the UID of the
// claim, who asked for its deletion and when: anybody else, or a time before that, is news. chorister itself
// deletes those whose time in the archive is over, and has noted that before.
func collected(app *choristerv1alpha1.ChoApplication, one *loss) bool {
	if one.volume == nil || one.component.Kind != kindDatabase || one.state != volumeDeleted {
		return false
	}
	since := one.volume.DeletedAt
	noted := since != nil
	for key, volume := range app.Status.Volumes {
		if volume.Component != one.volume.Component || !strings.HasPrefix(key, sgClusterGVK.Kind+"/") {
			continue
		}
		if volume.UID == one.volume.UID {
			return false // It is the SGCluster itself, see wentWithDatabase.
		}
		if since == nil {
			since = volume.DeletedAt
		}
	}
	for _, d := range edits.InProduction(app) {
		if d.UID != types.UID(one.volume.UID) {
			continue
		}
		if noted = since != nil && (d.User == garbageCollector || d.User == edits.Controller) && !d.At.Before(since); !noted {
			return false
		}
	}
	return noted
}

// staysWithout tells whether a database that is being deleted is still there a good while after its SGCluster
// went. Then somebody else's finalizer keeps it, and nothing would say that its data is gone.
func (r *ChoApplicationReconciler) staysWithout(lost *componentsLost, one *loss) bool {
	if lost.going[one.component.UID] == nil {
		return false
	}
	since, _ := r.clusterGone.LoadOrStore(types.UID(one.component.UID), time.Now())
	return time.Since(since.(time.Time)) >= leftOverTime
}

// clusterEvent says that the SGCluster of a database went with it, before the database itself did. Whoever
// deleted the database is who did that.
func (r *ChoApplicationReconciler) clusterEvent(app *choristerv1alpha1.ChoApplication, lost *componentsLost, key string, one *loss) audit.Event {
	event := r.lossEvent(app, actionArchiveDeleted, key, one)
	event.Actor = destroyer(app, types.UID(one.component.UID), lost.going[one.component.UID], nil, event.Details)
	event.Details["state"] = fmt.Sprintf("chorister deleted it, because somebody had deleted its database. The database is being deleted and still there after %.0f minutes: its Ready says why", leftOverTime.Minutes())
	return event
}

// choristerDeletedDetail is when chorister deleted an SGCluster itself. deletionAskedAt is about the database then.
const choristerDeletedDetail = "choristerDeletedAt"

// byDatabase says in event that the SGCluster of a database went because somebody had deleted the database before its time, and who that was:
// what the event about the database says about that, this one says too.
func (r *ChoApplicationReconciler) byDatabase(app *choristerv1alpha1.ChoApplication, lost *componentsLost, event *audit.Event, one *loss) {
	for _, name := range []string{actorUnknownDetail, claimedDetail, askedDetail, "goneBefore", "goneAfter"} {
		delete(event.Details, name)
	}
	event.Details[choristerDeletedDetail] = one.volume.DeletedAt.UTC().Format(time.RFC3339)
	event.Details["went"] = "chorister deleted it, because somebody had deleted its database. " + askedDetail + " is about the database, and so is the event " + actionMissing
	database, ok := lost.losses[one.volume.Component]
	if !ok { // A promotion has put it there again since.
		event.Actor, event.Details[actorUnknownDetail] = auditActorUnknown, "the event "+actionMissing+" about the database says who deleted that, if chorister knows it"
		return
	}
	of := r.lossEvent(app, actionMissing, one.volume.Component, &database)
	event.Actor = of.Actor
	for name, value := range of.Details {
		if _, own := event.Details[name]; !own {
			event.Details[name] = value
		}
	}
}

// goesWithDatabase tells whether an SGCluster is still there only because Kubernetes takes away first what belongs to it: whoever deletes a
// database in the foreground asks for that. Its database can be gone by then. chorister knows it by its UID from the time when it had
// one, so nobody can say this of another SGCluster. If it doesn't go, it is reported like any other.
func goesWithDatabase(app *choristerv1alpha1.ChoApplication, cluster *unstructured.Unstructured) bool {
	if app == nil || cluster.GetDeletionTimestamp().IsZero() || time.Since(cluster.GetDeletionTimestamp().Time) >= leftOverTime {
		return false
	}
	return app.Status.Volumes[sgClusterGVK.Kind+"/"+cluster.GetNamespace()+"/"+cluster.GetName()].UID == string(cluster.GetUID()) ||
		slices.ContainsFunc(app.Status.GoneDatabases, func(g choristerv1alpha1.GoneDatabase) bool { return slices.Contains(g.UIDs, cluster.GetUID()) })
}

// madeBefore tells whether an object was there when somebody deleted the other one. A later one isn't from StackGres: that makes nothing
// for what is being deleted.
func madeBefore(object, deleted client.Object) bool {
	return !object.GetCreationTimestamp().After(deleted.GetDeletionTimestamp().Time)
}

// noteGone puts the database at key on record as gone, with its backups, and if its time in the archive was over also
// with its SGCluster, and says in the details of its event if that went with it. It does so once for each database.
func (r *ChoApplicationReconciler) noteGone(ctx context.Context, app *choristerv1alpha1.ChoApplication, lost *componentsLost, key string, one *loss, details map[string]string) error {
	gone := choristerv1alpha1.GoneDatabase{Database: key, At: metav1.Now(), UIDs: []types.UID{types.UID(one.component.UID)}}
	if one.expired {
		r.clusterGone.Delete(types.UID(one.component.UID))
		var claims []string
		for volume, was := range app.Status.Volumes {
			if name, isClaim := strings.CutPrefix(volume, kindClaim+"/"+app.Name+"-"+one.domain+"/"); isClaim && was.Component == key && was.DeletedAt != nil {
				claims = append(claims, name)
			}
			if was.Component != key || !strings.HasPrefix(volume, sgClusterGVK.Kind+"/") {
				continue
			}
			gone.UIDs = append(gone.UIDs, types.UID(was.UID))
			if cluster, ok := lost.losses[volume]; ok && wentWithDatabase(volume, &cluster) {
				details["clusterDeleted"] = ruleName(volume)
			}
		}
		if slices.Sort(claims); len(claims) > 0 {
			details["claimsDeleted"] = redact.Join(claims, ", ")
		}
	} else if isNoted(app.Status.GoneDatabases, one.component.UID) {
		return nil
	}
	namespace := app.Name + "-" + one.domain
	// Also those that somebody made by hand: StackGres made the pods of those too.
	backups := &unstructured.UnstructuredList{}
	backups.SetGroupVersionKind(sgBackupGVK)
	if err := r.List(ctx, backups, client.InNamespace(namespace)); err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
		return fmt.Errorf("read the backups in %s: %w", namespace, err)
	}
	there := map[types.UID]bool{}
	for _, backup := range backups.Items {
		there[backup.GetUID()] = true
		if cluster, _, _ := unstructured.NestedString(backup.Object, "spec", "sgCluster"); cluster == one.domain+"-"+one.component.Name {
			gone.UIDs = append(gone.UIDs, backup.GetUID())
		}
	}
	missing := map[types.UID]bool{}
	for _, last := range app.Status.Promoted {
		for _, component := range last.Resources {
			missing[types.UID(component.UID)] = component.UID != one.component.UID
		}
	}
	slices.Sort(gone.UIDs)
	app.Status.GoneDatabases = append(slices.DeleteFunc(app.Status.GoneDatabases, func(g choristerv1alpha1.GoneDatabase) bool {
		if slices.Contains(g.UIDs, types.UID(one.component.UID)) {
			gone.At = g.At // It has been missing since then.
			return true
		}
		// Earlier ones in this namespace are forgotten once none of their backups is there.
		return strings.HasPrefix(g.Database, kindDatabase+"/"+namespace+"/") && time.Since(g.At.Time) > leftOverTime &&
			!slices.ContainsFunc(g.UIDs, func(uid types.UID) bool { return there[uid] || missing[uid] })
	}), gone)
	return nil
}

// isNoted tells whether the database with this UID is on record as gone.
func isNoted(gone []choristerv1alpha1.GoneDatabase, uid string) bool {
	return slices.ContainsFunc(gone, func(g choristerv1alpha1.GoneDatabase) bool { return slices.Contains(g.UIDs, types.UID(uid)) })
}

// leftOver tells whether pod is what is left of a database whose deletion is on record. owner is the
// SGCluster or SGBackup that the pod comes from. note says what is known if the pod isn't explained by that.
func (o *podOrigins) leftOver(pod *corev1.Pod, owner types.UID) (explained bool, note string) {
	for _, gone := range o.gone {
		if !slices.Contains(gone.UIDs, owner) {
			continue
		}
		ended := (pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed) &&
			!slices.ContainsFunc(pod.Status.ContainerStatuses, func(s corev1.ContainerStatus) bool { return s.State.Running != nil })
		// The API server writes down when a pod was made. A later one can't be from the database.
		if !pod.CreationTimestamp.After(gone.At.Time) && (ended || time.Since(gone.At.Time) < leftOverTime) {
			return true, ""
		}
		if pod.CreationTimestamp.After(gone.At.Time) {
			return false, fmt.Sprintf(". That belonged to %s, which was gone at %s. The pod was made after that, at %s, so it isn't left over from it",
				ruleName(gone.Database), gone.At.UTC().Format(time.RFC3339), pod.CreationTimestamp.UTC().Format(time.RFC3339))
		}
		return false, fmt.Sprintf(". That is probably left over from %s, which was gone at %s, but it should have ended", ruleName(gone.Database), gone.At.UTC().Format(time.RFC3339))
	}
	return false, ""
}

// seenBindings are the RoleBindings that StackGres had made for a database when this process last looked,
// by the UID of the object that the look was for and their own.
var seenBindings sync.Map

type seenBinding struct {
	state string    // see ruleState
	gone  time.Time // when chorister first saw it without its owner
}

// wasOfDatabase tells whether chorister saw binding exactly like this while the SGCluster or SGBackup that
// owns it was there. Kubernetes removes it a moment after its owner. If it doesn't, the binding is reported.
func wasOfDatabase(before map[types.UID]seenBinding, binding *rbacv1.RoleBinding, state string) (seen seenBinding, explained bool) {
	seen = before[binding.UID]
	if seen.state == "" || seen.state != state {
		return seen, false
	}
	if seen.gone.IsZero() {
		seen.gone = time.Now()
	}
	return seen, time.Since(seen.gone) < leftOverTime
}
