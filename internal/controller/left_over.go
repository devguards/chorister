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
)

// When a database goes, what StackGres made for it goes a moment later, or stays: its last pods,
// the pods of its backups, which have ended, and its RoleBindings. Each exception here rests on
// something that chorister saw itself, by UID, and holds for a short time only or for what has ended.

// leftOverTime is how long what belonged to a database may outlive it.
const leftOverTime = 10 * time.Minute

// wentWithDatabase tells whether one is only that the SGCluster of a database goes with it: somebody
// deleted the database after its time, and there is a complete backup that began after that. So the
// SGCluster was there until all of its data was in the bucket, and whoever deleted it took nothing.
func (r *ChoApplicationReconciler) wentWithDatabase(ctx context.Context, app *choristerv1alpha1.ChoApplication, lost *componentsLost, key string, one *loss) (bool, error) {
	if one.volume == nil || one.component.Kind != kindDatabase || !strings.HasPrefix(key, sgClusterGVK.Kind+"/") {
		return false, nil
	}
	since := one.component.DeletedAt
	if since == nil {
		since = lost.going[one.component.UID]
	}
	if since == nil {
		return false, nil
	}
	last, err := lastBackupOf(ctx, r.Client, app, one.domain, one.component.Name)
	return last != nil && !last.StartedAt.Before(since), err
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
	event.Details["state"] = fmt.Sprintf("went with its database, of which there is a last backup. The database is being deleted and still there after %.0f minutes: its Ready says why", leftOverTime.Minutes())
	return event
}

// noteGone puts the database at key on record as gone, with what is left of it, and says in the
// details of its event if its SGCluster went with it.
func (r *ChoApplicationReconciler) noteGone(ctx context.Context, app *choristerv1alpha1.ChoApplication, lost *componentsLost, key string, one *loss, details map[string]string) error {
	backups := func(namespace string) (map[types.UID]string, error) {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(sgBackupGVK)
		err := r.List(ctx, list, client.InNamespace(namespace), client.MatchingLabels{labelManagedBy: databaseManager})
		if err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
			return nil, fmt.Errorf("read the backups in %s: %w", namespace, err)
		}
		of := map[types.UID]string{}
		for _, backup := range list.Items {
			of[backup.GetUID()], _, _ = unstructured.NestedString(backup.Object, "spec", "sgCluster")
		}
		return of, nil
	}
	namespace := app.Name + "-" + one.domain
	there, err := backups(namespace)
	if err != nil {
		return err
	}
	r.clusterGone.Delete(types.UID(one.component.UID))
	gone := choristerv1alpha1.GoneDatabase{Database: key, At: metav1.Now()}
	for uid, cluster := range there {
		if cluster == one.domain+"-"+one.component.Name {
			gone.UIDs = append(gone.UIDs, uid)
		}
	}
	for volume, was := range app.Status.Volumes {
		if was.Component != key || !strings.HasPrefix(volume, sgClusterGVK.Kind+"/") {
			continue
		}
		gone.UIDs = append(gone.UIDs, types.UID(was.UID))
		if cluster, ok := lost.losses[volume]; ok {
			if with, err := r.wentWithDatabase(ctx, app, lost, volume, &cluster); err != nil {
				return err
			} else if with {
				details["clusterDeleted"] = ruleName(volume)
			}
		}
	}
	slices.Sort(gone.UIDs)
	// Earlier ones in this namespace are forgotten once none of their backups is there.
	app.Status.GoneDatabases = append(slices.DeleteFunc(app.Status.GoneDatabases, func(g choristerv1alpha1.GoneDatabase) bool {
		return strings.HasPrefix(g.Database, kindDatabase+"/"+namespace+"/") && time.Since(g.At.Time) > leftOverTime &&
			!slices.ContainsFunc(g.UIDs, func(uid types.UID) bool { _, still := there[uid]; return still })
	}), gone)
	return nil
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
