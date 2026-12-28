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
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/bucket"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

// unborn is what there is of a database in production that was to begin with a backup, and that chorister never saw run.
type unborn struct {
	// with is the SGBackup that it was to begin with.
	with string
	// from is the bucket with that backup, or empty if nobody knows it.
	from string
	// folder is where its files are in the bucket.
	folder string
	// claims are its volume claims, if chorister is sure that nothing ever ran in it.
	claims []corev1.PersistentVolumeClaim
	// doubt says why chorister can't be sure, or is empty. Then it deletes nothing.
	doubt string
	// unread says that the doubt is only about the bucket, which doesn't answer now.
	unread bool
}

// begunMark begins what is in givesUpAnnotation, with its folder in the bucket, once chorister deletes a database that never began. What the cluster
// has of that goes with its SGCluster. Only the bucket can still say before the volume claims follow whether its last try succeeded after all.
const begunMark = "never-began="

// withMark begins what is there beside begunMark: the SGBackup that the database was to begin with, which says in which bucket that folder is.
const withMark = "with="

// lostMark is there in place of begunMark once chorister deletes a database whose data can't come back.
const lostMark = "data-lost"

// toldMark is there once the audit log has it that the database begins again. Nothing is deleted before.
const toldMark = "told"

// deletesMark begins what chorister found of the database when it began to delete, as "Kind/name" with commas in between. What isn't in there somebody
// else had deleted before.
const deletesMark = "deletes="

// deletesItself tells whether chorister deletes the object with this key of status.volumes, or did, because it replaces obj as approved.
func deletesItself(obj client.Object, key string) bool {
	kind, name, _ := strings.Cut(key, "/")
	return obj != nil && slices.Contains(strings.Split(markOf(obj, deletesMark), ","), kind+strings.TrimPrefix(name, obj.GetNamespace()))
}

// beginsMark begins what is in givesUpAnnotation of how the approvers read that the database begins again, as howBegins says it.
const (
	beginsMark  = "begins="
	beginsEmpty = "empty"
)

// begunForAnnotation names the promotion that gave a database its latest approval to begin again. It stays when that is done or over, so that the same
// promotion, when it has to copy once more, doesn't look for what it has replaced already.
const begunForAnnotation = "chorister.dev/begins-again-for"

// broughtByAnnotation names the promotion that brought spec.restoreFrom and spec.restoreTime of a database as they are, and on its SGBackup the one that
// brought what this SGBackup stands for. A later promotion can want the same, or something else, while a big backup is still being read.
const broughtByAnnotation = "chorister.dev/backup-brought-by"

// noteBroughtBy writes broughtByAnnotation on db as pr copies it over was. begins is whether pr has it begin again.
func noteBroughtBy(was, db *choristerv1alpha1.ChoDatabase, pr *choristerv1alpha1.ChoPromotionRequest, begins bool) {
	switch same := was.Spec.RestoreFrom == db.Spec.RestoreFrom && was.Spec.RestoreTime.Equal(db.Spec.RestoreTime); {
	case db.Spec.RestoreFrom == "":
		delete(db.Annotations, broughtByAnnotation)
	case begins || !same:
		if db.Annotations == nil {
			db.Annotations = map[string]string{}
		}
		db.Annotations[broughtByAnnotation] = pr.Name
	}
}

// notReplacedAnnotation says why a database stays that its approvers read begins again: the promotion as in begunForAnnotation, and the reason. Something
// came up between copying and deleting that chorister must not delete.
const notReplacedAnnotation = "chorister.dev/not-replaced"

// notReplaced returns the reason in notReplacedAnnotation, if it is of pr.
func notReplaced(obj client.Object, pr *choristerv1alpha1.ChoPromotionRequest) string {
	request, why, _ := strings.Cut(obj.GetAnnotations()[notReplacedAnnotation], " ")
	if request != nameFor(pr) {
		return ""
	}
	return why
}

// hasBegunAgain tells whether cluster is the SGCluster that came in place of what was given up of db, and begins as approved.
func hasBegunAgain(db *choristerv1alpha1.ChoDatabase, cluster client.Object) bool {
	return cluster != nil && cluster.GetDeletionTimestamp() == nil && !gaveUp(db, string(cluster.GetUID())) && beginningOf(cluster) == wantedBeginning(db)
}

// markOf returns what follows mark in givesUpAnnotation, or nothing.
func markOf(obj client.Object, mark string) string {
	for field := range strings.FieldsSeq(obj.GetAnnotations()[givesUpAnnotation]) {
		if says, ok := strings.CutPrefix(field, mark); ok {
			return says
		}
	}
	return ""
}

// isReplaced tells whether chorister has begun to delete what is left of obj, on the approval in givesUpAnnotation. From then on only that can go on:
// what was deleted doesn't come back for another promotion.
func isReplaced(obj client.Object) bool {
	return markOf(obj, begunMark) != "" || slices.Contains(strings.Fields(obj.GetAnnotations()[givesUpAnnotation]), lostMark)
}

// howBegins says for beginsMark how db begins, by its spec.
func howBegins(db *choristerv1alpha1.ChoDatabase) string {
	switch {
	case db.Spec.RestoreFrom == "":
		return beginsEmpty
	case db.Spec.RestoreTime == nil:
		return db.Spec.RestoreFrom
	}
	return db.Spec.RestoreFrom + "@" + db.Spec.RestoreTime.UTC().Format(time.RFC3339)
}

// approvedBeginning returns the request with the approval that obj begins again, and what howBegins said of it then.
func approvedBeginning(obj client.Object) (request, begins string) {
	fields := strings.Fields(obj.GetAnnotations()[givesUpAnnotation])
	if len(fields) == 0 {
		return "", ""
	}
	return fields[0], markOf(obj, beginsMark)
}

// inWords says for people what howBegins says.
func inWords(begins string) string {
	from, at, timed := strings.Cut(begins, "@")
	switch {
	case begins == beginsEmpty:
		return "empty, without a backup"
	case timed:
		return "with the backup " + from + " as it was at " + at
	}
	return "with the backup " + from
}

// anotherIsApproved says that chorister replaces there, a database in production, on the approval of another beginning than db wants, or nothing.
func anotherIsApproved(there, db *choristerv1alpha1.ChoDatabase) string {
	if _, begins := approvedBeginning(there); begins == howBegins(db) {
		return ""
	}
	return replacing(there)
}

// replacing says that chorister replaces obj, if it is a database in production, and on which approval, or nothing.
func replacing(obj client.Object) string {
	if !isReplaced(obj) {
		return ""
	}
	request, begins := approvedBeginning(obj)
	return fmt.Sprintf("ChoDatabase %s in production is being replaced: it was approved in request %s that it begins again %s", obj.GetName(), request, inWords(begins))
}

// beginsAgain begins what the approvers read of a database that is replaced.
func beginsAgain(name string) string { return "ChoDatabase " + name + " begins again " }

// notAsRead says why production can't get now what the approvers of a promotion read of a database.
type notAsRead struct {
	message string
	// waits says that it can soon, without another approval.
	waits bool
}

func (e *notAsRead) Error() string { return e.message }

// asRead returns a notAsRead if a promotion would now do something else with a database in production than its approvers read. gives is what
// givesUp returns now.
func (content promotionContent) asRead(ctx context.Context, target client.Client, pr *choristerv1alpha1.ChoPromotionRequest, production promotionContent, gives map[string]givenUp) error {
	for _, r := range content {
		db, ok := r.object.(*choristerv1alpha1.ChoDatabase)
		there, isThere := production.get(r.kind, r.object.GetName()).(*choristerv1alpha1.ChoDatabase)
		if !ok || !isThere || pr.Status.Content == nil {
			continue
		}
		if another := anotherIsApproved(there, db); another != "" {
			return &notAsRead{waits: true, message: another + ". This promotion wants something else, so it waits until that is done, and changes nothing before"}
		}
		if isReplaced(there) || there.Annotations[begunForAnnotation] == nameFor(pr) {
			continue
		}
		for _, saw := range pr.Status.Content.Warnings {
			now, given := gives[db.Name]
			if !strings.HasPrefix(saw, beginsAgain(db.Name)) || now.says == saw {
				continue
			}
			left, err := neverBegan(ctx, target, there)
			if err != nil {
				return err
			}
			if !given && left != nil && (left.unread || left.doubt == "" && !left.isWanted(db)) {
				return &notAsRead{waits: true, message: fmt.Sprintf("The approvers read that ChoDatabase %s begins again, and chorister has to be sure first that it never began: %s. "+
					"The promotion waits for that, and changes nothing before", db.Name, cmp.Or(left.doubt, "it looks again"))}
			}
			why := "production has something else of it now"
			if left != nil && left.doubt != "" {
				why = left.doubt
			}
			return &notAsRead{message: fmt.Sprintf("The approvers read that ChoDatabase %s begins again, and it can't any more: %s", db.Name, why)}
		}
	}
	for _, r := range content.orphans(production) { // Archived now, it would stay half deleted.
		if says := replacing(r.object); says != "" && pr.Status.Content.WillArchive(r.kind, r.object.GetName()) != nil {
			return &notAsRead{waits: true, message: says + ". This promotion archives it, so it waits until that is done, and changes nothing before"}
		}
	}
	return nil
}

// nameFor is what begunForAnnotation has for pr. A name can be used again.
func nameFor(pr *choristerv1alpha1.ChoPromotionRequest) string {
	return pr.Name + "/" + string(pr.UID)
}

// beginningOf returns the SGBackup that an SGCluster was to begin with, or nothing.
func beginningOf(cluster client.Object) string {
	if cluster == nil {
		return ""
	}
	name, _, _ := unstructured.NestedString(cluster.(*unstructured.Unstructured).Object, "spec", "initialData", "restore", "fromBackup", "name")
	return name
}

// wantedBeginning is what beginningOf has to return for db.
func wantedBeginning(db *choristerv1alpha1.ChoDatabase) string {
	if db.Spec.RestoreFrom == "" {
		return ""
	}
	return restoredName(db)
}

// isWanted tells whether db, the database as somebody wants it, begins with the same backup. The same folder in another bucket is another one: somebody
// copied it there, perhaps because the first bucket is lost.
func (left *unborn) isWanted(db *choristerv1alpha1.ChoDatabase) bool {
	in, _, err := compiler.RestoreFolder(db)
	return left.with == wantedBeginning(db) && (left.from == "" || err != nil || left.from == in)
}

// neverBegan looks whether anything ever ran in db, a database in production, or returns nil if it is no question: it didn't begin with a
// backup, or chorister saw it run with that.
//
// Patroni (4.1.5, ha.py, and the same in 4.0.6) writes the system that it runs into "initialize" on the Endpoints <cluster>-config before PostgreSQL takes
// a login from anywhere else, and never takes it away again. While it tries, "initialize" is there and empty, and after a try that failed it is gone. If
// somebody deleted those Endpoints, StackGres makes them again without it, but Patroni writes it back as soon as it starts and finds data. So only a
// try that began after they were made says something. All else that would show that it ran has to be missing too, and its volumes have to be
// as new as the database: it takes one sign to keep it, and all of them to delete it.
func neverBegan(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (*unborn, error) {
	key := client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}
	cluster, err := clusterNow(ctx, c, key)
	if err != nil || cluster == nil || cluster.GetDeletionTimestamp() != nil {
		return nil, err
	}
	left := &unborn{with: beginningOf(cluster)}
	if left.with == "" || db.Status.Restored != nil {
		return nil, nil
	}
	began, err := sgBackupNow(ctx, c, client.ObjectKey{Namespace: db.Namespace, Name: left.with})
	if err != nil {
		return nil, err
	}
	left.from, _, _ = placeOf(began)
	if left.doubt, err = ranOnce(ctx, c, db, cluster.(*unstructured.Unstructured)); err != nil || left.doubt != "" {
		return left, err
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := (liveReader{c}).List(ctx, claims, client.InNamespace(db.Namespace), client.MatchingLabels{"stackgres.io/cluster-name": key.Name}); err != nil {
		return nil, fmt.Errorf("look for volumes of %s: %w", key.Name, err)
	}
	if left.doubt, err = olderData(ctx, c, cluster, claims.Items); err != nil || left.doubt != "" {
		return left, err
	}
	if left.doubt, err = noTry(ctx, c, key, claims.Items); err != nil || left.doubt != "" {
		return left, err
	}
	// Last, because it can take long.
	if folders, _, _ := unstructured.NestedStringSlice(cluster.(*unstructured.Unstructured).Object, "status", "backupPaths"); len(folders) == 1 {
		left.folder = strings.Trim(folders[0], "/")
	}
	if left.doubt, left.unread, err = sentFiles(ctx, c, client.ObjectKey{Namespace: db.Namespace, Name: left.with}, left.folder); err != nil || left.doubt != "" {
		return left, err
	}
	left.claims = claims.Items
	return left, nil
}

// ranOnce says what chorister and StackGres noted of db that only one that ran can have, or nothing.
func ranOnce(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase, cluster *unstructured.Unstructured) (string, error) {
	if db.Status.LastBackup != nil || db.Status.LostBackup != nil || db.Status.Changes != nil ||
		db.Status.Unseen != nil && db.Status.Unseen.LastBackup != nil {
		return "it has a backup of its own", nil
	}
	if slices.ContainsFunc(db.Status.Consumers, func(one choristerv1alpha1.DatabaseConsumer) bool { return one.Admitted }) {
		return "another domain could log in", nil
	}
	namespace := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: db.Namespace}, namespace); err != nil {
		return "", err
	}
	app, _, err := promotedInto(ctx, c, namespace)
	if err != nil {
		return "", err
	}
	if app != nil {
		// That can also be from before its data was lost, and it was to begin again.
		was, known := app.Status.Databases[db.Spec.Domain+"/"+db.Name]
		if made := cluster.GetCreationTimestamp(); known && was.UID == string(db.UID) && (was.PrimarySince == nil || !was.PrimarySince.Before(&made)) {
			return "the application has on record that it ran since", nil
		}
	}
	state := &sgClusterState{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(cluster.Object, state); err != nil {
		return "", fmt.Errorf("read SGCluster %s: %w", cluster.GetName(), err)
	}
	for _, ran := range state.Status.ManagedSQL.Scripts {
		for _, one := range ran.Scripts {
			if one.Version != nil {
				return "StackGres ran a script in it", nil
			}
		}
	}
	return "", nil
}

// provisionedByAnnotation has on a PersistentVolume which program made it for a claim. One that somebody wrote by hand has none.
const provisionedByAnnotation = "pv.kubernetes.io/provisioned-by"

// olderData says which of claims can have data from before cluster was made, or nothing.
func olderData(ctx context.Context, c client.Client, cluster client.Object, claims []corev1.PersistentVolumeClaim) (string, error) {
	since := cluster.GetCreationTimestamp()
	for i := range claims {
		claim, volume := &claims[i], &corev1.PersistentVolume{}
		if claim.CreationTimestamp.Before(&since) {
			return "volume claim " + claim.Name + " is older than its SGCluster", nil
		}
		if claim.Spec.VolumeName == "" {
			return "Kubernetes hasn't found the volume of claim " + claim.Name + " yet", nil
		}
		if err := liveGet(ctx, c, client.ObjectKey{Name: claim.Spec.VolumeName}, volume); errors.IsNotFound(err) {
			return "Kubernetes doesn't know the volume of claim " + claim.Name, nil
		} else if err != nil {
			return "", err
		}
		if volume.CreationTimestamp.Before(&claim.CreationTimestamp) {
			return "volume " + volume.Name + " was there before claim " + claim.Name + ", so it can have older data", nil
		}
		if volume.Annotations[provisionedByAnnotation] == "" { // An administrator can write it after the claim, for a disk that was in use before.
			return "volume " + volume.Name + " wasn't made for claim " + claim.Name + " by a StorageClass, so it can have older data", nil
		}
	}
	return "", nil
}

// noTry says why Patroni's notes and the pods don't show that a try to start the SGCluster key with its backup failed, and that none succeeded, or nothing.
func noTry(ctx context.Context, c client.Client, key client.ObjectKey, claims []corev1.PersistentVolumeClaim) (string, error) {
	leader, err := primaryNote(ctx, c, key)
	if err != nil {
		return "", err
	}
	const ran = "Patroni has it as one that ran"
	for _, sign := range []string{"leader", "acquireTime", "renewTime", "transitions", "optime"} {
		if _, there := leader[sign]; there {
			return ran, nil
		}
	}
	notes := &corev1.Endpoints{} //nolint:staticcheck // Patroni writes it.
	if err := liveGet(ctx, c, client.ObjectKey{Namespace: key.Namespace, Name: key.Name + "-config"}, notes); errors.IsNotFound(err) {
		return "Patroni's note about it, Endpoints " + key.Name + "-config, isn't there", nil
	} else if err != nil {
		return "", err
	}
	if notes.Annotations["initialize"] != "" || notes.Annotations["history"] != "" {
		return ran, nil
	}
	pods := &corev1.PodList{}
	if err := (liveReader{c}).List(ctx, pods, client.InNamespace(key.Namespace)); err != nil {
		return "", fmt.Errorf("look for pods of %s: %w", key.Name, err)
	}
	failed := false
	for i := range pods.Items {
		if !slices.ContainsFunc(claims, func(claim corev1.PersistentVolumeClaim) bool { return hasClaim(&pods.Items[i], claim.Name) }) {
			continue
		}
		for _, container := range pods.Items[i].Status.ContainerStatuses {
			if container.Name != "patroni" {
				continue
			}
			if container.Ready {
				return "its pod " + pods.Items[i].Name + " is ready", nil
			}
			for _, state := range []corev1.ContainerState{container.State, container.LastTerminationState} {
				failed = failed || state.Terminated != nil && !state.Terminated.StartedAt.Before(&notes.CreationTimestamp)
			}
		}
	}
	if !failed {
		return fmt.Sprintf("Patroni hasn't tried to start it since %s and failed. That can take a while with a big backup", notes.CreationTimestamp.UTC().Format(time.RFC3339)), nil
	}
	return "", nil
}

// sgBackupNow returns the SGBackup key, or an empty one if it isn't there.
func sgBackupNow(ctx context.Context, c client.Client, key client.ObjectKey) (*unstructured.Unstructured, error) {
	backup := &unstructured.Unstructured{}
	backup.SetGroupVersionKind(sgBackupGVK)
	if err := c.Get(ctx, key, backup); client.IgnoreNotFound(err) != nil {
		return nil, fmt.Errorf("read SGBackup %s: %w", key.Name, err)
	}
	return backup, nil
}

// placeOf returns where the backup that an SGBackup stands for is: its bucket with its endpoint, and its folder there. What isn't known is empty.
func placeOf(backup *unstructured.Unstructured) (in, endpoint, folder string) {
	storage := []string{"status", "sgBackupConfig", "storage", "s3Compatible"}
	in, _, _ = unstructured.NestedString(backup.Object, append(storage, "bucket")...)
	endpoint, _, _ = unstructured.NestedString(backup.Object, append(storage, "endpoint")...)
	folder, _, _ = unstructured.NestedString(backup.Object, "status", "backupPath")
	return in, endpoint, folder
}

// sentFiles says that the bucket has files that the database with this folder sent there, or why nobody knows, or nothing. A database sends
// some as soon as it begins, and each has a folder of its own there. with is the SGBackup that it was to begin with, from the same bucket: once the
// ChoCluster names another one, that says nothing about it.
func sentFiles(ctx context.Context, c client.Client, with client.ObjectKey, folder string) (doubt string, unread bool, err error) {
	in, err := compiler.DatabaseBucket(ctx, c)
	if err != nil {
		return "", false, err
	}
	if in == nil || folder == "" {
		return "nobody knows which folder in the bucket is its own", false, nil
	}
	began, err := sgBackupNow(ctx, c, with)
	if err != nil {
		return "", false, err
	}
	switch name, endpoint, _ := placeOf(began); {
	case name == "":
		return "nobody knows which bucket has its files, because SGBackup " + with.Name + " doesn't say it", false, nil
	case name != in.Bucket || endpoint != in.Endpoint:
		return fmt.Sprintf("the ChoCluster names another bucket now (%s at %s) than the one that it was made with (%s at %s), which can have files of it", in.Bucket, in.Endpoint, name, endpoint), false, nil
	}
	const cant = "chorister can't look into the bucket whether it has files of it: "
	plan := &backupPlan{bucket: in}
	if err := plan.readKey(ctx, c); err != nil {
		return "", false, err
	}
	where, err := plan.where()
	if err != nil {
		return cant + plan.problem, true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, changesTimeout)
	defer cancel()
	sent := false
	if err := where.Each(ctx, folder+"/", "", func(bucket.File) bool {
		sent = true
		return false
	}); err != nil {
		return cant + redact.Item(err.Error()), true, nil
	}
	if sent {
		return "it has files in the bucket, in " + folder, false, nil
	}
	return "", false, nil
}

// says names all that is deleted of it.
func (left *unborn) says(cluster string) string {
	names := make([]string, 0, len(left.claims))
	for _, claim := range left.claims {
		names = append(names, fmt.Sprintf(", volume claim %s (volume %s)", claim.Name, claim.Spec.VolumeName))
	}
	text := "SGCluster " + cluster + redact.Join(names, "") + ". It never began"
	if left.with != "" {
		text += ": it was to begin with SGBackup " + left.with + ", and nothing ever ran in it"
	}
	return text
}
