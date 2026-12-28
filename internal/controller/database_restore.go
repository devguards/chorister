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
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

// restoreError says why a database isn't made: without its backup it would begin empty.
type restoreError string

func (e restoreError) Error() string { return string(e) }

// isEarlier tells whether something with the name of db is of a database that had this name before. Not if db had an
// SGCluster already: then it has that one's volumes, which are older if db took it over. And not a volume claim in
// production without the mark that its time is over: somebody deleted the database past the rules, so the claim stays,
// and db gets the data back.
func isEarlier(db *choristerv1alpha1.ChoDatabase, object client.Object, sandbox bool) bool {
	if kindNameOf(object) == kindClaim && !sandbox && object.GetAnnotations()[expiredAnnotation] == "" {
		return false
	}
	made := object.GetCreationTimestamp()
	return made.Before(&db.CreationTimestamp) && meta.FindStatusCondition(db.Status.Conditions, conditionApplied) == nil
}

// earlierData returns a restoreError as long as own, the SGCluster of db, would get the data of a database
// that had its name before. That goes a while after its ChoDatabase: first its SGCluster, and then Kubernetes
// collects its volumes. An SGCluster that nobody deleted belongs to db.
func (r *ChoDatabaseReconciler) earlierData(ctx context.Context, db *choristerv1alpha1.ChoDatabase, own *unstructured.Unstructured) error {
	refuse := func(what string) error {
		return restoreError("It isn't made yet, because it would begin with the data of the database that had its name before: " + what + " is still there. " +
			"Kubernetes deletes it in about a minute. If it doesn't, look at who keeps it")
	}
	sandbox := r.isInSandbox(ctx, db.Namespace)
	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(sgClusterGVK)
	err := r.Get(ctx, client.ObjectKeyFromObject(own), cluster)
	switch {
	case client.IgnoreNotFound(err) != nil && !isNoMatchError(err):
		return err
	case err == nil && cluster.GetDeletionTimestamp() == nil:
		return nil
	case err == nil && isEarlier(db, cluster, sandbox):
		return refuse("SGCluster " + own.GetName())
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := (liveReader{r.Client}).List(ctx, claims, client.InNamespace(db.Namespace), client.MatchingLabels{"stackgres.io/cluster-name": own.GetName()}); err != nil {
		return fmt.Errorf("look for volumes of %s: %w", own.GetName(), err)
	}
	for i := range claims.Items {
		if isEarlier(db, &claims.Items[i], sandbox) {
			return refuse("volume claim " + claims.Items[i].Name)
		}
	}
	return nil
}

// restoreProblem says why the backup that db names can't be read, or nothing.
func restoreProblem(db *choristerv1alpha1.ChoDatabase, bucket *choristerv1alpha1.DatabaseBackupsSpec) string {
	from, _, err := compiler.RestoreFolder(db)
	switch {
	case err != nil:
		return err.Error()
	case bucket == nil:
		return "spec.databaseBackups of the ChoCluster names no bucket to read " + redact.Item(db.Spec.RestoreFrom) + " from"
	case bucket.Bucket != from:
		return redact.Sprintf("the ChoCluster has the key of bucket %s, and not of the one in %s", bucket.Bucket, db.Spec.RestoreFrom)
	}
	return compiler.RestoreTimeProblem(db)
}

// restoredName is the name of the SGBackup that stands for the backup that db begins with. One for a certain time is an
// object of its own, because it can stand for another backup in the same folder.
func restoredName(db *choristerv1alpha1.ChoDatabase) string {
	name := sgClusterName(db) + "-from-" + path.Base(path.Dir(db.Spec.RestoreFrom))
	if at := db.Spec.RestoreTime; at != nil {
		name += "-at-" + at.UTC().Format("2006-01-02-15-04-05")
	}
	return name
}

// hasRestored tells whether db got the data already that its spec wants back.
func hasRestored(db *choristerv1alpha1.ChoDatabase) bool {
	was := db.Status.Restored
	return was != nil && was.Path == db.Spec.RestoreFrom && was.Time.Equal(db.Spec.RestoreTime)
}

// asOf says after the path of a backup to which time db goes back, or nothing.
func asOf(at *metav1.Time) string {
	if at == nil {
		return ""
	}
	return " as it was at " + at.UTC().Format(time.RFC3339)
}

// wouldBeEmpty begins what a restoreError says while the backup can't be read.
const wouldBeEmpty = "It isn't made, because it would begin empty and not with its backup: "

// beginWithBackup makes own, the SGCluster of db, begin with the backup that db names, if db is in
// production and has no data yet. Only the files in the bucket have to be there: it writes the
// SGBackup that StackGres wants to see for them.
func (r *ChoDatabaseReconciler) beginWithBackup(ctx context.Context, db *choristerv1alpha1.ChoDatabase, own *unstructured.Unstructured, plan *backupPlan) error {
	if plan.app == nil || hasRestored(db) || db.Spec.RestoreFrom == "" && db.Annotations[givesUpAnnotation] == "" {
		return nil
	}
	if another := anotherIsApproved(db, db); another != "" {
		return restoreError(another + ". Its spec says something else by now, so chorister deletes nothing and makes nothing. It goes on once spec.restoreFrom and spec.restoreTime are as approved")
	}
	if db.Spec.RestoreFrom == "" {
		return r.makeRoom(ctx, db, plan, "")
	}
	problem := restoreProblem(db, plan.bucket)
	if problem == "" {
		problem = plan.problem
	}
	there, err := lastbackup.WithData(ctx, liveReader{r.Client}, db.Namespace)
	if err != nil {
		return err
	}
	hasData := slices.Contains(there, own.GetName())
	name := "LATEST" // to wal-g, which reads the bucket
	if db.Spec.RestoreTime != nil && problem == "" && (!hasData || db.Annotations[givesUpAnnotation] != "") {
		point, cant, unread := plan.restorePoint(ctx, db)
		if name, problem = point.Backup, cant; unread != nil {
			problem = unread.Error()
		}
	}
	if hasData {
		return r.makeRoom(ctx, db, plan, problem)
	}
	if problem != "" {
		return restoreError(wouldBeEmpty + problem)
	}
	before := db.DeepCopy()
	storage := &unstructured.Unstructured{} // with the defaults of StackGres
	storage.SetGroupVersionKind(sgObjectStorageGVK)
	if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: plan.storage}, storage); err != nil {
		return fmt.Errorf("read where the bucket is: %w", err)
	}
	_, folder, _ := compiler.RestoreFolder(db)
	backup := ofStackGres(db, sgBackupGVK, map[string]any{"sgCluster": db.Namespace + "." + own.GetName(), "managedLifecycle": false})
	backup.SetName(restoredName(db))
	if request := db.Annotations[broughtByAnnotation]; request != "" {
		backup.SetAnnotations(map[string]string{broughtByAnnotation: request})
	}
	backup.Object["status"] = map[string]any{
		"internalName":      name,
		"backupPath":        folder,
		"process":           map[string]any{"status": "Completed"},
		"backupInformation": map[string]any{"postgresVersion": compiler.PostgresVersion + "0000"},
		"sgBackupConfig":    map[string]any{"baseBackups": map[string]any{"compression": "lz4"}, "storage": storage.Object["spec"]},
	}
	db.Status.Restored = nil // That was before its data was lost.
	// It gets the logins of that time back, so nobody's way stays open until the script ran there.
	for i := range db.Status.Consumers {
		db.Status.Consumers[i].Admitted = false
	}
	if err := r.Status().Patch(ctx, db, client.MergeFrom(before)); err != nil {
		return err
	}
	if err := r.tellOf(ctx, backup); err != nil {
		return redact.Errorf("tell StackGres of the backup %s: %w", db.Spec.RestoreFrom, err)
	}
	from := map[string]any{"name": backup.GetName()}
	if at := db.Spec.RestoreTime; at != nil {
		from["pointInTimeRecovery"] = map[string]any{"restoreToTimestamp": at.UTC().Format(time.RFC3339)}
	}
	return unstructured.SetNestedField(own.Object, from, "spec", "initialData", "restore", "fromBackup")
}

// tellOf writes backup, an SGBackup, as it is here, also over one that has its name. An earlier try can have made that, and its name says neither which
// backup it took for a certain time nor in which bucket. Only while there is no SGCluster that reads it.
func (r *ChoDatabaseReconciler) tellOf(ctx context.Context, backup *unstructured.Unstructured) error {
	err := r.Create(ctx, backup.DeepCopy())
	if !errors.IsAlreadyExists(err) {
		return err
	}
	there := &unstructured.Unstructured{}
	there.SetGroupVersionKind(sgBackupGVK)
	if err := r.Get(ctx, client.ObjectKeyFromObject(backup), there); err != nil {
		return err
	}
	request := backup.GetAnnotations()[broughtByAnnotation]
	if equality.Semantic.DeepEqual(there.Object["status"], backup.Object["status"]) && there.GetAnnotations()[broughtByAnnotation] == request {
		return nil
	}
	there.Object["status"] = backup.Object["status"]
	noted := map[string]string{}
	maps.Copy(noted, there.GetAnnotations())
	noted[broughtByAnnotation] = request
	there.SetAnnotations(noted)
	return r.Update(ctx, there)
}

// beganWith returns the backup that cluster, the SGCluster of db, was made to begin with, or nil if it began empty or nobody can say it any more. It goes by the
// SGBackup, because a promotion can have changed the spec of db since. Its name in the bucket was fixed then, if db goes back to a certain time.
// request is the promotion that brought it, if that was noted.
func (r *ChoDatabaseReconciler) beganWith(ctx context.Context, db *choristerv1alpha1.ChoDatabase, cluster *unstructured.Unstructured) (began *choristerv1alpha1.RestoredBackup, request string, err error) {
	name := beginningOf(cluster)
	if name == "" {
		return nil, "", nil
	}
	began = &choristerv1alpha1.RestoredBackup{}
	if at, _, _ := unstructured.NestedString(cluster.Object, "spec", "initialData", "restore", "fromBackup", "pointInTimeRecovery", "restoreToTimestamp"); at != "" {
		to, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return nil, "", fmt.Errorf("read to which time %s goes back: %w", cluster.GetName(), err)
		}
		began.Time = &metav1.Time{Time: to}
	}
	backup, err := sgBackupNow(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: name})
	if err != nil {
		return nil, "", err
	}
	switch in, _, folder := placeOf(backup); {
	case folder != "" && in != "":
		began.Path, request = "s3://"+in+"/"+folder, backup.GetAnnotations()[broughtByAnnotation]
	case name == wantedBeginning(db):
		began.Path, began.Time, request = db.Spec.RestoreFrom, db.Spec.RestoreTime.DeepCopy(), db.Annotations[broughtByAnnotation]
	default:
		return nil, "", nil
	}
	if began.Time != nil {
		began.Backup, _, _ = unstructured.NestedString(backup.Object, "status", "internalName")
	}
	return began, request, nil
}

// sayRestored adds to ready, the condition of db, what became of the backup that db names, and notes in its status once it runs with the one that it
// began with. That can be another one than in its spec, or none is there any more: a promotion can change the spec while a big backup is still being read.
// noNode is whether its pod has none: the backup isn't the reason then.
func (r *ChoDatabaseReconciler) sayRestored(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, noNode bool, ready *metav1.Condition) error {
	if plan.app == nil {
		if db.Spec.RestoreFrom != "" {
			ready.Message += ". It began empty: only production begins with the backup in spec.restoreFrom"
		}
		return nil
	}
	if !hasRestored(db) {
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(sgClusterGVK)
		if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}, cluster); err != nil {
			return err
		}
		began, request, err := r.beganWith(ctx, db, cluster)
		if err != nil {
			return err
		}
		if began != nil && db.Status.Restored == nil && ready.Status == metav1.ConditionTrue {
			if err := r.noteRestored(ctx, plan.app, db, cluster, began, request); err != nil {
				return err
			}
		}
		if db.Spec.RestoreFrom == "" {
			if db.Annotations[givesUpAnnotation] == "" {
				return nil
			}
			left, err := neverBegan(ctx, r.Client, db)
			if err == nil && left != nil {
				ready.Message = fmt.Sprintf("It is approved that it begins again empty, as soon as chorister can delete what never began (%s). %s", cmp.Or(left.doubt, "it looks again"), ready.Message)
			}
			return err
		}
		if from := beginningOf(cluster); from != restoredName(db) || began.Path != db.Spec.RestoreFrom {
			ready.Status, ready.Reason = metav1.ConditionFalse, "NotRestored"
			if left, err := neverBegan(ctx, r.Client, db); err != nil {
				return err
			} else if left != nil {
				then := "If it still doesn't run, ask for the promotion again"
				if db.Annotations[givesUpAnnotation] != "" {
					then = "chorister looks again"
				}
				ready.Message = fmt.Sprintf("It goes on to begin with SGBackup %s, because chorister wasn't sure that it never began (%s). %s. %s", from, cmp.Or(left.doubt, "it is now"), then, ready.Message)
				return nil
			}
			ready.Message = "It had data already, so it didn't begin with the backup in spec.restoreFrom. " + ready.Message
			return nil
		}
		if ready.Status != metav1.ConditionTrue {
			if noNode {
				return nil
			}
			ready.Message += ". It begins with the backup " + redact.Item(db.Spec.RestoreFrom) + asOf(db.Spec.RestoreTime) + ", and doesn't start if that isn't in the bucket"
			if db.Spec.RestoreTime != nil {
				ready.Message += ". For that time it takes " + cmp.Or(began.Backup, "a backup") + ` and the changes after it. If the log of its container patroni says "recovery ended before configured recovery target was reached", ` +
					"PostgreSQL found no change after that time, and never starts like this. Then all changes that it can read are from before that time, and it gets those without spec.restoreTime"
			}
			ready.Message += fmt.Sprintf(". If it never starts (kubectl logs -n %s %s-0 -c patroni --previous), promote it with another spec.restoreFrom or spec.restoreTime, or without. "+
				"As long as nothing ever ran in it, that takes its place", db.Namespace, cluster.GetName())
			return nil
		}
	}
	ready.Message += ". It began with the backup " + redact.Item(db.Status.Restored.Path) + asOf(db.Status.Restored.Time)
	return nil
}

// restoredCheck is how often chorister looks whether a database that is otherwise left alone runs with its backup. It can be one that never will.
const restoredCheck = time.Minute

// restoredAsItIs notes that db, a database that is otherwise left alone, runs with the backup that it began with: StackGres goes on reading it. waits
// says that it doesn't yet.
func (r *ChoDatabaseReconciler) restoredAsItIs(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan) (waits bool, err error) {
	if plan.app == nil || db.Status.Restored != nil {
		return false, nil
	}
	cluster, err := clusterNow(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)})
	if err != nil || cluster == nil || cluster.GetDeletionTimestamp() != nil {
		return false, err
	}
	began, request, err := r.beganWith(ctx, db, cluster.(*unstructured.Unstructured))
	if err != nil || began == nil {
		return false, err
	}
	if problem, _, _, err := databaseProblem(ctx, r.Client, db); err != nil || problem != "" {
		return true, client.IgnoreNotFound(err)
	}
	return false, r.noteRestored(ctx, plan.app, db, cluster, began, request)
}

// noteRestored writes to the audit log and to the status of db that it runs with its backup, once for each SGCluster. Only this event has for certain
// which backup it was: the bucket can be away when somebody asks for the promotion.
func (r *ChoDatabaseReconciler) noteRestored(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, cluster client.Object, began *choristerv1alpha1.RestoredBackup, request string) error {
	details := map[string]string{databaseDetail: db.Spec.Domain + "/" + db.Name, "backup": began.Path}
	if at := began.Time; at != nil {
		details["asItWasAt"], details["tookBackup"] = at.UTC().Format(time.RFC3339), began.Backup
	}
	if request != "" {
		details["request"] = request
	}
	event := newAuditEvent(app, "DatabaseRestored", auditActorController, auditResultSuccess, details, string(db.UID), string(cluster.GetUID()))
	event.Domain = db.Spec.Domain
	if err := writeAudit(ctx, r.Client, r.AuditLogger, app, event); err != nil {
		return err
	}
	began.At = metav1.Now()
	db.Status.Restored = began
	return nil
}

// givesUpAnnotation is on a ChoDatabase in production that begins again with its backup, because its data can't come back. It
// has the name of the promotion request, the UIDs of the volume claims and the SGCluster that its approvers gave up, and how they read that
// it begins (beginsMark): with another spec it allows nothing. A promotion copies no annotations, so nobody can write it in a sandbox.
const givesUpAnnotation = "chorister.dev/gives-up"

// gaveUp tells whether the approvers gave up the object with this UID for the backup of obj.
func gaveUp(obj client.Object, uid string) bool {
	return obj != nil && uid != "" && slices.Contains(strings.Fields(obj.GetAnnotations()[givesUpAnnotation]), uid)
}

// lostForGood returns the volume claims of an SGCluster and what became of their volumes, if not one of them can have data any
// more: the machine with it isn't in the cluster, or Kubernetes doesn't know the volume any more. That is only the entry in Kubernetes: its
// disk can be there, and a pod that runs goes on with it. If there is any doubt it returns none, and says in what if it is because the database
// runs. A machine can be taken out of the cluster by mistake, so it also returns the volumes whose data Kubernetes would delete after their
// claim, if the machine comes back.
func lostForGood(ctx context.Context, c client.Client, namespace, cluster string) (all []corev1.PersistentVolumeClaim, what string, loose []string, err error) {
	claims := &corev1.PersistentVolumeClaimList{}
	if err := (liveReader{c}).List(ctx, claims, client.InNamespace(namespace), client.MatchingLabels{"stackgres.io/cluster-name": cluster}); err != nil {
		return nil, "", nil, fmt.Errorf("look for volumes of %s: %w", cluster, err)
	}
	name := client.ObjectKey{Namespace: namespace, Name: cluster}
	if problem, err := primaryProblem(ctx, c, name); err != nil {
		return nil, "", nil, err
	} else if problem == "" {
		noted, err := primaryNote(ctx, c, name)
		return nil, noted["leader"] + " takes writes", nil, err
	}
	var why []string
	for i := range claims.Items {
		claim, volume := &claims.Items[i], &corev1.PersistentVolume{}
		if claim.Spec.VolumeName == "" {
			return nil, "", nil, nil
		}
		err := liveGet(ctx, c, client.ObjectKey{Name: claim.Spec.VolumeName}, volume)
		if errors.IsNotFound(err) && claim.Status.Phase == corev1.ClaimLost {
			if pod, err := podWith(ctx, c, claim); err != nil || pod != "" {
				return nil, "pod " + pod + " uses claim " + claim.Name, nil, err
			}
			why = append(why, "Kubernetes doesn't know the volume of claim "+claim.Name+" any more, and its disk may still have the data")
			continue
		} else if err != nil {
			return nil, "", nil, client.IgnoreNotFound(err)
		}
		machine, err := goneMachine(ctx, c, volume)
		if err != nil || machine == "" {
			return nil, "", nil, err
		}
		if volume.Spec.PersistentVolumeReclaimPolicy != corev1.PersistentVolumeReclaimRetain {
			loose = append(loose, volume.Name)
		}
		why = append(why, "claim "+claim.Name+" is on the disk of the machine "+machine+", which isn't in the cluster any more (if it comes back, its disk still has the data)")
	}
	return claims.Items, redact.Join(why, ", and "), loose, nil
}

// podWith names a pod that is on a machine with claim and hasn't ended, or none.
func podWith(ctx context.Context, c client.Client, claim *corev1.PersistentVolumeClaim) (string, error) {
	pods := &corev1.PodList{}
	if err := (liveReader{c}).List(ctx, pods, client.InNamespace(claim.Namespace)); err != nil {
		return "", fmt.Errorf("look for pods with claim %s: %w", claim.Name, err)
	}
	for _, pod := range pods.Items {
		if pod.Spec.NodeName != "" && pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed && hasClaim(&pod, claim.Name) {
			return pod.Name, nil
		}
	}
	return "", nil
}

// hasClaim tells whether pod has the volume claim with this name.
func hasClaim(pod *corev1.Pod, name string) bool {
	return slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool {
		return v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == name
	})
}

// makeRoom deletes what is left of db, so that it can begin again with its backup. It does so only with the volume claims that
// the approvers gave up, and only as long as their data can't come back. It returns a restoreError until all of it is gone, and
// nothing if there is data that stays. Then nothing is given up any more: a later loss needs another approval. problem is why
// the backup can't be read now, or empty: it deletes nothing then.
func (r *ChoDatabaseReconciler) makeRoom(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, problem string) error {
	name := client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}
	cluster, err := clusterNow(ctx, r.Client, name)
	if err != nil || db.Annotations[givesUpAnnotation] == "" {
		return err
	}
	begins := cluster == nil || cluster.GetDeletionTimestamp() != nil
	var claims []corev1.PersistentVolumeClaim
	var what string
	var loose []string
	if db.Spec.RestoreFrom != "" { // Nobody approved that it loses data and begins empty.
		if claims, what, loose, err = lostForGood(ctx, r.Client, name.Namespace, name.Name); err != nil {
			return err
		}
	}
	begun := "" // the mark for one that never began
	if len(claims) == 0 {
		left, err := r.leftOf(ctx, db, begins)
		switch {
		case err != nil:
			return err
		case left == nil:
		case left.unread && begins:
			return restoreError("It hasn't begun again yet, and waits until chorister can be sure that it never began: " + left.doubt)
		case left.unread:
			return nil // It goes on until chorister can look.
		case left.doubt == "" && begins && len(left.claims) == 0:
			if cluster != nil {
				return restoreError("It begins again as soon as its SGCluster is gone")
			}
			return nil // The approval stays until the next SGCluster is there, so that no other promotion comes in between.
		case left.doubt == "":
			claims, what, begun = left.claims, left.says(name.Name), begunMark+left.folder+" "+withMark+left.with
		default:
			what = cmp.Or(what, left.doubt)
		}
	}
	_, approved := approvedBeginning(db)
	if len(claims) == 0 || len(loose) > 0 || approved != howBegins(db) || cluster != nil && !gaveUp(db, string(cluster.GetUID())) ||
		slices.ContainsFunc(claims, func(c corev1.PersistentVolumeClaim) bool { return !gaveUp(db, string(c.UID)) }) {
		before := db.DeepCopy()
		if request := db.Annotations[begunForAnnotation]; request != "" && !hasBegunAgain(db, cluster) {
			stays := &corev1.PersistentVolumeClaimList{}
			if err := (liveReader{r.Client}).List(ctx, stays, client.InNamespace(name.Namespace), client.MatchingLabels{"stackgres.io/cluster-name": name.Name}); err != nil {
				return fmt.Errorf("look for volumes of %s: %w", name.Name, err)
			}
			why := "what production has of it now isn't what they gave up"
			if len(claims) == 0 {
				why = cmp.Or(what, why)
			}
			if !begins || len(stays.Items) > 0 {
				db.Annotations[notReplacedAnnotation] = request + " " + why
			}
		}
		delete(db.Annotations, givesUpAnnotation)
		return r.Patch(ctx, db.DeepCopy(), client.MergeFrom(before)) // db keeps what isn't saved yet.
	}
	if problem != "" && begins {
		return restoreError(wouldBeEmpty + problem)
	} else if problem != "" {
		return nil
	}
	// Before the event and all that is deleted. And only as long as db is as it was read: another promotion can have changed its spec just now.
	onlyApproved, _, _ := strings.Cut(db.Annotations[givesUpAnnotation], " "+begunMark)
	onlyApproved, _, _ = strings.Cut(onlyApproved, " "+lostMark)
	note := func(words string) error {
		before, marked := db.DeepCopy(), db.DeepCopy()
		marked.Annotations[givesUpAnnotation] += " " + words
		if err := r.Patch(ctx, marked, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return fmt.Errorf("note that %s is replaced: %w", name.Name, err)
		}
		db.Annotations = marked.Annotations
		db.SetResourceVersion(marked.GetResourceVersion()) // The rest of db isn't saved yet.
		return nil
	}
	if !isReplaced(db) {
		var deletes []string
		if !begins {
			deletes = append(deletes, sgClusterGVK.Kind+"/"+name.Name)
		}
		for i := range claims {
			deletes = append(deletes, kindClaim+"/"+claims[i].Name)
		}
		if err := note(cmp.Or(begun, lostMark) + " " + deletesMark + strings.Join(deletes, ",")); err != nil {
			return err
		}
	}
	if !slices.Contains(strings.Fields(db.Annotations[givesUpAnnotation]), toldMark) {
		details := map[string]string{databaseDetail: db.Spec.Domain + "/" + db.Name, "givenUp": what,
			"request": strings.Fields(db.Annotations[givesUpAnnotation])[0]}
		if db.Spec.RestoreFrom == "" {
			details["begins"] = "empty"
		} else {
			details["backup"] = db.Spec.RestoreFrom
		}
		if at := db.Spec.RestoreTime; at != nil {
			details["asItWasAt"] = at.UTC().Format(time.RFC3339)
		} else if last := db.Status.LastBackup; last != nil && last.Path == db.Spec.RestoreFrom {
			details["backupOf"] = last.StartedAt.UTC().Format(time.RFC3339)
		}
		event := newAuditEvent(plan.app, "DatabaseBeginsAgain", auditActorController, auditResultStarted, details, string(db.UID), onlyApproved)
		event.Domain = db.Spec.Domain
		if err := writeAudit(ctx, r.Client, r.AuditLogger, plan.app, event); err != nil {
			return err
		}
		if err := note(toldMark); err != nil {
			return err
		}
	}
	if !begins {
		uid := cluster.GetUID()
		if err := r.Delete(ctx, cluster, client.Preconditions{UID: &uid}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete SGCluster %s: %w", name.Name, err)
		}
	}
	// While its StatefulSet is there, that would make new claims in place of the old ones.
	err = liveGet(ctx, r.Client, name, &appsv1.StatefulSet{})
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	gone := cluster == nil && err != nil
	if gone {
		// The next SGCluster gets one of its own right away: nothing that changes from then on is in the folder of this one.
		backups := &unstructured.UnstructuredList{}
		backups.SetGroupVersionKind(sgBackupGVK)
		if err := r.List(ctx, backups, client.InNamespace(db.Namespace), client.MatchingLabels{labelDatabaseUID: string(db.UID)}); err != nil {
			return fmt.Errorf("list the backups of %s: %w", name.Name, err)
		}
		for i := range backups.Items {
			labels := backups.Items[i].GetLabels()
			delete(labels, labelDatabaseUID)
			backups.Items[i].SetLabels(labels)
			if err := r.Update(ctx, &backups.Items[i]); err != nil {
				return fmt.Errorf("note that backup %s is of the database before: %w", backups.Items[i].GetName(), err)
			}
		}
	}
	for i := 0; gone && i < len(claims); i++ {
		if err := r.Delete(ctx, &claims[i], client.Preconditions{UID: &claims[i].UID}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete volume claim %s: %w", claims[i].Name, err)
		}
	}
	if db.Spec.RestoreFrom == "" {
		return restoreError("It begins again, and empty, as soon as what is left of it is deleted: " + what)
	}
	return restoreError("It begins again with its backup as soon as what is left of it is deleted: " + what)
}

// leftOf returns what makeRoom may delete of db because it never began, or nil. begins says that its SGCluster is on its way out already:
// then it goes by what was there when chorister began with that, and by the bucket.
func (r *ChoDatabaseReconciler) leftOf(ctx context.Context, db *choristerv1alpha1.ChoDatabase, begins bool) (*unborn, error) {
	if !begins {
		left, err := neverBegan(ctx, r.Client, db)
		if left != nil && left.isWanted(db) {
			return nil, err
		}
		return left, err
	}
	left := &unborn{folder: markOf(db, begunMark)} // The rest was looked at before the mark.
	if left.folder == "" {
		return nil, nil
	}
	var err error
	if left.doubt, left.unread, err = sentFiles(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: markOf(db, withMark)}, left.folder); err != nil || left.doubt != "" {
		return left, err
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := (liveReader{r.Client}).List(ctx, claims, client.InNamespace(db.Namespace), client.MatchingLabels{"stackgres.io/cluster-name": sgClusterName(db)}); err != nil {
		return nil, fmt.Errorf("look for volumes of %s: %w", sgClusterName(db), err)
	}
	left.claims = claims.Items
	return left, nil
}

// givenUp is what a promotion gives up of a database whose data can't come back.
type givenUp struct {
	uids []string // of its volume claims and its SGCluster
	says string
	// until says how much of it is in the bucket. The approval isn't about that, because it can still get more.
	until string
}

// givesUp returns by name the databases in content that begin again with their backup, because what they have in production can't come back.
func (content promotionContent) givesUp(ctx context.Context, target client.Client, namespace string, production promotionContent) (map[string]givenUp, error) {
	all := map[string]givenUp{}
	for _, r := range content {
		db, ok := r.object.(*choristerv1alpha1.ChoDatabase)
		there, isThere := production.get(r.kind, r.object.GetName()).(*choristerv1alpha1.ChoDatabase)
		if !ok || !isThere || isReplaced(there) { // Then it is given up already.
			continue
		}
		if left, err := neverBegan(ctx, target, there); err != nil {
			return nil, err
		} else if left != nil && left.doubt == "" {
			if !left.isWanted(db) {
				one := givenUp{says: fmt.Sprintf("%s%s. What production has of it is deleted: %s", beginsAgain(db.Name), inWords(howBegins(db)), left.says(sgClusterName(db)))}
				for i := range left.claims {
					one.uids = append(one.uids, string(left.claims[i].UID))
				}
				cluster, err := clusterNow(ctx, target, client.ObjectKey{Namespace: namespace, Name: sgClusterName(db)})
				if err != nil {
					return nil, err
				}
				if cluster != nil {
					one.uids = append(one.uids, string(cluster.GetUID()))
				}
				all[db.Name] = one
			}
			continue
		}
		// One that ran, or can have: then it can still have lost its data since.
		if there.Status.LastBackup == nil || there.Status.LastBackup.Path != db.Spec.RestoreFrom {
			continue
		}
		claims, what, loose, err := lostForGood(ctx, target, namespace, sgClusterName(db))
		if err != nil {
			return nil, err
		}
		if len(claims) == 0 || len(loose) > 0 {
			continue
		}
		cluster, err := clusterNow(ctx, target, client.ObjectKey{Namespace: namespace, Name: sgClusterName(db)})
		if err != nil {
			return nil, err
		}
		with := fmt.Sprintf("with its backup of %s, and with the changes after that which reached the bucket", there.Status.LastBackup.StartedAt.UTC().Format(time.RFC3339))
		if db.Spec.RestoreTime != nil {
			with = "from its backups" + asOf(db.Spec.RestoreTime)
		}
		one := givenUp{says: fmt.Sprintf("%s%s. "+
			"All others are given up: the database doesn't get them back, also if a disk still has them. %s", beginsAgain(db.Name), with, what)}
		if changes := there.Status.Changes; changes != nil {
			one.until = fmt.Sprintf("Of ChoDatabase %s, chorister knows that all changes up to %s are in the bucket", db.Name, changes.Until.UTC().Format(time.RFC3339))
		}
		for i := range claims {
			one.uids = append(one.uids, string(claims[i].UID))
		}
		if cluster != nil {
			one.uids = append(one.uids, string(cluster.GetUID()))
		}
		all[db.Name] = one
	}
	return all, nil
}

// isBrought tells whether an earlier promotion brought what db in a sandbox wants back. If the data is lost since then, it needs
// another approval.
func isBrought(ctx context.Context, target client.Client, namespace string, db *choristerv1alpha1.ChoDatabase, production promotionContent) (bool, error) {
	there, ok := production.get(kindDatabase, db.Name).(*choristerv1alpha1.ChoDatabase)
	if !ok {
		return false, nil
	}
	if isReplaced(there) {
		return anotherIsApproved(there, db) == "", nil
	}
	left, err := neverBegan(ctx, target, there)
	if err != nil {
		return false, err
	}
	same := there.Spec.RestoreFrom == db.Spec.RestoreFrom && there.Spec.RestoreTime.Equal(db.Spec.RestoreTime)
	if left != nil {
		same = left.isWanted(db) // The spec can name another one, if chorister wasn't sure any more after the approval.
	}
	if !same {
		return false, nil
	}
	claims, _, _, err := lostForGood(ctx, target, namespace, sgClusterName(db))
	return len(claims) == 0, err
}

// cantRestore says why production wouldn't get the backup that a database in content names, or
// nothing. production is what there is now in namespace.
func (content promotionContent) cantRestore(ctx context.Context, target client.Client, namespace string, production promotionContent) (string, error) {
	gives, err := content.givesUp(ctx, target, namespace, production)
	if err != nil {
		return "", err
	}
	for _, r := range content {
		db, ok := r.object.(*choristerv1alpha1.ChoDatabase)
		if !ok || db.Spec.RestoreFrom == "" {
			continue
		}
		if brought, err := isBrought(ctx, target, namespace, db, production); err != nil {
			return "", err
		} else if brought {
			continue
		}
		bucket, err := compiler.DatabaseBucket(ctx, target)
		if err != nil {
			return "", err
		}
		problem := restoreProblem(db, bucket)
		if problem == "" && db.Spec.RestoreTime != nil {
			if _, problem, _, err = pointFor(ctx, target, bucket, db); err != nil {
				return "", err
			}
		}
		if problem != "" {
			return "ChoDatabase/" + db.Name + " can't begin with its backup: " + problem, nil
		}
		withData, err := lastbackup.WithData(ctx, liveReader{target}, namespace)
		if err != nil {
			return "", err
		}
		if slices.Contains(withData, sgClusterName(db)) {
			if _, ok := gives[db.Name]; ok {
				continue
			}
			if there, ok := production.get(r.kind, db.Name).(*choristerv1alpha1.ChoDatabase); ok {
				claims, what, loose, err := lostForGood(ctx, target, namespace, sgClusterName(db))
				if err != nil {
					return "", err
				}
				if left, err := neverBegan(ctx, target, there); err != nil {
					return "", err
				} else if left != nil && left.doubt != "" && (len(claims) == 0 || there.Status.LastBackup == nil) {
					return fmt.Sprintf("ChoDatabase/%s in production was to begin with SGBackup %s. A promotion can take its place only as long as chorister is sure that it never began, and it isn't: %s. "+
						"Ask again if that changes. Else take out spec.restoreFrom, or have the one in production archived and deleted first", db.Name, left.with, left.doubt), nil
				}
				if len(loose) > 0 && there.Status.LastBackup != nil && there.Status.LastBackup.Path == db.Spec.RestoreFrom {
					return fmt.Sprintf("ChoDatabase/%s can begin again with its backup (%s), but Kubernetes would delete the data on that disk if the machine comes back. "+
						`First keep it: kubectl patch pv %s -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'. Then make a new request`, db.Name, what, redact.Join(loose, " ")), nil
				} else if unseen := there.Status.Unseen; len(claims) > 0 && unseen != nil && unseen.LastBackup != nil {
					return fmt.Sprintf("chorister can't bring back the data of ChoDatabase/%s (%s): there was no bucket for its backups for a while, and chorister hasn't seen since whether that of %s is still there. "+
						"Ask again when BackedUp of the one in production says that", db.Name, what, unseen.LastBackup.StartedAt.UTC().Format(time.RFC3339)), nil
				} else if len(claims) > 0 && there.Status.LastBackup == nil {
					return fmt.Sprintf("chorister can't bring back the data of ChoDatabase/%s (%s), and it knows no backup of it", db.Name, what), nil
				} else if len(claims) > 0 {
					return fmt.Sprintf("chorister can't bring back the data of ChoDatabase/%s (%s), but its last backup is another one than in spec.restoreFrom: %s of %s. Name that one",
						db.Name, what, there.Status.LastBackup.Path, there.Status.LastBackup.StartedAt.UTC().Format(time.RFC3339)), nil
				}
				if what != "" {
					return fmt.Sprintf("ChoDatabase/%s still has its data in production: %s. A backup is never put over that. Take spec.restoreFrom out", db.Name, what), nil
				}
				return fmt.Sprintf("ChoDatabase/%s has data in production, and a backup is never put over that. Take spec.restoreFrom out, "+
					"or have the one in production archived and deleted first", db.Name), nil
			}
			claims := &corev1.PersistentVolumeClaimList{}
			if err := (liveReader{target}).List(ctx, claims, client.InNamespace(namespace)); err != nil {
				return "", fmt.Errorf("list volume claims: %w", err)
			}
			var left []string
			for i, isIts := 0, validation.ClaimOfDatabase(db); i < len(claims.Items); i++ {
				if isIts(&claims.Items[i]) {
					left = append(left, claims.Items[i].Name)
				}
			}
			if len(left) == 0 {
				return fmt.Sprintf("ChoDatabase/%s isn't in production any more, but its SGCluster still is. Ask again when that is gone", db.Name), nil
			}
			return fmt.Sprintf("ChoDatabase/%s isn't in production any more, but its data is: on PersistentVolumeClaim %s. A backup is never put over that. "+
				"Take spec.restoreFrom out and ask again: the database then starts with the data on that claim. If you want the backup instead, "+
				"bring it back like that, have it archived, and deleted when its time in the archive is over. Then ask with spec.restoreFrom", db.Name, redact.Join(left, ", ")), nil
		}
	}
	return "", nil
}
