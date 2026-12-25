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
	"path"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/validation"
)

// restoreError says why a database isn't made: without its backup it would begin empty.
type restoreError string

func (e restoreError) Error() string { return string(e) }

// isEarlier tells whether something with the name of db is of a database that had this name before. Not if db had an
// SGCluster already: then it has that one's volumes, which are older if db took it over. And not a volume claim in
// production without the mark that its time is over: somebody deleted the database past the rules, so the claim stays,
// and db gets the data back.
func isEarlier(db *choristerv1alpha1.ChoDatabase, object metav1.Object, sandbox bool) bool {
	if claim, ok := object.(*corev1.PersistentVolumeClaim); ok && !sandbox && claim.Annotations[expiredAnnotation] == "" {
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
		return "spec.databaseBackups of the ChoCluster names no bucket to read " + db.Spec.RestoreFrom + " from"
	case bucket.Bucket != from:
		return fmt.Sprintf("the ChoCluster has the key of bucket %s, and not of the one in %s", bucket.Bucket, db.Spec.RestoreFrom)
	}
	return ""
}

// restoredName is the name of the SGBackup that stands for the backup that db begins with.
func restoredName(db *choristerv1alpha1.ChoDatabase) string {
	return sgClusterName(db) + "-from-" + path.Base(path.Dir(db.Spec.RestoreFrom))
}

// beginWithBackup makes own, the SGCluster of db, begin with the backup that db names, if db is in
// production and has no data yet. Only the files in the bucket have to be there: it writes the
// SGBackup that StackGres wants to see for them.
func (r *ChoDatabaseReconciler) beginWithBackup(ctx context.Context, db *choristerv1alpha1.ChoDatabase, own *unstructured.Unstructured, plan *backupPlan) error {
	if db.Spec.RestoreFrom == "" || plan.app == nil || db.Status.Restored != nil && db.Status.Restored.Path == db.Spec.RestoreFrom {
		return nil
	}
	if there, err := lastbackup.WithData(ctx, liveReader{r.Client}, db.Namespace); err != nil || slices.Contains(there, own.GetName()) {
		return err
	}
	problem := restoreProblem(db, plan.bucket)
	if problem == "" {
		problem = plan.problem
	}
	if problem != "" {
		return restoreError("It isn't made, because it would begin empty and not with its backup: " + problem)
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
	backup.Object["status"] = map[string]any{
		"internalName":      "LATEST", // to wal-g, which reads the bucket
		"backupPath":        folder,
		"process":           map[string]any{"status": "Completed"},
		"backupInformation": map[string]any{"postgresVersion": compiler.PostgresVersion + "0000"},
		"sgBackupConfig":    map[string]any{"baseBackups": map[string]any{"compression": "lz4"}, "storage": storage.Object["spec"]},
	}
	// It gets the logins of that time back, so nobody's way stays open until the script ran there.
	for i := range db.Status.Consumers {
		db.Status.Consumers[i].Admitted = false
	}
	if err := r.Status().Patch(ctx, db, client.MergeFrom(before)); err != nil {
		return err
	}
	if err := r.Create(ctx, backup); err != nil && !errors.IsAlreadyExists(err) {
		return fmt.Errorf("tell StackGres of the backup %s: %w", db.Spec.RestoreFrom, err)
	}
	return unstructured.SetNestedField(own.Object, backup.GetName(), "spec", "initialData", "restore", "fromBackup", "name")
}

// sayRestored adds to ready, the condition of db, what became of the backup that db names, and
// notes in its status once it runs with it. noNode is whether its pod has none: the backup isn't the reason then.
func (r *ChoDatabaseReconciler) sayRestored(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, noNode bool, ready *metav1.Condition) error {
	if db.Spec.RestoreFrom == "" {
		return nil
	}
	if plan.app == nil {
		ready.Message += ". It began empty: only production begins with the backup in spec.restoreFrom"
		return nil
	}
	if db.Status.Restored == nil || db.Status.Restored.Path != db.Spec.RestoreFrom {
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(sgClusterGVK)
		if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}, cluster); err != nil {
			return err
		}
		if from, _, _ := unstructured.NestedString(cluster.Object, "spec", "initialData", "restore", "fromBackup", "name"); from != restoredName(db) {
			ready.Status, ready.Reason = metav1.ConditionFalse, "NotRestored"
			ready.Message = "It had data already, so it didn't begin with the backup in spec.restoreFrom. " + ready.Message
			return nil
		}
		if noNode && ready.Status != metav1.ConditionTrue {
			return nil
		}
		if ready.Status != metav1.ConditionTrue {
			ready.Message += ". It begins with the backup " + db.Spec.RestoreFrom + ", and doesn't start if that isn't in the bucket"
			return nil
		}
		db.Status.Restored = &choristerv1alpha1.RestoredBackup{Path: db.Spec.RestoreFrom, At: metav1.Now()}
	}
	ready.Message += ". It began with the backup " + db.Status.Restored.Path
	return nil
}

// cantRestore says why production wouldn't get the backup that a database in content names, or
// nothing. production is what there is now in namespace.
func (content promotionContent) cantRestore(ctx context.Context, target client.Client, namespace string, production promotionContent) (string, error) {
	for _, r := range content {
		db, ok := r.object.(*choristerv1alpha1.ChoDatabase)
		if !ok || db.Spec.RestoreFrom == "" {
			continue
		}
		if there, ok := production.get(r.kind, db.Name).(*choristerv1alpha1.ChoDatabase); ok && there.Spec.RestoreFrom == db.Spec.RestoreFrom {
			continue // An earlier promotion brought it.
		}
		bucket, err := compiler.DatabaseBucket(ctx, target)
		if err != nil {
			return "", err
		}
		if problem := restoreProblem(db, bucket); problem != "" {
			return "ChoDatabase/" + db.Name + " can't begin with its backup: " + problem, nil
		}
		withData, err := lastbackup.WithData(ctx, liveReader{target}, namespace)
		if err != nil {
			return "", err
		}
		if slices.Contains(withData, sgClusterName(db)) {
			if production.get(r.kind, db.Name) != nil {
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
				"bring it back like that, have it archived, and deleted when its time in the archive is over. Then ask with spec.restoreFrom", db.Name, strings.Join(left, ", ")), nil
		}
	}
	return "", nil
}
