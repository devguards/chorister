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
	"regexp"
	"slices"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	// conditionBackedUp says of a database in production whether it has a recent backup.
	conditionBackedUp = "BackedUp"

	reasonNoBackups = "NoBackups" // Nobody said where to.
	reasonNotSeen   = "NotSeen"   // The bucket didn't say whether the last one is there.
	// reasonBackupMissing is that the last one isn't in the bucket any more, or not all of it.
	reasonBackupMissing = "BackupMissing"
	noBucket            = "spec.databaseBackups of the ChoCluster doesn't say where to"

	// The events about a database in production from when BackedUp gets False until it isn't any more.
	actionNotBackedUp     = "DatabaseNotBackedUp"
	actionBackedUpAgain   = "DatabaseBackedUpAgain"
	databaseDetail        = "database"
	reasonDatabaseDeleted = "Deleted"

	// backupEvery is how old a backup gets before the next one. chorister starts each itself:
	// StackGres would do it by a CronJob, which only runs with weaker rules for the namespace.
	backupEvery = 24 * time.Hour
	// backupTooOld is when a backup counts as missing.
	backupTooOld = 2 * backupEvery
	// backupRetry is how long after a failed one the next starts, and lastBackupRetry the same while a
	// deletion waits for it or there is none at all.
	backupRetry, lastBackupRetry = time.Hour, 5 * time.Minute
	// backupPatience is how long after its time a backup counts as failed that StackGres didn't stop:
	// its pod never ran, or its node is gone.
	backupPatience = 5 * time.Minute
	// longestBackup is the most time that a backup gets.
	longestBackup = 24 * time.Hour
	// bucketRetry is how long after a backup the next one starts if StackGres hadn't given the pod its bucket yet. That
	// counts for bucketPatience after chorister wrote the bucket into the SGCluster. After that it is a failure like others.
	// The name of a backup has its minute, so this can't be less than one.
	bucketRetry, bucketPatience = time.Minute, 5 * time.Minute
	// lastBackupCheck is how often a database that a deletion waits for is looked at.
	lastBackupCheck = 10 * time.Second

	// timedOut is how the log of a backup ends that took too long.
	timedOut = "command terminated with exit code 124"

	backupAccessKey, backupSecretKey = "accessKeyId", "secretAccessKey"
)

// backupTimeout is how long the first backup may take. For the next ones see backups.timeout. wal-g gives
// up by itself only when nothing listens where the bucket was (after 16 tries, about ten minutes), and says
// nothing about how far it is. So this goes by the size of the volume: a full one has to get out with about
// 17 MB/s before it is compressed.
func backupTimeout(volume resource.Quantity) time.Duration {
	return min(15*time.Minute+time.Duration(min(volume.Value()>>30, int64(longestBackup/time.Minute)))*time.Minute, longestBackup)
}

// timeout is backupTimeout for the volume that db has, also if somebody wrote another size into db since, which nobody approved.
func (p *backupPlan) timeout(db *choristerv1alpha1.ChoDatabase) time.Duration {
	if p.volume != nil {
		return backupTimeout(*p.volume)
	}
	return backupTimeout(resource.MustParse(validation.DatabaseVolume(db.Spec.Size)))
}

// backupPlan is what chorister does about the backups of a database.
type backupPlan struct {
	// app is the application if db is in production. Nothing else is backed up.
	app *choristerv1alpha1.ChoApplication
	// bucket is nil if no ChoCluster says where to.
	bucket *choristerv1alpha1.DatabaseBackupsSpec
	// storage is the name of the SGObjectStorage for the SGCluster, or empty.
	storage string
	// key opens the bucket, unless there is a problem.
	key map[string][]byte
	// problem says why the storage can't be used.
	problem string
	// restarts says that the database is about to start again, which would end a backup.
	restarts bool
	// gap says that a file with changes is missing in the bucket for good, so that a restored database would end before it.
	gap bool
	// running says that backUp found a backup that isn't complete.
	running bool
	// never says why StackGres can't make another backup of a database of which chorister changes nothing else.
	never string
	// unsure says that there is a backup that nobody could look at. See lookForBackup.
	unsure bool
	// bucketless says that its SGCluster still names no bucket, although there is one, so that a backup would go nowhere.
	bucketless bool
	// early says that the last backup began before StackGres had given the database its bucket. See tooEarly.
	early bool
	// volume is how large the volume of a database is of which chorister changes nothing else, or nil.
	volume *resource.Quantity
}

// planOf returns a plan that says so far whether db is in production.
func (r *ChoDatabaseReconciler) planOf(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (*backupPlan, error) {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); err != nil {
		return nil, err
	}
	plan := &backupPlan{}
	if _, sandbox := ns.Labels[labelSandbox]; sandbox {
		return plan, nil
	}
	app, _, err := recordOf(ctx, r.Client, ns, db)
	if err != nil {
		return nil, err
	}
	if app == nil || app.Status.DomainNamespaces[strings.TrimPrefix(ns.Name, app.Name+"-")] != ns.Name {
		return plan, nil
	}
	plan.app = app
	return plan, nil
}

// planBackups makes what StackGres needs to know about the bucket. The key of the bucket opens the
// backups of all databases, so it gets into no namespace but that of a domain.
func (r *ChoDatabaseReconciler) planBackups(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (*backupPlan, error) {
	plan, err := r.planOf(ctx, db)
	if err != nil || plan.app == nil {
		return plan, err
	}
	if plan.bucket, err = compiler.DatabaseBucket(ctx, r.Client); err != nil {
		return plan, err
	}
	if plan.bucket == nil {
		return plan, r.forgetBucket(ctx, db)
	}
	if err := r.keepBucket(ctx, db); err != nil {
		return nil, err
	}

	name := sgClusterName(db)
	if err := plan.readKey(ctx, r.Client); err != nil {
		return nil, err
	}
	if plan.problem != "" {
		// What there is stays: without it, StackGres would stop the database.
		there := &unstructured.Unstructured{}
		there.SetGroupVersionKind(sgObjectStorageGVK)
		if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: name}, there); err == nil {
			plan.storage = name
		} else if !errors.IsNotFound(err) && !isNoMatchError(err) {
			return nil, err
		}
		return plan, nil
	}
	secret, err := r.secretOf(db, db.Namespace, compiler.BackupSecretName(db), db.Spec.Application, compiler.DomainOf(db))
	if err != nil {
		return nil, err
	}
	secret.Data = plan.key
	if there, err := r.readSecret(ctx, db.Namespace, secret.Name); err != nil {
		return nil, err
	} else if _, err := r.putSecret(ctx, db, secret, there, false); err != nil {
		return nil, fmt.Errorf("copy the key of the bucket: %w", err)
	}
	keyOf := func(field string) any { return map[string]any{"name": secret.Name, "key": field} }
	s3 := map[string]any{
		"bucket": plan.bucket.Bucket, "endpoint": plan.bucket.Endpoint, "enablePathStyleAddressing": true,
		"awsCredentials": map[string]any{"secretKeySelectors": map[string]any{
			"accessKeyId": keyOf(backupAccessKey), "secretAccessKey": keyOf(backupSecretKey)}},
	}
	if plan.bucket.Region != "" {
		s3["region"] = plan.bucket.Region
	}
	if err := r.ensureMade(ctx, db, ofStackGres(db, sgObjectStorageGVK, map[string]any{"type": "s3Compatible", "s3Compatible": s3}), nil); err != nil {
		return nil, fmt.Errorf("say where the bucket is: %w", err)
	}
	plan.storage = name
	return plan, nil
}

// backups is what an SGCluster says about its bucket: one a day, for as many days as an archived database is kept. Their time comes from startBackup.
func (p *backupPlan) backups() []any {
	keep := int64((archiveRetention(p.app) + backupEvery - 1) / backupEvery)
	return []any{map[string]any{"sgObjectStorage": p.storage, "retention": keep}}
}

// keepBucket takes back what forgetBucket noted that chorister was about to do, if it didn't come to that and there is a bucket again. Else what somebody
// does to these objects from now on would count as done by chorister. A write that got no answer can still be on its way, see dropPending.
func (r *ChoDatabaseReconciler) keepBucket(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	storage, cluster := ofStackGres(db, sgObjectStorageGVK, nil), ofStackGres(db, sgClusterGVK, nil)
	there := func(object *unstructured.Unstructured) (bool, error) {
		err := r.Get(ctx, client.ObjectKeyFromObject(object), object)
		if err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
			return false, fmt.Errorf("look for what the bucket is in: %w", err)
		}
		return err == nil, nil
	}
	goes := storage.GetKind() + "/" + storage.GetName() + goesKey
	if _, noted := db.Status.StackGres[goes]; noted {
		if is, err := there(storage); err != nil {
			return err
		} else if is && storage.GetDeletionTimestamp() == nil {
			delete(db.Status.StackGres, goes)
		}
	}
	key := cluster.GetKind() + "/" + cluster.GetName()
	last, isPending := newest(db.Status.StackGresFields[key+leftKey]["spec.configurations.backups"])
	if isPending && last == "" && partsOf(db.Status.StackGres[key+leftKey]).isRefused {
		if is, err := there(cluster); err != nil {
			return err
		} else if is {
			dropPending(db, key, cluster)
		}
	}
	return nil
}

// forgetBucket takes away what planBackups made, when the ChoCluster names no bucket any more: the key opens
// the backups of all databases. What is in the bucket stays, and so do the SGBackups that say where.
func (r *ChoDatabaseReconciler) forgetBucket(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	storage := ofStackGres(db, sgObjectStorageGVK, nil)
	hasStorage := true
	if err := r.Get(ctx, client.ObjectKeyFromObject(storage), storage); errors.IsNotFound(err) || isNoMatchError(err) {
		hasStorage = false
	} else if err != nil {
		return fmt.Errorf("look for what is left of the bucket: %w", err)
	}
	secret, err := r.readSecret(ctx, db.Namespace, compiler.BackupSecretName(db))
	if err != nil {
		return fmt.Errorf("look for what is left of the bucket: %w", err)
	}
	key := storage.GetKind() + "/" + storage.GetName()
	if _, known := db.Status.StackGres[secretKey(db, secret)]; !hasStorage && !known && secret.ResourceVersion == "" {
		_, isMine := db.Status.StackGres[key+goesKey]
		forgetMade(db, key)
		if last := alteredEntry(db, storage.GetKind(), storage.GetName()); last != nil && (last.PutBack || isMine) { // Nothing else looks at it any more.
			settleAltered(ctx, r.Client, db, storage.GetKind(), storage.GetName())
		}
		return nil
	}
	// First the database, or StackGres couldn't archive its changes and would keep them all.
	cluster := ofStackGres(db, sgClusterGVK, nil)
	if err := r.Get(ctx, client.ObjectKeyFromObject(cluster), cluster); err == nil {
		if _, ok, _ := unstructured.NestedSlice(cluster.Object, "spec", "configurations", "backups"); ok {
			before := cluster.DeepCopy()
			unstructured.RemoveNestedField(cluster.Object, "spec", "configurations", "backups")
			if err := r.noteOwnWrite(ctx, db, cluster, func(first func(before, after *unstructured.Unstructured) error) (*unstructured.Unstructured, error) {
				if err := first(before, cluster); err != nil {
					return nil, err
				}
				return cluster, r.Update(ctx, cluster)
			}); isLocked(err) {
				return nil // The next round tries again.
			} else if err != nil {
				return fmt.Errorf("take the bucket from the database: %w", err)
			}
		}
	} else if !errors.IsNotFound(err) && !isNoMatchError(err) {
		return fmt.Errorf("read the database: %w", err)
	}
	if _, known := db.Status.StackGres[key+leftKey]; hasStorage && known { // What somebody else changed there is on record before it goes.
		r.lookAtMade(ctx, db, sgObjectStorageGVK, storage)
	}
	if hasStorage && storage.GetDeletionTimestamp().IsZero() {
		// chorister keeps its record until the object is gone: if the API server refuses this, perhaps because somebody was faster, the next look still
		// has something to compare it with. The mark tells that look who deleted it, should chorister not get to save that.
		setStackGres(db, key+goesKey, string(storage.GetUID()))
		if err := r.Status().Update(ctx, db); err != nil {
			return err
		}
		if err := r.Delete(ctx, storage, client.Preconditions{UID: ptr.To(storage.GetUID()), ResourceVersion: ptr.To(storage.GetResourceVersion())}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete what is left of the bucket: %w", err)
		}
		hasStorage = len(storage.GetFinalizers()) > 0
	}
	if _, isMine := db.Status.StackGres[key+goesKey]; isMine && !hasStorage {
		forgetMade(db, key)
		settleAltered(ctx, r.Client, db, storage.GetKind(), storage.GetName())
	}
	if err := r.dropSecret(ctx, db, secret); err != nil {
		return fmt.Errorf("delete what is left of the bucket: %w", err)
	}
	return nil
}

// keepBackupSettings keeps what StackGres filled in about the backups: it refuses an SGCluster
// from which that is gone.
func keepBackupSettings(there, own *unstructured.Unstructured) {
	field := []string{"spec", "configurations", "backups"}
	mine, _, _ := unstructured.NestedSlice(own.Object, field...)
	have, _, _ := unstructured.NestedSlice(there.Object, field...)
	if len(mine) == 0 {
		unstructured.RemoveNestedField(there.Object, field...)
		return
	}
	if len(have) == 0 {
		return
	}
	merged, ok := have[0].(map[string]any)
	if !ok {
		return
	}
	setFields(merged, mine[0].(map[string]any))
	_ = unstructured.SetNestedSlice(own.Object, []any{merged}, field...) // It came from there.
}

// ranOut says of a failed backup whether StackGres stopped it because its time was over.
func (b *sgBackup) ranOut() bool {
	return strings.HasSuffix(strings.TrimSpace(b.Status.Process.Failure), timedOut)
}

// given returns how long a backup may take, or atLeast if nobody noted that.
func (b *sgBackup) given(atLeast time.Duration) time.Duration {
	if b.Spec.Timeout == 0 {
		return atLeast
	}
	return time.Duration(b.Spec.Timeout) * time.Second
}

// timeout is how long the next backup may take: as long as the last one, and twice as long if that
// wasn't enough. Nobody can tell beforehand how fast the way to a bucket is.
func (b *backups) timeout(atLeast time.Duration) time.Duration {
	timeout := max(atLeast, b.lastGiven)
	if b.failed != nil {
		given := b.failed.given(atLeast)
		if b.failed.ranOut() {
			given *= 2
		}
		timeout = max(timeout, given)
	}
	return min(timeout, longestBackup)
}

// backups is what there is of the backups of a database.
type backups struct {
	complete   []sgBackup // The newest first.
	last       *choristerv1alpha1.DatabaseBackup
	lost       *choristerv1alpha1.DatabaseBackup // a later one that isn't in the bucket any more
	unsure     *choristerv1alpha1.DatabaseBackup // the newest complete one that chorister can't go by before it has seen it in the bucket
	unread     string                            // Why it couldn't look.
	unseen     *choristerv1alpha1.UnseenBackups  // See the status.
	unlisted   bool                              // The SGBackup of that is gone, not only what is in the bucket.
	lastStart  string                            // The first file with changes that the last one needs.
	lastGiven  time.Duration                     // How long the last one could have taken.
	unfinished *sgBackup
	failed     *sgBackup // after the last complete one
	outdated   []sgBackup
}

const labelDatabaseUID = lastbackup.LabelDatabaseUID

// sgBackup is what chorister reads of an SGBackup.
type sgBackup struct {
	metav1.ObjectMeta `json:"metadata"`
	Spec              struct {
		SGCluster string `json:"sgCluster"`
		Timeout   int64  `json:"timeout"` // How many seconds it was given. See startBackup.
	} `json:"spec"`
	Status struct {
		BackupPath  string `json:"backupPath"`
		Name        string `json:"internalName"` // What wal-g calls it.
		Information struct {
			Start string `json:"startWalFile"`
			Size  struct {
				Compressed int64 `json:"compressed"`
			} `json:"size"`
		} `json:"backupInformation"`
		Config struct {
			Storage struct {
				S3 struct {
					Bucket string `json:"bucket"`
				} `json:"s3Compatible"`
			} `json:"storage"`
		} `json:"sgBackupConfig"`
		Process struct {
			Status  string `json:"status"`
			Failure string `json:"failure"`
			Timing  struct {
				Start  *metav1.Time `json:"start"`
				Stored *metav1.Time `json:"stored"`
			} `json:"timing"`
		} `json:"process"`
	} `json:"status"`
}

// noted returns what chorister notes of a complete one.
func (b *sgBackup) noted() *choristerv1alpha1.DatabaseBackup {
	return &choristerv1alpha1.DatabaseBackup{Name: b.Name, StartedAt: *b.Status.Process.Timing.Start, FinishedAt: *b.Status.Process.Timing.Stored,
		Path: "s3://" + b.Status.Config.Storage.S3.Bucket + "/" + strings.Trim(b.Status.BackupPath, "/")}
}

// use has one be the last backup.
func (b *backups) use(one *sgBackup) {
	b.last, b.lastGiven, b.lastStart = one.noted(), one.given(0), one.Status.Information.Start
}

// lookForBackup has have.last be the backup that a restored database would begin with. StackGres says of a backup that it is
// complete for ever, also when somebody deleted it in the bucket. chorister looks when there is a new one and when it looks for the changes, and goes
// by what it saw last until then, or while it can't look. A backup counts only once chorister has seen it in the bucket that the ChoCluster names,
// because a deletion in production goes by that.
func (r *ChoDatabaseReconciler) lookForBackup(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, have *backups) {
	have.unseen = unseenOf(db)
	last, lost, seen := db.Status.LastBackup, db.Status.LostBackup, false
	if have.unseen != nil {
		last = have.unseen.LastBackup
		if db.Status.Unseen == nil {
			lost = nil // An older version noted it, and it says nothing about whether that was lost. See unseenOf.
		}
	}
	// What chorister saw or missed in another bucket says nothing about this one.
	if last != nil && !isIn(last, plan.bucket.Bucket) {
		last = nil
	}
	if lost != nil && !isIn(lost, plan.bucket.Bucket) {
		lost = nil
	}
	after := func(one *sgBackup, other *choristerv1alpha1.DatabaseBackup) bool {
		return one.Status.Process.Timing.Start.Truncate(time.Second).After(other.StartedAt.Time) // As it is saved.
	}
	isNew := func(one *sgBackup) bool {
		return (last == nil || after(one, last)) && (lost == nil || after(one, lost))
	}
	looks := looksAgain(db.Status.Changes) || have.unseen != nil || len(have.complete) > 0 && isNew(&have.complete[0])
	have.last, have.lastStart = nil, ""
	defer func() {
		if seen && looks {
			have.unseen = nil
		}
	}()
	for i := range have.complete {
		one := &have.complete[i]
		listed, whole, err := false, false, error(nil)
		if looks {
			listed, whole, err = r.inBucket(ctx, plan, one)
			if looks, seen = err == nil, true; !looks {
				have.unread = redact.Item(eachTime.ReplaceAllString(err.Error(), "$1"))
			}
		}
		if !looks {
			whole = last != nil && !after(one, last)
			if whole && have.unseen != nil || isNew(one) {
				if have.unsure == nil {
					have.unsure = one.noted()
				}
				continue
			}
		}
		if whole {
			have.use(one)
			return
		}
		if have.lost == nil {
			have.lost = one.noted()
		}
		if listed {
			return // A restored database takes the last one that is listed, and fails with this.
		}
	}
}

func isIn(one *choristerv1alpha1.DatabaseBackup, bucket string) bool {
	return strings.HasPrefix(one.Path, "s3://"+bucket+"/")
}

// eachTime is what is another one each time in why chorister couldn't look: the port of its side of a connection, and the time now where a
// certificate is over. A status isn't to change with every look.
var eachTime = regexp.MustCompile(`:\d+(->)|current time \S+ is `)

// unseenOf returns what the status of db says about backups that nobody could look at. An older version noted no such thing: it had the newest one in
// lostBackup while there was no bucket, whether somebody had lost it or not. So here it counts as one that nobody has seen since.
func unseenOf(db *choristerv1alpha1.ChoDatabase) *choristerv1alpha1.UnseenBackups {
	if db.Status.Unseen != nil || !hadNoBucket(db) {
		return db.Status.Unseen.DeepCopy()
	}
	last := db.Status.LastBackup
	if lost := db.Status.LostBackup; last == nil || lost != nil && lost.StartedAt.After(last.StartedAt.Time) {
		last = lost
	}
	return &choristerv1alpha1.UnseenBackups{LastBackup: last.DeepCopy()}
}

// hadNoBucket says whether chorister knew no bucket when it last looked at the backups of db.
func hadNoBucket(db *choristerv1alpha1.ChoDatabase) bool {
	was := meta.FindStatusCondition(db.Status.Conditions, conditionBackedUp)
	return was != nil && was.Status == metav1.ConditionFalse && was.Reason == reasonNoBackups
}

// remember has b.lost be the last backup that chorister noted if its SGBackup is gone: then nothing but that note says that there was one. One in a
// bucket that the database doesn't use any more doesn't count.
func (b *backups) remember(db *choristerv1alpha1.ChoDatabase, bucket string) {
	known := []*choristerv1alpha1.DatabaseBackup{db.Status.LastBackup, db.Status.LostBackup}
	if db.Status.Unseen != nil {
		known[0] = db.Status.Unseen.LastBackup
	}
	for i, was := range known {
		if was != nil && i == 0 && b.unsure != nil && b.unsure.StartedAt.After(was.StartedAt.Time) {
			continue // There is a later one to look for.
		}
		if was == nil || !isIn(was, bucket) || slices.ContainsFunc(b.complete, func(one sgBackup) bool { return one.Name == was.Name }) ||
			b.last != nil && !was.StartedAt.After(b.last.StartedAt.Time) || b.lost != nil && !was.StartedAt.After(b.lost.StartedAt.Time) {
			continue
		}
		b.lost, b.unlisted = was, true
	}
}

// inBucket says whether the note with which wal-g lists a backup is in the bucket, and whether all of its data is too.
func (r *ChoDatabaseReconciler) inBucket(ctx context.Context, plan *backupPlan, one *sgBackup) (listed, whole bool, err error) {
	if one.Status.Name == "" {
		return true, true, nil // StackGres doesn't say what to look for.
	}
	base := strings.Trim(one.Status.BackupPath, "/") + "/basebackups_005/" + one.Status.Name
	files, err := r.listBucket(ctx, plan, base, "")
	if err != nil {
		return false, false, err
	}
	size := int64(0)
	for _, file := range files {
		if strings.HasPrefix(file.Name, base+"/tar_partitions/") {
			size += file.Size
		}
		listed = listed || file.Name == base+backupNote
	}
	return listed, listed && size >= one.Status.Information.Size.Compressed, nil
}

// readBackups returns the backups that chorister asked for of the SGCluster with this name, in the
// bucket, or in any if bucket is empty. Others don't count: anybody could have written that one is complete.
func readBackups(ctx context.Context, c client.Reader, namespace, cluster, bucket string, database types.UID) (*backups, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(sgBackupGVK)
	if err := c.List(ctx, list, client.InNamespace(namespace), client.MatchingLabels{labelManagedBy: databaseManager}); err != nil {
		if errors.IsNotFound(err) || isNoMatchError(err) {
			return &backups{}, nil
		}
		return nil, fmt.Errorf("read the backups in %s: %w", namespace, err)
	}
	found := &backups{}
	var failed []sgBackup
	for i := range list.Items {
		one := sgBackup{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &one); err != nil {
			return nil, fmt.Errorf("read backup %s: %w", list.Items[i].GetName(), err)
		}
		process, in := one.Status.Process, one.Status.Config.Storage.S3.Bucket
		switch {
		case one.Spec.SGCluster != cluster:
		case process.Status == "Failed":
			failed = append(failed, one)
		case process.Status != "Completed":
			if found.unfinished == nil || found.unfinished.CreationTimestamp.Before(&one.CreationTimestamp) {
				found.unfinished = &one
			}
		case one.Labels[labelDatabaseUID] != string(database): // Of one that had its name before, with other data.
		case process.Timing.Start != nil && process.Timing.Stored != nil && (bucket == "" || in == bucket):
			found.complete = append(found.complete, one)
		}
	}
	if len(found.complete) > 0 {
		slices.SortStableFunc(found.complete, func(a, b sgBackup) int {
			return b.Status.Process.Timing.Start.Compare(a.Status.Process.Timing.Start.Time)
		})
		found.use(&found.complete[0])
	}
	for i := range failed {
		one := &failed[i]
		switch {
		case found.last != nil && one.CreationTimestamp.Before(&found.last.StartedAt):
			found.outdated = append(found.outdated, *one)
		case found.failed == nil:
			found.failed = one
		case found.failed.CreationTimestamp.Before(&one.CreationTimestamp):
			found.outdated, found.failed = append(found.outdated, *found.failed), one
		default:
			found.outdated = append(found.outdated, *one)
		}
	}
	return found, nil
}

// lastBackupOf returns the last complete backup that there is of a database, in any bucket.
func lastBackupOf(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication, domain, name string, uid types.UID) (*choristerv1alpha1.DatabaseBackup, error) {
	have, err := readBackups(ctx, c, app.Name+"-"+domain, domain+"-"+name, "", uid)
	if err != nil {
		return nil, err
	}
	return have.last, nil
}

// due says whether the next backup may start, if one is wanted that began after since.
func (b *backups) due(since time.Time, retry time.Duration) bool {
	switch {
	case b.last != nil && !b.last.StartedAt.Time.Before(since), b.unsure != nil && !b.unsure.StartedAt.Time.Before(since):
		return false
	case b.unfinished != nil: // See giveUp.
		return false
	}
	return b.failed == nil || b.failed.CreationTimestamp.Time.Before(since) || time.Since(b.failed.CreationTimestamp.Time) >= retry
}

// ofBackup is what startBackup puts behind the name of the SGCluster for that of an SGBackup.
var ofBackup = regexp.MustCompile(`-\d{10}\b`)

// startBackup asks StackGres for a backup, and forgets the failed ones but the last.
func (r *ChoDatabaseReconciler) startBackup(ctx context.Context, db *choristerv1alpha1.ChoDatabase, have *backups, atLeast time.Duration) error {
	// StackGres 1.19.8 reads the time from the SGCluster. In the SGBackup it is a note for chorister.
	timeout := int64(have.timeout(atLeast) / time.Second)
	if err := r.writeSettings(ctx, db, ofStackGres(db, sgClusterGVK, map[string]any{"configurations": map[string]any{
		"backups": []any{map[string]any{"timeout": timeout}}}}), keepBackupSettings); isLocked(err) {
		return nil // The next round tries again.
	} else if err != nil {
		return fmt.Errorf("give the backup its time: %w", err)
	}
	for i := range have.outdated {
		old := &unstructured.Unstructured{}
		old.SetGroupVersionKind(sgBackupGVK)
		old.SetNamespace(db.Namespace)
		old.SetName(have.outdated[i].Name)
		if err := r.Delete(ctx, old); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete the failed backup %s: %w", old.GetName(), err)
		}
	}
	// With managedLifecycle StackGres deletes the oldest one when there are more than it is told to keep.
	// It doesn't try again by itself: each try takes the whole time, and chorister sees only the last.
	backup := ofStackGres(db, sgBackupGVK, map[string]any{"sgCluster": sgClusterName(db), "managedLifecycle": true, "maxRetries": int64(0), "timeout": timeout})
	labels := backup.GetLabels()
	labels[labelDatabaseUID] = string(db.UID)
	backup.SetLabels(labels)
	backup.SetName(sgClusterName(db) + "-" + time.Now().UTC().Format("0601021504"))
	if err := r.Create(ctx, backup); err != nil && !errors.IsAlreadyExists(err) {
		return fmt.Errorf("ask StackGres for a backup: %w", err)
	}
	return nil
}

// tooEarly says whether a backup failed only because StackGres hadn't told the pod of the bucket yet, which chorister had
// written into the SGCluster shortly before. StackGres takes the change at once, and doesn't say when the pod has it.
func (r *ChoDatabaseReconciler) tooEarly(ctx context.Context, db *choristerv1alpha1.ChoDatabase, failed *sgBackup) (bool, error) {
	if failed == nil || !strings.Contains(strings.ToLower(failed.Status.Process.Failure), "failed to find any configured storage") {
		return false, nil
	}
	cluster, err := r.clusterOf(ctx, db)
	if err != nil || cluster == nil {
		return false, err
	}
	return slices.ContainsFunc(cluster.GetManagedFields(), func(e metav1.ManagedFieldsEntry) bool {
		return e.Manager == ourName() && e.Time != nil && hasWritten(e, "spec/configurations", "backups") &&
			failed.CreationTimestamp.Sub(e.Time.Time) < bucketPatience
	}), nil
}

// isLocked says whether StackGres refused a change of an SGCluster because it works on it: while a
// backup runs, and for up to a minute after that.
func isLocked(err error) bool {
	return err != nil && strings.Contains(err.Error(), "locked by some SGBackup")
}

// giveUp ends a backup that StackGres doesn't: it would stay "Running" for ever, and as long as it does,
// StackGres also refuses each change of the database.
func (r *ChoDatabaseReconciler) giveUp(ctx context.Context, have *backups, after time.Duration) error {
	one := have.unfinished
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: one.Namespace, Name: one.Name + "-backup"}}
	if err := r.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("stop the backup %s: %w", one.Name, err)
	}
	one.Status.Process.Status = "Failed"
	one.Status.Process.Failure = fmt.Sprintf("it wasn't complete after %s, so chorister gave it up. Its pod didn't run, or was lost", after)
	backup := &unstructured.Unstructured{}
	backup.SetGroupVersionKind(sgBackupGVK)
	if err := r.Get(ctx, client.ObjectKey{Namespace: one.Namespace, Name: one.Name}, backup); err != nil {
		return fmt.Errorf("read the backup %s: %w", one.Name, err)
	}
	setFields(backup.Object, map[string]any{"status": map[string]any{"process": map[string]any{
		"status": one.Status.Process.Status, "failure": one.Status.Process.Failure}}})
	if err := r.Update(ctx, backup); err != nil {
		return fmt.Errorf("say that the backup %s failed: %w", one.Name, err)
	}
	if have.failed != nil {
		have.outdated = append(have.outdated, *have.failed)
	}
	have.failed, have.unfinished = one, nil
	return nil
}

// recordBucket writes to the audit log when a condition of db about its bucket is about to become False, for another
// reason too, and when it is about to stop being that. The condition is saved after that, so a try that fails is made again.
func (r *ChoDatabaseReconciler) recordBucket(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase,
	condition, action, over string, status metav1.ConditionStatus, reason, message string) error {
	was := metav1.Condition{}
	if there := meta.FindStatusCondition(db.Status.Conditions, condition); there != nil {
		was = *there
	}
	result := auditResultFailure
	switch {
	case status == metav1.ConditionFalse && (was.Status != status || was.Reason != reason):
	case status != metav1.ConditionFalse && was.Status == metav1.ConditionFalse:
		action, result = over, auditResultSuccess
	default:
		return nil
	}
	domain := strings.TrimPrefix(db.Namespace, app.Name+"-")
	details := map[string]string{databaseDetail: domain + "/" + db.Name, "reason": reason, "state": message}
	event := newAuditEvent(app, action, auditActorController, result, details, string(db.UID), reason, was.LastTransitionTime.UTC().Format(time.RFC3339))
	event.Domain = domain
	return writeAudit(ctx, r.Client, r.AuditLogger, app, event)
}

// withoutBackups says which databases of a promotion get no backups in production, or have a problem with them there now.
func (content promotionContent) withoutBackups(ctx context.Context, target client.Reader, production promotionContent) (says []string, err error) {
	bucket, err := compiler.DatabaseBucket(ctx, target)
	if err != nil {
		return nil, err
	}
	for _, one := range content {
		if one.kind != kindDatabase {
			continue
		}
		name := one.kind + " " + one.object.GetName()
		if bucket == nil {
			says = append(says, name+" gets no backups: "+noBucket)
			continue
		}
		there, ok := production.get(one.kind, one.object.GetName()).(*choristerv1alpha1.ChoDatabase)
		if !ok {
			continue
		}
		if c := meta.FindStatusCondition(there.Status.Conditions, conditionBackedUp); c != nil && c.Status == metav1.ConditionFalse {
			says = append(says, name+" has a problem with its backups. "+c.Message)
		}
	}
	return says, nil
}

// leaves returns when somebody asked for the deletion of db or of its domain, or zero.
func (p *backupPlan) leaves(db *choristerv1alpha1.ChoDatabase) time.Time {
	if p.app == nil {
		return time.Time{}
	}
	asked := lastbackup.AskedAt(p.app, strings.TrimPrefix(db.Namespace, p.app.Name+"-"))
	if own := db.DeletionTimestamp; own != nil && own.After(asked) {
		asked = own.Time
	}
	return asked
}

// clusterOf returns the SGCluster of db, or nil if there is none.
func (r *ChoDatabaseReconciler) clusterOf(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (*unstructured.Unstructured, error) {
	cluster, err := clusterNow(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)})
	there, _ := cluster.(*unstructured.Unstructured)
	return there, err
}

// backUpAsItIs sees to the backups of a database that is otherwise left alone, and says in its status how they are.
// It returns whether somebody wants it or its domain gone: then it gets a last one. If it is only archived it gets
// none, but one can still run from before, or StackGres can still read the backup that it begins with. again is when to look at that, if it isn't 0.
func (r *ChoDatabaseReconciler) backUpAsItIs(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (leaves bool, again time.Duration, err error) {
	plan, err := r.planBackups(ctx, db)
	if err != nil {
		return false, 0, err
	}
	cluster, err := r.clusterOf(ctx, db)
	if err != nil {
		return false, 0, err
	}
	if cluster != nil {
		says, _, _ := unstructured.NestedString(cluster.Object, "spec", "pods", "persistentVolume", "size")
		if volume, err := resource.ParseQuantity(says); err == nil {
			plan.volume = &volume
		}
	}
	never := lastbackup.CantBackUp(cluster)
	if never == lastbackup.NoBucket && plan.storage != "" {
		// forgetBucket took it out, and now there is one again. Without it, the database would get no backup, not even a last one. StackGres has kept in
		// status.backupPaths which folder it used, and goes on with that.
		err := r.writeSettings(ctx, db, ofStackGres(db, sgClusterGVK, map[string]any{"configurations": map[string]any{"backups": plan.backups()}}), keepBackupSettings)
		switch {
		case err == nil:
			never = ""
		case isLocked(err):
			plan.bucketless, again = true, lastBackupCheck
		case isRefused(err) && !errors.IsConflict(err): // Whoever reads BackedUp has to know, and the rest of this look has nothing to do with it.
			never += ", and StackGres doesn't let chorister write it there again: " + redact.Item(err.Error())
			plan.never, plan.bucketless, again = never, true, lastBackupRetry
		default:
			return false, 0, fmt.Errorf("name the bucket to the database again: %w", err)
		}
	}
	if lifecycleOf(db).archived() {
		plan.never = never
		sayArchived(db, cluster != nil)
	}
	leaves = !plan.leaves(db).IsZero()
	runs := false // which doesn't count if it gets no new one
	if leaves || !lifecycleOf(db).archived() {
		problem, _, _, err := databaseProblem(ctx, r.Client, db)
		if err != nil {
			return false, 0, err
		}
		runs = problem == ""
	}
	if _, err := r.backUp(ctx, db, plan, runs); err != nil {
		return leaves, 0, err
	}
	waits, err := r.restoredAsItIs(ctx, db, plan)
	switch {
	case plan.running, plan.early:
		again = lastBackupCheck
	case waits && (again == 0 || restoredCheck < again):
		again = restoredCheck
	}
	return leaves, again, err
}

// backUp starts the next backup when it is time and the database runs, and says in the status of db
// how things are. It returns a sentence for Ready.
func (r *ChoDatabaseReconciler) backUp(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, runs bool) (string, error) {
	if plan.app == nil {
		return "It has no backups, because only production has", nil
	}
	say := func(status metav1.ConditionStatus, reason, message string) (string, error) {
		if was := meta.FindStatusCondition(db.Status.Conditions, conditionBackedUp); was != nil && was.Status == metav1.ConditionFalse && status == metav1.ConditionUnknown {
			status = was.Status // It had no backups, and until the first is complete that stays so.
		}
		if err := r.recordBucket(ctx, plan.app, db, conditionBackedUp, actionNotBackedUp, actionBackedUpAgain, status, reason, message); err != nil {
			return "", err
		}
		setCondition(&db.Status.Conditions, metav1.Condition{Type: conditionBackedUp, Status: status, Reason: reason,
			Message: message, ObservedGeneration: db.Generation})
		return message, nil
	}
	if plan.bucket == nil {
		unseen := unseenOf(db)
		if unseen == nil {
			unseen = &choristerv1alpha1.UnseenBackups{}
		} else if db.Status.Unseen == nil {
			db.Status.LostBackup = nil
		}
		if db.Status.LastBackup != nil {
			unseen.LastBackup = db.Status.LastBackup // Somebody can delete it before there is a bucket again. See remember.
		}
		db.Status.LastBackup, db.Status.Unseen = nil, unseen
		if err := r.saveChanges(ctx, db, plan, ""); err != nil {
			return "", err
		}
		return say(metav1.ConditionFalse, reasonNoBackups, "It has no backups: "+noBucket)
	}
	have, err := readBackups(ctx, r.Client, db.Namespace, sgClusterName(db), plan.bucket.Bucket, db.UID)
	if err != nil {
		return "", err
	}
	r.lookForBackup(ctx, db, plan, have)
	have.remember(db, plan.bucket.Bucket)
	db.Status.LastBackup, db.Status.LostBackup, db.Status.Unseen, plan.unsure = have.last, have.lost, have.unseen, have.unsure != nil
	if err := r.saveChanges(ctx, db, plan, have.lastStart); err != nil {
		return "", err
	}
	timeout := plan.timeout(db)
	if one := have.unfinished; one != nil && time.Since(one.CreationTimestamp.Time) >= one.given(timeout)+backupPatience {
		if err := r.giveUp(ctx, have, one.given(timeout)+backupPatience); err != nil {
			return "", err
		}
	}
	plan.running = have.unfinished != nil
	if plan.early, err = r.tooEarly(ctx, db, have.failed); err != nil {
		return "", err
	}
	wait := plan.early && time.Since(have.failed.CreationTimestamp.Time) < bucketRetry
	if plan.early {
		have.outdated, have.failed = append(have.outdated, *have.failed), nil
	}
	since, retry, pause := time.Now().Add(-backupEvery), backupRetry, backupRetry
	if have.failed != nil && have.failed.ranOut() {
		retry += have.failed.given(timeout) // It counts from when the time was over.
	} else if have.last == nil {
		retry = lastBackupRetry
	}
	if plan.gap || have.lost != nil && have.unsure == nil {
		since = time.Now().Add(-backupRetry) // A backup needs no file from before.
	}
	asked := plan.leaves(db)
	if !asked.IsZero() {
		since, retry, pause = asked, lastBackupRetry, lastBackupRetry
	}
	tooSoon := have.lost != nil && time.Since(have.lost.StartedAt.Time) < pause
	refused := ""
	if runs && !tooSoon && !wait && !plan.restarts && !plan.bucketless && plan.storage != "" && have.due(since, retry) {
		if err := r.startBackup(ctx, db, have, timeout); isRefused(err) && !errors.IsConflict(err) { // BackedUp has to say so, or it goes on saying that all is well.
			logf.FromContext(ctx).Error(err, "Failed to ask for a backup", "name", db.Name)
			refused = redact.Item(ofBackup.ReplaceAllString(err.Error(), "")) // The name of the backup is another one each minute.
		} else if err != nil {
			return "", err
		}
	}
	last := "It has no backup yet"
	if have.last != nil {
		last = fmt.Sprintf("Its last backup is of %s, in %s", have.last.StartedAt.UTC().Format(time.RFC3339), have.last.Path)
	}
	if have.lost != nil {
		of := have.lost.StartedAt.UTC().Format(time.RFC3339)
		if have.last == nil {
			last = fmt.Sprintf("Nobody can restore it: its last backup, of %s, isn't in %s any more, or not all of it", of, have.lost.Path)
			if have.unlisted {
				last = fmt.Sprintf("Nobody can restore it: SGBackup %s, its last backup, of %s, was deleted, and StackGres can't restore one without that. Its files may still be in %s", have.lost.Name, of, have.lost.Path)
			}
		} else {
			last += fmt.Sprintf(". The one of %s isn't there any more", of)
		}
	}
	if one := have.unsure; one != nil {
		of := one.StartedAt.UTC().Format(time.RFC3339)
		switch {
		case have.lost == nil && have.last == nil:
			last = fmt.Sprintf("Its last backup is of %s, in %s", of, one.Path)
		case have.last == nil:
			last = fmt.Sprintf("Its backup of %s isn't there any more, or not all of it. There is one of %s, in %s", have.lost.StartedAt.UTC().Format(time.RFC3339), of, one.Path)
		default:
			last += fmt.Sprintf(". There is one of %s, in %s", of, one.Path)
		}
		last += ", and chorister couldn't look whether it is still there: " + have.unread
	}
	if !asked.IsZero() && (have.last == nil || have.last.StartedAt.Time.Before(asked)) {
		if !runs {
			return say(metav1.ConditionFalse, reasonNotRunning, last+". It can't get a last one while it doesn't run")
		}
		if have.failed == nil && have.unfinished != nil {
			last += fmt.Sprintf(". StackGres was asked for a last one at %s, and it isn't complete. If that takes long, look at the database's way to the bucket and at SGBackup %s/%s",
				have.unfinished.CreationTimestamp.UTC().Format(time.RFC3339), db.Namespace, have.unfinished.Name)
		}
	}
	rests := lifecycleOf(db).archived() && asked.IsZero()
	if plan.early && have.unfinished == nil && !rests {
		last += ". StackGres hadn't given the database its bucket yet when the next one began, so chorister asks for it again after a minute"
	}
	next := ". It is archived, so chorister makes the next one when somebody deletes it"
	if plan.never != "" {
		next = ". It is archived, and chorister can't make another one: " + plan.never
	}
	if rests && have.failed == nil {
		if have.unfinished != nil {
			last += ". StackGres has been making one since " + have.unfinished.CreationTimestamp.UTC().Format(time.RFC3339)
		}
		was := metav1.Condition{}
		if there := meta.FindStatusCondition(db.Status.Conditions, conditionBackedUp); there != nil {
			was = *there
		}
		notSeen := was.Reason == reasonNotSeen
		// What it wrote after somebody had taken its bucket away is in no backup. That the bucket doesn't answer now mustn't hide that.
		hadNone := !notSeen && db.Status.ArchivedAt != nil && was.LastTransitionTime.Before(db.Status.ArchivedAt)
		if was.Reason == reasonNoBackups || notSeen {
			was.Reason = reasonNoLastBackup // There is a bucket again, so what is wrong now is something else, and that has to be on record.
		}
		switch {
		case have.lost != nil:
			return say(metav1.ConditionFalse, reasonBackupMissing, last+next)
		case have.unsure != nil && was.Reason == reasonNoLastBackup && hadNone:
			return say(metav1.ConditionFalse, reasonNoLastBackup, last+next)
		case have.unsure != nil:
			return say(metav1.ConditionFalse, reasonNotSeen, last+next)
		case notSeen && plan.never == "" && have.last != nil && db.Status.ArchivedAt != nil && db.Status.ArchivedAt.Sub(have.last.StartedAt.Time) < backupTooOld:
			// The only thing wrong with it was that chorister couldn't look.
		case was.Reason == reasonNoLastBackup && plan.never == "" && have.last != nil && db.Status.ArchivedAt != nil && was.LastTransitionTime.After(db.Status.ArchivedAt.Time):
			// There was no bucket for a while, and what is in it now is what was there when the database was archived.
		case was.Status == metav1.ConditionFalse && (have.last == nil || have.last.StartedAt.Before(&was.LastTransitionTime)):
			return say(was.Status, was.Reason, last+next) // Being archived solves no problem.
		case have.last == nil && plan.never != "" && have.unfinished == nil:
			return say(metav1.ConditionFalse, reasonNoLastBackup, last+next)
		case have.last == nil:
			return say(metav1.ConditionUnknown, "FirstBackup", last+next)
		}
		return say(metav1.ConditionTrue, lifecycleArchived, last+next)
	}
	switch {
	case plan.problem != "":
		return say(metav1.ConditionFalse, "NoAccess", last+", and gets no new one: "+plan.problem)
	case plan.never != "" && plan.bucketless:
		return say(metav1.ConditionFalse, "NoAccess", last+", and gets no new one: "+plan.never)
	case refused != "":
		return say(metav1.ConditionFalse, "NotAsked", last+". The next one is due, and chorister couldn't ask StackGres for it: "+refused+". It tries again")
	case have.failed != nil:
		why := redact.Item(strings.TrimSpace(have.failed.Status.Process.Failure))
		if have.failed.ranOut() {
			why = "it wasn't complete in the time that chorister gives it, so StackGres stopped it. Look at the database's way to the bucket. "
			if !rests {
				why += "chorister tries again with twice the time, but at most a day. "
			}
			why += "SGBackup " + have.failed.Name + " has what was logged"
		}
		if why == "" {
			why = "StackGres doesn't say why. That happens when its pod is lost, for example with its node"
		}
		why = reasonIn(why)
		if rests {
			why += next
		}
		return say(metav1.ConditionFalse, "BackupFailed", fmt.Sprintf("%s. The one of %s failed: %s", last,
			have.failed.CreationTimestamp.UTC().Format(time.RFC3339), why))
	case have.lost != nil:
		return say(metav1.ConditionFalse, reasonBackupMissing, last+". Somebody or something deleted it. While the database runs, chorister starts another one because of that, at most one an hour")
	case have.unsure != nil && have.last == nil:
		return say(metav1.ConditionFalse, reasonNotSeen, last)
	case have.last == nil && time.Since(db.CreationTimestamp.Time) < backupTooOld:
		return say(metav1.ConditionUnknown, "FirstBackup", last)
	case have.last == nil || time.Since(have.last.StartedAt.Time) >= backupTooOld:
		return say(metav1.ConditionFalse, "BackupTooOld", last+", although chorister makes one every day while the database runs")
	}
	return say(metav1.ConditionTrue, "Recent", last)
}

// afterFailure is what wal-g (3.0.5 and later) logs as errors only because another one came before.
var afterFailure = []string{"unable to complete uploads", "unable to continue the backup process because of the loss of a part", "upload: could not upload '",
	"wal-g could not complete upload", "uploading failed during '", "read/write on closed pipe"}

var logLevel = regexp.MustCompile(`(?m)^([A-Z]+: |command terminated )`)

// reasonIn returns the last error in log, what wal-g wrote about a backup that failed, that isn't there only because of another one, with all its
// lines. Without any, it returns log. The rest stays in the SGBackup.
func reasonIn(log string) string {
	last, reason := "", ""
	starts := logLevel.FindAllStringIndex(log, -1)
	for i, start := range starts {
		end := len(log)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		entry := redact.Join(strings.Fields(log[start[0]:end]), " ")
		if !strings.HasPrefix(entry, "ERROR: ") {
			continue
		}
		last = entry
		if !slices.ContainsFunc(afterFailure, func(text string) bool { return strings.Contains(strings.ToLower(entry), text) }) {
			reason = entry
		}
	}
	return shortened(cmp.Or(reason, last, log))
}
