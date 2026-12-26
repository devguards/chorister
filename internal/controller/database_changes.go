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
	"regexp"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/bucket"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

// Between two backups, PostgreSQL writes every change into a file (a segment of 16 MB) before it confirms
// it, and StackGres sends each file to the bucket when it is finished. A restored database has the changes
// of all files that are there, up to the first that isn't. By itself PostgreSQL finishes a file only when it
// is full, which takes a quiet database days, so chorister sets archive_timeout.

const (
	// conditionChangesSaved says of a database in production whether its changes since the last backup get
	// into the bucket. For the time up to which they are there see status.changes.
	conditionChangesSaved = "ChangesSaved"

	// The events from when ChangesSaved gets False until it isn't any more.
	actionChangesNotSaved   = "DatabaseChangesNotSaved"
	actionChangesSavedAgain = "DatabaseChangesSavedAgain"

	// reasonFileMissing is that a file isn't in the bucket although later ones are. Usually it never comes: an
	// instance that takes over counts those that it got from the one before as sent (tried).
	reasonFileMissing = "FileMissing"

	// archiveTimeout is how long PostgreSQL waits with a file that isn't full.
	archiveTimeout = time.Minute
	// archiveTimeoutText is the same as StackGres writes it, and archiveTimeoutAway what it is while the bucket
	// is away for long. StackGres changes every other spelling.
	archiveTimeoutText, archiveTimeoutAway = "1min", "1h"
	// changesPatience is how long a change may take to the bucket. It takes about a minute, and
	// chorister looks once a minute.
	changesPatience = 5 * time.Minute
	// changesCheck is how often chorister looks at most. It is less than databaseCheck, so that each of those looks.
	changesCheck = databaseCheck - 10*time.Second
	// changesTimeout is how long the bucket has for its answer.
	changesTimeout = 10 * time.Second
	// patroniLoop is how old the position in what Patroni notes can be.
	patroniLoop = 10 * time.Second

	segmentSize = 16 << 20
	// quietSegment is how much of a file can be written with nobody changing anything: PostgreSQL's own
	// notes after a checkpoint. It finishes no file for those.
	quietSegment = 4 << 10
)

// ensurePostgresConfig makes the configuration of PostgreSQL for a database with a bucket. StackGres
// fills in the rest, with what it takes for one that it makes itself.
func (r *ChoDatabaseReconciler) ensurePostgresConfig(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	return r.ensureMade(ctx, db, ofStackGres(db, sgPostgresConfigGVK, map[string]any{
		"postgresVersion": compiler.PostgresVersion,
		"postgresql.conf": map[string]any{"archive_timeout": archiveTimeoutOf(db)},
	}), nil)
}

// archiveTimeoutOf returns how long PostgreSQL waits with a file that isn't full. It keeps each one on the
// volume until it is sent, with 16 MB for however little is in it. At one a minute, the smallest volume is full after nine
// hours without the bucket, and then the database stops and doesn't start again before it has more room (tried). So
// when that has taken a tenth of the volume, there is one an hour: a file that can't be sent saves nothing.
func archiveTimeoutOf(db *choristerv1alpha1.ChoDatabase) string {
	volume := resource.MustParse(validation.DatabaseVolume(db.Spec.Size))
	is := db.Status.Changes
	if is != nil && is.MissingSince == nil && is.Waits != nil && time.Since(is.Waits.Since.Time) > time.Duration(volume.Value()/10/segmentSize)*archiveTimeout {
		return archiveTimeoutAway
	}
	return archiveTimeoutText
}

// segmentFile is the name of a finished file: the timeline, which gets one more when another instance
// takes over, and the number in two parts. The end says how it is compressed.
var segmentFile = regexp.MustCompile(`^([0-9A-F]{8})([0-9A-F]{8})([0-9A-F]{8})(\.[a-z0-9]+)?$`)

// segmentOf returns the number of a file, or -1 if it is something else.
func segmentOf(name string) int64 {
	part := segmentFile.FindStringSubmatch(path.Base(name))
	if part == nil {
		return -1
	}
	high, _ := strconv.ParseInt(part[2], 16, 64)
	low, _ := strconv.ParseInt(part[3], 16, 64)
	return high<<8 | low
}

// before returns the name of the file before the one with this name, on the same timeline.
func before(name string) string {
	n := segmentOf(name) - 1
	return fmt.Sprintf("%s%08X%08X", name[:8], n>>8, n&0xff)
}

// inARow returns the last of names, which are sorted, up to which none is missing after the file last.
func inARow(last string, names []string) string {
	for _, name := range names {
		// On a new timeline it begins again with a number that was there.
		if segmentOf(name) == segmentOf(last)+1 {
			last = strings.TrimSuffix(name, path.Ext(name))
		}
	}
	return last
}

// saveChanges finds out which changes of db are in the bucket, and says so in its status. start is the
// first file that the last backup needs.
func (r *ChoDatabaseReconciler) saveChanges(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, start string) error {
	say := func(status metav1.ConditionStatus, reason, message string) error {
		if err := r.recordBucket(ctx, plan.app, db, conditionChangesSaved, actionChangesNotSaved, actionChangesSavedAgain, status, reason, message); err != nil {
			return err
		}
		setCondition(&db.Status.Conditions, metav1.Condition{Type: conditionChangesSaved, Status: status, Reason: reason, Message: message, ObservedGeneration: db.Generation})
		return nil
	}
	last := db.Status.LastBackup
	switch {
	case plan.bucket == nil:
		db.Status.Changes = nil
		return say(metav1.ConditionUnknown, reasonNoBackups, "It has no backups: "+noBucket)
	case lifecycleOf(db).archived():
		db.Status.Changes = nil
		return say(metav1.ConditionUnknown, lifecycleArchived, "It is archived, and chorister doesn't look any more. Before it is deleted, it gets a last backup")
	case last == nil || segmentOf(start) < 1:
		db.Status.Changes = nil
		return say(metav1.ConditionUnknown, "FirstBackup", "Changes are of use only with a backup, and it has none yet")
	}

	folder := strings.TrimPrefix(last.Path, "s3://"+plan.bucket.Bucket+"/") + "/wal_005/"
	is := db.Status.Changes
	if is == nil || path.Dir(is.File)+"/" != folder { // Another folder is of the database before it was restored.
		is = &choristerv1alpha1.SavedChanges{}
	}
	if is.File != "" && time.Since(is.CheckedAt.Time) < changesCheck {
		return nil
	}
	if is.Until.Before(&last.StartedAt) {
		is.Until = last.StartedAt
	}
	if is.File == "" || segmentOf(is.File) < segmentOf(start)-1 { // What was missing before the last backup isn't needed any more.
		is.File = folder + before(start)
	}

	now, problem, unread, err := r.lookForChanges(ctx, db, plan, is, folder)
	if err != nil {
		return err
	}
	db.Status.Changes = is

	until := is.Until.UTC().Format(time.RFC3339)
	was := meta.FindStatusCondition(db.Status.Conditions, conditionChangesSaved)
	isBehind := was != nil && was.Status == metav1.ConditionFalse && was.Reason != reasonFileMissing // Then it is until all have arrived, and not only some.
	if is.MissingSince != nil && is.MissingSince.Before(&is.CheckedAt) {
		plan.gap = !unread
		return say(metav1.ConditionFalse, reasonFileMissing, fmt.Sprintf("Only the changes up to %s are in the bucket for certain. Whoever restores the database would lack the later ones. %s", until, problem))
	}
	if problem != "" && (isBehind || now.Sub(is.Waits.Since.Time) > changesPatience) {
		return say(metav1.ConditionFalse, "NotSaved", fmt.Sprintf("Only the changes up to %s are in the bucket for certain. Whoever restores the database would lack the later ones. %s. PostgreSQL keeps those on its volume until they are sent. A full one stops the database", until, problem))
	}
	return say(metav1.ConditionTrue, "Saved", fmt.Sprintf("All changes up to %s are in the bucket", until))
}

// lookForChanges brings is up to date with what is in the folder of the bucket. It returns until when db took
// writes, as Patroni noted it, why something isn't there yet, and whether the bucket couldn't be read.
func (r *ChoDatabaseReconciler) lookForChanges(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan,
	is *choristerv1alpha1.SavedChanges, folder string) (now time.Time, problem string, unread bool, err error) {
	noted, err := primaryNote(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)})
	if err != nil {
		return now, "", false, err
	}
	// While no instance takes writes, this time stands still, and so do the changes.
	now, err = time.Parse(time.RFC3339, noted["renewTime"])
	if err != nil {
		now = time.Now()
	}
	now = now.Add(-patroniLoop)
	position, err := strconv.ParseInt(noted["optime"], 10, 64)
	writes := position / segmentSize
	if err != nil {
		problem, writes = "Patroni doesn't note how much the database has written", -1
	}
	if is.Waits == nil || is.Waits.Segment < 0 && writes >= 0 {
		is.Waits = &choristerv1alpha1.AwaitedChanges{Segment: writes, Since: metav1.NewTime(now)}
	}

	names, err := r.listBucket(ctx, plan, folder, is.File)
	is.CheckedAt = metav1.NewTime(time.Now().Truncate(time.Second)) // As it is saved, to compare it with MissingSince.
	if err != nil {
		return now, "chorister can't look into it: " + redact.Text(err.Error()), true, nil
	}
	if last := inARow(is.File, names); last != is.File {
		is.File, is.MissingSince = last, nil
	}
	there := segmentOf(is.File)
	latest := int64(-1)
	for _, name := range names {
		latest = max(latest, segmentOf(name))
	}
	if latest <= there+1 {
		is.MissingSince = nil
	} else if is.MissingSince == nil {
		is.MissingSince = is.CheckedAt.DeepCopy()
	}
	if problem == "" {
		until := time.Time{}
		switch {
		case there >= is.Waits.Segment:
			until = is.Waits.Since.Time
			if there < writes-1 {
				problem = fmt.Sprintf("Files %d to %d are still on their way", there+1, writes-1)
			}
		case there == writes-1 && position%segmentSize <= quietSegment:
			until = now.Add(-archiveTimeout) // PostgreSQL would have finished the file for anything older.
		case is.MissingSince != nil:
			problem = fmt.Sprintf("File %d isn't there, although later ones are, and a restored database ends before it. chorister starts a backup because of that, at most one an hour. With that one, nobody needs the file", there+1)
		default:
			problem = fmt.Sprintf("File %d hasn't arrived. The log of the container patroni says why", there+1)
		}
		if !until.IsZero() {
			is.Waits = &choristerv1alpha1.AwaitedChanges{Segment: writes, Since: metav1.NewTime(now)}
			if until.After(is.Until.Time) {
				is.Until = metav1.NewTime(until)
			}
		}
	}
	return now, problem, false, nil
}

// listBucket returns the names in a folder of the bucket after the one named.
func (r *ChoDatabaseReconciler) listBucket(ctx context.Context, plan *backupPlan, folder, after string) ([]string, error) {
	if plan.key == nil {
		return nil, fmt.Errorf("it has no key")
	}
	ctx, cancel := context.WithTimeout(ctx, changesTimeout)
	defer cancel()
	where := bucket.Bucket{Endpoint: plan.bucket.Endpoint, Name: plan.bucket.Bucket, Region: plan.bucket.Region,
		AccessKey: string(plan.key[backupAccessKey]), SecretKey: string(plan.key[backupSecretKey])}
	return where.List(ctx, folder, after)
}
