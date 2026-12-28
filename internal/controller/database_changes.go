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
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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

	// slowFor is how long after an hour's archive_timeout a file can still wait that long: StackGres and Patroni have to
	// pass the new one on.
	slowFor = 3 * time.Minute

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

// timelines returns for each timeline the number of the file in which it began, as Patroni noted it.
func timelines(history string) map[int64]int64 {
	var all [][]any // of each one that ended: its number, where it ended, and why
	begins := map[int64]int64{}
	if json.Unmarshal([]byte(history), &all) != nil {
		return begins
	}
	for _, one := range all {
		if len(one) < 2 {
			continue
		}
		timeline, ok := one[0].(float64)
		if end, isNumber := one[1].(float64); ok && isNumber {
			begins[int64(timeline)+1] = int64(end) / segmentSize
		}
	}
	return begins
}

// inARow returns the last file after base up to which none is missing in names, and the number of the last one that is there
// at all. When an instance takes over, it begins a new timeline within the file that it writes then. What the one before sent
// from there on isn't part of the database any more, so a file counts only on the timeline that begins last before its end,
// up to newest. A restored database gets to a timeline only by its history, which is a file of its own.
func inARow(base string, names []string, begins map[int64]int64, newest int64) (last string, latest int64) {
	have := map[string]bool{}
	for _, name := range names {
		name = path.Base(name)
		have[strings.TrimSuffix(name, path.Ext(name))] = true
		latest = max(latest, segmentOf(name))
	}
	first := timelineOf(base)
	there := func(n int64) string {
		at := first
		for timeline, begin := range begins {
			if timeline > at && timeline <= newest && begin <= n {
				at = timeline
			}
		}
		for timeline := first + 1; timeline <= at; timeline++ {
			if !have[fmt.Sprintf("%08X.history", timeline)] {
				return ""
			}
		}
		if name := fmt.Sprintf("%08X%08X%08X", at, n>>8, n&0xff); have[name] {
			return name
		}
		return ""
	}
	last = base
	for name := there(segmentOf(last) + 1); name != ""; name = there(segmentOf(last) + 1) {
		last = path.Dir(base) + "/" + name
	}
	for latest > segmentOf(last) && there(latest) == "" {
		latest--
	}
	return last, max(latest, segmentOf(last))
}

// timelineOf returns the timeline of a file, or 0 if it is something else.
func timelineOf(name string) int64 {
	part := segmentFile.FindStringSubmatch(path.Base(name))
	if part == nil {
		return 0
	}
	timeline, _ := strconv.ParseInt(part[1], 16, 64)
	return timeline
}

// saveChanges finds out which changes of db are in the bucket, and says so in its status. start is the
// first file that the last backup needs.
func (r *ChoDatabaseReconciler) saveChanges(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan, start string) error {
	wasBehind := meta.IsStatusConditionFalse(db.Status.Conditions, conditionChangesSaved)
	say := func(status metav1.ConditionStatus, reason, message string) error {
		if wasBehind && status == metav1.ConditionUnknown {
			status = metav1.ConditionFalse // That chorister can't look, or doesn't any more, solves no problem.
			message += ". When chorister looked last, not all changes were in the bucket"
		}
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
		if plan.never != "" {
			return say(metav1.ConditionUnknown, reasonNoLastBackup, "It is archived, and chorister doesn't look any more. It gets no last backup before it is deleted: "+plan.never)
		}
		return say(metav1.ConditionUnknown, lifecycleArchived, "It is archived, and chorister doesn't look any more. Before it is deleted, it gets a last backup")
	case last == nil && plan.unsure:
		db.Status.Changes = nil
		return say(metav1.ConditionUnknown, reasonNoBackups, "Changes are of use only with a backup, and chorister couldn't look whether the last one is still in the bucket")
	case last == nil && db.Status.LostBackup != nil:
		db.Status.Changes = nil
		return say(metav1.ConditionFalse, reasonBackupMissing, "Nobody can restore the database: changes are of use only with a backup, and the last one isn't in the bucket any more, or not all of it")
	case last == nil || segmentOf(start) < 1:
		db.Status.Changes = nil
		return say(metav1.ConditionUnknown, "FirstBackup", "Changes are of use only with a backup, and it has none yet")
	}

	folder := strings.TrimPrefix(last.Path, "s3://"+plan.bucket.Bucket+"/") + "/wal_005/"
	is := db.Status.Changes
	if is == nil || isForged(is) || path.Dir(is.File)+"/" != folder { // Another folder is of the database before it was restored.
		is = &choristerv1alpha1.SavedChanges{}
	}
	if is.File != "" && !looksAgain(is) {
		return nil
	}
	// The machine of the backup says when it started. That was after chorister asked for it, by the clock of the API server.
	from, asked := last.StartedAt, &unstructured.Unstructured{}
	asked.SetGroupVersionKind(sgBackupGVK)
	if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: last.Name}, asked); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("read when backup %s was asked for: %w", last.Name, err)
	} else if made := asked.GetCreationTimestamp(); err == nil && made.Before(&from) {
		from = made
	}
	if is.Until.Before(&from) {
		is.Until = from
	}

	isFirst := is.AsOf == nil
	now, problem, unread, err := r.lookForChanges(ctx, db, plan, is, folder+before(start), from)
	if err != nil {
		return err
	}
	db.Status.Changes = is

	until := is.Until.UTC().Format(time.RFC3339)
	was := meta.FindStatusCondition(db.Status.Conditions, conditionChangesSaved)
	// Then it is until all have arrived, and not only some. After a missing file, a new backup is enough, unless chorister has forgotten which one was missing
	// or misses another one now.
	isBehind := wasBehind && (was.Reason != reasonFileMissing || isFirst || is.MissingSince != nil)
	if is.MissingSince != nil && is.MissingSince.Before(&is.CheckedAt) {
		plan.gap = !unread
		return say(metav1.ConditionFalse, reasonFileMissing, fmt.Sprintf("Only the changes up to %s are in the bucket for certain. Whoever restores the database would lack the later ones. %s", until, problem))
	}
	if wasBehind && isFirst && problem == "" { // One look doesn't show how much there has to be.
		problem = "chorister looks in a minute which of the later ones are there"
	}
	if problem != "" && (isBehind || is.Waits != nil && now.Sub(is.Waits.Since.Time) > changesPatience) {
		message := fmt.Sprintf("Only the changes up to %s are in the bucket for certain. Whoever restores the database would lack the later ones. %s", until, problem)
		if is.MissingSince == nil { // PostgreSQL counts one that is missing in between as sent.
			message += ". PostgreSQL keeps those on its volume until they are sent. A full one stops the database"
		}
		return say(metav1.ConditionFalse, "NotSaved", message)
	}
	return say(metav1.ConditionTrue, "Saved", fmt.Sprintf("All changes up to %s are in the bucket", until))
}

// looksAgain says whether it is time to look into the bucket once more.
func looksAgain(is *choristerv1alpha1.SavedChanges) bool {
	return is == nil || isForged(is) || time.Since(is.CheckedAt.Time) >= changesCheck
}

// isForged says whether is has a time that hasn't come yet. By it, chorister would never look again, or call changes saved that nobody has made.
func isForged(is *choristerv1alpha1.SavedChanges) bool {
	for _, at := range []*metav1.Time{&is.CheckedAt, &is.Until, is.AsOf, is.MissingSince, is.Slow} {
		if at != nil && isAhead(*at) {
			return true
		}
	}
	return is.Waits != nil && isAhead(is.Waits.Since)
}

// lookForChanges brings is up to date with what is in the folder of the bucket after the file base. All of it is counted each time,
// because somebody can delete files, and an instance that takes over sends some again. from is when the last backup started. It
// returns until when chorister knows how much db had written, why something isn't there yet, and whether the bucket couldn't be read.
func (r *ChoDatabaseReconciler) lookForChanges(ctx context.Context, db *choristerv1alpha1.ChoDatabase, plan *backupPlan,
	is *choristerv1alpha1.SavedChanges, base string, from metav1.Time) (now time.Time, problem string, unread bool, err error) {
	checked := metav1.NewTime(time.Now().Truncate(time.Second)) // As it is saved, to compare it with MissingSince.
	key := client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}
	noted, err := primaryNote(ctx, r.Client, key)
	if err != nil {
		return now, "", false, err
	}
	key.Name += "-config"
	history, err := primaryNote(ctx, r.Client, key)
	if err != nil {
		return now, "", false, err
	}
	if is.File == "" {
		is.File = base
	}
	begins := timelines(history["history"])
	if archiveTimeoutOf(db) == archiveTimeoutAway {
		is.Slow = checked.DeepCopy()
	}

	// The clock of the database's machine can be wrong. So only this counts: if the primary instance gave a sign since the last
	// look, then what it noted with that is at least as new as that look. While none takes writes, there is no sign, and no change.
	first, acquired := is.AsOf == nil, noted["acquireTime"]
	sign := acquired + " " + noted["renewTime"]
	tookOver := first || !strings.HasPrefix(is.Sign, acquired+" ")
	switch {
	case first:
		is.AsOf = from.DeepCopy()
	case noted["renewTime"] == "" || sign != is.Sign:
		if at := is.CheckedAt.Add(-patroniLoop); at.After(is.AsOf.Time) {
			is.AsOf = &metav1.Time{Time: at}
		}
	}
	now, is.Sign, is.CheckedAt = is.AsOf.Time, sign, checked

	position, err := strconv.ParseInt(noted["optime"], 10, 64)
	writes := position / segmentSize
	if err != nil {
		problem, writes = "Patroni doesn't note how much the database has written", -1
	}
	if !first && (is.Waits == nil || is.Waits.Segment < 0 && writes >= 0) {
		is.Waits = &choristerv1alpha1.AwaitedChanges{Segment: writes, Since: metav1.NewTime(now)}
	}

	files, err := r.listBucket(ctx, plan, path.Dir(base)+"/", base)
	if err != nil {
		return now, "chorister can't look into it: " + redact.Item(err.Error()), true, nil
	}
	names := make([]string, len(files))
	for i := range files {
		names[i] = files[i].Name
	}
	was := is.File
	file, latest := inARow(base, names, begins, math.MaxInt64)
	there := segmentOf(file)
	// Those that were there have to be there still, but for a new timeline that has some of them again.
	still, _ := inARow(base, names, begins, timelineOf(was))
	switch {
	case segmentOf(still) < segmentOf(was):
		is.Until, is.MissingSince = from, checked.DeepCopy()
	case there > segmentOf(was):
		is.MissingSince = nil
	}
	is.File = file
	if latest > there+1 && is.MissingSince == nil {
		is.MissingSince = checked.DeepCopy()
	}
	if problem == "" && tookOver {
		if first {
			return now, "", false, nil
		}
		// Patroni notes a moment later where the new timeline began. The changes since then have as much time as others.
		is.Waits = &choristerv1alpha1.AwaitedChanges{Segment: writes, Since: metav1.NewTime(now)}
		return now, "Another instance has just taken over, or the same one began anew. chorister looks again in a minute", false, nil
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
			// PostgreSQL would have finished the file for anything older.
			until = now.Add(-archiveTimeout)
			if is.Slow != nil && checked.Sub(is.Slow.Time) < slowFor {
				until = now.Add(-time.Hour)
			}
		case is.MissingSince != nil:
			problem = fmt.Sprintf("File %d isn't there, although later ones are or were, and a restored database ends before it. chorister starts a backup because of that, at most one an hour. With that one, nobody needs the file", there+1)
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

// listBucket returns what is in the bucket under prefix, after the one named.
func (r *ChoDatabaseReconciler) listBucket(ctx context.Context, plan *backupPlan, prefix, after string) ([]bucket.File, error) {
	where, err := plan.where()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, changesTimeout)
	defer cancel()
	return where.List(ctx, prefix, after)
}
