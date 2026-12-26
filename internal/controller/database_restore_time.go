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
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/bucket"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

// backupNote is how the name of the file ends that wal-g writes when a backup is complete.
const backupNote = "_backup_stop_sentinel.json"

// restorePoint finds the backup for the time that db names: the newest that was complete by then. For an earlier time than the
// end of its backup, PostgreSQL gives the data as of that end and says nothing. And if no later change is in the
// bucket, it doesn't start ("recovery ended before configured recovery target was reached"). So problem says why the time can't
// be had. It can't know everything: a file that arrived after the time can end with a change before it. unread is why it
// couldn't look.
func (p *backupPlan) restorePoint(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (point choristerv1alpha1.RestorePoint, problem string, unread error) {
	at := db.Spec.RestoreTime.Time
	point = choristerv1alpha1.RestorePoint{Database: db.Name, Path: db.Spec.RestoreFrom, Time: *db.Spec.RestoreTime}
	where, err := p.where()
	if err != nil {
		return point, "", err
	}
	_, folder, err := compiler.RestoreFolder(db)
	if err != nil {
		return point, err.Error(), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*changesTimeout) // It can be more than one page.
	defer cancel()

	files, err := where.List(ctx, folder+"/basebackups_005/", "")
	if err != nil {
		return point, "", fmt.Errorf("chorister can't look into the bucket: %s", redact.Item(err.Error()))
	}
	hasData := map[string]bool{} // Somebody can delete that and leave the note.
	for _, file := range files {
		if name, part, ok := strings.Cut(file.Name, "/tar_partitions/"); ok && part != "" && file.Size > 0 {
			hasData[name] = true
		}
	}
	var chosen, first bucket.File
	for _, file := range files {
		if name, ok := strings.CutSuffix(file.Name, backupNote); !ok || !hasData[name] || firstFileOf(name) == "" {
			continue
		}
		if file.LastModified.IsZero() {
			return point, "", fmt.Errorf("the bucket doesn't say when a file got there")
		}
		if first.Name == "" || file.LastModified.Before(first.LastModified) {
			first = file
		}
		if !file.LastModified.After(at) && (chosen.Name == "" || file.LastModified.After(chosen.LastModified)) {
			chosen = file
		}
	}
	said := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	switch {
	case first.Name == "":
		return point, "there is no complete backup in " + redact.Item(db.Spec.RestoreFrom), nil
	case chosen.Name == "":
		return point, redact.Sprintf("no backup in %s was complete by %s, which spec.restoreTime names. The first one was at %s. Name a time after that, or the folder of an earlier database",
			db.Spec.RestoreFrom, said(at), said(first.LastModified.Add(time.Second))), nil
	}
	base := strings.TrimSuffix(chosen.Name, backupNote)
	point.Backup, point.CompletedAt = path.Base(base), &metav1.Time{Time: chosen.LastModified.Truncate(time.Second)}

	// From its first file on, none may be missing up to one that arrived after the time: what is in a file is older than the file.
	last, missing := segmentOf(firstFileOf(base))-1, int64(0)
	reached := chosen.LastModified
	err = where.Each(ctx, folder+"/wal_005/", folder+"/wal_005/"+before(firstFileOf(base)), func(file bucket.File) bool {
		n := segmentOf(file.Name)
		switch {
		case n < 0: // the history of a timeline, or the note of a backup
			return true
		case n > last+1: // An instance that took over can have sent the one before. Its files come later.
			missing = last + 1
			return true
		}
		last = max(last, n)
		if file.LastModified.After(reached) {
			reached = file.LastModified
		}
		return reached.Before(at)
	})
	switch {
	case err != nil:
		return point, "", fmt.Errorf("chorister can't look into the bucket: %s", redact.Item(err.Error()))
	case !reached.Before(at):
		return point, "", nil
	case missing > last:
		return point, fmt.Sprintf("file %d with changes is missing in the bucket, and what comes before it got there by %s. So nobody can get to %s, which spec.restoreTime names. Name a time before that file",
			missing, said(reached), said(at)), nil
	}
	return point, fmt.Sprintf("the last changes got into the bucket at %s, and spec.restoreTime names a later time: %s. Take spec.restoreTime out, and the database begins with all that is there",
		said(reached), said(at)), nil
}

// firstFileOf returns the first file with changes that a backup needs, which wal-g writes into its name, or nothing.
func firstFileOf(backup string) string {
	name, _, _ := strings.Cut(strings.TrimPrefix(path.Base(backup), "base_"), "_")
	if segmentOf(name) < 1 {
		return ""
	}
	return name
}

// where returns the bucket with its key.
func (p *backupPlan) where() (bucket.Bucket, error) {
	if p.key == nil {
		return bucket.Bucket{}, fmt.Errorf("it has no key")
	}
	return bucket.Bucket{Endpoint: p.bucket.Endpoint, Name: p.bucket.Bucket, Region: p.bucket.Region,
		AccessKey: string(p.key[backupAccessKey]), SecretKey: string(p.key[backupSecretKey])}, nil
}

// readKey gets the key of the bucket, or says in p.problem why there is none.
func (p *backupPlan) readKey(ctx context.Context, c client.Reader) error {
	from, key := &corev1.Secret{}, client.ObjectKey{Namespace: Namespace(), Name: p.bucket.CredentialsSecret}
	if err := c.Get(ctx, key, from); client.IgnoreNotFound(err) != nil {
		return err
	}
	credentials := map[string][]byte{}
	for _, field := range []string{backupAccessKey, backupSecretKey} {
		if credentials[field] = from.Data[field]; len(credentials[field]) == 0 {
			p.problem = fmt.Sprintf("Secret %s/%s, which the ChoCluster names for the bucket, has no %s", key.Namespace, key.Name, field)
			return nil
		}
	}
	p.key = credentials
	return nil
}

// pointFor returns what restorePoint does for a database that isn't in production yet. The bucket can be away for a moment: then
// the database waits for it after the approval, and isn't made without its backup.
func pointFor(ctx context.Context, target client.Reader, in *choristerv1alpha1.DatabaseBackupsSpec, db *choristerv1alpha1.ChoDatabase) (
	point choristerv1alpha1.RestorePoint, problem string, unread, err error) {
	plan := &backupPlan{bucket: in}
	if err := plan.readKey(ctx, target); err != nil {
		return point, "", nil, err
	}
	point, problem, unread = plan.restorePoint(ctx, db)
	if plan.problem != "" {
		unread = errors.New(plan.problem)
	}
	return point, problem, unread, nil
}

// restorePoints returns the backups for the databases in content that go back to a certain time with this promotion, and warns if it
// can't tell. What can't be done is in cantRestore.
func (content promotionContent) restorePoints(ctx context.Context, target client.Client, namespace string, production promotionContent) (points []choristerv1alpha1.RestorePoint, warns []string, err error) {
	for _, r := range content {
		db, ok := r.object.(*choristerv1alpha1.ChoDatabase)
		if !ok {
			continue
		}
		there, isThere := production.get(kindDatabase, db.Name).(*choristerv1alpha1.ChoDatabase)
		if isThere {
			if another := anotherIsApproved(there, db); another != "" {
				warns = append(warns, another+". This promotion waits until that is done. Without spec.restoreFrom, the database then keeps what it began with")
				continue
			}
		}
		if isThere && db.Spec.RestoreFrom == "" {
			if left, err := neverBegan(ctx, target, there); err != nil {
				return nil, nil, err
			} else if left != nil && left.doubt != "" {
				warns = append(warns, fmt.Sprintf("ChoDatabase %s in production goes on to begin with SGBackup %s, also without spec.restoreFrom. A promotion takes its place only if chorister is sure that it never began, and it isn't: %s",
					db.Name, left.with, left.doubt))
			}
		}
		if db.Spec.RestoreFrom == "" || db.Spec.RestoreTime == nil {
			continue
		}
		if brought, err := isBrought(ctx, target, namespace, db, production); err != nil {
			return nil, nil, err
		} else if brought {
			continue
		}
		in, err := compiler.DatabaseBucket(ctx, target)
		if err != nil {
			return nil, nil, err
		}
		if restoreProblem(db, in) != "" {
			continue // The promotion fails.
		}
		point, _, unread, err := pointFor(ctx, target, in, db)
		if err != nil {
			return nil, nil, err
		}
		points = append(points, point)
		if unread != nil {
			warns = append(warns, fmt.Sprintf("Nobody knows yet whether ChoDatabase %s can go back to %s: %s. chorister looks again after the approval, and makes the database only if it can",
				db.Name, point.Time.UTC().Format(time.RFC3339), unread))
		}
	}
	for _, r := range content.orphans(production) {
		if says := replacing(r.object); says != "" {
			warns = append(warns, says+". This promotion archives it, so it waits until that is done")
		}
	}
	return points, warns, nil
}
