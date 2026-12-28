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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	// conditionApplied says of a database whether it runs the way its spec says. Ready says only that
	// somebody can use it, and that is so with the old size too.
	conditionApplied = "Applied"
	// reasonBackupRuns is why a change of a database waits for StackGres.
	reasonBackupRuns = "WaitsForBackup"
	// reasonNoVolume is why nobody can say whether the volume has the right size. Nothing is wrong with
	// the volume: usually it waits for the pod to get a node.
	reasonNoVolume = "NoVolume"
	// reasonNewPassword is why the Secret doesn't open the database for a moment.
	reasonNewPassword = "NewPassword"
	// appliedCheck is how often a database is looked at that doesn't run the way its spec says.
	appliedCheck = 10 * time.Second
)

// hasOldSize says whether a pod of db has another size than its spec says. StackGres starts pods
// again only when it is told to, see buildSGCluster. ok is false if there is no pod, and noNode is true if
// there are some and none of them has a place to run.
func hasOldSize(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (old, ok, noNode bool, err error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(db.Namespace), client.MatchingLabels{"stackgres.io/cluster-name": sgClusterName(db)}); err != nil {
		return false, false, false, fmt.Errorf("read the pods of the database: %w", err)
	}
	cpu, memory := dbProfileResources(db.Spec.Size)
	noNode = len(pods.Items) > 0
	for i := range pods.Items {
		noNode = noNode && slices.ContainsFunc(pods.Items[i].Status.Conditions, func(c corev1.PodCondition) bool {
			return c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse
		})
		for _, container := range pods.Items[i].Spec.Containers {
			if container.Name != "patroni" {
				continue
			}
			ok = true
			has := container.Resources.Requests
			old = old || has.Cpu().Cmp(resource.MustParse(cpu)) != 0 || has.Memory().Cmp(resource.MustParse(memory)) != 0
		}
	}
	return old, ok, noNode, nil
}

// appliedCondition says whether db, which runs, does that the way its spec says. locked is whether
// StackGres refused a change because of a backup, and lacks what databaseProblem says.
func appliedCondition(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase, old, locked bool, lacks string) (metav1.Condition, error) {
	size := validation.DatabaseSize(db)
	applied := metav1.Condition{Type: conditionApplied, Status: metav1.ConditionFalse, ObservedGeneration: db.Generation}
	switch {
	case locked:
		applied.Reason = reasonBackupRuns
		applied.Message = "Its latest change waits, because StackGres takes none while it makes a backup and for up to a minute after that"
		return applied, nil
	case old:
		applied.Reason = "Restarts"
		applied.Message = fmt.Sprintf("It starts again to get the size %s, and is %s", size, awayForSize(db))
		if lacks != "" { // With ha the one that starts again can wait for a node with enough room.
			applied.Message += ". " + lacks
		}
		return applied, nil
	case lacks != "":
		applied.Reason, applied.Message = "InstanceMissing", lacks
		return applied, nil
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(db.Namespace)); err != nil {
		return applied, fmt.Errorf("read the volumes of the database: %w", err)
	}
	wants, isIts := resource.MustParse(validation.DatabaseVolume(db.Spec.Size)), validation.ClaimOfDatabase(db)
	for i := range claims.Items {
		has := claims.Items[i].Status.Capacity.Storage()
		if !isIts(&claims.Items[i]) || has.Cmp(wants) >= 0 {
			continue
		}
		if has.IsZero() {
			applied.Reason, applied.Message = reasonNoVolume, "Its volume isn't there yet"
			return applied, nil
		}
		applied.Reason = "VolumeTooSmall"
		applied.Message = fmt.Sprintf("Its volume has %s, and the size %s has %s", has, size, &wants)
		reported, err := reportOfStackGres(ctx, c, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)})
		if reported != "" {
			applied.Message += ". StackGres says: " + reported
		}
		return applied, err
	}
	applied.Status, applied.Reason, applied.Message = metav1.ConditionTrue, "AsAsked", "It runs with the size "+size
	return applied, nil
}

// sayArchived takes back what the condition Applied of an archived database said while it ran. It stays away if it wasn't there, see isEarlier.
func sayArchived(db *choristerv1alpha1.ChoDatabase, hasCluster bool) {
	if meta.FindStatusCondition(db.Status.Conditions, conditionApplied) == nil {
		return
	}
	applied := metav1.Condition{Type: conditionApplied, Status: metav1.ConditionUnknown, Reason: lifecycleArchived, ObservedGeneration: db.Generation,
		Message: "It is archived, and chorister doesn't look any more whether it runs the way its spec says"}
	if !hasCluster {
		applied.Status, applied.Reason, applied.Message = metav1.ConditionFalse, "NoSGCluster", "StackGres doesn't run it, because it has no SGCluster"
	}
	setCondition(&db.Status.Conditions, applied)
}

// cantResize says which database can't have its size in production, because of the volume that is there, or nothing.
func (content promotionContent) cantResize(ctx context.Context, target client.Client, namespace string) (string, error) {
	for _, r := range content {
		if db, ok := r.object.(*choristerv1alpha1.ChoDatabase); ok {
			if problem, err := validation.DatabaseCantHave(ctx, liveReader{target}, namespace, db); problem != "" || err != nil {
				return fmt.Sprintf("ChoDatabase/%s can't get the size %s: %s", db.Name, validation.DatabaseSize(db), problem), err
			}
		}
	}
	return "", nil
}

// awayForSize says for how long nobody can use a database that starts again (tried, once with ha).
func awayForSize(db *choristerv1alpha1.ChoDatabase) string {
	if db.Spec.HA {
		return "away for a few seconds"
	}
	return "away for about half a minute"
}

// resizes says which databases in production are away for a moment, because a promotion gives them another size.
func (content promotionContent) resizes(production promotionContent) (says []string) {
	for _, one := range content {
		db, isDatabase := one.object.(*choristerv1alpha1.ChoDatabase)
		there, ok := production.get(one.kind, one.object.GetName()).(*choristerv1alpha1.ChoDatabase)
		if !isDatabase || !ok || validation.DatabaseSize(db) == validation.DatabaseSize(there) {
			continue
		}
		says = append(says, fmt.Sprintf("ChoDatabase %s gets the size %s instead of %s. The database is %s while it starts again",
			db.Name, validation.DatabaseSize(db), validation.DatabaseSize(there), awayForSize(there)))
	}
	return says
}

// secondInstances says what the second instance of each database that has one is good for.
func (content promotionContent) secondInstances() (says []string) {
	for _, one := range content {
		if db, ok := one.object.(*choristerv1alpha1.ChoDatabase); ok && db.Spec.HA {
			says = append(says, fmt.Sprintf("ChoDatabase %s has ha: %s", db.Name, validation.SecondInstance))
		}
	}
	return says
}
