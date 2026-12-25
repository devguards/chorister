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
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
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
	// appliedCheck is how often a database is looked at that doesn't run the way its spec says.
	appliedCheck = 10 * time.Second
)

// hasOldSize says whether a pod of db has another size than its spec says. StackGres starts pods
// again only when it is told to, see buildSGCluster. ok is false if there is no pod.
func hasOldSize(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (old, ok bool, err error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(db.Namespace), client.MatchingLabels{"stackgres.io/cluster-name": sgClusterName(db)}); err != nil {
		return false, false, fmt.Errorf("read the pods of the database: %w", err)
	}
	cpu, memory := dbProfileResources(db.Spec.Size)
	for i := range pods.Items {
		for _, container := range pods.Items[i].Spec.Containers {
			if container.Name != "patroni" {
				continue
			}
			ok = true
			has := container.Resources.Requests
			old = old || has.Cpu().Cmp(resource.MustParse(cpu)) != 0 || has.Memory().Cmp(resource.MustParse(memory)) != 0
		}
	}
	return old, ok, nil
}

// appliedCondition says whether db, which runs, does that the way its spec says. locked is whether
// StackGres refused a change because of a backup.
func appliedCondition(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase, old, locked bool) (metav1.Condition, error) {
	size := validation.DatabaseSize(db)
	applied := metav1.Condition{Type: conditionApplied, Status: metav1.ConditionFalse, ObservedGeneration: db.Generation}
	switch {
	case locked:
		applied.Reason = reasonBackupRuns
		applied.Message = "Its latest change waits, because StackGres takes none while it makes a backup and for up to a minute after that"
		return applied, nil
	case old:
		applied.Reason = "Restarts"
		applied.Message = fmt.Sprintf("It starts again to get the size %s, and is away for about half a minute", size)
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

// cantShrink says which database would be smaller than its data in production has room for, or nothing.
func (content promotionContent) cantShrink(ctx context.Context, target client.Client, namespace string) (string, error) {
	for _, r := range content {
		if db, ok := r.object.(*choristerv1alpha1.ChoDatabase); ok {
			if problem, err := validation.DatabaseShrinks(ctx, liveReader{target}, namespace, db); problem != "" || err != nil {
				return fmt.Sprintf("ChoDatabase/%s can't get smaller: %s", db.Name, problem), err
			}
		}
	}
	return "", nil
}

// resizes says which databases in production are away for a moment, because a promotion gives them another size.
func (content promotionContent) resizes(ctx context.Context, target client.Client, namespace string, production promotionContent) (says []string, err error) {
	for _, one := range content {
		db, isDatabase := one.object.(*choristerv1alpha1.ChoDatabase)
		there, ok := production.get(one.kind, one.object.GetName()).(*choristerv1alpha1.ChoDatabase)
		if !isDatabase || !ok || validation.DatabaseSize(db) == validation.DatabaseSize(there) {
			continue
		}
		say := fmt.Sprintf("ChoDatabase %s gets the size %s instead of %s. The database is away for about half a minute while it starts again",
			db.Name, validation.DatabaseSize(db), validation.DatabaseSize(there))
		class, err := fixedVolume(ctx, target, namespace, db)
		if err != nil {
			return nil, err
		}
		if class != "" {
			say += fmt.Sprintf(". Its volume can't get bigger, because the StorageClass %s doesn't allow that, so this promotion won't be completed", class)
		}
		says = append(says, say)
	}
	return says, nil
}

// fixedVolume returns the StorageClass of a volume in namespace that is too small for db and can't grow, or nothing.
func fixedVolume(ctx context.Context, c client.Client, namespace string, db *choristerv1alpha1.ChoDatabase) (string, error) {
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(namespace)); err != nil {
		return "", fmt.Errorf("read the volumes in %s: %w", namespace, err)
	}
	wants, isIts := resource.MustParse(validation.DatabaseVolume(db.Spec.Size)), validation.ClaimOfDatabase(db)
	for i := range claims.Items {
		claim := &claims.Items[i]
		name := ptr.Deref(claim.Spec.StorageClassName, "")
		if !isIts(claim) || claim.Status.Capacity.Storage().Cmp(wants) >= 0 || name == "" {
			continue
		}
		class := &storagev1.StorageClass{}
		if err := c.Get(ctx, client.ObjectKey{Name: name}, class); client.IgnoreNotFound(err) != nil {
			return "", fmt.Errorf("read the StorageClass %s: %w", name, err)
		}
		if !ptr.Deref(class.AllowVolumeExpansion, false) {
			return name, nil
		}
	}
	return "", nil
}
