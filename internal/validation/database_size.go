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

package validation

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// DatabaseVolume returns how big the volume of a database of this size is.
func DatabaseVolume(size string) string {
	switch size {
	case "medium":
		return "50Gi"
	case "large":
		return "200Gi"
	default:
		return "10Gi"
	}
}

// DatabaseShrinks says why db can't have its size in namespace, or nothing: no volume gets smaller. It goes
// by the volumes that are there. So there is a way back from a size for which one couldn't grow.
func DatabaseShrinks(ctx context.Context, c client.Reader, namespace string, db *choristerv1alpha1.ChoDatabase) (string, error) {
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(namespace)); err != nil {
		return "", fmt.Errorf("read the volumes in %s: %w", namespace, err)
	}
	wants, isIts := resource.MustParse(DatabaseVolume(db.Spec.Size)), ClaimOfDatabase(db)
	for i := range claims.Items {
		if has := claims.Items[i].Spec.Resources.Requests.Storage(); isIts(&claims.Items[i]) && has.Cmp(wants) > 0 {
			return fmt.Sprintf("its volume has %s, the size %s has %s, and no volume gets smaller", has, DatabaseSize(db), &wants), nil
		}
	}
	return "", nil
}

// DatabaseSize returns the name of the size that db gets.
func DatabaseSize(db *choristerv1alpha1.ChoDatabase) string {
	if db.Spec.Size == "medium" || db.Spec.Size == "large" {
		return db.Spec.Size
	}
	return "small"
}
