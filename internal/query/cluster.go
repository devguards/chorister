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

package query

import (
	"context"
	"fmt"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// GetCluster returns the singleton ChoCluster resource.
func (q *Querier) GetCluster(ctx context.Context) (*choristerv1alpha1.ChoCluster, error) {
	var list choristerv1alpha1.ChoClusterList
	if err := q.list(ctx, &list); err != nil {
		return nil, wrapError("ChoCluster", "", "", err)
	}
	if len(list.Items) == 0 {
		return nil, fmt.Errorf("ChoCluster: no cluster resource found")
	}
	return &list.Items[0], nil
}
