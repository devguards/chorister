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

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/placeholder"
)

const (
	conditionSpecEnforced = "SpecEnforced"
	reasonNotEnforced     = "NotEnforced"
)

// reportNotEnforced names the fields of obj that are set and that nothing acts on. The
// condition is gone when there are none: it never says that everything works. Ready
// doesn't depend on it.
func reportNotEnforced(obj client.Object, conditions *[]metav1.Condition) {
	fields := placeholder.NotEnforced(obj)
	if len(fields) == 0 {
		meta.RemoveStatusCondition(conditions, conditionSpecEnforced)
		return
	}
	setCondition(conditions, metav1.Condition{
		Type:               conditionSpecEnforced,
		Status:             metav1.ConditionFalse,
		Reason:             reasonNotEnforced,
		Message:            "chorister accepts these, but doesn't act on them yet: " + joinMessages(fields),
		ObservedGeneration: obj.GetGeneration(),
	})
}

func ensureUnstructured(ctx context.Context, c client.Client, desired *unstructured.Unstructured) error {
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(desired.GroupVersionKind())
	err := c.Get(ctx, types.NamespacedName{Name: desired.GetName(), Namespace: desired.GetNamespace()}, existing)
	if errors.IsNotFound(err) {
		return c.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	desired.SetResourceVersion(existing.GetResourceVersion())
	return c.Update(ctx, desired)
}
