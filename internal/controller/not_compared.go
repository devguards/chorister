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
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// kindNotCompared comes before the kind of a component in production of which chorister can't tell whether what it made for it is still right.
const kindNotCompared = "Not compared "

// onlyCompared is about these. AsWritten says it as long as it is so. The events say from when to when, also after that is over or the
// component is gone: a change of what chorister made for it in that time can be on record nowhere. It has no condition of its own, like onlyWritten.
var onlyCompared = foreignKind{detail: "notCompared", found: "ComponentNotCompared", gone: "ComponentNotComparedOver", condition: conditionAsPromoted, reason: reasonNotCompared}

// soonCompared is how long chorister may need until it has compared what it has just made. The evidence has the same.
const soonCompared = 5 * time.Minute

// findNotCompared returns the components in the namespaces of which that has been so for longer than chorister needs for a new one.
func findNotCompared(ctx context.Context, c client.Reader, namespaces []string) ([]*unstructured.Unstructured, error) {
	var found []*unstructured.Unstructured
	for _, namespace := range namespaces {
		content, err := readPromotionContent(ctx, c, namespace)
		if err != nil {
			return nil, err
		}
		for _, r := range content {
			if !hasAltered(r.object) {
				continue
			}
			says := meta.FindStatusCondition(*conditionsIn(r.object), conditionAsWritten)
			if says == nil || !isNotCompared(*says) || time.Since(says.LastTransitionTime.Time) < soonCompared {
				continue
			}
			o := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"says": says.Message}, programsField: reasonNotCompared}}
			o.SetAPIVersion("v1")
			o.SetKind(kindNotCompared + r.kind)
			o.SetNamespace(namespace)
			o.SetName(r.object.GetName())
			o.SetUID(r.object.GetUID())
			o.SetCreationTimestamp(says.LastTransitionTime) // As with everything else that is found: since when it is there.
			found = append(found, o)
		}
	}
	return found, nil
}

func isNotCompared(says metav1.Condition) bool {
	return says.Status == metav1.ConditionUnknown && says.Reason == reasonNotCompared
}
