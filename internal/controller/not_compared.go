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
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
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
			since, says := notComparedSince(r.object)
			if since == nil || time.Since(since.Time) < soonCompared {
				continue
			}
			o := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"says": says}, programsField: reasonNotCompared}}
			o.SetAPIVersion("v1")
			o.SetKind(kindNotCompared + r.kind)
			o.SetNamespace(namespace)
			o.SetName(r.object.GetName())
			o.SetUID(r.object.GetUID())
			o.SetCreationTimestamp(*since) // As with everything else that is found: since when it is there.
			found = append(found, o)
		}
	}
	return found, nil
}

// notComparedSince is since when chorister can't tell of a component whether all that it made for it is still right, or nil if it can. While AsWritten
// is False because of something else, only the record says it.
func notComparedSince(component client.Object) (since *metav1.Time, says string) {
	if is := meta.FindStatusCondition(*conditionsIn(component), conditionAsWritten); is != nil {
		if says = is.Message; isNotCompared(*is) {
			since = &is.LastTransitionTime
		}
	}
	for _, at := range unknownIn(component) {
		if since == nil || at.Before(since) {
			since = &at
		}
	}
	return since, says
}

// unknownIn names the objects of a component of which nobody knows whether they are right, because chorister got another key, and since when.
func unknownIn(component client.Object) map[string]metav1.Time {
	all := map[string]metav1.Time{}
	for _, record := range *recordsIn(component) {
		if record.NotCompared != nil {
			all[record.Kind+" "+record.Name] = *record.NotCompared
		}
	}
	if db, isDatabase := component.(*choristerv1alpha1.ChoDatabase); isDatabase {
		for key, value := range db.Status.StackGres {
			if of, is := strings.CutSuffix(key, unknownKey); is {
				at, _ := time.Parse(time.RFC3339, value)
				all[strings.Replace(of, "/", " ", 1)] = metav1.NewTime(at)
			}
		}
	}
	return all
}

const (
	unknownMessage       = "chorister changes nothing because of this now" + readySaysWhy + ". "
	failedUnknownMessage = "chorister couldn't do all that it wanted to. Its log says why, and it tries again. "
)

// saysUnknown says what unknownIn found, or nothing.
func saysUnknown(component client.Object) string {
	names := slices.Sorted(maps.Keys(unknownIn(component)))
	if len(names) == 0 {
		return ""
	}
	return "Nobody knows whether these still say what they should: " + joinMessages(names) + ". chorister has another key for its hashes since it last compared them, " +
		"and nothing shows that they are the same since then. Look at what they say. chorister compares them again when it goes on, for example after the next promotion. A change from now on is found"
}

func isNotCompared(says metav1.Condition) bool {
	return says.Status == metav1.ConditionUnknown && says.Reason == reasonNotCompared
}
