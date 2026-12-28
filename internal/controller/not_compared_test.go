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
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// The time of AsWritten says since when chorister can't compare, because part 1 of the evidence and the event about it go by that.
func TestSinceWhenNothingIsCompared(t *testing.T) {
	ago := func(d time.Duration) metav1.Time { return metav1.NewTime(time.Now().Add(-d).Truncate(time.Second)) }
	look := func(age time.Duration, was *metav1.Condition, m *maker) *metav1.Condition {
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: "bank-pay", CreationTimestamp: ago(age)}}
		if was != nil {
			queue.Status.Conditions = []metav1.Condition{*was}
		}
		m.finish(context.Background(), queue, &queue.Status.Conditions, ctrl.Result{})
		return meta.FindStatusCondition(queue.Status.Conditions, conditionAsWritten)
	}
	held := func() *maker { return &maker{held: true} }

	if says := look(time.Hour, nil, held()); says == nil || !isNotCompared(*says) || time.Since(says.LastTransitionTime.Time) > time.Minute {
		t.Errorf("an older version made it and this one leaves it alone, or somebody took the condition away: got %+v", says)
	}
	if says := look(time.Minute, nil, held()); says != nil {
		t.Errorf("most likely chorister made nothing for it yet: got %+v", says)
	}
	if says := look(time.Hour, nil, &maker{failed: true}); says != nil {
		t.Errorf("chorister couldn't make it: got %+v", says)
	}
	gone := metav1.Condition{Type: conditionAsWritten, Status: metav1.ConditionUnknown, Reason: reasonGone, LastTransitionTime: ago(time.Hour)}
	if says := look(time.Hour, &gone, held()); says == nil || !isNotCompared(*says) || time.Since(says.LastTransitionTime.Time) > time.Minute {
		t.Errorf("until now it was compared, and something was gone: got %+v", says)
	}
	since := gone
	since.Reason = reasonNotCompared
	if says := look(time.Hour, &since, held()); says == nil || !isNotCompared(*says) || !says.LastTransitionTime.Equal(&since.LastTransitionTime) {
		t.Errorf("it is still so: got %+v", says)
	}
}
