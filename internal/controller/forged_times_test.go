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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Somebody can write into a status once, while the rules are off. A time that hasn't come yet would count as "just now" from then on.
func TestATimeThatIsStillToComeIsPutRight(t *testing.T) {
	is := metav1.Condition{Type: conditionAsWritten, Status: metav1.ConditionUnknown, Reason: reasonNotCompared}
	since := func(before time.Duration) time.Time {
		had := is
		had.LastTransitionTime = metav1.NewTime(time.Now().Add(before))
		all := []metav1.Condition{had}
		setCondition(&all, is)
		first := all[0].LastTransitionTime
		if setCondition(&all, is); !all[0].LastTransitionTime.Equal(&first) || len(all) != 1 {
			t.Errorf("the second look has other conditions: %v, and before %v", all, first)
		}
		return first.Time
	}
	if at := since(1000 * time.Hour); time.Since(at).Abs() > time.Second {
		t.Errorf("a time that is still to come became %s", at)
	}
	if at := since(-time.Hour); time.Since(at) < time.Hour {
		t.Errorf("a right time became %s", at)
	}
	if at := since(clocksDiffer / 2); time.Until(at) < clocksDiffer/4 {
		t.Errorf("a time of a machine whose clock is a bit fast became %s", at)
	}

	r, app := &ChoApplicationReconciler{}, &choristerv1alpha1.ChoApplication{}
	app.Status.CompleteAt = &metav1.Time{Time: time.Now().Add(1000 * time.Hour)}
	if at := r.lastComplete(app); at != nil {
		t.Errorf("everything was seen at %s, and that is still to come", at)
	}
}
