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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// The fake client stands for a cluster in which somebody deleted a namespace and made another one with its name.
func TestARoleBindingThatWentWithItsNamespaceIsNobodysWork(t *testing.T) {
	const key = "RoleBinding/shop-pay/chorister-ben"
	made := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for what, one := range map[string]struct {
		namespace time.Time // when somebody made it, never if there is none
		record    string
		accuses   bool
	}{
		"the same namespace":                 {made.Add(-time.Hour), "d/s@" + made.Format(oursAtFormat), true},
		"another one since":                  {made.Add(time.Minute), "d/s@" + made.Format(oursAtFormat), false},
		"another one, that is about to go":   {made.Add(time.Minute), "d/s@" + made.Format(oursAtFormat) + "/" + isRemoving, false},
		"no namespace any more":              {time.Time{}, "d/s@" + made.Format(oursAtFormat), false},
		"a record that doesn't say when":     {made.Add(time.Minute), "d/s", true},
		"one that chorister was to take off": {made.Add(-time.Hour), "d/s@" + made.Format(oursAtFormat) + "/" + isRemoving, false},
	} {
		c := fake.NewClientBuilder().WithScheme(scheme.Scheme)
		if !one.namespace.IsZero() {
			c = c.WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", CreationTimestamp: metav1.NewTime(one.namespace)}})
		}
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ben"},
			Status: choristerv1alpha1.ChoDomainMembershipStatus{Audited: &choristerv1alpha1.AuditedState{Objects: map[string]string{key: one.record}}}}
		found, _, _, err := (&ChoDomainMembershipReconciler{Client: c.Build()}).lookAtOne(t.Context(), m, key, nil)
		if err != nil || (found != nil) != one.accuses {
			t.Errorf("%s: got %+v, %v", what, found, err)
		}
	}
}
