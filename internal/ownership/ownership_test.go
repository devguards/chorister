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

package ownership

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestTheNameOfAnEndingNamespaceComesBack(t *testing.T) {
	now := metav1.Now()
	for says, deleted := range map[string]*metav1.Time{"choose another name": nil, "try again when it is gone": &now} {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deleted, Annotations: map[string]string{Annotation: "ChoSandbox/x/old"}}}
		if err := (Claim{Namespace: "shop-pay-sandbox-dana", Owner: "ChoSandbox/x/new"}).Check(ns); !IsRefused(err) || !strings.HasSuffix(err.Error(), says) {
			t.Errorf("deleted %v: %v", deleted, err)
		}
	}
}
