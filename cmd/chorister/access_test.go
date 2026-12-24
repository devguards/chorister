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
package main

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// A pipeline goes by the exit code, so what is open and not declared has to be an error,
// and so does what nobody could check.
func TestCLI_AdminAccess(t *testing.T) {
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments",
		Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}}}
	scheme, err := newCLIScheme()
	if err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(app, namespace).Build()

	out, err := executeCmdWithClientAndKube(c, kubernetesfake.NewClientset(),
		"admin", "access", "--app", "myproduct") // no policies, no Cilium
	if err == nil || !strings.Contains(err.Error(), "open and not declared, 1 could not be judged") {
		t.Errorf("got error %v", err)
	}
	for _, want := range []string{"OPEN-BUT-NOT-DECLARED", "myproduct-payments (all pods)",
		"no policy closes it", "no agent of Cilium is ready"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}
