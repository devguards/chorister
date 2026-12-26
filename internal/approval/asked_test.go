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

package approval

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// After an update nobody did anything wrong: what an older version made has no note of the newer one.
func TestNoNoteCanComeFromAnUpdate(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "p", CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoPromotionRequestSpec{RequestedBy: "ada"}}
	err := CheckRequester(pr)
	if err == nil || !strings.Contains(err.Error(), "from before an update of chorister") || strings.Contains(err.Error(), "did not come from chorister") {
		t.Errorf("a request without a note: %v", err)
	}
	pr.Annotations = map[string]string{AskedAnnotation: strings.Replace(AskedNote(pr, "ada"), "ada", "bob", 1)}
	if err := CheckRequester(pr); err == nil || !strings.Contains(err.Error(), "did not come from chorister") {
		t.Errorf("a request with a note that somebody changed: %v", err)
	}

	pr.Status.Content = &choristerv1alpha1.PromotionContent{Editors: []choristerv1alpha1.ContentEditor{{User: choristerv1alpha1.UnknownEditor}}}
	if said := strings.Join(remarksOn(pr, Standing{}), " "); !strings.Contains(said, "its webhook was off, or an older version") {
		t.Errorf("the remark is %q", said)
	}
}
