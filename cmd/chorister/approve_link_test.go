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
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The page shows what people see when somebody opens a link. Here the same link is declared, looked
// at and approved, and every line that the command prints has to stand on the page.
func TestApproveALinkSaysWhatTheCommandsSay(t *testing.T) {
	text, err := os.ReadFile("../../docs/approve-a-link.md")
	if err != nil {
		t.Fatal(err)
	}
	shows := func(from, lines string) {
		t.Helper()
		for line := range strings.Lines(lines) {
			if line = strings.TrimSpace(line); line != "" && !strings.Contains(string(text), line) {
				t.Errorf("the page doesn't have this line of %s:\n%s", from, line)
			}
		}
	}

	vouch.Use([]byte("the key of this test, 32 bytes long"))
	t.Cleanup(func() { vouch.Use(nil) }) // The command line has none.
	before := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}, {Name: "web"}}, "", "essential")
	before.Namespace, before.Generation = controlPlaneNamespace, 1
	before.Spec.Policy.Promotion = choristerv1alpha1.PromotionPolicy{
		RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}
	before.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(before).Text(), Generation: 1}
	if err := opening.Seal(before, before.Status.InForce); err != nil {
		t.Fatal(err)
	}
	// As in the quick start: the same administrator makes Olga an approver, and then declares the link.
	olga := testApproverMembership("olga@example.com", "org-admin")
	olga.Spec.Application, olga.Spec.Domain = "shop", "pay"
	olga.Generation, olga.CreationTimestamp = 1, metav1.Now()
	olga.Status.Audited.Generation = 1
	olga.Annotations = map[string]string{approval.WrittenAnnotation: approval.WrittenNote(nil, olga, "kubernetes-admin")}

	app := before.DeepCopy()
	app.Generation = 2
	app.Spec.Domains[0].Supplies = &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}
	app.Spec.Domains[1].Consumes = []choristerv1alpha1.ConsumeRef{{Domain: "pay", Services: []string{"api"}, Port: 8080}}
	app.Annotations = map[string]string{opening.Annotation: opening.Note(before, app, "kubernetes-admin")}

	req := &choristerv1alpha1.ChoOpeningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-opens-68c6550855", Namespace: controlPlaneNamespace,
			CreationTimestamp: metav1.NewTime(time.Now().Add(-2 * time.Minute))},
		Spec: opening.Request(app)}
	for _, o := range req.Spec.Opens {
		shows("kubectl", "Warning: waits for approval: "+o.Text)
	}
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(req).WithObjects(app, req, olga).Build()
	state, err := approval.StateOf(t.Context(), c, app, req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req.Status.WaitsFor = state.WaitsFor
	req.Status.WrittenBy, _ = opening.Authors(app)
	if err := c.Status().Update(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	for _, step := range []struct {
		command string
		fails   bool
	}{
		{"requests --app shop --status pending", false},
		{"approve shop-opens-68c6550855", true},
		{"approve shop-opens-68c6550855 --confirm", false},
	} {
		out, err := executeCmdAs(c, "olga@example.com", strings.Fields(step.command)...)
		if (err != nil) != step.fails {
			t.Fatalf("chorister %s: %v\n%s", step.command, err, out)
		}
		t.Log(out)
		if !strings.HasPrefix(step.command, "requests") { // The table is too wide for the page.
			shows("chorister "+step.command, out)
		} else if !strings.Contains(out, state.WaitsFor) || !slices.Contains(req.Status.WrittenBy, "kubernetes-admin") {
			t.Errorf("chorister %s doesn't say what the request waits for:\n%s", step.command, out)
		}
	}
	shows("chorister requests", state.WaitsFor)
}
