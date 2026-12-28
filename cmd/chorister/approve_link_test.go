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
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// payments is the domain of the shop in the documents that offers something.
const payments = "payments"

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
	before := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: payments}, {Name: "web"}}, "", "essential")
	before.Namespace, before.Generation = controlPlaneNamespace, 1
	before.Spec.Policy.Promotion = choristerv1alpha1.PromotionPolicy{
		RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}
	before.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(before).Text(), Generation: 1}
	if err := opening.Seal(before, before.Status.InForce); err != nil {
		t.Fatal(err)
	}
	// As in the quick start: the same administrator makes Olga an approver, and then declares the link.
	olga := testApproverMembership("olga@example.com", "org-admin")
	olga.Spec.Application, olga.Spec.Domain = before.Name, payments
	olga.Generation, olga.CreationTimestamp = 1, metav1.Now()
	olga.Status.Audited.Generation = 1
	olga.Annotations = map[string]string{approval.WrittenAnnotation: approval.WrittenNote(nil, olga, "kubernetes-admin")}

	app := before.DeepCopy()
	app.Generation = 2
	app.Spec.Domains[0].Supplies = &choristerv1alpha1.SupplySpec{Services: []string{"payments-api"}, Port: 8080}
	app.Spec.Domains[1].Consumes = []choristerv1alpha1.ConsumeRef{
		{Domain: payments, Services: []string{"payments-api"}, Port: 8080}}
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

// Who gets out of the strictest rules saves the application, declares those rules, and puts back what was saved.
// Nothing of the strictest rules may stay: promotions would wait for a scan that nobody asked for.
func TestApproveALinkPutsTheApplicationBackAsItWas(t *testing.T) {
	text, err := os.ReadFile("../../docs/approve-a-link.md")
	if err != nil {
		t.Fatal(err)
	}
	save := regexp.MustCompile(`echo .* > shop\.json`).Find(text)
	patch := regexp.MustCompile(`--type=(\w+) --patch-file shop\.json`).FindSubmatch(text)
	if save == nil || patch == nil {
		t.Fatal("the page doesn't say how to save the application and put it back")
	}
	app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: payments, Sensitivity: "internal"}}, "", "essential")
	app.Namespace = controlPlaneNamespace
	spec, err := json.Marshal(app.Spec)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.Command("bash", "-c", `kubectl() { printf %s "$SPEC"; }; `+string(save))
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "SPEC="+string(spec))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	saved, err := os.ReadFile(filepath.Join(dir, "shop.json"))
	if err != nil {
		t.Fatal(err)
	}
	strict := app.DeepCopy()
	strict.Spec.Policy.Compliance, strict.Spec.Policy.Promotion.RequireSecurityScan = "regulated", true
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(strict).Build()
	kind := map[string]types.PatchType{"json": types.JSONPatchType, "merge": types.MergePatchType}[string(patch[1])]
	if err := c.Patch(t.Context(), strict, client.RawPatch(kind, saved)); err != nil {
		t.Fatal(err)
	}
	if !equality.Semantic.DeepEqual(strict.Spec, app.Spec) {
		t.Errorf("the application is %+v, want %+v", strict.Spec, app.Spec)
	}
}

// Members of all applications read a request, so it says only how many can't approve. The command line says who, to
// those who may read the application and the memberships. It has no key.
func TestRequestsSaysWhoCantApproveOnlyToWhoMayReadTheMemberships(t *testing.T) {
	text, err := os.ReadFile("../../docs/approve-a-link.md")
	if err != nil {
		t.Fatal(err)
	}
	vouch.Use([]byte("the key of this test, 32 bytes long"))
	t.Cleanup(func() { vouch.Use(nil) })
	app := testApp("shop", []choristerv1alpha1.DomainSpec{
		{Name: payments, Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"payments-api"}, Port: 8080}},
		{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{
			{Domain: payments, Services: []string{"payments-api"}, Port: 8080}}},
	}, "", "essential")
	app.Namespace, app.Generation, app.CreationTimestamp = controlPlaneNamespace, 1, metav1.Now()
	app.Spec.Policy.Promotion = choristerv1alpha1.PromotionPolicy{
		RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}
	app.Annotations = map[string]string{opening.Annotation: opening.Note(nil, app, "ann@example.com")}
	olga := testApproverMembership("olga@example.com", "org-admin")
	olga.Name, olga.Spec.Application, olga.Spec.Domain = "olga", app.Name, payments
	olga.Generation, olga.CreationTimestamp, olga.Status.Audited.Generation = 1, metav1.Now(), 1
	olga.Annotations = map[string]string{approval.WrittenAnnotation: approval.WrittenNote(nil, olga, "ann@example.com")}
	req := &choristerv1alpha1.ChoOpeningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-opens-68c6550855", Namespace: controlPlaneNamespace},
		Spec:       opening.Request(app)}
	all := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(req).WithObjects(app, req, olga).Build()
	state, err := approval.StateOf(t.Context(), all, app, req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req.Status.WaitsFor = state.WaitsFor
	if err := all.Status().Update(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	vouch.Use(nil)

	no := func(resource string) error {
		return apierrors.NewForbidden(schema.GroupResource{Resource: resource}, "", errors.New("no access"))
	}
	without := func(apps, memberships bool) client.WithWatch {
		return interceptor.NewClient(all, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption) error {
				if _, is := obj.(*choristerv1alpha1.ChoApplication); is && apps {
					return no("choapplications")
				}
				return c.Get(ctx, key, obj, opts...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, is := list.(*choristerv1alpha1.ChoDomainMembershipList); is && memberships {
					return no("chodomainmemberships")
				}
				return c.List(ctx, list, opts...)
			}})
	}
	names := "These can't approve shop-opens-68c6550855:\n  " + state.Cant[0] + "\n"
	for name, test := range map[string]struct {
		c     client.WithWatch
		names bool
	}{
		"an administrator":                {all, true},
		"a member of any application":     {without(true, true), false},
		"somebody who reads applications": {without(false, true), false},
		"somebody who writes memberships": {without(true, false), false},
	} {
		for _, output := range []string{"table", "json"} {
			out, err := executeCmdAs(test.c, "bob@example.com", "requests", "--app", "shop", "-o", output)
			if err != nil ||
				!strings.Contains(out, "1 because somebody who has a part in what waits wrote the membership after that") {
				t.Fatalf("%s, %s: %v\n%s", name, output, err, out)
			}
			if strings.Contains(out, "olga") != test.names || output == "table" && strings.Contains(out, names) != test.names {
				t.Errorf("%s, %s: got\n%s", name, output, out)
			}
		}
	}
	for _, line := range []string{state.WaitsFor, strings.TrimSpace(names)} {
		if !strings.Contains(string(text), line) {
			t.Errorf("the page doesn't have this:\n%s", line)
		}
	}
}
