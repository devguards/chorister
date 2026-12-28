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

package pages

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/query"
)

// Whatever a request can be in, somebody can look for.
func TestTheFilterHasEveryPhase(t *testing.T) {
	data, err := os.ReadFile("../../../config/crd/bases/chorister.dev_chopromotionrequests.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var kind apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &kind); err != nil {
		t.Fatal(err)
	}
	values := kind.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["status"].Properties["phase"].Enum
	phases := make([]string, 0, len(values))
	for _, value := range values {
		var phase string
		if err := yaml.Unmarshal(value.Raw, &phase); err != nil {
			t.Fatal(err)
		}
		phases = append(phases, phase)
	}
	if !slices.Contains(phases, "Replaced") {
		t.Fatalf("read the wrong field: %q", phases)
	}
	for _, phase := range phases {
		var page bytes.Buffer
		if err := PromotionsPage(nil, query.PromotionFilter{Status: phase}, nil).Render(t.Context(), &page); err != nil {
			t.Fatal(err)
		}
		if want := `<option value="` + phase + `" selected>`; !bytes.Contains(page.Bytes(), []byte(want)) {
			t.Errorf("the filter lacks %s", want)
		}
	}
}

// Who approves on the page has to see what the programs may reach in other domains, and which ones.
func TestThePageShowsTheWaysOfARequest(t *testing.T) {
	ways := []string{"may reach api in domain auth, port 8080: ChoCompute cart of domain web",
		"may reach main in domain pay of application bank, port 5432: all programs of domain web"}
	var page bytes.Buffer
	if err := PromotionsPage([]query.PromotionInfo{{Name: "shop-web-x", Content: &choristerv1alpha1.PromotionContent{Ways: ways}}},
		query.PromotionFilter{}, nil).Render(t.Context(), &page); err != nil {
		t.Fatal(err)
	}
	for _, way := range ways {
		if !bytes.Contains(page.Bytes(), []byte(">"+way+"<")) {
			t.Errorf("the page lacks %q", way)
		}
	}
}

// Those who changed the sandbox can't approve, so whoever decides on the page has to see who they are.
func TestThePageShowsWhoChangedTheSandbox(t *testing.T) {
	for want, content := range map[string]*choristerv1alpha1.PromotionContent{
		">Changed the sandbox: bob@example.com, unknown<": {Editors: []choristerv1alpha1.ContentEditor{{User: "bob@example.com"}, {User: choristerv1alpha1.UnknownEditor}}},
		"": {},
	} {
		var page bytes.Buffer
		if err := PromotionsPage([]query.PromotionInfo{{Name: "shop-web-x", RequestedBy: "dana@example.com", Content: content}}, query.PromotionFilter{}, nil).Render(t.Context(), &page); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(page.Bytes(), []byte(want)) || want == "" && bytes.Contains(page.Bytes(), []byte("Changed the sandbox")) {
			t.Errorf("the page should have %q:\n%s", want, page.String())
		}
	}
}

// Somebody asks for less protection, and nobody approved it yet: then the old rules still count.
func TestThePageOfAnApplicationShowsWhatCounts(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system", Generation: 2},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Policy:  choristerv1alpha1.ApplicationPolicy{Compliance: "regulated", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"org-admin"}}},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "data", Sensitivity: "restricted"}, {Name: "web", Sensitivity: "confidential"}},
		},
	}
	app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(app).Text(), Generation: 1}
	app.Spec.Policy.Compliance, app.Spec.Policy.Promotion.RequiredApprovers = "standard", 1
	app.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "to-books", Target: "books", TargetDomain: "data", Port: 8080, Consumers: []string{"web"}}}
	app.Spec.Domains[0].Sensitivity = "confidential"
	show := func() string {
		var page bytes.Buffer
		if err := AppDetailPage(app, nil).Render(t.Context(), &page); err != nil {
			t.Fatal(err)
		}
		return page.String()
	}
	page := show()
	for _, want := range []string{"Waits for approval, so it is closed", "may reach books/data on port 8080", "chorister requests --app shop", `<div class="font-semibold">2</div>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "Cross-App Links") {
		t.Error("the page shows a link that nobody approved as if it were there")
	}
	app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(app).Text(), Generation: 2}
	if page = show(); strings.Contains(page, "Waits for approval") || !strings.Contains(page, "Cross-App Links (1)") {
		t.Error("the page doesn't show what was approved")
	}
	var list bytes.Buffer
	app.Spec.Policy.Compliance = "essential"
	if err := AppsPage([]choristerv1alpha1.ChoApplication{*app}, nil).Render(t.Context(), &list); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(list.String(), "standard") {
		t.Error("the list shows what nobody approved")
	}
}

// Who approves on the page has to see that a database begins with old data, from which backup, and as of when.
func TestThePageShowsWhatARequestRestores(t *testing.T) {
	at := metav1.Date(2026, 12, 26, 14, 30, 0, 0, time.UTC)
	content := &choristerv1alpha1.PromotionContent{
		RestorePoints: []choristerv1alpha1.RestorePoint{{Database: "main", Path: "s3://safe/x", Time: at, Backup: "base_1", CompletedAt: &at}},
		Changes: []choristerv1alpha1.ComponentChange{{Kind: "ChoDatabase", Name: "other",
			Fields: []choristerv1alpha1.FieldChange{{Path: "restoreFrom", To: `"s3://safe/y"`}}}}}
	var page bytes.Buffer
	if err := PromotionsPage([]query.PromotionInfo{{Name: "shop-pay-x", Content: content}}, query.PromotionFilter{}, nil).Render(t.Context(), &page); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ChoDatabase/main begins as it was at 2026-12-26T14:30:00Z with the backup s3://safe/x (from base_1, complete since 2026-12-26T14:30:00Z)",
		"ChoDatabase/other begins with the backup s3://safe/y"} {
		if !bytes.Contains(page.Bytes(), []byte(">"+want+"<")) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

// Approvers have to know that nothing goes into production yet, and why.
func TestThePageShowsThatNodesDontEncrypt(t *testing.T) {
	pr := &choristerv1alpha1.ChoPromotionRequest{}
	pr.Status.Phase, pr.Status.Content = "Pending", &choristerv1alpha1.PromotionContent{}
	pr.Status.Conditions = []metav1.Condition{{Type: "TrafficEncrypted", Status: metav1.ConditionFalse, Message: "it begins only when every node encrypts"}}
	var out strings.Builder
	info := query.PromotionInfo{Phase: "Pending", Content: pr.Status.Content, InClear: query.PromotionInClear(pr)}
	if err := promotionRow(info).Render(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "it begins only when every node encrypts") {
		t.Errorf("the page doesn't say it:\n%s", out.String())
	}
}
