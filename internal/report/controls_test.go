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
package report

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/query"
)

func reportForProfile(t *testing.T, profile string) *ComplianceResult {
	t.Helper()
	app := testReportApp("myproduct", profile, []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "restricted"}})
	q := query.NewQuerier(fake.NewClientBuilder().WithScheme(testReportScheme()).Build())
	result, err := ComplianceReport(context.Background(), q, nil, app)
	if err != nil {
		t.Fatalf("ComplianceReport error: %v", err)
	}
	return result
}

func TestSupportedControls_EveryCheckHasAnEntry(t *testing.T) {
	result := reportForProfile(t, "regulated")
	if result.Note != ControlsNote {
		t.Errorf("the report doesn't say what its controls mean: %q", result.Note)
	}
	reported := map[string]bool{}
	for _, check := range result.Checks {
		reported[check.ControlID] = true
		controls, ok := supportedControls[check.ControlID]
		if !ok {
			t.Errorf("check %s has no entry in supportedControls", check.ControlID)
		}
		if len(check.Controls) != len(controls) {
			t.Errorf("check %s: the report names %d controls, the table %d", check.ControlID, len(check.Controls), len(controls))
		}
	}
	for name := range supportedControls {
		if !reported[name] {
			t.Errorf("supportedControls has %s, but the report has no such check", name)
		}
	}
}

func TestComplianceCheckTableReport_Controls(t *testing.T) {
	td := ComplianceCheckTableReport(&ComplianceResult{Checks: []ComplianceCheck{
		{ControlID: "network-default-deny", Controls: supportedControls["network-default-deny"]},
		{ControlID: "spec-enforced"},
	}})
	if got, want := td.Rows[0][3], "SOC 2 CC6.1, CC6.6; ISO 27001 A.8.20, A.8.22; CIS K8s 5.3.2"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := td.Rows[1][3]; got != "none" {
		t.Errorf("a check without controls: got %q, want none", got)
	}
}

// SECURITY_COMPLIANCE.md shows the checks and their controls as the report has them.
func TestSupportedControls_Document(t *testing.T) {
	profiles := map[string]string{}
	for _, profile := range []string{"regulated", "standard", "essential"} {
		for _, check := range reportForProfile(t, profile).Checks {
			profiles[check.ControlID] = map[string]string{
				"essential": "all profiles", "standard": "`standard`, `regulated`", "regulated": "`regulated`",
			}[profile]
		}
	}
	var b strings.Builder
	b.WriteString("| Check | What it looks for | Made for | SOC 2 | ISO 27001 | CIS K8s |\n|---|---|---|---|---|---|\n")
	numbers := func(controls []Control, framework string) string {
		var ids []string
		for _, c := range controls {
			if c.Framework == framework {
				ids = append(ids, c.ID)
			}
		}
		if len(ids) == 0 {
			return "—"
		}
		return strings.Join(ids, ", ")
	}
	titles := map[string]bool{}
	var used []Control
	for _, check := range reportForProfile(t, "regulated").Checks {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n", check.ControlID, check.Description, profiles[check.ControlID],
			numbers(check.Controls, frameworkSOC2), numbers(check.Controls, frameworkISO), numbers(check.Controls, frameworkCIS))
		for _, c := range check.Controls {
			if !titles[c.Framework+c.ID] {
				titles[c.Framework+c.ID] = true
				used = append(used, c)
			}
		}
	}
	for _, framework := range []string{frameworkSOC2, frameworkISO, frameworkCIS} {
		fmt.Fprintf(&b, "\n**%s**\n\n| Number | Title |\n|---|---|\n", framework)
		for _, c := range used {
			if c.Framework == framework {
				fmt.Fprintf(&b, "| %s | %s |\n", c.ID, c.Title)
			}
		}
	}

	doc, err := os.ReadFile("../../SECURITY_COMPLIANCE.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), b.String()) {
		t.Errorf("SECURITY_COMPLIANCE.md differs from the report. Its section on the checks should read:\n%s", b.String())
	}
}
