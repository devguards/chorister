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
	"os"
	"slices"
	"strings"
	"testing"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Somebody decides by docs/reference/roles.md whom to give which role. It says what chorister gives.
func TestPageAboutRoles(t *testing.T) {
	page, err := os.ReadFile("../../docs/reference/roles.md")
	if err != nil {
		t.Fatal(err)
	}
	var roles []string // of the table that a line is in
	checked := 0
	for line := range strings.SplitSeq(string(page), "\n") {
		cells := strings.Split(line, "|")
		for i := range cells {
			cells[i] = strings.Trim(cells[i], " `")
		}
		if len(cells) > 6 && cells[2] == roleViewer {
			roles = cells[2:6]
		}
		if len(cells) < 7 || len(roles) != 4 {
			continue
		}
		for i, role := range roles {
			says := cells[i+2]
			switch cells[1] {
			case "Rights in the own sandbox":
				if is := roleToClusterRole(role); says != is {
					t.Errorf("the page says that a %s has %q in the own sandbox, and it is %q", role, says, is)
				}
			case "Ask for a promotion":
				membership := &choristerv1alpha1.ChoDomainMembership{}
				membership.Spec.Role = role
				given := promotionRole(membership, nil, nil)
				asks := given != nil && slices.Contains(given.Rules[0].Verbs, "create")
				if (says == "yes") != asks {
					t.Errorf("the page says %q about whether a %s may ask for a promotion, and it is %t", says, role, asks)
				}
			default:
				continue
			}
			checked++
		}
	}
	if checked != 8 {
		t.Errorf("found %d of 8 cells: does this test still see the tables?", checked)
	}
}
