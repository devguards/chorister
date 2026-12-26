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
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/validation"
)

// toRenew names the memberships of app that make nobody an approver as they are, and what to do with
// them, or returns "". Otherwise people learn that from a refusal when they have done all the rest.
func toRenew(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, now time.Time) (string, error) {
	memberships, err := readableMemberships(ctx, c, app.Namespace)
	if err != nil {
		return "", fmt.Errorf("list ChoDomainMemberships: %w", err)
	}
	inForce := opening.InForce(app)
	var again, undated []string
	for i := range memberships {
		m := &memberships[i]
		if m.Spec.Application != app.Name || !HasRole(inForce.Spec.Policy.Promotion.AllowedRoles, m.Spec.Role) ||
			!m.DeletionTimestamp.IsZero() || m.Spec.ExpiresAt != nil && m.Spec.ExpiresAt.Time.Before(now) {
			continue
		}
		if _, known := writersOf(m); !known {
			again = append(again, m.Name)
		} else if m.Spec.ExpiresAt == nil && validation.EndRequired(inForce, m.Spec.Domain) != "" {
			undated = append(undated, m.Name)
		}
	}
	slices.Sort(again) // The cache lists them in another order each time, and the status would change with it.
	slices.Sort(undated)
	text := ""
	if len(again) > 0 {
		text += ". Delete the memberships of those who shall approve and make them again if they are among these, because chorister doesn't know who wrote them: " + some(again)
	}
	if len(undated) > 0 {
		text += ". These have no expiresAt yet: " + some(undated)
	}
	if text != "" {
		text += ". Somebody who doesn't change " + app.Name + " has to do that"
	}
	return text, nil
}

// endedOnes says why the memberships that identity has in the application of req give no role at now, or
// returns "". It goes behind a refusal, so an error here doesn't matter.
func endedOnes(ctx context.Context, c client.Client, req *choristerv1alpha1.ChoOpeningRequest, identity string, now time.Time) string {
	memberships, err := readableMemberships(ctx, c, req.Namespace)
	if err != nil {
		return ""
	}
	var text strings.Builder
	for i := range memberships {
		m := &memberships[i]
		if m.Spec.Application != req.Spec.Application || m.Spec.Identity != identity {
			continue
		}
		if why := ended(m, now); why != "" {
			text.WriteString(". The membership " + m.Name + " " + why)
		}
	}
	return text.String()
}

// some names the first of names, and how many more there are.
func some(names []string) string {
	const most = 10
	if len(names) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
	}
	return strings.Join(names, ", ")
}
