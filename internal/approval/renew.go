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

// whyTooFew says why those who have a role that counts can't approve what waits in app, and what helps, or
// returns "" if enough of them can. missing is how many more it takes for each domain, or for "" in any of
// them. The approvals of those in by count already, and the reasons in said stand there already.
func whyTooFew(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, missing map[string]int, by, said []string, now time.Time) (string, error) {
	if len(missing) == 0 {
		return "", nil
	}
	memberships, err := readableMemberships(ctx, c, app.Namespace)
	if err != nil {
		return "", fmt.Errorf("list ChoDomainMemberships: %w", err)
	}
	// The cache lists them in another order each time, and the status would change with it.
	slices.SortFunc(memberships, func(a, b choristerv1alpha1.ChoDomainMembership) int { return strings.Compare(a.Name, b.Name) })
	allowed := opening.InForce(app).Spec.Policy.Promotion.AllowedRoles
	can := map[string][]string{}
	var cant []string
	for i := range memberships {
		m := &memberships[i]
		if m.Spec.Application != app.Name || !HasRole(allowed, m.Spec.Role) || isOneOf(by, m.Spec.Identity) {
			continue
		}
		var why error
		concerns := false
		for domain := range missing {
			if domain != "" && m.Spec.Domain != domain && m.Spec.Role != "org-admin" {
				continue
			}
			if !concerns {
				concerns, why = true, whyNot(app, m, now)
			}
			if why == nil && !isOneOf(can[domain], m.Spec.Identity) {
				can[domain] = append(can[domain], m.Spec.Identity)
			}
		}
		if why != nil && !slices.Contains(cant, why.Error()) && !slices.Contains(said, why.Error()) {
			cant = append(cant, why.Error())
		}
	}
	enough := true
	for domain, left := range missing {
		enough = enough && len(can[domain]) >= left
	}
	if enough || len(cant)+len(said) == 0 {
		return "", nil
	}
	text := ""
	if len(cant) > 0 {
		text = ". Too few of those who have the role can approve this: " + someOf(cant, "; ")
	}
	authors, _ := opening.Authors(app)
	return text + ". What helps: somebody other than " + some(authors) + " gives one more person the role (chorister admin member add), or deletes a membership named here and makes it again", nil
}

// whyNot says why m makes nobody an approver of what waits in app at now, or returns nil.
func whyNot(app *choristerv1alpha1.ChoApplication, m *choristerv1alpha1.ChoDomainMembership, now time.Time) error {
	if opening.IsServiceAccount(m.Spec.Identity) {
		return fmt.Errorf("%q is a service account, and this takes a person", m.Spec.Identity)
	}
	if err := NotAuthor(app, m.Spec.Identity); err != nil {
		return err
	}
	if why := ended(m, now); why != "" {
		return fmt.Errorf("the membership %s of %q %s", m.Name, m.Spec.Identity, why)
	}
	if waitsForLog(m) {
		return fmt.Errorf("the membership %s of %q gives no role until the audit log has its latest change", m.Name, m.Spec.Identity)
	}
	_, refused := byAuthor(changedBy(app), m)
	return refused
}

// whyNone says why those memberships in namespace that are about somebody give them no role at now, or
// returns "". logged tells whether the audit log has to know them. It goes behind a refusal, so an error
// here doesn't matter.
func whyNone(ctx context.Context, c client.Client, namespace string, about func(*choristerv1alpha1.ChoDomainMembership) bool, logged bool, now time.Time) string {
	memberships, err := readableMemberships(ctx, c, namespace)
	if err != nil {
		return ""
	}
	var text strings.Builder
	for i := range memberships {
		m := &memberships[i]
		if !about(m) {
			continue
		}
		if why := ended(m, now); why != "" {
			text.WriteString(". The membership " + m.Name + " " + why)
		} else if logged && waitsForLog(m) {
			text.WriteString(". The membership " + m.Name + " gives no role until the audit log has its latest change")
		}
	}
	return text.String()
}

// WhyNoRole says what became of the memberships that could let identity decide about pr, to put behind a
// refusal, or returns "".
func WhyNoRole(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity string, approves bool, now time.Time) string {
	return whyNone(ctx, c, pr.Namespace, func(m *choristerv1alpha1.ChoDomainMembership) bool { return isFor(m, pr, identity) }, approves, now)
}

// some names the first of names, and how many more there are.
func some(names []string) string { return someOf(names, ", ") }

func someOf(names []string, between string) string {
	const most = 10
	if len(names) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most], between), len(names)-most)
	}
	return strings.Join(names, between)
}
