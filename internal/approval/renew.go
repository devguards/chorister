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
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

// whoCan is where those who may read the memberships see which ones a request means.
func whoCan(app *choristerv1alpha1.ChoApplication) string {
	text := ". Whoever may read " + app.Name + " and the memberships sees which: chorister requests --app " + app.Name
	if app.Namespace != "" {
		text += " --namespace " + app.Namespace
	}
	return text
}

// toRenew says how many memberships of the application of v make nobody an approver as they are, and what to do with
// them, or returns "". Otherwise people learn that from a refusal when they have done all the rest. which names them.
func toRenew(ctx context.Context, c client.Client, v opening.View, now time.Time) (text string, which []string, err error) {
	memberships, err := readableMemberships(ctx, c, v.App.Namespace)
	if err != nil {
		return "", nil, redact.Errorf("list ChoDomainMemberships: %w", err)
	}
	again, undated := 0, 0
	for i := range memberships {
		m := &memberships[i]
		if m.Spec.Application != v.App.Name || !HasRole(v.InForce.Spec.Policy.Promotion.AllowedRoles, m.Spec.Role) ||
			!m.DeletionTimestamp.IsZero() || m.Spec.ExpiresAt != nil && m.Spec.ExpiresAt.Time.Before(now) {
			continue
		}
		if _, known := writersOf(m, v.Checked); !known {
			again++
			which = append(which, redact.Sprintf("the membership %s of %q: chorister doesn't know who wrote it", m.Name, m.Spec.Identity))
		} else if m.Spec.ExpiresAt == nil && validation.EndRequired(v.InForce, m.Spec.Domain) != "" {
			undated++
			which = append(which, redact.Sprintf("the membership %s of %q has no expiresAt yet", m.Name, m.Spec.Identity))
		}
	}
	slices.Sort(which) // The cache lists them in another order each time.
	if again > 0 {
		text += redact.Sprintf(". Delete the memberships of those who shall approve and make them again if chorister doesn't know who wrote them, which is so for %d", again)
	}
	if undated > 0 {
		text += redact.Sprintf(". Memberships without an expiresAt yet: %d", undated)
	}
	if text != "" {
		text += ". Somebody who doesn't change " + v.App.Name + " has to do that" + whoCan(v.App)
	}
	return text, which, nil
}

// whyTooFew says how many of those who have a role that counts can't approve what waits in the application of v, why,
// and what helps, or returns "" if enough of them can. which names them. missing is how many more it takes for each
// domain, or for "" in any of them. The approvals of those in by count already, and the reasons in said stand there already.
func whyTooFew(ctx context.Context, c client.Client, v opening.View, missing map[string]int, by []string, said []*reason, now time.Time) (text string, which []string, err error) {
	if len(missing) == 0 {
		return "", nil, nil
	}
	memberships, err := readableMemberships(ctx, c, v.App.Namespace)
	if err != nil {
		return "", nil, redact.Errorf("list ChoDomainMemberships: %w", err)
	}
	allowed := v.InForce.Spec.Policy.Promotion.AllowedRoles
	can := map[string][]string{}
	var cant []*reason
	has := func(reasons []*reason, why *reason) bool {
		return slices.ContainsFunc(reasons, func(r *reason) bool { return r.text == why.text })
	}
	for i := range memberships {
		m := &memberships[i]
		if m.Spec.Application != v.App.Name || !HasRole(allowed, m.Spec.Role) || isOneOf(by, m.Spec.Identity) {
			continue
		}
		var why *reason
		concerns := false
		for domain := range missing {
			if domain != "" && m.Spec.Domain != domain && m.Spec.Role != "org-admin" {
				continue
			}
			if !concerns {
				concerns, why = true, whyNot(v, m, now)
			}
			if why == nil && !isOneOf(can[domain], m.Spec.Identity) {
				can[domain] = append(can[domain], m.Spec.Identity)
			}
		}
		if why != nil && !has(cant, why) && !has(said, why) {
			cant = append(cant, why)
		}
	}
	enough := true
	for domain, left := range missing {
		enough = enough && len(can[domain]) >= left
	}
	if enough || len(cant)+len(said) == 0 {
		return "", nil, nil
	}
	for _, why := range slices.Concat(said, cant) {
		which = append(which, why.text)
	}
	slices.Sort(which) // The cache lists them in another order each time.
	if len(cant) > 0 {
		text = ". Too few of those who have the role can approve this: " + kinds(cant)
	}
	return text + ". What helps: somebody who has no part in what waits gives one more person the role (chorister admin member add), " +
		"or deletes one of these memberships and makes it again" + whoCan(v.App), which, nil
}

// whyNot says why m makes nobody an approver of what waits in the application of v at now, or returns nil.
func whyNot(v opening.View, m *choristerv1alpha1.ChoDomainMembership, now time.Time) *reason {
	if opening.IsServiceAccount(m.Spec.Identity) {
		return &reason{isAccount, redact.Sprintf("%q is a service account, and this takes a person", m.Spec.Identity)}
	}
	if no := isAuthor(v, m.Spec.Identity); no != nil {
		return no
	}
	if why := ended(m, now); why != "" {
		return &reason{hasEnded, redact.Sprintf("the membership %s of %q %s", m.Name, m.Spec.Identity, why)}
	}
	if waitsForLog(m) {
		return &reason{isNotLogged, redact.Sprintf("the membership %s of %q gives no role until the audit log has its latest change", m.Name, m.Spec.Identity)}
	}
	_, refused := byAuthor(changedBy(v), m, v.Checked)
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
