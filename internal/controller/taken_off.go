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
	"context"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The admission rules keep everybody but chorister from the owner on a namespace. Somebody can still get past them, and
// without that annotation chorister looks at nothing in the namespace of a domain, though it has the application's production in it.
//
//   - If the annotation is gone, chorister puts it back, with an event, as it does with a label. status.namespaceSeals says that
//     this very namespace, by its UID, had it when chorister looked last. Nobody but chorister can write that, so nobody
//     gets a namespace of somebody else into an application that way.
//   - If it names another owner, chorister leaves it: two can say that the namespace is theirs then, and the other one may
//     have begun to work in it. A domain that left the application stays without it too. chorister would delete the
//     namespace next, and somebody may have wanted to keep what is in it.
//   - As long as nobody puts it back, nobody looks. So nothing in there counts as gone, as right again or as what chorister wrote.

// actionSeenAgain says from when to when chorister looked at nothing in the namespace of a domain.
const actionSeenAgain = "NamespaceSeenAgain"

// namespaceParts is what a seal in status.namespaceSeals is for.
func namespaceParts(app *choristerv1alpha1.ChoApplication, domain, uid string) vouch.Parts {
	return vouch.Parts{{"the namespace of a domain", app.Namespace, app.Name, string(app.UID), domain, uid}}
}

// sealNamespaces seals known, which are the namespaces that had the owner at this look or at an earlier one that is sealed.
func sealNamespaces(app *choristerv1alpha1.ChoApplication, known map[string]string) map[string]string {
	seals := map[string]string{}
	for domain, uid := range known {
		if seal := vouch.Seal(namespaceParts(app, domain, uid)); seal != "" {
			seals[domain] = seal
		}
	}
	if len(seals) == 0 {
		return nil
	}
	return seals
}

// isVouched says whether chorister itself noted the namespace of a domain.
func isVouched(app *choristerv1alpha1.ChoApplication, domain string) bool {
	uid := app.Status.NamespaceUIDs[domain]
	return uid != "" && vouch.Good(app.Status.NamespaceSeals[domain], namespaceParts(app, domain, uid))
}

// claimOf is the claim to the namespace of a declared domain. It holds also without the annotation if chorister
// has to put that back.
func claimOf(app *choristerv1alpha1.ChoApplication, domain string) ownership.Claim {
	claim := ownership.ForDomain(app, domain)
	claim.PutsBack = app.DeletionTimestamp.IsZero() && app.Status.Audited != nil && isVouched(app, domain)
	return claim
}

// findOwners puts the owner back on the namespaces of the domains, and completes owners, which are from a cache. It returns the
// namespaces of the application that are still there and in which it may look at nothing.
func (r *ChoApplicationReconciler) findOwners(ctx context.Context, app *choristerv1alpha1.ChoApplication, owners ownership.Owners) (unseen []string, err error) {
	known := maps.Clone(app.Status.NamespaceUIDs)
	for _, domain := range slices.Sorted(maps.Keys(known)) {
		if owners.HasDomain(app, domain) {
			continue
		}
		claim, ns := claimOf(app, domain), &corev1.Namespace{}
		if err := r.live().Get(ctx, client.ObjectKey{Name: claim.Namespace}, ns); client.IgnoreNotFound(err) != nil {
			return nil, err
		}
		if ns.UID != types.UID(known[domain]) || !ns.DeletionTimestamp.IsZero() {
			continue // checkNamespaces says so.
		}
		isDeclared := slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain })
		if claim.PutsBack = claim.PutsBack && isDeclared; claim.Check(ns) != nil {
			unseen = append(unseen, claim.Namespace)
			continue
		}
		if ns.Annotations[ownership.Annotation] != claim.Owner {
			if err := ensureIsolatedNamespace(ctx, r.Client, r.Client, app, claim); err != nil {
				return nil, err
			}
		}
		owners[claim.Namespace] = claim.Owner
	}
	return unseen, nil
}

// letAlone puts on record that the namespace of a domain stays that chorister would delete if it still said whose it is.
// From then on chorister knows nothing about what is in there, so it forgets what was on record without calling it gone.
func (r *ChoApplicationReconciler) letAlone(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain string) error {
	claim, ns := ownership.ForDomain(app, domain), &corev1.Namespace{}
	if err := r.live().Get(ctx, client.ObjectKey{Name: claim.Namespace}, ns); err != nil {
		return client.IgnoreNotFound(err)
	}
	refusal := claim.Check(ns)
	if claim.UID == "" || ns.UID != claim.UID || refusal == nil || !ns.DeletionTimestamp.IsZero() {
		return nil
	}
	event := newAuditEvent(app, reasonNamespaceRefused, auditActorController, auditResultFailure, map[string]string{
		"reason": refusal.Error(), "left": "chorister would delete this namespace, as its domain or the application goes. It leaves it as it is, with all that is in it",
	}, domain, string(ns.UID), "left")
	event.Domain = domain
	if err := writeAudit(ctx, r.Client, r.AuditLogger, app, event); err != nil {
		return err
	}
	rules := networkRulesOf(app)
	for _, known := range []map[string]string{rules.Foreign, rules.Written} {
		maps.DeleteFunc(known, func(key, _ string) bool { return strings.Split(key, "/")[1] == claim.Namespace })
	}
	return nil
}
