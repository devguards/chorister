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
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/vouch"
	"github.com/chorister-dev/chorister/internal/vouch/vouchtest"
)

// chorister can give access long after somebody asked for it, and the log says then who that was.
func TestNobodyElseWritesWhoAskedForAccess(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	member := &v1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "m", UID: "uid", Generation: 1}}
	member.Annotations = map[string]string{edits.Annotation: edits.Encode(member, []edits.Edit{{Seq: 1, User: "ann x", What: edits.Spec, Generation: 1}})}
	fact := askedBy(member)
	member.Annotations = nil
	for name, tt := range map[string]struct {
		fact       string
		generation int64
		want       string
	}{
		"as chorister wrote it":    {fact, 1, "ann x"},
		"without a seal":           {askedFact + "ann", 1, auditActorUnknown},
		"another name":             {askedFact + "bob" + fact[len(askedFact+"ann x"):], 1, auditActorUnknown},
		"the one of an older edit": {fact, 2, auditActorUnknown},
	} {
		member.Generation = tt.generation
		member.Status.Audited = &v1.AuditedState{Generation: tt.generation, Facts: []string{tt.fact}}
		if got := asker(member); got != tt.want {
			t.Errorf("%s: %q asked for it, want %q", name, got, tt.want)
		}
	}
	vouchtest.Keeps(t, "asked-by", v1.ChoDomainMembership{Status: v1.ChoDomainMembershipStatus{Audited: &v1.AuditedState{}}},
		func(m *v1.ChoDomainMembership) string {
			m.DeletionTimestamp = nil
			m.Status.Audited.Generation, m.Status.Audited.Facts = m.Generation, nil
			seal := vouch.Seal(askedParts(m, m.Name))
			m.Status.Audited.Facts = []string{askedFact + m.Name + " " + seal}
			return seal
		},
		func(m *v1.ChoDomainMembership) bool { return asker(m) == m.Name })
}

// Whose password works, and who asked for the promotion that changed the network, are on a Secret and on the ChoNetwork.
func TestNobodyElseWritesWhoAskedForAPasswordOrAPromotion(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "login", Annotations: map[string]string{passwordChangedAnnotation: "today"}}}
	notePasswordAsker(secret, "today", "ann x")
	note := secret.Annotations[passwordAskedByAnnotation]
	for name, tt := range map[string]struct{ note, changed, who, claimed string }{
		"as chorister wrote it":  {note, "today", "ann x", ""},
		"nobody asked":           {"", "today", "", ""},
		"without a seal":         {"bob", "today", auditActorUnknown, "bob"},
		"another name":           {strings.Replace(note, "ann x", "bob", 1), "today", auditActorUnknown, strings.Replace(note, "ann x", "bob", 1)},
		"about another password": {note, "tomorrow", auditActorUnknown, note},
	} {
		secret.Annotations = map[string]string{passwordChangedAnnotation: tt.changed, passwordAskedByAnnotation: tt.note}
		if who, claimed := passwordAsker(secret); who != tt.who || claimed != tt.claimed {
			t.Errorf("%s: %q asked for it and %q is claimed, want %q and %q", name, who, claimed, tt.who, tt.claimed)
		}
	}

	pr := &v1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "p"}, Spec: v1.ChoPromotionRequestSpec{RequestedBy: "ann"}}
	pr.Annotations = map[string]string{approval.AskedAnnotation: approval.AskedNote(pr, "ann")}
	pr.Status.Approvals = []v1.PromotionApproval{{Approver: "olga"}}
	network := &v1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "ways"}}
	notePromotion(network, pr, false)
	network.Generation = 1
	good := map[string]string{}
	addPromotion(network, auditActorController, good)
	if want := map[string]string{"promotion": "cho-system/p", "requestedBy": "ann", "approvedBy": "olga"}; !maps.Equal(good, want) {
		t.Errorf("as chorister wrote it: %v, want %v", good, want)
	}
	network.Annotations[promotionAnnotation] = strings.Replace(network.Annotations[promotionAnnotation], "ann", "bob", 1)
	forged := map[string]string{}
	addPromotion(network, auditActorController, forged)
	if forged["requestedBy"] != auditActorUnknown || forged["approvedBy"] != auditActorUnknown || forged["promotion"] != auditActorUnknown ||
		forged[claimedDetail] != "promotion cho-system/p, requested by bob, approved by olga" || forged["promotionUnknown"] == "" {
		t.Errorf("another name: %v", forged)
	}
}

// The note on a ChoNetwork names the people of one change. With an old one, or with the one that is still there from
// the last promotion, somebody who has chorister's account would change production in their names.
func TestANoteOfAPromotionIsAboutOneChangeOfTheNetwork(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	pr := &v1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "p"}, Spec: v1.ChoPromotionRequestSpec{RequestedBy: "ann"}}
	pr.Annotations = map[string]string{approval.AskedAnnotation: approval.AskedNote(pr, "ann")}
	pr.Status.Approvals = []v1.PromotionApproval{{Approver: "olga"}}
	now := metav1.Now()
	made := func(change func(n *v1.ChoNetwork)) *v1.ChoNetwork {
		n := &v1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "ways"}, Spec: v1.ChoNetworkSpec{Application: "shop", Domain: "pay"}}
		notePromotion(n, pr, false)
		n.UID, n.Generation, n.CreationTimestamp = "ways-1", 1, now
		change(n)
		return n
	}
	updated := func(change func(n *v1.ChoNetwork)) *v1.ChoNetwork {
		n := made(func(*v1.ChoNetwork) {})
		n.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
		notePromotion(n, pr, false)
		n.Generation = 2
		change(n)
		return n
	}
	deleted := func(change func(n *v1.ChoNetwork)) *v1.ChoNetwork {
		n := updated(func(*v1.ChoNetwork) {})
		notePromotion(n, pr, true)
		n.Generation, n.DeletionTimestamp = 3, &now
		change(n)
		return n
	}
	nothing := func(*v1.ChoNetwork) {}
	for name, tt := range map[string]struct {
		network *v1.ChoNetwork
		counts  bool
	}{
		"made":                            {made(nothing), true},
		"made, and changed since":         {made(func(n *v1.ChoNetwork) { n.Generation = 2 }), false},
		"made, on a later one":            {made(func(n *v1.ChoNetwork) { n.CreationTimestamp = metav1.NewTime(now.Add(time.Hour)) }), false},
		"made with something else in it":  {made(func(n *v1.ChoNetwork) { n.Spec.Egress = &v1.NetworkEgressSpec{Allowlist: []string{"a.example"}} }), false},
		"made, and deleted since":         {made(func(n *v1.ChoNetwork) { n.Generation, n.DeletionTimestamp = 2, &now }), false},
		"changed":                         {updated(nothing), true},
		"changed, and once more since":    {updated(func(n *v1.ChoNetwork) { n.Generation = 3 }), false},
		"changed, on another one":         {updated(func(n *v1.ChoNetwork) { n.UID = "ways-2" }), false},
		"changed, and deleted since":      {updated(func(n *v1.ChoNetwork) { n.Generation, n.DeletionTimestamp = 3, &now }), false},
		"deleted":                         {deleted(nothing), true},
		"to be deleted, but changed":      {deleted(func(n *v1.ChoNetwork) { n.Generation, n.DeletionTimestamp = 2, nil }), false},
		"to be deleted, and later it was": {deleted(func(n *v1.ChoNetwork) { n.DeletionTimestamp = &metav1.Time{Time: now.Add(time.Hour)} }), false},
	} {
		details := map[string]string{}
		addPromotion(tt.network, auditActorController, details)
		want := map[string]string{"promotion": "cho-system/p", "requestedBy": "ann", "approvedBy": "olga"}
		if !tt.counts {
			want = map[string]string{"promotion": auditActorUnknown, "requestedBy": auditActorUnknown, "approvedBy": auditActorUnknown,
				claimedDetail: "promotion cho-system/p, requested by ann, approved by olga", "promotionUnknown": details["promotionUnknown"]}
			if !strings.Contains(details["promotionUnknown"], "another change") {
				t.Errorf("%s: it says %q", name, details["promotionUnknown"])
			}
		}
		if !maps.Equal(details, want) {
			t.Errorf("%s: %v, want %v", name, details, want)
		}
	}

	// A version of chorister before this didn't note which change it was.
	before := updated(nothing)
	note := map[string]string{"promotion": "cho-system/p", "requestedBy": "ann", "approvedBy": "olga"}
	note[noteSeal] = vouch.Seal(promotionNoteParts(before, note)[:1])
	text, _ := json.Marshal(note)
	before.Annotations[promotionAnnotation] = string(text)
	details := map[string]string{}
	addPromotion(before, auditActorController, details)
	if details["requestedBy"] != auditActorUnknown || !strings.Contains(details["promotionUnknown"], "an earlier version of chorister") {
		t.Errorf("from an earlier version: %v", details)
	}
}

// Who deletes something in production is in the status of the application, where somebody can write another name.
func TestNobodyElseWritesWhoDeletedInProduction(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := &v1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", UID: "shop"}}
	forged := v1.ProductionDeletion{UID: "claim", Object: "PersistentVolumeClaim/shop-pay/data", User: garbageCollector, At: metav1.Now()}
	app.Status.Deletions = []v1.ProductionDeletion{forged}
	details := map[string]string{}
	if got := destroyer(app, "claim", nil, nil, details); got != auditActorUnknown || details[claimedDetail] != garbageCollector || details[actorUnknownDetail] == actorNotAskedReason {
		t.Errorf("a note without a seal: deleted by %q, %v", got, details)
	}
	noted := forged
	noted.User = "ann"
	edits.SealProduction(app, &noted)
	app.Status.Deletions = []v1.ProductionDeletion{noted, forged}
	details = map[string]string{}
	if got := destroyer(app, "claim", nil, nil, details); got != "ann" || details["alsoAskedToDelete"] != "" {
		t.Errorf("both: deleted by %q, %v", got, details)
	}
	other := app.DeepCopy()
	other.UID = "bank"
	if got := destroyer(other, "claim", nil, nil, map[string]string{}); got != auditActorUnknown {
		t.Errorf("the note of another application: deleted by %q", got)
	}
}
