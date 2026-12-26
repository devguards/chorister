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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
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
