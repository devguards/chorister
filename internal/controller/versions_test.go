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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
	"github.com/chorister-dev/chorister/internal/vouch/vouchtest"
)

// What earlier versions of chorister sealed stays good, see vouchtest.
func TestSealsFromBefore(t *testing.T) {
	app := func(uid types.UID) *choristerv1alpha1.ChoApplication {
		return &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{UID: uid}}
	}
	type event struct {
		UID  types.UID `json:"uid"`
		Line string    `json:"line"`
		Seal string    `json:"seal"`
	}
	vouchtest.Keeps(t, "pending-event", event{},
		func(e *event) string { e.Seal = vouch.Seal(pendingParts(app(e.UID), e.Line)); return e.Seal },
		func(e *event) bool { return vouch.Good(e.Seal, pendingParts(app(e.UID), e.Line)) })
	vouchtest.Keeps(t, "held-event", event{},
		func(e *event) string { e.Seal = vouch.Seal(heldParts(app(e.UID), e.Line)); return e.Seal },
		func(e *event) bool { return vouch.Good(e.Seal, heldParts(app(e.UID), e.Line)) })

	type namespace struct {
		App    metav1.ObjectMeta `json:"app"`
		Domain string            `json:"domain"`
		UID    string            `json:"uid"`
		Seal   string            `json:"seal"`
	}
	vouchtest.Keeps(t, "domain-namespace", namespace{},
		func(n *namespace) string {
			n.Seal = vouch.Seal(namespaceParts(&choristerv1alpha1.ChoApplication{ObjectMeta: n.App}, n.Domain, n.UID))
			return n.Seal
		},
		func(n *namespace) bool {
			return vouch.Good(n.Seal, namespaceParts(&choristerv1alpha1.ChoApplication{ObjectMeta: n.App}, n.Domain, n.UID))
		})

	vouchtest.Keeps(t, "sandbox-editors", choristerv1alpha1.ChoSandbox{},
		func(s *choristerv1alpha1.ChoSandbox) string { sealEditors(s); return s.Status.EditorsSeal }, editorsSealed)

	type password struct {
		Secret  metav1.ObjectMeta `json:"secret"`
		Changed string            `json:"changed"`
		Who     string            `json:"who"`
		Seal    string            `json:"seal"`
	}
	vouchtest.Keeps(t, "password-asked-by", password{},
		func(p *password) string {
			p.Seal = vouch.Seal(passwordAskerParts(&corev1.Secret{ObjectMeta: p.Secret}, p.Changed, p.Who))
			return p.Seal
		},
		func(p *password) bool {
			return vouch.Good(p.Seal, passwordAskerParts(&corev1.Secret{ObjectMeta: p.Secret}, p.Changed, p.Who))
		})
	type promoted struct {
		Network choristerv1alpha1.ChoNetwork `json:"network"`
		Note    map[string]string            `json:"note"`
		Seal    string                       `json:"seal"`
	}
	vouchtest.Keeps(t, "promotion-of-a-network", promoted{},
		func(p *promoted) string {
			p.Seal = vouch.Seal(promotionNoteParts(&p.Network, p.Note))
			return p.Seal
		},
		func(p *promoted) bool { return vouch.Good(p.Seal, promotionNoteParts(&p.Network, p.Note)) })

	type noted struct {
		UID  types.UID   `json:"uid"`
		Key  string      `json:"key"`
		Note putBackNote `json:"note"`
	}
	parts := func(n *noted) vouch.Parts { return (&ruleKeeper{obj: app(n.UID)}).putBackParts(n.Key, n.Note) }
	vouchtest.Keeps(t, "put-back", noted{},
		func(n *noted) string { n.Note.Seal = vouch.Seal(parts(n)); return n.Note.Seal },
		func(n *noted) bool { return vouch.Good(n.Note.Seal, parts(n)) })
}
