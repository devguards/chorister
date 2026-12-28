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

package evidence

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// Loki is down, and somebody changes something in production that is right again before Loki is back. Only the status of the object tells of it.
func TestEventsThatOnlyAStatusHasAreNamed(t *testing.T) {
	event := func(minute int, action, resource string, details ...string) audit.Event {
		e := logged("eve@example.com", action, resource, details...)
		e.Timestamp = time.Date(2026, 5, 1, 11, minute, 0, 5000, time.UTC)
		return e
	}
	long := strings.Repeat("spec.template.spec.containers[api].image, ", 200)
	altered := event(1, "AlteredObjectFound", appShop, "altered", "Deployment shop-web/api", "found", long)
	inLog := event(2, "AlteredObjectGone", appShop, "altered", "Service shop-web/api")
	ofAnother := event(3, "MonitoringGuestFound", "ChoCluster/default", "guest", "Pod cho-monitoring/x")
	ofAnother.Application = "bank"
	in := func(events ...audit.Event) *choristerv1alpha1.AuditedState {
		state := &choristerv1alpha1.AuditedState{}
		for _, e := range events {
			state.Pending = append(state.Pending, audit.Pack(e))
		}
		return state
	}
	named := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "cho-system"} }
	about := choristerv1alpha1.ChoDomainMembershipSpec{Application: shop, Domain: web, Identity: "ada@example.com", Role: "viewer"}
	mine := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: named("ada"), Spec: about}
	mine.Status.Audited = &choristerv1alpha1.AuditedState{Repeated: map[string]choristerv1alpha1.RepeatedChange{
		"a": {Held: audit.Pack(event(5, "RoleBindingAltered", "ChoDomainMembership/ada"))}, "b": {}}}
	theirs := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: named("zoe"), Spec: about}
	theirs.Spec.Application, theirs.Status.Audited = "bank", in(event(6, "RoleBindingAltered", "ChoDomainMembership/zoe"))
	sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: named("try"), Spec: choristerv1alpha1.ChoSandboxSpec{Application: shop, Domain: web}}
	sandbox.Status.Audited = &choristerv1alpha1.AuditedState{Pending: []string{"gz:no"}}
	request := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: named("now"), Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: shop, Domain: web}}
	request.Status.Audited = in(event(7, "PromotionApproved", "ChoPromotionRequest/now"))
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	cluster.Status.Audited = in(event(8, "AdmissionRulesMissing", "ChoCluster/default", "problems", "x"), event(9, "MonitoringGuestFound", "ChoCluster/default", "guest", "Pod cho-monitoring/y"), ofAnother)

	b := collect(t, nil, func(app *choristerv1alpha1.ChoApplication) []client.Object {
		app.Status.Audited = in(altered, inLog)
		app.Status.Rules = &choristerv1alpha1.NetworkRules{Repeated: map[string]choristerv1alpha1.RepeatedChange{"c": {Held: audit.Pack(event(4, "NetworkPolicyRepaired", appShop, "repeated", "57 times since 2026-05-01T10:50:00Z"))}}}
		return []client.Object{mine, theirs, sandbox, request, cluster}
	})
	got := &declared{}
	if err := json.Unmarshal(b.Files[applicationFile], got); err != nil {
		t.Fatal(err)
	}
	if len(got.NotLogged) == 0 || got.NotLogged[0].Event == nil || got.NotLogged[0].Event.Actor != altered.Actor || !got.NotLogged[0].Event.Timestamp.Equal(altered.Timestamp) ||
		!strings.HasPrefix(got.NotLogged[0].Event.Details["found"], "spec.template.spec.containers[api].image") {
		t.Errorf("want all that the event says, also a long one: %+v", got.NotLogged)
	}
	lines := func(log *audit.Excerpt) (all []string) {
		for _, one := range foundIn(log, &content{declared: got}).unknown {
			if one.title == notLoggedTitle {
				text, _, _ := strings.Cut(one.detail, ". chorister")
				all = append(all, text)
			}
		}
		return all
	}
	want := []string{
		"ChoApplication cho-system/shop: 2 events are in its status, and not in the audit log of this bundle: AlteredObjectFound about Deployment shop-web/api at 2026-05-01 11:01:00 and NetworkPolicyRepaired about ChoApplication/shop at 2026-05-01 11:04:00 (57 times since 2026-05-01T10:50:00Z)",
		"ChoCluster default: 1 event is in its status, and not in the audit log of this bundle: MonitoringGuestFound about Pod cho-monitoring/y at 2026-05-01 11:09:00",
		"ChoDomainMembership cho-system/ada: 1 event is in its status, and not in the audit log of this bundle: RoleBindingAltered about ChoDomainMembership/ada at 2026-05-01 11:05:00",
		"ChoPromotionRequest cho-system/now: 1 event is in its status, and not in the audit log of this bundle: PromotionApproved about ChoPromotionRequest/now at 2026-05-01 11:07:00",
		"ChoSandbox cho-system/try: 1 event is in its status, and not in the audit log of this bundle: one that nobody can read",
	}
	log := events(inLog.Timestamp, inLog)
	if all := lines(log); len(all) != len(want) || slices.ContainsFunc(want, func(text string) bool {
		return !slices.ContainsFunc(all, func(line string) bool { return strings.HasPrefix(line, text) })
	}) {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(all, "\n"), strings.Join(want, "\n"))
	}
	if summary := string(b.Files[SummaryFile]); strings.Contains(summary, "eve@example.com") {
		t.Error("nothing here shows that chorister wrote these events, so the summary may name nobody for them")
	}
}
