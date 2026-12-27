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
	"context"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

// The log can lack the event that something next to the audit log is gone. The bundle has what the ChoCluster says, so nothing is
// called wrong now that isn't there, and what is there is named also without an event.
func TestWhatIsNextToTheAuditLogNow(t *testing.T) {
	const cluster = "ChoCluster/default"
	const part = "Somebody changed what the audit log and the metrics are stored or read with"
	const guest, own, content = "Something next to the audit log and the metrics that is not from chorister",
		"A network policy that is not from chorister", "The content of an object changed, and nobody edited it"
	log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop),
		audit.AsLogged(logged("unknown", "MonitoringGuestFound", cluster, ofGuest, "CiliumNetworkPolicy "+redact.Item(`cho-monitoring/token:"`), "found", "{}")),
		logged("unknown", "MonitoringPartAltered", cluster, ofPart, "Deployment cho-monitoring/loki", "found", "{}"),
		logged("unknown", "ForeignNetworkPolicyFound", cluster, ofPolicy, "NetworkPolicy cho-monitoring/loki", "found", "{}"),
		logged("unknown", "SpecChangedWithoutEdit", cluster, ofObject, "ChoCluster default", "changed", "dns"))
	there := &clusterNow{Guests: []string{`CiliumNetworkPolicy cho-monitoring/token:"`}, Policies: []string{"NetworkPolicy cho-monitoring/loki"},
		Parts: []string{"Deployment cho-monitoring/loki"}, Unedited: []string{"ChoCluster default"}}
	for name, c := range map[string]struct {
		now         *clusterNow
		holds, over []string
	}{
		"a bundle of an older version": {nil, []string{guest, own, part, content}, nil},
		"all is there":                 {there, []string{guest, own, part, content}, nil},
		"nothing is there any more":    {&clusterNow{Guests: []string{}, Policies: []string{}, Parts: []string{}, Unedited: []string{}}, nil, []string{guest, own, part, content}},
		"nobody knows about one":       {&clusterNow{Guests: []string{}, Unedited: []string{}}, []string{own, part}, []string{guest, content}},
	} {
		t.Run(name, func(t *testing.T) {
			cluster := foreign()
			cluster.declared.Cluster = c.now
			f := foundIn(log, cluster)
			for _, title := range c.holds {
				if !named(f.holds, title, "") || named(f.ended, title, "") {
					t.Errorf("%s: want it now and only once, got %+v and %+v", title, f.holds, f.ended)
				}
			}
			for _, title := range c.over {
				if named(f.holds, title, "") || !named(f.ended, title, "It was over when this was collected, and no event says when it ended") {
					t.Errorf("%s: want it to be over, got %+v", title, f.holds)
				}
			}
		})
	}
	now := foreign()
	now.declared.Cluster = there
	if f := foundIn(chainOf(t, 200, logged(ada, actionApplicationCreated, appShop)), now); !named(f.holds, guest, "No event in the bundle says since when") ||
		!named(f.holds, part, "No event in the bundle says since when") {
		t.Errorf("want what is there and in no event, got %+v", f.holds)
	}
}

func TestCollectWhatTheClusterSaysNow(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	collect := func() *clusterNow {
		return collectCluster(context.Background(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster).Build())
	}
	if now := collect(); now != nil {
		t.Errorf("chorister hasn't looked yet, so nobody knows: %+v", now)
	}
	cluster.Status.Audited = &choristerv1alpha1.AuditedState{Facts: []string{"other", compiler.GuestFact + "CiliumNetworkPolicy/cho-monitoring/mine 4.a.b", compiler.GuestFact + "Pods of Deployment/cho-monitoring/mine 4.a.b"}, Unedited: map[string]string{"dns": "x"}}
	now := collect()
	if now == nil || now.Policies != nil || now.Parts != nil || !slices.Equal(now.Guests, []string{"CiliumNetworkPolicy cho-monitoring/mine", "Pods of Deployment cho-monitoring/mine"}) || !slices.Equal(now.Unedited, []string{"ChoCluster default"}) {
		t.Errorf("got %+v", now)
	}
	cluster.Status.Rules = &choristerv1alpha1.NetworkRules{Foreign: map[string]string{"NetworkPolicy/cho-monitoring/loki": "a", "CiliumClusterwideNetworkPolicy//all": "b"}}
	if now := collect(); now == nil || !slices.Equal(now.Policies, []string{"CiliumClusterwideNetworkPolicy all", "NetworkPolicy cho-monitoring/loki"}) {
		t.Errorf("got %+v", now)
	}
	cluster.Status.Monitoring = &choristerv1alpha1.MonitoringRecord{Namespace: "cho-monitoring"}
	if now := collect(); now == nil || now.Parts == nil || len(now.Parts) > 0 {
		t.Errorf("want no part that somebody changed, got %+v", now)
	}
	cluster.Status.Audited.Facts = append(cluster.Status.Audited.Facts, compiler.StackFact+"Deployment/cho-monitoring/loki 4.a.b")
	if now := collect(); now == nil || !slices.Equal(now.Parts, []string{"Deployment cho-monitoring/loki"}) {
		t.Errorf("got %+v", now)
	}
}
