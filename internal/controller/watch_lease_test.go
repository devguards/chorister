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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Between two controllers nobody looks. That is on record once if it was for long, also when the next one
// ended before it could say so, or when somebody took the Lease away.
func TestSomebodyPutsOnRecordThatNobodyWatched(t *testing.T) {
	ctx := context.Background()
	if err := choristerv1alpha1.AddToScheme(scheme.Scheme); err != nil {
		t.Fatal(err)
	}
	vouch.Use([]byte("the key of this test, long enough"))
	leases := fake.NewClientset().CoordinationV1()
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster", UID: "c"}}
	c := clientfake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(cluster).WithStatusSubresource(cluster).Build()
	start := time.Now().Add(-10 * time.Hour).UTC().Truncate(time.Second)
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
	told := 0
	// leads lets a new controller take the Lease and renew it. It returns from when to when it says that nobody looked.
	leads := func(name string, from, to int, looks, release bool) (since, until string) {
		t.Helper()
		lease := &WatchLease{LeaseLock: resourcelock.LeaseLock{Client: leases, LeaseMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "l"},
			LockConfig: resourcelock.ResourceLockConfig{Identity: name}}}
		record := resourcelock.LeaderElectionRecord{HolderIdentity: name, AcquireTime: metav1.Time{Time: at(from)}, RenewTime: metav1.Time{Time: at(from)}}
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := lease.Get(ctx); err != nil {
			must(lease.Create(ctx, record))
		} else {
			must(lease.Update(ctx, record))
		}
		if looks {
			for range 2 {
				must(c.Get(ctx, client.ObjectKeyFromObject(cluster), cluster))
				must((&ChoClusterReconciler{Client: c, Lease: lease}).recordUnwatched(ctx, cluster))
			}
		}
		record.RenewTime = metav1.Time{Time: at(to)}
		if release {
			record = resourcelock.LeaderElectionRecord{AcquireTime: record.RenewTime, RenewTime: record.RenewTime}
		}
		must(lease.Update(ctx, record))
		if cluster.Status.Audited == nil {
			return "", ""
		}
		switch pending := cluster.Status.Audited.Pending[told:]; len(pending) {
		case 0:
			return "", ""
		case 1:
			told++
			e := eventIn(pending[0])
			if e.Action != "ControllerAway" || e.Resource != "ChoCluster/cluster" {
				t.Errorf("got %+v", e)
			}
			return e.Details["since"], e.Details["until"]
		default:
			t.Errorf("want it once, got %q", pending)
			return "", ""
		}
	}
	want := func(what string, since, until string) func(string, string) {
		return func(gotSince, gotUntil string) {
			t.Helper()
			if gotSince != since || gotUntil != until {
				t.Errorf("%s: got %q to %q, want %q to %q", what, gotSince, gotUntil, since, until)
			}
		}
	}
	is := func(seconds int) string { return at(seconds).Format(time.RFC3339) }

	want("the first one ever", "", "")(leads("a", 0, 100, true, true))
	cluster.Status.Audited = &choristerv1alpha1.AuditedState{Revision: 1}
	sealRecord(cluster)
	if err := c.Status().Update(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	want("another one takes over", "", "")(leads("b", 120, 1000, true, false))
	want("nobody was there for ten minutes", is(1000), is(1600))(leads("c", 1600, 2000, true, true))
	want("it was switched off", is(2000), is(2100))(leads("d", 2100, 3000, true, false))
	for i := range 5 { // Each ends before it looks.
		leads("e", 3020+20*i, 3030+20*i, false, false)
	}
	want("none got as far as looking", is(3000), is(3120))(leads("f", 3120, 4000, true, false))
	if err := leases.Leases("cho-system").Delete(ctx, "l", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	want("the Lease is gone", "", is(5000))(leads("g", 5000, 6000, true, false))
	want("and that is over", "", "")(leads("h", 6010, 6020, true, false))
}
