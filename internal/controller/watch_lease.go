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
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	coordinationclient "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

const (
	actionControllerAway = "ControllerAway"

	// unwatchedAnnotation says since when nobody compares the cluster with what is declared, until a
	// leader has put that on record. It is on the Lease that the controllers choose a leader with.
	unwatchedAnnotation = "chorister.dev/unwatched-since"
	// unwatchedUnknown is its value if the Lease was gone.
	unwatchedUnknown = "unknown"

	// unwatchedAtMost is how long nobody may look without an event about it. Taking over from a lost machine takes about 20 seconds.
	unwatchedAtMost = time.Minute
)

// WatchLease is the Lease that the controllers choose a leader with. The leader renews it every few seconds, so it
// also knows when somebody looked last: a new leader finds that there and keeps it in an annotation,
// with the same write that makes it the leader. If it ends before it looked itself, the next one still finds it.
type WatchLease struct {
	resourcelock.LeaseLock

	mu     sync.Mutex
	lease  *coordinationv1.Lease
	looked bool
}

// NewWatchLease returns the Lease with this name for one controller.
func NewWatchLease(config *rest.Config, name string) (*WatchLease, error) {
	host, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	config = rest.AddUserAgent(config, "leader-election")
	config.Timeout = 5 * time.Second // Less than the ten seconds in which the leader has to renew it.
	c, err := coordinationclient.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	return &WatchLease{LeaseLock: resourcelock.LeaseLock{Client: c, LeaseMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: name},
		LockConfig: resourcelock.ResourceLockConfig{Identity: host + "_" + string(uuid.NewUUID())}}}, nil
}

// Get reads the Lease.
func (l *WatchLease) Get(ctx context.Context) (*resourcelock.LeaderElectionRecord, []byte, error) {
	lease, err := l.Client.Leases(l.LeaseMeta.Namespace).Get(ctx, l.LeaseMeta.Name, metav1.GetOptions{})
	if err != nil {
		return nil, nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lease = lease
	record := resourcelock.LeaseSpecToLeaderElectionRecord(&lease.Spec)
	raw, err := json.Marshal(*record)
	return record, raw, err
}

// Create makes the Lease. Nobody knows then when a controller looked last.
func (l *WatchLease) Create(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	lease, err := l.Client.Leases(l.LeaseMeta.Namespace).Create(ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: l.LeaseMeta.Namespace, Name: l.LeaseMeta.Name, Annotations: map[string]string{unwatchedAnnotation: unwatchedUnknown}},
		Spec:       resourcelock.LeaderElectionRecordToLeaseSpec(&record)}, metav1.CreateOptions{})
	if err == nil {
		l.lease, l.looked = lease, false
	}
	return err
}

// Update takes the Lease over, renews it or gives it back.
func (l *WatchLease) Update(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lease == nil {
		return fmt.Errorf("the Lease %s wasn't read yet", l.LeaseMeta.Name)
	}
	next := l.lease.DeepCopy()
	before := resourcelock.LeaseSpecToLeaderElectionRecord(&next.Spec)
	if record.HolderIdentity == l.Identity() && before.HolderIdentity != l.Identity() {
		l.looked = false
		if next.Annotations[unwatchedAnnotation] == "" {
			metav1.SetMetaDataAnnotation(&next.ObjectMeta, unwatchedAnnotation, before.RenewTime.UTC().Format(time.RFC3339))
		}
	} else if l.looked {
		delete(next.Annotations, unwatchedAnnotation)
	}
	next.Spec = resourcelock.LeaderElectionRecordToLeaseSpec(&record)
	lease, err := l.Client.Leases(l.LeaseMeta.Namespace).Update(ctx, next, metav1.UpdateOptions{})
	if err == nil {
		l.lease = lease
	}
	return err
}

// Unwatched returns from when to when nobody looked, before this controller did. since is zero if nobody knows, and until is
// zero if this one has looked already.
func (l *WatchLease) Unwatched() (since, until time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.looked || l.lease == nil || l.lease.Spec.AcquireTime == nil {
		return since, until
	}
	since, _ = time.Parse(time.RFC3339, l.lease.Annotations[unwatchedAnnotation])
	return since, l.lease.Spec.AcquireTime.Time
}

// Looked says that it is on record until when nobody looked. The next renewal writes that down.
func (l *WatchLease) Looked() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.looked = true
}

// recordUnwatched puts on record from when to when no controller did the work, if that was for long. cluster has to be on
// record already: before the first ChoCluster there is nothing to watch.
func (r *ChoClusterReconciler) recordUnwatched(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	if r.Lease == nil {
		return nil
	}
	since, until := r.Lease.Unwatched()
	if until.IsZero() {
		return nil
	}
	if cluster.Status.Audited != nil && until.Sub(since) > unwatchedAtMost {
		details := map[string]string{"until": until.UTC().Format(time.RFC3339),
			"reason": "no controller of chorister ran. What others changed in that time was found only after it"}
		if since.IsZero() {
			details["reason"] += ". Nobody knows since when: the Lease that says when one looked last was gone"
		} else {
			details["since"] = since.UTC().Format(time.RFC3339)
		}
		away := newAuditEvent(cluster, actionControllerAway, auditActorController, auditResultSuccess, details, details["until"])
		if err := saveChange(ctx, r.Client, cluster, *cluster.Status.Audited.DeepCopy(), away); err != nil {
			return fmt.Errorf("note that nobody watched the cluster: %w", err)
		}
	}
	r.Lease.Looked()
	return nil
}
