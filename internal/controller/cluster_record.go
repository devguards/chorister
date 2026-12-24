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
	"errors"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// status.audited of the ChoCluster is what tells that a rule was away for a while (rules.go).
// While the webhooks are off, somebody could write there that the rules of now are the ones on
// record, and the gap would never show. So this record has a seal. The other objects have
// none, but the gap is what says that they need a look.

// errNotOurRecord stops whoever would put the seal on a record that has none.
var errNotOurRecord = errors.New("status.audited of the ChoCluster doesn't have the seal of chorister")

func clusterRecordParts(cluster *choristerv1alpha1.ChoCluster) []string {
	audited, _ := json.Marshal(cluster.Status.Audited) // plain values can't fail
	return []string{"record of the cluster", string(cluster.UID), string(audited)}
}

// isOurRecord tells whether chorister wrote status.audited, if obj is a ChoCluster. A new
// one has neither a record nor a seal.
func isOurRecord(obj client.Object) bool {
	cluster, ok := obj.(*choristerv1alpha1.ChoCluster)
	return !ok || cluster.Status.Audited == nil && cluster.Status.Seal == "" || vouch.Good(cluster.Status.Seal, clusterRecordParts(cluster)...)
}

// sealRecord puts the seal on status.audited, if obj is a ChoCluster.
func sealRecord(obj client.Object) {
	if cluster, ok := obj.(*choristerv1alpha1.ChoCluster); ok {
		cluster.Status.Seal = vouch.Seal(clusterRecordParts(cluster)...)
	}
}

// checkRecord starts a new record of the ChoCluster if somebody else wrote the one that is
// there, or took it away, and puts that on record.
func (r *ChoClusterReconciler) checkRecord(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	now := time.Now()
	action, reason, generation := "ClusterRecordRefused", vouch.NoSeal(now), recordRefused
	switch {
	case !isOurRecord(cluster):
	case cluster.Status.Audited != nil:
		return nil
	default:
		// The first ChoCluster comes before the first event.
		var reader client.Reader = r.APIReader
		if r.APIReader == nil {
			reader = r.Client
		}
		if head, err := audit.ReadHead(ctx, reader); err != nil || head == nil {
			return err
		}
		action, reason, generation = "ClusterRecordMissing", "the ChoCluster has no record of chorister, though the audit log has events already: "+
			"it is a new one, or its record was taken away", 0
	}
	next := &choristerv1alpha1.AuditedState{Generation: generation}
	if old := cluster.Status.Audited; old != nil {
		next.Pending, next.PendingSeals = old.Pending, old.PendingSeals // each has a seal of its own
	}
	cluster.Status.Audited = next
	if err := refusePending(cluster); err != nil {
		return err
	}
	details := map[string]string{"reason": reason, actorUnknownDetail: actorNotSeenReason}
	right := r.seen[cluster.Name+"/"+policyRules.condition].right
	if webhooks := r.seen[cluster.Name+"/"+webhookRules.condition].right; webhooks.Before(right) {
		right = webhooks
	}
	if !right.IsZero() {
		details["notBefore"] = right.UTC().Format(time.RFC3339)
	}
	if err := addPending(cluster, newAuditEvent(cluster, action, auditActorUnknown, auditResultFailure, details)); err != nil {
		return err
	}
	sealRecord(cluster)
	return r.Status().Update(ctx, cluster)
}
