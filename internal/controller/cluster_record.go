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
	"errors"
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// status.audited of the ChoCluster is what tells that a rule was away for a while (rules.go), and
// status.written that somebody changed the monitoring stack (monitoring_stack.go).
// While the webhooks are off, somebody could write there that the rules of now are the ones on
// record, and the gap would never show. So this record has a seal. The other objects have
// none, but the gap is what says that they need a look.

// errNotOurRecord stops whoever would put the seal on a record that has none.
var errNotOurRecord = errors.New("status.audited of the ChoCluster doesn't have the seal of chorister")

// isOurRecord tells whether chorister wrote status.audited, if obj is a ChoCluster. A new
// one has neither a record nor a seal.
func isOurRecord(obj client.Object) bool {
	cluster, ok := obj.(*choristerv1alpha1.ChoCluster)
	return !ok || audit.IsClusterRecord(cluster)
}

// sealRecord puts the seal on what the ChoCluster has on record, if obj is a ChoCluster.
func sealRecord(obj client.Object) {
	if cluster, ok := obj.(*choristerv1alpha1.ChoCluster); ok {
		cluster.Status.Seal = vouch.Seal(audit.ClusterRecordParts(cluster))
	}
}

// checkRecord starts a new record of the ChoCluster if somebody else wrote the one that is
// there, or took it away, and puts that on record.
func (r *ChoClusterReconciler) checkRecord(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	now := time.Now()
	action, reason, generation := "ClusterRecordRefused", vouch.NoSeal(now, cluster.Status.Seal, audit.ClusterRecordParts(cluster)), recordRefused
	switch {
	case !isOurRecord(cluster):
	case cluster.Status.Audited != nil:
		return nil
	default:
		// The first ChoCluster comes before the first event.
		reader := r.APIReader
		if r.APIReader == nil {
			reader = r.Client
		}
		if head, err := audit.ReadHead(ctx, reader); err != nil || head == nil {
			return err
		}
		action, reason, generation = "ClusterRecordMissing", "the ChoCluster has no record of chorister, though the audit log has events already: "+
			"it is a new one, or its record was taken away", 0
	}
	if generation == recordRefused && (cluster.Status.Written != nil || cluster.Status.Altered != nil || cluster.Status.Monitoring != nil) {
		// Whoever wrote there can have hidden what they did to the monitoring stack.
		reason += ". So chorister doesn't know any more what it wrote of the monitoring stack, and what somebody changed there before can be missing in the log"
		cluster.Status.Written, cluster.Status.Altered, cluster.Status.Monitoring = nil, nil, nil
	}
	next := &choristerv1alpha1.AuditedState{Generation: generation, Facts: keyFacts(cluster.Status.Audited)} // See keepSealKey.
	if old := cluster.Status.Audited; old != nil {
		next.Pending, next.PendingSeals = old.Pending, old.PendingSeals // each has a seal of its own
	}
	held := released(cluster) // They have seals of their own too.
	cluster.Status.Audited = next
	if generation == recordRefused {
		r.checkLogSince(ctx, cluster, now)
	}
	if err := refusePending(cluster); err != nil {
		return err
	}
	for _, event := range held {
		if err := addPending(cluster, event); err != nil {
			return err
		}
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

// checkLogSince looks since when there is an audit log, after somebody else wrote the record of the ChoCluster: they can have taken that
// time out, or written another one. The end of the log says it too, with a seal of its own. Without that, the record says that nothing
// shows this time, before it gets a new seal.
func (r *ChoClusterReconciler) checkLogSince(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, now time.Time) {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	head, err := audit.ReadHead(ctx, reader)
	if err == nil && head != nil && head.Proven() {
		cluster.Status.AuditLogSince = &metav1.Time{Time: head.Began}
		return
	}
	fact := audit.SinceClaimed
	if cluster.Status.AuditLogSince == nil {
		cluster.Status.AuditLogSince, fact = &metav1.Time{Time: now}, audit.SinceNoticed
	}
	audited := cluster.Status.Audited
	audited.Facts = append(audited.Facts, fact)
	slices.Sort(audited.Facts)
}

// noteAuditLog puts on the record of the ChoCluster since when there is an audit log. The end of
// the log is in a ConfigMap, and without this, whoever deletes that could have chorister go on
// without a log.
func (r *ChoClusterReconciler) noteAuditLog(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	if cluster.Status.AuditLogSince != nil {
		return nil
	}
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	head, err := audit.ReadHead(ctx, reader)
	if err != nil || head == nil || !head.Delivered {
		return err
	}
	cluster.Status.AuditLogSince = &metav1.Time{Time: head.Began}
	sealRecord(cluster)
	return nil
}
