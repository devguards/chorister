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
	"fmt"
	"regexp"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// auditCheckInterval is how old the check behind AuditReady can be.
const auditCheckInterval = time.Minute

// AuditMonitor checks the audit log on a timer. Events are written only when
// something changes, so without it nobody would notice for hours that Loki came
// up or broke, and events that wait for Loki would go on waiting.
//
// Changing the condition on a ChoCluster also wakes its controller, which then
// repairs Loki.
type AuditMonitor struct {
	client.Client
	// APIReader reads past the cache, so that no application counts as gone that is only
	// too new for it.
	APIReader   client.Reader
	AuditLogger audit.Logger
}

// Start runs until ctx ends. The manager runs it on the leader only.
func (m *AuditMonitor) Start(ctx context.Context) error {
	wait.UntilWithContext(ctx, func(ctx context.Context) {
		if err := checkApplications(ctx, m.APIReader, m.AuditLogger); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to look for applications that are gone, trying again at the next check")
		}
		m.check(ctx)
	}, auditCheckInterval)
	return nil
}

// check updates AuditReady where it differs.
func (m *AuditMonitor) check(ctx context.Context) {
	log := logf.FromContext(ctx)
	want := auditCondition(ctx, m.AuditLogger, 0)

	var objs []client.Object
	for _, list := range []client.ObjectList{
		&choristerv1alpha1.ChoApplicationList{}, &choristerv1alpha1.ChoClusterList{},
		&choristerv1alpha1.ChoDomainMembershipList{}, &choristerv1alpha1.ChoPromotionRequestList{}, &choristerv1alpha1.ChoSandboxList{},
		&choristerv1alpha1.ChoNetworkList{},
	} {
		if err := m.List(ctx, list); err != nil {
			log.Error(err, "Failed to list objects to update AuditReady")
		}
		_ = meta.EachListItem(list, func(obj runtime.Object) error {
			objs = append(objs, obj.(client.Object))
			return nil
		})
	}

	room := fillsUp(objs)
	for _, obj := range objs {
		conditions := auditSubjectOf(obj).conditions
		if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok {
			if err := m.sayRoom(ctx, app, room); client.IgnoreNotFound(err) != nil {
				log.Info("Could not say how full the audit log is, trying again at the next check", "application", app.Name, "reason", err.Error())
				continue // The object is an old one.
			}
		}
		have := meta.FindStatusCondition(*conditions, conditionAuditReady)
		switch {
		case have == nil: // the first reconciliation sets it
			continue
		case have.Reason == want.Reason && have.Message == want.Message:
			continue
		case have.Reason == reasonAuditWriteFailed && want.Reason == string(audit.StateUnavailable):
			continue // says more: a change is waiting
		}
		switch obj.(type) {
		case *choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoCluster:
			setCondition(conditions, want)
		default:
			// The others only say when a write failed. Removing that wakes the
			// controller, which might else wait 16 minutes before it tries again.
			meta.RemoveStatusCondition(conditions, conditionAuditReady)
		}
		if err := m.Status().Update(ctx, obj); client.IgnoreNotFound(err) != nil {
			log.Info("Could not update AuditReady, trying again at the next check", "object", obj.GetName(), "reason", err.Error())
		}
	}
}

// fillsUp returns what the ChoCluster among objs says about the volume of the audit log, if that is getting full.
func fillsUp(objs []client.Object) *metav1.Condition {
	for _, obj := range objs {
		if cluster, ok := obj.(*choristerv1alpha1.ChoCluster); ok && meta.IsStatusConditionFalse(cluster.Status.Conditions, choristerv1alpha1.AuditLogHasRoom) {
			return meta.FindStatusCondition(cluster.Status.Conditions, choristerv1alpha1.AuditLogHasRoom)
		}
	}
	return nil
}

// sayRoom says in app that the audit log fills up, as long as it does. Whoever looks after an application may not read
// the ChoCluster, and with the profile "essential" no check says it either.
func (m *AuditMonitor) sayRoom(ctx context.Context, app *choristerv1alpha1.ChoApplication, room *metav1.Condition) error {
	have := meta.FindStatusCondition(app.Status.Conditions, choristerv1alpha1.AuditLogHasRoom)
	switch {
	case room == nil && have == nil, room != nil && have != nil && have.Reason == room.Reason && have.Message == room.Message:
		return nil
	case room == nil:
		meta.RemoveStatusCondition(&app.Status.Conditions, choristerv1alpha1.AuditLogHasRoom)
	default:
		setCondition(&app.Status.Conditions, metav1.Condition{Type: room.Type, Status: room.Status, Reason: room.Reason, Message: room.Message})
	}
	return m.Status().Update(ctx, app)
}

// auditCondition says where audit events go, by a check at most maxAge old.
func auditCondition(ctx context.Context, logger audit.Logger, maxAge time.Duration) metav1.Condition {
	state, err := audit.Check(ctx, logger, maxAge)
	c := metav1.Condition{Type: conditionAuditReady, Status: metav1.ConditionFalse, Reason: string(state)}
	switch state {
	case audit.StateLoki:
		c.Status = metav1.ConditionTrue
		c.Message = fmt.Sprintf("Loki takes audit events. This is checked every %s while the controller runs", auditCheckInterval)
		if err != nil {
			c.Message += ". But " + err.Error()
		}
	case audit.StateStdout:
		c.Message = "Audit events only go to the controller's output: no Loki has taken one yet"
	case audit.StateUnavailable:
		c.Message = fmt.Sprintf("Audit events can't be stored, so changes wait: %s", stableText(err))
	default:
		c.Message = "Audit events are discarded (--audit-sink=none). Since when gets on record at the next start with a log"
	}
	return c
}

// localAddress is our own end of a connection in an error text. Its port is
// another one on every try.
var localAddress = regexp.MustCompile(`\S+:\d+->`)

// stableText is the text of err without what changes while the cause is the
// same. A condition that changes wakes the controller again at once.
func stableText(err error) string {
	return localAddress.ReplaceAllString(err.Error(), "")
}
