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
	goerrors "errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// Whoever may write an object can put a finalizer on it. Kubernetes only marks such an object when somebody
// deletes it, and it is there until the finalizer goes. Until then a RoleBinding gives its rights and a policy
// opens its ways like before. So nothing here is gone before nothing is left of it.

const (
	// heldDetail says in an event why something is still there.
	heldDetail = "held"
	// reasonHeld is also the name of the event about something that chorister wants to end and can't.
	reasonHeld = "RemovalHeld"
	// How heldText begins. Only what chorister itself deletes has a name to it: nobody saw who deleted the rest.
	byChorister, bySomebody = "chorister deleted it", "it was deleted"
)

// heldAfter is how long a deletion by chorister may take before the log says that something holds it up. Some
// objects always have a finalizer, which goes a moment later. Only tests change it.
var heldAfter = time.Minute

// isHeld tells whether o was deleted long enough ago to say that it is still there.
func isHeld(o client.Object) bool {
	at := o.GetDeletionTimestamp()
	return at != nil && time.Since(at.Time) >= heldAfter
}

// heldText says why something that is being deleted is still there, or "" if it isn't being deleted.
func heldText(o client.Object, by string) string {
	if o.GetDeletionTimestamp() == nil {
		return ""
	}
	return redact.Sprintf("%s, but it is still there and counts, because of the finalizer %s", by, redact.Join(o.GetFinalizers(), ", "))
}

// behindName puts what heldText says behind a name.
func behindName(text string) string {
	if text == "" {
		return ""
	}
	return " (" + text + ")"
}

// editGeneration is the generation of the last edit of o: its deletion is a new generation too, although it is as before.
func editGeneration(o client.Object) int64 {
	if o.GetDeletionTimestamp() != nil {
		return max(o.GetGeneration()-1, 0)
	}
	return o.GetGeneration()
}

// goingRules are the objects with rules of chorister that it has deleted and that are still there, by the UID of
// the object they are for. Nothing wakes chorister when that takes too long.
var goingRules sync.Map

// heldError says what of an object is still there after chorister has deleted it.
type heldError struct{ left []client.Object }

func (e *heldError) Error() string {
	names := make([]string, len(e.left))
	for i, o := range e.left {
		names[i] = redact.Sprintf("%s %s/%s", kindName(o), o.GetNamespace(), o.GetName()) + behindName(heldText(o, byChorister))
	}
	slices.Sort(names)
	return joinMessages(names)
}

func kindName(o client.Object) string {
	if kind := o.GetObjectKind().GroupVersionKind().Kind; kind != "" {
		return kind
	}
	return roleBindingKind.Kind // A typed one doesn't say.
}

// reportHeld says in the status of obj, and once in the log, what keeps it from ending. The log has the end of
// something only when it has ended. So that waits, and chorister looks again. It leaves a result and an error of
// another kind as they are.
func reportHeld(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, result ctrl.Result, err error, save func() error) (ctrl.Result, error) {
	held := (*heldError)(nil)
	if !goerrors.As(err, &held) {
		return result, err
	}
	long := slices.ContainsFunc(held.left, isHeld)
	next := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "Removing", ObservedGeneration: obj.GetGeneration(),
		Message: "This isn't over, and not in the audit log as over, before these are gone: " + held.Error()}
	conditions := auditSubjectOf(obj).conditions
	again := ctrl.Result{RequeueAfter: 5 * time.Second}
	if long {
		next.Reason, again.RequeueAfter = reasonHeld, retryAtMost
		if last := meta.FindStatusCondition(*conditions, "Ready"); last == nil || last.Reason != next.Reason || last.Message != next.Message {
			id := make([]string, 0, len(held.left))
			for _, o := range held.left {
				id = append(id, fmt.Sprint(o.GetUID(), o.GetFinalizers()))
			}
			slices.Sort(id)
			details := map[string]string{heldDetail: held.Error(), "reason": "chorister has deleted this, but something else doesn't let it go. " +
				"What it allows goes on until then. If nobody else takes the finalizer away, an administrator has to"}
			if err := writeAudit(ctx, c, logger, obj, newAuditEvent(obj, reasonHeld, auditActorController, auditResultFailure, details, id...)); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	setCondition(conditions, next)
	if err := goerrors.Join(save(), withoutHeld(err)); err != nil {
		return ctrl.Result{}, err
	}
	return again, nil
}

// withoutHeld returns what else went wrong.
func withoutHeld(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		others := make([]error, 0, len(joined.Unwrap()))
		for _, one := range joined.Unwrap() {
			others = append(others, withoutHeld(one))
		}
		return goerrors.Join(others...)
	}
	if held := (*heldError)(nil); goerrors.As(err, &held) {
		return nil
	}
	return err
}
