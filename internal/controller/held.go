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
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// Whoever may write an object can put a finalizer on it. Kubernetes only marks such an object when somebody
// deletes it, and it is there until the finalizer goes. Until then a RoleBinding gives its rights and a policy
// opens its ways like before. So nothing here is gone before nothing is left of it.

// What chorister itself takes away doesn't have to wait for that: takeAway leaves the finalizer, and takes out what
// the object allows. It is done with that, and the log has both. What others made is theirs, and is only named.

const (
	// heldDetail says in an event why something is still there.
	heldDetail = "held"
	// reasonHeld is also the name of the event about something that chorister wants to end and can't.
	reasonHeld = "RemovalHeld"
	// actionEmptied is about an object that chorister took away as far as it can: it is there, but allows nothing.
	actionEmptied     = "HeldObjectEmptied"
	namespaceDetail   = "namespace"
	kindNetworkPolicy = "NetworkPolicy"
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
			details := map[string]string{heldDetail: held.Error(), "reason": "chorister has deleted this, but something else doesn't let it go, and nothing could be taken out of it. " +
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

// emptied has an emptiedObject by the UID of each object that chorister deleted, that is still there and that it
// therefore emptied. It isn't saved: after a restart the log has the same events once more.
var emptied sync.Map

// emptiedObject is what the log gets about that.
type emptiedObject struct {
	of      types.UID // the object that sayEmptied is called for, "" if there is none any more
	details map[string]string
	id      []string
	said    bool
	// filled says that chorister itself gave it content again, because somebody declared the same once more.
	filled bool
}

// takeAway deletes o, which chorister wrote for the object with the UID of. If something keeps o, it takes out
// all that o allows. It returns o if that didn't work either: then it counts like before.
func takeAway(ctx context.Context, c client.Client, of types.UID, o client.Object, options ...client.DeleteOption) (client.Object, error) {
	if err := c.Delete(ctx, o, options...); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	left := &unstructured.Unstructured{} // see readRule
	left.SetGroupVersionKind(o.GetObjectKind().GroupVersionKind())
	if left.GetKind() == "" { // A typed one doesn't say.
		left.SetGroupVersionKind(roleBindingKind)
	}
	err := c.Get(ctx, client.ObjectKeyFromObject(o), left)
	if err != nil || left.GetDeletionTimestamp() == nil {
		return nil, client.IgnoreNotFound(err)
	}
	known, before := emptied.Load(left.GetUID())
	next := withoutEffect(left)
	isEmpty := equality.Semantic.DeepEqual(left.Object, next.Object)
	if isEmpty && before {
		return nil, nil
	}
	if !isEmpty {
		if err := c.Update(ctx, next); errors.IsNotFound(err) {
			return nil, nil
		} else if err != nil {
			logf.FromContext(ctx).Error(err, "Could not empty an object that a finalizer keeps", "kind", left.GetKind(), "namespace", left.GetNamespace(), "name", left.GetName())
			return left, nil
		} else if !isEmptied(next) { // A webhook put it back.
			return next, nil
		}
	}
	details := map[string]string{namespaceDetail: left.GetNamespace(), heldDetail: redact.Sprintf("%s %s/%s", left.GetKind(), left.GetNamespace(), left.GetName()) + behindName(emptiedText(left))}
	if before && !known.(emptiedObject).filled {
		details["changed"], details["found"] = strconv.FormatBool(true), cutTo(foundSpec(asFound(left)), maxFound)
		details["reason"] = "Somebody put this into it after chorister had emptied it, so chorister did it again"
	}
	emptied.Store(left.GetUID(), emptiedObject{of: of, details: details, id: []string{string(next.GetUID()), next.GetResourceVersion()}})
	return nil, nil
}

// asFound gives a RoleBinding a spec, for foundSpec.
func asFound(o *unstructured.Unstructured) *unstructured.Unstructured {
	if o.GetKind() != roleBindingKind.Kind {
		return o
	}
	return &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"roleRef": o.Object["roleRef"], "subjects": o.Object["subjects"]}}}
}

// withoutEffect returns o with nothing left of what it allows. What a policy closes stays closed: policies
// add up, so one that is there and opens nothing can only keep closed what it closed before.
func withoutEffect(o *unstructured.Unstructured) *unstructured.Unstructured {
	o = o.DeepCopy()
	spec, _ := o.Object["spec"].(map[string]any)
	switch o.GetKind() {
	case roleBindingKind.Kind:
		delete(o.Object, "subjects")
	case httpRouteKind.Kind: // On no gateway.
		delete(spec, "parentRefs")
	case kindNetworkPolicy: // The API server fills in policyTypes, which say what it closes.
		delete(spec, "ingress")
		delete(spec, "egress")
	default:
		specs, _ := o.Object["specs"].([]any)
		for _, one := range append(slices.Clone(specs), spec) {
			policy, _ := one.(map[string]any)
			for _, direction := range []string{"ingress", "egress"} {
				if rules, _ := policy[direction].([]any); len(rules) > 0 {
					policy[direction] = []any{map[string]any{}} // Without any rule Cilium would close nothing. This one matches nothing.
				}
			}
		}
	}
	return o
}

// isEmptied tells whether o is being deleted and allows nothing any more.
func isEmptied(o *unstructured.Unstructured) bool {
	return o.GetDeletionTimestamp() != nil && equality.Semantic.DeepEqual(o.Object, withoutEffect(o).Object)
}

func emptiedText(o *unstructured.Unstructured) string {
	does := "It opens nothing any more. What it closes stays closed"
	if o.GetKind() == roleBindingKind.Kind {
		does = "It gives nobody any rights any more"
	}
	return redact.Sprintf("%s, but it is still there, because of the finalizer %s. %s", byChorister, redact.Join(o.GetFinalizers(), ", "), does)
}

// adoptEmptied lets this object say that a rule of a ChoNetwork was emptied, if that ChoNetwork is gone.
func (k *ruleKeeper) adoptEmptied(o *unstructured.Unstructured) {
	if value, ok := emptied.Load(o.GetUID()); ok && value.(emptiedObject).of == "" {
		one := value.(emptiedObject)
		one.of = k.obj.GetUID()
		emptied.Store(o.GetUID(), one)
	}
}

// filledAgain notes that chorister itself wrote into something that it may have emptied before.
func filledAgain(uid types.UID) {
	if value, ok := emptied.Load(uid); ok {
		one := value.(emptiedObject)
		one.filled = true
		emptied.Store(uid, one)
	}
}

// emptiedEvents returns what the log doesn't have yet about the objects that were emptied for obj. The caller calls said once it has.
func emptiedEvents(obj client.Object) (events []audit.Event, said func()) {
	var uids []types.UID
	emptied.Range(func(uid, value any) bool {
		if one := value.(emptiedObject); one.of == obj.GetUID() && !one.said {
			uids = append(uids, uid.(types.UID))
			events = append(events, newAuditEvent(obj, actionEmptied, auditActorController, auditResultSuccess, maps.Clone(one.details), one.id...))
		}
		return true
	})
	return events, func() {
		for _, uid := range uids {
			if value, ok := emptied.Load(uid); ok {
				one := value.(emptiedObject)
				one.said = true
				emptied.Store(uid, one)
			}
		}
	}
}

// sayEmptied writes that into the log. Until that works, it says it again.
func sayEmptied(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object) error {
	events, said := emptiedEvents(obj)
	if len(events) == 0 {
		return nil
	}
	if err := writeAudit(ctx, c, logger, obj, events...); err != nil {
		return err
	}
	said()
	return nil
}
