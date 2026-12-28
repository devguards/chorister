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
	"crypto/rand"
	goerrors "errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// The Role and the RoleBindings of a membership are on record like everything else in put_right.go, in the
// status of the membership. Two things are different:
//   - A RoleBinding that isn't as declared is deleted and made again, and all of them go when the membership ends.
//     So "removing" in a record says that it is chorister who deletes, and the look comes before that.
//   - What somebody gave themselves is taken away also while nothing can be saved. unsaidAccess keeps it until then.

// unsaidAccess has, by the UID of a membership, what a look found and could not save.
var unsaidAccess sync.Map

type unsaidLook struct {
	events  []audit.Event
	objects map[string]string
}

// emptyAccess returns an object of the kind in an entry of status.audited.objects, or nil for other kinds.
func emptyAccess(key string) client.Object {
	kind, name, _ := strings.Cut(key, "/")
	namespace, name, _ := strings.Cut(name, "/")
	var o client.Object
	switch kind {
	case roleKind.Kind:
		o = &rbacv1.Role{}
	case roleBindingKind.Kind:
		o = &rbacv1.RoleBinding{}
	default:
		return nil
	}
	o.SetNamespace(namespace)
	o.SetName(name)
	return o
}

func kindOfAccess(o client.Object) schema.GroupVersionKind {
	if _, ok := o.(*rbacv1.Role); ok {
		return roleKind
	}
	return roleBindingKind
}

func accessKeyOf(o client.Object) string { return objectKey(kindOfAccess(o).Kind, o) }

// lookAtAccess says what somebody else did to the Role and the RoleBindings of a membership, before chorister
// writes them as declared or takes away what isn't declared any more. If that can't be saved it returns an error,
// and the next look has it.
func (r *ChoDomainMembershipReconciler) lookAtAccess(ctx context.Context, m *choristerv1alpha1.ChoDomainMembership, declared []client.Object) error {
	if m.Status.Audited == nil {
		return nil // Nothing about it is on record, so chorister gave nothing.
	}
	var events []audit.Event
	mustSave := false
	if value, ok := unsaidAccess.Load(m.UID); ok {
		last := value.(unsaidLook)
		events, m.Status.Audited.Objects, mustSave = slices.Clone(last.events), maps.Clone(last.objects), true
	}
	due := map[string]client.Object{}
	for _, o := range declared {
		due[accessKeyOf(o)] = o
	}
	for key := range m.Status.Audited.Objects {
		if _, ok := due[key]; !ok && emptyAccess(key) != nil {
			due[key] = nil
		}
	}
	var errs []error
	var changedBack []client.Object
	for _, key := range slices.Sorted(maps.Keys(due)) {
		found, isBack, saves, err := r.lookAtOne(ctx, m, key, due[key])
		if found != nil {
			events = append(events, *found)
		}
		if isBack {
			changedBack = append(changedBack, due[key])
		}
		mustSave = mustSave || saves
		errs = append(errs, err)
	}
	if waits := calm(m, &m.Status.Audited.Repeated, func(e audit.Event) audit.Event { return e }, events); mustSave || len(waits) > 0 {
		err := saveChange(ctx, r.Client, m, *m.Status.Audited.DeepCopy(), waits...)
		if leavesNoRoom(m, err) {
			err = writeUnsaved(ctx, r.Client, r.AuditLogger, m, 0)
		}
		if err == nil {
			unsaidAccess.Delete(m.UID)
			for _, declared := range changedBack {
				now, err := reclaim(ctx, r.Client, declared, kindOfAccess(declared))
				if errs = append(errs, err); err == nil {
					errs = append(errs, accessWritten(m, declared, now, ""))
				}
			}
		} else if !errors.IsConflict(err) { // That comes again at once, with what is there now.
			unsaidAccess.Store(m.UID, unsaidLook{events: waits, objects: maps.Clone(m.Status.Audited.Objects)})
		}
		errs = append(errs, err)
	}
	return goerrors.Join(errs...)
}

// lookAtOne looks at one Role or RoleBinding. declared is nil if it isn't due any more. saves says that chorister
// is about to write or delete it, which has to be saved before, and isBack that somebody changed it and changed it back.
func (r *ChoDomainMembershipReconciler) lookAtOne(ctx context.Context, m *choristerv1alpha1.ChoDomainMembership, key string, declared client.Object) (e *audit.Event, isBack, saves bool, err error) {
	record, known := recordedObject(m, key)
	there := emptyAccess(key)
	if err := r.uncached().Get(ctx, client.ObjectKeyFromObject(there), there); errors.IsNotFound(err) {
		if there = nil; known {
			if gone, err := r.wentWithNamespace(ctx, emptyAccess(key).GetNamespace(), record.at()); err != nil {
				return nil, false, false, err
			} else if gone {
				delete(m.Status.Audited.Objects, key)
				return nil, false, false, nil
			}
		}
	} else if err != nil {
		return nil, false, false, err
	}
	var look lookedAt
	isDue := declared != nil
	next, then := objectRecord{declared: record.declared, mark: isRemoving}, "It isn't due any more"
	if isDue {
		if there != nil && !known && !hasLabels(there, map[string]string{labelMembership: m.Name, labelMembershipNamespace: m.Namespace}) {
			return nil, false, false, nil // Somebody else's, see hasBinding.
		}
		if next.declared, err = declaredObject(declared); err != nil {
			return nil, false, false, err
		}
		if look, err = lookAtObject(declared, there, record, known, next.declared); err != nil {
			return nil, false, false, err
		}
		next.state, then = look.state, saysThen(look, there)
		_, isBinding := declared.(*rbacv1.RoleBinding)
		switch {
		case !look.write:
			if isBack, next.mark = look.did != "", ""; isBack {
				next.mark = isWriting // See reclaim.
			}
		case there != nil && !isBinding && hasLabels(there, declared.GetLabels()):
			next.mark = isWriting
		}
		if there == nil && !known {
			return nil, false, false, nil
		}
		if look.did == "" && record.mark == isAltered && !look.meanwhile {
			return nil, false, false, nil // The log has that something changes it on its way in.
		}
	} else {
		declared = emptyAccess(key)
		declared.SetLabels(membershipLabels(m))
		if look, err = lookAtLeft(declared, there, record); err != nil {
			return nil, false, false, err
		}
		if next.state = look.state; there != nil {
			then += ", so chorister takes it away"
		}
	}
	recordObject(m, key, next)
	saves = next != record && next.mark != "" && (there != nil || isDue) // Also if the log has only later that it was deleted.
	if look.did == "" {
		return nil, false, saves, nil
	}
	found := putRightEvent(m, declared, there, kindOfAccess(declared), look, then)
	found.ID = incidentPrefix + rand.Text() // It can go to the log before it is saved.
	return &found, isBack, saves, nil
}

// lookAtLeft is lookAtObject for what isn't declared any more. What it was, chorister doesn't know.
func lookAtLeft(declared, there client.Object, r objectRecord) (look lookedAt, err error) {
	look.meanwhile = true
	if there == nil {
		if r.state != "" && r.mark != isRemoving {
			look.did = "is gone, and chorister has no record that it took it away"
		}
		return look, nil
	}
	look.state, look.last = noted(declared, there)
	if ours := look.last.Manager == ourName(); r.isState(look.state) || ours && (r.mark != "" || r.state == "") {
		return look, nil
	} else if ours && r.isOurTime(look.state) { // Nothing notes who took something out.
		look.last = metav1.ManagedFieldsEntry{}
	}
	look.did = "was changed"
	content, err := madeContent(there)
	for part, value := range content {
		look.fields = append(look.fields, changedField{path: part, is: value})
	}
	look.fields = inOrder(look.fields)
	return look, err
}

// wentWithNamespace says whether the namespace into which chorister wrote something then is gone or goes, or whether there is another one with its name
// since. Kubernetes deletes everything in it then.
func (r *ChoDomainMembershipReconciler) wentWithNamespace(ctx context.Context, name string, written *metav1.Time) (bool, error) {
	ns := &corev1.Namespace{}
	if err := r.uncached().Get(ctx, client.ObjectKey{Name: name}, ns); err != nil {
		return errors.IsNotFound(err), client.IgnoreNotFound(err)
	}
	return !ns.DeletionTimestamp.IsZero() || written != nil && ns.CreationTimestamp.After(written.Time), nil
}

// accessWritten records that chorister wrote. mark says what it has still to do, or that something changed it.
func accessWritten(m *choristerv1alpha1.ChoDomainMembership, declared, answer client.Object, mark string) error {
	if m.Status.Audited == nil {
		return nil
	}
	hash, err := declaredObject(declared)
	if err != nil {
		return err
	}
	state, _ := noted(declared, answer)
	recordObject(m, accessKeyOf(declared), objectRecord{declared: hash, state: state, mark: mark})
	return nil
}

// accessGiven records what chorister wrote, and says once if something changed it on its way in.
func (r *ChoDomainMembershipReconciler) accessGiven(ctx context.Context, m *choristerv1alpha1.ChoDomainMembership, declared, answer client.Object) error {
	fields, err := differences(declared, answer)
	if err != nil || m.Status.Audited == nil {
		return err
	}
	key := accessKeyOf(declared)
	before, _ := recordedObject(m, key)
	mark := ""
	if len(fields) > 0 {
		mark = isAltered
	}
	if err := accessWritten(m, declared, answer, mark); err != nil || mark == before.mark || mark == "" {
		return err
	}
	altered := putRightEvent(m, declared, nil, kindOfAccess(declared), lookedAt{fields: fields, did: "was changed"}, changedOnItsWay)
	return saveChange(ctx, r.Client, m, *m.Status.Audited.DeepCopy(), calm(m, &m.Status.Audited.Repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{altered})...)
}

// forgetTaken drops the records of what chorister has just taken away.
func forgetTaken(m *choristerv1alpha1.ChoDomainMembership, declared, left []client.Object) {
	forgetObjects(m, func(kind, namespace, name string) bool {
		return (kind == roleKind.Kind || kind == roleBindingKind.Kind) && !slices.ContainsFunc(slices.Concat(declared, left), func(o client.Object) bool {
			return kindOfAccess(o).Kind == kind && o.GetNamespace() == namespace && o.GetName() == name
		})
	})
}

// noteRemoval says in the status of a membership that chorister is about to delete one of its RoleBindings. This is
// for others than the controller of the memberships, which would ask who did that. Closing doesn't wait for it.
func noteRemoval(ctx context.Context, c client.Client, m *choristerv1alpha1.ChoDomainMembership, binding *rbacv1.RoleBinding) error {
	key := accessKeyOf(binding)
	if m.Status.Audited == nil {
		return nil
	}
	record, known := recordedObject(m, key)
	declared := binding.DeepCopy()
	declared.Labels = membershipLabels(m)
	if state, _ := noted(declared, binding); !known || record.mark == isRemoving || record.state != state {
		return nil // Nothing to note, or somebody changed it, and the controller of the memberships has to say so.
	}
	record.mark = isRemoving
	recordObject(m, key, record)
	if err := c.Status().Update(ctx, m); errors.IsConflict(err) {
		return err
	}
	return nil
}

// membershipOfAccess returns the membership that a Role or RoleBinding says it is for.
func membershipOfAccess(o client.Object) client.ObjectKey {
	return client.ObjectKey{Namespace: o.GetLabels()[labelMembershipNamespace], Name: o.GetLabels()[labelMembership]}
}

// onAccessChange wakes the controller a second after a Role or RoleBinding changed. It writes several at once, and
// something that changes each of them on its way in would otherwise keep it busy.
func onAccessChange() handler.EventHandler {
	type queue = workqueue.TypedRateLimitingInterface[reconcile.Request]
	wake := func(q queue, objects ...client.Object) {
		for _, o := range objects {
			if key := membershipOfAccess(o); key.Name != "" {
				q.AddAfter(reconcile.Request{NamespacedName: key}, time.Second)
			}
		}
	}
	return handler.Funcs{
		CreateFunc: func(_ context.Context, e event.CreateEvent, q queue) { wake(q, e.Object) },
		UpdateFunc: func(_ context.Context, e event.UpdateEvent, q queue) { wake(q, e.ObjectOld, e.ObjectNew) },
		DeleteFunc: func(_ context.Context, e event.DeleteEvent, q queue) { wake(q, e.Object) },
	}
}

// releaseInTime makes a result come soon enough for the events that wait, see calm.
func releaseInTime(m *choristerv1alpha1.ChoDomainMembership, result ctrl.Result) ctrl.Result {
	if m.Status.Audited == nil {
		return result
	}
	if in := nextRelease(m.Status.Audited.Repeated); in > 0 && (result.RequeueAfter == 0 || in < result.RequeueAfter) {
		result.RequeueAfter = in
	}
	return result
}
