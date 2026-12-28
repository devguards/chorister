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

package query

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// DomainResources holds all chorister resources in a domain namespace.
type DomainResources struct {
	Computes  []choristerv1alpha1.ChoCompute
	Databases []choristerv1alpha1.ChoDatabase
	Queues    []choristerv1alpha1.ChoQueue
	Caches    []choristerv1alpha1.ChoCache
	Storages  []choristerv1alpha1.ChoStorage
	Networks  []choristerv1alpha1.ChoNetwork
}

// TotalCount returns the total number of resources.
func (dr *DomainResources) TotalCount() int {
	return len(dr.Computes) + len(dr.Databases) + len(dr.Queues) + len(dr.Caches) + len(dr.Storages) + len(dr.Networks)
}

// ListDomainResources returns all chorister resources in the given namespace.
func (q *Querier) ListDomainResources(ctx context.Context, namespace string) (*DomainResources, error) {
	inNs := client.InNamespace(namespace)
	r := &DomainResources{}

	var computes choristerv1alpha1.ChoComputeList
	if err := q.list(ctx, &computes, inNs); err != nil {
		return nil, wrapError("ChoCompute", "", namespace, err)
	}
	r.Computes = computes.Items

	var databases choristerv1alpha1.ChoDatabaseList
	if err := q.list(ctx, &databases, inNs); err != nil {
		return nil, wrapError("ChoDatabase", "", namespace, err)
	}
	r.Databases = databases.Items

	var queues choristerv1alpha1.ChoQueueList
	if err := q.list(ctx, &queues, inNs); err != nil {
		return nil, wrapError("ChoQueue", "", namespace, err)
	}
	r.Queues = queues.Items

	var caches choristerv1alpha1.ChoCacheList
	if err := q.list(ctx, &caches, inNs); err != nil {
		return nil, wrapError("ChoCache", "", namespace, err)
	}
	r.Caches = caches.Items

	var storages choristerv1alpha1.ChoStorageList
	if err := q.list(ctx, &storages, inNs); err != nil {
		return nil, wrapError("ChoStorage", "", namespace, err)
	}
	r.Storages = storages.Items

	var networks choristerv1alpha1.ChoNetworkList
	if err := q.list(ctx, &networks, inNs); err != nil {
		return nil, wrapError("ChoNetwork", "", namespace, err)
	}
	r.Networks = networks.Items

	return r, nil
}

// errNeverThere is for a question that no object can answer.
var errNeverThere = errors.New("can't look")

// GetResource fetches a single chorister resource by kind and name. A promotion is in the
// namespace of chorister if none is given.
// Supported kinds: compute, database, queue, cache, storage, network, sandbox, promotion.
func (q *Querier) GetResource(ctx context.Context, kind, name, namespace string) (client.Object, error) {
	key := client.ObjectKey{Name: name, Namespace: namespace}
	kind = strings.ToLower(kind)
	if namespace == "" && slices.Contains([]string{"compute", "database", "queue", "cache", "storage", "network"}, kind) {
		return nil, fmt.Errorf("%w: which namespace is %s %s in? Production is in APP-DOMAIN, a sandbox in APP-DOMAIN-sandbox-NAME", errNeverThere, kind, name)
	}
	switch kind {
	case "compute":
		obj := &choristerv1alpha1.ChoCompute{}
		return obj, q.get(ctx, key, obj)
	case "database":
		obj := &choristerv1alpha1.ChoDatabase{}
		return obj, q.get(ctx, key, obj)
	case "queue":
		obj := &choristerv1alpha1.ChoQueue{}
		return obj, q.get(ctx, key, obj)
	case "cache":
		obj := &choristerv1alpha1.ChoCache{}
		return obj, q.get(ctx, key, obj)
	case "storage":
		obj := &choristerv1alpha1.ChoStorage{}
		return obj, q.get(ctx, key, obj)
	case "network":
		obj := &choristerv1alpha1.ChoNetwork{}
		return obj, q.get(ctx, key, obj)
	case "sandbox":
		var list choristerv1alpha1.ChoSandboxList
		err := q.listSandboxes(ctx, &list, namespace, "", "")
		if apierrors.IsForbidden(err) {
			return nil, fmt.Errorf("you may not read sandbox %s. You may once your membership works and if you own it. "+
				"If its application isn't in %s, name the namespace: %w", name, ControlPlaneNamespace, err)
		}
		if err != nil {
			return nil, wrapError("ChoSandbox", name, "", err)
		}
		for i := range list.Items {
			if list.Items[i].Name == name || list.Items[i].Spec.Name == name {
				return &list.Items[i], nil
			}
		}
		return nil, fmt.Errorf("chorister sandbox list shows those that you may read: %w",
			apierrors.NewNotFound(schema.GroupResource{Group: choristerv1alpha1.GroupVersion.Group, Resource: "chosandboxes"}, name))
	case "promotion":
		obj := &choristerv1alpha1.ChoPromotionRequest{}
		key.Namespace = cmp.Or(namespace, ControlPlaneNamespace)
		if err := q.get(ctx, key, obj); err != nil {
			return nil, wrapError("ChoPromotionRequest", name, key.Namespace, err)
		}
		return obj, nil
	default:
		return nil, fmt.Errorf("%w: unknown resource type %q: supported types are compute, database, queue, cache, storage, network, sandbox, promotion", errNeverThere, kind)
	}
}

// rightsCome is how long after the start of a wait for a sandbox it can be new. Its owner may not read
// it yet, or doesn't find it among their others: chorister gives the rights a few seconds later.
var rightsCome = 20 * time.Second

// WaitForCondition waits until the named resource has the condition type set to True, or is in the
// phase of that name. It gives up at once if waiting can't help, and at the timeout it says how
// things are.
func (q *Querier) WaitForCondition(ctx context.Context, kind, name, namespace, conditionType string, timeout time.Duration) error {
	waiting, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	state := "the cluster didn't answer"
	began := time.Now()
	for {
		obj, err := q.GetResource(waiting, kind, name, namespace)
		switch {
		case err == nil:
			var met, over bool
			if met, over, state = isIn(obj, conditionType); met {
				return nil
			} else if over {
				return fmt.Errorf("%s %s will not be %s any more: %s", kind, name, conditionType, state)
			}
		case strings.EqualFold(kind, "sandbox") && (apierrors.IsForbidden(err) || apierrors.IsNotFound(err)):
			if time.Since(began) >= rightsCome {
				return err
			}
			state = err.Error()
		case errors.Is(err, errNeverThere), apierrors.IsForbidden(err), apierrors.IsUnauthorized(err), meta.IsNoMatchError(err):
			return err
		case waiting.Err() == nil:
			state = err.Error()
		}
		select {
		case <-waiting.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("timeout waiting for %s %s to be %s after %s: %s", kind, name, conditionType, timeout, state)
		case <-ticker.C:
		}
	}
}

const notSeen = "new, and chorister hasn't looked at it yet"

// PromotionWaitsFor says what keeps a request from being shown to the approvers, or "" if chorister
// hasn't said anything about it yet or it is further than that.
func PromotionWaitsFor(pr *choristerv1alpha1.ChoPromotionRequest) string {
	if pr.Status.Phase != "" {
		return ""
	}
	var messages []string
	audit := "" // Ready has the same. It counts if nothing else is wrong: a log on stdout stops nothing.
	for _, c := range pr.Status.Conditions {
		switch {
		case c.Status != metav1.ConditionFalse || c.Type == "Ready":
		case c.Type == "AuditReady":
			audit = cmp.Or(c.Message, c.Reason)
		default:
			messages = append(messages, cmp.Or(c.Message, c.Reason))
		}
	}
	return cmp.Or(strings.Join(messages, ". "), audit)
}

// PromotionInClear says that a request waits because a node doesn't encrypt what goes to other nodes, or can't be asked. It
// is "" for all others.
func PromotionInClear(pr *choristerv1alpha1.ChoPromotionRequest) string {
	if c := meta.FindStatusCondition(pr.Status.Conditions, "TrafficEncrypted"); c != nil && c.Status == metav1.ConditionFalse {
		return c.Message
	}
	return ""
}

// PromotionState says how far a promotion is, and why it is there.
func PromotionState(pr *choristerv1alpha1.ChoPromotionRequest) string {
	if problem := PromotionWaitsFor(pr); problem != "" {
		return "nobody can approve it yet: " + problem
	}
	why := meta.FindStatusCondition(pr.Status.Conditions, pr.Status.Phase)
	if pr.Status.Phase == choristerv1alpha1.PromotionExecuting {
		why = cmp.Or(meta.FindStatusCondition(pr.Status.Conditions, choristerv1alpha1.PromotionRolledOut), why)
	}
	// These are there only while they stop it, in any phase.
	for _, stop := range []string{"TrafficEncrypted", "ChangesRecorded", "ClusterConnected", "DatabasesSettled"} {
		if c := meta.FindStatusCondition(pr.Status.Conditions, stop); c != nil && c.Status == metav1.ConditionFalse {
			why = c
		}
	}
	state := "it is " + cmp.Or(pr.Status.Phase, notSeen)
	if why != nil && why.Message != "" {
		state += ": " + why.Message
	}
	return state
}

// isIn tells whether an object has a condition set to True or is in the phase of that name, or
// never will be, and how things are.
func isIn(obj client.Object, conditionType string) (met, over bool, state string) {
	status := reflect.ValueOf(obj).Elem().FieldByName("Status")
	phase := ""
	if field := status.FieldByName("Phase"); field.IsValid() {
		phase = field.String()
		state = "it is " + cmp.Or(phase, notSeen)
	}
	if pr, ok := obj.(*choristerv1alpha1.ChoPromotionRequest); ok {
		order := []string{choristerv1alpha1.PromotionApproved, choristerv1alpha1.PromotionExecuting, choristerv1alpha1.PromotionCompleted}
		wanted := slices.IndexFunc(order, func(p string) bool { return strings.EqualFold(p, conditionType) })
		met = strings.EqualFold(phase, conditionType) || wanted >= 0 && slices.Index(order, phase) > wanted
		over = slices.Contains([]string{choristerv1alpha1.PromotionCompleted, choristerv1alpha1.PromotionFailed,
			choristerv1alpha1.PromotionRejected, choristerv1alpha1.PromotionReplaced}, phase)
		return met, over, PromotionState(pr)
	}
	if strings.EqualFold(phase, conditionType) {
		return true, false, state
	}
	conditions, _ := status.FieldByName("Conditions").Interface().([]metav1.Condition)
	switch c := meta.FindStatusCondition(conditions, conditionType); {
	case c != nil:
		return c.Status == metav1.ConditionTrue, false, fmt.Sprintf("%s is %s: %s", c.Type, c.Status, cmp.Or(c.Message, c.Reason))
	case state == "":
		state = "nothing says yet whether it is " + conditionType
	}
	return false, false, state
}
