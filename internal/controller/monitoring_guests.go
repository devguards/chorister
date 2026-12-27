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
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/report"
	"github.com/chorister-dev/chorister/internal/selfcheck"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

// The audit log and the metrics of all applications are in the namespace of the monitoring
// stack, and only network policies and rights keep others out. chorister gives nobody rights
// there, and an administrator can add both, for reasons that chorister doesn't know. So it
// deletes nothing, and says what is there that it didn't make. The same holds for an EndpointSlice that leads who looks
// for a part of the stack elsewhere, and for a pod that does so with its label. What chorister itself writes doesn't get there, see LokiPod.

const (
	conditionMonitoringClosed = "MonitoringClosed"
	// guestFact marks in status.audited of the ChoCluster what is on record.
	guestFact = compiler.GuestFact
	// loginFact marks there which Secret has the login of Grafana.
	loginFact = "grafanaLogin="
)

var sliceKind = discoveryv1.SchemeGroupVersion.WithKind("EndpointSlice")

var monitoringGuests = foreignKind{detail: "guest", found: "MonitoringGuestFound", gone: "MonitoringGuestGone"}

// stackServices are the Services of the monitoring stack.
var stackServices = []string{"alloy", "grafana", "loki", "mimir"}

// WatchedSlices selects the EndpointSlices of the Services that chorister watches: those of the monitoring stack, and
// that of the webhooks.
func WatchedSlices() labels.Selector {
	named, err := labels.NewRequirement(discoveryv1.LabelServiceName, selection.In, append([]string{webhookcert.WebhookService}, stackServices...))
	if err != nil {
		panic(err) // Only for names that can't be labels.
	}
	return labels.NewSelector().Add(*named)
}

// leadsAside says whether somebody else than Kubernetes made an EndpointSlice for a Service of the monitoring stack. One that
// only says that it is from Kubernetes isn't named: Kubernetes takes such a one for its own, and puts it right
// within a second. And its own ones are behind for a moment whenever a pod ends.
func leadsAside(o client.Object) bool {
	slice, ok := o.(*discoveryv1.EndpointSlice)
	return ok && slices.Contains(stackServices, slice.Labels[discoveryv1.LabelServiceName]) && !selfcheck.FromKubernetes(slice)
}

// sliceChanges lets through what happens to those.
var sliceChanges = predicate.Funcs{
	CreateFunc:  func(e event.CreateEvent) bool { return leadsAside(e.Object) },
	UpdateFunc:  func(e event.UpdateEvent) bool { return leadsAside(e.ObjectOld) || leadsAside(e.ObjectNew) },
	DeleteFunc:  func(e event.DeleteEvent) bool { return leadsAside(e.Object) },
	GenericFunc: func(event.GenericEvent) bool { return false },
}

// addSlices adds those in this namespace to what was found.
func (r *ChoClusterReconciler) addSlices(ctx context.Context, namespace string, found map[string]*unstructured.Unstructured) error {
	list := &discoveryv1.EndpointSliceList{}
	if err := r.List(ctx, list, client.InNamespace(namespace), client.MatchingLabelsSelector{Selector: WatchedSlices()}); err != nil {
		return err
	}
	for i := range list.Items {
		slice := &list.Items[i]
		if !leadsAside(slice) {
			continue
		}
		slice.SetGroupVersionKind(sliceKind)
		o := toUnstructured(slice)
		o.Object["spec"] = map[string]any{ // for foundSpec
			"service": slice.Labels[discoveryv1.LabelServiceName], "leadsTo": selfcheck.LeadsTo(slice),
			"writtenWith": writtenWith(slice), "created": slice.CreationTimestamp.UTC().Format(time.RFC3339),
		}
		found[ruleKey(o)] = o
	}
	return nil
}

// findGuests returns the network policies and RoleBindings in the namespace of the monitoring
// stack that chorister didn't make, the cluster-wide policies that open something there, what leadsAside, and the pods of
// addForeignPods. waits tells to look again soon.
func (r *ChoClusterReconciler) findGuests(ctx context.Context, namespace string) (_ map[string]*unstructured.Unstructured, waits bool, _ error) {
	found := map[string]*unstructured.Unstructured{}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return found, false, client.IgnoreNotFound(err)
	}
	ours := map[string]bool{}
	for _, policy := range compiler.CompileMonitoringPolicies(namespace, nil) {
		ours[ruleKey(toUnstructured(policy))] = true
	}
	keeper := &ruleKeeper{target: r.Client}
	clusterWide, err := keeper.list(ctx, clusterPolicyKind, "")
	if err != nil {
		return nil, false, err
	}
	for i := range clusterWide {
		if report.OpensPaths(&clusterWide[i], ns) {
			found[ruleKey(&clusterWide[i])] = &clusterWide[i]
		}
	}
	for _, kind := range append(slices.Clone(pathKinds), roleBindingKind) {
		items, err := keeper.list(ctx, kind, namespace)
		if err != nil {
			return nil, false, err
		}
		for i := range items {
			o := &items[i]
			if kind == roleBindingKind {
				if subjects, _ := o.Object["subjects"].([]any); len(subjects) == 0 {
					continue
				}
				if err := keeper.addRules(ctx, o); err != nil {
					return nil, false, err
				}
			}
			if key := ruleKey(o); !ours[key] { // One that is being deleted counts as long as it is there.
				found[key] = o
			}
		}
	}
	if waits, err = r.addForeignPods(ctx, namespace, found); err != nil {
		return nil, false, err
	}
	return found, waits, r.addSlices(ctx, namespace, found)
}

// checkGuests names in the status what findGuests finds, and puts on record what is new, was
// changed or is gone. The events are saved for the next deliverAudit. settling tells that it has to look again soon.
func (r *ChoClusterReconciler) checkGuests(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) (settling bool, _ error) {
	namespace := audit.MonitoringNamespace(cluster)
	known := map[string]string{}
	var facts []string
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		if rest, ok := strings.CutPrefix(fact, guestFact); ok {
			key, state := compiler.KeyAndState(rest)
			known[key] = state
		} else {
			facts = append(facts, fact)
		}
	}
	var events []audit.Event
	if namespace == "" { // Nobody looks there any more.
		meta.RemoveStatusCondition(&cluster.Status.Conditions, conditionMonitoringClosed)
	} else {
		found, waits, err := r.findGuests(ctx, namespace)
		settling = waits
		setCondition(&cluster.Status.Conditions, guestsCondition(namespace, found, err))
		if err != nil {
			return false, nil // The condition says so, and Loki may need a repair.
		}
		texts := map[string]string{}
		for key := range found {
			texts[key] = cutTo(foundSpec(found[key]), min(max(roomForFound(cluster)/len(found), leastFound), maxFound))
		}
		for _, key := range slices.Sorted(maps.Keys(found)) {
			state := ruleState(found[key])
			facts = append(facts, guestFact+key+" "+state)
			if sameState(known[key], state) {
				continue
			}
			details := map[string]string{monitoringGuests.detail: ruleName(key), "appliesTo": namespace, "found": texts[key], actorUnknownDetail: actorNotSeenReason}
			if opens := opensIfCut(found[key], texts[key]); opens != "" {
				details[opensDetail] = opens
			}
			if known[key] != "" {
				details["changed"] = strconv.FormatBool(true)
			} else if found[key].GetKind() == sliceKind.Kind || behindService(found[key]) != "" {
				details["from"] = found[key].GetCreationTimestamp().UTC().Format(time.RFC3339)
			}
			events = append(events, newAuditEvent(cluster, monitoringGuests.found, auditActorUnknown, auditResultSuccess, details, key, known[key], state))
		}
		for _, key := range slices.Sorted(maps.Keys(known)) {
			if found[key] == nil {
				events = append(events, newAuditEvent(cluster, monitoringGuests.gone, auditActorUnknown, auditResultSuccess,
					map[string]string{monitoringGuests.detail: ruleName(key), actorUnknownDetail: actorNotSeenReason}, key, known[key]))
			}
		}
	}
	slices.Sort(facts) // as checkRuleGroup leaves them
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = facts
	events = calm(cluster, &next.Repeated, func(e audit.Event) audit.Event { return e }, events)
	if len(events) == 0 && slices.Equal(facts, auditedFacts(cluster.Status.Audited)) {
		return settling, nil
	}
	return settling, saveChange(ctx, r.Client, cluster, next, events...)
}

// closeMonitoring makes the namespace of the monitoring stack and the policies that close it, or
// puts back what others changed of them. That comes before the pods, so that they are never
// open, and doesn't wait for the audit log. The events are saved for the next deliverAudit.
func (r *ChoClusterReconciler) closeMonitoring(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	namespace := audit.MonitoringNamespace(cluster)
	if namespace == "" { // switched off
		return nil
	}
	isOurs, namespaceErr := r.ensureMonitoringNamespace(ctx, cluster, namespace)
	if !isOurs || errors.IsConflict(namespaceErr) {
		return namespaceErr
	}
	var wanted []*unstructured.Unstructured
	for _, policy := range compiler.CompileMonitoringPolicies(namespace, map[string]string{
		clusterLabelManagedBy: "chocluster", clusterLabelComponent: "monitoring",
	}) {
		wanted = append(wanted, toUnstructured(policy))
	}
	keeper := &ruleKeeper{home: r.Client, target: r.Client, obj: cluster}
	err := keeper.inspect(ctx, wanted, nil)
	if errors.IsConflict(err) {
		return err
	}
	before := cluster.Status.Rules.DeepCopy()
	err = goerrors.Join(namespaceErr, err, keeper.write(ctx, wanted))
	if !equality.Semantic.DeepEqual(before, cluster.Status.Rules) {
		err = goerrors.Join(err, r.Status().Update(ctx, cluster))
	}
	if err != nil {
		return fmt.Errorf("close the monitoring stack: %w", err)
	}
	return nil
}

// checkGrafanaLogin puts on record that somebody deleted the login of Grafana. That is how an
// administrator gets a new password, and everybody else is locked out by it. ensureGrafanaLogin
// makes the next one. The event is saved for the next deliverAudit.
func (r *ChoClusterReconciler) checkGrafanaLogin(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	namespace := audit.MonitoringNamespace(cluster)
	if namespace == "" {
		return nil
	}
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: grafanaLoginSecret}, secret); client.IgnoreNotFound(err) != nil {
		return err
	}
	now, known := loginFact+string(secret.UID), ""
	facts := slices.DeleteFunc(slices.Clone(auditedFacts(cluster.Status.Audited)), func(fact string) bool {
		if strings.HasPrefix(fact, loginFact) {
			known = fact
			return true
		}
		return false
	})
	if known == now || known == "" && secret.UID == "" {
		return nil
	}
	next := *cluster.Status.Audited.DeepCopy()
	then := "chorister makes another password and starts Grafana again"
	if secret.UID != "" {
		facts = append(facts, now)
		slices.Sort(facts)
		then = "Another one is there already"
	}
	next.Facts = facts
	var events []audit.Event
	if known != "" { // The first one is no news.
		events = calm(cluster, &next.Repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{
			newAuditEvent(cluster, "GrafanaLoginDeleted", auditActorUnknown, auditResultSuccess, map[string]string{
				"namespace": namespace, "changed": "Secret " + namespace + "/" + grafanaLoginSecret + " was deleted. " + then,
				actorUnknownDetail: actorNotSeenReason}, known)})
	}
	return saveChange(ctx, r.Client, cluster, next, events...)
}

func guestsCondition(namespace string, found map[string]*unstructured.Unstructured, err error) metav1.Condition {
	condition := metav1.Condition{Type: conditionMonitoringClosed, Status: metav1.ConditionTrue, Reason: "OnlyChorister",
		Message: fmt.Sprintf("chorister made every network policy and RoleBinding in %s, where the audit log is, and nobody made an EndpointSlice of their own for its Services, or a pod that these lead to", namespace)}
	switch {
	case err != nil:
		condition.Status, condition.Reason = metav1.ConditionUnknown, reasonNotChecked
		condition.Message = fmt.Sprintf("The network policies, RoleBindings, EndpointSlices and pods in %s could not be read: %s", namespace, stableText(err))
	case len(found) > 0:
		names := make([]string, 0, len(found))
		for _, key := range slices.Sorted(maps.Keys(found)) {
			name := ruleName(key) + behindName(heldText(found[key], bySomebody))
			if o := found[key]; o.GetKind() == sliceKind.Kind {
				service, _, _ := unstructured.NestedString(o.Object, "spec", "service")
				to, _, _ := unstructured.NestedString(o.Object, "spec", "leadsTo")
				name += redact.Sprintf(", which leads a part of what is for Service %s to %s", service, to)
			}
			names = append(names, name+behindService(found[key]))
		}
		condition.Status, condition.Reason = metav1.ConditionFalse, "OthersFound"
		condition.Message = fmt.Sprintf("chorister didn't make these, and they can let others reach the audit log, the metrics or the password of Grafana in %s, or lead elsewhere who looks for them. "+
			"It doesn't delete them. Do that if nobody needs them: %s", namespace, joinMessages(names))
	}
	return condition
}

// clustersOfGuest wakes the clusters that have their monitoring stack where something changed.
func (r *ChoClusterReconciler) clustersOfGuest(ctx context.Context, obj client.Object) []reconcile.Request {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := r.List(ctx, clusters); err != nil {
		return nil
	}
	var requests []reconcile.Request
	for i := range clusters.Items {
		if ns := obj.GetNamespace(); ns == "" || ns == audit.MonitoringNamespace(&clusters.Items[i]) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&clusters.Items[i])})
		}
	}
	return requests
}
