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
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

// The audit log is stored through the monitoring stack, so whoever changes a part of it can have the
// log lose something. chorister goes by the same record as for what it makes for components (see
// written_record.go), in the status of the ChoCluster under its seal, and puts right what differs.
// The event about it is made from status.altered, which is saved before that. So it isn't lost if Loki is what
// was changed: the log takes no events until the right Loki runs, see lokiAltered, and then it takes this one.

const (
	stackAlteredMessage = "Somebody else changed a part of the monitoring stack, through which the audit log is stored. chorister puts it right each minute " +
		"until it stays that way. Look at what these say, and take away what changes them: "
)

var monitoringParts = foreignKind{detail: "part", found: "MonitoringPartAltered", gone: "MonitoringPartRestored"}

// stackMaker returns what writes the monitoring stack in this namespace.
func (r *ChoClusterReconciler) stackMaker(cluster *choristerv1alpha1.ChoCluster, namespace string) (*maker, error) {
	if !isOurRecord(cluster) {
		return nil, errNotOurRecord
	}
	next := &choristerv1alpha1.MonitoringRecord{Namespace: namespace}
	if was := cluster.Status.Monitoring; was != nil && was.Namespace == namespace {
		next = was.DeepCopy()
	} else if was != nil { // chorister makes another stack there, and nobody deleted this one.
		next.AuditRetention = was.AuditRetention
		cluster.Status.Written, cluster.Status.Altered = nil, nil
	}
	m := newMaker(r.Client, cluster)
	m.first = cluster.Status.Monitoring == nil
	cluster.Status.Monitoring = next
	return m, nil
}

// keepOthers keeps what is on record of parts that aren't put this time.
func (m *maker) keepOthers() {
	for _, record := range m.records {
		if m.seen[record.Kind+"/"+record.Name] {
			continue
		}
		m.see(record.Kind, record.Name)
		if last := m.last(record.Kind, record.Name); last != nil {
			m.found = append(m.found, *last)
		}
	}
}

// checkStack puts on record what status.altered of the ChoCluster says and what is over. The events are
// saved for the next deliverAudit.
func (r *ChoClusterReconciler) checkStack(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	now := map[string]string{}
	known, facts := stackKnown(cluster)
	namespace := ""
	if cluster.Status.Monitoring != nil {
		namespace = cluster.Status.Monitoring.Namespace
	}
	altered, end, err := r.alteredPods(ctx, cluster, known)
	if err != nil {
		return err
	}
	for _, one := range cluster.Status.Altered {
		state, _, _ := unstructured.NestedString(alteredObject(one, namespace, "").Object, programsField)
		altered[one.Kind+"/"+namespace+"/"+one.Name] = alteredPart{one: one, state: state}
	}
	var events []audit.Event
	room := min(max(roomForFound(cluster)/max(len(altered), 1), leastFound), maxFound)
	for _, key := range slices.Sorted(maps.Keys(altered)) {
		one := altered[key].one
		now[key] = altered[key].state
		facts = append(facts, compiler.StackFact+key+" "+now[key])
		was, _, _ := strings.Cut(known[key], "@")
		if is, _, _ := strings.Cut(now[key], "@"); was == is {
			continue
		}
		object := alteredObject(one, namespace, "in status.altered of the ChoCluster and in the audit log")
		details := map[string]string{monitoringParts.detail: ruleName(key), "found": cutTo(foundSpec(object), room), actorUnknownDetail: actorNotSeenReason}
		if one.From != nil {
			details["from"] = one.From.UTC().Format(time.RFC3339)
		}
		// The same can come back after it was right, and that is another event.
		events = append(events, newAuditEvent(cluster, monitoringParts.found, auditActorUnknown, auditResultSuccess, details, key, now[key], one.Since.UTC().Format(time.RFC3339)))
	}
	for _, key := range slices.Sorted(maps.Keys(known)) {
		if now[key] == "" {
			events = append(events, newAuditEvent(cluster, monitoringParts.gone, auditActorUnknown, auditResultSuccess,
				map[string]string{monitoringParts.detail: ruleName(key), actorUnknownDetail: actorNotSeenReason}, key, known[key]))
		}
	}
	slices.Sort(facts)
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = facts
	events = calm(cluster, &next.Repeated, func(e audit.Event) audit.Event { return e }, events)
	if len(events) > 0 || !slices.Equal(facts, auditedFacts(cluster.Status.Audited)) {
		if err := saveChange(ctx, r.Client, cluster, next, events...); err != nil {
			return err
		}
	}
	return r.endPods(ctx, cluster, end) // Only now: afterwards nothing shows what was changed.
}

// lokiAlteredAt is lokiAltered for the Loki at this address, if one of chorister is there.
func lokiAlteredAt(ctx context.Context, c client.Reader, lokiURL string) error {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := c.List(ctx, clusters); err != nil {
		return fmt.Errorf("find out whether somebody changed Loki: %w", err)
	}
	for i := range clusters.Items {
		if audit.ClusterLokiURL(&clusters.Items[i]) == lokiURL {
			return lokiAltered(ctx, c, &clusters.Items[i])
		}
	}
	return nil
}

// LokiPod returns what says which pod is the Loki at an address, for the audit log, or "" if no ChoCluster runs one there. Its
// name isn't good enough: an EndpointSlice that somebody adds for Service loki has a part of the events go elsewhere,
// and so can others who decide where a name leads. The pod has to come from the Deployment of chorister, and to be what that
// says, or what each pod becomes on its way in, see monitoring_pods.go. c must not read from a cache.
func LokiPod(c client.Reader) func(ctx context.Context, lokiURL string) (string, error) {
	var known string                                                   // The one that was right the last time, as it was then.
	return func(ctx context.Context, lokiURL string) (string, error) { // The audit log calls it once at a time.
		clusters := &choristerv1alpha1.ChoClusterList{}
		if err := c.List(ctx, clusters); err != nil {
			return "", fmt.Errorf("look for the pod of Loki: %w", err)
		}
		at := slices.IndexFunc(clusters.Items, func(cluster choristerv1alpha1.ChoCluster) bool { return audit.ClusterLokiURL(&cluster) == lokiURL })
		if at < 0 {
			return "", nil
		}
		namespace, ofLoki := client.InNamespace(audit.MonitoringNamespace(&clusters.Items[at])), client.MatchingLabels{"app": "loki"}
		pods, sets, deployment := &corev1.PodList{}, &appsv1.ReplicaSetList{}, &appsv1.Deployment{}
		if err := c.List(ctx, pods, namespace, ofLoki); err != nil {
			return "", fmt.Errorf("look for the pod of Loki: %w", err)
		}
		why := redact.Errorf("no pod of the Loki in %s is ready", string(namespace))
		for i := range pods.Items {
			pod := &pods.Items[i]
			if !pod.DeletionTimestamp.IsZero() || pod.Status.PodIP == "" ||
				!slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool { return c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue }) {
				continue
			}
			if now := string(pod.UID) + "/" + pod.ResourceVersion; now != known {
				if deployment.UID == "" {
					if err := c.Get(ctx, client.ObjectKey{Namespace: string(namespace), Name: "loki"}, deployment); err != nil {
						return "", fmt.Errorf("look for the pod of Loki: %w", err)
					}
					if err := c.List(ctx, sets, namespace, ofLoki); err != nil {
						return "", fmt.Errorf("look for the pod of Loki: %w", err)
					}
				}
				if !slices.ContainsFunc(sets.Items, func(set appsv1.ReplicaSet) bool {
					return metav1.IsControlledBy(pod, &set) && metav1.IsControlledBy(&set, deployment)
				}) {
					continue
				}
				differ, err := addedToPod(pod, "ReplicaSet", &deployment.Spec.Template.Spec)
				if err != nil {
					return "", fmt.Errorf("compare the pod of Loki with its Deployment: %w", err)
				}
				if len(differ) > 0 && !isAccepted(&clusters.Items[at], &stackPod{pod: pod, part: "loki", fields: differ}) {
					why = redact.Errorf("pod %s in %s isn't the Loki that chorister made. These differ: %s. What has to be in the audit log waits until the right one runs",
						pod.Name, string(namespace), redact.Join(shorten(namesOf(differ), "in the audit log"), ", "))
					continue
				}
				known = now
			}
			return net.JoinHostPort(pod.Status.PodIP, "3100"), nil // as in ClusterLokiURL
		}
		return "", why
	}
}

// lokiAltered returns an error as long as the Loki of a ChoCluster is what somebody else made of it: what is written
// there meanwhile may never get into the log. If it stays that way although chorister has put it right, such
// as with a webhook that adds something, it is none: that is on record, and nothing would go on otherwise.
func lokiAltered(ctx context.Context, c client.Reader, cluster *choristerv1alpha1.ChoCluster) error {
	if cluster.Status.Monitoring == nil || cluster.Status.Monitoring.Namespace != audit.MonitoringNamespace(cluster) {
		return nil
	}
	m := &maker{component: cluster, records: cluster.Status.Written}
	namespace := cluster.Status.Monitoring.Namespace
	deployment := &appsv1.Deployment{}
	restarts := false // The pods of before may still be there.
	for _, part := range []struct {
		object     client.Object
		kind, name string
	}{{deployment, "Deployment", "loki"}, {&corev1.Service{}, "Service", "loki"}, {&corev1.ConfigMap{}, "ConfigMap", lokiConfigMap}} {
		record := m.record(part.kind, part.name)
		if record == nil {
			continue
		}
		if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: part.name}, part.object); client.IgnoreNotFound(err) != nil {
			return err
		}
		ours, err := m.isOurs(record, part.object)
		if err != nil {
			return err
		}
		if !ours && (!record.Writing || record.Next != "") {
			return redact.Errorf("somebody else changed %s %s in %s, through which the audit log is stored. What has to be in it waits until chorister has put that right", part.kind, part.name, namespace)
		}
		restarts = restarts || part.kind != "Service" && slices.ContainsFunc(cluster.Status.Altered, func(o choristerv1alpha1.AlteredObject) bool {
			return o.Kind == part.kind && o.Name == part.name
		})
	}
	if s := deployment.Status; restarts && (s.ObservedGeneration != deployment.Generation || s.Replicas > s.UpdatedReplicas) {
		return redact.Errorf("the Loki in %s that somebody else changed still runs. What has to be in the audit log waits until the right one does", namespace)
	}
	return nil
}

// stackChanges lets through what others can have changed of the monitoring stack, and when a part of it runs again.
var stackChanges = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	DeleteFunc:  func(e event.DeleteEvent) bool { return ofTheStack(e.Object) },
	UpdateFunc: func(e event.UpdateEvent) bool {
		before, after := e.ObjectOld, e.ObjectNew
		if !ofTheStack(before) && !ofTheStack(after) {
			return false
		}
		if ownersChanged.Update(e) {
			return true
		}
		if a, ok := after.(*appsv1.Deployment); ok {
			b := before.(*appsv1.Deployment)
			return b.Generation != a.Generation || b.Status.ReadyReplicas != a.Status.ReadyReplicas || b.Status.Replicas != a.Status.Replicas ||
				!equality.Semantic.DeepEqual(b.Labels, a.Labels) || b.Annotations[writtenAnnotation] != a.Annotations[writtenAnnotation]
		}
		if a, ok := after.(*corev1.PersistentVolumeClaim); ok {
			return !equality.Semantic.DeepEqual(before.(*corev1.PersistentVolumeClaim).Spec, a.Spec) || !equality.Semantic.DeepEqual(before.GetLabels(), a.Labels)
		}
		return before.GetResourceVersion() != after.GetResourceVersion()
	},
}

func ofTheStack(object client.Object) bool {
	return object.GetLabels()[clusterLabelManagedBy] == "chocluster"
}
