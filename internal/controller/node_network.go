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
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// A pod on the network of its node reaches every pod on that node, and no network policy
// stops it. Every cluster has some of its own, so chorister doesn't refuse them, but puts
// each one on record that it didn't know: once for what makes the pods, not for each pod.

const (
	actionNodePodsFound = "NodeNetworkPodsFound"
	actionNodePodsGone  = "NodeNetworkPodsGone"
	// actionNodePodsRecorded is for pods that an earlier version of chorister had on record, see podFormat.
	actionNodePodsRecorded = "NodeNetworkPodsRecorded"

	// nodePodsFact marks in status.audited of the ChoCluster what is on record.
	nodePodsFact = "nodePods="
	// nodePodsKept is how long chorister remembers what has no pods any more. An update can
	// leave a DaemonSet without any for a moment, and a CronJob has none most of the time.
	nodePodsKept = 24 * time.Hour
	// maxNodePodEvents is how many events one look may bring. The next one brings more.
	maxNodePodEvents = 50
	stillThere       = "-"
)

// nodePodChanges lets through what checkNodePods has to look at.
var nodePodChanges = predicate.Funcs{
	CreateFunc: func(e event.CreateEvent) bool {
		pod, ok := e.Object.(*corev1.Pod)
		return ok && pod.Spec.HostNetwork
	},
	UpdateFunc: func(e event.UpdateEvent) bool {
		before, ok := e.ObjectOld.(*corev1.Pod)
		after, ok2 := e.ObjectNew.(*corev1.Pod)
		return ok && ok2 && after.Spec.HostNetwork && podState(before) != podState(after)
	},
	DeleteFunc:  func(event.DeleteEvent) bool { return false }, // It isn't forgotten at once.
	GenericFunc: func(event.GenericEvent) bool { return false },
}

var scheduledJob = regexp.MustCompile(`^(.+)-[0-9]{8,}$`)

// workloadOf names what makes a pod, as kind namespace/name, by what the pod says. That is only
// a claim, so what the pod runs is on record too. static is for a pod that the kubelet
// starts from a file on its node.
func workloadOf(pod *corev1.Pod) (name string, static bool) {
	kind, name := kindPods, pod.Name
	if owner := metav1.GetControllerOf(pod); owner != nil {
		kind, name = owner.Kind, owner.Name
		job := scheduledJob.FindStringSubmatch(name)
		hash := pod.Labels["pod-template-hash"]
		switch {
		case kind == "Node":
			kind, name, static = "static Pod", strings.TrimSuffix(pod.Name, "-"+owner.Name), true
		case kind == "ReplicaSet" && hash != "" && strings.HasSuffix(name, "-"+hash):
			kind, name = kindDeployment, strings.TrimSuffix(name, "-"+hash)
		case kind == "Job" && job != nil:
			kind, name = kindCronJob, job[1]
		}
	} else if pod.GenerateName != "" {
		name = pod.GenerateName + "*"
	}
	return kind + " " + pod.Namespace + "/" + name, static
}

// nodePods are the pods on the network of their node that one thing makes, and that run the same and may do the same.
type nodePods struct {
	strangerPods
	workload string
	nodes    map[string]bool
}

// kindOfNodePod is the hash of kindOfPod for a pod on the network of its node.
func kindOfNodePod(pod *corev1.Pod, static bool) string {
	if static { // Their arguments and variables have the address of the node, and one more node is no news.
		pod = pod.DeepCopy()
		for _, list := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
			for i := range list {
				list[i].Command, list[i].Args, list[i].Env = nil, nil, nil
			}
		}
	}
	_, kind := kindOfPod(pod, namesOfLogins)
	return kind
}

// checkNodePods puts on record which pods use the network of their node. The events are saved
// for the next deliverAudit.
func (r *ChoClusterReconciler) checkNodePods(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods); err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	there := map[string]*nodePods{} // by what is in the fact besides the time
	runs := map[string]bool{}       // the workloads of there
	for i := range pods.Items {
		pod := &pods.Items[i]
		if !pod.Spec.HostNetwork || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		workload, static := workloadOf(pod)
		key := podFormat() + "." + kindOfNodePod(pod, static) + " " + workload
		if there[key] == nil {
			there[key] = &nodePods{workload: workload, nodes: map[string]bool{}}
		}
		there[key].pods = append(there[key].pods, pod)
		there[key].nodes[pod.Spec.NodeName] = true
		runs[workload] = true
	}

	var facts []string
	var events []audit.Event
	known, workloads := map[string]bool{}, map[string]bool{}
	otherFormat := map[string]bool{} // the workloads that another version of chorister has put on record
	now := time.Now()
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		rest, mine := strings.CutPrefix(fact, nodePodsFact)
		if !mine {
			facts = append(facts, fact)
			continue
		}
		gone, key, _ := strings.Cut(rest, " ")
		_, workload, _ := strings.Cut(key, " ")
		if runs[workload] && !strings.HasPrefix(key, podFormat()+".") {
			otherFormat[workload] = true
			continue
		}
		if there[key] != nil {
			gone = stillThere
		} else if gone == stillThere {
			gone = now.UTC().Format(time.RFC3339)
		} else if at, err := time.Parse(time.RFC3339, gone); err != nil || now.Sub(at) > nodePodsKept {
			events = append(events, newAuditEvent(cluster, actionNodePodsGone, auditActorUnknown, auditResultSuccess,
				map[string]string{"workload": workload, "goneBefore": gone, actorUnknownDetail: actorNotSeenReason}, key))
			continue
		}
		known[key], workloads[workload] = true, true
		facts = append(facts, nodePodsFact+gone+" "+key)
	}
	fresh := slices.DeleteFunc(slices.Sorted(maps.Keys(there)), func(key string) bool { return known[key] })
	var again []string
	fresh = slices.DeleteFunc(fresh, func(key string) bool {
		if otherFormat[there[key].workload] {
			again = append(again, key)
		}
		return otherFormat[there[key].workload]
	})
	if len(again) > 0 {
		details, err := recordedAgain(cluster, there, again)
		if err != nil {
			return err
		}
		events = append(events, newAuditEvent(cluster, actionNodePodsRecorded, auditActorController, auditResultSuccess, details, again...))
		for _, key := range again {
			facts = append(facts, nodePodsFact+stillThere+" "+key)
		}
	}
	fresh = fresh[:min(len(fresh), max(maxNodePodEvents-len(events), 0))]
	for _, key := range fresh {
		found := there[key]
		details := map[string]string{"workload": found.workload, actorUnknownDetail: actorNotSeenReason,
			"nodes": redact.Join(slices.Sorted(maps.Keys(found.nodes)), ", ")}
		for name, value := range found.object("", namesOfLogins).Object["spec"].(map[string]any) {
			text, isText := value.(string)
			if !isText { // what the pods run and may do, as in the events about pods that no component explains
				data, err := json.Marshal(redact.Runs(value))
				if err != nil {
					return fmt.Errorf("write down %s of %s: %w", name, found.workload, err)
				}
				text = cutTo(string(data), min(max(roomForFound(cluster)/len(fresh), leastFound), maxFound))
			}
			if text != "" {
				details[name] = text
			}
		}
		if workloads[found.workload] {
			details["changed"] = strconv.FormatBool(true)
		}
		events = append(events, newAuditEvent(cluster, actionNodePodsFound, auditActorUnknown, auditResultSuccess, details, key))
		facts = append(facts, nodePodsFact+stillThere+" "+key)
	}
	slices.Sort(facts) // as checkRuleGroup leaves them
	if len(events) == 0 && slices.Equal(facts, auditedFacts(cluster.Status.Audited)) {
		return nil
	}
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = facts
	return saveChange(ctx, r.Client, cluster, next, events...)
}

// recordedAgain describes the pods whose workload another version of chorister has put on record.
func recordedAgain(cluster *choristerv1alpha1.ChoCluster, there map[string]*nodePods, keys []string) (map[string]string, error) {
	details := map[string]string{"reason": "this version of chorister compares other fields of a pod than the one before. If somebody changed what one of these runs " +
		"while chorister was updated, it isn't told apart from the update"}
	var workloads []string
	seen := map[string]int{}
	for _, key := range keys {
		one := there[key]
		name := one.workload
		if seen[name]++; seen[name] > 1 {
			name = fmt.Sprintf("%s (%d)", name, seen[name])
		}
		spec := one.object("", namesOfLogins).Object["spec"].(map[string]any)
		data, err := json.Marshal(redact.Runs(spec["runs"]))
		if err != nil {
			return nil, fmt.Errorf("write down what %s runs: %w", name, err)
		}
		workloads = append(workloads, fmt.Sprintf("%s (%s on %s)", name, spec["image"], redact.Join(slices.Sorted(maps.Keys(one.nodes)), ", ")))
		details["found."+name] = cutTo(string(data), min(max(roomForFound(cluster)/len(keys), leastFound), maxFound))
	}
	details["workloads"] = redact.Join(workloads, "; ")
	return details, nil
}
