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
	"regexp"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

// The Deployments of the monitoring stack can say what they should while a pod of them runs something else: the
// image of a running pod can be changed, and it can get one more container. Kubernetes puts neither right.
// So chorister compares each pod with its Deployment. What differs is on record as a changed part, and the
// audit log isn't written to such a Loki, see LokiPod. chorister ends that pod, and the Deployment starts a right one.
//
// A webhook can change each pod on its way in, such as one that adds a container or takes images from
// a mirror. Ending pods doesn't help then, and the log would never go on. So chorister asks the API server what would
// become of a new pod, without making one. If that is what runs, it says so once, and goes on. As long as such a pod runs
// it asks again: when the webhook is gone, the pod of Loki has to end like any other that isn't what its Deployment says.

const (
	// kindEachPod is the kind under which it is on record that each pod of a part is changed on its way in.
	kindEachPod    = "Pods"
	revisionOfApps = "deployment.kubernetes.io/revision"
	podsController = "kube-controller-manager"
)

// stackPod is a pod of the monitoring stack that isn't what its Deployment says.
type stackPod struct {
	pod  *corev1.Pod
	part string
	// planned is the pod as it would be without anybody's change.
	planned *corev1.Pod
	fields  []changedField
}

// key is what it is on record as.
func (p *stackPod) key() string { return kindPods + "/" + p.pod.Namespace + "/" + p.pod.Name }

// exact changes with anything that somebody changes in the pod, as far as that may be on record. What differs in it says
// Kubernetes with the generation, and not the values: another version of chorister may show more or less of the same ones.
func (p *stackPod) exact() string {
	what := shortHash(pathsOf(p.fields))
	if p.pod.Generation == 0 { // Kubernetes before 1.34 counts nothing here.
		what = differenceHash(p.fields)
	}
	generation := p.pod.Generation
	if generation > 0 && !p.pod.DeletionTimestamp.IsZero() { // Kubernetes counts that one too, and it changes nothing in the pod.
		generation--
	}
	return fmt.Sprintf("%s.%s.%d", what, p.pod.UID, generation)
}

func pathsOf(fields []changedField) []string {
	paths := make([]string, len(fields))
	for i, field := range fields {
		paths[i] = field.path
	}
	return paths
}

func differenceHash(fields []changedField) string {
	return shortHash(pathsOf(fields), valuesOf(fields))
}

// plannedPod returns the pod that a Deployment of the stack makes with this ReplicaSet. Only the newest has to say
// what the Deployment does: the pods of an older one end soon, and nobody changed them.
func plannedPod(deployment *appsv1.Deployment, set *appsv1.ReplicaSet) *corev1.Pod {
	template := deployment.Spec.Template
	if deployment.Status.ObservedGeneration != deployment.Generation || deployment.Annotations[revisionOfApps] != set.Annotations[revisionOfApps] {
		template = set.Spec.Template
	}
	controller := true
	return &corev1.Pod{Spec: *template.Spec.DeepCopy(), ObjectMeta: metav1.ObjectMeta{
		GenerateName: set.Name + "-", Namespace: set.Namespace, Annotations: maps.Clone(template.Annotations), Labels: maps.Clone(set.Spec.Template.Labels),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: appsv1.SchemeGroupVersion.String(), Kind: "ReplicaSet", Name: set.Name, UID: set.UID, Controller: &controller}},
	}}
}

// changedPods returns the pods of the monitoring stack that aren't what they should be, and of which parts there are any.
func (r *ChoClusterReconciler) changedPods(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) (changed []stackPod, there map[string]bool, err error) {
	there = map[string]bool{}
	if cluster.Status.Monitoring == nil || cluster.Status.Monitoring.Namespace != audit.MonitoringNamespace(cluster) {
		return nil, there, nil
	}
	namespace := client.InNamespace(cluster.Status.Monitoring.Namespace)
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, namespace); err != nil {
		return nil, nil, fmt.Errorf("look at the pods of the monitoring stack: %w", err)
	}
	sets := &appsv1.ReplicaSetList{}
	deployments := map[string]*appsv1.Deployment{}
	for i := range pods.Items {
		pod := &pods.Items[i]
		part := pod.Labels["app"]
		if !slices.Contains(stackServices, part) || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if len(deployments) == 0 {
			reader := r.APIReader // They change seldom, and nothing else here needs a watch on them.
			if reader == nil {
				reader = r.Client
			}
			if err := reader.List(ctx, sets, namespace); err != nil {
				return nil, nil, fmt.Errorf("look at the pods of the monitoring stack: %w", err)
			}
		}
		if deployments[part] == nil {
			deployments[part] = &appsv1.Deployment{}
			if err := r.Get(ctx, client.ObjectKey{Namespace: string(namespace), Name: part}, deployments[part]); client.IgnoreNotFound(err) != nil {
				return nil, nil, fmt.Errorf("look at the pods of the monitoring stack: %w", err)
			}
		}
		deployment := deployments[part]
		at := slices.IndexFunc(sets.Items, func(set appsv1.ReplicaSet) bool {
			return metav1.IsControlledBy(pod, &set) && metav1.IsControlledBy(&set, deployment)
		})
		if at < 0 {
			continue // It isn't from chorister, see addForeignPods.
		}
		if pod.DeletionTimestamp.IsZero() {
			there[part] = true
		}
		planned := plannedPod(deployment, &sets.Items[at])
		fields, err := addedToPod(pod, "ReplicaSet", &planned.Spec)
		if err != nil {
			return nil, nil, fmt.Errorf("compare pod %s with its Deployment: %w", pod.Name, err)
		}
		if len(fields) > 0 {
			changed = append(changed, stackPod{pod: pod, part: part, planned: planned, fields: fields})
		}
	}
	return changed, there, nil
}

// alteredPart is a part of the monitoring stack that differs. state changes when that is news, up to the first @.
type alteredPart struct {
	one   choristerv1alpha1.AlteredObject
	state string
	// old says that the pod came that way, and that new ones no longer do.
	old bool
}

// alteredPods returns what is to be on record about the pods of the stack, by key, and the pods of Loki that have to
// end. known is what is on record.
func (r *ChoClusterReconciler) alteredPods(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, known map[string]string) (map[string]alteredPart, []*corev1.Pod, error) {
	changed, there, err := r.changedPods(ctx, cluster)
	if err != nil {
		return nil, nil, err
	}
	found := map[string]alteredPart{}
	var end []*corev1.Pod
	namespace := audit.MonitoringNamespace(cluster)
	before, old := r.noLonger[namespace], map[types.UID]time.Time{}
	if r.noLonger == nil {
		r.noLonger = map[string]map[types.UID]time.Time{}
	}
	r.noLonger[namespace] = old
	for i := range changed {
		p := &changed[i]
		each := kindEachPod + "/" + p.pod.Namespace + "/" + p.part
		if state, exact, _ := strings.Cut(known[each], "@"); exact == p.exact() {
			one, err := r.eachPodAltered(ctx, p, p.fields)
			if err != nil {
				return nil, nil, err
			}
			isOld := r.comesNoLonger(ctx, p)
			if isOld {
				since, seen := before[p.pod.UID]
				if !seen {
					since = time.Now()
				}
				old[p.pod.UID] = since
				// Not at once: a webhook that doesn't answer in time is left out, and the next pod has what it adds again.
				if p.part == "loki" && p.pod.DeletionTimestamp.IsZero() && time.Since(since) >= uneditedInterval {
					end = append(end, p.pod)
				}
			}
			found[each] = alteredPart{one, state + "@" + exact, isOld}
			continue
		}
		state := differenceHash(p.fields)
		common, again, err := r.onTheWayIn(ctx, p)
		if err != nil {
			// The next one tells whether it comes back. Nobody can have changed that one if it is as it was made.
			again = again && isAsMade(p.pod) && slices.ContainsFunc(slices.Collect(maps.Keys(known)), func(key string) bool {
				return strings.HasPrefix(key, kindPods+"/"+p.pod.Namespace+"/"+p.part+"-") && key != p.key() && strings.HasPrefix(known[key], state+"@")
			})
			if common = nil; again {
				common = p.fields
			} else {
				logf.FromContext(ctx).Info("Could not find out what becomes of a new pod", "pod", p.pod.Name, "reason", err.Error())
			}
		}
		if common != nil {
			one, err := r.eachPodAltered(ctx, p, common)
			if err != nil {
				return nil, nil, err
			}
			found[each] = alteredPart{one: one, state: differenceHash(common) + "@" + p.exact()}
			continue
		}
		if was, exact, _ := strings.Cut(known[p.key()], "@"); exact == p.exact() {
			state = was
		}
		by, from := podWriter(p.pod)
		found[p.key()] = alteredPart{one: choristerv1alpha1.AlteredObject{Kind: kindPods, Name: p.pod.Name,
			Fields: namesOf(p.fields), Values: valuesOf(p.fields), By: by, From: &from, Since: from}, state: state + "@" + p.exact()}
		if p.part == "loki" && p.pod.DeletionTimestamp.IsZero() && (err == nil || !isPassing(err)) {
			end = append(end, p.pod)
		}
	}
	for key, state := range known { // It is over when another one is there.
		rest, isPod := strings.CutPrefix(key, kindPods+"/")
		_, name, _ := strings.Cut(rest, "/")
		if part, _, _ := strings.Cut(name, "-"); isPod && !there[part] && found[key].state == "" && namespace != "" {
			found[key] = alteredPart{state: state}
		}
	}
	return found, end, nil
}

func (r *ChoClusterReconciler) eachPodAltered(ctx context.Context, p *stackPod, fields []changedField) (choristerv1alpha1.AlteredObject, error) {
	webhooks, err := webhookcert.OfOthers(ctx, r.Client, corev1.Resource("pods"))
	if err != nil {
		return choristerv1alpha1.AlteredObject{}, err
	}
	return choristerv1alpha1.AlteredObject{Kind: kindEachPod, Name: p.part, Fields: namesOf(fields), Values: valuesOf(fields),
		By: onTheWay(webhooks), From: &p.pod.CreationTimestamp, Since: p.pod.CreationTimestamp}, nil
}

// isAccepted says whether it is on record that this pod is what each one becomes on its way in.
func isAccepted(cluster *choristerv1alpha1.ChoCluster, p *stackPod) bool {
	if !isOurRecord(cluster) {
		return false
	}
	known, _ := stackKnown(cluster)
	_, exact, _ := strings.Cut(known[kindEachPod+"/"+p.pod.Namespace+"/"+p.part], "@")
	return exact == p.exact()
}

// comesNoLonger says whether new pods don't get all any more that this one got on its way in. If nobody can tell, they do.
func (r *ChoClusterReconciler) comesNoLonger(ctx context.Context, p *stackPod) bool {
	next := p.planned.DeepCopy()
	err := r.Create(ctx, next, client.DryRunAll)
	var fields []changedField
	if err == nil {
		fields, err = addedToPod(next, "ReplicaSet", &p.planned.Spec)
	}
	if err != nil {
		logf.FromContext(ctx).Info("Could not find out what becomes of a new pod", "pod", p.pod.Name, "reason", err.Error())
		return false
	}
	return slices.ContainsFunc(p.fields, func(had changedField) bool {
		return !slices.ContainsFunc(fields, func(has changedField) bool { // Some have another name in each pod, but not what decides what runs.
			return has.path == had.path || !saysWhatRuns(had.path) && listOf(has.path) == listOf(had.path)
		})
	})
}

// onTheWayIn asks the API server what would become of a new pod. It returns what of the differences each pod has if
// that explains all of them, or nothing. With an error nobody knows, and again says that the next pod can tell.
func (r *ChoClusterReconciler) onTheWayIn(ctx context.Context, p *stackPod) (common []changedField, again bool, err error) {
	if slices.ContainsFunc(p.fields, func(f changedField) bool { return strings.HasPrefix(f.path, "ephemeralContainers") }) {
		return nil, false, nil // No new pod has one.
	}
	ask := func() (*corev1.Pod, error) {
		pod := p.planned.DeepCopy()
		return pod, r.Create(ctx, pod, client.DryRunAll)
	}
	next, err := ask()
	if err != nil {
		return nil, !isPassing(err), err
	}
	rest, err := addedToPod(p.pod, "ReplicaSet", &next.Spec)
	if err != nil || len(rest) == 0 {
		return p.fields, false, err
	}
	// Some webhooks put something else into each pod, such as a volume with a new name. A second one shows where.
	another, err := ask()
	if err != nil {
		return nil, !isPassing(err), err
	}
	varies, err := addedToPod(another, "ReplicaSet", &next.Spec)
	if err != nil {
		return nil, false, err
	}
	changing := map[string]bool{}
	for _, field := range varies {
		changing[field.path], changing[listOf(field.path)] = true, true
	}
	doesVary := func(field changedField) bool {
		return !saysWhatRuns(field.path) && (changing[field.path] || changing[listOf(field.path)])
	}
	if slices.ContainsFunc(rest, func(field changedField) bool { return !doesVary(field) }) {
		return nil, false, nil
	}
	common = slices.DeleteFunc(slices.Clone(p.fields), doesVary)
	for _, path := range slices.Sorted(maps.Keys(changing)) {
		if !inLastBrackets.MatchString(path) {
			common = append(common, changedField{path: path, is: "something else in each pod"})
		}
	}
	return inOrder(common), false, nil
}

var inLastBrackets = regexp.MustCompile(inBrackets.String() + `$`)

// listOf returns the list that the last entry of a path is in.
func listOf(path string) string { return inLastBrackets.ReplaceAllString(path, "") }

// saysWhatRuns says whether a field of a pod decides which program runs in it, and as whom.
func saysWhatRuns(path string) bool {
	parts := withoutNames(path)
	return len(parts) == 1 && parts[0] != "volumes" || slices.Contains([]string{"image", "command", "args"}, parts[len(parts)-1])
}

// isPassing says whether a request can succeed later, as it is.
func isPassing(err error) bool {
	return errors.ReasonForError(err) == metav1.StatusReasonUnknown || errors.IsInternalError(err) || errors.IsServerTimeout(err) || errors.IsTimeout(err) ||
		errors.IsTooManyRequests(err) || errors.IsServiceUnavailable(err)
}

// isAsMade says whether nobody has changed a pod since it was made. Kubernetes counts the changes since version 1.34.
func isAsMade(pod *corev1.Pod) bool {
	if pod.Generation > 0 {
		return pod.Generation == 1
	}
	_, last := podWriter(pod)
	return len(pod.ManagedFields) > 0 && last.Equal(&pod.CreationTimestamp)
}

// podWriter returns who last wrote a pod, as that one calls itself, and when.
func podWriter(pod *corev1.Pod) (string, metav1.Time) {
	last := metav1.ManagedFieldsEntry{Manager: podsController, Time: &pod.CreationTimestamp}
	for _, entry := range pod.ManagedFields {
		if entry.Subresource != ofStatus && entry.Time != nil && !entry.Time.Before(last.Time) && (last.Time.Before(entry.Time) || entry.Manager != podsController) {
			last = entry
		}
	}
	if last.Manager == podsController && last.Time.Equal(&pod.CreationTimestamp) {
		return somebodyUnknown, *last.Time
	}
	return redact.Sprintf("who calls itself %q, at %s", last.Manager, last.Time.UTC().Format(time.RFC3339)), *last.Time
}

// endPods ends pods of Loki that aren't what they should be, unless its Deployment isn't right either: then the
// next pod comes with that. The log is on a volume, and stays.
func (r *ChoClusterReconciler) endPods(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, pods []*corev1.Pod) error {
	if len(pods) == 0 || lokiAltered(ctx, r.Client, cluster) != nil {
		return nil
	}
	for _, pod := range pods {
		err := r.Delete(ctx, pod, client.Preconditions{UID: &pod.UID, ResourceVersion: &pod.ResourceVersion})
		if errors.IsNotFound(err) || errors.IsConflict(err) { // The next look sees what became of it.
			continue
		}
		if err != nil {
			return fmt.Errorf("end pod %s, which isn't what chorister made: %w", pod.Name, err)
		}
		logf.FromContext(ctx).Info("Ended Pod of Loki, which was not what chorister made", "name", pod.Name)
	}
	return nil
}

// stackKnown returns what is on record of the parts of the monitoring stack, by key, and all other facts.
func stackKnown(cluster *choristerv1alpha1.ChoCluster) (known map[string]string, others []string) {
	known = map[string]string{}
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		if rest, ok := strings.CutPrefix(fact, compiler.StackFact); ok {
			key, state := compiler.KeyAndState(rest)
			known[key] = state
		} else {
			others = append(others, fact)
		}
	}
	return known, others
}

// addPodsToCondition says in AsWritten which pods of the stack differ. m.finish has said it of the other parts, and
// may have said that all is right. So the time since when it is so comes from before.
func addPodsToCondition(cluster *choristerv1alpha1.ChoCluster, found map[string]alteredPart, before []metav1.Condition) {
	var texts []string
	for _, key := range slices.Sorted(maps.Keys(found)) {
		switch one := found[key].one; {
		case found[key].old: // Who is asked now says nothing about it.
			ends := "Delete the one that runs"
			if one.Name == "loki" {
				ends = "chorister ends the one that runs after a minute"
			}
			texts = append(texts, redact.Sprintf("%s %s (since %s: %s. The one that runs got that on its way into the cluster. New pods no longer become that. %s, and Kubernetes starts another one)",
				one.Kind, one.Name, one.Since.UTC().Format(time.RFC3339), redact.Join(shorten(one.Fields, "in the audit log"), ", "), ends))
		case one.Kind != "":
			texts = append(texts, describeOne(one, "in the audit log"))
		}
	}
	condition := meta.FindStatusCondition(cluster.Status.Conditions, conditionAsWritten)
	if len(texts) == 0 || condition == nil {
		return
	}
	next := *condition.DeepCopy()
	if next.Status == metav1.ConditionTrue {
		next.Status, next.Reason, next.Message = metav1.ConditionFalse, reasonAltered, stackAlteredMessage
	} else {
		next.Message += "; "
	}
	next.Message += joinMessages(texts)
	setCondition(&cluster.Status.Conditions, next)
	if was := meta.FindStatusCondition(before, conditionAsWritten); was != nil && was.Status == next.Status {
		meta.FindStatusCondition(cluster.Status.Conditions, conditionAsWritten).LastTransitionTime = was.LastTransitionTime
	}
}

// stackPodChanges lets through who changes what a pod of the monitoring stack runs, or which pods the Services of it lead to.
var stackPodChanges = predicate.Funcs{
	CreateFunc:  func(e event.CreateEvent) bool { return slices.Contains(stackServices, e.Object.GetLabels()["app"]) },
	DeleteFunc:  func(e event.DeleteEvent) bool { return slices.Contains(stackServices, e.Object.GetLabels()["app"]) },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		before, ok := e.ObjectOld.(*corev1.Pod)
		after, isToo := e.ObjectNew.(*corev1.Pod)
		if ok && isToo && isBehindService(before) != isBehindService(after) {
			return true
		}
		return ok && isToo && before.Spec.NodeName == after.Spec.NodeName && slices.Contains(stackServices, after.Labels["app"]) &&
			!equality.Semantic.DeepEqual(before.Spec, after.Spec)
	},
}
