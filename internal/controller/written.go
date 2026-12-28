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
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/quantities"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

// What chorister sends to the API server isn't always what the API server keeps: a mutating
// webhook of somebody else can give a Deployment another command, and later anybody with
// the rights can edit it. So chorister compares both, after each write and at each look.
//   - A dry run can't tell what the defaults of Kubernetes are, because the same webhooks
//     change that too. The defaults are in serverDefaults instead. One that is missing there
//     is reported as a change, never the other way round. Fields that this version of
//     chorister doesn't know don't count: it can't read them.
//   - status.written of the component says for which declaration chorister wrote the object last,
//     and what came of it. As long as that is the current one, any difference is from somebody
//     else. See written_record.go. The object has a note of it too, writtenAnnotation, but
//     whoever changes the object can change that as well.
//   - What was changed goes into the status of the component before it is put right, and stays
//     there for a while afterwards. In production the application tells the audit log.

const (
	writtenAnnotation  = "chorister.dev/written"
	conditionAsWritten = "AsWritten"
	// restartedAnnotation is what `kubectl rollout restart` sets. It only starts new pods.
	restartedAnnotation = "kubectl.kubernetes.io/restartedAt"
	// maxFields is how many fields of one object are named.
	maxFields = 20
)

// serverDefaults are what the API server fills in, by the name of the field, and what its
// controllers do. nil stands for any value: chorister can't say what it should be.
var serverDefaults = map[string][]any{
	// pods
	"dnsPolicy": {"ClusterFirst"}, "restartPolicy": {"Always"}, "schedulerName": {"default-scheduler"}, "terminationGracePeriodSeconds": {int64(30)},
	"terminationMessagePath": {"/dev/termination-log"}, "terminationMessagePolicy": {"File"}, "imagePullPolicy": {"Always", "IfNotPresent"},
	"protocol": {"TCP"}, "apiVersion": {"v1"}, "defaultMode": {int64(420)}, "scheme": {"HTTP"},
	"timeoutSeconds": {int64(1)}, "periodSeconds": {int64(10)}, "successThreshold": {int64(1)}, "failureThreshold": {int64(3)},
	// Deployments and StatefulSets
	"progressDeadlineSeconds": {int64(600)}, "revisionHistoryLimit": {int64(10)}, "podManagementPolicy": {"OrderedReady"},
	"strategy": {map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"maxSurge": "25%", "maxUnavailable": "25%"}}},
	"updateStrategy": {map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"partition": int64(0)}},
		map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"partition": int64(0), "maxUnavailable": int64(1)}}}, // since Kubernetes 1.35
	"persistentVolumeClaimRetentionPolicy": {map[string]any{"whenDeleted": "Retain", "whenScaled": "Retain"}},
	// Jobs. Without manualSelector the API server lets nobody else choose the selector.
	"backoffLimit": {int64(6)}, "completions": {int64(1)}, "parallelism": {int64(1)}, "completionMode": {"NonIndexed"}, "suspend": {false},
	"podReplacementPolicy": {"TerminatingOrFailed"}, "manualSelector": {false}, "concurrencyPolicy": {"Allow"},
	"successfulJobsHistoryLimit": {int64(3)}, "failedJobsHistoryLimit": {int64(1)},
	// Services
	"clusterIP": {nil}, "clusterIPs": {nil}, "ipFamilies": {nil}, "ipFamilyPolicy": {nil}, "internalTrafficPolicy": {"Cluster"}, "sessionAffinity": {"None"},
	// Claims get their volume and, without one, the class of the cluster.
	"volumeMode": {"Filesystem"}, "volumeName": {nil}, "storageClassName": {nil},
	// An autoscaler without a target
	"metrics": {[]any{map[string]any{"type": "Resource", "resource": map[string]any{"name": "cpu", "target": map[string]any{"type": "Utilization", "averageUtilization": int64(80)}}}}},
}

// jobLabels are what Kubernetes puts on the pods of a Job.
var jobLabels = []string{"batch.kubernetes.io/controller-uid", "batch.kubernetes.io/job-name", "controller-uid", "job-name"}

// contentOf returns the parts of an object that say what it does.
func contentOf(obj client.Object) (map[string]any, error) {
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return nil, err
	}
	content := map[string]any{}
	for _, part := range []string{"spec", "data", "binaryData", "immutable", "subjects", "roleRef"} {
		if value, ok := object[part]; ok {
			content[part] = runtime.DeepCopyJSONValue(value)
		}
	}
	return content, nil
}

// alteredFields names what differs between what chorister declared and what is there, see alteredValues.
func alteredFields(declared, there client.Object) ([]string, error) {
	changed, err := alteredValues(declared, there)
	return namesOf(changed), err
}

// alteredValues returns what differs between what chorister declared and what is there, inOrder.
func alteredValues(declared, there client.Object) ([]changedField, error) {
	want, err := contentOf(declared)
	if err != nil {
		return nil, err
	}
	got, err := contentOf(there)
	if err != nil {
		return nil, err
	}
	switch declared.(type) {
	case *batchv1.Job:
		unstructured.RemoveNestedField(got, "spec", "selector")
		for _, label := range jobLabels {
			unstructured.RemoveNestedField(got, "spec", "template", "metadata", "labels", label)
		}
	case *appsv1.StatefulSet:
		// The size and class of its claims stay as they were when their declaration changes.
		for _, content := range []map[string]any{want, got} {
			claims, _, _ := unstructured.NestedSlice(content, "spec", "volumeClaimTemplates")
			for _, claim := range claims {
				unstructured.RemoveNestedField(claim.(map[string]any), "status")
				unstructured.RemoveNestedField(claim.(map[string]any), "spec", "storageClassName")
				unstructured.RemoveNestedField(claim.(map[string]any), "spec", "resources")
			}
			if claims != nil {
				_ = unstructured.SetNestedSlice(content, claims, "spec", "volumeClaimTemplates")
			}
		}
	case *corev1.PersistentVolumeClaim:
		unstructured.RemoveNestedField(want, "spec", "resources") // A volume can grow.
		unstructured.RemoveNestedField(got, "spec", "resources")
		unstructured.RemoveNestedField(want, "spec", "storageClassName")
	}
	unstructured.RemoveNestedField(got, "spec", "template", "metadata", "annotations", restartedAnnotation)

	var fields []changedField
	for name, value := range declared.GetLabels() {
		if there.GetLabels()[name] != value {
			fields = append(fields, changedEntry("labels", name, value, there.GetLabels()))
		}
	}
	compareValues("", want, got, func(field string, was, is any) { fields = append(fields, changedField{path: field, was: was, is: is}) })
	// For Cilium an empty list allows nobody, and one that isn't there everybody. The API server
	// adds nothing to its policies.
	if len(fields) == 0 && declared.GetObjectKind().GroupVersionKind().Group == clusterPolicyKind.Group && !equality.Semantic.DeepEqual(want, got) {
		fields = append(fields, changedField{path: "spec", was: want["spec"], is: got["spec"]})
	}
	if _, isSecret := declared.(*corev1.Secret); isSecret {
		for i := range fields { // Only whether it is there.
			if fields[i].was != nil {
				fields[i].was = ""
			}
			if fields[i].is != nil {
				fields[i].is = ""
			}
		}
	}
	return inOrder(fields), nil
}

// changedEntry is a label or an annotation of an object that isn't what it was.
func changedEntry(of, name, was string, now map[string]string) changedField {
	field := changedField{path: "metadata." + of + "[" + name + "]", was: was}
	if is, there := now[name]; there {
		field.is = is
	}
	return field
}

// isEmpty is for what means the same as a field that isn't there. That is not so for 0 and
// false: a container that says that it runs as user 0 differs from one that says nothing.
// compareValues and alteredFields know where an empty one says something in a network rule.
func isEmpty(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		for _, child := range v {
			if !isEmpty(child) {
				return false
			}
		}
		return true
	}
	return false
}

func isServerDefault(name string, value any) bool {
	return slices.ContainsFunc(serverDefaults[name], func(d any) bool { return d == nil || equality.Semantic.DeepEqual(d, value) })
}

func compareValues(path string, want, got any, report func(field string, want, got any)) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			break
		}
		names := maps.Clone(w)
		maps.Copy(names, g)
		for name := range names {
			child := strings.TrimPrefix(path+"."+name, ".")
			if last := path[strings.LastIndex(path, ".")+1:]; last == "labels" || last == "annotations" || last == "matchLabels" || last == "nodeSelector" || last == "data" {
				child = path + itemName(name)
			}
			wanted, there := w[name], g[name]
			report := report
			if name == "args" {
				plain := report
				report = func(field string, want, got any) {
					plain(field, argumentsAfter(w["command"], want), argumentsAfter(g["command"], got))
				}
			}
			switch {
			case isEmpty(wanted) && isEmpty(there):
				// A selector without conditions selects everything. Empty ones of these say nothing.
				if isObject(wanted) != isObject(there) && !slices.Contains([]string{"securityContext", "annotations", "labels"}, name) {
					report(child, wanted, there)
				}
			case isEmpty(wanted):
				if isServerDefault(name, there) {
					continue
				}
				if list, ok := there.([]any); ok && itemNames(list) != nil {
					compareLists(child, []any{}, list, report)
					continue
				}
				report(child, wanted, there)
			case isEmpty(there):
				report(child, wanted, there)
			default:
				compareValues(child, wanted, there, report)
			}
		}
		return
	case []any:
		g, ok := got.([]any)
		if !ok {
			break
		}
		compareLists(path, w, g, report)
		return
	}
	if equality.Semantic.DeepEqual(want, got) || isEmpty(want) && isEmpty(got) {
		return
	}
	if isSameAmount(path, want, got) {
		return
	}
	report(path, want, got)
}

// amounts are the fields that say how much, in pods, quotas, LimitRanges, autoscalers and what StackGres is told.
// Names of others are in brackets, and only a field of Kubernetes or StackGres is at the end of the path without them.
var amounts = regexp.MustCompile(`(^spec\.hard|^spec\.limits\[\d+\]\.\w+|\.resources\.(limits|requests)|\.overhead)\.[^\[\]]+$` +
	`|\.(sizeLimit|averageValue|target\.value|persistentVolume\.size)$` +
	`|^spec\.(requests\.)?((initC|c)ontainers\.[^\[\]]+\.)?(cpu|memory)$`)

// isSameAmount says whether two texts mean the same amount to the API server: it writes 1000m as 1, and rounds
// what is smaller than a thousandth up. Nobody changed anything then.
func isSameAmount(path string, want, got any) bool {
	w, isText := want.(string)
	g, isTextToo := got.(string)
	if !isText || !isTextToo || !amounts.MatchString(path) {
		return false
	}
	a, errA := quantities.Parse(w)
	b, errB := quantities.Parse(g)
	if errA != nil || errB != nil {
		return false
	}
	a.RoundUp(resource.Milli)
	b.RoundUp(resource.Milli)
	return a.Cmp(b) == 0
}

// spelledAs returns want with the texts of got where both mean the same amount.
func spelledAs(path string, want, got any) any {
	w, ok := want.(map[string]any)
	g, isToo := got.(map[string]any)
	if !ok || !isToo {
		if isSameAmount(path, want, got) {
			return got
		}
		return want
	}
	spelled := map[string]any{}
	for name, value := range w {
		spelled[name] = spelledAs(path+"."+name, value, g[name])
	}
	return spelled
}

func compareLists(path string, w, g []any, report func(field string, want, got any)) {
	wantNames, gotNames := itemNames(w), itemNames(g)
	if wantNames == nil || gotNames == nil {
		if len(w) != len(g) || len(w) > 0 && !isObject(w[0]) && !equality.Semantic.DeepEqual(w, g) { // Not which word of a command.
			report(path, w, g)
			return
		}
		for i := range w {
			compareValues(fmt.Sprintf("%s[%d]", path, i), w[i], g[i], report)
		}
		return
	}
	for i, name := range gotNames {
		if at := slices.Index(wantNames, name); at < 0 {
			report(path+itemName(name), nil, g[i])
		} else {
			compareValues(path+itemName(name), w[at], g[i], report)
		}
	}
	for i, name := range wantNames {
		if !slices.Contains(gotNames, name) {
			report(path+itemName(name), w[i], nil)
		}
	}
	// Init containers run in their order, and a variable can use those before it.
	both := func(names, others []string) []string {
		return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !slices.Contains(others, name) })
	}
	if !slices.Equal(both(wantNames, gotNames), both(gotNames, wantNames)) {
		report(path, anyList(wantNames), anyList(gotNames))
	}
}

func anyList(names []string) []any {
	list := make([]any, len(names))
	for i, name := range names {
		list[i] = name
	}
	return list
}

func isObject(value any) bool {
	_, ok := value.(map[string]any)
	return ok
}

// itemNames returns the names of the items of a list, or nil if they don't all have their own.
func itemNames(list []any) []string {
	names := make([]string, 0, len(list))
	for _, item := range list {
		object, _ := item.(map[string]any)
		name, _ := object["name"].(string)
		if metadata, ok := object["metadata"].(map[string]any); ok && name == "" { // of a claim
			name, _ = metadata["name"].(string)
		}
		if name == "" || slices.Contains(names, name) {
			return nil
		}
		names = append(names, name)
	}
	return names
}

// leftAlone are the fields that setContent leaves as they are although somebody can change them.
var leftAlone = []string{"spec.revisionHistoryLimit"}

// setContent makes existing say what declared says. It returns false for what nobody can
// change once it is there.
func setContent(existing, declared client.Object) bool {
	switch e := existing.(type) {
	case *appsv1.Deployment:
		selector := e.Spec.Selector
		declared.(*appsv1.Deployment).Spec.DeepCopyInto(&e.Spec)
		e.Spec.Selector = selector
	case *appsv1.StatefulSet:
		before := e.Spec
		declared.(*appsv1.StatefulSet).Spec.DeepCopyInto(&e.Spec)
		e.Spec.Selector, e.Spec.ServiceName, e.Spec.PodManagementPolicy = before.Selector, before.ServiceName, before.PodManagementPolicy
		e.Spec.VolumeClaimTemplates, e.Spec.RevisionHistoryLimit = before.VolumeClaimTemplates, before.RevisionHistoryLimit
	case *batchv1.CronJob:
		declared.(*batchv1.CronJob).Spec.DeepCopyInto(&e.Spec)
	case *corev1.Service:
		before := e.Spec
		declared.(*corev1.Service).Spec.DeepCopyInto(&e.Spec)
		e.Spec.ClusterIP, e.Spec.ClusterIPs, e.Spec.IPFamilies, e.Spec.IPFamilyPolicy = before.ClusterIP, before.ClusterIPs, before.IPFamilies, before.IPFamilyPolicy
	case *corev1.ConfigMap:
		d := declared.(*corev1.ConfigMap).DeepCopy()
		e.Data, e.BinaryData = d.Data, d.BinaryData
	case *corev1.Secret:
		e.Data = declared.(*corev1.Secret).DeepCopy().Data
	case *autoscalingv2.HorizontalPodAutoscaler:
		declared.(*autoscalingv2.HorizontalPodAutoscaler).Spec.DeepCopyInto(&e.Spec)
	case *policyv1.PodDisruptionBudget:
		declared.(*policyv1.PodDisruptionBudget).Spec.DeepCopyInto(&e.Spec)
	default:
		return false
	}
	return true
}

// setMetadata gives existing the labels, the notes and the owner that declared has, and no other owner.
func setMetadata(existing, declared client.Object) {
	labels, annotations := map[string]string{}, map[string]string{}
	maps.Copy(labels, existing.GetLabels())
	maps.Copy(labels, declared.GetLabels())
	existing.SetLabels(labels)
	maps.Copy(annotations, existing.GetAnnotations())
	maps.Copy(annotations, declared.GetAnnotations())
	existing.SetAnnotations(annotations)
	if hasOtherOwners(declared, existing) {
		existing.SetOwnerReferences(declared.DeepCopyObject().(client.Object).GetOwnerReferences())
	}
}

// isOwnedBy goes by all that says which owner it is, not only by the UID: a change of an object wakes the
// controller of its owner by kind and name. With another name there nobody would see the next change.
func isOwnedBy(object client.Object, owner *metav1.OwnerReference) bool {
	has := metav1.GetControllerOf(object)
	return has != nil && has.UID == owner.UID && has.Name == owner.Name && has.Kind == owner.Kind && has.APIVersion == owner.APIVersion
}

// maker writes the objects of one component, and keeps what others did to them.
type maker struct {
	client.Client
	component client.Object
	// scaled says that an autoscaler decides how many pods there are.
	scaled        bool
	before, found []choristerv1alpha1.AlteredObject
	// records is what status.written should say, see written_record.go. seen are those that count, as "kind/name".
	records []choristerv1alpha1.WrittenObject
	seen    map[string]bool
	// first says that chorister kept no record yet, so what has no note can be from an earlier version of it.
	first bool
	// waits says that something is being deleted, and nothing wakes chorister if it stays.
	waits bool
	// held says that chorister changes nothing now, and failed that it couldn't go on. compared says that it has a record to go by. See held_look.go.
	held, failed, compared bool
	// gone is what isn't there any more, as "kind name", and is no finding: something else says who did that, or it goes with the component.
	gone     []string
	finished bool
}

func (m *maker) ofCluster() bool {
	_, ok := m.component.(*choristerv1alpha1.ChoCluster)
	return ok
}

// isKept says whether an object was deleted and is still there, and not because all of its namespace or its component goes.
func (m *maker) isKept(ctx context.Context, kind schema.GroupVersionKind, there client.Object) (bool, error) {
	if there.GetDeletionTimestamp().IsZero() || !m.component.GetDeletionTimestamp().IsZero() || kind.Kind == kindClaim && !m.ofCluster() { // volumes.go tells of those.
		return false, nil
	}
	now, err := m.live(ctx, kind, there)
	if err != nil || now == nil || now.GetUID() != there.GetUID() {
		return false, err
	}
	goes, err := isGoing(ctx, m.Client, there.GetNamespace())
	m.waits = m.waits || !goes
	return !goes, err
}

// noteHeld keeps that somebody deleted an object and only a finalizer keeps it. What it says is right, or chorister has just put it right, but for
// Kubernetes it is over: it starts no pods of a new version. With a record, somebody else deleted it: chorister takes that away first.
func (m *maker) noteHeld(ctx context.Context, kind schema.GroupVersionKind, there client.Object, record *choristerv1alpha1.WrittenObject) {
	at := there.GetDeletionTimestamp()
	field := changedField{path: deletedPath, is: redact.Sprintf("%s, and it is still there because of the finalizer %s", at.UTC().Format(time.RFC3339), redact.Join(there.GetFinalizers(), ", "))}
	one := choristerv1alpha1.AlteredObject{Kind: kind.Kind, Name: there.GetName(), Since: metav1.Now(), Written: *at,
		By: "somebody who deleted it, at " + at.UTC().Format(time.RFC3339) + ". Kubernetes doesn't keep who that was"}
	last := m.last(one.Kind, one.Name)
	// By the next look there is a record, because chorister has put it right meanwhile. So it can also be what the last look said. That text isn't
	// taken over as a whole: with who changed something it would grow at each look.
	perhapsOurs := "chorister, which had no use for it then, or somebody else who deleted it, at " + at.UTC().Format(time.RFC3339) + ". Nobody knows"
	if record == nil || record.UID != string(there.GetUID()) || last != nil && isDeletionFinding(*last) && strings.HasPrefix(last.By, perhapsOurs) {
		one.By = perhapsOurs
	}
	fields := []changedField{field}
	one.Fields, one.Values = namesOf(fields), valuesOf(fields)
	if at := slices.IndexFunc(m.found, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == one.Kind && o.Name == one.Name }); at >= 0 {
		found := &m.found[at]
		if !isDeletionFinding(*found) {
			found.By = redact.Sprintf("%s (%s); %s", one.By, deletedPath, found.By)
			found.Fields, found.Values = append(one.Fields, found.Fields...), append(one.Values, found.Values...)
			if last != nil && hasAll(*last, *found) { // m.note didn't know this yet.
				found.Since, found.Earlier = last.Since, last.Earlier
			}
		}
		found.PutBack = false
		return
	}
	keepEarlier(ctx, m.Client, m.component, last, &one)
	m.found = append(m.found, one)
}

// deletedPath says when an object was deleted that is still there.
const deletedPath = "metadata.deletionTimestamp"

func isDeletionFinding(one choristerv1alpha1.AlteredObject) bool {
	return slices.Contains(one.Fields, deletedPath)
}

func isOnlyDeleted(one choristerv1alpha1.AlteredObject) bool {
	return isDeletionFinding(one) && len(one.Fields) == 1
}

// takeFinalizerOff follows beingDeleted. In production the rules of chorister refuse that to an administrator too.
const takeFinalizerOff = `Whoever put a finalizer on it has to take that off, and chorister makes it anew then. If a rule of chorister refuses that, see "Break-glass" in SECURITY_COMPLIANCE.md`

// beingDeleted says what it means that an object is being deleted while something keeps it.
func beingDeleted(kind, name string) string {
	text := kind + " " + name + " is being deleted"
	switch kind {
	case kindDeployment, "StatefulSet", "DaemonSet":
		text += ", so Kubernetes rolls out no new version of it"
	case "Job", "CronJob":
		text += ", so Kubernetes starts no new run of it"
	}
	return text
}

// repairs keeps that chorister puts an object right, or made it again, see WrittenObject.Repaired.
func (m *maker) repairs(kind, name string, there client.Object) {
	if record := m.record(kind, name); record != nil {
		record.Repaired = string(there.GetUID()) + "." + there.GetResourceVersion()
		m.setRecord(*record)
	}
}

func alteredIn(component client.Object) *[]choristerv1alpha1.AlteredObject {
	return reflect.ValueOf(component).Elem().FieldByName("Status").FieldByName("Altered").Addr().Interface().(*[]choristerv1alpha1.AlteredObject)
}

func newMaker(c client.Client, component client.Object) *maker {
	return &maker{Client: placedFor(c, component), component: component, before: *alteredIn(component), records: slices.Clone(*recordsIn(component)), seen: map[string]bool{}}
}

// declaredBy returns the hash of a declaration, for the record and for writtenAnnotation.
func (m *maker) declaredBy(object client.Object) (string, error) {
	content, err := contentOf(object)
	if err != nil {
		return "", err
	}
	if m.scaled {
		unstructured.RemoveNestedField(content, "spec", "replicas")
	}
	return shortHash(content, object.GetLabels()), nil
}

func setWritten(object client.Object, hash string) {
	annotations := maps.Clone(object.GetAnnotations())
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[writtenAnnotation] = hash
	object.SetAnnotations(annotations)
}

func isJob(object client.Object) bool {
	_, ok := object.(*batchv1.Job)
	return ok
}

// put makes an object, or makes it say what it should. If somebody else writes there at the same
// time, it looks again at what is there now. Kubernetes itself writes there too while pods start
// and stop. That is no reason to leave what somebody changed for a minute, so it doesn't count as an attempt.
func (m *maker) put(ctx context.Context, declared client.Object) error {
	hash, err := m.declaredBy(declared)
	if err != nil {
		return err
	}
	setWritten(declared, hash)
	kind, err := apiutil.GVKForObject(declared, m.Scheme())
	if err != nil {
		return err
	}
	return retry.OnError(retry.DefaultBackoff, func(err error) bool { return goerrors.Is(err, errOvertaken) }, func() error {
		return m.putOnce(ctx, kind, declared, hash)
	})
}

// errOvertaken says that somebody else wrote the object between chorister's look and its answer.
var errOvertaken = goerrors.New("somebody else wrote the object at the same time")

func (m *maker) putOnce(ctx context.Context, kind schema.GroupVersionKind, declared client.Object, hash string) error {
	there := reflect.New(reflect.TypeOf(declared).Elem()).Interface().(client.Object)
	if err := m.Get(ctx, client.ObjectKeyFromObject(declared), there); errors.IsNotFound(err) {
		return m.makeNew(ctx, kind, declared, hash)
	} else if err != nil {
		return err
	}
	there, found, err := m.lookAt(ctx, kind, declared, there, hash)
	if err != nil {
		return err
	}
	record := m.record(kind.Kind, declared.GetName())
	if goes, err := m.isKept(ctx, kind, there); err != nil {
		return err
	} else if goes && record == nil && !isHeld(there) {
		return nil // chorister may have deleted it itself, and then it goes in a moment.
	} else if goes {
		if err := m.putRightAsFound(ctx, kind, declared, there, found, hash); err != nil {
			return err
		}
		m.noteHeld(ctx, kind, there, record)
		return nil
	}
	return m.putRightAsFound(ctx, kind, declared, there, found, hash)
}

// putRightAsFound does what is left to do after the look that found this.
func (m *maker) putRightAsFound(ctx context.Context, kind schema.GroupVersionKind, declared, there client.Object, found difference, hash string) error {
	record, last := m.record(kind.Kind, declared.GetName()), m.last(kind.Kind, declared.GetName())
	recent := last != nil && time.Since(last.Written.Time) < uneditedInterval && !isOnlyDeleted(*last) // Of one that was only deleted, chorister has written nothing.
	written := there.DeepCopyObject().(client.Object)
	canChange := setContent(written, declared)
	setMetadata(written, declared)
	switch {
	case !canChange && found.content && found.foreign:
		m.see(kind.Kind, declared.GetName())
		return m.noteFound(ctx, kind, declared.GetName(), found, there, there.GetCreationTimestamp())
	case !canChange && found.content:
		// What an earlier version of chorister made may differ, and nobody can change that.
		if last != nil {
			m.found = append(m.found, *last)
		}
		return m.keep(kind, declared, there, m.lastDeclared(record, there))
	case found.foreign && recent && (found.content || !last.PutBack && slices.Equal(last.Fields, namesOf(found.fields)) && len(undeclaredOwners(declared, there)) == 0):
		// It came back. Writing at once again would restart the pods without end, or write the status at each look. Only a foreign owner can't wait.
		m.see(kind.Kind, declared.GetName())
		return m.noteFound(ctx, kind, declared.GetName(), found, there, last.Written)
	case found.foreign:
		if err := m.noteFound(ctx, kind, declared.GetName(), found, there, metav1.Now()); err != nil {
			return err
		}
		if found.content || found.deleted {
			if err := m.keep(kind, declared, there, hash); err != nil {
				return err
			}
			m.repairs(kind.Kind, declared.GetName(), there)
		}
		if err := m.about(ctx, kind, declared, there, written, hash); err != nil {
			return err
		}
	case len(found.fields) == 0 && there.GetAnnotations()[writtenAnnotation] == hash:
		if err := m.keep(kind, declared, there, hash); err != nil || last == nil {
			return err
		}
		last.PutBack = true
		var err error
		if last.Left, err = m.replacePods(ctx, there); err != nil {
			return err
		}
		if recent || last.Left != "" || staysThere(ctx, m.Client, m.component, *last) {
			m.found = append(m.found, *last)
		}
		return nil
	case record != nil && (!record.Writing || record.Declared != hash):
		// If chorister stops right after this, or can't save what it wrote, the next look must
		// not take that for something that somebody else wrote.
		if err := m.about(ctx, kind, declared, there, written, hash); err != nil {
			return err
		}
	}
	if len(undeclaredOwners(declared, there)) == 0 {
		return m.rewrite(ctx, kind, declared, written, hash)
	}
	undo := deleted.takesOff(there)
	err := m.rewrite(ctx, kind, declared, written, hash)
	if written.GetResourceVersion() == there.GetResourceVersion() { // It was refused.
		undo()
	}
	return err
}

// rewrite makes an object that is there say what it should.
func (m *maker) rewrite(ctx context.Context, kind schema.GroupVersionKind, declared, written client.Object, hash string) error {
	if hasToBeNew(declared, written) {
		// Nobody can change what is there, so there has to be another one. A name that is taken again meanwhile is an error, and the next look sees it.
		// The record goes first, as in drop: with it, the next look would say that somebody deleted the one before.
		m.forgetRecord(kind.Kind, written.GetName())
		if err := m.save(ctx); err != nil {
			return err
		}
		if err := deleteAsSeen(ctx, m.Client, written); err != nil {
			return err
		}
		written = declared.DeepCopyObject().(client.Object)
		if err := m.Create(ctx, written); err != nil {
			return err
		}
	} else if err := m.Update(ctx, written); errors.IsConflict(err) {
		return goerrors.Join(errOvertaken, err)
	} else if err != nil {
		return err
	}
	if secret, ok := written.(*corev1.Secret); ok {
		if err := claimSecret(ctx, m.Client, secret); err != nil {
			return err
		}
	}
	if err := m.keepWritten(kind, declared, written, hash); err != nil {
		return err
	}
	altered, err := m.compareWritten(ctx, declared, written)
	noted := slices.IndexFunc(m.found, func(o choristerv1alpha1.AlteredObject) bool {
		return o.Kind == kind.Kind && o.Name == declared.GetName()
	})
	last := m.last(kind.Kind, declared.GetName())
	switch {
	case err != nil || altered:
	case noted >= 0: // now, or before somebody was faster
		m.found[noted].PutBack = true
	case last != nil: // Something else is declared now. The next look sees which pods are left.
		last.PutBack = true
		m.found = append(m.found, *last)
	}
	return err
}

// hasToBeNew says whether an object that is about to say what is declared can't be changed to that.
func hasToBeNew(declared, written client.Object) bool {
	switch w := written.(type) {
	case *appsv1.Deployment:
		return !equality.Semantic.DeepEqual(w.Spec.Selector, declared.(*appsv1.Deployment).Spec.Selector)
	case *corev1.ConfigMap: // Whoever says immutable there keeps chorister from putting it right.
		return ptr.Deref(w.Immutable, false)
	case *corev1.Secret:
		return ptr.Deref(w.Immutable, false)
	}
	return false
}

// makeNew makes an object that isn't there. If chorister had made it before, somebody deleted it.
func (m *maker) makeNew(ctx context.Context, kind schema.GroupVersionKind, declared client.Object, hash string) error {
	record := m.record(kind.Kind, declared.GetName())
	if record != nil {
		if err := m.aboutToMake(ctx, *record, hash); err != nil {
			return err
		}
	} else if err := m.plansToMake(ctx, kind, declared.GetName(), hash); err != nil {
		return err
	}
	there := declared.DeepCopyObject().(client.Object)
	if err := m.Create(ctx, there); err != nil {
		return err
	}
	if secret, ok := there.(*corev1.Secret); ok {
		if err := claimSecret(ctx, m.Client, secret); err != nil {
			return err
		}
	}
	if err := m.keepWritten(kind, declared, there, hash); err != nil {
		return err
	}
	altered, err := m.compareWritten(ctx, declared, there)
	switch {
	case err != nil || altered || record == nil:
		return err
	case !m.component.GetDeletionTimestamp().IsZero(): // Kubernetes deletes what belongs to it.
		return nil
	case kind.Kind == "PersistentVolumeClaim" && !m.ofCluster(): // missing.go tells of those.
		return nil
	}
	m.repairs(kind.Kind, record.Name, there)
	return m.noteDeleted(ctx, kind, record, there)
}

// replacePods returns which pods of an object that is right again still run what it said
// before, or nothing. Kubernetes replaces the pods of a StatefulSet one after the other, and
// stops at one that isn't ready. If that one is of before, it stays for good, so chorister
// deletes it: one at a time, and never one that runs what the StatefulSet says now.
func (m *maker) replacePods(ctx context.Context, there client.Object) (left string, err error) {
	switch o := there.(type) {
	case *appsv1.Deployment: // It replaces also those that aren't ready.
		if o.Status.Replicas == 0 {
			return "", nil
		}
		if o.Status.ObservedGeneration != o.Generation {
			return "some of its pods", nil
		}
		if old := o.Status.Replicas - o.Status.UpdatedReplicas; old > 0 {
			return fmt.Sprintf("%d of its pods", old), nil
		}
	case *appsv1.StatefulSet:
		pods, err := m.podsOf(ctx, o)
		if err != nil || len(pods) == 0 {
			return "", err
		}
		// Not from the cache: with an old revision, the right pod would look like the wrong one.
		now := &unstructured.Unstructured{}
		now.SetGroupVersionKind(appsv1.SchemeGroupVersion.WithKind("StatefulSet"))
		if err := m.Get(ctx, client.ObjectKeyFromObject(o), now); err != nil {
			return "", err
		}
		observed, _, _ := unstructured.NestedInt64(now.Object, "status", "observedGeneration")
		revision, _, _ := unstructured.NestedString(now.Object, "status", "updateRevision")
		if now.GetGeneration() != o.Generation || observed != o.Generation || revision == "" {
			return "some of its pods", nil // Kubernetes hasn't said yet which are the right ones.
		}
		var names []string
		var next *corev1.Pod
		goes := false
		for i := range pods {
			pod := &pods[i]
			goes = goes || !pod.DeletionTimestamp.IsZero()
			if pod.Labels[revisionLabel] == revision {
				continue
			}
			names = append(names, pod.Name)
			if next == nil && healthOfPod(pod) == podNotReady {
				next = pod
			}
		}
		if next != nil && !goes {
			if err := m.Delete(ctx, next, client.Preconditions{UID: &next.UID, ResourceVersion: &next.ResourceVersion}); client.IgnoreNotFound(err) != nil {
				return "", err
			}
			logf.FromContext(ctx).Info("Deleted Pod that ran what somebody else had changed", "namespace", next.Namespace, "name", next.Name)
		}
		return redact.Join(names, ", "), nil
	}
	return "", nil
}

// podsOf returns the pods of a StatefulSet.
func (m *maker) podsOf(ctx context.Context, set *appsv1.StatefulSet) ([]corev1.Pod, error) {
	list := &corev1.PodList{}
	if err := m.List(ctx, list, client.InNamespace(set.Namespace), client.MatchingLabels(set.Spec.Selector.MatchLabels)); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list.Items, func(pod corev1.Pod) bool { return !metav1.IsControlledBy(&pod, set) }), nil
}

// compareWritten compares what the API server answered with what chorister sent.
func (m *maker) compareWritten(ctx context.Context, declared, answer client.Object) (altered bool, err error) {
	fields, err := alteredValues(declared, answer)
	if err != nil {
		return false, err
	}
	if note := declared.GetAnnotations()[writtenAnnotation]; answer.GetAnnotations()[writtenAnnotation] != note {
		fields = append(fields, changedEntry("annotations", writtenAnnotation, note, answer.GetAnnotations()))
	}
	if hasOtherOwners(declared, answer) {
		fields = append(fields, changedOwner(declared, answer))
	}
	if len(fields) == 0 {
		return false, nil
	}
	kind, err := apiutil.GVKForObject(declared, m.Scheme())
	if err != nil {
		return true, err
	}
	return true, m.note(ctx, kind, declared.GetName(), fields, nil, metav1.Now(), doubt{cameBack: func(changedField) bool { return true }})
}

func (m *maker) last(kind, name string) *choristerv1alpha1.AlteredObject {
	for i := range m.before {
		if m.before[i].Kind == kind && m.before[i].Name == name {
			last := m.before[i]
			return &last
		}
	}
	return nil
}

// note keeps that an object differs in these fields. there is as it was found, nil if chorister
// has just written it itself.
func (m *maker) note(ctx context.Context, kind schema.GroupVersionKind, name string, fields []changedField, there client.Object, written metav1.Time, says doubt) error {
	wrote := authorship{left: fields}
	if there != nil {
		wrote = authorsOf(there, fields).since(there, says.since)
	}
	if says.unknown == "" {
		var came []changedField
		for _, field := range wrote.left {
			if says.cameBack != nil && says.cameBack(field) {
				came = append(came, field)
			} else {
				wrote.taken = append(wrote.taken, field)
			}
		}
		wrote.left = came
	}
	if says.unknown == "" && says.by == "" && len(wrote.left) > 0 {
		plural, _ := meta.UnsafeGuessKindToResource(kind)
		webhooks, err := webhookcert.OfOthers(ctx, m.Client, plural.GroupResource())
		if err != nil {
			return err
		}
		says.unknown = onTheWay(webhooks)
	}
	by, from := wrote.text(says.unknown, says.onlyNamed), wrote.from()
	if says.by != "" {
		by, from = says.by, nil
	} else if len(says.owners) > 0 {
		by, from = whoWroteOwners(there, says.owners, says.since)
		if by == itsWayOrNot && says.cameBack != nil && says.cameBack(fields[0]) {
			by = onTheWay(nil)
		}
	}
	by += says.after
	one := choristerv1alpha1.AlteredObject{Kind: kind.Kind, Name: name, Fields: namesOf(fields), Values: valuesOf(fields), By: by, From: from, Since: metav1.Now(), Written: written}
	if kind.Kind == kindSecret {
		one.Values = secretValues(fields, there, says.since)
	}
	last := m.last(kind.Kind, name)
	if at := slices.IndexFunc(m.found, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == one.Kind && o.Name == one.Name }); at >= 0 {
		last = &m.found[at] // This look has saved it, and perhaps nobody has read it.
	}
	if last != nil {
		addSecretChange(&one, last)
	}
	keepEarlier(ctx, m.Client, m.component, last, &one)
	m.found = slices.DeleteFunc(m.found, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == one.Kind && o.Name == one.Name })
	m.found = append(m.found, one)
	return nil
}

// save writes down what was found before chorister puts it right: afterwards nothing shows it.
func (m *maker) save(ctx context.Context) error {
	component := m.component.DeepCopyObject().(client.Object)
	altered := slices.Clone(m.found)
	for _, last := range m.before {
		if m.isOnlyFoundBefore(last) {
			altered = append(altered, last)
		}
	}
	*alteredIn(component), *recordsIn(component) = altered, slices.Clone(m.records)
	sealRecord(component)
	if err := m.Status().Update(ctx, component); err != nil {
		return err
	}
	m.component.SetResourceVersion(component.GetResourceVersion())
	if cluster, ok := m.component.(*choristerv1alpha1.ChoCluster); ok { // Its status is saved also if something fails later.
		cluster.Status.Altered, cluster.Status.Written = altered, slices.Clone(m.records)
		sealRecord(cluster)
	}
	return nil
}

func (m *maker) isOnlyFoundBefore(one choristerv1alpha1.AlteredObject) bool {
	return !slices.ContainsFunc(m.found, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == one.Kind && o.Name == one.Name })
}

// finish puts the result into the status of the component, which the caller saves, and says
// when to look again.
func (m *maker) finish(ctx context.Context, component client.Object, conditions *[]metav1.Condition, res ctrl.Result) ctrl.Result {
	m.finished = true
	for _, last := range m.before { // See takeOwnersOff, which has looked at these. And what chorister deleted wakes it at once, before anybody has read why.
		if (last.PutBack || last.Kind == kindClaim && isOwnerFinding(last)) && !m.seen[last.Kind+"/"+last.Name] && m.isOnlyFoundBefore(last) && (isOwnerFinding(last) || staysThere(ctx, m.Client, component, last)) {
			m.found = append(m.found, last)
		}
	}
	for i := range m.found {
		if last := m.last(m.found[i].Kind, m.found[i].Name); last != nil {
			keepShown(last, &m.found[i])
		}
		m.found[i].By = cutTo(m.found[i].By, maxBy)
		if !m.held && !m.failed { // chorister compares with what is declared again.
			m.found[i].Content, m.found[i].Version = "", ""
		}
	}
	*alteredIn(component), *recordsIn(component) = m.found, m.recordsSeen()
	sealRecord(component)
	if m.waits && (res.RequeueAfter == 0 || res.RequeueAfter > uneditedInterval) {
		res.RequeueAfter = uneditedInterval
	}
	condition := metav1.Condition{Type: conditionAsWritten, Status: metav1.ConditionTrue, Reason: "Same",
		Message: "What chorister made for this says what it should", ObservedGeneration: component.GetGeneration()}
	switch _, isDatabase := component.(*choristerv1alpha1.ChoDatabase); {
	case m.failed && !m.compared:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotCompared, failedNotCompared
	case m.failed:
		condition.Reason, condition.Message = reasonAsLeft, failedMessage
	case m.held && !m.compared:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotCompared, notComparedMessage
	case m.held && isDatabase:
		condition.Reason, condition.Message = reasonAsLeft, heldMessage+ofLogins
	case m.held:
		condition.Reason, condition.Message = reasonAsLeft, heldMessage
	}
	unknown := ""
	if m.held || m.failed {
		if unknown = saysUnknown(component); unknown != "" && condition.Status == metav1.ConditionTrue {
			condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotCompared, unknownMessage+unknown
			if m.failed {
				condition.Message = failedUnknownMessage + unknown
			}
		}
	}
	if len(m.gone) > 0 {
		if condition.Status == metav1.ConditionTrue && component.GetDeletionTimestamp().IsZero() { // Otherwise it is meant to go.
			condition.Status, condition.Reason = metav1.ConditionUnknown, reasonGone
		}
		condition.Message = "Of what chorister made for this, these are gone: " + joinMessages(m.gone) + ". " + strings.Replace(condition.Message, "What chorister made for this is as", "The rest is as", 1)
	}
	if len(m.found) > 0 {
		message := alteredMessage
		var goneSince []string
		for _, one := range m.found {
			if name := one.Kind + " " + one.Name; slices.Contains(m.gone, name) {
				goneSince = append(goneSince, name)
			}
		}
		if m.ofCluster() {
			message = stackAlteredMessage
		} else if m.failed {
			message = failedAlteredMessage
		} else if m.held && len(goneSince) == len(m.found) {
			message = heldGoneMessage
		} else if m.held {
			message = heldAlteredMessage
		}
		// Before all else what nobody finds by looking at the fields: they can be right, and yet the old version runs.
		var gone []string
		for _, one := range m.found {
			if isDeletionFinding(one) {
				gone = append(gone, beingDeleted(one.Kind, one.Name))
			}
		}
		if len(gone) > 0 {
			message = joinMessages(gone) + ". " + takeFinalizerOff + ". " + message
		}
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, reasonAltered, message+describeAltered(m.found)
		if message == heldAlteredMessage && len(goneSince) > 0 {
			condition.Message += ". Gone since, so nobody can put that right there any more: " + joinMessages(goneSince)
		}
		if others := slices.DeleteFunc(slices.Clone(m.gone), func(name string) bool { return slices.Contains(goneSince, name) }); len(others) > 0 {
			condition.Message += ". Of what chorister made for this, these are gone too: " + joinMessages(others)
		}
		if unknown != "" {
			condition.Message += ". " + unknown
		}
		if res.RequeueAfter == 0 || res.RequeueAfter > uneditedInterval {
			res.RequeueAfter = uneditedInterval
		}
	}
	if m.held && !component.GetDeletionTimestamp().IsZero() {
		condition.Message = strings.Replace(condition.Message, readySaysWhy, ", because it is being deleted", 1)
	}
	was := meta.FindStatusCondition(*conditions, conditionAsWritten)
	if condition.Reason == reasonNotCompared && was == nil && (!m.held || time.Since(component.GetCreationTimestamp().Time) < soonCompared) {
		return res // It never said anything, and most likely chorister made nothing yet.
	}
	if was != nil && isNotCompared(*was) != isNotCompared(condition) {
		was.LastTransitionTime = metav1.Now() // It counts since when nothing is compared, and something that is gone is Unknown too.
	}
	setCondition(conditions, condition)
	return res
}

// putConfig is put for the files of a pod. It returns what has to be in the hash of the pod: with
// another one, it starts again and reads them again. That is also so if somebody else had changed
// the files for a while, because a pod that started meanwhile goes on with those.
func (m *maker) putConfig(ctx context.Context, reads string, declared *corev1.ConfigMap) (string, error) {
	if err := m.put(ctx, declared); err != nil {
		return "", err
	}
	if record := m.record("ConfigMap", declared.Name); record != nil {
		reads += record.Repaired
	}
	return reads, nil
}

const (
	reasonAltered  = "Altered"
	alteredMessage = "Somebody else changed what chorister made, or StackGres for it. What chorister made it puts right each minute until it stays that way. " +
		"Look at what these say, and take away what changes them: "
)

func describeAltered(all []choristerv1alpha1.AlteredObject) string {
	texts := make([]string, 0, len(all))
	for _, one := range all {
		texts = append(texts, describeOne(one, "in status.altered"))
	}
	return joinMessages(texts)
}

// describeOne says it for a condition. where is where all fields are.
func describeOne(one choristerv1alpha1.AlteredObject, where string) string {
	state := ""
	switch {
	case isDeletionFinding(one):
		state = ". " + beingDeleted(one.Kind, one.Name) + ". " + takeFinalizerOff
	case one.PutBack && isOwnerFinding(one) && (strings.Contains(one.By, deletedFor) || strings.Contains(one.By, severalOwners)):
	case isOwnerFinding(one) && strings.HasSuffix(one.By, staysOn):
		if one.PutBack {
			state = ". It is gone now"
		}
	case one.PutBack && isOwnerFinding(one) && strings.HasPrefix(one.By, tookOwnerOff):
		if state = ". chorister puts it back, at most once a minute"; len(one.Values) > 1 {
			state += ". Foreign owners are off again"
		}
	case one.PutBack && isOwnerFinding(one):
		state = ". That owner is off again, and those from before are back if chorister knew them and they are still there"
	case isOwnerFinding(one) && !one.Kept:
		state = ". That isn't put right yet, and chorister tries it at each look"
	case one.Kind == kindSecret && one.PutBack && slices.ContainsFunc(one.Values, func(v choristerv1alpha1.AlteredValue) bool { return strings.HasPrefix(v.Is, itCounts) }):
		state = ", put right except for the password: the one that somebody wrote opens the database from now on. If that isn't meant to be, ask for a new one"
	case one.Kind == kindEachPod && strings.HasPrefix(one.By, unseenOnTheWay):
		state = ". The one before was the same and is gone, and this one came that way too, so chorister goes on with it. If new pods stop getting that, chorister doesn't see it: delete this one then"
	case one.Kind == kindEachPod:
		state = ". Each new pod becomes that on its way in, perhaps with other names or numbers in it, so chorister goes on with it"
	case one.Kind == kindPods && strings.HasPrefix(one.Name, "loki-"):
		state = ". chorister writes nothing to it and ends it, and Kubernetes starts another one"
	case one.Kind == kindPods:
		state = ". Delete it, and Kubernetes starts another one"
	case strings.HasSuffix(one.Name, pausedKey) && one.PutBack:
		state = ". It is over"
	case strings.HasSuffix(one.Name, pausedKey):
		state = ". This tells StackGres to leave the database alone: what somebody changes in what it made stays so, and what chorister changes can have no effect. " +
			"chorister doesn't take it off, because somebody may be repairing the database. Take it off when that is done"
	case one.Kept && one.PutBack:
		state = ", and it is what counts for chorister again"
	case one.Kept:
		state = ", and chorister can't put it right, because StackGres made it. Make it say again what it said before"
	case one.Left != "":
		state = ", put right, but " + one.Left + " still runs what it said before"
	case one.PutBack:
		state = ", put right, and chorister looks whether it stays that way"
	case one.Kind == "Job" || one.Kind == "PersistentVolumeClaim":
		state = ", nobody can change that afterwards. Delete it, and chorister makes it anew"
	}
	return redact.Sprintf("%s %s (since %s, changed by %s: %s%s)", one.Kind, one.Name, one.Since.UTC().Format(time.RFC3339), one.By, redact.Join(shorten(one.Fields, where), ", "), state)
}

// ofStatus is the subresource of who wrote only how something is.
const ofStatus = "status"

// somebodyUnknown is who changed something when the object doesn't say it.
const somebodyUnknown = "somebody, and nobody knows who"

const (
	itsWay = "something that changes what chorister writes on its way into the cluster"
	// itsWayOrNot is for what has the name of chorister's program on it, or its note, while chorister doesn't know that it came back like this when
	// it had written it.
	itsWayOrNot = itsWay + ", or somebody under the name of chorister's program. Nobody knows"
)

// onTheWay is only for what the API server answered when chorister wrote.
func onTheWay(webhooks []string) string {
	return itsWay + ", such as a mutating webhook or a MutatingAdmissionPolicy" + asked(webhooks)
}

func asked(webhooks []string) string {
	if len(webhooks) == 0 {
		return ""
	}
	return ". Those that are asked: " + redact.Join(webhooks, ", ")
}

// kindAltered comes before the kind of something altered when it is on record: under its own
// name it could be there for another reason too.
const kindAltered = "Altered "

// findAltered returns what the components in the namespaces say about what was altered. A
// component does that itself, because only its controller knows what it has just written.
func findAltered(ctx context.Context, c client.Reader, namespaces []string) ([]*unstructured.Unstructured, error) {
	var found []*unstructured.Unstructured
	for _, namespace := range namespaces {
		content, err := readPromotionContent(ctx, c, namespace)
		if err != nil {
			return nil, err
		}
		for _, r := range content {
			if !hasAltered(r.object) {
				continue
			}
			for _, one := range *alteredIn(r.object) {
				found = append(found, alteredOf(r.kind, r.object, one))
			}
		}
	}
	return found, nil
}

// alteredOf is alteredObject for something that a component made.
func alteredOf(kind string, component client.Object, one choristerv1alpha1.AlteredObject) *unstructured.Unstructured {
	o := alteredObject(one, component.GetNamespace(), fmt.Sprintf("in status.altered of %s %s and in the audit log", kind, component.GetName()))
	o.SetUID(component.GetUID())
	return o
}

// alteredObject is something altered as the audit log has it. where is where all fields are.
func alteredObject(one choristerv1alpha1.AlteredObject, namespace, where string) *unstructured.Unstructured {
	says := map[string]any{"fields": redact.Join(one.Fields, ", "), "by": one.By, "since": one.Since.UTC().Format(time.RFC3339)}
	// It is another finding when other fields differ or say something else, and not when it is put right.
	state := []any{one.Fields}
	if len(one.Values) > 0 {
		says["values"] = valuesForLog(one.Values)
		state = append(state, one.Values)
	}
	if len(one.Earlier) > 0 { // Without them, a change back to what is on record would hide the one in between.
		says["earlier"] = earlierForLog(one.Earlier)
		state = append(state, one.Earlier)
	}
	o := &unstructured.Unstructured{Object: map[string]any{"spec": says, "text": describeOne(one, where), programsField: shortHash(state...)}}
	o.SetAPIVersion("v1")
	o.SetKind(kindAltered + one.Kind)
	o.SetNamespace(namespace)
	o.SetName(one.Name)
	return o
}

func hasAltered(component client.Object) bool {
	return reflect.ValueOf(component).Elem().FieldByName("Status").FieldByName("Altered").IsValid()
}

// alteredChanges wakes the application when a component has found something altered.
var alteredChanges = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		return !equality.Semantic.DeepEqual(*alteredIn(e.ObjectOld), *alteredIn(e.ObjectNew))
	},
}
