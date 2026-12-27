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
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/registry"
)

// The admission rules can't tell Kubernetes' own accounts and those of operators from
// somebody who acts under their name. So chorister asks of every pod in production which
// component it comes from. An owner that a pod names is only a claim: this follows it to the
// component, and compares what the pod runs with what its owner says.

// onlyComponents is about pods that no component, and with that no promotion, explains.
var onlyComponents = foreignKind{
	detail: "pods", found: "UnexplainedPodsFound", gone: "UnexplainedPodsGone",
	condition: "PodsFromComponents", reason: "UnexplainedPods",
	ok: "Every pod in production comes from a component",
	wrong: "No component explains these pods as they are. Somebody with the rights of an operator or of Kubernetes itself started " +
		"or changed them, a webhook changes them on their way into the cluster, or they were there before the domain. Delete them, or promote a component that does the same: ",
	elsewhere: "chorister doesn't look for pods in another cluster: ",
}

// kindPods is the kind under which a pod without an owner is on record. The pods that one
// thing makes are on record together, with a word before the kind of that.
const (
	kindPods        = "Pod"
	kindPodsOf      = "Pods of "
	kindCronJob     = "CronJob"
	maxPodNames     = 5
	kindStatefulSet = "StatefulSet"
	kindDeployment  = "Deployment"
	// programsField is where something on record has what its spec and generation don't tell, for ruleState:
	// what unexplained pods run and may do, or what the Role of a RoleBinding allows. A change of that is another finding.
	programsField = "programs"
	// programsFormat is where it says which fields programsField is about, see podFormat.
	programsFormat = "programsFormat"
	revisionLabel  = "controller-revision-hash"
)

// podMakers are the kinds that chorister and StackGres make pods with.
var podMakers = map[schema.GroupKind]schema.GroupVersionKind{}

func init() {
	for _, kind := range []schema.GroupVersionKind{
		appsv1.SchemeGroupVersion.WithKind("ReplicaSet"), appsv1.SchemeGroupVersion.WithKind("Deployment"), appsv1.SchemeGroupVersion.WithKind("StatefulSet"),
		batchv1.SchemeGroupVersion.WithKind("Job"), batchv1.SchemeGroupVersion.WithKind(kindCronJob), sgClusterGVK, sgBackupGVK,
	} {
		podMakers[kind.GroupKind()] = kind
	}
}

// program is what a container runs.
type program struct {
	Name, Image   string
	Command, Args []string
}

func programsOf(spec *corev1.PodSpec) []program {
	all := make([]program, 0, len(spec.InitContainers)+len(spec.Containers)+len(spec.EphemeralContainers))
	for _, c := range slices.Concat(spec.InitContainers, spec.Containers) {
		all = append(all, program{c.Name, c.Image, c.Command, c.Args})
	}
	for _, c := range spec.EphemeralContainers {
		all = append(all, program{c.Name, c.Image, c.Command, c.Args})
	}
	return all
}

func accountOf(spec *corev1.PodSpec) string {
	if spec.ServiceAccountName == "" {
		return "default"
	}
	return spec.ServiceAccountName
}

// podFields are the parts of a pod, and containerFields those of a container, that say what its
// programs are, what they read, and what they may do. Not there: what Kubernetes itself fills in
// or changes, such as the node, and CPU and memory, see resized.
var (
	podFields = []string{"containers", "initContainers", "ephemeralContainers", "volumes", "securityContext", "hostNetwork", "hostPID", "hostIPC",
		"shareProcessNamespace", "hostUsers", "hostAliases", "dnsPolicy", "dnsConfig", "runtimeClassName", "automountServiceAccountToken"}
	containerFields = []string{"name", "image", "command", "args", "workingDir", "env", "envFrom", "volumeMounts", "volumeDevices", "securityContext", "lifecycle",
		"livenessProbe", "readinessProbe", "startupProbe", "ports", "restartPolicy"}
)

const (
	accountVolume = "kube-api-access-"
	accountPath   = "/var/run/secrets/kubernetes.io/serviceaccount"
	// accountMounted stands in a container for the volume with the token of its account, whose name is another one in each pod.
	accountMounted = "mountsServiceAccount"
	// ownName stands for the name of the pod. No name and hardly any value has it.
	ownName = "<pod>"
)

// isAccountVolume tells whether a volume is the one that Kubernetes adds to each pod, with the
// token of its account.
func isAccountVolume(v *corev1.Volume) bool {
	return strings.HasPrefix(v.Name, accountVolume) && v.Projected != nil && !slices.ContainsFunc(v.Projected.Sources, func(p corev1.VolumeProjection) bool {
		return p.Secret != nil || p.ClusterTrustBundle != nil || p.PodCertificate != nil ||
			p.ConfigMap != nil && p.ConfigMap.Name != "kube-root-ca.crt" || p.ServiceAccountToken != nil && p.ServiceAccountToken.Audience != ""
	})
}

// podContent returns the podFields of a pod or a template, for compareValues. withToken adds accountMounted.
func podContent(spec *corev1.PodSpec, withToken bool) (map[string]any, error) {
	spec = spec.DeepCopy()
	reads := map[string]bool{} // the containers with the token of the account
	for i := range spec.Volumes {
		if v := &spec.Volumes[i]; isAccountVolume(v) {
			name := v.Name
			isMount := func(m corev1.VolumeMount) bool { return m.Name == name && m.MountPath == accountPath }
			for _, list := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
				for j := range list {
					reads[list[j].Name] = reads[list[j].Name] || slices.ContainsFunc(list[j].VolumeMounts, isMount)
					list[j].VolumeMounts = slices.DeleteFunc(list[j].VolumeMounts, isMount)
				}
			}
		}
	}
	spec.Volumes = slices.DeleteFunc(spec.Volumes, func(v corev1.Volume) bool { return isAccountVolume(&v) })
	for _, list := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for i := range list { // Only a port of the node opens something. On the network of the node each one is that, and Kubernetes writes it down.
			list[i].Ports = slices.DeleteFunc(list[i].Ports, func(p corev1.ContainerPort) bool {
				return p.HostPort == 0 || spec.HostNetwork && p.HostPort == p.ContainerPort
			})
		}
	}
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(spec)
	if err != nil {
		return nil, err
	}
	only := func(from map[string]any, fields []string) {
		maps.DeleteFunc(from, func(name string, _ any) bool { return !slices.Contains(fields, name) })
	}
	only(object, podFields)
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		list, _ := object[field].([]any)
		for _, item := range list {
			container := item.(map[string]any)
			only(container, containerFields)
			if name, _ := container["name"].(string); withToken && reads[name] {
				container[accountMounted] = true
			}
		}
	}
	return object, nil
}

// addedToPod returns what in a pod isn't what the template of its owner says, inOrder.
func addedToPod(pod *corev1.Pod, owner string, template *corev1.PodSpec) ([]changedField, error) {
	var fields []changedField
	if accountOf(&pod.Spec) != accountOf(template) {
		fields = append(fields, changedField{path: "serviceAccountName", was: accountOf(template), is: accountOf(&pod.Spec)})
	}
	spec := pod.Spec.DeepCopy()
	// A StatefulSet gives each pod its own claims.
	spec.Volumes = slices.DeleteFunc(spec.Volumes, func(v corev1.Volume) bool {
		return owner == kindStatefulSet && v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == v.Name+"-"+pod.Name
	})
	// Without a word about it in the template, the account says whether its pods get the token.
	noToken := template.AutomountServiceAccountToken != nil && !*template.AutomountServiceAccountToken
	want, err := podContent(template, noToken)
	if err != nil {
		return nil, err
	}
	got, err := podContent(spec, noToken)
	if err != nil {
		return nil, err
	}
	compareValues("", want, got, func(field string, was, is any) { fields = append(fields, changedField{path: field, was: was, is: is}) })
	return inOrder(fields), nil
}

// resourcesOf returns the CPU, memory and so on of each container.
func resourcesOf(spec *corev1.PodSpec) map[string]corev1.ResourceRequirements {
	all := map[string]corev1.ResourceRequirements{}
	for _, c := range slices.Concat(spec.InitContainers, spec.Containers) {
		all[c.Name] = c.Resources
	}
	return all
}

// resized tells whether a pod has other CPU or memory than the template says. For what the
// template doesn't say, Kubernetes takes the defaults of the LimitRange.
func resized(pod, template *corev1.PodSpec) bool {
	now := resourcesOf(pod)
	for name, declared := range resourcesOf(template) {
		for _, l := range [][2]corev1.ResourceList{{declared.Limits, now[name].Limits}, {declared.Requests, now[name].Requests}} {
			for resource, quantity := range l[0] {
				if has, ok := l[1][resource]; !ok || has.Cmp(quantity) != 0 {
					return true
				}
			}
		}
	}
	return false
}

// podOrigins finds out where the pods of one namespace come from.
type podOrigins struct {
	content promotionContent
	list    func(ctx context.Context, kind schema.GroupVersionKind) ([]unstructured.Unstructured, error)
	lists   map[string][]unstructured.Unstructured // what list returned, by kind
	// before is what was found out about these pods earlier.
	before map[types.UID]podOrigin
	// differs is what of the pod that unexplained looked at last its owner doesn't say.
	differs differentFields
	// gone are the databases whose deletion is on record.
	gone []choristerv1alpha1.GoneDatabase
	// ending are the SGClusters of the databases whose time in the archive is over, and of those that aren't
	// there and not in gone yet. A database can go between checkComplete, which would write that down, and this
	// look. The next round does it.
	ending []string
	// goes tells whether an SGCluster goes with its database, see goesWithDatabase.
	goes func(cluster *unstructured.Unstructured) bool
}

// podOrigin is what was found out about a pod, see unexplained.
type podOrigin struct {
	state string // see podState
	why   string
	from  *metav1.OwnerReference
	// differs is what of the pod its owner doesn't say.
	differs differentFields
}

// differentFields are fields that differ, as they are on record.
type differentFields struct {
	fields []string
	values []choristerv1alpha1.AlteredValue
}

// all returns the objects of a kind in the namespace. It reads them once.
func (o *podOrigins) all(ctx context.Context, kind schema.GroupVersionKind) ([]unstructured.Unstructured, error) {
	if items, ok := o.lists[kind.Kind]; ok {
		return items, nil
	}
	items, err := o.list(ctx, kind)
	if err != nil {
		return nil, fmt.Errorf("list %ss: %w", kind.Kind, err)
	}
	o.lists[kind.Kind] = items
	return items, nil
}

func (o *podOrigins) byUID(ctx context.Context, kind schema.GroupVersionKind, uid types.UID) (*unstructured.Unstructured, error) {
	items, err := o.all(ctx, kind)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].GetUID() == uid {
			return &items[i], nil
		}
	}
	return nil, nil
}

// template returns what the pods of owner run. A pod of a StatefulSet can be of an earlier
// revision, which is kept.
func (o *podOrigins) template(ctx context.Context, pod *corev1.Pod, owner *unstructured.Unstructured) (*corev1.PodSpec, error) {
	from, path := owner.Object, []string{"spec", "template"}
	switch owner.GetKind() {
	case kindCronJob:
		path = []string{"spec", "jobTemplate", "spec", "template"}
	case kindStatefulSet:
		revisions, err := o.all(ctx, appsv1.SchemeGroupVersion.WithKind("ControllerRevision"))
		if err != nil {
			return nil, err
		}
		for i := range revisions {
			if by := metav1.GetControllerOf(&revisions[i]); revisions[i].GetName() == pod.Labels[revisionLabel] && by != nil && by.UID == owner.GetUID() {
				from, path = revisions[i].Object, []string{"data", "spec", "template"}
			}
		}
	}
	content, _, err := unstructured.NestedMap(from, path...)
	if err != nil {
		return nil, err
	}
	template := &corev1.PodTemplateSpec{}
	return &template.Spec, runtime.DefaultUnstructuredConverter.FromUnstructured(content, template)
}

// unexplained returns why no component explains a pod, or "" if one does, and the topmost
// thing that it comes from, or nil if that is nothing but the pod.
func (o *podOrigins) unexplained(ctx context.Context, pod *corev1.Pod) (why string, from *metav1.OwnerReference, err error) {
	o.differs = differentFields{}
	earlier := o.before[pod.UID]
	known := earlier.state == podState(pod)
	var object client.Object = pod
	kind := kindPods
	for range 5 { // Things can name each other as their owner. Real ones don't go this far.
		owner := metav1.GetControllerOf(object)
		if owner == nil {
			return kind + " " + object.GetName() + " has no owner", from, nil
		}
		named := redact.Sprintf("%s %s", owner.Kind, owner.Name) // Both are as somebody wrote them.
		group, _ := schema.ParseGroupVersion(owner.APIVersion)   // One that can't be read is none of those below.
		if group.Group == choristerv1alpha1.GroupVersion.Group {
			component := o.content.get(owner.Kind, owner.Name)
			switch {
			case component == nil || component.GetUID() != owner.UID:
				if known {
					return earlier.why, earlier.from, nil // Kubernetes removes it with its owner.
				}
				return named + ", which it names as its owner, isn't there", from, nil
			case component.GetName() != object.GetName() || !slices.Contains(makes(component), kind):
				return "chorister didn't make " + kind + " " + object.GetName() + " for " + named, from, nil
			}
			return "", nil, nil
		}
		maker, ok := podMakers[schema.GroupKind{Group: group.Group, Kind: owner.Kind}]
		if !ok {
			return "chorister makes no pods with a " + owner.Kind, owner, nil
		}
		next, err := o.byUID(ctx, maker, owner.UID)
		if err != nil {
			return "", nil, err
		}
		if next == nil {
			if explained, note := o.leftOver(pod, owner.UID); explained {
				return "", nil, nil
			} else if note != "" {
				return named + ", which it names as its owner, isn't there" + note, from, nil
			}
			if known {
				return earlier.why, earlier.from, nil // as above
			}
			return named + ", which it names as its owner, isn't there", from, nil
		}
		from = owner
		if maker.Group == sgClusterGVK.Group {
			// StackGres makes what an SGCluster needs, and removes what only claims to be that.
			name := next.GetName()
			if maker == sgBackupGVK {
				name, _, _ = unstructured.NestedString(next.Object, "spec", "sgCluster")
			}
			if slices.ContainsFunc(o.content, func(r promotedResource) bool {
				db, ok := r.object.(*choristerv1alpha1.ChoDatabase)
				return ok && sgClusterName(db) == name
			}) || slices.Contains(o.ending, name) {
				return "", nil, nil
			}
			explained, note := o.leftOver(pod, owner.UID)
			if explained || maker == sgClusterGVK && o.goes != nil && o.goes(next) && madeBefore(pod, next) {
				return "", nil, nil
			}
			return "no ChoDatabase belongs to " + named + note, from, nil
		}
		// A Deployment looks after its ReplicaSets itself, and has older ones. Nobody looks after
		// a Job that says that it is from a CronJob, or a pod that has the name of its owner only.
		if kind == kindPods || maker.Kind == kindCronJob {
			template, err := o.template(ctx, pod, next)
			if err != nil {
				return "", nil, fmt.Errorf("read what %s %s runs: %w", owner.Kind, owner.Name, err)
			}
			_, notNumbered := strconv.Atoi(strings.TrimPrefix(pod.Name, next.GetName()+"-"))
			if kind == kindPods && maker.Kind == kindStatefulSet && notNumbered != nil {
				return "it isn't what " + named + ", which it names as its owner, starts", nil, nil
			}
			if !known || earlier.why != "" {
				others, err := addedToPod(pod, maker.Kind, template)
				if err != nil {
					return "", nil, fmt.Errorf("compare a pod with %s %s: %w", owner.Kind, owner.Name, err)
				}
				if len(others) > 0 {
					o.differs = differentFields{namesOf(others), valuesOf(others)}
					return "it isn't what " + named + ", which it names as its owner, starts. These differ: " +
						redact.Join(shorten(o.differs.fields, "in the audit log"), ", "), nil, nil
				}
			}
			if (!known || earlier.why != "") && resized(&pod.Spec, template) {
				return "its CPU or memory isn't what " + named + " gives it", nil, nil
			}
		}
		object, kind = next, maker.Kind
	}
	return "its owners own each other", from, nil
}

// makes returns with what chorister runs a component.
func makes(component client.Object) []string {
	switch c := component.(type) {
	case *choristerv1alpha1.ChoCompute:
		switch c.Spec.Variant {
		case "job":
			return []string{"Job"}
		case "cronjob":
			return []string{kindCronJob}
		}
		return []string{"Deployment"}
	case *choristerv1alpha1.ChoCache:
		return []string{"Deployment", "StatefulSet"}
	case *choristerv1alpha1.ChoQueue:
		return []string{"StatefulSet"}
	}
	return nil
}

// podState changes when a pod runs something else than before, with more or less, or for somebody else.
func podState(pod *corev1.Pod) string {
	return shortHash(programsOf(&pod.Spec), pod.OwnerReferences, resourcesOf(&pod.Spec))
}

// strangers returns the pods in the namespaces that no component explains, those from the same
// place together. One that is being deleted counts: it can go on running for as long as it likes.
func (r *ChoApplicationReconciler) strangers(ctx context.Context, app *choristerv1alpha1.ChoApplication, namespaces []string) ([]*unstructured.Unstructured, error) {
	known := map[string]string{}
	if app.Status.Rules != nil {
		known = app.Status.Rules.Foreign
	}
	found, err := r.findStrangers(ctx, r.Client, app, namespaces)
	if err != nil || !slices.ContainsFunc(found, func(o *unstructured.Unstructured) bool { return known[ruleKey(o)] != ruleState(o) }) {
		return found, err
	}
	// The cache can still have a pod whose component went a moment ago.
	return r.findStrangers(ctx, liveReader{r.Client}, app, namespaces)
}

func (r *ChoApplicationReconciler) findStrangers(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication, namespaces []string) ([]*unstructured.Unstructured, error) {
	var found []*unstructured.Unstructured
	remembered, _ := r.origins.LoadOrStore(app.UID, map[types.UID]podOrigin{})
	before, next := remembered.(map[types.UID]podOrigin), map[types.UID]podOrigin{}
	for _, namespace := range namespaces {
		// The pods first: what they come from was there before them.
		pods := &corev1.PodList{}
		if err := c.List(ctx, pods, client.InNamespace(namespace)); err != nil {
			return nil, fmt.Errorf("list pods: %w", err)
		}
		origins := &podOrigins{before: before, gone: app.Status.GoneDatabases, goes: func(cluster *unstructured.Unstructured) bool { return goesWithDatabase(app, cluster) }, lists: map[string][]unstructured.Unstructured{},
			list: func(ctx context.Context, kind schema.GroupVersionKind) ([]unstructured.Unstructured, error) {
				return r.keeper(app).list(ctx, kind, namespace)
			}}
		var err error
		if origins.content, err = readPromotionContent(ctx, c, namespace); err != nil {
			return nil, err
		}
		for domain, last := range app.Status.Promoted {
			for _, c := range last.Resources {
				if app.Name+"-"+domain == namespace && c.Kind == kindDatabase && (over(c.DeletableAfter) || origins.content.get(c.Kind, c.Name) == nil && !isNoted(app.Status.GoneDatabases, c.UID)) {
					origins.ending = append(origins.ending, domain+"-"+c.Name)
				}
			}
		}
		groups := map[string]*strangerPods{}
		for i := range pods.Items {
			pod := &pods.Items[i]
			why, from, err := origins.unexplained(ctx, pod)
			if err != nil {
				return nil, err
			}
			next[pod.UID] = podOrigin{podState(pod), why, from, origins.differs}
			if why == "" {
				continue
			}
			group := &strangerPods{kind: kindPods, name: pod.Name, uid: pod.UID, why: why, differs: origins.differs}
			if from != nil {
				group = &strangerPods{kind: kindPodsOf + from.Kind, name: from.Name, uid: from.UID, why: why}
			}
			key := group.kind + "/" + group.name + "/" + string(group.uid)
			if groups[key] == nil {
				groups[key] = group
			}
			groups[key].pods = append(groups[key].pods, pod)
		}
		for _, key := range slices.Sorted(maps.Keys(groups)) {
			found = append(found, groups[key].object(namespace, namesOfComponents(app, namespace, origins.content)))
		}
	}
	r.origins.Store(app.UID, next)
	return found, nil
}

// strangerPods are pods that no component explains and that come from the same place.
type strangerPods struct {
	kind, name string
	uid        types.UID
	why        string
	differs    differentFields
	pods       []*corev1.Pod
}

// object is how these pods are on record. ofComponent is for withoutOwnName.
func (s *strangerPods) object(namespace string, ofComponent func(string) bool) *unstructured.Unstructured {
	slices.SortFunc(s.pods, func(a, b *corev1.Pod) int { return strings.Compare(a.Name, b.Name) })
	since := s.pods[0].CreationTimestamp
	images, accounts, programs, names := map[string]bool{}, map[string]bool{}, map[string]bool{}, []string{}
	for _, pod := range s.pods {
		if pod.CreationTimestamp.Before(&since) {
			since = pod.CreationTimestamp
		}
		accounts[accountOf(&pod.Spec)] = true
		for _, p := range programsOf(&pod.Spec) {
			images[registry.WithoutLogin(p.Image)] = true
		}
		if len(names) < maxPodNames {
			names = append(names, pod.Name)
		}
	}
	if more := len(s.pods) - len(names); more > 0 {
		names = append(names, fmt.Sprintf("and %d more", more))
	}
	// What these pods are, each kind once with the name of one that is so: the names and the image don't say whether one reads the volume of a database.
	runs := []any{}
	for _, pod := range s.pods {
		if content, kind := kindOfPod(pod, ofComponent); !programs[kind] {
			content["pod"] = pod.Name
			programs[kind], runs = true, append(runs, content)
		}
	}
	joined := func(set map[string]bool) string { return redact.Join(slices.Sorted(maps.Keys(set)), ", ") }
	says := map[string]any{"pods": redact.Join(names, ", "), "image": joined(images), "account": joined(accounts),
		"since": since.UTC().Format(time.RFC3339), "why": s.why, "runs": runs}
	if len(s.differs.fields) > 0 {
		says["fields"], says["values"] = redact.Join(s.differs.fields, ", "), valuesForLog(s.differs.values)
	}
	o := &unstructured.Unstructured{Object: map[string]any{"spec": says, programsField: joined(programs), programsFormat: podFormat()}}
	o.SetAPIVersion("v1")
	o.SetKind(s.kind)
	o.SetNamespace(namespace)
	o.SetName(s.name)
	o.SetUID(s.uid)
	return o
}

// policyLabels are the labels by which the policies of chorister choose pods: whoever gives a pod those of
// a component gives it the ways of that component.
var policyLabels = []string{"app", compiler.LabelCluster}

// kindOfPod returns what a pod runs and may do, and a hash that only pods have in common that are the same in
// that. One more pod of an owner that is known already is no news, unless it reads the volume of a database.
func kindOfPod(pod *corev1.Pod, ofComponent func(string) bool) (content map[string]any, kind string) {
	content, err := podContent(&pod.Spec, true)
	if err != nil {
		content = map[string]any{"unreadable": err.Error()}
	}
	content["serviceAccountName"] = accountOf(&pod.Spec)
	labels := map[string]any{}
	for _, name := range policyLabels {
		if value, ok := pod.Labels[name]; ok {
			labels[name] = value
		}
	}
	if len(labels) > 0 {
		content["matchLabels"] = labels // As in a policy: the log doesn't show what other labels say.
	}
	return content, shortHash(withoutOwnName(content, pod, ofComponent))
}

// withoutOwnName returns the content of a pod with ownName where the name of the pod is in what it alone has. A
// StatefulSet gives the pod store-0 the claim data-store-0, and many operators do the like, also with a ConfigMap, a
// Secret or a variable for each pod. What the pod has and how it is mounted stays, and so does what is named after another pod.
// What ofComponent knows stays as well: whoever makes a pod chooses its name and its owner, so both can fit the volume of a database.
func withoutOwnName(content map[string]any, pod *corev1.Pod, ofComponent func(string) bool) map[string]any {
	owner := metav1.GetControllerOf(pod)
	if owner == nil {
		return content
	}
	name := regexp.MustCompile(`(^|[^A-Za-z0-9])` + regexp.QuoteMeta(pod.Name) + `($|[^A-Za-z0-9])`)
	replace := func(object map[string]any, field string) {
		if text, ok := object[field].(string); ok && !ofComponent(text) {
			object[field] = name.ReplaceAllString(text, "${1}"+ownName+"${2}")
		}
	}
	same := runtime.DeepCopyJSON(content)
	each := func(object map[string]any, field string, do func(item map[string]any)) {
		list, _ := object[field].([]any)
		for _, one := range list {
			if item, ok := one.(map[string]any); ok {
				do(item)
			}
		}
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		each(same, field, func(container map[string]any) {
			each(container, "env", func(variable map[string]any) { replace(variable, "value") })
		})
	}
	// A pod with a name of its own has nothing from its owner.
	if strings.HasPrefix(pod.Name, owner.Name+"-") {
		each(same, "volumes", func(volume map[string]any) {
			for kind, field := range map[string]string{"persistentVolumeClaim": "claimName", "configMap": "name", "secret": "secretName"} {
				if source, ok := volume[kind].(map[string]any); ok {
					replace(source, field)
				}
			}
		})
	}
	return same
}

var (
	// namesInText finds what can be the name of something in a longer text, such as an address.
	namesInText = regexp.MustCompile(`[A-Za-z0-9-]+`)
	// namesOfLogins knows only the Secrets with the logins that chorister makes, in any namespace. Nothing else has two hyphens there.
	namesOfLogins = regexp.MustCompile(`[A-Za-z0-9]--[A-Za-z0-9]`).MatchString
)

// namesOfComponents returns what tells whether a text has the name of something that a component in this namespace has: a volume, a
// Secret, a ConfigMap or an address. Those on record count too, as their volumes can be there without them.
func namesOfComponents(app *choristerv1alpha1.ChoApplication, namespace string, content promotionContent) func(text string) bool {
	domain := strings.TrimPrefix(namespace, app.Name+"-")
	var names []string
	add := func(kind, name string) {
		switch kind {
		case kindDatabase: // StackGres begins all its names with that of the SGCluster.
			names = append(names, domain+"-"+name)
		case kindCache, "ChoQueue", "ChoStorage": // The claims of a StatefulSet begin with that of the template.
			names = append(names, name, "data-"+name)
		}
	}
	for _, r := range content {
		add(r.kind, r.object.GetName())
	}
	for _, c := range app.Status.Promoted[domain].Resources {
		add(c.Kind, c.Name)
	}
	return func(text string) bool {
		return namesOfLogins(text) || slices.ContainsFunc(namesInText.FindAllString(text, -1), func(one string) bool {
			return slices.ContainsFunc(names, func(name string) bool { return one == name || strings.HasPrefix(one, name+"-") })
		})
	}
}

// foundName is what a condition calls something that chorister didn't make.
func foundName(o *unstructured.Unstructured) string {
	name := ruleName(ruleKey(o))
	if strings.HasPrefix(o.GetKind(), kindAltered) {
		text, _, _ := unstructured.NestedString(o.Object, "text")
		return text
	}
	if !strings.HasPrefix(o.GetKind(), kindPods) || isLimit(o.GetKind()) {
		return name
	}
	detail := func(field string) string {
		value, _, _ := unstructured.NestedString(o.Object, "spec", field)
		return value
	}
	if detail("image") == "" { // see onRecord
		return redact.Sprintf("%s (%s)", name, detail("why"))
	}
	return redact.Sprintf("%s (image %s, account %s, since %s: %s)", name, detail("image"), detail("account"), detail("since"), detail("why"))
}
