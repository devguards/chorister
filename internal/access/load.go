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
package access

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
)

// Check reads the cluster and compares. It returns an error if it can't read what it needs.
func Check(ctx context.Context, c client.Reader, logs *AgentLogs, app *choristerv1alpha1.ChoApplication) (*Matrix, error) {
	in, err := Load(ctx, c, logs, app)
	if err != nil {
		return nil, err
	}
	return Compare(in), nil
}

// Load reads everything that Compare needs from the cluster.
func Load(ctx context.Context, c client.Reader, logs *AgentLogs, app *choristerv1alpha1.ChoApplication) (*Input, error) {
	cluster, err := ReadCluster(ctx, c, logs, app.Namespace)
	if err != nil {
		return nil, err
	}
	in := cluster.Input(app)
	in.Unchecked = append(in.Unchecked, cluster.settling()...)
	return in, nil
}

// Cluster is what a cluster looked like at one moment. Whoever compares many applications
// reads it once.
type Cluster struct {
	applications []choristerv1alpha1.ChoApplication
	// counts returns what is in force of an application.
	counts func(*choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication
	shared Input // without what is only about one application
	// managed are the pods that Cilium looks after, if checkPods says that this is known.
	managed   map[string]bool
	checkPods bool
	// onNodes are the services that are open on the nodes, if that matters.
	onNodes []corev1.Service
	noProxy bool            // see Enforcement
	started []string        // the nodes whose agent of Cilium started a moment ago, see settling
	ours    map[string]bool // see written
}

// ReadCluster reads everything that a comparison needs, for the applications in a
// namespace, or in all of them if it is empty.
func ReadCluster(ctx context.Context, c client.Reader, logs *AgentLogs, namespace string) (*Cluster, error) {
	cluster := &Cluster{counts: opening.InForce}
	if logs != nil && logs.Unverified {
		cluster.counts = opening.InForceUnverified
	}
	in := &cluster.shared
	read := func(what string, list client.ObjectList, opts ...client.ListOption) error {
		if err := c.List(ctx, list, opts...); err != nil {
			return fmt.Errorf("read the %s: %w", what, err)
		}
		return nil
	}
	apps := &choristerv1alpha1.ChoApplicationList{}
	sandboxes := &choristerv1alpha1.ChoSandboxList{}
	networks := &choristerv1alpha1.ChoNetworkList{}
	namespaces := &corev1.NamespaceList{}
	pods := &corev1.PodList{}
	if err := read("applications", apps, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	if err := read("sandboxes", sandboxes, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	if err := read("ChoNetworks", networks); err != nil {
		return nil, err
	}
	if err := read("namespaces", namespaces); err != nil {
		return nil, err
	}
	if err := read("pods", pods); err != nil {
		return nil, err
	}
	var err error
	if in.DNS, err = compiler.ClusterDNS(ctx, c); err != nil {
		return nil, err
	}
	if in.Databases, err = compiler.ReadDatabases(ctx, c); err != nil {
		return nil, err
	}
	if in.Metrics, err = compiler.ReadMetrics(ctx, c); err != nil {
		return nil, err
	}
	cluster.applications = apps.Items
	storages := &choristerv1alpha1.ChoStorageList{}
	if err := read("ChoStorages", storages); err != nil {
		return nil, err
	}
	in.Components = slices.Concat(objects(in.Databases.Computes), objects(in.Databases.List), objects(in.Databases.Queues), objects(in.Databases.Caches), objects(storages.Items))
	in.Applications, in.Sandboxes, in.Networks, in.Namespaces, in.Pods = opening.InForceAll(apps.Items, cluster.counts), sandboxes.Items, networks.Items, namespaces.Items, pods.Items

	// Unstructured objects come from the API server and not from the controller's cache,
	// which can miss a policy that was just written.
	policies, _, err := list(ctx, c, networkingv1.SchemeGroupVersion.WithKind(kindNetworkPolicy))
	if err != nil {
		return nil, err
	}
	for i := range policies {
		policy := networkingv1.NetworkPolicy{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(policies[i].Object, &policy); err != nil {
			return nil, fmt.Errorf("read NetworkPolicy %s/%s: %w", policies[i].GetNamespace(), policies[i].GetName(), err)
		}
		in.NetworkPolicies = append(in.NetworkPolicies, policy)
	}
	defer func() { in.policies = in.readPolicies() }()
	installed := false
	for _, kind := range []string{kindCiliumPolicy, kindCiliumClusterPolicy} {
		found, exists, err := list(ctx, c, ciliumKind(kind))
		if err != nil {
			return nil, err
		}
		in.CiliumPolicies = append(in.CiliumPolicies, found...)
		installed = installed || exists
	}
	if !installed {
		in.Unchecked = append(in.Unchecked, "whether anything enforces the network policies: this cluster doesn't run Cilium, and chorister can't tell for other network plugins")
		return cluster, nil
	}
	_, err = cluster.checkEnforcement(ctx, c, logs)
	return cluster, err
}

// Applications returns the applications that were read.
func (c *Cluster) Applications() []choristerv1alpha1.ChoApplication { return c.applications }

// Input returns what the comparison of one application needs.
func (c *Cluster) Input(app *choristerv1alpha1.ChoApplication) *Input {
	in := c.shared
	in.App, in.wants, in.Unchecked = c.counts(app), app, slices.Clone(c.shared.Unchecked)
	mine, _ := ownNamespaces(&in)
	unchecked := func(format string, args ...any) { in.Unchecked = append(in.Unchecked, fmt.Sprintf(format, args...)) }
	for i := range c.onNodes {
		if s := &c.onNodes[i]; mine[s.Namespace] != "" {
			unchecked(uncheckedService, s.Namespace, s.Name)
		}
	}
	for i := range in.Pods {
		if pod := &in.Pods[i]; mine[pod.Namespace] != "" && c.unmanaged(pod) {
			unchecked("pod %s/%s"+uncheckedPod, pod.Namespace, pod.Name)
		}
	}
	return &in
}

// unmanaged reports whether a pod runs that Cilium doesn't know, and so may not look after.
func (c *Cluster) unmanaged(pod *corev1.Pod) bool {
	return c.checkPods && pod.Status.Phase == corev1.PodRunning && !pod.Spec.HostNetwork && !c.managed[pod.Namespace+"/"+pod.Name]
}

// Enforced says whether the policies for some pods of a namespace do anything: why not,
// where that is known, and what can't be told. A policy that nobody enforces closes
// nothing, however right it is.
func (c *Cluster) Enforced(namespace string, selector labels.Selector) (not, unchecked []string) {
	for i := range c.shared.NotEnforced {
		n := &c.shared.NotEnforced[i]
		not = append(not, n.Why+", on "+n.where())
	}
	unchecked = append(slices.Clone(c.shared.Unchecked), c.settling()...)
	var pods []*corev1.Pod
	for i := range c.shared.Pods {
		pod := &c.shared.Pods[i]
		if pod.Namespace != namespace || !selector.Matches(labels.Set(pod.Labels)) {
			continue
		}
		pods = append(pods, pod)
		if name := pod.Namespace + "/" + pod.Name; c.unmanaged(pod) {
			unchecked = append(unchecked, "pod "+name+uncheckedPod)
		} else if pod.Spec.HostNetwork && pod.Status.Phase == corev1.PodRunning {
			not = append(not, "pod "+name+" uses the network of its node, where no policy applies")
		}
	}
	for i := range c.onNodes {
		s := &c.onNodes[i]
		if s.Namespace == namespace && (selector.Empty() || len(s.Spec.Selector) > 0 && slices.ContainsFunc(pods, func(pod *corev1.Pod) bool {
			return labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(pod.Labels))
		})) {
			unchecked = append(unchecked, fmt.Sprintf(uncheckedService, s.Namespace, s.Name))
		}
	}
	return not, unchecked
}

// settlingTime is how long after its start an agent of Cilium counts as busy. Paths that
// were open before a restart stayed open for up to two minutes after it, while the agent was
// ready and said that it enforces the policies.
const settlingTime = 5 * time.Minute

// settling says for which nodes it is too early to tell. It is for whoever asks once, now.
// Compare leaves it out: the monitor would put it on record for every application each time
// that a node joins.
func (c *Cluster) settling() []string {
	if len(c.started) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("whether these nodes enforce the network policies already, because their agent of Cilium started less than %d minutes ago, "+
		"and paths can stay open for a while after that. Ask again later: %s", int(settlingTime.Minutes()), redact.Join(c.started, ", "))}
}

// Policies returns the policies that m is about, for whoever wants to check it: those in
// the namespaces of the application, those for the whole cluster, and those elsewhere
// that a row names.
func (in *Input) Policies(m *Matrix) ([]unstructured.Unstructured, error) {
	mine, _ := ownNamespaces(in)
	named := map[string]bool{}
	for i := range m.Rows {
		for _, policy := range m.Rows[i].AllowedBy {
			named[policy] = true
		}
	}
	found := []unstructured.Unstructured{}
	add := func(p *unstructured.Unstructured) {
		if ns := p.GetNamespace(); ns == "" || mine[ns] != "" || named[p.GetKind()+" "+ns+"/"+p.GetName()] {
			found = append(found, *p)
		}
	}
	for i := range in.NetworkPolicies {
		object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&in.NetworkPolicies[i])
		if err != nil {
			return nil, fmt.Errorf("copy NetworkPolicy %s/%s: %w", in.NetworkPolicies[i].Namespace, in.NetworkPolicies[i].Name, err)
		}
		p := &unstructured.Unstructured{Object: object}
		p.SetGroupVersionKind(networkingv1.SchemeGroupVersion.WithKind(kindNetworkPolicy))
		add(p)
	}
	for i := range in.CiliumPolicies {
		add(&in.CiliumPolicies[i])
	}
	return found, nil
}

func ciliumKind(kind string) schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kind}
}

func list(ctx context.Context, c client.Reader, kind schema.GroupVersionKind) (items []unstructured.Unstructured, exists bool, err error) {
	found := &unstructured.UnstructuredList{}
	found.SetGroupVersionKind(kind.GroupVersion().WithKind(kind.Kind + "List"))
	err = c.List(ctx, found)
	if meta.IsNoMatchError(err) || errors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read the objects of kind %s: %w", kind.Kind, err)
	}
	return found.Items, true, nil
}

// Enforcement says whether Cilium does what the policies say.
type Enforcement struct {
	Running   bool     // An agent of Cilium is ready on at least one node.
	Not       string   // Why the policies count for nothing, if that is known.
	Unchecked []string // What can't be told.
	NoProxy   bool     // An agent runs without the proxy that looks at DNS and HTTP.
}

// CheckEnforcement looks at the cluster as it is, without any application.
func CheckEnforcement(ctx context.Context, c client.Reader, logs *AgentLogs, pods []corev1.Pod) (Enforcement, error) {
	cluster := &Cluster{shared: Input{Pods: pods}}
	running, err := cluster.checkEnforcement(ctx, c, logs)
	not := make([]string, 0, len(cluster.shared.NotEnforced))
	for _, n := range cluster.shared.NotEnforced {
		not = append(not, n.Why)
	}
	return Enforcement{running, redact.Join(not, ", and "), cluster.shared.Unchecked, cluster.noProxy}, err
}

const (
	uncheckedNodes    = "whether these nodes enforce the network policies, because no agent of Cilium is ready there: "
	uncheckedSettings = "whether Cilium enforces the network policies on some nodes, because "
	uncheckedService  = "who reaches service %s/%s: it is open on the nodes, and with kube-proxy its traffic can look like that of the node"
	uncheckedPod      = ", because Cilium doesn't know it. It may have started before Cilium: start it again"
)

// checkEnforcement finds out whether Cilium does what the policies say. Its agent has to
// run on every node with the right settings, and pods from before it ran are outside its
// reach. running says that at least one agent is ready.
func (cluster *Cluster) checkEnforcement(ctx context.Context, c client.Reader, logs *AgentLogs) (running bool, err error) {
	in := &cluster.shared
	unchecked := func(format string, args ...any) { in.Unchecked = append(in.Unchecked, fmt.Sprintf(format, args...)) }
	nodes := &corev1.NodeList{}
	if err := c.List(ctx, nodes); err != nil {
		return false, fmt.Errorf("read the nodes: %w", err)
	}
	ready, agents := map[string]bool{}, []*corev1.Pod(nil)
	for i := range in.Pods {
		pod := &in.Pods[i]
		// Anybody can put the label on a pod, few can start one on the network of the node.
		if pod.Labels["k8s-app"] == "cilium" && pod.Spec.HostNetwork && slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
			return c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue
		}) {
			ready[pod.Spec.NodeName], agents = true, append(agents, pod)
		}
	}
	var without []string
	for i := range nodes.Items {
		if name := nodes.Items[i].Name; !ready[name] {
			without = append(without, name)
		}
	}
	slices.Sort(without)
	if len(nodes.Items) == 0 {
		without = []string{"no nodes found"}
	}
	if len(without) > 0 {
		unchecked(uncheckedNodes+"%s", redact.Join(without, ", "))
	}
	slices.SortFunc(agents, func(a, b *corev1.Pod) int { return strings.Compare(a.Spec.NodeName, b.Spec.NodeName) })
	for _, agent := range agents {
		if at := runOf(agent).started; at != 0 && time.Since(time.Unix(at, 0)) < settlingTime {
			cluster.started = append(cluster.started, agent.Spec.NodeName)
		}
	}
	running = len(agents) > 0
	if running {
		if err := cluster.checkSettings(ctx, c, logs, agents, unchecked); err != nil {
			return running, err
		}
	}

	endpoints, exists, err := list(ctx, c, ciliumKind("CiliumEndpoint"))
	if errors.IsForbidden(err) || err == nil && !exists {
		unchecked("which pods Cilium manages: its list of endpoints can't be read")
		return running, nil
	} else if err != nil {
		return running, err
	}
	cluster.managed, cluster.checkPods = map[string]bool{}, true
	for i := range endpoints {
		cluster.managed[endpoints[i].GetNamespace()+"/"+endpoints[i].GetName()] = true
	}
	return running, nil
}

func objects[T any, P interface {
	*T
	client.Object
}](items []T) []client.Object {
	list := make([]client.Object, len(items))
	for i := range items {
		list[i] = P(&items[i])
	}
	return list
}
