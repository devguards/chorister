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

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Check reads the cluster and compares. It returns an error if it can't read what it needs.
func Check(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication) (*Matrix, error) {
	in, err := Load(ctx, c, app)
	if err != nil {
		return nil, err
	}
	return Compare(in), nil
}

// Load reads everything that Compare needs from the cluster.
func Load(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication) (*Input, error) {
	cluster, err := ReadCluster(ctx, c, app.Namespace)
	if err != nil {
		return nil, err
	}
	return cluster.Input(app), nil
}

// Cluster is what a cluster looked like at one moment. Whoever compares many applications
// reads it once.
type Cluster struct {
	shared Input // without what is only about one application
	// managed are the pods that Cilium looks after, if checkPods says that this is known.
	managed   map[string]bool
	checkPods bool
	// onNodes are the services that are open on the nodes, if that matters.
	onNodes []corev1.Service
	// settings are those of Cilium.
	settings map[string]string
	ours     map[string]bool // see written
}

// ReadCluster reads everything that a comparison needs, for the applications in a
// namespace, or in all of them if it is empty.
func ReadCluster(ctx context.Context, c client.Reader, namespace string) (*Cluster, error) {
	cluster := &Cluster{}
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
	in.Applications, in.Sandboxes, in.Networks, in.Namespaces, in.Pods = apps.Items, sandboxes.Items, networks.Items, namespaces.Items, pods.Items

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
	_, err = cluster.checkEnforcement(ctx, c)
	return cluster, err
}

// Applications returns the applications that were read.
func (c *Cluster) Applications() []choristerv1alpha1.ChoApplication { return c.shared.Applications }

// Input returns what the comparison of one application needs.
func (c *Cluster) Input(app *choristerv1alpha1.ChoApplication) *Input {
	in := c.shared
	in.App, in.Unchecked = app, slices.Clone(c.shared.Unchecked)
	mine, _ := ownNamespaces(&in)
	unchecked := func(format string, args ...any) { in.Unchecked = append(in.Unchecked, fmt.Sprintf(format, args...)) }
	for i := range c.onNodes {
		if s := &c.onNodes[i]; mine[s.Namespace] != "" {
			unchecked("who reaches service %s/%s: it is open on the nodes, and with kube-proxy its traffic can look like that of the node", s.Namespace, s.Name)
		}
	}
	for i := range in.Pods {
		pod := &in.Pods[i]
		name := pod.Namespace + "/" + pod.Name
		if c.checkPods && mine[pod.Namespace] != "" && pod.Status.Phase == corev1.PodRunning && !pod.Spec.HostNetwork && !c.managed[name] {
			unchecked("pod %s"+uncheckedPod, name)
		}
	}
	return &in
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
	Running   bool              // An agent of Cilium is ready on at least one node.
	Not       string            // Why the policies count for nothing, if that is known.
	Unchecked []string          // What can't be told.
	Settings  map[string]string // Those of Cilium, if they can be read.
}

// CheckEnforcement looks at the cluster as it is, without any application.
func CheckEnforcement(ctx context.Context, c client.Reader, pods []corev1.Pod) (Enforcement, error) {
	cluster := &Cluster{shared: Input{Pods: pods}}
	home, err := cluster.checkEnforcement(ctx, c)
	return Enforcement{home != "", cluster.shared.NotEnforced, cluster.shared.Unchecked, cluster.settings}, err
}

const (
	uncheckedNodes = "whether these nodes enforce the network policies, because no agent of Cilium is ready there: "
	uncheckedPod   = ", because Cilium doesn't know it. It may have started before Cilium: start it again"
)

// checkEnforcement finds out whether Cilium does what the policies say. It is set up in a
// ConfigMap, its agent has to run on every node, and pods from before it ran are outside
// its reach. It returns the namespace of the agents that are ready.
func (cluster *Cluster) checkEnforcement(ctx context.Context, c client.Reader) (home string, err error) {
	in := &cluster.shared
	unchecked := func(format string, args ...any) { in.Unchecked = append(in.Unchecked, fmt.Sprintf(format, args...)) }
	nodes := &corev1.NodeList{}
	if err := c.List(ctx, nodes); err != nil {
		return "", fmt.Errorf("read the nodes: %w", err)
	}
	ready := map[string]bool{}
	for i := range in.Pods {
		pod := &in.Pods[i]
		// Anybody can put the label on a pod, few can start one on the network of the node.
		if pod.Labels["k8s-app"] == "cilium" && pod.Spec.HostNetwork && slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
			return c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue
		}) {
			ready[pod.Spec.NodeName], home = true, pod.Namespace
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
		unchecked(uncheckedNodes+"%s", strings.Join(without, ", "))
	}
	if home != "" {
		if err := cluster.checkSettings(ctx, c, home, unchecked); err != nil {
			return home, err
		}
	}

	endpoints, exists, err := list(ctx, c, ciliumKind("CiliumEndpoint"))
	if errors.IsForbidden(err) || err == nil && !exists {
		unchecked("which pods Cilium manages: its list of endpoints can't be read")
		return home, nil
	} else if err != nil {
		return home, err
	}
	cluster.managed, cluster.checkPods = map[string]bool{}, true
	for i := range endpoints {
		cluster.managed[endpoints[i].GetNamespace()+"/"+endpoints[i].GetName()] = true
	}
	return home, nil
}

// checkSettings reads the settings that decide whether policies count.
func (cluster *Cluster) checkSettings(ctx context.Context, c client.Reader, home string, unchecked func(string, ...any)) error {
	config := &unstructured.Unstructured{} // not cached: the controller would watch all ConfigMaps
	config.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ConfigMap"))
	err := c.Get(ctx, client.ObjectKey{Namespace: home, Name: "cilium-config"}, config)
	if errors.IsNotFound(err) || errors.IsForbidden(err) {
		unchecked("whether Cilium is set up to enforce network policies: ConfigMap %s/cilium-config can't be read", home)
		return nil
	} else if err != nil {
		return fmt.Errorf("read the settings of Cilium: %w", err)
	}
	in := &cluster.shared
	settings, _, _ := unstructured.NestedStringMap(config.Object, "data")
	cluster.settings = settings
	switch {
	case settings["enable-policy"] == "never":
		in.NotEnforced = "Cilium is set up to enforce no network policies (enable-policy: never)"
	case settings["policy-audit-mode"] == "true":
		in.NotEnforced = "Cilium is set up to only log what the network policies refuse, and to let it through (policy-audit-mode: true)"
	case settings["enable-k8s-networkpolicy"] == "false":
		in.NotEnforced = "Cilium is set up to ignore every NetworkPolicy (enable-k8s-networkpolicy: false)"
	}
	if settings["kube-proxy-replacement"] == "true" {
		return nil
	}
	// Without it, traffic to the port of a service on a node seems to come from that
	// node, which always gets in.
	services := &corev1.ServiceList{}
	if err := c.List(ctx, services); err != nil {
		return fmt.Errorf("read the services: %w", err)
	}
	for i := range services.Items {
		s := &services.Items[i]
		if s.Spec.Type == corev1.ServiceTypeNodePort || s.Spec.Type == corev1.ServiceTypeLoadBalancer || len(s.Spec.ExternalIPs) > 0 {
			cluster.onNodes = append(cluster.onNodes, *s)
		}
	}
	return nil
}
