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

// Package requirements knows what chorister uses and doesn't install itself. Setup asks it
// before it changes a cluster, and the controller writes the same into the ChoCluster.
package requirements

import (
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/redact"
)

// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gatewayclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes;pods,verbs=get;list;watch

// Names of the requirements.
const (
	Cilium       = "cilium"
	Encryption   = "encryption-between-nodes"
	StorageClass = "default-storage-class"
	Gateway      = "gateway-class"
	StackGres    = "stackgres"
	Tetragon     = "tetragon"
	Controllers  = "two-controllers"
)

// DefaultGatewayClass is the one Cilium makes.
const DefaultGatewayClass = "cilium"

const ciliumGatewayController = "io.cilium/gateway-controller"

// requirement is what doesn't depend on the cluster.
type requirement struct {
	name     string
	required bool
	without  string   // what doesn't work without it
	install  []string // for one that is missing
	repair   []string // for one that doesn't work
	// check returns what is wrong, or "" and RequirementWorks.
	check func(ctx context.Context, cluster *cluster) (state, problem string, err error)
}

var requirements = []requirement{{
	name: Cilium, required: true,
	without: "nothing would close the paths between applications",
	install: []string{
		"# If the cluster has another network plugin, first read https://docs.cilium.io/en/v1.18/installation/k8s-install-migration/",
		"helm repo add cilium https://helm.cilium.io",
		"helm upgrade --install cilium cilium/cilium --version 1.18.4 --namespace kube-system",
		"kubectl -n kube-system rollout status ds/cilium",
	},
	repair: []string{
		"kubectl get pods --all-namespaces --selector k8s-app=cilium",
		"helm upgrade cilium cilium/cilium --version <the installed one> --namespace kube-system --reuse-values --set policyEnforcementMode=default --set policyAuditMode=false --set l7Proxy=true",
		"kubectl -n kube-system rollout restart ds/cilium",
	},
	check: checkCilium,
}, {
	// Not required: what runs goes on without it, and setup has to be able to repair chorister then.
	name:    Encryption,
	without: "no promotion into production begins",
	repair: []string{
		"# The nodes need UDP port 51871 open between them. See docs/encryption.md",
		"helm upgrade cilium cilium/cilium --version <the installed one> --namespace kube-system --reuse-values --set encryption.enabled=true --set encryption.type=wireguard",
		"kubectl -n kube-system rollout restart ds/cilium",
	},
	check: checkEncryption,
}, {
	name:    StorageClass,
	without: "Loki gets no disk, so the audit log is only in the output of the controller, and Mimir gets none, so there are no metrics. Storage, queues and databases without a class of their own don't start either",
	install: []string{"kubectl annotate storageclass <name> storageclass.kubernetes.io/is-default-class=true"},
	check:   checkStorageClass,
}, {
	name:    Gateway,
	without: "nothing can be published to the internet",
	install: []string{
		"kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.3.0/standard-install.yaml",
		"helm repo add cilium https://helm.cilium.io",
		"helm upgrade cilium cilium/cilium --version <the installed one, for example 1.18.4> --namespace kube-system --reuse-values --set gatewayAPI.enabled=true --set kubeProxyReplacement=true --set k8sServiceHost=<address of the API server> --set k8sServicePort=<its port>",
		"kubectl -n kube-system rollout restart deployment/cilium-operator ds/cilium",
	},
	repair: []string{"kubectl describe gatewayclass"},
	check:  checkGateway,
}, {
	name:    StackGres,
	without: "a ChoDatabase gets no database",
	install: []string{
		"helm upgrade --install stackgres-operator --create-namespace --namespace stackgres https://stackgres.io/downloads/stackgres-k8s/stackgres/1.19.8/helm/stackgres-operator.tgz",
		"kubectl -n stackgres rollout status deployment/stackgres-operator",
	},
	repair: []string{"kubectl describe pods --all-namespaces --selector app=stackgres-operator"},
	check:  checkOperator("StackGres", schema.GroupKind{Group: "stackgres.io", Kind: "SGCluster"}, "v1", "app", "stackgres-operator", false),
}, {
	name:    Tetragon,
	without: "nobody logs which programs run in restricted domains and regulated applications",
	install: []string{
		"helm repo add cilium https://helm.cilium.io",
		"helm upgrade --install tetragon cilium/tetragon --version 1.8.0 --namespace kube-system",
		"kubectl -n kube-system rollout status ds/tetragon",
	},
	repair: []string{"kubectl describe pods --all-namespaces --selector app.kubernetes.io/name=tetragon"},
	check:  checkOperator("Tetragon", schema.GroupKind{Group: "cilium.io", Kind: "TracingPolicyNamespaced"}, "v1alpha1", "app.kubernetes.io/name", "tetragon", true),
}, {
	name:    Controllers,
	without: "a lost machine can stop chorister for several minutes. The network rules hold meanwhile, but nobody can change them, or isolate a domain",
	repair:  []string{"kubectl -n " + query.ControlPlaneNamespace + " get pods --selector control-plane=controller-manager --output wide"},
	check:   checkControllers,
}}

// cluster is what the checks look at.
type cluster struct {
	client.Client
	logs         *access.AgentLogs
	pods         []corev1.Pod
	nodes        []corev1.Node
	gatewayClass string
}

// Check looks for everything chorister uses. An error means that the cluster can't be
// read at all; what can't be told about one of them is its state Unknown.
func Check(ctx context.Context, c client.Client, logs *access.AgentLogs, gatewayClass string) ([]choristerv1alpha1.RequirementStatus, error) {
	if gatewayClass == "" {
		gatewayClass = DefaultGatewayClass
	}
	pods, nodes := &corev1.PodList{}, &corev1.NodeList{}
	if err := c.List(ctx, pods); err != nil {
		return nil, fmt.Errorf("read the pods: %w", err)
	}
	if err := c.List(ctx, nodes); err != nil {
		return nil, fmt.Errorf("read the nodes: %w", err)
	}
	now := &cluster{c, logs, pods.Items, nodes.Items, gatewayClass}
	found := make([]choristerv1alpha1.RequirementStatus, 0, len(requirements))
	for _, r := range requirements {
		state, problem, err := r.check(ctx, now)
		if err != nil {
			state, problem = choristerv1alpha1.RequirementUnknown, "It can't be checked: "+text(err)
		}
		if state == "" {
			continue // It isn't there to be looked at yet.
		}
		status := choristerv1alpha1.RequirementStatus{Name: r.name, Required: r.required, State: state}
		if state != choristerv1alpha1.RequirementWorks {
			status.Message = problem + ". Without it " + r.without
		}
		switch state {
		case choristerv1alpha1.RequirementMissing:
			status.Commands = r.install
		case choristerv1alpha1.RequirementNotWorking:
			status.Commands = r.repair
		}
		found = append(found, status)
	}
	return found, nil
}

// Find returns the one with the name, or nil if nobody has looked for it.
func Find(found []choristerv1alpha1.RequirementStatus, name string) *choristerv1alpha1.RequirementStatus {
	i := slices.IndexFunc(found, func(r choristerv1alpha1.RequirementStatus) bool { return r.Name == name })
	if i < 0 {
		return nil
	}
	return &found[i]
}

// text leaves out what differs each time, so that a status with it doesn't either.
func text(err error) string {
	if reason := errors.ReasonForError(err); reason != "" {
		return string(reason)
	}
	return err.Error()
}

func checkCilium(ctx context.Context, c *cluster) (state, problem string, err error) {
	const missing, broken = choristerv1alpha1.RequirementMissing, choristerv1alpha1.RequirementNotWorking
	served, err := c.serves(schema.GroupKind{Group: "cilium.io", Kind: "CiliumNetworkPolicy"}, "v2")
	if err != nil {
		return "", "", err
	}
	if !served {
		return missing, "Cilium isn't installed: the cluster doesn't know CiliumNetworkPolicies", nil
	}
	enforcement, err := access.CheckEnforcement(ctx, c, c.logs, c.pods)
	switch {
	case err != nil:
		return "", "", err
	case !enforcement.Running:
		return broken, "Cilium isn't ready on any node", nil
	case enforcement.Not != "":
		return broken, enforcement.Not, nil
	case enforcement.NoProxy:
		return broken, "Cilium is set up without its proxy (enable-l7-proxy: false), which looks at DNS and HTTP. chorister's policies need it, so nobody could look up a name", nil
	case len(enforcement.Unchecked) > 0:
		return choristerv1alpha1.RequirementUnknown, "It can't be told " + redact.Join(enforcement.Unchecked, ", or "), nil
	}
	return choristerv1alpha1.RequirementWorks, "", nil
}

// checkEncryption says nothing without Cilium, which checkCilium is about.
func checkEncryption(ctx context.Context, c *cluster) (state, problem string, err error) {
	if served, err := c.serves(schema.GroupKind{Group: "cilium.io", Kind: "CiliumNode"}, "v2"); err != nil || !served {
		return "", "", err
	}
	switch found := encryption.InTransit(ctx, c); found.Status {
	case metav1.ConditionTrue:
		return choristerv1alpha1.RequirementWorks, "", nil
	case metav1.ConditionFalse:
		return choristerv1alpha1.RequirementNotWorking, "Not every node encrypts what goes to other nodes: " + found.Detail, nil
	default:
		return choristerv1alpha1.RequirementUnknown, "It isn't known whether every node encrypts what goes to other nodes: " + found.Detail, nil
	}
}

func checkStorageClass(ctx context.Context, c *cluster) (state, problem string, err error) {
	classes := &storagev1.StorageClassList{}
	if err := c.List(ctx, classes); err != nil {
		return "", "", err
	}
	for i := range classes.Items {
		if classes.Items[i].Annotations["storageclass.kubernetes.io/is-default-class"] == "true" {
			return choristerv1alpha1.RequirementWorks, "", nil
		}
	}
	return choristerv1alpha1.RequirementMissing, "No StorageClass is the default one", nil
}

func checkGateway(ctx context.Context, c *cluster) (state, problem string, err error) {
	const missing, broken = choristerv1alpha1.RequirementMissing, choristerv1alpha1.RequirementNotWorking
	for _, kind := range []string{"GatewayClass", "Gateway", "HTTPRoute"} {
		served, err := c.serves(schema.GroupKind{Group: "gateway.networking.k8s.io", Kind: kind}, "v1")
		if err != nil {
			return "", "", err
		}
		if !served {
			return missing, "The Gateway API isn't installed: the cluster doesn't know the kind " + kind, nil
		}
	}
	class := &unstructured.Unstructured{}
	class.SetGroupVersionKind(schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "GatewayClass"})
	err = c.Get(ctx, client.ObjectKey{Name: c.gatewayClass}, class)
	if errors.IsNotFound(err) {
		return missing, fmt.Sprintf("There is no GatewayClass %q. Cilium makes %q when its Gateway API is on", c.gatewayClass, DefaultGatewayClass), nil
	}
	if err != nil {
		return "", "", err
	}
	if by, _, _ := unstructured.NestedString(class.Object, "spec", "controllerName"); by != ciliumGatewayController {
		return broken, redact.Sprintf("The GatewayClass %q belongs to %s, not to Cilium, and the network policies let nobody else in", c.gatewayClass, by), nil
	}
	conditions, _, _ := unstructured.NestedSlice(class.Object, "status", "conditions")
	for _, item := range conditions {
		if condition, _ := item.(map[string]any); condition["type"] == "Accepted" && condition["status"] == "True" {
			return choristerv1alpha1.RequirementWorks, "", nil
		}
	}
	return broken, fmt.Sprintf("Cilium hasn't accepted the GatewayClass %q", c.gatewayClass), nil
}

// checkOperator looks for a kind that an operator brings, and for its pods: one of them,
// or one on every node.
func checkOperator(title string, kind schema.GroupKind, version, label, value string, everyNode bool) func(context.Context, *cluster) (string, string, error) {
	return func(_ context.Context, c *cluster) (state, problem string, err error) {
		served, err := c.serves(kind, version)
		if err != nil {
			return "", "", err
		}
		if !served {
			return choristerv1alpha1.RequirementMissing, title + " isn't installed: the cluster doesn't know the kind " + kind.Kind, nil
		}
		ready := map[string]bool{}
		for i := range c.pods {
			pod := &c.pods[i]
			if pod.Labels[label] == value && isReady(pod) {
				ready[pod.Spec.NodeName] = true
			}
		}
		if len(ready) == 0 {
			return choristerv1alpha1.RequirementNotWorking, title + " has no pod that is ready", nil
		}
		if everyNode && len(ready) < len(c.nodes) {
			return choristerv1alpha1.RequirementNotWorking, fmt.Sprintf("%s is ready on %d of %d nodes", title, len(ready), len(c.nodes)), nil
		}
		return choristerv1alpha1.RequirementWorks, "", nil
	}
}

func isReady(pod *corev1.Pod) bool {
	return slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
		return c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue
	})
}

// checkControllers says when chorister would be gone with one machine although there is another one for it.
// Kubernetes puts its two pods on two machines when they start, and leaves them where they are when a machine comes back.
func checkControllers(_ context.Context, c *cluster) (state, problem string, err error) {
	var on, pods []string
	for i := range c.pods {
		pod := &c.pods[i]
		if pod.Namespace != query.ControlPlaneNamespace || pod.Labels["control-plane"] != "controller-manager" {
			continue
		}
		pods = append(pods, pod.Name)
		if isReady(pod) && pod.DeletionTimestamp == nil && !slices.Contains(on, pod.Spec.NodeName) {
			on = append(on, pod.Spec.NodeName)
		}
	}
	if len(pods) == 0 {
		return "", "", nil
	}
	free := slices.ContainsFunc(c.nodes, func(n corev1.Node) bool {
		return !slices.Contains(on, n.Name) && !n.Spec.Unschedulable &&
			!slices.ContainsFunc(n.Spec.Taints, func(t corev1.Taint) bool { return t.Effect != corev1.TaintEffectPreferNoSchedule })
	})
	if len(on) != 1 || !free {
		return choristerv1alpha1.RequirementWorks, "", nil
	}
	slices.Sort(pods)
	return choristerv1alpha1.RequirementNotWorking, fmt.Sprintf("chorister runs only on the machine %s, and there is another one for its second controller. "+
		"If both pods are there, delete one: kubectl -n %s delete pod %s", on[0], query.ControlPlaneNamespace, pods[0]), nil
}

func (c *cluster) serves(kind schema.GroupKind, version string) (bool, error) {
	_, err := c.RESTMapper().RESTMapping(kind, version)
	if meta.IsNoMatchError(err) || errors.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}
