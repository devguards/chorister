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
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	agentContainer  = "cilium-agent"
	configContainer = "config" // collects the settings before the agent starts

	settingPolicy    = "enable-policy"
	settingAudit     = "policy-audit-mode"
	settingK8s       = "enable-k8s-networkpolicy"
	settingCilium    = "enable-cilium-network-policy"
	settingCluster   = "enable-cilium-clusterwide-network-policy"
	settingCIDR      = "policy-cidr-match-mode"
	settingLabels    = "labels"
	settingLabelFile = "label-prefix-file"
	settingKubeProxy = "kube-proxy-replacement"
	settingProxy     = "enable-l7-proxy"

	// advisedLabels is the value for "labels" in STATUS.md. chorister's own policies work with it.
	advisedLabels = `!io\.cilium\.k8s\.namespace\.labels\.(chorister\.dev|pod-security\.kubernetes\.io)/`

	// agentLogHead is enough of an agent's log for the list of its settings: 44 kB in Cilium 1.18.
	agentLogHead = 256 << 10
)

// AgentLogs reads what the agents of Cilium say about themselves when they start. An agent
// reads its settings only then, from a ConfigMap, from CiliumNodeConfigs, from its node and
// from its own command line. What those say later isn't what counts, and who takes a
// CiliumNodeConfig away leaves no trace of it but this one.
type AgentLogs struct {
	// Read returns the beginning of the log of a container.
	Read func(ctx context.Context, namespace, pod, container string) (string, error)

	// known are the settings of the agents that run now, by the ID of the container. They
	// stay the same while it runs, but its log loses its beginning when it gets long.
	known map[string]map[string]string
}

// NewAgentLogs reads the logs through the API server.
func NewAgentLogs(clientset kubernetes.Interface) *AgentLogs {
	return &AgentLogs{Read: func(ctx context.Context, namespace, pod, container string) (string, error) {
		limit := int64(agentLogHead)
		text, err := clientset.CoreV1().Pods(namespace).GetLogs(pod, &corev1.PodLogOptions{Container: container, LimitBytes: &limit}).DoRaw(ctx)
		return string(text), err
	}}
}

// A quote in front that belongs to the text of a message would have a backslash.
var settingLine = regexp.MustCompile(`(?m)msg"?[=:]"  --([\w-]+)='(.*?)'"`)

// loggedSettings reads the settings that an agent lists when it starts, or nil.
func loggedSettings(log string) map[string]string {
	settings := map[string]string{}
	for _, m := range settingLine.FindAllStringSubmatch(log, -1) {
		settings[m[1]] = m[2]
	}
	if _, ok := settings[settingPolicy]; !ok {
		return nil
	}
	return settings
}

const (
	whyNoLog   = "the log of its agent can't be read"
	whyChanged = "its settings may have been others when its agent started, and the beginning of the agent's log is gone. Restart the agent"
)

// of returns the settings that the agent in pod runs with, or why nobody knows them.
func (l *AgentLogs) of(ctx context.Context, pod *corev1.Pod, config *unstructured.Unstructured) (settings map[string]string, why string) {
	if l == nil {
		return nil, whyNoLog
	}
	id := containerID(pod)
	if known := l.known[id]; known != nil {
		return known, ""
	}
	log, err := l.Read(ctx, pod.Namespace, pod.Name, agentContainer)
	if err != nil {
		return nil, whyNoLog
	}
	if settings = loggedSettings(log); settings != nil {
		if id != "" {
			l.known[id] = settings
		}
		return settings, ""
	}
	if log, err = l.Read(ctx, pod.Namespace, pod.Name, configContainer); err != nil || !onlyConfigMap(pod, config, log) {
		return nil, whyChanged
	}
	settings, _, _ = unstructured.NestedStringMap(config.Object, "data")
	return settings, ""
}

// forget drops what is known about containers that aren't there any more.
func (l *AgentLogs) forget(pods []corev1.Pod) {
	if l == nil {
		return
	}
	known := map[string]map[string]string{}
	for i := range pods {
		if id := containerID(&pods[i]); l.known[id] != nil {
			known[id] = l.known[id]
		}
	}
	l.known = known
}

func containerID(pod *corev1.Pod) string {
	for i := range pod.Status.ContainerStatuses {
		if s := &pod.Status.ContainerStatuses[i]; s.Name == agentContainer {
			return s.ContainerID
		}
	}
	return ""
}

var (
	configSource = regexp.MustCompile(`msg="Got configuration source".*lenConfigPairs=(\d+) configSource="\{Kind:([\w-]+) `)
	// What the DaemonSet of Cilium sets for its agent and what decides nothing about policies.
	harmlessEnv = []string{"CILIUM_K8S_NAMESPACE", "CILIUM_CLUSTERMESH_CONFIG"}
)

// onlyConfigMap reports whether an agent started with the settings that its ConfigMap has
// now, and no others. log is what the container said that collected them for it: it says how
// many each source had, and is never cut because it is short.
func onlyConfigMap(pod *corev1.Pod, config *unstructured.Unstructured, log string) bool {
	var read time.Time
	for i := range pod.Status.InitContainerStatuses {
		if s := &pod.Status.InitContainerStatuses[i]; s.Name == configContainer && s.State.Terminated != nil {
			read = s.State.Terminated.FinishedAt.Time
		}
	}
	changes := config.GetManagedFields()
	if len(changes) == 0 || slices.ContainsFunc(changes, func(m metav1.ManagedFieldsEntry) bool { return m.Time == nil || !m.Time.Time.Before(read) }) {
		return false
	}
	sources := configSource.FindAllStringSubmatch(log, -1)
	if len(sources) == 0 || slices.ContainsFunc(sources, func(m []string) bool { return m[2] != "config-map" && m[1] != "0" }) {
		return false
	}
	for i := range pod.Spec.Containers {
		if c := &pod.Spec.Containers[i]; c.Name == agentContainer {
			return slices.Equal(c.Command, []string{agentContainer}) && len(c.EnvFrom) == 0 &&
				!slices.ContainsFunc(c.Args, func(arg string) bool { return !strings.HasPrefix(arg, "--config-dir=") }) &&
				!slices.ContainsFunc(c.Env, func(e corev1.EnvVar) bool {
					return strings.HasPrefix(e.Name, "CILIUM_") && !slices.Contains(harmlessEnv, e.Name)
				})
		}
	}
	return false
}

// judge says what the settings of an agent mean for the policies: why they count for
// nothing, or what can't be told because of them.
func (in *Input) judge(settings map[string]string) (notEnforced, unchecked string) {
	// Cilium takes "1" and "True" as well, and everything it can't read as false.
	is := func(name string, otherwise bool) bool {
		value, ok := settings[name]
		if !ok {
			return otherwise
		}
		on, _ := strconv.ParseBool(value)
		return on
	}
	has := func(kind string) bool {
		return slices.ContainsFunc(in.CiliumPolicies, func(p unstructured.Unstructured) bool { return p.GetKind() == kind })
	}
	switch {
	case strings.EqualFold(settings[settingPolicy], "never"):
		return "Cilium is set up to enforce no network policies (enable-policy: never)", ""
	case is(settingAudit, false):
		return "Cilium is set up to only log what the network policies refuse, and to let it through (policy-audit-mode: true)", ""
	case !is(settingK8s, true):
		return "Cilium is set up to ignore every NetworkPolicy (enable-k8s-networkpolicy: false)", ""
	case !is(settingCilium, true) && has(kindCiliumPolicy):
		return "", "what the CiliumNetworkPolicies open and close: Cilium is set up to ignore them (enable-cilium-network-policy: false)"
	case !is(settingCluster, true) && has(kindCiliumClusterPolicy):
		return "", "what the CiliumClusterwideNetworkPolicies open and close: Cilium is set up to ignore them (enable-cilium-clusterwide-network-policy: false)"
	case strings.Trim(settings[settingCIDR], "[]") != "":
		return "", "which nodes a policy means that names addresses: Cilium is set up to count nodes among them (policy-cidr-match-mode)"
	case settings[settingLabels] != "" && settings[settingLabels] != advisedLabels || settings[settingLabelFile] != "":
		return "", "which pods a policy means: Cilium is set up to look at some of their labels only (labels, label-prefix-file)"
	}
	return "", ""
}

// checkSettings asks every agent which settings it runs with, and judges them.
func (cluster *Cluster) checkSettings(ctx context.Context, c client.Reader, logs *AgentLogs, agents []*corev1.Pod, unchecked func(string, ...any)) error {
	in := &cluster.shared
	config := &unstructured.Unstructured{} // not cached: the controller would watch all ConfigMaps
	config.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ConfigMap"))
	if err := c.Get(ctx, client.ObjectKey{Namespace: agents[0].Namespace, Name: "cilium-config"}, config); errors.IsNotFound(err) || errors.IsForbidden(err) {
		config = &unstructured.Unstructured{} // needed only when a log isn't complete
	} else if err != nil {
		return fmt.Errorf("read the settings of Cilium: %w", err)
	}
	notEnforced, unsure, unknown := map[string][]string{}, map[string][]string{}, map[string][]string{}
	add := func(nodes map[string][]string, reason, node string) {
		if reason != "" {
			nodes[reason] = append(nodes[reason], node)
		}
	}
	kubeProxy := false
	logs.forget(in.Pods)
	for _, agent := range agents {
		node := agent.Spec.NodeName
		settings, why := logs.of(ctx, agent, config)
		if settings == nil {
			add(unknown, why, node)
			kubeProxy = true
			continue
		}
		no, dunno := in.judge(settings)
		add(notEnforced, no, node)
		add(unsure, dunno, node)
		replaced, _ := strconv.ParseBool(settings[settingKubeProxy])
		kubeProxy = kubeProxy || !replaced
		if proxy, ok := settings[settingProxy]; ok {
			on, _ := strconv.ParseBool(proxy)
			cluster.noProxy = cluster.noProxy || !on
		}
	}
	for _, why := range slices.Sorted(maps.Keys(notEnforced)) {
		in.NotEnforced = append(in.NotEnforced, NotEnforced{Why: why, Nodes: notEnforced[why]})
	}
	for _, reason := range slices.Sorted(maps.Keys(unsure)) {
		unchecked("%s", reason)
	}
	for _, why := range slices.Sorted(maps.Keys(unknown)) {
		unchecked(uncheckedSettings+"%s: %s", why, strings.Join(unknown[why], ", "))
	}
	if !kubeProxy {
		return nil
	}
	// With kube-proxy, traffic to the port of a service on a node seems to come from that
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
