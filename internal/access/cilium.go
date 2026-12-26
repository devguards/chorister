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
	"encoding/json"
	stderrors "errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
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

// judged are the settings that checkSettings looks at. chorister remembers these.
var judged = []string{settingPolicy, settingAudit, settingK8s, settingCilium, settingCluster, settingCIDR, settingLabels, settingLabelFile, settingKubeProxy, settingProxy}

// AgentLogs reads what the agents of Cilium say about themselves when they start. An agent
// reads its settings only then, from a ConfigMap, from CiliumNodeConfigs, from its node and
// from its own command line. What those say later isn't what counts, and who takes a
// CiliumNodeConfig away leaves no trace of it but this one.
type AgentLogs struct {
	// Read returns the beginning of the log of a container.
	Read func(ctx context.Context, namespace, pod, container string) (string, error)

	// Unverified takes the word of the ChoCluster for what chorister remembers there. The
	// command line has no key to check the seal with, and says so in its result.
	Unverified bool

	// known are the settings of the agents that run now. They stay the same while an agent
	// runs, but its log loses its beginning when it gets long.
	known map[agentRun]agentSettings
}

// agentRun is one start of an agent.
type agentRun struct {
	container string // the beginning of its ID
	started   int64
}

type agentSettings struct {
	settings map[string]string
	recalled bool // from the status of the ChoCluster
}

// NewAgentLogs reads the logs through the API server. The command line sets Unverified.
func NewAgentLogs(clientset kubernetes.Interface) *AgentLogs {
	return &AgentLogs{Read: func(ctx context.Context, namespace, pod, container string) (string, error) {
		limit := int64(agentLogHead)
		answer := clientset.CoreV1().Pods(namespace).GetLogs(pod, &corev1.PodLogOptions{Container: container, LimitBytes: &limit}).Do(ctx)
		text, _ := answer.Raw() // whose error lacks what the server said
		return string(text), answer.Error()
	}}
}

// A quote in front that belongs to the text of a message would have a backslash.
var settingLine = regexp.MustCompile(`(?m)msg"?[=:]"  --([\w-]+)='(.*?)'"`)

// loggedSettings reads the settings that an agent lists when it starts, or nil if the list
// isn't there or may lack some. The agent may still be writing it, and a log that lost its
// beginning may have lost half of the list. So there has to be something else on both sides.
func loggedSettings(log string) map[string]string {
	settings := map[string]string{}
	lines := settingLine.FindAllStringSubmatchIndex(log, -1)
	for _, m := range lines {
		settings[log[m[2]:m[3]]] = log[m[4]:m[5]]
	}
	if _, ok := settings[settingPolicy]; !ok {
		return nil
	}
	_, after, _ := strings.Cut(log[lines[len(lines)-1][1]:], "\n")
	if !strings.Contains(log[:lines[0][0]], "\n") || after == "" {
		return nil
	}
	return settings
}

const (
	whyNoLog   = "the log of its agent can't be read"
	whyAway    = "the node doesn't answer"
	whyChanged = "its settings may have been others when its agent started, and the beginning of the agent's log is gone. Restart the agent"
)

// of returns the settings that the agent in pod runs with, or why nobody knows them.
func (l *AgentLogs) of(ctx context.Context, pod *corev1.Pod, config *unstructured.Unstructured) (settings map[string]string, why string) {
	if l == nil {
		return nil, whyNoLog
	}
	run := runOf(pod)
	known, ok := l.known[run]
	unsure := ok && known.recalled && l.Unverified // Then the log goes first.
	if ok && !unsure {
		return known.settings, ""
	}
	log, err := l.Read(ctx, pod.Namespace, pod.Name, agentContainer)
	switch {
	case err != nil && unanswered(err):
		return nil, whyAway
	case err != nil && !unsure:
		return nil, whyNoLog
	}
	if settings = loggedSettings(log); settings != nil {
		if run != (agentRun{}) {
			l.known[run] = agentSettings{settings: settings}
		}
		return settings, ""
	}
	if unsure {
		return known.settings, ""
	}
	if log, err = l.Read(ctx, pod.Namespace, pod.Name, configContainer); err != nil || !onlyConfigMap(pod, config, log) {
		return nil, whyChanged
	}
	settings, _, _ = unstructured.NestedStringMap(config.Object, "data")
	return settings, ""
}

// unanswered reports whether err means that nobody hears from the node. Kubernetes calls its
// pods ready for up to a minute after it is gone.
func unanswered(err error) bool {
	var network net.Error
	if stderrors.As(err, &network) && network.Timeout() || errors.IsTimeout(err) || errors.IsServerTimeout(err) {
		return true
	}
	// What the API server says about its own attempt.
	said := err.Error()
	return strings.Contains(said, "dial tcp") || strings.Contains(said, "timeout")
}

// recall drops what is known about agents that don't run any more, and adds what the
// ChoClusters remember about those that do.
func (l *AgentLogs) recall(ctx context.Context, c client.Reader, pods []corev1.Pod) error {
	if l == nil {
		return nil
	}
	clusters := &choristerv1alpha1.ChoClusterList{}
	// "chorister setup" asks before the cluster knows this kind.
	if err := c.List(ctx, clusters); err != nil && !errors.IsForbidden(err) && !errors.IsNotFound(err) && !meta.IsNoMatchError(err) {
		return fmt.Errorf("read the ChoClusters: %w", err)
	}
	remembered := map[agentRun]map[string]string{}
	for i := range clusters.Items {
		cluster := &clusters.Items[i]
		if cluster.Status.Cilium == nil || !l.Unverified && !vouch.Good(cluster.Status.Cilium.Seal, memoryParts(cluster, cluster.Status.Cilium.Agents)) {
			continue
		}
		for _, agents := range cluster.Status.Cilium.Agents {
			for container, started := range agents.Containers {
				remembered[agentRun{container, started.Unix()}] = agents.Settings
			}
		}
	}
	known := map[agentRun]agentSettings{}
	for i := range pods {
		run := runOf(&pods[i])
		if now, ok := l.known[run]; ok {
			known[run] = now
		} else if settings := remembered[run]; settings != nil {
			known[run] = agentSettings{settings, true}
		}
	}
	l.known = known
	return nil
}

// Remember puts what is known about the agents that run now into the status of a ChoCluster,
// for the time after the next start of chorister and for the command line. By then the logs
// may have lost their beginning. What is there without the seal of chorister is somebody
// else's: then refuse has to save the status, which is right again, and gets what it said.
func (l *AgentLogs) Remember(ctx context.Context, c client.Client, refuse func(cluster *choristerv1alpha1.ChoCluster, forged *choristerv1alpha1.CiliumStatus) error) error {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := c.List(ctx, clusters); err != nil || len(clusters.Items) == 0 {
		return err
	}
	cluster := &clusters.Items[0]
	memory := &choristerv1alpha1.CiliumStatus{Agents: l.agents()}
	memory.Seal = vouch.Seal(memoryParts(cluster, memory.Agents))
	if equality.Semantic.DeepEqual(memory, cluster.Status.Cilium) || len(memory.Agents) == 0 && cluster.Status.Cilium == nil {
		return nil
	}
	before := cluster.DeepCopy()
	cluster.Status.Cilium = memory
	if forged := before.Status.Cilium; forged != nil && !vouch.Good(forged.Seal, memoryParts(cluster, forged.Agents)) {
		return refuse(cluster, forged)
	}
	return c.Status().Patch(ctx, cluster, client.MergeFrom(before))
}

// agents groups what is known by the settings that matter, so that it stays small on many
// nodes: they nearly always have the same.
func (l *AgentLogs) agents() []choristerv1alpha1.CiliumAgents {
	groups := map[string]*choristerv1alpha1.CiliumAgents{}
	for run, known := range l.known {
		settings := map[string]string{}
		for _, name := range judged {
			if value, ok := known.settings[name]; ok {
				settings[name] = value
			}
		}
		text, _ := json.Marshal(settings)
		if groups[string(text)] == nil {
			groups[string(text)] = &choristerv1alpha1.CiliumAgents{Settings: settings, Containers: map[string]metav1.Time{}}
		}
		groups[string(text)].Containers[run.container] = metav1.Unix(run.started, 0)
	}
	agents := make([]choristerv1alpha1.CiliumAgents, 0, len(groups))
	for _, text := range slices.Sorted(maps.Keys(groups)) {
		agents = append(agents, *groups[text])
	}
	return agents
}

// ClaimedInstead says in words what a forged memory says otherwise than the real one.
func ClaimedInstead(forged, memory *choristerv1alpha1.CiliumStatus) string {
	count := map[string]int{}
	for _, claimed := range forged.Agents {
		for container, started := range claimed.Containers {
			i := slices.IndexFunc(memory.Agents, func(a choristerv1alpha1.CiliumAgents) bool {
				real, ok := a.Containers[container]
				return ok && real.Equal(&started)
			})
			if i < 0 {
				count["settings of an agent that chorister knows nothing about"]++
				continue
			}
			for _, name := range judged {
				value, says := claimed.Settings[name]
				if real, ok := memory.Agents[i].Settings[name]; says && (!ok || value != real) {
					count[name+": "+value]++
				} else if ok && !says {
					count["no "+name]++
				}
			}
		}
	}
	if len(count) == 0 {
		return "nothing else than chorister had there"
	}
	said := make([]string, 0, len(count))
	for _, what := range slices.Sorted(maps.Keys(count)) {
		said = append(said, fmt.Sprintf("%s (agents: %d)", what, count[what]))
	}
	return redact.Join(said, "; ")
}

// WhyRefused says what it means that the memory of cluster doesn't have the seal of chorister.
func WhyRefused(cluster *choristerv1alpha1.ChoCluster, forged *choristerv1alpha1.CiliumStatus) string {
	return vouch.NoSeal(time.Now(), forged.Seal, memoryParts(cluster, forged.Agents))
}

func memoryParts(cluster *choristerv1alpha1.ChoCluster, agents []choristerv1alpha1.CiliumAgents) vouch.Parts {
	text, _ := json.Marshal(agents)
	return vouch.Parts{{"agents of Cilium", string(cluster.UID), string(text)}}
}

// runOf says which start of an agent runs in pod, or nothing if none does.
func runOf(pod *corev1.Pod) agentRun {
	for i := range pod.Status.ContainerStatuses {
		if s := &pod.Status.ContainerStatuses[i]; s.Name == agentContainer && s.State.Running != nil {
			_, id, _ := strings.Cut(s.ContainerID, "://")
			return agentRun{id[:min(len(id), 16)], s.State.Running.StartedAt.Unix()}
		}
	}
	return agentRun{}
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
	kubeProxy, recalled := false, 0
	if err := logs.recall(ctx, c, in.Pods); err != nil {
		return err
	}
	for _, agent := range agents {
		node := agent.Spec.NodeName
		settings, why := logs.of(ctx, agent, config)
		if settings == nil {
			add(unknown, why, node)
			kubeProxy = true
			continue
		}
		if logs.Unverified && logs.known[runOf(agent)].recalled {
			recalled++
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
		unchecked(uncheckedSettings+"%s: %s", why, redact.Join(unknown[why], ", "))
	}
	if recalled > 0 {
		in.Notes = append(in.Notes, fmt.Sprintf("For %d node(s), the settings of Cilium come from the status of the ChoCluster. "+
			"chorister kept them there when it read the log of the agent, whose beginning is gone or can't be read now. "+
			"This command can't check the seal on them. The controller does, and puts back what somebody else changes.", recalled))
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
