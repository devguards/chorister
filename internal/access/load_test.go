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
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var agentStart = time.Date(2026, 12, 24, 15, 4, 0, 0, time.UTC)

func changedAt(by string, when time.Time) metav1.ManagedFieldsEntry {
	return metav1.ManagedFieldsEntry{Manager: by, Operation: metav1.ManagedFieldsOperationUpdate, APIVersion: "v1", Time: &metav1.Time{Time: when},
		FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{}}`)}}
}

// logs are those of an agent of Cilium 1.18.
type logs struct {
	agent, config string
	err           error
}

func newLogs(started map[string]string) *logs {
	l := &logs{agent: `time=2026-12-24T15:04:27Z level=info msg="Could not import policy" error="bad name:  --enable-policy='default'"` + "\n",
		config: `time=2026-12-24T15:03:53Z level=info msg="Got configuration source" subsys=cilium-dbg module=build-config lenConfigPairs=157 configSource="{Kind:config-map Namespace:kube-system Name:cilium-config}"
time=2026-12-24T15:03:53Z level=info msg="Got configuration source" subsys=cilium-dbg module=build-config lenConfigPairs=0 configSource="{Kind:cilium-node-config Namespace:kube-system Name:}"
`}
	for key, value := range started {
		l.agent += fmt.Sprintf("time=2026-12-24T15:04:01.351781711Z level=info msg=\"  --%s='%s'\"\n", key, value)
	}
	return l
}

func (l *logs) read(_ context.Context, _, _, container string) (string, error) {
	if container == "config" {
		return l.config, l.err
	}
	return l.agent, l.err
}

// An agent runs with the settings it started with, whatever happens to its log.
func TestAgentLogsRemember(t *testing.T) {
	log := newLogs(map[string]string{"enable-policy": "default", "policy-audit-mode": "true"})
	agents := &AgentLogs{Read: log.read}
	pod := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "cilium-agent", ContainerID: "containerd://1"}}}}
	audit := func() string {
		agents.forget([]corev1.Pod{*pod})
		settings, _ := agents.of(context.Background(), pod, &unstructured.Unstructured{})
		return settings["policy-audit-mode"]
	}
	if got := audit(); got != "true" {
		t.Fatalf("audit mode is %q", got)
	}
	log.agent = "something else"
	if got := audit(); got != "true" {
		t.Errorf("with the beginning of the log gone, audit mode is %q", got)
	}
	pod.Status.ContainerStatuses[0].ContainerID = "containerd://2"
	if got := audit(); got != "" || len(agents.known) != 0 {
		t.Errorf("a new agent has the settings of the one before: %q, %v", got, agents.known)
	}
}

// Policies that nobody enforces close nothing, so "closed" needs proof that somebody does.
func TestLoadChecksThatPoliciesCount(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}}}}
	good := map[string]string{"enable-policy": "default", "enable-k8s-networkpolicy": "true", "kube-proxy-replacement": "true"}
	with := func(key, value string) map[string]string {
		settings := map[string]string{key: value}
		for k, v := range good {
			if k != key {
				settings[k] = v
			}
		}
		return settings
	}
	const changed = "because its settings may have been others when its agent started, and the beginning of the agent's log is gone. Restart the agent: n1"
	const advised = `!io\.cilium\.k8s\.namespace\.labels\.(chorister\.dev|pod-security\.kubernetes\.io)/`
	for _, c := range []struct {
		name string
		// config is the ConfigMap of Cilium now, nil without it. started is what the agent
		// lists in its log when it starts, nil if the beginning of the log is gone.
		config, started        map[string]string
		noAgent, unknownPod    bool
		change                 func(l *logs, agent *corev1.Pod, config *corev1.ConfigMap)
		unchecked, notEnforced string
	}{
		{name: "all is well", config: good, started: good},
		{name: "turned off", config: good, started: with("enable-policy", "Never"), notEnforced: "enable-policy: never"},
		// Also after the ConfigMap was put back, or a CiliumNodeConfig came or went, without a restart.
		{name: "only logs", config: good, started: with("policy-audit-mode", "true"), notEnforced: "policy-audit-mode: true"},
		{name: "only logs, written otherwise", config: good, started: with("policy-audit-mode", "1"), notEnforced: "policy-audit-mode: true"},
		{name: "ignores one kind", config: good, started: with("enable-k8s-networkpolicy", "false"), notEnforced: "enable-k8s-networkpolicy: false"},
		{name: "ignores the policies of Cilium", config: good, started: with("enable-cilium-network-policy", "false"), unchecked: "enable-cilium-network-policy: false"},
		{name: "ignores a kind that isn't used", config: good, started: with("enable-cilium-clusterwide-network-policy", "false")},
		{name: "addresses mean nodes", config: good, started: with("policy-cidr-match-mode", "nodes"), unchecked: "policy-cidr-match-mode"},
		{name: "looks at some labels only", config: good, started: with("labels", "k8s:app"), unchecked: "some of their labels only"},
		{name: "leaves out the labels that STATUS.md says", config: good, started: with("labels", advised)},
		{name: "changed, but the agent goes on as before", config: with("policy-audit-mode", "true"), started: good},
		{name: "the ConfigMap is gone, the log is there", started: good},
		{name: "the log can't be read", config: good, started: good, unchecked: "because the log of its agent can't be read: n1",
			change: func(l *logs, _ *corev1.Pod, _ *corev1.ConfigMap) { l.err = errors.New("forbidden") }},
		{name: "a node without an agent", config: good, started: good, noAgent: true, unchecked: "no agent of Cilium is ready there: n1"},
		{name: "a pod from before Cilium", config: good, started: good, unknownPod: true, unchecked: "pod shop-web/api, because Cilium doesn't know it"},
		{name: "ports on the nodes with kube-proxy", config: good, started: with("kube-proxy-replacement", "false"), unchecked: "service shop-web/api"},

		{name: "log cut, nothing changed", config: good},
		{name: "log cut, turned off all the time", config: with("enable-policy", "never"), notEnforced: "enable-policy: never"},
		{name: "log cut, no ConfigMap", unchecked: changed},
		{name: "log cut, ConfigMap changed since the start", config: good, unchecked: changed,
			change: func(_ *logs, _ *corev1.Pod, config *corev1.ConfigMap) {
				config.ManagedFields = append(config.ManagedFields, changedAt("kubectl", agentStart))
			}},
		{name: "log cut, nobody knows when the ConfigMap changed", config: good, unchecked: changed,
			change: func(_ *logs, _ *corev1.Pod, config *corev1.ConfigMap) { config.ManagedFields = nil }},
		{name: "log cut, a CiliumNodeConfig at the start", config: good, unchecked: changed,
			change: func(l *logs, _ *corev1.Pod, _ *corev1.ConfigMap) {
				l.config = strings.Replace(l.config, "lenConfigPairs=0", "lenConfigPairs=1", 1)
			}},
		{name: "log cut, another version of Cilium", config: good, unchecked: changed,
			change: func(l *logs, _ *corev1.Pod, _ *corev1.ConfigMap) { l.config = "Got 157 config pairs" }},
		{name: "log cut, a setting on the command line", config: good, unchecked: changed,
			change: func(_ *logs, agent *corev1.Pod, _ *corev1.ConfigMap) {
				agent.Spec.Containers[0].Args = append(agent.Spec.Containers[0].Args, "--policy-audit-mode")
			}},
		{name: "log cut, a setting in the environment", config: good, unchecked: changed,
			change: func(_ *logs, agent *corev1.Pod, _ *corev1.ConfigMap) {
				agent.Spec.Containers[0].Env = append(agent.Spec.Containers[0].Env, corev1.EnvVar{Name: "CILIUM_POLICY_AUDIT_MODE", Value: "true"})
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, choristerv1alpha1.AddToScheme} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			for _, kind := range []string{kindCiliumPolicy, kindCiliumClusterPolicy, "CiliumEndpoint"} {
				scheme.AddKnownTypeWithName(ciliumKind(kind), &unstructured.Unstructured{})
				scheme.AddKnownTypeWithName(ciliumKind(kind+"List"), &unstructured.UnstructuredList{})
			}
			objects := []client.Object{app,
				&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-web", Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}}},
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop-web"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop-web"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort}},
			}
			agent := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "cilium-x", Namespace: "kube-system", Labels: map[string]string{"k8s-app": "cilium"}},
				Spec: corev1.PodSpec{HostNetwork: true, NodeName: "n1", Containers: []corev1.Container{{Name: "cilium-agent",
					Command: []string{"cilium-agent"}, Args: []string{"--config-dir=/tmp/cilium/config-map"},
					Env: []corev1.EnvVar{{Name: "K8S_NODE_NAME"}, {Name: "CILIUM_K8S_NAMESPACE"}, {Name: "CILIUM_CLUSTERMESH_CONFIG"}}}}},
				Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
					InitContainerStatuses: []corev1.ContainerStatus{{Name: "config", State: corev1.ContainerState{
						Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.Time{Time: agentStart}}}}}}}
			config := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cilium-config", Namespace: "kube-system",
				ManagedFields: []metav1.ManagedFieldsEntry{changedAt("helm", agentStart.Add(-time.Second))}}, Data: c.config}
			log := newLogs(c.started)
			if c.change != nil {
				c.change(log, agent, config)
			}
			if c.noAgent {
				agent.Spec.NodeName = "n2"
			}
			objects = append(objects, agent)
			if c.config != nil {
				objects = append(objects, config)
			}
			policy := &unstructured.Unstructured{}
			policy.SetGroupVersionKind(ciliumKind(kindCiliumPolicy))
			policy.SetNamespace("shop-web")
			policy.SetName("some")
			objects = append(objects, policy)
			if !c.unknownPod {
				endpoint := &unstructured.Unstructured{}
				endpoint.SetGroupVersionKind(ciliumKind("CiliumEndpoint"))
				endpoint.SetNamespace("shop-web")
				endpoint.SetName("api")
				objects = append(objects, endpoint)
			}
			in, err := Load(context.Background(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithReturnManagedFields().Build(), &AgentLogs{Read: log.read}, app)
			if err != nil {
				t.Fatal(err)
			}
			notEnforced := ""
			if len(in.NotEnforced) > 0 {
				notEnforced = in.NotEnforced[0].Why
			}
			for _, check := range []struct{ got, want string }{{strings.Join(in.Unchecked, "\n"), c.unchecked}, {notEnforced, c.notEnforced}} {
				if (check.got == "") != (check.want == "") || !strings.Contains(check.got, check.want) {
					t.Errorf("got %q, want %q", check.got, check.want)
				}
			}
		})
	}
}
