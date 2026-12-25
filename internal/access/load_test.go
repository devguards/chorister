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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/vouch"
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
	l.agent += "time=2026-12-24T15:04:01.353270921Z level=info msg=\"     _ _ _\"\n"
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
	pod := agentPod(1)
	audit := func() string {
		if err := agents.recall(context.Background(), clientOf(t), []corev1.Pod{*pod}); err != nil {
			t.Fatal(err)
		}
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

func agentPod(n int) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cilium-%d", n), Namespace: "kube-system", Labels: map[string]string{"k8s-app": "cilium"}},
		Spec: corev1.PodSpec{HostNetwork: true, NodeName: fmt.Sprintf("n%d", n)},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{Name: "cilium-agent", ContainerID: fmt.Sprintf("containerd://%x", sha256.Sum256([]byte{byte(n)})),
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.Time{Time: agentStart}}}}}}}
}

// Whoever asks once hears that it is too early to tell. What the monitor puts on record for
// every application doesn't change because a node joined.
func TestAgentThatJustStarted(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system"}}
	for age, want := range map[time.Duration]bool{time.Minute: true, time.Hour: false} {
		agent := agentPod(1)
		agent.Status.ContainerStatuses[0].State.Running.StartedAt = metav1.NewTime(time.Now().Add(-age))
		c := clientOf(t, agent, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}}, app)
		logs := &AgentLogs{Read: func(context.Context, string, string, string) (string, error) { return "", nil }}
		early := func(unchecked []string) bool {
			return slices.ContainsFunc(unchecked, func(s string) bool { return strings.HasSuffix(s, "Ask again later: n1") })
		}
		in, err := Load(context.Background(), c, logs, app)
		if err != nil {
			t.Fatal(err)
		}
		cluster, err := ReadCluster(context.Background(), c, logs, "")
		if err != nil {
			t.Fatal(err)
		}
		_, recorded := cluster.Compare(app)
		if early(in.Unchecked) != want || slices.ContainsFunc(recorded, func(c Cause) bool { return early([]string{c.Reason}) }) {
			t.Errorf("started %s ago: asked %q, on record %v", age, in.Unchecked, recorded)
		}
	}
}

func clientOf(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()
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
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithStatusSubresource(&choristerv1alpha1.ChoCluster{}).WithReturnManagedFields().Build()
}

// An agent lists only half of its settings while it writes them, or when its log was cut
// in between. What isn't there would count as the default, and be remembered.
func TestLoggedSettingsAreWhole(t *testing.T) {
	const before, first, second, after = "msg=\"Memory\"\n", "msg=\"  --enable-policy='default'\"\n", "msg=\"  --policy-audit-mode='true'\"\n", "msg=\"     _ _ _\"\n"
	for _, log := range []string{"", before, before + first, before + first + second, first + second + after, before + second + after} {
		if got := loggedSettings(log); got != nil {
			t.Errorf("%q: got %v", log, got)
		}
	}
	if got := loggedSettings(before + first + second + after); len(got) != 2 {
		t.Errorf("got %v", got)
	}
}

// On a cluster that has run for long the logs have lost their beginning, and somebody has
// changed a setting that waits for the next restart. chorister still knows what the agents
// run with if it saw them start, also after its own restart.
func TestAgentsAreRememberedInTheCluster(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	const nodes = 200
	ctx := context.Background()
	objects := append(make([]client.Object, 0, nodes+2), &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "main", UID: "1"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cilium-config", Namespace: "kube-system"}, Data: map[string]string{"enable-policy": "never"}})
	pods := make([]corev1.Pod, 0, nodes)
	for n := range nodes {
		pods = append(pods, *agentPod(n))
		objects = append(objects, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("n%d", n)}})
	}
	c := clientOf(t, objects...)
	stored := func() *choristerv1alpha1.ChoCluster {
		cluster := &choristerv1alpha1.ChoCluster{}
		if err := c.Get(ctx, client.ObjectKey{Name: "main"}, cluster); err != nil {
			t.Fatal(err)
		}
		return cluster
	}
	log := newLogs(map[string]string{"enable-policy": "default", "policy-audit-mode": "false", "kube-proxy-replacement": "true", "agent-labels": "of no interest"})
	// look is a new start of chorister, or a command.
	look := func(unverified bool) (*AgentLogs, string, []string) {
		logs := &AgentLogs{Read: log.read, Unverified: unverified}
		cluster := &Cluster{shared: Input{Pods: pods}}
		if _, err := cluster.checkEnforcement(ctx, c, logs); err != nil {
			t.Fatal(err)
		}
		if len(cluster.shared.NotEnforced) > 0 {
			return logs, cluster.shared.NotEnforced[0].Why, cluster.shared.Notes
		}
		return logs, strings.Join(cluster.shared.Unchecked, "\n"), cluster.shared.Notes
	}
	seen, problem, _ := look(false)
	if problem != "" {
		t.Fatal(problem)
	}
	var refused []string
	refuse := func(cluster *choristerv1alpha1.ChoCluster, forged *choristerv1alpha1.CiliumStatus) error {
		refused = append(refused, ClaimedInstead(forged, cluster.Status.Cilium))
		return c.Status().Update(ctx, cluster)
	}
	if err := seen.Remember(ctx, c, refuse); err != nil {
		t.Fatal(err)
	}
	memory := stored().Status.Cilium
	if text, _ := json.Marshal(memory); len(text) > 10_000 || len(memory.Agents) != 1 || len(memory.Agents[0].Containers) != nodes || len(memory.Agents[0].Settings) != 3 {
		t.Errorf("%d bytes for %d nodes: %.300s", len(text), nodes, text)
	}

	log.agent = "something else\n"
	again, problem, notes := look(false)
	if problem != "" || len(notes) != 0 {
		t.Errorf("after a restart of chorister: %q %q", problem, notes)
	}
	version := stored().ResourceVersion
	if err := again.Remember(ctx, c, refuse); err != nil || stored().ResourceVersion != version {
		t.Errorf("saved again without a change, or %v", err)
	}
	if _, problem, notes = look(true); problem != "" || len(notes) != 1 || !strings.Contains(notes[0], "For 200 node(s)") {
		t.Errorf("for the command line: %q %q", problem, notes)
	}

	// Kubernetes calls a lost node ready for another 40 seconds. Whoever hears nothing from it knows better.
	for said, away := range map[string]bool{
		`Get "https://172.18.0.5:10250/containerLogs/a/b/c": dial tcp 172.18.0.5:10250: i/o timeout`: true,
		`Get "https://172.18.0.5:10250/containerLogs/a/b/c": net/http: TLS handshake timeout`:        true,
		`the log is gone`: false,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			status := apierrors.NewInternalError(errors.New(said)).Status()
			status.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}
			_ = json.NewEncoder(w).Encode(status)
		}))
		_, log.err = NewAgentLogs(kubernetes.NewForConfigOrDie(&rest.Config{Host: server.URL})).Read(ctx, "a", "b", "c")
		server.Close()
		if _, problem, _ = look(true); strings.Contains(problem, "doesn't answer: n0, n1, ") != away {
			t.Errorf("after %q: %.200q", said, problem)
		}
	}
	log.err = nil

	// While the log is there, nobody has to take the word of the status.
	log.agent = newLogs(map[string]string{"enable-policy": "default", "policy-audit-mode": "true", "kube-proxy-replacement": "true"}).agent
	if _, problem, notes = look(true); !strings.Contains(problem, "policy-audit-mode: true") || len(notes) != 0 {
		t.Errorf("the command line doesn't go by the log: %q %q", problem, notes)
	}
	log.agent = "something else\n"

	// An agent that started while nobody looked.
	restarted := &pods[7].Status.ContainerStatuses[0]
	restarted.State.Running.StartedAt.Time = agentStart.Add(time.Hour)
	const gone = "the beginning of the agent's log is gone. Restart the agent: n7"
	if _, problem, _ = look(false); !strings.HasSuffix(problem, gone) {
		t.Errorf("a new start in the same container: %q", problem)
	}
	restarted.State.Running.StartedAt.Time, restarted.ContainerID = agentStart, "containerd://other"
	if _, problem, _ = look(false); !strings.HasSuffix(problem, gone) {
		t.Errorf("another container: %q", problem)
	}

	// Somebody else adds the missing one.
	if len(refused) > 0 {
		t.Errorf("chorister refuses what it wrote itself: %q", refused)
	}
	forged := stored()
	forged.Status.Cilium.Agents[0].Settings["policy-audit-mode"] = "x"
	delete(forged.Status.Cilium.Agents[0].Settings, "enable-policy")
	forged.Status.Cilium.Agents[0].Containers["other"] = metav1.Time{Time: agentStart}
	if err := c.Status().Update(ctx, forged); err != nil {
		t.Fatal(err)
	}
	if _, problem, _ = look(false); !strings.Contains(problem, "Restart the agent") {
		t.Errorf("a forged memory counts: %q", problem)
	}
	if err := again.Remember(ctx, c, refuse); err != nil || stored().Status.Cilium.Agents[0].Containers["other"] != (metav1.Time{}) {
		t.Errorf("a forged memory stays, or %v", err)
	}
	if want := []string{"no enable-policy (agents: 200); policy-audit-mode: x (agents: 200); settings of an agent that chorister knows nothing about (agents: 1)"}; !slices.Equal(refused, want) {
		t.Errorf("refused %q, want %q", refused, want)
	}
	if err := again.Remember(ctx, c, refuse); err != nil || len(refused) != 1 {
		t.Errorf("refused twice: %q, or %v", refused, err)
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
			in, err := Load(context.Background(), clientOf(t, objects...), &AgentLogs{Read: log.read}, app)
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

func TestLoadReadsTheDNSSetting(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "home"}}
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec: choristerv1alpha1.ChoClusterSpec{DNS: &choristerv1alpha1.DNSSpec{ClusterDomain: "corp.example"}}}
	in, err := Load(t.Context(), clientOf(t, app, cluster), nil, app)
	if err != nil {
		t.Fatal(err)
	}
	if in.DNS.ClusterDomain != "corp.example" || len(in.DNS.Servers) != 1 {
		t.Errorf("got %v", in.DNS)
	}
}
