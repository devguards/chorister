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
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
)

const dfHeader = "Filesystem           1024-blocks    Used Available Capacity Mounted on\n"

// podsAnswering is a DiskDial to pods that answer what says has for their address.
func podsAnswering(says map[string]string) func(context.Context, string) (net.Conn, error) {
	return func(_ context.Context, address string) (net.Conn, error) {
		text, there := says[address]
		if !there {
			return nil, fmt.Errorf("connection refused")
		}
		here, pod := net.Pipe()
		go func() {
			_, _ = io.WriteString(pod, text)
			_ = pod.Close()
		}()
		return here, nil
	}
}

// Whoever looks has to know that a volume fills up before it is full: Loki then says that it took
// an event, and loses it when it starts again.
func TestVolumesSayHowFullTheyAre(t *testing.T) {
	const loki, mimir = "10.0.0.1:3101", "10.0.0.2:3101"
	room := dfHeader + "/dev/sdb              20511356  2051136  18443836  10% /data\n"
	for name, tt := range map[string]struct {
		says         map[string]string
		pods         bool
		log, metrics string
	}{
		"room in both": {map[string]string{loki: room, mimir: room}, true,
			"True Room: Volume loki-data: 10% of 19.6 GiB", "True Room: Volume mimir-data: 10% of 19.6 GiB"},
		"the one of Loki fills up": {map[string]string{loki: dfHeader + "/dev/sdb 10255672 8204537 2034751 80% /loki\n", mimir: room}, true,
			"False AlmostFull: Volume loki-data: 80% of 9.8 GiB", "True Room"},
		"the one of Loki is as good as full": {map[string]string{loki: dfHeader + "/dev/sdb 104806400 104282624 523776 100% /loki\n", mimir: room}, true,
			"False Full: Volume loki-data: 100% of 100.0 GiB are in use. What opens or changes something waits", "True Room"},
		"a small one of Loki has little left": {map[string]string{loki: dfHeader + "/dev/sdb 2097152 1258291 838861 60% /loki\n", mimir: room}, true,
			"False AlmostFull: Volume loki-data: 60% of 2.0 GiB", "True Room"},
		"the one of Mimir is full": {map[string]string{loki: room, mimir: dfHeader + "/dev/sdb 10255672 10255672 0 100% /data\n"}, true,
			"True Room", "False AlmostFull: Volume mimir-data: 100% of 9.8 GiB"},
		"one gives no answer": {map[string]string{mimir: room}, true,
			"Unknown Unclear: Nobody knows how full volume loki-data is: connection refused", "True Room"},
		"an answer that is none": {map[string]string{loki: "df: /loki: No such file", mimir: ""}, true,
			"Unknown Unclear: Nobody knows how full volume loki-data is: its pod answered", "Unknown Unclear"},
		"no pods": {nil, false, "Unknown Unclear: Nobody knows how full volume loki-data is: no pod of it runs", "Unknown Unclear"},
	} {
		r := newLokiReconciler(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "test"}})
		r.DiskDial = podsAnswering(tt.says)
		for app, ip := range map[string]string{"loki": "10.0.0.1", "mimir": "10.0.0.2"} {
			gone := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: app + "-0", Namespace: monitoringNS, Labels: map[string]string{"app": app}}}
			gone.Status = corev1.PodStatus{Phase: corev1.PodFailed, PodIP: "10.0.0.9"}
			pod := gone.DeepCopy()
			pod.Name, pod.Status = app+"-1", corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip}
			for _, p := range []*corev1.Pod{gone, pod} {
				if p == pod && !tt.pods {
					continue
				}
				if err := r.Create(context.Background(), p); err != nil {
					t.Fatal(err)
				}
			}
		}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
		// Also when the log doesn't work, and only Loki is repaired: a full volume can be the reason.
		for _, onlyLoki := range []bool{false, true} {
			if err := reconcileStack(context.Background(), r, cluster, onlyLoki); err != nil {
				t.Fatal(err)
			}
			for kind, want := range map[string]string{"AuditLogHasRoom": tt.log, "MetricsHaveRoom": tt.metrics} {
				got := "nothing"
				if c := meta.FindStatusCondition(cluster.Status.Conditions, kind); c != nil {
					got = string(c.Status) + " " + c.Reason + ": " + c.Message
				}
				if !strings.HasPrefix(got, want) {
					t.Errorf("%s, %s: got %q, want %q", name, kind, got, want)
				}
			}
		}
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{Type: conditionRequirements, Status: metav1.ConditionTrue})
		if filling := strings.Contains(tt.log+tt.metrics, "Full"); strings.Contains(clusterReady(cluster).Message, "are in use") != filling {
			t.Errorf("%s: Ready says %q", name, clusterReady(cluster).Message)
		}

		// Switched off, nobody looks any more.
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Enabled: new(bool)}
		if err := reconcileStack(context.Background(), r, cluster, false); err != nil {
			t.Fatal(err)
		}
		if c := meta.FindStatusCondition(cluster.Status.Conditions, "AuditLogHasRoom"); c != nil {
			t.Errorf("%s: a stack that is switched off has %v", name, c)
		}
	}
}

// The audit log stops before the volume of its Loki is full. What nobody knows doesn't stop it.
func TestAuditLogAsksForRoom(t *testing.T) {
	const loki = "10.0.0.1:3101"
	free := func(kb string) map[string]string {
		return map[string]string{loki: dfHeader + "/dev/sdb 10255672 9731384 " + kb + " 95% /loki\n"}
	}
	for name, tt := range map[string]struct {
		says  map[string]string
		url   string
		stops bool
	}{
		"room":                 {free("524288"), "http://loki.cho-monitoring.svc:3100", false},
		"too little":           {free("524287"), "http://loki.cho-monitoring.svc:3100", true},
		"nobody can tell":      {nil, "http://loki.cho-monitoring.svc:3100", false},
		"the log is elsewhere": {free("0"), "https://loki.example.com", false},
	} {
		r := newLokiReconciler(t, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}},
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "loki-0", Namespace: monitoringNS, Labels: map[string]string{"app": "loki"}},
				Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.1"}})
		asked := 0
		answer := podsAnswering(tt.says)
		ask := AuditRoom(r.Client, r.Client, func(ctx context.Context, address string) (net.Conn, error) { asked++; return answer(ctx, address) })
		for range 3 { // Many events at once must not ask each time.
			if err := ask(t.Context(), tt.url); (err != nil) != tt.stops || tt.stops && !strings.Contains(err.Error(), "Enlarge PersistentVolumeClaim loki-data in cho-monitoring") {
				t.Errorf("%s: got %v, want an error: %t", name, err, tt.stops)
			}
		}
		if asked > 1 {
			t.Errorf("%s: asked %d times within a moment", name, asked)
		}
		// The log can move, and then this answer is about another volume.
		if err := ask(t.Context(), "https://another.example.com"); err != nil {
			t.Errorf("%s: another Loki is held up by %v", name, err)
		}
		if err := ask(t.Context(), tt.url); (err != nil) != tt.stops {
			t.Errorf("%s: after another one, got %v, want an error: %t", name, err, tt.stops)
		}
	}
}

// The audit log goes to the pod of chorister's own Loki, and not to one that only has its label or that ends.
func TestAuditLogFindsThePodOfLoki(t *testing.T) {
	const url = "http://loki.cho-monitoring.svc:3100"
	about := func(name string, uid types.UID, kind string, owner types.UID) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: monitoringNS, UID: uid, Labels: map[string]string{"app": "loki"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: "loki", UID: owner, Controller: ptr.To(true)}}}
	}
	pod := func(name, ip string, owner types.UID, ready corev1.ConditionStatus) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: about(name, types.UID(name), "ReplicaSet", owner), Status: corev1.PodStatus{PodIP: ip,
			Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}}}
	}
	ending := pod("a-ending", "10.0.0.2", "rs", corev1.ConditionTrue)
	ending.DeletionTimestamp, ending.Finalizers = &metav1.Time{Time: time.Now()}, []string{"example.com/x"}
	r := newLokiReconciler(t, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "loki", Namespace: monitoringNS, UID: "deployment"}},
		&appsv1.ReplicaSet{ObjectMeta: about("loki-1", "rs", "Deployment", "deployment")},
		&appsv1.ReplicaSet{ObjectMeta: about("mine", "other", "Deployment", "gone")},
		pod("a-stranger", "10.0.0.1", "other", corev1.ConditionTrue), ending, pod("b-starting", "10.0.0.3", "rs", corev1.ConditionFalse))
	at := LokiPod(r.Client)
	if got, err := at(t.Context(), url); err == nil {
		t.Errorf("got %s, want none", got)
	}
	right := pod("c-right", "fd00::4", "rs", corev1.ConditionTrue)
	if err := r.Create(t.Context(), right); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got, err := at(t.Context(), url); err != nil || got != "[fd00::4]:3100" {
			t.Errorf("got %q, %v", got, err)
		}
	}
	if got, err := at(t.Context(), "https://loki.example.com"); err != nil || got != "" {
		t.Errorf("one elsewhere: got %q, %v", got, err)
	}
}

// The controller gets to the port where the pods of Loki and Mimir say how full their volume is.
// Next to Loki that container must not be able to change the audit log.
func TestVolumesAreAskedInTheirPods(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	for _, name := range []string{"loki", "mimir"} {
		pod := deployment(t, r, name).Spec.Template
		i := slices.IndexFunc(pod.Spec.Containers, func(c corev1.Container) bool { return c.Name == "disk" })
		if i < 0 {
			t.Fatalf("nothing in the pod of %s says how full its volume is", name)
		}
		disk := pod.Spec.Containers[i]
		if len(disk.VolumeMounts) != 1 || disk.VolumeMounts[0].Name != "data" || !disk.VolumeMounts[0].ReadOnly {
			t.Errorf("%s: %v, want the volume, only to read", name, disk.VolumeMounts)
		}
		if disk.Image != lokiImage {
			t.Errorf("%s: %s, want the tested image: another version of Loki may have no shell", name, disk.Image)
		}
		open := false
		for _, policy := range compiler.CompileMonitoringPolicies(monitoringNS, nil) {
			selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
			if err != nil {
				t.Fatal(err)
			}
			for _, rule := range policy.Spec.Ingress {
				open = open || selector.Matches(labels.Set(pod.Labels)) && forController(rule) && slices.ContainsFunc(rule.Ports,
					func(p networkingv1.NetworkPolicyPort) bool { return p.Port.IntValue() == compiler.DiskPort })
			}
		}
		if !open {
			t.Errorf("no policy lets the controller to port %d of %s", compiler.DiskPort, name)
		}
	}
}

func forController(rule networkingv1.NetworkPolicyIngressRule) bool {
	return len(rule.From) == 1 && rule.From[0].PodSelector.MatchLabels["control-plane"] == "controller-manager"
}
