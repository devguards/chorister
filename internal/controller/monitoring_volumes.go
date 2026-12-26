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
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
)

// Neither Loki nor Mimir says how full its volume is. The kubelet knows it, but whoever may ask
// the kubelet through the API server may also run commands in every pod. So a small container in
// their pods says it, and the controller gets there by network policy.

const (
	// almostFull is the percentage from which on somebody has to do something.
	almostFull = 80
	// diskTimeout is for the whole question. The pod is in the same cluster and does nothing for it but df.
	diskTimeout = 3 * time.Second
)

// monitoringVolumes are the volumes of the monitoring stack, and what happens when one is full.
// Both were tried with the programs in images.go.
var monitoringVolumes = []struct{ component, condition, full string }{
	{"loki", choristerv1alpha1.AuditLogHasRoom,
		"When it is full, Loki still says that it took an event, and loses it when it starts again"},
	{"mimir", choristerv1alpha1.MetricsHaveRoom,
		"When it is full, Mimir ends, and there are no metrics until it has room"},
}

// diskContainer answers whoever connects with what df says about the volume in dir. It runs the
// tested image of Loki, which has a shell, also where the ChoCluster names another version.
func diskContainer(dir string, security *corev1.SecurityContext) corev1.Container {
	return corev1.Container{
		Name:  "disk",
		Image: lokiImage,
		// The first process of a container gets no signal that it doesn't ask for. Without the trap, each
		// end of the pod would take half a minute.
		Command:         []string{"/busybox/sh", "-c", fmt.Sprintf(`trap "exit 0" TERM; nc -lk -p %d -e df -Pk %s & wait`, compiler.DiskPort, dir)},
		SecurityContext: security,
		VolumeMounts:    []corev1.VolumeMount{{Name: "data", MountPath: dir, ReadOnly: true}},
	}
}

// checkVolumes says in the status how full the volumes of the monitoring stack are.
func (r *ChoClusterReconciler) checkVolumes(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, namespace string) {
	for _, v := range monitoringVolumes {
		claim := dataClaim(v.component)
		condition := metav1.Condition{Type: v.condition, Status: metav1.ConditionTrue, Reason: "Room", ObservedGeneration: cluster.Generation}
		percent, size, err := r.diskUse(ctx, namespace, v.component)
		condition.Message = fmt.Sprintf("Volume %s: %d%% of %.1f GiB are in use", claim, percent, size)
		switch {
		case err != nil:
			condition.Status, condition.Reason = metav1.ConditionUnknown, "Unclear"
			condition.Message = fmt.Sprintf("Nobody knows how full volume %s is: %v", claim, err)
		case percent >= almostFull:
			condition.Status, condition.Reason = metav1.ConditionFalse, "AlmostFull"
			condition.Message += fmt.Sprintf(". %s. Enlarge PersistentVolumeClaim %s in %s before that", v.full, claim, namespace)
		}
		setCondition(&cluster.Status.Conditions, condition)
	}
}

// noVolumes takes back what checkVolumes said.
func noVolumes(cluster *choristerv1alpha1.ChoCluster) {
	for _, v := range monitoringVolumes {
		meta.RemoveStatusCondition(&cluster.Status.Conditions, v.condition)
	}
}

// diskUse asks the pod of Loki or Mimir how full its volume is, in percent, and how large, in GiB.
func (r *ChoClusterReconciler) diskUse(ctx context.Context, namespace, component string) (percent int, size float64, err error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(namespace), client.MatchingLabels{"app": component}); err != nil {
		return 0, 0, err
	}
	address := ""
	for i := range pods.Items {
		if pod := &pods.Items[i]; pod.Status.Phase == corev1.PodRunning && pod.DeletionTimestamp.IsZero() && pod.Status.PodIP != "" {
			address = net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(compiler.DiskPort))
		}
	}
	if address == "" {
		return 0, 0, fmt.Errorf("no pod of it runs")
	}

	ctx, cancel := context.WithTimeout(ctx, diskTimeout)
	defer cancel()
	dial := r.DiskDial
	if dial == nil {
		dial = func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}
	}
	conn, err := dial(ctx, address)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, 0, err
	}
	answer, err := io.ReadAll(io.LimitReader(conn, 4096))
	if err != nil {
		return 0, 0, err
	}
	return parseDiskUse(string(answer))
}

// parseDiskUse reads the second line of df -Pk: name, size, used, available, percent, directory.
func parseDiskUse(answer string) (percent int, size float64, err error) {
	_, line, _ := strings.Cut(strings.TrimSpace(answer), "\n")
	if fields := strings.Fields(line); len(fields) == 6 {
		blocks, sizeErr := strconv.ParseFloat(fields[1], 64)
		percent, err := strconv.Atoi(strings.TrimSuffix(fields[4], "%"))
		if sizeErr == nil && err == nil {
			return percent, blocks / (1 << 20), nil
		}
	}
	return 0, 0, fmt.Errorf("its pod answered %.100q", answer)
}
