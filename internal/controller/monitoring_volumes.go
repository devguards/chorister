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
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
)

// Neither Loki nor Mimir says how full its volume is. The kubelet knows it, but whoever may ask
// the kubelet through the API server may also run commands in every pod. So a small container in
// their pods says it, and the controller gets there by network policy.

const (
	// almostFull is the percentage from which on somebody has to do something.
	almostFull = 80
	// auditReserve is how much room the volume of the audit log has to have, in GiB. With less, nothing
	// counts as written any more. Loki takes at most 4 MB a second, by its own limit. Tried with Loki 3.5.5
	// at that rate, its volume grew by up to 230 MB between two looks: by the events, those that were only
	// in its memory before, and a checkpoint. This is twice that. A limit in percent would be too little on a
	// small volume and too much on a large one.
	auditReserve = 0.5
	// lookAtRoom is how long an answer about the room holds. Events can come many at once.
	lookAtRoom = 10 * time.Second
	// diskTimeout is for the whole question. The pod is in the same cluster and does nothing for it but df.
	diskTimeout = 3 * time.Second
)

// monitoringVolumes are the volumes of the monitoring stack, and what happens when one is full.
// Both were tried with the programs in images.go. reserve is in GiB: with less, it counts as full.
var monitoringVolumes = []struct {
	component, condition string
	reserve              float64
	almost, full         string
}{
	{"loki", choristerv1alpha1.AuditLogHasRoom, auditReserve,
		"With less than 512 MiB left, everything that opens or changes something waits, because a full Loki loses events",
		"What opens or changes something waits, because a full Loki loses events"},
	{"mimir", choristerv1alpha1.MetricsHaveRoom, 0,
		"When it is full, Mimir ends, and there are no metrics until it has room", ""},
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
		use, err := diskUse(ctx, r.Client, r.DiskDial, namespace, v.component)
		condition.Message = fmt.Sprintf("Volume %s: %d%% of %.1f GiB are in use", claim, use.percent, use.size)
		switch {
		case err != nil:
			condition.Status, condition.Reason = metav1.ConditionUnknown, "Unclear"
			condition.Message = fmt.Sprintf("Nobody knows how full volume %s is: %v", claim, err)
		case use.free < v.reserve:
			condition.Status, condition.Reason = metav1.ConditionFalse, "Full"
			condition.Message += fmt.Sprintf(". %s. Enlarge PersistentVolumeClaim %s in %s", v.full, claim, namespace)
		case use.percent >= almostFull || use.free < 2*v.reserve:
			condition.Status, condition.Reason = metav1.ConditionFalse, "AlmostFull"
			condition.Message += fmt.Sprintf(". %s. Enlarge PersistentVolumeClaim %s in %s before that", v.almost, claim, namespace)
		}
		setCondition(&cluster.Status.Conditions, condition)
	}
}

// AuditRoom returns what the audit log asks before each event: an error if the volume of the Loki at
// that address has less than auditReserve left, or if somebody else changed that Loki. If nobody can tell, it
// is none: AuditLogHasRoom says so, and Loki itself counts what it couldn't write. cache is what is asked
// each time, and c before chorister goes by that. dial is for tests.
func AuditRoom(c, cache client.Reader, dial func(context.Context, string) (net.Conn, error)) func(ctx context.Context, lokiURL string) error {
	var last error
	var looked time.Time
	var at string
	return func(ctx context.Context, lokiURL string) error { // The audit log calls it once at a time.
		if err := lokiAlteredAt(ctx, cache, lokiURL); err != nil { // The cache can be behind what chorister itself wrote.
			if err := lokiAlteredAt(ctx, c, lokiURL); err != nil {
				return err
			}
		}
		if at == lokiURL && time.Since(looked) < lookAtRoom {
			return last
		}
		clusters := &choristerv1alpha1.ChoClusterList{}
		if err := c.List(ctx, clusters); err != nil {
			return fmt.Errorf("find out which volume the audit log is on: %w", err)
		}
		last, looked, at = nil, time.Now(), lokiURL
		for i := range clusters.Items {
			if audit.ClusterLokiURL(&clusters.Items[i]) != lokiURL {
				continue // One elsewhere has a disk that nobody here can look at.
			}
			namespace := audit.MonitoringNamespace(&clusters.Items[i])
			use, err := diskUse(ctx, c, dial, namespace, "loki")
			if err != nil {
				logf.FromContext(ctx).Info("Could not find out how much room the audit log has", "reason", err.Error())
			} else if use.free < auditReserve {
				last = fmt.Errorf("the volume of the audit log has less than 512 MiB left, and a full Loki loses events. "+
					"Enlarge PersistentVolumeClaim %s in %s", dataClaim("loki"), namespace)
			}
			break
		}
		return last
	}
}

// noVolumes takes back what checkVolumes said.
func noVolumes(cluster *choristerv1alpha1.ChoCluster) {
	for _, v := range monitoringVolumes {
		meta.RemoveStatusCondition(&cluster.Status.Conditions, v.condition)
	}
}

// room is how full a volume is, in percent, how large and how much is left, in GiB.
type room struct {
	percent    int
	size, free float64
}

// diskUse asks the pod of Loki or Mimir how full its volume is. Without dial the network connects to it.
func diskUse(ctx context.Context, c client.Reader, dial func(context.Context, string) (net.Conn, error), namespace, component string) (room, error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(namespace), client.MatchingLabels{"app": component}); err != nil {
		return room{}, err
	}
	address := ""
	for i := range pods.Items {
		if pod := &pods.Items[i]; pod.Status.Phase == corev1.PodRunning && pod.DeletionTimestamp.IsZero() && pod.Status.PodIP != "" {
			address = net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(compiler.DiskPort))
		}
	}
	if address == "" {
		return room{}, fmt.Errorf("no pod of it runs")
	}

	ctx, cancel := context.WithTimeout(ctx, diskTimeout)
	defer cancel()
	if dial == nil {
		dial = func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}
	}
	conn, err := dial(ctx, address)
	if err != nil {
		return room{}, err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return room{}, err
	}
	answer, err := io.ReadAll(io.LimitReader(conn, 4096))
	if err != nil {
		return room{}, err
	}
	return parseDiskUse(string(answer))
}

// parseDiskUse reads the second line of df -Pk: name, size, used, available, percent, directory.
func parseDiskUse(answer string) (room, error) {
	_, line, _ := strings.Cut(strings.TrimSpace(answer), "\n")
	if fields := strings.Fields(line); len(fields) == 6 {
		size, sizeErr := strconv.ParseFloat(fields[1], 64)
		free, freeErr := strconv.ParseFloat(fields[3], 64)
		percent, err := strconv.Atoi(strings.TrimSuffix(fields[4], "%"))
		if sizeErr == nil && freeErr == nil && err == nil {
			return room{percent, size / (1 << 20), free / (1 << 20)}, nil
		}
	}
	return room{}, fmt.Errorf("its pod answered %.100q", answer)
}
