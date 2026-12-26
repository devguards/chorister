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
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// databaseCheck is how often a database that runs is looked at again. A pod that stops says so
// at once, but nothing does when the database has no primary instance any more.
const databaseCheck = time.Minute

// stackGresReport is how long an event of StackGres counts. It repeats what still is so.
const stackGresReport = 5 * time.Minute

// sgClusterState is what chorister reads in an SGCluster, and in an SGScript.
type sgClusterState struct {
	Spec struct {
		ManagedSQL struct {
			Scripts []struct {
				ID       int64  `json:"id"`
				SGScript string `json:"sgScript"`
			} `json:"scripts"`
		} `json:"managedSql"`
		Scripts []struct { // Of an SGScript.
			ID      int64  `json:"id"`
			Version int64  `json:"version"`
			Name    string `json:"name"`
		} `json:"scripts"`
	} `json:"spec"`
	Status struct {
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"conditions"`
		PodStatuses []sgPodState `json:"podStatuses"`
		ManagedSQL  struct {
			Scripts []struct {
				ID      int64 `json:"id"`
				Scripts []struct {
					ID      int64  `json:"id"`
					Version *int64 `json:"version"`
					Failure string `json:"failure"`
				} `json:"scripts"`
			} `json:"scripts"`
		} `json:"managedSql"`
	} `json:"status"`
}

// sgPodState says whether a setting of PostgreSQL waits in a pod of an SGCluster.
type sgPodState struct {
	PendingRestart bool `json:"pendingRestart"`
}

// databaseProblem says why nobody can use a database of which StackGres took all objects. It is
// empty when its pods run, one of them takes writes, and the login in the Secret is the one
// that PostgreSQL knows. lacks says what is missing of the other instance of one with ha: the database can be used
// without that. restart tells that a change waits for a restart of the pods.
func databaseProblem(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (problem, lacks string, restart bool, err error) {
	if problem, lacks, err = awayProblem(ctx, c, db); problem != "" || err != nil {
		return problem, "", false, err
	}
	cluster, script, err := scriptStates(ctx, c, db)
	if err != nil {
		return "", "", false, err
	}
	for _, condition := range cluster.Status.Conditions {
		if condition.Type != "PendingRestart" || condition.Status != "True" {
			continue
		}
		restart = true
		if condition.Reason == "PodRequiresRestart" && !slices.Contains(cluster.Status.PodStatuses, sgPodState{PendingRestart: true}) {
			lacksRule, err := lackOnlyTheRuleOfTwo(ctx, c, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)})
			if err != nil {
				return "", "", false, err
			}
			restart = !lacksRule
		}
	}
	return loginProblem(sgClusterName(db), cluster, script, false), lacks, restart, nil
}

// lackOnlyTheRuleOfTwo tells that the pods of a database are as its StatefulSet wants them, but for the rule that no two
// instances run on one machine. A pod from before ha was added lacks that until it starts again. Nothing waits for it: the
// second instance has the rule, and Kubernetes keeps to it for both.
func lackOnlyTheRuleOfTwo(ctx context.Context, c client.Client, key client.ObjectKey) (bool, error) {
	workload := &appsv1.StatefulSet{}
	if err := c.Get(ctx, key, workload); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	list := &unstructured.UnstructuredList{} // From the API server, like all that is rarely read.
	list.SetGroupVersionKind(appsv1.SchemeGroupVersion.WithKind("ControllerRevisionList"))
	if err := c.List(ctx, list, client.InNamespace(key.Namespace)); err != nil {
		return false, err
	}
	revisions := map[string]map[string]any{}
	for i := range list.Items {
		revisions[list.Items[i].GetName()], _, _ = unstructured.NestedMap(list.Items[i].Object, "data")
	}
	rule := []string{"spec", "template", "spec", "affinity", "podAntiAffinity", "requiredDuringSchedulingIgnoredDuringExecution"}
	lacks := false
	for i := range ptr.Deref(workload.Spec.Replicas, 1) {
		pod := &corev1.Pod{}
		if err := c.Get(ctx, client.ObjectKey{Namespace: key.Namespace, Name: fmt.Sprintf("%s-%d", key.Name, i)}, pod); err != nil {
			return false, client.IgnoreNotFound(err)
		}
		if pod.Labels[revisionLabel] == workload.Status.UpdateRevision {
			continue
		}
		runs, wants := revisions[pod.Labels[revisionLabel]], runtime.DeepCopyJSON(revisions[workload.Status.UpdateRevision])
		terms, _, _ := unstructured.NestedSlice(wants, rule...)
		if _, has, _ := unstructured.NestedFieldNoCopy(runs, rule...); runs == nil || has || len(terms) != 1 {
			return false, nil
		}
		if term, _ := terms[0].(map[string]any); term["topologyKey"] != corev1.LabelHostname {
			return false, nil
		}
		unstructured.RemoveNestedField(wants, rule...)
		if !equality.Semantic.DeepEqual(runs, wants) {
			return false, nil
		}
		lacks = true
	}
	return lacks, nil
}

// awayProblem is the part of databaseProblem that isn't about the login: no instance runs that takes writes.
func awayProblem(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (problem, lacks string, err error) {
	key := client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}
	workload, fails := &appsv1.StatefulSet{}, ""
	if err := c.Get(ctx, key, workload); errors.IsNotFound(err) {
		problem = "StackGres hasn't made its pods yet"
	} else if err != nil {
		return "", "", err
	} else if fails, err = failedStart(ctx, c, workload); err != nil {
		return "", "", err
	} else if ready, want := workload.Status.ReadyReplicas, max(ptr.Deref(workload.Spec.Replicas, 1), db.Status.Instances); ready < want {
		if problem, err = podProblem(ctx, c, key.Namespace, workload.Spec.Template.Labels, ready, want); err != nil {
			return "", "", err
		}
		problem += fails
		if ready > 0 {
			lacks, problem = fmt.Sprintf("Only %d of %d instances runs, and while that is so, the database stops when this one does: %s", ready, want, problem), ""
		}
	}
	if problem != "" && fails != "" {
		return problem, "", nil // StackGres only says that it can't connect.
	}
	if problem != "" {
		reported, err := reportOfStackGres(ctx, c, key)
		if reported != "" {
			problem += ". StackGres says: " + reported
		}
		return problem, "", err
	}
	if problem, err = primaryProblem(ctx, c, key); problem != "" {
		problem += fails
	} else if err == nil {
		problem, err = postgresProblem(ctx, c, key)
	}
	if problem != "" || err != nil {
		return problem, "", err
	}
	return "", lacks, nil
}

// howToLook begins what somebody can do about PostgreSQL that doesn't start. The audit log goes without that.
const howToLook = ". To look: "

// postgresProblem says that PostgreSQL doesn't run in the primary instance. Patroni goes on without it, says
// in time that this is the primary one, and the pod stays ready. Its data can be all there, so that isn't in
// primaryProblem. Nothing that chorister may read says that a volume is full.
func postgresProblem(ctx context.Context, c client.Client, key client.ObjectKey) (string, error) {
	noted, err := primaryNote(ctx, c, key)
	if err != nil {
		return "", err
	}
	pod := &corev1.Pod{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: key.Namespace, Name: noted["leader"]}, pod); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	if state := postgresState(pod); state != "" && state != "running" {
		return saysOfPostgres(pod, state), nil
	}
	return "", nil
}

// failedStart goes behind a problem of a database: in which of its instances PostgreSQL can't start. Patroni may have
// given up by then that this is the primary one, and its pod may not be ready any more.
func failedStart(ctx context.Context, c client.Client, workload *appsv1.StatefulSet) (string, error) {
	for i := range ptr.Deref(workload.Spec.Replicas, 1) {
		pod := &corev1.Pod{}
		if err := c.Get(ctx, client.ObjectKey{Namespace: workload.Namespace, Name: fmt.Sprintf("%s-%d", workload.Name, i)}, pod); client.IgnoreNotFound(err) != nil {
			return "", err
		}
		if state := postgresState(pod); strings.HasSuffix(state, startFailed) {
			return ". " + saysOfPostgres(pod, state), nil
		}
	}
	return "", nil
}

// saysOfPostgres says that PostgreSQL in pod is in a state in which nobody can use it, and what helps if it can't start.
func saysOfPostgres(pod *corev1.Pod, state string) string {
	if !strings.HasSuffix(state, startFailed) {
		return fmt.Sprintf("PostgreSQL in pod %s doesn't run. Patroni, which starts it, says: %s", pod.Name, state)
	}
	return fmt.Sprintf("PostgreSQL in pod %s doesn't start. Patroni, which starts it, says: %s. The usual cause is a full volume, which chorister can't see"+
		howToLook+"kubectl logs -n %s %s -c patroni | grep \"No space left\". If that finds something, give it more room: "+
		"a bigger spec.size if its StorageClass lets volumes grow, or else a bigger volume from an administrator. "+
		"If the bucket of the backups is away, it has to be back too", pod.Name, state, pod.Namespace, pod.Name)
}

// startFailed ends what Patroni says when PostgreSQL didn't start, or not again.
const startFailed = "start failed"

// postgresState returns what Patroni wrote down about PostgreSQL in its pod, or nothing if it didn't.
func postgresState(pod client.Object) string {
	var says struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal([]byte(pod.GetAnnotations()["status"]), &says) // Another program may use that name.
	return says.State
}

// scriptStates reads which scripts db shall run and which it ran.
func scriptStates(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (cluster, script *sgClusterState, err error) {
	key := client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}
	cluster, script = &sgClusterState{}, &sgClusterState{}
	for kind, state := range map[schema.GroupVersionKind]*sgClusterState{sgClusterGVK: cluster, sgScriptGVK: script} {
		object := &unstructured.Unstructured{}
		object.SetGroupVersionKind(kind)
		if err := c.Get(ctx, key, object); err != nil {
			return nil, nil, fmt.Errorf("read the %s: %w", kind.Kind, err)
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, state); err != nil {
			return nil, nil, fmt.Errorf("read the %s: %w", kind.Kind, err)
		}
	}
	return cluster, script, nil
}

// primaryProblem says why no instance takes writes. Patroni writes down which one does, and
// renews that every few seconds. The pods stay ready without one, and so does the status of
// the SGCluster: who writes it can't, when the pods don't reach the API server.
func primaryProblem(ctx context.Context, c client.Client, key client.ObjectKey) (string, error) {
	noted, err := primaryNote(ctx, c, key)
	if err != nil {
		return "", err
	}
	seconds, _ := strconv.Atoi(noted["ttl"])
	renewed, err := time.Parse(time.RFC3339, noted["renewTime"])
	if noted["leader"] == "" || seconds == 0 || err != nil {
		return "no instance is the primary one yet", nil
	}
	// Twice the time, because the clocks of two machines differ.
	if time.Since(renewed) > 2*time.Duration(seconds)*time.Second {
		return fmt.Sprintf("no instance takes writes. The last primary one was %s, until %s", noted["leader"], renewed.UTC().Format(time.RFC3339)), nil
	}
	return "", nil
}

// primaryNote returns what Patroni wrote down about which instance takes writes.
func primaryNote(ctx context.Context, c client.Client, key client.ObjectKey) (map[string]string, error) {
	lease := &unstructured.Unstructured{}
	lease.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "Endpoints"})
	if err := c.Get(ctx, key, lease); client.IgnoreNotFound(err) != nil {
		return nil, err
	}
	return lease.GetAnnotations(), nil
}

// loginWaits begins what loginProblem says when nothing is wrong and StackGres only has to get to it.
const loginWaits = "StackGres hasn't set up the "

// loginProblem says why the login in the Secret doesn't work yet. StackGres notes the version of
// each script that it ran last. With consumers it is about the logins of other domains, and else
// about the owner's: the database can be used whatever is wrong with the others.
func loginProblem(name string, cluster, script *sgClusterState, consumers bool) string {
	ours := map[int64]bool{}
	for _, want := range script.Spec.Scripts {
		ours[want.ID] = (want.Name == consumersEntry) == consumers
	}
	for _, entry := range cluster.Spec.ManagedSQL.Scripts {
		if entry.SGScript != name {
			continue
		}
		done := map[int64]int64{}
		for _, ran := range cluster.Status.ManagedSQL.Scripts {
			for _, one := range ran.Scripts {
				if ran.ID != entry.ID || !ours[one.ID] {
					continue
				}
				if one.Failure != "" {
					return "StackGres couldn't make the user and the database: " + verifierText.ReplaceAllString(one.Failure, "SCRAM-SHA-256...")
				}
				if one.Version != nil {
					done[one.ID] = *one.Version
				}
			}
		}
		for _, want := range script.Spec.Scripts {
			if version, ok := done[want.ID]; ours[want.ID] && (!ok || version != want.Version) {
				return fmt.Sprintf(loginWaits+"%s yet. It does so once a minute", want.Name)
			}
		}
		return ""
	}
	return "StackGres doesn't know the login yet"
}

// verifierText is what a message of PostgreSQL could quote of the SQL.
var verifierText = regexp.MustCompile(`SCRAM-SHA-256\$\S*`)

// reportOfStackGres returns the last warning that StackGres wrote about an SGCluster.
func reportOfStackGres(ctx context.Context, c client.Client, key client.ObjectKey) (string, error) {
	events := &unstructured.UnstructuredList{} // From the API server: no cache keeps all events.
	events.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "EventList"})
	if err := c.List(ctx, events, client.InNamespace(key.Namespace)); err != nil {
		return "", err
	}
	var last time.Time
	var message string
	for i := range events.Items {
		event := &corev1.Event{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(events.Items[i].Object, event); err != nil {
			return "", fmt.Errorf("read an event of %s: %w", key.Name, err)
		}
		if about := event.InvolvedObject; event.Type != corev1.EventTypeWarning || about.Kind != sgClusterGVK.Kind || about.Name != key.Name ||
			time.Since(event.LastTimestamp.Time) > stackGresReport || !event.LastTimestamp.After(last) {
			continue
		}
		said, _, _ := strings.Cut(event.Message, ". Received status: Status(") // The same once more.
		last, message = event.LastTimestamp.Time, event.Reason+": "+strings.TrimSpace(said)
	}
	return message, nil
}
