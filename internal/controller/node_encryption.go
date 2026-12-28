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
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/multicluster"
)

// Cilium encrypts, for the whole cluster, and chorister asks its nodes whether they do. No promotion into production
// begins before all of them do. What is open or runs stays so: a node that starts anew says nothing for a moment, and
// closing everything then would do more harm than what it could have sent in clear.

// InTransit asks the nodes. It is a variable because the API servers of the tests, also of other packages, have none.
var InTransit = encryption.InTransit

const (
	// conditionTrafficEncrypted is in the status of each application and of the ChoCluster. A promotion request has it
	// only while it waits for that, and then it is False.
	conditionTrafficEncrypted = "TrafficEncrypted"
	// encryptionCheckInterval is how old it can be. Nothing wakes the controller when somebody changes Cilium.
	encryptionCheckInterval = 5 * time.Minute
	// encryptionUnknownFor is how long nobody can tell before that goes on record. A node that starts anew is back by then.
	encryptionUnknownFor = 15 * time.Minute
	// encryptionLookedKept is how old the time of the last look in status.audited can be. Each write of it wakes the controller.
	encryptionLookedKept = 15 * time.Minute
	// encryptionAgain is after how long the same is on record again. A log keeps events for a time, and the evidence begins
	// with the last one that is there.
	encryptionAgain = 90 * 24 * time.Hour
	// encryptionFact marks in status.audited of the ChoCluster which of these events is the last one.
	encryptionFact = "encryption="

	actionEncrypted         = "TrafficEncrypted"
	actionNotEncrypted      = "TrafficNotEncrypted"
	actionEncryptionUnknown = "TrafficEncryptionUnknown"
	actionOneNode           = "TrafficOnOneNode"

	// detailNobodyAsked says since when nobody had asked the nodes, in the event of the next answer.
	detailNobodyAsked = "nobodyAskedSince"
)

// askNodes asks the nodes of a cluster. Its text stays the same while the answer does.
func askNodes(ctx context.Context, c client.Client) encryption.Transit {
	found := InTransit(ctx, c)
	found.Detail = stableText(errors.New(found.Detail))
	return found
}

// encryptedCondition says in a status what the nodes of the cluster of production say. cluster is its name if it is another one.
func encryptedCondition(found encryption.Transit, cluster string, generation int64) metav1.Condition {
	where := ""
	if cluster != "" {
		where = fmt.Sprintf(" in the cluster %s, where production is", cluster)
	}
	c := metav1.Condition{Type: conditionTrafficEncrypted, Status: found.Status, ObservedGeneration: generation,
		Message: fmt.Sprintf("Checked every %s%s: %s", encryptionCheckInterval, where, found.Detail)}
	switch {
	case found.OneNode:
		c.Reason = "OneNode"
		c.Message += ". " + encryption.HowToTurnOn
	case found.Status == metav1.ConditionTrue:
		c.Reason = "Encrypted"
		c.Message += ". " + encryption.NotCovered
	case found.Status == metav1.ConditionFalse:
		c.Reason = "NotEncrypted"
		c.Message += ". Nothing begins to go into production until then. What runs goes on, in clear. " + encryption.HowToTurnOn
	default:
		c.Reason = "CannotTell"
		c.Message += ". Nothing begins to go into production until then. What runs goes on"
	}
	return c
}

// awaitEncryption says in a request whether it has to wait because a node of the cluster of production doesn't encrypt, or
// can't be asked. changed says that the status has something else to say than before.
func awaitEncryption(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, production client.Client) (waits, changed bool) {
	found := askNodes(ctx, production)
	if found.Status == metav1.ConditionTrue {
		return false, meta.RemoveStatusCondition(&pr.Status.Conditions, conditionTrafficEncrypted)
	}
	before := slices.Clone(pr.Status.Conditions)
	c := metav1.Condition{Type: conditionTrafficEncrypted, Status: metav1.ConditionFalse, Reason: "CannotTell", ObservedGeneration: pr.Generation,
		Message: "People can approve this promotion, but it begins only when every node of the cluster of production encrypts what goes to other nodes. " +
			"Then it goes on by itself. Now: " + found.Detail}
	if pr.Status.Phase == choristerv1alpha1.PromotionApproved {
		c.Message = strings.Replace(c.Message, "People can approve this promotion", "This promotion is approved", 1)
	}
	if found.Status == metav1.ConditionFalse {
		c.Reason = "NotEncrypted"
		c.Message += ". " + encryption.HowToTurnOn
	}
	setCondition(&pr.Status.Conditions, c)
	return true, !equality.Semantic.DeepEqual(before, pr.Status.Conditions)
}

// askProduction asks the nodes of a cluster that productionCluster returned.
func askProduction(ctx context.Context, production client.Client, err error) encryption.Transit {
	if err != nil {
		return encryption.Transit{Status: metav1.ConditionUnknown, Detail: stableText(err)}
	}
	return askNodes(ctx, production)
}

// encryptedInProduction is the condition of an application.
func (r *ChoApplicationReconciler) encryptedInProduction(ctx context.Context, app *choristerv1alpha1.ChoApplication) metav1.Condition {
	production, cluster, err := productionCluster(ctx, r.Client, r.ClusterClients)
	if cluster == "" {
		return encryptedCondition(askProduction(ctx, production, err), "", app.Generation)
	}
	if last := &r.elsewhere; last.cluster != cluster || time.Since(last.at) > time.Minute {
		last.cluster, last.found = cluster, askProduction(ctx, production, err)
		last.at = time.Now()
	}
	return encryptedCondition(r.elsewhere.found, cluster, app.Generation)
}

// productionCluster returns the cluster where production is, and its name if it isn't the home cluster.
func productionCluster(ctx context.Context, home client.Client, clusters multicluster.ClientFactory) (client.Client, string, error) {
	if clusters == nil {
		return home, "", nil
	}
	c, cluster, err := clusters.ClientForRole(ctx, multicluster.ClusterRoleProduction)
	if err == nil && cluster == "" {
		c = home
	}
	return c, cluster, err
}

// encryptionRecord is what status.audited says of the last event about encryption.
type encryptionRecord struct {
	state    string
	recorded time.Time // when the event was written
	looked   time.Time // when chorister asked last, or up to encryptionLookedKept before that
	cluster  string    // where production is, "" for the home cluster
}

func (e encryptionRecord) fact() string {
	return strings.TrimSpace(fmt.Sprintf("%s%s %s %s %s", encryptionFact, e.state, e.recorded.UTC().Format(time.RFC3339), e.looked.UTC().Format(time.RFC3339), e.cluster))
}

// parseEncryptionRecord reads such a fact. What isn't in it is zero.
func parseEncryptionRecord(fact string) (e encryptionRecord) {
	parts := append(strings.Split(strings.TrimPrefix(fact, encryptionFact), " "), "", "", "")
	e.state, e.cluster = parts[0], parts[3]
	e.recorded, _ = time.Parse(time.RFC3339, parts[1])
	e.looked, _ = time.Parse(time.RFC3339, parts[2])
	return e
}

// lastEncryption returns the last event about encryption, and what else is in status.audited.
func lastEncryption(cluster *choristerv1alpha1.ChoCluster) (last encryptionRecord, others []string) {
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		if strings.HasPrefix(fact, encryptionFact) {
			last = parseEncryptionRecord(fact)
		} else {
			others = append(others, fact)
		}
	}
	return last, others
}

// encryptionAction is the event for an answer of the nodes.
func encryptionAction(found encryption.Transit) string {
	switch {
	case found.OneNode:
		return actionOneNode
	case found.Status == metav1.ConditionTrue:
		return actionEncrypted
	case found.Status == metav1.ConditionFalse:
		return actionNotEncrypted
	}
	return actionEncryptionUnknown
}

// checkEncryption says in the status of the ChoCluster whether the nodes of the cluster of production encrypt, and puts on
// record when that changed, when nobody asked for long, and from time to time that it is still so. The events are saved
// for the next deliverAudit.
func (r *ChoClusterReconciler) checkEncryption(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	now := time.Now()
	if r.now != nil {
		now = r.now()
	}
	production, name, err := productionCluster(ctx, r.Client, r.ClusterClients)
	if err != nil && name == "" {
		return err // Nobody knows which cluster it is.
	}
	found := askProduction(ctx, production, err)
	before := slices.Clone(cluster.Status.Conditions)
	setCondition(&cluster.Status.Conditions, encryptedCondition(found, name, cluster.Generation))

	state := encryptionAction(found)
	last, facts := lastEncryption(cluster)
	record := func(e encryptionRecord) []string {
		return slices.Sorted(slices.Values(append(slices.Clone(facts), e.fact())))
	}
	nobodyAsked := !last.looked.IsZero() && now.Sub(last.looked) > encryptionLookedKept+encryptionUnknownFor
	// save notes that chorister asked, unless a time in which it didn't has yet to go on record.
	save := func() error {
		if last.state != "" && !nobodyAsked && now.Sub(last.looked) >= encryptionLookedKept {
			last.looked = now
			next := *cluster.Status.Audited.DeepCopy()
			next.Facts = record(last)
			return saveChange(ctx, r.Client, cluster, next)
		}
		if equality.Semantic.DeepEqual(before, cluster.Status.Conditions) {
			return nil
		}
		return r.Status().Update(ctx, cluster)
	}

	key := cluster.Name + "/" + conditionTrafficEncrypted
	if r.seen == nil {
		r.seen = map[string]rulesSeen{}
	}
	same := state == last.state && name == last.cluster
	if same && !nobodyAsked && now.Sub(last.recorded) < encryptionAgain {
		if state != actionEncryptionUnknown { // Else it can have been like the next answer for as long.
			r.seen[key] = rulesSeen{right: now}
		}
		return save()
	}
	since := meta.FindStatusCondition(cluster.Status.Conditions, conditionTrafficEncrypted).LastTransitionTime
	if !same && state == actionEncryptionUnknown && now.Sub(since.Time) < encryptionUnknownFor {
		return save()
	}

	details := map[string]string{"found": found.Detail, actorUnknownDetail: actorNotSeenReason}
	if name != "" {
		details["cluster"] = name
	}
	if nobodyAsked {
		details[detailNobodyAsked] = last.looked.UTC().Format(time.RFC3339)
	}
	switch right := r.seen[key].right; {
	case last.state == "":
		details["reason"] = "chorister looked for the first time, so nobody knows since when it is like this"
	case name != last.cluster:
		details["reason"] = clusterText(name) + " became the cluster of production, so nobody knows since when it is like this there"
	case same && nobodyAsked:
		details["reason"] = "chorister didn't ask the nodes for long. Before that it was the same"
	case same:
		details["reason"] = "it is still so. That is on record again every 90 days"
	case !right.IsZero():
		details["notBefore"] = right.UTC().Format(time.RFC3339)
	default:
		details["reason"] = "it was like this when this controller got its first answer, so nobody knows since when"
	}
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = record(encryptionRecord{state: state, recorded: now, looked: now, cluster: name})
	if err := saveChange(ctx, r.Client, cluster, next, newAuditEvent(cluster, state, auditActorUnknown, auditResultSuccess, details)); err != nil {
		return fmt.Errorf("put on record whether the nodes encrypt: %w", err)
	}
	if state != actionEncryptionUnknown {
		r.seen[key] = rulesSeen{right: now}
	} else if name != last.cluster {
		delete(r.seen, key) // That was about other nodes.
	}
	return nil
}
