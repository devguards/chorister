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
	// encryptionFact marks in status.audited of the ChoCluster which of these events is the last one.
	encryptionFact = "encryption="

	actionEncrypted         = "TrafficEncrypted"
	actionNotEncrypted      = "TrafficNotEncrypted"
	actionEncryptionUnknown = "TrafficEncryptionUnknown"
	actionOneNode           = "TrafficOnOneNode"
)

// askNodes asks the nodes of a cluster. Its text stays the same while the answer does.
func askNodes(ctx context.Context, c client.Client) encryption.Transit {
	found := InTransit(ctx, c)
	found.Detail = stableText(errors.New(found.Detail))
	return found
}

// encryptedCondition says in a status what the nodes say.
func encryptedCondition(found encryption.Transit, generation int64) metav1.Condition {
	c := metav1.Condition{Type: conditionTrafficEncrypted, Status: found.Status, ObservedGeneration: generation,
		Message: fmt.Sprintf("Checked every %s: %s", encryptionCheckInterval, found.Detail)}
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

// checkEncryption says in the status of the ChoCluster whether the nodes encrypt, and puts on record when that changed.
// The events are saved for the next deliverAudit.
func (r *ChoClusterReconciler) checkEncryption(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	now := time.Now()
	if r.now != nil {
		now = r.now()
	}
	found := askNodes(ctx, r.Client)
	before := slices.Clone(cluster.Status.Conditions)
	setCondition(&cluster.Status.Conditions, encryptedCondition(found, cluster.Generation))
	save := func() error {
		if equality.Semantic.DeepEqual(before, cluster.Status.Conditions) {
			return nil
		}
		return r.Status().Update(ctx, cluster)
	}

	state := actionEncryptionUnknown
	switch {
	case found.OneNode:
		state = actionOneNode
	case found.Status == metav1.ConditionTrue:
		state = actionEncrypted
	case found.Status == metav1.ConditionFalse:
		state = actionNotEncrypted
	}
	recorded := ""
	var facts []string
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		if last, ok := strings.CutPrefix(fact, encryptionFact); ok {
			recorded = last
		} else {
			facts = append(facts, fact)
		}
	}
	key := cluster.Name + "/" + conditionTrafficEncrypted
	if r.seen == nil {
		r.seen = map[string]rulesSeen{}
	}
	if state == recorded {
		r.seen[key] = rulesSeen{right: now}
		return save()
	}
	since := meta.FindStatusCondition(cluster.Status.Conditions, conditionTrafficEncrypted).LastTransitionTime
	if state == actionEncryptionUnknown && now.Sub(since.Time) < encryptionUnknownFor {
		return save()
	}

	details := map[string]string{"found": found.Detail, actorUnknownDetail: actorNotSeenReason}
	switch right := r.seen[key].right; {
	case !right.IsZero():
		details["notBefore"] = right.UTC().Format(time.RFC3339)
	case recorded == "":
		details["reason"] = "chorister looked for the first time, so nobody knows since when it is like this"
	default:
		details["reason"] = "it was like this when this controller started, so nobody knows since when"
	}
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = append(facts, encryptionFact+state)
	slices.Sort(next.Facts)
	if err := saveChange(ctx, r.Client, cluster, next, newAuditEvent(cluster, state, auditActorUnknown, auditResultSuccess, details)); err != nil {
		return fmt.Errorf("put on record whether the nodes encrypt: %w", err)
	}
	r.seen[key] = rulesSeen{right: now}
	return nil
}
