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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// The API server checks others by rules that chorister ships: admission policies, and the
// configurations that make it ask chorister's webhooks. It also goes by the kinds of chorister:
// they say which fields its objects have, and which values the API server puts in. An
// administrator can take or change them for two seconds, do what they forbid, and put them back. So status.audited has the UID and
// the generation of each. A new object has another UID, which nobody can choose, and every
// change of the content raises the generation by one, so a gap shows whenever chorister
// looks, also if it wasn't running.

const (
	conditionAdmissionRules = "AdmissionRulesInstalled"
	conditionWebhooks       = "WebhooksInstalled"
	conditionSchemas        = "SchemasInstalled"
	// endUnknownDetail says that a gap ended before its event, and why nobody knows when.
	endUnknownDetail = "untilUnknown"
	// ruleFact marks which rules chorister saw, in status.audited.
	ruleFact = "rule="

	// settlingTime is how long chorister waits before it calls a changed rule a gap. A
	// new version of chorister changes them a moment before it replaces this controller,
	// and what it changed is then for the new one to say. The condition doesn't wait.
	settlingTime = 30 * time.Second
	// rolloutTime is how much longer it waits while a new controller is being started.
	rolloutTime = 2 * time.Minute
)

// ruleGroup is a kind of rules, with what the status and the audit log call them.
type ruleGroup struct {
	condition, fact, events, good, bad string
	kinds                              []string
}

var (
	policyRules = ruleGroup{
		condition: conditionAdmissionRules, fact: "admission=", events: "AdmissionRules",
		good:  "The API server refuses changes to network policies, role bindings and components in the namespaces of applications by anybody but chorister",
		bad:   `Others may be able to open network paths now. chorister puts back what was changed. What is missing it leaves away, see "Break-glass" in SECURITY_COMPLIANCE.md; "chorister setup" installs that again: `,
		kinds: []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"},
	}
	webhookRules = ruleGroup{
		condition: conditionWebhooks, fact: "webhooks=", events: "Webhooks",
		good:  "The API server asks chorister before anybody changes an application, a membership, a request or a component",
		bad:   "Others may be able to change applications, memberships and requests unchecked now, and the audit log can't say who did. chorister puts the configurations back: ",
		kinds: []string{"MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"},
	}
	schemaRules = ruleGroup{
		condition: conditionSchemas, fact: "schemas=", events: "Schemas",
		good:  "The kinds of chorister are those that this version ships",
		bad:   "Every object of these kinds may say something now that nobody wrote, or lack what somebody wrote. chorister puts them right: ",
		kinds: []string{"CustomResourceDefinition"},
	}
)

var ruleGroups = []*ruleGroup{&policyRules, &webhookRules, &schemaRules, &ownRights, &webhookService}

// rulesSeen is what this process saw of the rules of a group.
type rulesSeen struct {
	right time.Time // when they were last as on record
	wrong time.Time // when it first noticed that they aren't, zero if they are
}

// ruleRecord is what status.audited says about a rule.
type ruleRecord struct {
	uid, version, trusts string
	generation           int64
	at                   string
}

func (r ruleRecord) fact(name string) string {
	return ruleFact + strings.Join([]string{name, r.uid, strconv.FormatInt(r.generation, 10), r.version, r.trusts, r.at}, " ")
}

func readRuleFact(fact string) (name string, r ruleRecord, ok bool) {
	fields := strings.Fields(strings.TrimPrefix(fact, ruleFact))
	if !strings.HasPrefix(fact, ruleFact) || len(fields) != 7 {
		return "", r, false
	}
	generation, err := strconv.ParseInt(fields[3], 10, 64)
	return fields[0] + " " + fields[1], ruleRecord{uid: fields[2], generation: generation, version: fields[4], trusts: fields[5], at: fields[6]}, err == nil
}

// checkRules says in the status whether the rules are there, and puts on record when they
// weren't. Events are saved for the next deliverAudit. settling tells that it has to look
// again soon.
//
// WebhookGuard puts the webhooks back, SchemaGuard the kinds, and PolicyGuard the policies that
// were changed. A policy or a binding that is gone stays away: an administrator may have taken
// it away on purpose, see "Break-glass" in SECURITY_COMPLIANCE.md.
func (r *ChoClusterReconciler) checkRules(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) (settling bool, err error) {
	var woken time.Time
	if at := r.woken.Swap(0); at != 0 {
		woken = time.Unix(0, at)
	}
	policies, err := admission.Objects(Namespace())
	if err != nil {
		return false, err
	}
	if settling, err = r.checkRuleGroup(ctx, cluster, &policyRules, policies, "", woken); err != nil {
		return false, err
	}
	if r.Schemas != nil {
		schemas, err := admission.Schemas()
		if err != nil {
			return false, err
		}
		more, err := r.checkRuleGroup(ctx, cluster, &schemaRules, schemas, "", woken)
		if err != nil {
			return false, err
		}
		settling = settling || more
	}
	if r.Webhooks == nil && !r.WebhooksOff {
		return settling, nil
	}
	webhooks, err := admission.Webhooks(Namespace())
	if err != nil {
		return false, err
	}
	trusts := ""
	if r.Webhooks != nil {
		// What it can't read it can't compare: the certificate then counts as another one.
		if trusts, err = r.Webhooks.trusted(ctx); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to read the certificate of the webhooks")
			trusts = "unknown"
		}
	}
	more, err := r.checkRuleGroup(ctx, cluster, &webhookRules, webhooks, trusts, woken)
	return settling || more, err
}

func (r *ChoClusterReconciler) checkRuleGroup(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, group *ruleGroup, shipped []*unstructured.Unstructured, trusts string, woken time.Time) (settling bool, err error) {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	rules, err := admission.Look(ctx, reader, shipped)
	before := cluster.Status.DeepCopy()
	save := func() error {
		if equality.Semantic.DeepEqual(before.Conditions, cluster.Status.Conditions) {
			return nil
		}
		return r.Status().Update(ctx, cluster)
	}
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to read the admission rules", "condition", group.condition)
		setCondition(&cluster.Status.Conditions, metav1.Condition{Type: group.condition, Status: metav1.ConditionUnknown, Reason: "NotChecked",
			Message: "The rules of the API server could not be read: " + stableText(err)})
		return false, save()
	}

	known := map[string]ruleRecord{}
	var facts, recorded []string // recorded are the problems on record, facts are those that aren't about this group
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		problem, isProblem := strings.CutPrefix(fact, group.fact)
		name, record, isRule := readRuleFact(fact)
		kind, _, _ := strings.Cut(name, " ")
		switch {
		case isProblem:
			recorded = append(recorded, problem)
		case isRule && slices.Contains(group.kinds, kind):
			known[name] = record
		default:
			facts = append(facts, fact)
		}
	}

	changes := r.changesOf(group)
	found := compareRules(rules, known, recorded, trusts, changes)
	if group == &webhookRules && r.WebhooksOff {
		found.problems = append(found.problems, "this controller runs with ENABLE_WEBHOOKS=false and doesn't answer")
	}
	slices.Sort(found.problems) // as they are on record
	condition := metav1.Condition{Type: group.condition, Status: metav1.ConditionTrue, Reason: "Installed", Message: group.good}
	if len(found.problems) > 0 {
		condition.Status, condition.Reason = metav1.ConditionFalse, "Missing"
		condition.Message = group.bad + joinMessages(found.problems)
	}

	key := cluster.Name + "/" + group.condition
	seen := r.seen[key]
	if r.seen == nil {
		r.seen = map[string]rulesSeen{}
	}
	now := time.Now()
	news := len(found.gaps) > 0 || !slices.Equal(recorded, found.problems)
	if !news {
		r.seen[key] = rulesSeen{right: now}
	} else {
		if seen.wrong.IsZero() {
			seen.wrong = now
			if !woken.IsZero() && woken.After(seen.right) {
				seen.wrong = woken
			}
		}
		r.seen[key] = seen
		// While an update runs there is an old controller, which saw the rules right, and a
		// new one, which finds those of the old one. Any other has nothing to wait for.
		if found.mayBeUpdate && len(recorded) == 0 && (!seen.right.IsZero() || found.otherVersion) && r.settling(ctx, reader, now.Sub(seen.wrong)) {
			if len(found.problems) == 0 {
				condition.Status, condition.Reason = metav1.ConditionUnknown, "Changed"
				condition.Message = "All rules are there now. chorister waits a moment to see whether a new version of itself changed them: " + joinMessages(found.gaps)
			}
			setCondition(&cluster.Status.Conditions, condition)
			return true, save()
		}
	}
	setCondition(&cluster.Status.Conditions, condition)

	facts = append(facts, found.facts...)
	for _, problem := range found.problems {
		facts = append(facts, group.fact+problem)
	}
	slices.Sort(facts) // or the two groups would take turns to put theirs last, for ever
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = facts
	events := calm(cluster, &next.Repeated, func(e audit.Event) audit.Event { return e }, ruleEvents(cluster, group, &found, recorded, seen, changes))
	if len(events) == 0 && equality.Semantic.DeepEqual(&next, cluster.Status.Audited) {
		return false, save()
	}
	if err := saveChange(ctx, r.Client, cluster, next, events...); err != nil {
		return false, err
	}
	r.seen[key] = rulesSeen{right: now}
	return false, nil
}

// changesOf returns what the guard of these rules put right, or nil if there is none.
func (r *ChoClusterReconciler) changesOf(group *ruleGroup) *changesSeen {
	switch {
	case group == &webhookRules && r.Webhooks != nil:
		return &r.Webhooks.changes
	case group == &schemaRules && r.Schemas != nil:
		return &r.Schemas.changes
	case group == &policyRules && r.Policies != nil:
		return &r.Policies.changes
	}
	return nil
}

// settling tells whether to wait a little before a changed rule counts as a gap.
func (r *ChoClusterReconciler) settling(ctx context.Context, reader client.Reader, since time.Duration) bool {
	if since < settlingTime {
		return true
	}
	if since > settlingTime+rolloutTime {
		return false
	}
	deployment := &appsv1.Deployment{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: Namespace(), Name: "chorister-controller-manager"}, deployment); err != nil {
		return false
	}
	return deployment.Status.ObservedGeneration < deployment.Generation || deployment.Status.UpdatedReplicas < deployment.Status.Replicas
}

// rulesFound is what differs between the rules in the cluster and those on record.
type rulesFound struct {
	facts    []string
	problems []string
	// gaps are rules that are right now and weren't for a while.
	gaps []string
	// first are the rules that are right if chorister has none on record yet. That is so for
	// a new record, and for one from its first moment that somebody put back.
	first []string
	// updated are the rules that came with another version of chorister.
	updated []string
	// until is when the last gap ended, as far as the objects and the guard say so. noEnd says that they don't for all of them.
	until time.Time
	noEnd bool
	// mayBeUpdate says that all of it can come from a new version of chorister that this
	// controller doesn't know. An update deletes nothing.
	mayBeUpdate bool
	// otherVersion says that another version of chorister made the record.
	otherVersion bool
}

// compareRules compares the rules with what is on record about them. trusts are the
// certificates that the API server should accept from the webhooks, and changes is what a guard put right.
func compareRules(rules []admission.Rule, known map[string]ruleRecord, recorded []string, trusts string, changes *changesSeen) rulesFound {
	found := rulesFound{mayBeUpdate: true}
	// Such as that this controller didn't answer the webhooks. No object says when that ended.
	found.noEnd = slices.ContainsFunc(recorded, func(problem string) bool {
		return !slices.ContainsFunc(rules, func(rule admission.Rule) bool { return strings.HasPrefix(problem, rule.Name+" ") })
	})
	now := time.Now().UTC().Format(time.RFC3339)
	for _, rule := range rules {
		kind, _, _ := strings.Cut(rule.Name, " ")
		wasWrong := slices.ContainsFunc(recorded, func(problem string) bool { return strings.HasPrefix(problem, rule.Name+" ") })
		if rule.Object == nil {
			found.problems = append(found.problems, rule.Problem)
			if !wasWrong {
				found.mayBeUpdate = false
			}
			continue // The next one is another object, so there is nothing to remember.
		}
		have := ruleRecord{uid: string(rule.Object.GetUID()), generation: rule.Object.GetGeneration(), version: rule.Version, trusts: "-", at: now}
		if slices.Contains(webhookRules.kinds, kind) {
			sum := sha256.Sum256([]byte(admission.Trusts(rule.Object)))
			have.trusts = hex.EncodeToString(sum[:4])
			if rule.Problem == "" && trusts != "" && admission.Trusts(rule.Object) != trusts {
				rule.Problem = rule.Name + " trusts another certificate than that of chorister"
			}
		}
		was, isKnown := known[rule.Name]
		found.otherVersion = found.otherVersion || isKnown && was.version != have.version
		steps := have.generation - was.generation
		if isKnown && was.trusts != have.trusts && rule.Problem == "" {
			steps-- // chorister renewed its certificate
		}
		switch {
		case rule.Problem != "":
			found.problems = append(found.problems, rule.Problem)
		case wasWrong:
			found.ended(&rule, was, changes)
		case !isKnown && len(known) == 0:
			found.first = append(found.first, rule.Name)
		case !isKnown:
			found.updated = append(found.updated, rule.Name+" (new)")
		case was.uid != have.uid:
			found.mayBeUpdate = false
			found.gaps = append(found.gaps, rule.Name+" was deleted and made again")
			found.ended(&rule, was, changes)
		case was.version != have.version:
			found.updated = append(found.updated, fmt.Sprintf("%s (%s)", rule.Name, times(have.generation-was.generation)))
		case steps != 0:
			found.gaps = append(found.gaps, fmt.Sprintf("%s was changed %s, and is as it should be again", rule.Name, times(steps)))
			found.ended(&rule, was, changes)
		}
		if isKnown {
			have.at = was.at
			if was != have {
				have.at = now
			}
		}
		found.facts = append(found.facts, have.fact(rule.Name))
	}
	return found
}

// ended notes when a rule became right, which was on record as was. That is when it was made or written last. Kubernetes notes no
// time for whoever only takes something out, such as a condition that somebody had added, and then the last one is from before the
// gap. The guard knows when it did that itself, and otherwise nobody knows.
func (f *rulesFound) ended(rule *admission.Rule, was ruleRecord, changes *changesSeen) {
	at := rule.Object.GetCreationTimestamp().Time
	for _, later := range []time.Time{ptr.Deref(lastWrite(rule.Object).Time, metav1.Time{}).Time, changes.fixedAt(rule.Name)} {
		if later.After(at) {
			at = later
		}
	}
	if before, err := time.Parse(time.RFC3339, was.at); was.uid == string(rule.Object.GetUID()) && err == nil && at.Before(before) {
		f.noEnd = true
	} else if at.After(f.until) {
		f.until = at
	}
}

func times(n int64) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

// ruleEvents returns what the audit log should say. A gap that is over gets two events, as
// if chorister had seen both ends, with the times as far as anybody knows them.
func ruleEvents(cluster *choristerv1alpha1.ChoCluster, group *ruleGroup, found *rulesFound, recorded []string, seen rulesSeen, changes *changesSeen) []audit.Event {
	var events []audit.Event
	if len(found.first) > 0 {
		first := map[string]string{
			"rules":  redact.Join(found.first, "; "),
			"reason": "chorister had none of them on record before",
		}
		if !seen.right.IsZero() {
			first["notBefore"] = seen.right.UTC().Format(time.RFC3339)
		}
		events = append(events, newAuditEvent(cluster, group.events+"Recorded", auditActorController, auditResultSuccess, first))
	}
	if len(found.updated) > 0 {
		changes.take() // The guard put them right for the update, so they are no part of a later gap.
		events = append(events, newAuditEvent(cluster, group.events+"Updated", auditActorUnknown, auditResultSuccess, map[string]string{
			"rules":            redact.Join(found.updated, "; "),
			"reason":           "this is another version of chorister, with other rules. If somebody changed a rule by hand before that, it isn't told apart from the update",
			actorUnknownDetail: actorNotSeenReason,
		}))
	}
	if len(found.gaps) == 0 && slices.Equal(recorded, found.problems) {
		return events
	}
	details := map[string]string{actorUnknownDetail: actorNotSeenReason}
	if len(recorded) > 0 {
		details["previous.problems"] = redact.Join(recorded, "; ")
	}
	if problems := append(slices.Clone(found.gaps), found.problems...); len(problems) > 0 {
		missing := map[string]string{"problems": redact.Join(problems, "; ")}
		maps.Copy(missing, details)
		if len(recorded) == 0 {
			if seen.right.IsZero() {
				missing["notBefore"] = found.lastRight(cluster)
			} else {
				missing["from"] = seen.wrong.UTC().Format(time.RFC3339)
			}
		}
		if clients := changes.take(); clients != "" {
			missing["client"] = clients
		}
		events = append(events, newAuditEvent(cluster, group.events+"Missing", auditActorUnknown, auditResultSuccess, missing))
	}
	if len(found.problems) == 0 {
		if !found.noEnd && !found.until.IsZero() {
			details["until"] = found.until.UTC().Format(time.RFC3339)
		} else if seen.right.IsZero() || time.Since(seen.wrong) > 5*time.Second { // Otherwise that woke it, and the event has the time.
			details[endUnknownDetail] = "chorister found it right when it looked, and nothing in the cluster says since when"
		}
		events = append(events, newAuditEvent(cluster, group.events+"Restored", auditActorUnknown, auditResultSuccess, details))
	}
	return events
}

// lastRight is when chorister last put on record that the rules that differ were right.
func (f *rulesFound) lastRight(cluster *choristerv1alpha1.ChoCluster) string {
	last := ""
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		name, record, ok := readRuleFact(fact)
		if ok && record.at > last && slices.ContainsFunc(append(slices.Clone(f.gaps), f.problems...), func(text string) bool { return strings.HasPrefix(text, name+" ") }) {
			last = record.at
		}
	}
	return last
}

// webhooksRightSince returns when chorister last put on record that the configurations of
// the webhooks changed or were made, or zero if it never did. What people did before that
// may have gone past the webhooks.
func webhooksRightSince(cluster *choristerv1alpha1.ChoCluster) time.Time {
	var since time.Time
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		name, record, ok := readRuleFact(fact)
		kind, _, _ := strings.Cut(name, " ")
		if !ok || !slices.Contains(webhookRules.kinds, kind) {
			continue
		}
		if at, err := time.Parse(time.RFC3339, record.at); err == nil && at.After(since) {
			since = at
		}
	}
	return since
}

// rulesUnknown tells whether it is worth to look at the rules again soon.
func rulesUnknown(cluster *choristerv1alpha1.ChoCluster) bool {
	return slices.ContainsFunc([]string{conditionAdmissionRules, conditionWebhooks, conditionSchemas}, func(kind string) bool {
		return meta.IsStatusConditionPresentAndEqual(cluster.Status.Conditions, kind, metav1.ConditionUnknown)
	})
}
