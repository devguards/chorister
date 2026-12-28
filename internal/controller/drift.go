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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	goerrors "errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/source"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/report"
)

// How chorister notices what others do to its network rules:
//   - status.rules.written says for each rule what was declared when chorister wrote it,
//     and which state the API server gave it (UID and generation). A state that differs
//     is a change by somebody else, also after a restart. Comparing the content instead
//     would mistake defaults that the server fills in for changes.
//   - Before chorister changes a rule itself it empties the entry, and saves that. So a
//     crash in between, or a status that couldn't be saved, never becomes an event that
//     blames somebody.
//   - A rule that was declared and on record when it was written is put back at once.
//     The event is saved with the object and follows when the log takes it. See
//     unsaved.go for when it can't be saved.

const (
	conditionNetworkIsolated = "NetworkIsolated"
	conditionAsPromoted      = "AsPromoted"
	reasonNotChecked         = "NotChecked"

	actionRulesChanged = "NetworkRulesChanged"
	actionForeignFound = "ForeignNetworkPolicyFound"
	actionForeignGone  = "ForeignNetworkPolicyGone"

	actorNotSeenReason = "chorister sees the change but not who made it. The audit log of the Kubernetes API server says that, if it is turned on"
)

var (
	clusterPolicyKind = schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumClusterwideNetworkPolicy"}
	httpRouteKind     = schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "HTTPRoute"}
)

// ruleKeeper looks after the network rules that chorister writes for one object.
type ruleKeeper struct {
	home   client.Client // the cluster of the object
	target client.Client // the cluster of its rules
	obj    client.Object
	// managedBy is the label on rules of this kind of object, if they have one.
	managedBy string
	// domainOf tells for which domain a namespace is.
	domainOf func(namespace string) string
	// checks look for other things in the namespaces that chorister didn't make.
	checks []foreignCheck
	// complete looks for what isn't there any more, nil if nothing has to be.
	complete func(ctx context.Context) (events []audit.Event, missing, elsewhere []string, err error)
	// left are namespaces in which nothing is wanted any more. Only what is on record already counts there, until it is gone.
	left []string
	// unseen are namespaces into which chorister doesn't look, because they don't say any more whose they are. See taken_off.go.
	unseen []string
	// forgotten are namespaces in which only the checks of policies and rights look, see forgottenOf.
	forgotten []string
	// goes tells whether a namespace is being deleted, or is gone. nil if that makes no difference.
	goes func(ctx context.Context, namespace string) (bool, error)
	// unclear are the pods on record that can be among those that are left, see onRecord.
	unclear map[string]bool

	// saved is what status.rules.written says in the cluster, and base is for the IDs of
	// incidents. See unsaved.go.
	saved map[string]string
	base  string

	// altered are the rules that chorister wrote as declared and that say something else, with
	// the fields. unread says that some of the rules couldn't be read.
	altered map[string]alteredRule
	unread  bool

	// held are the rules of chorister that it deleted and that are still there, see held.go.
	held map[string]bool
}

type alteredRule struct {
	found   *unstructured.Unstructured
	changed []changedField
}

// fields is for a condition, see shorten.
func (r alteredRule) fields() string {
	return redact.Join(shorten(namesOf(r.changed), "in the audit log"), ", ")
}

// checkAltered compares a rule in the cluster with what it should say, if chorister wrote it
// for the present declaration: then something changed it on its way in. The entry of an altered
// one is empty from then on, and it is on record as foreign. So write tries again, at most once
// a minute, and that is never taken for a change by somebody.
func (k *ruleKeeper) checkAltered(want, found *unstructured.Unstructured) error {
	if want == nil || found == nil {
		return nil
	}
	key, written := ruleKey(want), k.rules().Written
	if written[key] != declaredHash(want)+"/"+ruleState(found) && (written[key] != "" || k.rules().Foreign[key] == "") {
		return nil
	}
	fields, err := alteredValues(want, found)
	if err != nil || len(fields) == 0 {
		return err
	}
	k.altered[key], written[key] = alteredRule{found, fields}, ""
	if declared, _, _ := strings.Cut(k.rules().Tried[key], "/"); declared != declaredHash(want) {
		k.tried(want)
	}
	return nil
}

// tried notes that chorister wrote a rule just now and that it says something else.
func (k *ruleKeeper) tried(want *unstructured.Unstructured) {
	rules := k.rules()
	if rules.Tried == nil {
		rules.Tried = map[string]string{}
	}
	rules.Tried[ruleKey(want)] = declaredHash(want) + "/" + time.Now().UTC().Format(time.RFC3339)
}

// triedAt returns when chorister wrote exactly this rule and something changed it on its way in,
// or nil. Whoever deletes such a rule goes round in circles with whatever changes it.
func triedAt(rules *choristerv1alpha1.NetworkRules, want *unstructured.Unstructured) *time.Time {
	declared, at, _ := strings.Cut(rules.Tried[ruleKey(want)], "/")
	last, err := time.Parse(time.RFC3339, at)
	if err != nil || declared != declaredHash(want) {
		return nil
	}
	return &last
}

// isRecent tells whether at is less than the interval ago. A time to come is none of chorister.
func isRecent(at time.Time, interval time.Duration) bool {
	age := time.Since(at)
	return age >= 0 && age < interval
}

// lookAgain returns res, or an earlier look if a rule has to be written again or an event
// waits: nothing wakes chorister then.
func lookAgain(obj client.Object, res ctrl.Result) ctrl.Result {
	rules := networkRulesOf(obj)
	next := nextRelease(rules.Repeated)
	_, going := goingRules.Load(obj.GetUID())
	if left, _ := emptiedEvents(obj); (going || len(left) > 0 || len(rules.Tried) > 0) && (next == 0 || next > uneditedInterval) {
		next = uneditedInterval
	}
	if next > 0 && (res.RequeueAfter == 0 || res.RequeueAfter > next) {
		res.RequeueAfter = next
	}
	return res
}

// ruleChange is what somebody else did to one rule.
type ruleChange struct {
	key        string
	What, Then string
	// State and Spec are of the rule as it was found, empty if it wasn't there.
	State, Spec string `json:",omitempty"`
	// Fields names what differed from what chorister declares, and Values is what that said and says, if
	// chorister put the rule back.
	Fields, Values string `json:",omitempty"`
	// From is when somebody wrote it so, and Client with what. They are empty if the rule doesn't say.
	From, Client string `json:",omitempty"`
	// Look is the same for all rules that one look put back. They share an event.
	Look string `json:",omitempty"`

	perhapsOurs bool         // See clientsOf.
	since       *metav1.Time // When chorister wrote the rule, if that says something. See doubtful.
}

func newRuleChange(key, what, then string, found *unstructured.Unstructured) ruleChange {
	change := ruleChange{key: key, What: what, Then: then}
	if found != nil {
		change.State, change.Spec = ruleState(found), cutTo(foundSpec(found), maxFound)
		change.wroteBy(found, nil)
	}
	return change
}

// wroteBy says who wrote these fields of the rule, or if none is known, what is in it.
func (c *ruleChange) wroteBy(found *unstructured.Unstructured, changed []changedField) {
	c.From, c.Client = "", ""
	last := lastWriteOf(found, noteOfFields.hasState)
	if last.Manager == ourName() && !c.perhapsOurs { // The rule isn't as chorister wrote it, so whoever wrote in the same second did that later.
		other := lastWriteOf(found, func(n noteOfFields) bool { return n.entry.Manager != ourName() && n.hasState() })
		if other.Time != nil && !other.Time.Before(last.Time) {
			last = other
		}
	}
	if by, from := clientsOf(found, changed, last, c.perhapsOurs, c.since); by != "" {
		if c.Client = by; from != nil {
			c.From = from.UTC().Format(time.RFC3339)
		}
	}
}

func (k *ruleKeeper) rules() *choristerv1alpha1.NetworkRules { return networkRulesOf(k.obj) }

func networkRulesOf(obj client.Object) *choristerv1alpha1.NetworkRules {
	var field **choristerv1alpha1.NetworkRules
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoApplication:
		field = &o.Status.Rules
	case *choristerv1alpha1.ChoSandbox:
		field = &o.Status.Rules
	case *choristerv1alpha1.ChoNetwork:
		field = &o.Status.Rules
	case *choristerv1alpha1.ChoCluster:
		field = &o.Status.Rules
	default:
		panic(fmt.Sprintf("no network rules for %T", o))
	}
	if *field == nil {
		*field = &choristerv1alpha1.NetworkRules{}
	}
	if (*field).Written == nil {
		(*field).Written = map[string]string{}
	}
	return *field
}

func ruleKey(o *unstructured.Unstructured) string {
	return o.GetKind() + "/" + o.GetNamespace() + "/" + o.GetName()
}

func shortHash(parts ...any) string {
	data, err := json.Marshal(parts)
	if err != nil {
		panic(err) // Only for a Go type that can't be written as JSON.
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// declaredHash tells one declaration of a rule from another.
func declaredHash(o *unstructured.Unstructured) string {
	return shortHash(o.GetLabels(), o.GetOwnerReferences(), o.Object["spec"])
}

// stateFormat has to go up when ruleState looks at other fields than before.
const stateFormat = "5"

// doubtDetail is what an event about something that others made says instead of what changed, if nobody can tell whether anything did.
const doubtDetail = "doubt"

// ruleState changes when anybody changes the rule, or deletes and creates it again. A
// RoleBinding has no generation, but nothing except its subjects can change, and what its Role allows. Pods without a
// component are here only with what they run and may do.
func ruleState(o *unstructured.Unstructured) string {
	parts, content := []any{o.GetLabels(), o.GetOwnerReferences(), o.Object["subjects"]}, any(editGeneration(o)) // A deletion takes nothing away yet.
	if programs := o.Object[programsField]; programs != nil {
		parts = append(parts, programs)
	}
	limits, ofStackGres := isLimit(o.GetKind()), o.GroupVersionKind().Group == sgClusterGVK.Group
	if limits { // Most of them have no generation.
		parts = append(parts, o.Object["spec"])
	}
	if ofStackGres { // Here a new status is a new generation too.
		content = o.Object["spec"]
	}
	if note := o.GetAnnotations()[putBackAnnotation]; note != "" {
		parts = append(parts, note) // Or a rule whose labels were put back would be as before.
	}
	format := stateFormat
	if ofPrograms, _ := o.Object[programsFormat].(string); ofPrograms != "" {
		format += "-" + ofPrograms
	}
	is, rest := shortHash(o.GetUID(), content), shortHash(parts...)
	if ofStackGres {
		is = stateHash(o, o.GetUID(), content)
	} else if limits {
		rest = stateHash(o, parts...)
	}
	return strings.Join([]string{format, is, rest}, ".")
}

// sameState compares a state on record with the one now. Another version of chorister may
// have looked at other fields, and that is no change by anybody. The UID and the
// generation (the spec for StackGres) mean the same to every version, and one of them changes with every spec. What can be a secret has a hash that takes
// chorister's key, and an earlier version made it without.
func sameState(recorded, now string) bool {
	then, is := strings.Split(recorded, "."), strings.Split(now, ".")
	return recorded == now || len(then) == 3 && len(is) == 3 && isSameHash(then[1], is[1]) && (then[0] != is[0] || isSameHash(then[2], is[2]))
}

// isLostState says whether a state on record has a hash that takes a key which chorister doesn't have any more.
func isLostState(recorded string) bool {
	parts := strings.Split(recorded, ".")
	return len(parts) == 3 && slices.ContainsFunc(parts[1:], hasOtherKey)
}

// readRule reads a rule from the API server, not from a cache: a reader of unstructured
// objects does that. It returns nil if there is none.
func (k *ruleKeeper) readRule(ctx context.Context, key string) (*unstructured.Unstructured, error) {
	kind, name, _ := strings.Cut(key, "/")
	namespace, name, _ := strings.Cut(name, "/")
	o := &unstructured.Unstructured{}
	for _, gvk := range append([]schema.GroupVersionKind{httpRouteKind}, pathKinds...) {
		if gvk.Kind == kind {
			o.SetGroupVersionKind(gvk)
		}
	}
	err := k.target.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, o)
	if errors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return nil, nil
	}
	return o, err
}

// upToDate returns a conflict if the status of obj isn't the latest one. What is on record in
// an old one says nothing about who wrote a rule since.
func (k *ruleKeeper) upToDate(ctx context.Context) error {
	gvk, err := apiutil.GVKForObject(k.obj, k.home.Scheme())
	if err != nil {
		return err
	}
	latest := &unstructured.Unstructured{}
	latest.SetGroupVersionKind(gvk)
	if err := k.home.Get(ctx, client.ObjectKeyFromObject(k.obj), latest); err != nil {
		return err
	}
	if !sameStatusAs(ctx, k.home, k.obj.GetResourceVersion(), latest) {
		return errors.NewConflict(schema.GroupResource{Group: gvk.Group, Resource: gvk.Kind}, k.obj.GetName(), goerrors.New("the cache has an older version"))
	}
	return nil
}

// inspect compares the rules in the cluster with what chorister wrote, and puts back what
// others changed if it is still declared. For namespaces it also looks for policies that
// others made. What it finds is saved in the status before it returns, as events to
// deliver, along with the changes the caller found. Afterwards the rules may be changed
// to the wanted ones.
func (k *ruleKeeper) inspect(ctx context.Context, wanted []*unstructured.Unstructured, namespaces []string, changes ...ruleChange) error {
	before := k.obj.DeepCopyObject()
	k.recall()
	deletedErr := k.forgetDeleted(ctx)
	rules := k.rules()
	for key, entry := range rules.Written {
		rules.Written[key] = strings.TrimSuffix(entryNow(k.obj.GetUID(), key, entry), ownEntry)
	}
	forgetErr := k.forget(ctx, wanted)
	k.altered, k.unread = map[string]alteredRule{}, false
	repaired, err := k.repair(ctx, wanted)
	if errors.IsConflict(err) {
		return err
	}
	err = goerrors.Join(deletedErr, forgetErr, err)
	changes = append(changes, repaired...)
	var gone []audit.Event
	var missing, elsewhere []string
	var completeErr error
	if k.complete != nil {
		gone, missing, elsewhere, completeErr = k.complete(ctx)
		err = goerrors.Join(err, completeErr)
	}
	var found map[string]*unstructured.Unstructured
	var where map[string][]string
	if len(namespaces)+len(k.left)+len(k.unseen) > 0 {
		var posing []ruleChange
		var foreignErr error
		found, where, posing, foreignErr = k.foreign(ctx, wanted, namespaces)
		if foreignErr == nil {
			k.addAltered(found, where)
		}
		k.setIsolatedCondition(found, foreignErr)
		var altered []*unstructured.Unstructured
		var alteredErr error
		for _, check := range k.checks {
			objects, checkErr := check.find(ctx)
			if checkErr == nil {
				objects, checkErr = k.onRecord(ctx, check.what, objects)
			}
			switch check.what {
			case onlyWritten: // before onlyPromoted
				altered, alteredErr = objects, checkErr
			case onlyCompared: // AsWritten of the component says it.
			case onlyPromoted:
				k.setForeignCondition(check.what, objects, altered, missing, elsewhere, goerrors.Join(checkErr, completeErr, alteredErr))
			case onlyComponents, onlyLimits, onlyOurDatabases:
				k.setForeignCondition(check.what, objects, nil, nil, elsewhere, checkErr)
			default:
				k.setForeignCondition(check.what, objects, nil, nil, nil, checkErr)
			}
			for _, o := range objects {
				if found != nil {
					found[ruleKey(o)], where[ruleKey(o)] = o, []string{o.GetNamespace()}
				}
			}
			foreignErr = goerrors.Join(foreignErr, checkErr)
		}
		if foreignErr != nil {
			err, found = goerrors.Join(err, foreignErr), nil
		}
		changes = append(changes, posing...)
	} else {
		found, where = map[string]*unstructured.Unstructured{}, map[string][]string{}
		k.addAltered(found, where)
		if len(found) > 0 {
			k.setIsolatedCondition(found, nil)
		} else {
			meta.RemoveStatusCondition(auditSubjectOf(k.obj).conditions, conditionNetworkIsolated)
		}
	}
	if k.unread {
		found = nil // An altered one may be among them.
	}

	specs := make([]*string, len(changes))
	for i := range changes {
		specs[i] = &changes[i].Spec
	}
	limitTexts(specs, roomForFound(k.obj))
	events := k.changeEvents(changes)
	if found != nil {
		events = append(events, k.foreignEvents(rules, found, where)...)
	}
	left, saidLeft := emptiedEvents(k.obj)
	for i := range left {
		if namespace := left[i].Details[namespaceDetail]; k.domainOf != nil && namespace != "" {
			left[i].Domain = k.domainOf(namespace)
		}
	}
	events = append(append(gone, left...), k.calm(events)...)
	if len(events) > 0 {
		if err := k.upToDate(ctx); err != nil {
			return err
		}
	}
	settled := k.settledEntries()
	k.mark(wanted)
	if len(events) == 0 {
		if !equality.Semantic.DeepEqual(before, k.obj) {
			saveErr := k.home.Status().Update(ctx, k.obj)
			err = goerrors.Join(err, k.remember(saveErr))
			if errors.IsConflict(saveErr) {
				return err
			}
		}
		settled()
		return err
	}
	for i := range events {
		events[i] = k.asIncident(events[i])
	}
	var next choristerv1alpha1.AuditedState
	if audited := *auditSubjectOf(k.obj).audited; audited != nil {
		next = *audited.DeepCopy()
	}
	saveErr := saveChange(ctx, k.home, k.obj, next, events...)
	if !errors.IsConflict(saveErr) { // remember keeps them otherwise.
		saidLeft()
		settled()
	}
	return goerrors.Join(err, k.remember(saveErr))
}

// onRecord leaves out what isn't on record yet in a namespace that is being deleted: the components go first, and what was theirs
// would look like somebody else's. What is on record stays there until it is gone, because until then it runs, limits or gives rights.
func (k *ruleKeeper) onRecord(ctx context.Context, what foreignKind, objects []*unstructured.Unstructured) ([]*unstructured.Unstructured, error) {
	known, going, others := k.rules().Foreign, map[string]bool{}, map[string]bool{}
	there := map[string]bool{}
	for _, namespace := range k.left {
		going[namespace] = true
	}
	var counts []*unstructured.Unstructured
	for _, o := range objects {
		namespace := o.GetNamespace()
		goes, asked := going[namespace]
		if known[ruleKey(o)] == "" && !asked && k.goes != nil && what != onlyMemberships { // A new RoleBinding is somebody else's there, too.
			var err error
			if goes, err = k.goes(ctx, namespace); err != nil {
				return nil, err
			}
			going[namespace] = goes
		}
		if known[ruleKey(o)] == "" && goes {
			others[namespace] = true
			continue
		}
		there[ruleKey(o)] = true
		counts = append(counts, o)
	}
	if what != onlyComponents {
		return counts, nil
	}
	k.unclear = map[string]bool{}
	// Pods are on record under the topmost thing that they come from. That can go before them, and after a new start nobody knows
	// it any more. So as long as such pods are left, those on record can be among them.
	for _, key := range slices.Sorted(maps.Keys(known)) {
		kind, name, _ := strings.Cut(key, "/")
		if namespace, name, _ := strings.Cut(name, "/"); foreignOf(key) == what && !there[key] && others[namespace] {
			o := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"why": "chorister can't tell any more which of the pods that are left are from there"}}}
			o.SetKind(kind)
			o.SetNamespace(namespace)
			o.SetName(name)
			k.unclear[key] = true
			counts = append(counts, o)
		}
	}
	return counts, nil
}

// addAltered counts the altered rules among those that chorister didn't write.
func (k *ruleKeeper) addAltered(found map[string]*unstructured.Unstructured, where map[string][]string) {
	for key, rule := range k.altered {
		found[key], where[key] = rule.found, []string{rule.found.GetNamespace()}
	}
}

func (k *ruleKeeper) isUnseen(key string) bool {
	return slices.Contains(k.unseen, strings.Split(key, "/")[1])
}

func (k *ruleKeeper) notSeen() string {
	return "chorister doesn't look into these namespaces, as Ready says: " + redact.Join(k.unseen, ", ")
}

// forgetDeleted empties the entries of the rules in each namespace that chorister deleted, once it is gone. They went with it, and nobody
// deleted them, also if there is another namespace with its name by now.
func (k *ruleKeeper) forgetDeleted(ctx context.Context) error {
	app, ok := k.obj.(*choristerv1alpha1.ChoApplication)
	if !ok {
		return nil
	}
	var errs []error
	written := k.rules().Written
	for _, domain := range slices.Sorted(maps.Keys(app.Status.DeletedNamespaces)) {
		uid := app.Status.DeletedNamespaces[domain]
		namespace := app.Name + "-" + domain
		ns, err := liveNamespace(ctx, k.target, namespace)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if string(ns.UID) == uid {
			continue
		}
		for key := range written {
			if strings.Split(key, "/")[1] == namespace {
				written[key] = ""
				emptiedEntries.Delete(entryKey{app.UID, key})
			}
		}
		delete(app.Status.DeletedNamespaces, domain)
	}
	return goerrors.Join(errs...)
}

// forget drops the entries of rules that chorister was about to remove and that are gone,
// or that don't carry its label any more: from now on they are somebody else's. inspect
// saves that at once. While the audit log is down nobody else would, and what somebody
// puts there under the same name would be removed without a trace.
func (k *ruleKeeper) forget(ctx context.Context, wanted []*unstructured.Unstructured) error {
	var errs []error
	written := k.rules().Written
	for key, entry := range written {
		if entry != "" || slices.ContainsFunc(wanted, func(o *unstructured.Unstructured) bool { return ruleKey(o) == key }) {
			continue
		}
		found, err := k.readRule(ctx, key)
		if err != nil { // The others go on, so that this one keeps no way open.
			errs = append(errs, err)
			continue
		}
		if found == nil || k.managedBy != "" && found.GetLabels()[labelManagedBy] != k.managedBy {
			delete(written, key)
		}
	}
	return goerrors.Join(errs...)
}

// repair puts back rules that are declared as they were when chorister wrote them.
func (k *ruleKeeper) repair(ctx context.Context, wanted []*unstructured.Unstructured) (changes []ruleChange, err error) {
	want := map[string]*unstructured.Unstructured{}
	for _, o := range wanted {
		want[ruleKey(o)] = o
	}
	var errs []error
	look := rand.Text()
	written := k.rules().Written
	for _, key := range slices.Sorted(maps.Keys(written)) {
		if k.isUnseen(key) {
			continue
		}
		found, err := k.readRule(ctx, key)
		if err != nil {
			errs, k.unread = append(errs, err), true
			continue
		}
		declared, state, known := strings.Cut(written[key], "/")
		if !known {
			errs = append(errs, k.checkAltered(want[key], found))
			continue
		}
		if found != nil && sameState(state, ruleState(found)) {
			if state != ruleState(found) {
				written[key] = "" // Written again, because its labels may not be ours.
			}
			errs = append(errs, k.checkAltered(want[key], found))
			continue
		}
		if err := checkPlace(ctx, k.target, k.obj, strings.Split(key, "/")[1]); isReplacedPlace(err) && want[key] == nil {
			delete(written, key) // It went with the namespace before, and its end is on record.
			continue
		} else if err != nil {
			return nil, err
		}
		if len(changes) == 0 {
			if err := k.upToDate(ctx); err != nil {
				return nil, err
			}
		}
		object := want[key]
		declaredSo := object != nil && declaredHash(object) == declared
		earlier := k.putBackOn(key, found)
		if len(earlier) > 0 && k.saved[key] == written[key] { // chorister died before it could save them.
			changes = append(changes, earlier...)
			if declaredSo && k.isAs(ctx, object, found) {
				written[key] = declared + "/" + ruleState(found)
				continue
			}
			if !declaredSo && declaredHash(found) == declared && isOursLast(found) { // It is as chorister put it back.
				written[key] = ""
				continue
			}
		}
		if found == nil && slices.Contains(k.obj.GetFinalizers(), metav1.FinalizerDeleteDependents) {
			written[key] = "" // Kubernetes deletes what the object owns before the object itself.
			continue
		}
		if found == nil {
			ns, err := liveNamespace(ctx, k.target, strings.Split(key, "/")[1])
			if err != nil {
				errs, k.unread = append(errs, err), true
				continue
			}
			if ns.UID == "" || !ns.DeletionTimestamp.IsZero() {
				written[key] = "" // It went with its namespace, and the end of that is on record.
				continue
			}
		}
		change := newRuleChange(key, "was deleted", "It wasn't declared like this any more", found)
		if found != nil {
			change.What = "was changed"
			if change.perhapsOurs = len(earlier) > 0; change.perhapsOurs {
				change.wroteBy(found, nil)
			}
		}
		written[key] = ""
		if declaredSo {
			change.Then, change.Look = "chorister put it back", look
			if found != nil {
				if changed, err := alteredValues(object, found); err == nil && len(changed) > 0 {
					change.Fields, change.Values = redact.Join(namesOf(changed), ", "), valuesText(changed)
					if len(earlier) == 0 { // chorister writes all of a rule or nothing.
						change.since = oursLast(found).Time
					}
					change.wroteBy(found, changed)
				}
			}
			object = object.DeepCopy()
			k.notePutBack(key, object, append(earlier, change))
			switch err := ensureUnstructured(ctx, k.target, object); {
			case err == nil:
				written[key] = declared + "/" + ruleState(object)
				errs = append(errs, k.checkAltered(want[key], object))
				if _, again := k.altered[key]; again {
					change.Then = "chorister wrote it as declared, but something changed it again on its way into the cluster"
				}
			case namespaceGoes(err):
				continue
			default:
				errs = append(errs, fmt.Errorf("put back %s: %w", key, err))
				change.Then, change.Look = "chorister could not put it back at once: "+err.Error(), ""
			}
		}
		changes = append(changes, change)
	}
	return changes, goerrors.Join(errs...)
}

// inspectLast puts on record what others did since the last look to the rules in namespace, which chorister deletes next. After that nobody could find it
// any more. The log gets that with the next events, if it is down now. It puts nothing back and asks for no other look, because whoever goes on changing them would keep the namespace for good.
func (k *ruleKeeper) inspectLast(ctx context.Context, logger audit.Logger, namespace string) error {
	var changes []ruleChange
	written := k.rules().Written
	for _, key := range slices.Sorted(maps.Keys(written)) {
		if strings.Split(key, "/")[1] != namespace {
			continue
		}
		found, err := k.readRule(ctx, key)
		if err != nil { // The last look said so, too. That is no reason to keep the namespace.
			logf.FromContext(ctx).Error(err, "Could not compare a network policy before the deletion of its namespace", "policy", key)
			continue
		}
		if isAsSeen(k.obj.GetUID(), key, written[key], found) {
			continue
		}
		change := newRuleChange(key, "was changed", "chorister deletes its namespace", found)
		if found == nil {
			change.What = "was deleted"
			if ns, err := liveNamespace(ctx, k.target, namespace); err != nil {
				return err
			} else if ns.UID == "" || !ns.DeletionTimestamp.IsZero() {
				break // This one and the rest go with it. What was changed before that still counts.
			}
		}
		written[key] = ""
		changes = append(changes, change)
	}
	if len(changes) == 0 {
		return nil
	}
	if err := k.upToDate(ctx); err != nil {
		return err
	}
	specs := make([]*string, len(changes))
	for i := range changes {
		specs[i] = &changes[i].Spec
	}
	limitTexts(specs, roomForFound(k.obj))
	var next choristerv1alpha1.AuditedState
	if audited := *auditSubjectOf(k.obj).audited; audited != nil {
		next = *audited.DeepCopy()
	}
	events := k.changeEvents(changes)
	if err := saveChange(ctx, k.home, k.obj, next, events...); leavesNoRoom(k.obj, err) {
		return writeAudit(ctx, k.home, logger, k.obj, events...)
	} else if err != nil {
		return err
	}
	for _, change := range changes {
		emptiedEntries.Delete(entryKey{k.obj.GetUID(), change.key})
	}
	return k.remember(nil)
}

// isOursLast says whether nobody wrote something that counts into a rule after chorister.
func isOursLast(rule *unstructured.Unstructured) bool {
	last := lastWriteOf(rule, noteOfFields.hasState)
	ours := oursLast(rule)
	return ours.Manager == ourName() && !ours.Time.Before(last.Time)
}

// oursLast is what the API server notes of chorister's last write of a rule, without a time if it notes none.
func oursLast(rule *unstructured.Unstructured) metav1.ManagedFieldsEntry {
	return lastWriteOf(rule, func(n noteOfFields) bool { return n.entry.Manager == ourName() && n.hasState() })
}

// namespaceGoes tells that a rule couldn't be written because its whole namespace goes.
func namespaceGoes(err error) bool {
	return errors.HasStatusCause(err, corev1.NamespaceTerminatingCause) || errors.IsNotFound(err)
}

// emptiedEntries has what status.rules.written said of a rule before chorister emptied that entry, by the UID of the object that the rule is for and
// the key of the rule. If somebody else changes the rule before chorister does, the next inspect compares it with that. Once chorister has written or
// deleted it, it is one of its own: ownEntry, or with what it left there if that isn't as declared yet. That counts even if the entry isn't empty.
var emptiedEntries sync.Map

const (
	ownEntry      = "own"
	narrowedEntry = "narrowed/"
)

func isOwnEntry(entry string) bool {
	return entry == ownEntry || strings.HasPrefix(entry, narrowedEntry)
}

// entryNow is what chorister knows of a rule if status.rules.written says entry.
func entryNow(of types.UID, key, entry string) string {
	if known, ok := emptiedEntries.Load(entryKey{of, key}); ok && (entry == "" || isOwnEntry(known.(string))) {
		return known.(string)
	}
	return entry
}

type entryKey struct {
	of  types.UID
	key string
}

// settledEntries returns what forgets the ones of rules that are in another state now, by what this look found, or that are off the record. It has to come before mark, and to be
// called once that is saved, or remembered.
func (k *ruleKeeper) settledEntries() func() {
	settled := map[entryKey]any{}
	emptiedEntries.Range(func(id, before any) bool {
		if id := id.(entryKey); id.of == k.obj.GetUID() && before != k.rules().Written[id.key] {
			settled[id] = before
		}
		return true
	})
	return func() {
		for id, before := range settled {
			emptiedEntries.CompareAndDelete(id, before) // mark can have noted another one.
		}
	}
}

func emptyEntry(obj client.Object, key string) {
	written, id := networkRulesOf(obj).Written, entryKey{obj.GetUID(), key}
	if entry, known := written[key]; !known {
		emptiedEntries.Delete(id) // It is a new one, whatever had its name before.
	} else if entry = entryNow(id.of, key, entry); strings.Contains(entry, "/") {
		emptiedEntries.Store(id, entry)
	}
	written[key] = ""
}

// isAsSeen says whether a rule still is as chorister's last look left it, as far as it knows: entry is what status.rules.written says of it.
func isAsSeen(of types.UID, key, entry string, found *unstructured.Unstructured) bool {
	_, state, known := strings.Cut(entryNow(of, key, entry), "/")
	return !known || found != nil && sameState(state, ruleState(found))
}

// changedJustNow makes the next look come at once. That puts on record who did what, and then chorister does what it was about to do.
func changedJustNow(key string) error {
	_, name, _ := strings.Cut(key, "/")
	return errors.NewConflict(networkingv1.Resource("networkpolicies"), name, goerrors.New("somebody changed it just now"))
}

// writeOwn is for each write of chorister to a rule on record, and each deletion.
func writeOwn(of types.UID, key string, write func() error) error {
	err := write()
	if !isRefused(err) || errors.IsNotFound(err) {
		emptiedEntries.Store(entryKey{of, key}, ownEntry)
	}
	return err
}

// mark empties the entries of the rules that are about to change.
func (k *ruleKeeper) mark(wanted []*unstructured.Unstructured) {
	written := k.rules().Written
	keep := map[string]bool{}
	for _, o := range wanted {
		key := ruleKey(o)
		keep[key] = true
		if declared, _, known := strings.Cut(written[key], "/"); !known || declared != declaredHash(o) {
			emptyEntry(k.obj, key)
		}
	}
	for key := range written {
		if !keep[key] && !k.isUnseen(key) {
			emptyEntry(k.obj, key)
		}
	}
	maps.DeleteFunc(k.rules().Tried, func(key, _ string) bool { return !keep[key] })
}

// prepare is mark and saving it, for rules that weren't known yet at the time of inspect.
func (k *ruleKeeper) prepare(ctx context.Context, wanted []*unstructured.Unstructured) error {
	before := maps.Clone(k.rules().Written)
	k.mark(wanted)
	if maps.Equal(before, k.rules().Written) {
		return nil
	}
	return k.home.Status().Update(ctx, k.obj)
}

// remove deletes the rules that chorister wrote and that aren't wanted any more. inspect has
// emptied their entries. The next forget drops them.
func (k *ruleKeeper) remove(ctx context.Context, wanted []*unstructured.Unstructured) error {
	var errs []error
	for key := range k.rules().Written {
		if slices.ContainsFunc(wanted, func(o *unstructured.Unstructured) bool { return ruleKey(o) == key }) {
			continue
		}
		if found, err := k.readRule(ctx, key); err != nil {
			errs = append(errs, err)
		} else if !isAsSeen(k.obj.GetUID(), key, k.rules().Written[key], found) {
			errs = append(errs, changedJustNow(key))
		} else if found != nil {
			// foreign says if it is still open.
			err := writeOwn(k.obj.GetUID(), key, func() error {
				_, err := takeAway(ctx, k.target, k.obj.GetUID(), found)
				return err
			})
			if isReplacedPlace(err) { // It is somebody else's under the same name.
				delete(k.rules().Written, key)
				continue
			}
			errs = append(errs, err)
		}
	}
	return goerrors.Join(errs...)
}

// write writes the rules that differ from what is in the cluster, which are those with
// an empty entry. The caller saves the status afterwards.
func (k *ruleKeeper) write(ctx context.Context, wanted []*unstructured.Unstructured) error {
	var errs []error
	for _, o := range wanted {
		key, declared := ruleKey(o), declaredHash(o)
		if k.rules().Written[key] != "" {
			continue
		}
		want := o.DeepCopy()
		if last := triedAt(k.rules(), want); last != nil && isRecent(*last, uneditedInterval) {
			if found, err := k.readRule(ctx, key); err != nil || found != nil {
				errs = append(errs, err)
				continue
			}
		}
		if _, emptied := emptiedEntries.Load(entryKey{k.obj.GetUID(), key}); emptied {
			if found, err := k.readRule(ctx, key); err != nil {
				errs = append(errs, err)
				continue
			} else if !isAsSeen(k.obj.GetUID(), key, "", found) {
				errs = append(errs, changedJustNow(key))
				continue
			}
		}
		if err := writeOwn(k.obj.GetUID(), key, func() error { return ensureUnstructured(ctx, k.target, o) }); err != nil {
			errs = append(errs, fmt.Errorf("%s %s/%s: %w", o.GetKind(), o.GetNamespace(), o.GetName(), err))
			continue
		}
		if k.rules().Foreign[key] != "" {
			if fields, err := alteredFields(want, o); err != nil || len(fields) > 0 {
				k.tried(want)
				errs = append(errs, err)
				continue // Still altered, see checkAltered.
			}
		}
		emptiedEntries.Delete(entryKey{k.obj.GetUID(), key})
		filledAgain(o.GetUID())
		delete(k.rules().Tried, key)
		k.rules().Written[key] = declared + "/" + ruleState(o)
	}
	return goerrors.Join(errs...)
}

// foreign finds the policies in namespaces, and the cluster-wide ones that open paths
// there, that chorister didn't write. where tells for which namespaces each counts. Those
// under the label of chorister are posing: the caller removes them.
func (k *ruleKeeper) foreign(ctx context.Context, wanted []*unstructured.Unstructured, namespaces []string) (found map[string]*unstructured.Unstructured, where map[string][]string, posing []ruleChange, err error) {
	ours := map[string]bool{}
	for _, o := range wanted {
		ours[ruleKey(o)] = true
	}
	written, going := k.rules().Written, false
	k.held = map[string]bool{}
	found, where = map[string]*unstructured.Unstructured{}, map[string][]string{}
	clusterWide, err := k.list(ctx, clusterPolicyKind, "")
	if err != nil {
		return nil, nil, nil, err
	}
	for _, name := range append(slices.Clone(namespaces), k.left...) {
		counts := func(key string) bool { return k.rules().Foreign[key] != "" || !slices.Contains(k.left, name) }
		ns := &corev1.Namespace{}
		if err := k.target.Get(ctx, client.ObjectKey{Name: name}, ns); errors.IsNotFound(err) {
			continue
		} else if err != nil {
			return nil, nil, nil, err
		}
		for i := range clusterWide {
			if key := ruleKey(&clusterWide[i]); counts(key) && report.OpensPaths(&clusterWide[i], ns) {
				found[key], where[key] = &clusterWide[i], append(where[key], name)
			}
		}
		for _, gvk := range pathKinds {
			items, err := k.list(ctx, gvk, name)
			if err != nil {
				return nil, nil, nil, err
			}
			for i := range items {
				o := &items[i]
				key := ruleKey(o)
				_, isWritten := written[key]
				deleted, known := o.GetDeletionTimestamp() != nil, k.rules().Foreign[key] != ""
				switch {
				case !counts(key):
				case isEmptied(o) && (isWritten && !ours[key] || isNetworkRule(o)): // chorister took it away as far as it can.
					k.adoptEmptied(o)
				case deleted && isWritten && (!ours[key] || known):
					if isHeld(o) || known {
						k.held[key], found[key], where[key] = true, o, []string{name}
					} else {
						going = true
					}
				case isWritten || ours[key]: // One that is wanted is as good as before until it is gone, and then chorister makes it again.
				case deleted && isNetworkRule(o):
					if gone, err := k.networkGone(ctx, o); err != nil {
						return nil, nil, nil, err
					} else if gone { // Its controller doesn't say it any more.
						found[key], where[key] = o, []string{name}
					}
				case deleted: // Also one under the label of chorister: that can't be removed again.
					found[key], where[key] = o, []string{name}
				case k.managedBy != "" && o.GetLabels()[labelManagedBy] == k.managedBy:
					posing = append(posing, newRuleChange(key, "was added under the label of chorister", "chorister removes it", o))
				case isNetworkRule(o): // The controller of ChoNetworks looks after it.
				default:
					found[key], where[key] = o, []string{name}
				}
			}
		}
	}
	if going {
		goingRules.Store(k.obj.GetUID(), true)
	} else {
		goingRules.Delete(k.obj.GetUID())
	}
	return found, where, posing, nil
}

// list lists the objects of a kind from the API server. Without the kind there are none.
func (k *ruleKeeper) list(ctx context.Context, gvk schema.GroupVersionKind, namespace string) ([]unstructured.Unstructured, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
	err := k.target.List(ctx, list, client.InNamespace(namespace))
	if meta.IsNoMatchError(err) || errors.IsNotFound(err) {
		return nil, nil
	}
	return list.Items, err
}

// newEvent is an event about something that chorister sees but doesn't know the author of.
func (k *ruleKeeper) newEvent(action, namespace string, details map[string]string, idParts ...string) audit.Event {
	details[actorUnknownDetail] = actorNotSeenReason
	event := newAuditEvent(k.obj, action, auditActorUnknown, auditResultSuccess, details, idParts...)
	if k.domainOf != nil && namespace != "" {
		event.Domain = k.domainOf(namespace)
	}
	return event
}

const (
	// maxFound is how many bytes of one thing go into an event, and maxFoundOnce how many of all that one look
	// finds. They wait in a status until the log has them, and one that is too big can't be saved.
	maxFound     = 64 << 10
	maxFoundOnce = 256 << 10
	// leastFound is how much of each there is always.
	leastFound = 2000
)

// roomForFound returns how much of what one look found has room in the status of obj, for rules that
// were put back and for foreign things each.
func roomForFound(obj client.Object) int {
	data, _ := json.Marshal(obj) // it came from JSON
	return min(max((1300<<10-len(data))/3, 0), maxFoundOnce)
}

// limitTexts cuts the longest of the texts, so that all of them take no more than room. Whoever makes something
// long takes nothing away from what is short.
func limitTexts(texts []*string, room int) {
	lengths := make([]int, len(texts))
	for i, text := range texts {
		lengths[i] = len(*text)
	}
	most := max(share(lengths, room), leastFound)
	for _, text := range texts {
		*text = cutTo(*text, min(most, maxFound))
	}
}

// cutTo cuts a text to about most bytes, and says how many it left out.
func cutTo(text string, most int) string {
	if len(text) <= most+100 { // One that is cut already says so in its last bytes.
		return text
	}
	return fmt.Sprintf("%s... (cut off, %d bytes more)", strings.ToValidUTF8(text[:most], ""), len(text)-most)
}

// foundSpec is what o says, for the audit log, without what may be a secret. Somebody made it past
// chorister, so its commands stay, but not those of a component of chorister: there people write
// them for themselves, and the log never has them. What may be a secret has to go before the text is cut: half
// a login can't be recognised.
func foundSpec(o *unstructured.Unstructured) string {
	content := map[string]any{"spec": o.Object["spec"]}
	if specs := o.Object["specs"]; specs != nil {
		content["specs"] = specs
	}
	clean := redact.Runs
	if o.GroupVersionKind().Group == choristerv1alpha1.GroupVersion.Group {
		clean = redact.Fields
	}
	data, err := json.Marshal(clean(content))
	if err != nil {
		return err.Error()
	}
	return string(data)
}

// opensDetail says what a policy opens whose text had no room in the event.
const opensDetail = "opens"

func opensIfCut(o *unstructured.Unstructured, text string) string {
	if json.Valid([]byte(text)) {
		return ""
	}
	return access.Opens(o)
}

// ruleName is a key for people.
func ruleName(key string) string {
	kind, name, _ := strings.Cut(key, "/")
	return kind + " " + redact.Item(strings.TrimPrefix(name, "/")) // A RoleBinding can have almost any name.
}

// changeEvents returns one event for all rules in a namespace that one look put back, and one
// for every other change: whoever finds them again may find more, and that would be another event.
func (k *ruleKeeper) changeEvents(changes []ruleChange) []audit.Event {
	together := map[string]map[string]string{}
	for _, change := range changes {
		kind, name, _ := strings.Cut(change.key, "/")
		namespace, name, _ := strings.Cut(name, "/")
		id := strings.Join([]string{namespace, change.Look}, "\x00")
		if change.Look == "" {
			id = strings.Join([]string{namespace, change.Look, change.key, change.What, change.State}, "\x00")
		}
		details := together[id]
		if details == nil {
			details = map[string]string{"namespace": namespace}
			together[id] = details
		}
		if details["changed"] != "" {
			details["changed"] += "; "
		}
		details["changed"] += redact.Sprintf("%s %s. %s", ruleName(change.key), change.What, change.Then)
		if change.Spec != "" {
			details["found."+kind+"."+name] = change.Spec
		}
		if change.Fields != "" {
			details["altered."+kind+"."+name], details["values."+kind+"."+name] = change.Fields, change.Values
		}
		if change.From != "" && (details["from"] == "" || change.From < details["from"]) {
			details["from"] = change.From
		}
		if change.Client != "" && !strings.Contains(details["client"], change.Client) {
			details["client"] = strings.TrimPrefix(details["client"]+"; "+change.Client, "; ")
		}
	}
	events := make([]audit.Event, 0, len(together))
	for _, id := range slices.Sorted(maps.Keys(together)) {
		namespace, look, _ := strings.Cut(id, "\x00")
		e := k.newEvent(actionRulesChanged, namespace, together[id], id)
		if !strings.HasPrefix(look, "\x00") { // It has its ID from the look that put them back.
			e.ID = incidentPrefix + e.ID
		}
		events = append(events, e)
	}
	return events
}

// foreignKind says how the audit log and a condition tell of one kind of things that
// chorister didn't make.
type foreignKind struct {
	detail, found, gone          string
	condition, reason, ok, wrong string
	elsewhere                    string // about domains in another cluster
}

// foreignCheck finds the things of one kind that chorister didn't make.
type foreignCheck struct {
	what foreignKind
	find func(ctx context.Context) ([]*unstructured.Unstructured, error)
}

var (
	// onlyWritten is about what chorister made for the components in production. It counts for
	// the condition of onlyPromoted.
	onlyWritten     = foreignKind{detail: "altered", found: "AlteredObjectFound", gone: "AlteredObjectGone", condition: conditionAsPromoted, reason: reasonAltered}
	foreignPolicies = foreignKind{detail: "policy", found: actionForeignFound, gone: actionForeignGone}
	onlyPromoted    = foreignKind{
		detail: "component", found: "UnpromotedComponentFound", gone: "UnpromotedComponentGone",
		condition: conditionAsPromoted, reason: "NotPromoted",
		ok: "Every component in production is as a promotion put it there, and none is missing. What chorister made for them says the same",
		wrong: "No promotion on record put these components into production like this. The next one replaces or removes them, " +
			"or archives them if they hold data: ",
		elsewhere: "chorister doesn't compare production in another cluster with what was promoted: ",
	}
)

func foreignOf(key string) foreignKind {
	kind, _, _ := strings.Cut(key, "/")
	switch {
	case strings.HasPrefix(kind, kindAltered):
		return onlyWritten
	case strings.HasPrefix(kind, kindNotCompared):
		return onlyCompared
	case isLimit(kind):
		return onlyLimits
	case strings.HasPrefix(kind, "SG"):
		return onlyOurDatabases
	case strings.HasPrefix(key, "Cho"):
		return onlyPromoted
	case strings.HasPrefix(key, roleBindingKind.Kind+"/"):
		return onlyMemberships
	case strings.HasPrefix(key, kindPods):
		return onlyComponents
	}
	return foreignPolicies
}

// setForeignCondition names what chorister didn't make, and what is altered or missing of what it made.
// elsewhere are the domains in another cluster, where nobody looked. It sets the condition
// once: in two steps it would have another time each time, and that wakes the controller.
func (k *ruleKeeper) setForeignCondition(what foreignKind, found, altered []*unstructured.Unstructured, missing, elsewhere []string, err error) {
	condition := metav1.Condition{Type: what.condition, Status: metav1.ConditionTrue, Reason: what.condition, Message: what.ok, ObservedGeneration: k.obj.GetGeneration()}
	names := make([]string, 0, len(found))
	for _, o := range found {
		names = append(names, foundName(o)+behindName(heldText(o, bySomebody)))
	}
	slices.Sort(names)
	var wrong []string
	away, kept := "The next promotion makes new ones or leaves them out. A new one has only the data that is still on a volume claim: ", what.wrong
	if what == onlyPromoted && k.obj.GetDeletionTimestamp() != nil {
		away = "The application is being deleted, so no promotion makes new ones: "
		kept = "No promotion on record put these components into production like this. chorister starts and changes nothing because of them, and they go with the application: "
	}
	if len(missing) > 0 {
		condition.Reason = "Missing"
		wrong = append(wrong, "No promotion took these away, but they aren't there as it left them. "+away+joinMessages(missing))
	}
	if len(names) > 0 {
		if len(missing) == 0 {
			condition.Reason = what.reason
		}
		wrong = append(wrong, kept+joinMessages(names))
	}
	if len(altered) > 0 {
		if len(wrong) == 0 {
			condition.Reason = reasonAltered
		}
		names = nil
		for _, o := range altered {
			names = append(names, foundName(o))
		}
		wrong = append(wrong, alteredMessage+joinMessages(names))
	}
	switch {
	case err != nil:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotChecked, stableText(err)
	case len(wrong) > 0:
		condition.Status, condition.Message = metav1.ConditionFalse, redact.Join(wrong, ". ")
	case len(elsewhere) > 0:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotChecked, what.elsewhere+redact.Join(elsewhere, ", ")
	case len(k.unseen) > 0:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotChecked, k.notSeen()
	case len(k.forgotten) > 0 && what != onlyMemberships:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotChecked,
			"chorister deletes these namespaces as soon as it can, and doesn't check any more what is in them: "+redact.Join(k.forgotten, ", ")
	}
	setCondition(auditSubjectOf(k.obj).conditions, condition)
}

// foreignEvents returns an event for each policy of others that is new, was changed or
// is gone since the last time, and remembers what is there now.
func (k *ruleKeeper) foreignEvents(rules *choristerv1alpha1.NetworkRules, found map[string]*unstructured.Unstructured, where map[string][]string) []audit.Event {
	var events []audit.Event
	var newOnes []string
	now := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(found)) {
		now[key] = ruleState(found[key])
		rule, isAltered := k.altered[key]
		if isAltered { // chorister itself writes it again and again, and makes a new one if it is gone.
			now[key] = strings.Join([]string{stateFormat, shortHash(strings.Join(slices.Sorted(slices.Values(namesOf(rule.changed))), ", ")), stateHash(rule.found, rule.found.Object["spec"])}, ".")
		} else if k.unclear[key] {
			now[key] = rules.Foreign[key]
		}
		if !sameState(rules.Foreign[key], now[key]) || isLostState(rules.Foreign[key]) {
			newOnes = append(newOnes, key)
		}
	}
	specs := make([]string, len(newOnes))
	texts := make([]*string, len(newOnes))
	for i, key := range newOnes {
		specs[i] = foundSpec(found[key])
		texts[i] = &specs[i]
	}
	limitTexts(texts, roomForFound(k.obj))
	for i, key := range newOnes {
		rule, isAltered := k.altered[key]
		what := foreignOf(key)
		details := map[string]string{what.detail: ruleName(key), "appliesTo": redact.Join(where[key], ", "), "found": specs[i]}
		if opens := opensIfCut(found[key], specs[i]); opens != "" {
			details[opensDetail] = opens
		}
		if k.held[key] {
			details[heldDetail] = heldText(found[key], byChorister)
		}
		// What is new counts since it was made: it can have said the same all the time. A RoleBinding says more about that.
		from := found[key].GetCreationTimestamp()
		if what == onlyMemberships && rules.Foreign[key] == "" {
			if since := rightsSince(found[key]); !since.Equal(&from) {
				details[madeDetail], from = from.UTC().Format(time.RFC3339), since
			}
		}
		if sameState(rules.Foreign[key], now[key]) {
			details[doubtDetail] = "chorister has another key for its hashes since it last saw this, so nobody knows whether it is still the same. A change from now on is found"
			events = append(events, k.newEvent(what.found, found[key].GetNamespace(), details, key, rules.Foreign[key], now[key]))
			continue
		}
		if isAltered {
			details["altered"], details["values"] = redact.Join(namesOf(rule.changed), ", "), valuesText(rule.changed)
			from = metav1.Time{}
		}
		// Whoever made it is who wrote what it says, and not who labelled it later. A label is a change too.
		last := lastWrite(found[key])
		if rules.Foreign[key] != "" {
			last = lastWriteOf(found[key], noteOfFields.hasState)
		}
		if !isAltered && (last.Manager != ourName() || !k.held[key]) { // chorister wrote such a one, and deleted it.
			if by, _ := clientsOf(found[key], nil, last, false, nil); by != "" {
				details["client"] = by
			}
		}
		if rules.Foreign[key] != "" {
			details["changed"] = strconv.FormatBool(true)
			hasNoRole := found[key].Object[roleMadeField] == "" // Nothing says when somebody deleted it.
			if from = (metav1.Time{}); !isAltered && !hasNoRole && last.Time != nil && doubtful(found[key], last.Time, nil) == "" {
				from = *last.Time
			}
		}
		if !from.IsZero() {
			details["from"] = from.UTC().Format(time.RFC3339)
		}
		id := []string{key, rules.Foreign[key], now[key]}
		if found[key].GetGeneration() == 0 {
			id = append(id, found[key].GetResourceVersion())
		}
		events = append(events, k.newEvent(what.found, found[key].GetNamespace(), details, id...))
	}
	for _, key := range slices.Sorted(maps.Keys(rules.Foreign)) {
		if found[key] == nil {
			what := foreignOf(key)
			if k.isUnseen(key) || what.condition != "" && what != onlyMemberships && slices.Contains(k.forgotten, strings.Split(key, "/")[1]) {
				now[key] = rules.Foreign[key] // Nobody looked.
				continue
			}
			events = append(events, k.newEvent(what.gone, strings.Split(key, "/")[1], map[string]string{what.detail: ruleName(key)}, key, rules.Foreign[key]))
		}
	}
	rules.Foreign = now
	return events
}

// setIsolatedCondition names the policies that chorister didn't write.
func (k *ruleKeeper) setIsolatedCondition(found map[string]*unstructured.Unstructured, err error) {
	condition := metav1.Condition{
		Type: conditionNetworkIsolated, Status: metav1.ConditionTrue, Reason: "OnlyDeclared",
		Message:            "chorister wrote every network policy that applies here",
		ObservedGeneration: k.obj.GetGeneration(),
	}
	switch {
	case err != nil:
		condition.Status, condition.Reason = metav1.ConditionUnknown, reasonNotChecked
		condition.Message = "The network policies could not be read: " + stableText(err)
	case len(found) > 0:
		names := make([]string, 0, len(found))
		for _, key := range slices.Sorted(maps.Keys(found)) {
			if rule, ok := k.altered[key]; ok {
				names = append(names, ruleName(key)+" (from chorister, but "+onTheWay(nil)+", changed "+rule.fields()+")")
			} else {
				names = append(names, ruleName(key)+behindName(heldText(found[key], k.whoDeleted(key))))
			}
		}
		condition.Status, condition.Reason = metav1.ConditionFalse, "ForeignPolicies"
		condition.Message = "chorister didn't write these policies like this, and they can open paths that nobody declared. Delete them or what changes them, or declare the path: " + joinMessages(names)
	case len(k.unseen) > 0:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotChecked, k.notSeen()
	}
	setCondition(auditSubjectOf(k.obj).conditions, condition)
}

// isNetworkRule tells whether a rule says that it belongs to a ChoNetwork. The controller
// of ChoNetworks replaces or removes it if that isn't so.
func isNetworkRule(o *unstructured.Unstructured) bool {
	if o.GetKind() == kindNetworkPolicy || networkOfRule(o.GetName()) == "" {
		return false
	}
	owner := metav1.GetControllerOf(o)
	return o.GetLabels()[labelManagedBy] == managedByNetwork || owner != nil && owner.Kind == kindNetwork
}

// networkGone tells whether the ChoNetwork that a rule was for isn't there any more.
func (k *ruleKeeper) networkGone(ctx context.Context, rule *unstructured.Unstructured) (bool, error) {
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(kindNetwork))
	err := k.target.Get(ctx, client.ObjectKey{Namespace: rule.GetNamespace(), Name: networkOfRule(rule.GetName())}, network)
	return errors.IsNotFound(err), client.IgnoreNotFound(err)
}

// whoDeleted returns how heldText begins for a policy.
func (k *ruleKeeper) whoDeleted(key string) string {
	if k.held[key] {
		return byChorister
	}
	return bySomebody
}

// networkOfRule returns the name of the ChoNetwork that a rule with this name is for, or "".
func networkOfRule(name string) string {
	for _, suffix := range []string{"-ingress", "-egress"} {
		if network, ok := strings.CutSuffix(name, suffix); ok {
			return network
		}
	}
	return ""
}

// comesOrGoes leaves out all changes of an object but its deletion.
var comesOrGoes = predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
	return e.ObjectOld.GetUID() != e.ObjectNew.GetUID() || e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero()
}}

// watchRules wakes a controller when something happens to objects of these kinds. A watch
// on a kind that isn't installed would stop the manager, so this waits for each of them.
func watchRules(mgr ctrl.Manager, c controller.Controller, wake handler.MapFunc, kinds ...schema.GroupVersionKind) error {
	for _, kind := range kinds {
		err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
			_ = wait.PollUntilContextCancel(ctx, time.Minute, true, func(ctx context.Context) (bool, error) {
				if _, err := mgr.GetRESTMapper().RESTMapping(kind.GroupKind(), kind.Version); err != nil {
					return false, nil
				}
				// Its metadata is enough to know that something happened.
				object := &metav1.PartialObjectMetadata{}
				object.SetGroupVersionKind(kind)
				when := []predicate.Predicate{seesDeletions}
				if kind.Group == sgClusterGVK.Group { // StackGres writes into the status all the time.
					when = append(when, predicate.Or(comesOrGoes, ownersChanged, predicate.GenerationChangedPredicate{}))
				}
				if kind == sgBackupGVK { // Its other changes are looked at in time anyway.
					when = []predicate.Predicate{seesDeletions, predicate.Or(ownersChanged, wentWithOwner)}
				}
				if kind == admission.SchemaKind {
					when = append(when, predicate.NewPredicateFuncs(func(o client.Object) bool {
						return strings.HasSuffix(o.GetName(), "."+choristerv1alpha1.GroupVersion.Group)
					}))
				}
				err := c.Watch(source.Kind[client.Object](mgr.GetCache(), object, handler.EnqueueRequestsFromMapFunc(wake), when...))
				if err != nil {
					logf.FromContext(ctx).Error(err, "Failed to watch network rules, trying again", "kind", kind.Kind)
				}
				return err == nil, nil
			})
			return nil
		}))
		if err != nil {
			return err
		}
	}
	return nil
}
