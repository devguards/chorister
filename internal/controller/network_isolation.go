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
	goerrors "errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
)

// toUnstructured is for network rules because controller-runtime reads unstructured
// objects straight from the API server: a cached copy could make a changed policy look
// right.
func toUnstructured(object client.Object) *unstructured.Unstructured {
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		panic(err) // Only for a Go type that can't be written as JSON.
	}
	return &unstructured.Unstructured{Object: content}
}

const (
	labelManagedBy       = "chorister.dev/managed-by"
	managedByApplication = "choapplication-controller"
)

// isolationKinds are the kinds an application puts in the namespaces of its
// domains to control or watch their traffic.
var isolationKinds = []schema.GroupVersionKind{
	networkingv1.SchemeGroupVersion.WithKind("NetworkPolicy"),
	{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"},
	{Group: "cilium.io", Version: "v1alpha1", Kind: "TracingPolicyNamespaced"},
}

// pathKinds are the isolationKinds that open paths.
var pathKinds = isolationKinds[:2]

// stillDeclared returns the application as far as it may open anything. One that is being
// deleted declares no path any more, only the domains whose namespaces are still there.
func stillDeclared(app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication {
	if app.DeletionTimestamp.IsZero() {
		return app
	}
	app = app.DeepCopy()
	app.Spec.Domains, app.Spec.Links = nil, nil
	for name := range app.Status.DomainNamespaces {
		app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: name})
	}
	return app
}

// leftDomains returns the domains that left the spec and whose namespaces are still there.
func leftDomains(app *choristerv1alpha1.ChoApplication) []choristerv1alpha1.DomainSpec {
	var left []choristerv1alpha1.DomainSpec
	for _, name := range slices.Sorted(maps.Keys(app.Status.DomainNamespaces)) {
		if !slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == name }) {
			left = append(left, choristerv1alpha1.DomainSpec{Name: name})
		}
	}
	return left
}

// closingRules returns the policies that close the namespaces of these domains. All others
// of chorister open something.
func closingRules(app *choristerv1alpha1.ChoApplication, domains []choristerv1alpha1.DomainSpec, owners ownership.Owners) []*unstructured.Unstructured {
	var rules []*unstructured.Unstructured
	for _, domain := range domains {
		if !owners.HasDomain(app, domain.Name) {
			continue
		}
		closing := []client.Object{compiler.CompileDefaultDeny(app.Name+"-"+domain.Name, map[string]string{labelApplication: app.Name})}
		if app.IsIsolated(domain.Name) {
			closing = append(closing, compiler.CompileIsolated(app, domain.Name))
		}
		for _, policy := range closing {
			rule := toUnstructured(policy)
			setDomainLabels(app, domain.Name, rule)
			rules = append(rules, rule)
		}
	}
	return rules
}

// leftRules returns the policies for the domains that left the spec and whose namespaces are still
// there: the same ones that pruneDomain leaves there. A database in them needs its way to the bucket, because chorister waits
// for a last backup before it deletes the namespace, and what somebody changes in any of them has to get into the log.
func leftRules(app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, dns choristerv1alpha1.DNSSpec, databases compiler.Databases, metrics compiler.Metrics) []*unstructured.Unstructured {
	var rules []*unstructured.Unstructured
	for _, domain := range leftDomains(app) {
		if owners.HasDomain(app, domain.Name) {
			rules = append(rules, slices.DeleteFunc(domainObjects(app, domain, neighbours, owners, dns, databases, metrics), func(o *unstructured.Unstructured) bool {
				return !slices.Contains(pathKinds, o.GroupVersionKind())
			})...)
		}
	}
	return rules
}

// closeRemoved closes the ways that an edit took out, before anything else: inspectRules looks at all that
// is in the namespaces, which takes seconds on a busy cluster. It only deletes policies that still are as chorister
// wrote them. One that somebody changed waits for inspectRules, which puts that on record, and one that is
// handed over or gets narrower waits for closePaths.
func (r *ChoApplicationReconciler) closeRemoved(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners) error {
	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return err
	}
	databases, err := compiler.ReadDatabases(ctx, r.Client)
	if err != nil {
		return err
	}
	declared := stillDeclared(app)
	wanted, handed := map[string]bool{}, map[string]bool{}
	for _, domain := range append(slices.Clone(declared.Spec.Domains), leftDomains(declared)...) {
		for _, object := range domainObjects(declared, domain, neighbours, owners, dns, databases, compiler.Metrics{}) {
			wanted[ruleKey(object)] = true
			handed[compiler.WholeDomain(ruleKey(object))] = true
		}
	}
	keeper := r.keeper(app)
	keeper.recall()
	written := keeper.rules().Written
	var gone []*unstructured.Unstructured
	for key, entry := range written {
		_, state, known := strings.Cut(entry, "/")
		if !known || wanted[key] || handed[key] || wanted[compiler.WholeDomain(key)] {
			continue
		}
		found, err := keeper.readRule(ctx, key)
		if err != nil {
			return err
		}
		if found != nil && slices.Contains(waysOpen, found.GetLabels()[compiler.LabelNetpolType]) && sameState(state, ruleState(found)) {
			emptyEntry(app, key) // chorister is about to remove it.
			gone = append(gone, found)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	if err := r.Status().Update(ctx, app); err != nil {
		return err
	}
	var errs []error
	for _, policy := range gone {
		err := writeOwn(app.UID, ruleKey(policy), func() error {
			_, err := takeAway(ctx, placedFor(r.Client, app), app.UID, policy, client.Preconditions{ResourceVersion: ptr.To(policy.GetResourceVersion())}) // inspect says if it is still open.
			return err
		})
		if err == nil {
			logf.FromContext(ctx).Info("Deleted what is no longer declared", "kind", policy.GetKind(), "namespace", policy.GetNamespace(), "name", policy.GetName())
		} else if !errors.IsConflict(err) {
			errs = append(errs, client.IgnoreNotFound(err))
		}
	}
	return goerrors.Join(errs...)
}

// waysOpen are the policies that open a way from one domain to another one.
var waysOpen = []string{"consumes-egress", "supplies-ingress", "link"}

// closePaths closes what the spec no longer declares and opens nothing, so it can go
// ahead of the audit log. A domain that left the spec keeps its namespace for now,
// because deleting that destroys data; only the paths in and out of it go.
//
// It also writes the policies that close a namespace, if they aren't there: one that somebody
// deleted and that inspect failed to put back would otherwise wait for the audit log.
func (r *ChoApplicationReconciler) closePaths(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners) error {
	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return err
	}
	databases, err := compiler.ReadDatabases(ctx, r.Client)
	if err != nil {
		return err
	}
	metrics, err := compiler.ReadMetrics(ctx, r.Client)
	if err != nil {
		return err
	}
	declared := stillDeclared(app)
	domains := append(slices.Clone(declared.Spec.Domains), leftDomains(declared)...)
	var errs []error
	keeper := r.keeper(app)
	before := keeper.rules().DeepCopy()
	errs = append(errs, writeLeft(ctx, keeper, closingRules(declared, domains, owners)))
	handed, err := r.handedOver(ctx, declared, neighbours, owners, dns, databases, metrics)
	errs = append(errs, err, keeper.write(ctx, handed))
	if !equality.Semantic.DeepEqual(before, keeper.rules()) {
		// At once: if the audit log is down, nobody saves the status afterwards.
		errs = append(errs, r.Status().Update(ctx, app))
	}
	for _, domain := range domains {
		if owners.HasDomain(declared, domain.Name) {
			errs = append(errs, r.pruneDomain(ctx, declared, domain, neighbours, owners, dns, databases, metrics, true))
		}
	}
	return goerrors.Join(errs...)
}

// keepRunning writes the policies that are still wanted while app is being deleted and that closePaths leaves out, because they open something: the way
// of a database to the bucket, if the ChoCluster names one only now, or again. Without it that never gets the last backup for which the deletion waits.
func (r *ChoApplicationReconciler) keepRunning(ctx context.Context, app *choristerv1alpha1.ChoApplication, owners ownership.Owners) error {
	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return err
	}
	databases, err := compiler.ReadDatabases(ctx, r.Client)
	if err != nil {
		return err
	}
	metrics, err := compiler.ReadMetrics(ctx, r.Client)
	if err != nil {
		return err
	}
	rules, _ := wantedRules(stillDeclared(app), nil, owners, dns, databases, metrics)
	keeper := r.keeper(app)
	if err := keeper.prepare(ctx, rules); err != nil {
		return err
	}
	before := keeper.rules().DeepCopy()
	err = goerrors.Join(r.endIsolation(ctx, app, stillDeclared(app).Spec.Domains, owners), writeLeft(ctx, keeper, rules))
	if !equality.Semantic.DeepEqual(before, keeper.rules()) {
		err = goerrors.Join(err, r.Status().Update(ctx, app))
	}
	return err
}

// endIsolation removes the policy that cuts off a domain from those of domains that wait for their end and that nobody isolates any more. With it a
// database there never gets the last backup for which that end waits. It opens the domain, so the log must have it first.
func (r *ChoApplicationReconciler) endIsolation(ctx context.Context, app *choristerv1alpha1.ChoApplication, domains []choristerv1alpha1.DomainSpec, owners ownership.Owners) error {
	var errs []error
	for _, domain := range domains {
		if app.IsIsolated(domain.Name) || !owners.HasDomain(app, domain.Name) {
			continue
		}
		policy, err := r.keeper(app).readRule(ctx, ruleKey(toUnstructured(compiler.CompileIsolated(app, domain.Name))))
		if err == nil && policy != nil && policy.GetLabels()[labelManagedBy] == managedByApplication {
			if key := ruleKey(policy); !isAsSeen(app.UID, key, networkRulesOf(app).Written[key], policy) {
				err = changedJustNow(key)
			} else {
				err = writeOwn(app.UID, key, func() error {
					_, err := takeAway(ctx, placedFor(r.Client, app), app.UID, policy)
					return err
				})
			}
		}
		errs = append(errs, err)
	}
	return goerrors.Join(errs...)
}

// writeLeft writes rules in domains that are about to go. It doesn't matter if one is gone already.
func writeLeft(ctx context.Context, keeper *ruleKeeper, rules []*unstructured.Unstructured) error {
	var errs []error
	for _, rule := range rules {
		if err := keeper.write(ctx, []*unstructured.Unstructured{rule}); !namespaceGoes(err) {
			errs = append(errs, err)
		}
	}
	return goerrors.Join(errs...)
}

// handedOver returns the policies for single computes that take the place of one for their whole
// domain, as far as that one opens the same now. When somebody names the computes that need a
// way, those keep it while the others lose it, also while the audit log is down.
func (r *ChoApplicationReconciler) handedOver(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, dns choristerv1alpha1.DNSSpec, databases compiler.Databases, metrics compiler.Metrics) ([]*unstructured.Unstructured, error) {
	rules, _ := wantedRules(app, neighbours, owners, dns, databases, metrics)
	var handed []*unstructured.Unstructured
	for _, want := range rules {
		name := compiler.WholeDomain(want.GetName())
		if name == "" {
			continue
		}
		whole, one := &unstructured.Unstructured{}, want.DeepCopy()
		whole.SetGroupVersionKind(want.GroupVersionKind())
		err := r.Get(ctx, client.ObjectKeyFromObject(want), whole)
		if err == nil {
			continue // pruneDomain looks after it.
		}
		if errors.IsNotFound(err) {
			err = r.Get(ctx, client.ObjectKey{Namespace: want.GetNamespace(), Name: name}, whole)
		}
		if errors.IsNotFound(err) || meta.IsNoMatchError(err) {
			continue
		}
		if err != nil {
			return handed, err
		}
		if open := narrowed(whole, forWholeDomain(want)); open != nil {
			serviceSelector(one.Object["spec"])["values"] = serviceSelector(open.Object["spec"])["values"]
			handed = append(handed, one)
		}
	}
	return handed, nil
}

// forWholeDomain returns a policy for one compute as it would be for its whole domain.
func forWholeDomain(policy *unstructured.Unstructured) *unstructured.Unstructured {
	whole := policy.DeepCopy()
	spec, _ := whole.Object["spec"].(map[string]any)
	if rules, _ := spec["ingress"].([]any); len(rules) == 1 {
		rule, _ := rules[0].(map[string]any)
		for _, peers := range []any{rule["from"], rule["fromEndpoints"]} {
			for _, peer := range asList(peers) {
				if from, ok := peer.(map[string]any); ok {
					delete(from, "podSelector")
					unstructured.RemoveNestedField(from, "matchLabels", "k8s:app")
				}
			}
		}
	} else {
		spec["podSelector"] = map[string]any{}
	}
	return whole
}

func asList(value any) []any {
	list, _ := value.([]any)
	return list
}

// narrowed returns the policy that opens what both the existing and the wanted policy
// open, or nil if that is nothing. Two policies of ours with the same name differ only
// in the services they name. In anything else, somebody changed the existing one.
func narrowed(existing, wanted *unstructured.Unstructured) *unstructured.Unstructured {
	narrow := wanted.DeepCopy()
	have, want := serviceSelector(existing.Object["spec"]), serviceSelector(narrow.Object["spec"])
	if want == nil {
		return narrow // It opens nothing to other namespaces.
	}
	if have == nil {
		return nil
	}
	open, _ := have["values"].([]any)
	same := existing.DeepCopy()
	serviceSelector(same.Object["spec"])["values"] = want["values"]
	if !equality.Semantic.DeepEqual(same.Object["spec"], narrow.Object["spec"]) {
		return nil
	}
	values, _ := want["values"].([]any)
	values = slices.DeleteFunc(slices.Clone(values), func(v any) bool { return !slices.Contains(open, v) })
	if len(values) == 0 {
		return nil
	}
	want["values"] = values
	return narrow
}

// serviceSelector finds the requirement in the spec of a policy that names services.
func serviceSelector(node any) map[string]any {
	switch n := node.(type) {
	case map[string]any:
		if (n["key"] == "app" || n["key"] == compiler.LabelCluster) && n["operator"] == "In" {
			return n
		}
		for _, child := range n {
			if found := serviceSelector(child); found != nil {
				return found
			}
		}
	case []any:
		for _, child := range n {
			if found := serviceSelector(child); found != nil {
				return found
			}
		}
	}
	return nil
}

// namespaceGoes says whether the namespace of a domain is being deleted. The domain can have left the application and come back, or
// somebody else deleted it.
func (r *ChoApplicationReconciler) namespaceGoes(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain string) (bool, error) {
	claim, ns := ownership.ForDomain(app, domain), &corev1.Namespace{}
	var reader client.Reader = r.Client
	if app.Status.NamespaceUIDs[domain] == "" {
		reader = r.live() // The cache may not know yet that chorister deleted the one before.
	}
	if err := reader.Get(ctx, types.NamespacedName{Name: claim.Namespace}, ns); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return !ns.DeletionTimestamp.IsZero() && claim.Check(ns) == nil, nil
}

// reconcileNetworkIsolation makes the paths in the cluster equal to the paths in
// the spec. It writes only in namespaces that belong to the application. neighbours
// are the applications it may have links with. It returns who owns which namespace.
//
// It closes before it opens, and a problem in one domain doesn't stop the work on
// the others: a path needs both sides, so closing either one is enough.
func (r *ChoApplicationReconciler) reconcileNetworkIsolation(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication) (ownership.Owners, error) {
	owners, err := ownership.ListOwners(ctx, r.Client)
	if err != nil {
		return nil, err
	}
	unseen, err := r.findOwners(ctx, app, owners) // The cache may not know yet what the one before this wrote.
	if err != nil {
		return owners, err
	}
	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return owners, err
	}
	databases, err := compiler.ReadDatabases(ctx, r.Client)
	if err != nil {
		return owners, err
	}
	metrics, err := compiler.ReadMetrics(ctx, r.Client)
	if err != nil {
		return owners, err
	}

	var errs []error
	declared, mine := map[string]bool{}, map[string]string{}
	recorded, refused := maps.Clone(app.Status.DomainNamespaces), map[string]error{}
	for _, domain := range app.Spec.Domains {
		declared[domain.Name] = true
		claim := claimOf(app, domain.Name)
		if goes, err := r.namespaceGoes(ctx, app, domain.Name); err != nil {
			errs = append(errs, err)
			continue
		} else if goes {
			// What chorister writes there goes with it, and would look as if somebody had taken it away. So the domain has none until then.
			delete(owners, claim.Namespace)
			continue
		}
		if err := claim.Verify(ctx, r.Client); err != nil {
			if ownership.IsRefused(err) {
				if !slices.Contains(unseen, claim.Namespace) { // See letAlone.
					delete(recorded, domain.Name)
				}
				refused[domain.Name] = err
			} else {
				errs = append(errs, err)
			}
			continue
		}
		mine[domain.Name] = claim.Namespace
	}
	auditErr := auditRefusedDomains(ctx, r.Client, r.AuditLogger, app, refused, mine)
	for _, domain := range slices.Sorted(maps.Keys(refused)) {
		errs = append(errs, ownership.SinceRefused(app, domain, refused[domain]))
	}
	if auditErr != nil {
		return owners, goerrors.Join(append(errs, auditErr)...)
	}
	if err := r.recordNamespaces(ctx, app, recorded, mine); err != nil {
		return owners, goerrors.Join(append(errs, err)...)
	}
	if len(unedited(app)) > 0 { // Each write above has put into app what the API server has now.
		return owners, errUnedited
	}

	forgetObjects(app, func(kind, namespace, name string) bool {
		if kind == kindNamespace {
			namespace = name
		}
		return !slices.Contains(unseen, namespace) && mine[strings.TrimPrefix(namespace, app.Name+"-")] != namespace
	})
	for domain := range app.Status.DomainNamespaces {
		if !declared[domain] {
			errs = append(errs, r.deleteNamespace(ctx, app, domain))
		}
	}
	for domain, namespace := range mine {
		if err := ensureIsolatedNamespace(ctx, r.Client, r.Client, app, claimOf(app, domain)); err != nil {
			errs = append(errs, err)
			delete(mine, domain)
			continue
		}
		owners[namespace] = ownership.ApplicationOwner(app) // The cache may not know yet.
	}
	keeper := r.keeper(app)
	keeper.unseen = unseen
	rules, others := wantedRules(app, neighbours, owners, dns, databases, metrics)
	left := leftRules(app, neighbours, owners, dns, databases, metrics)
	if err := keeper.prepare(ctx, append(slices.Clone(rules), left...)); err != nil {
		return owners, goerrors.Join(append(errs, err)...)
	}
	for _, domain := range app.Spec.Domains {
		if owners.HasDomain(app, domain.Name) {
			errs = append(errs, r.pruneDomain(ctx, app, domain, neighbours, owners, dns, databases, metrics, false))
		}
	}
	errs = append(errs, keeper.write(ctx, rules), r.endIsolation(ctx, app, leftDomains(app), owners), writeLeft(ctx, keeper, left))
	for _, object := range others {
		if err := ensureUnstructured(ctx, placedFor(r.Client, app), object); err != nil {
			errs = append(errs, fmt.Errorf("%s %s/%s: %w", object.GetKind(), object.GetNamespace(), object.GetName(), err))
		}
	}
	return owners, goerrors.Join(errs...)
}

// keeper looks after the network policies in the namespaces of the domains.
func (r *ChoApplicationReconciler) keeper(app *choristerv1alpha1.ChoApplication) *ruleKeeper {
	return &ruleKeeper{home: r.Client, target: placedFor(r.Client, app), obj: app, managedBy: managedByApplication,
		domainOf: func(namespace string) string { return strings.TrimPrefix(namespace, app.Name+"-") }}
}

// wantedRules returns what the application wants in the namespaces it owns: the policies
// that open or close paths, and the others.
func wantedRules(app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, dns choristerv1alpha1.DNSSpec, databases compiler.Databases, metrics compiler.Metrics) (rules, others []*unstructured.Unstructured) {
	for _, domain := range app.Spec.Domains {
		if !owners.HasDomain(app, domain.Name) {
			continue
		}
		for _, object := range domainObjects(app, domain, neighbours, owners, dns, databases, metrics) {
			if slices.Contains(pathKinds, object.GroupVersionKind()) {
				rules = append(rules, object)
			} else {
				others = append(others, object)
			}
		}
	}
	return rules, others
}

// inspectRules puts back what others changed in the policies of the domains, and looks
// for policies that chorister didn't write.
func (r *ChoApplicationReconciler) inspectRules(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, unseen []string) error {
	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return err
	}
	databases, err := compiler.ReadDatabases(ctx, r.Client)
	if err != nil {
		return err
	}
	metrics, err := compiler.ReadMetrics(ctx, r.Client)
	if err != nil {
		return err
	}
	declared := stillDeclared(app)
	goes := func(ctx context.Context, namespace string) (bool, error) {
		ns := &corev1.Namespace{}
		err := r.live().Get(ctx, types.NamespacedName{Name: namespace}, ns)
		return errors.IsNotFound(err) || err == nil && !ns.DeletionTimestamp.IsZero(), client.IgnoreNotFound(err)
	}
	var namespaces []string
	waiting := slices.Clone(declared.Spec.Domains)
	for _, domain := range leftDomains(declared) {
		if app.Status.NamespaceUIDs[domain.Name] == "" {
			if going, err := goes(ctx, app.Name+"-"+domain.Name); err != nil {
				return err
			} else if going {
				continue
			}
		}
		waiting = append(waiting, domain)
	}
	for _, domain := range waiting {
		if owners.HasDomain(app, domain.Name) {
			namespaces = append(namespaces, app.Name+"-"+domain.Name)
		}
	}
	rules, _ := wantedRules(declared, neighbours, owners, dns, databases, metrics)
	rules = append(rules, leftRules(declared, neighbours, owners, dns, databases, metrics)...)
	keeper := r.keeper(app)
	keeper.left, keeper.unseen = leftWithFindings(app, namespaces, owners), unseen
	keeper.goes = goes
	all := append(slices.Clone(namespaces), keeper.left...)
	if keeper.forgotten, err = forgottenOf(ctx, app, namespaces, keeper.goes); err != nil {
		return err
	}
	known := slices.DeleteFunc(slices.Clone(all), func(namespace string) bool { return slices.Contains(keeper.forgotten, namespace) })
	keeper.checks = []foreignCheck{
		{onlyMemberships, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
			return keeper.foreignRights(ctx, all, func(m *choristerv1alpha1.ChoDomainMembership, namespace string) string {
				if m.Namespace == app.Namespace && m.Spec.Application == app.Name && namespace == app.Name+"-"+m.Spec.Domain {
					return "view"
				}
				return ""
			})
		}},
		{onlyWritten, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
			return findAltered(ctx, r.Client, known)
		}},
		{onlyCompared, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
			return findNotCompared(ctx, r.Client, known)
		}},
		{onlyPromoted, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
			return unpromoted(ctx, r.Client, app, known)
		}},
		{onlyComponents, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
			return r.strangers(ctx, app, known)
		}},
		{onlyLimits, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
			return keeper.foreignLimits(ctx, app.Name, known)
		}},
		{onlyOurDatabases, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
			return keeper.foreignDatabaseParts(ctx, known)
		}},
	}
	keeper.complete = func(ctx context.Context) ([]audit.Event, []string, []string, error) { return r.checkComplete(ctx, app) }
	return keeper.inspect(ctx, rules, namespaces)
}

// forgottenOf returns the namespaces that chorister wants to delete, of an application that is being deleted or of a domain that was taken out, that aren't
// on record, but don't go yet: letGo took them off it, they were too new to get on it, or somebody made them again in place of the one on record.
// Everything there would look as if nobody had promoted it.
func forgottenOf(ctx context.Context, app *choristerv1alpha1.ChoApplication, namespaces []string, goes func(context.Context, string) (bool, error)) ([]string, error) {
	var forgotten []string
	for _, namespace := range namespaces {
		domain := strings.TrimPrefix(namespace, app.Name+"-")
		isDeclared := app.DeletionTimestamp.IsZero() && slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain })
		if isDeclared || app.Status.NamespaceUIDs[domain] != "" {
			continue
		}
		if going, err := goes(ctx, namespace); err != nil {
			return nil, err
		} else if !going {
			forgotten = append(forgotten, namespace)
		}
	}
	return forgotten, nil
}

// leftWithFindings returns the namespaces that something on record is in, that still belong to the application and that it
// doesn't declare any more. They can stay for a long time, until everything in them has gone.
func leftWithFindings(app *choristerv1alpha1.ChoApplication, declared []string, owners ownership.Owners) []string {
	left := map[string]bool{}
	for key := range networkRulesOf(app).Foreign {
		namespace := strings.Split(key, "/")[1]
		if domain, ok := strings.CutPrefix(namespace, app.Name+"-"); ok && owners.HasDomain(app, domain) && !slices.Contains(declared, namespace) {
			left[namespace] = true
		}
	}
	return slices.Sorted(maps.Keys(left))
}

// recordNamespaces writes the namespaces to the status before they are created.
// Afterwards is too late: if something fails in between and the domain is then
// removed, nobody remembers the namespace and it stays, with its open paths.
func (r *ChoApplicationReconciler) recordNamespaces(ctx context.Context, app *choristerv1alpha1.ChoApplication, recorded, added map[string]string) error {
	if recorded == nil {
		recorded = map[string]string{}
	}
	maps.Copy(recorded, added)
	if maps.Equal(recorded, app.Status.DomainNamespaces) {
		return nil
	}
	app.Status.DomainNamespaces = recorded
	return r.Status().Update(ctx, app)
}

// domainObjects returns everything the application wants in the namespace of a domain.
func domainObjects(app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, dns choristerv1alpha1.DNSSpec, databases compiler.Databases, metrics compiler.Metrics) []*unstructured.Unstructured {
	app = opening.InForce(app)
	if i := slices.IndexFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain.Name }); i >= 0 {
		domain = app.Spec.Domains[i]
	}
	var objects []*unstructured.Unstructured
	policies := append(compiler.CompileDomainPolicies(app, domain.Name, owners, dns, databases), compiler.CompileLinkPolicies(app, domain.Name, neighbours, owners, databases)...)
	policies = append(policies, compiler.CompileMetricsAccess(app, domain.Name, metrics)...)
	for _, policy := range policies {
		objects = append(objects, toUnstructured(policy))
	}

	restricted := domain.Sensitivity == "restricted"
	if restricted || app.Spec.Policy.Compliance == "regulated" {
		objects = append(objects, compiler.CompileTetragonTracingPolicy(app, domain))
	}

	for _, object := range objects {
		setDomainLabels(app, domain.Name, object)
	}
	return objects
}

func setDomainLabels(app *choristerv1alpha1.ChoApplication, domain string, object *unstructured.Unstructured) {
	labels := object.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	maps.Copy(labels, ownership.ForDomain(app, domain).Labels)
	labels[labelManagedBy] = managedByApplication
	object.SetLabels(labels)
}

func isSensitive(domain choristerv1alpha1.DomainSpec) bool {
	return domain.Sensitivity == "confidential" || domain.Sensitivity == "restricted"
}

// encryptionCheckInterval is how old TrafficEncrypted can be. Nothing wakes the
// controller when somebody changes Cilium.
const encryptionCheckInterval = 5 * time.Minute

// checkTrafficEncrypted sets the condition TrafficEncrypted of an application with
// confidential or restricted domains, and returns it. Without such a domain it returns nil.
func (r *ChoApplicationReconciler) checkTrafficEncrypted(ctx context.Context, app *choristerv1alpha1.ChoApplication) *metav1.Condition {
	var names []string
	for _, domain := range opening.InForce(app).Spec.Domains {
		if isSensitive(domain) {
			names = append(names, domain.Name)
		}
	}
	if len(names) == 0 {
		meta.RemoveStatusCondition(&app.Status.Conditions, "TrafficEncrypted")
		return nil
	}
	found := encryption.InTransit(ctx, r.Client)
	condition := metav1.Condition{
		Type:   "TrafficEncrypted",
		Status: found.Status,
		Message: fmt.Sprintf("Confidential and restricted domains (%s) need encryption between nodes, checked every %s: %s. ",
			redact.Join(names, ", "), encryptionCheckInterval, found.Detail),
		ObservedGeneration: app.Generation,
	}
	switch found.Status {
	case metav1.ConditionTrue:
		condition.Reason = "Encrypted"
		condition.Message += encryption.NotCovered
	case metav1.ConditionFalse:
		condition.Reason = "NotEncrypted"
		condition.Message += encryption.HowToTurnOn
	default:
		condition.Reason = "CannotTell"
	}
	condition.Message = strings.TrimSpace(condition.Message)
	setCondition(&app.Status.Conditions, condition)
	return &condition
}

// pruneDomain deletes what the application made in the namespace of a domain and
// no longer wants there, and takes out of its policies what they open too much.
// It knows its own objects by a label, so it leaves alone what a ChoNetwork or a
// person made, and one that something else changes each time chorister writes it: write
// tries that one again after a minute. With onlyClose it leaves everything that isn't a path, and the policy
// that cuts off an isolated domain: without that one, paths are open again.
func (r *ChoApplicationReconciler) pruneDomain(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, dns choristerv1alpha1.DNSSpec, databases compiler.Databases, metrics compiler.Metrics, onlyClose bool) error {
	namespace := app.Name + "-" + domain.Name
	wanted := map[string]*unstructured.Unstructured{}
	for _, object := range domainObjects(app, domain, neighbours, owners, dns, databases, metrics) {
		wanted[object.GetKind()+"/"+object.GetName()] = object
	}
	kinds := isolationKinds
	if onlyClose {
		kinds = pathKinds
	}
	var errs []error
	for _, gvk := range kinds {
		// Unstructured, to read from the API server: a cached list can miss a
		// policy that was just created, and that path would stay open.
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		err := r.List(ctx, list, client.InNamespace(namespace))
		if meta.IsNoMatchError(err) || errors.IsNotFound(err) {
			continue // The kind isn't installed, so there is nothing to delete.
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for i := range list.Items {
			object := &list.Items[i]
			if !isAsSeen(app.UID, ruleKey(object), networkRulesOf(app).Written[ruleKey(object)], object) {
				continue // Somebody changed it since inspect looked, and only the next inspect puts on record who and what, and puts it right.
			}
			if want := wanted[object.GetKind()+"/"+object.GetName()]; want != nil {
				if !slices.Contains(pathKinds, gvk) || triedAt(networkRulesOf(app), want) != nil {
					continue
				}
				if narrow := narrowed(object, want); narrow != nil {
					if !equality.Semantic.DeepEqual(object.Object["spec"], narrow.Object["spec"]) {
						narrow.SetResourceVersion(object.GetResourceVersion())
						err := writeOwn(app.UID, ruleKey(object), func() error { return placedFor(r.Client, app).Update(ctx, narrow) })
						if err == nil { // Not as declared yet, but nobody else may change that either.
							emptiedEntries.Store(entryKey{app.UID, ruleKey(object)}, narrowedEntry+ruleState(narrow))
						}
						errs = append(errs, err)
					}
					continue
				}
			} else if object.GetLabels()[labelManagedBy] != managedByApplication || onlyClose && object.GetName() == compiler.IsolatedPolicy {
				continue
			} else if want := wanted[object.GetKind()+"/"+compiler.WholeDomain(object.GetName())]; want != nil && onlyClose {
				// The one for the whole domain opens this too, but it can have to wait for the audit log.
				whole := forWholeDomain(object)
				if open := narrowed(whole, want); open != nil && equality.Semantic.DeepEqual(open.Object["spec"], whole.Object["spec"]) {
					continue
				}
			}
			var err error
			if _, isOurs := networkRulesOf(app).Written[ruleKey(object)]; isOurs {
				err = writeOwn(app.UID, ruleKey(object), func() error {
					_, err := takeAway(ctx, placedFor(r.Client, app), app.UID, object)
					return err
				})
			} else {
				err = client.IgnoreNotFound(placedFor(r.Client, app).Delete(ctx, object))
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			logf.FromContext(ctx).Info("Deleted what is no longer declared", "kind", object.GetKind(), "namespace", namespace, "name", object.GetName())
		}
	}
	return goerrors.Join(errs...)
}

// neighbours returns the other applications in the namespace of an application, by
// name. Links are looked up here only: otherwise anybody who may create an
// application called "bank" in some other namespace could speak for bank.
func (r *ChoApplicationReconciler) neighbours(ctx context.Context, app *choristerv1alpha1.ChoApplication) (map[string]*choristerv1alpha1.ChoApplication, error) {
	return neighboursOf(ctx, r.Client, app)
}

// neighboursOf returns the other applications in the namespace of app, each with what counts of it. One
// that has the name of another, for which a link was approved, isn't there until its own is approved.
func neighboursOf(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication) (map[string]*choristerv1alpha1.ChoApplication, error) {
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := c.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		return nil, err
	}
	others := make(map[string]*choristerv1alpha1.ChoApplication, len(list.Items))
	for i := range list.Items {
		if list.Items[i].Name != app.Name && opening.Agreed(app, &list.Items[i]) {
			others[list.Items[i].Name] = opening.InForce(&list.Items[i])
		}
	}
	return others, nil
}

// linkedApplications maps an application to those at the other end of its links,
// in both directions: each side writes the policy in its own namespace. On an
// update it is called for the old and the new object, so the target of a link
// that was just removed hears of it too.
func (r *ChoApplicationReconciler) linkedApplications(ctx context.Context, object client.Object) []reconcile.Request {
	app, ok := object.(*choristerv1alpha1.ChoApplication)
	if !ok {
		return nil
	}
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list applications for links")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items { // Also those where the link still waits: whether there is an application of this name matters to them.
		if other := &list.Items[i]; other.Name != app.Name && (opening.Names(app, other.Name) || opening.Names(other, app.Name)) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(other)})
		}
	}
	return requests
}

// applicationsOfRule maps a network policy to the applications it can matter to. Every
// application looks at the cluster-wide ones.
func (r *ChoApplicationReconciler) applicationsOfRule(ctx context.Context, object client.Object) []reconcile.Request {
	if object.GetNamespace() != "" {
		return r.applicationsOfNamespace(ctx, object)
	}
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list applications for a cluster-wide policy")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return requests
}

// applicationsOfNamespace maps a namespace to every application with a domain that
// has this name, and to those at the other end of their links. Both write policies
// that depend on who owns it. For an object in a namespace it does the same. The namespace of
// the monitoring stack concerns all applications: their components may let its collector in.
func (r *ChoApplicationReconciler) applicationsOfNamespace(ctx context.Context, object client.Object) []reconcile.Request {
	namespace := object.GetNamespace()
	if namespace == "" {
		namespace = object.GetName()
	}
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list applications for a namespace")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		app := &list.Items[i]
		if hasDomainIn(app, namespace) || object.GetNamespace() == "" && compiler.IsMonitoring(object) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			requests = append(requests, r.linkedApplications(ctx, app)...)
		}
	}
	return requests
}

func hasDomainIn(app *choristerv1alpha1.ChoApplication, namespace string) bool {
	return slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return app.Name+"-"+d.Name == namespace })
}

// applicationOfPod maps a pod of a domain to its application, and any other pod to nothing.
func (r *ChoApplicationReconciler) applicationOfPod(ctx context.Context, pod client.Object) []reconcile.Request {
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list applications for a pod")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if hasDomainIn(&list.Items[i], pod.GetNamespace()) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}

// linkCheckInterval is how soon to look again whether the target of a link is ready.
const linkCheckInterval = 5 * time.Second

// waitingLinks returns the paths that both applications declare, but whose target
// hasn't written its policy yet. The target does that in its own time: it can be
// waiting for the audit log, or fail.
func (r *ChoApplicationReconciler) waitingLinks(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, databases compiler.Databases) (map[string]bool, error) {
	waiting := map[string]bool{}
	app = opening.InForce(app)
	for _, link := range app.Spec.Links {
		for _, consumer := range link.Consumers {
			target := neighbours[link.Target]
			if owners == nil || compiler.LinkProblem(app, link, consumer, target, owners, databases) != "" {
				continue
			}
			// With this path as the only link, what the target has to write is its policy.
			from, to := app.DeepCopy(), target.DeepCopy()
			only := link
			only.Consumers = []string{consumer}
			from.Spec.Links, to.Spec.Links = []choristerv1alpha1.LinkSpec{only}, nil
			for _, policy := range compiler.CompileLinkPolicies(to, link.TargetDomain, map[string]*choristerv1alpha1.ChoApplication{app.Name: from}, owners, databases) {
				want := toUnstructured(policy)
				have := &unstructured.Unstructured{}
				have.SetGroupVersionKind(want.GroupVersionKind())
				err := r.Get(ctx, client.ObjectKeyFromObject(want), have)
				if err != nil && !errors.IsNotFound(err) && !meta.IsNoMatchError(err) {
					return waiting, err
				}
				var narrow *unstructured.Unstructured
				if err == nil {
					narrow = narrowed(have, want)
				}
				if narrow == nil || !equality.Semantic.DeepEqual(narrow.Object["spec"], want.Object["spec"]) {
					waiting[linkPath(link, consumer)] = true
				}
			}
		}
	}
	return waiting, nil
}

// reportPaths says in the conditions which links and which ways to data are open. failed tells that
// the policies may not be in place, so nothing counts as open. For waiting see waitingLinks.
func (r *ChoApplicationReconciler) reportPaths(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, failed bool) (databases compiler.Databases, waiting map[string]bool, err error) {
	databases, err = compiler.ReadDatabases(ctx, r.Client)
	if err != nil {
		owners = nil // Without the databases, nobody knows what is open either.
	} else {
		waiting, err = r.waitingLinks(ctx, app, neighbours, owners, databases)
	}
	failed = failed || err != nil
	setLinksCondition(app, neighbours, owners, databases, waiting, failed)
	setDataLinksCondition(app, neighbours, owners, databases, waiting, failed)
	return databases, waiting, err
}

// conditionDataLinks is there while a domain has a way to a database, cache or queue of another one.
const conditionDataLinks = "DataLinks"

// setDataLinksCondition says for each open way to data of another domain how a program gets in: which
// Secret has the login to a database, and that a cache or a queue asks for none. What is closed is in
// the conditions Valid and LinksReady.
func setDataLinksCondition(app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, databases compiler.Databases, waiting map[string]bool, failed bool) {
	counts := opening.InForce(app)
	condition := metav1.Condition{Type: conditionDataLinks, Status: metav1.ConditionTrue, Reason: "LoginReady", ObservedGeneration: app.Generation}
	waits, away := false, false
	var messages []string
	add := func(supplier *choristerv1alpha1.ChoApplication, consumer string, path compiler.Path) {
		if path.Kind == "" {
			return
		}
		from, to := app.Name+"-"+consumer, supplier.Name+"-"+path.Supplier
		for _, name := range path.Services {
			if path.Kind != compiler.KindDatabase {
				condition.Reason = "NoLogin"
			}
			host, needs := name, fmt.Sprintf("It asks for no login: every pod in %s can read and change everything in it", from)
			if path.Compute != "" {
				needs = fmt.Sprintf("It asks for no login: ChoCompute %s can read and change everything in it", path.Compute)
			}
			if path.Kind == compiler.KindDatabase {
				host = path.Supplier + "-" + name // The Service of StackGres.
				login := databases.LoginTo(to, name, compiler.Login{Application: app.Name, Domain: consumer}.User())
				rights := map[string]string{choristerv1alpha1.AccessRead: "only read", choristerv1alpha1.AccessWrite: "read, and add, change and delete rows"}
				if login == nil || !login.Admitted {
					waits = true
					needs = fmt.Sprintf("The way is closed until its login is ready: ChoDatabase %s in %s says what that waits for", name, to)
				} else if !login.Works {
					waits = true
					needs = fmt.Sprintf("Its login isn't ready yet: ChoDatabase %s in %s says what it waits for", name, to)
				} else {
					needs = redact.Sprintf("Secret %s in %s opens it as user %s, who can %s", login.Secret, from, login.User, rights[login.Access])
				}
				if state := supplier.Status.Databases[path.Supplier+"/"+name]; state.AwaySince != nil {
					away = true
					needs = fmt.Sprintf("Nobody can use the database now, since %s. %s", state.AwaySince.UTC().Format(time.RFC3339), needs)
				}
			}
			who := "Domain " + consumer
			if path.Compute != "" {
				who = path.Who(consumer)
			}
			messages = append(messages, redact.Sprintf("%s reaches %s %s at %s.%s.svc:%d. %s", who, path.Kind, name, host, to, path.Port, needs))
		}
	}
	if owners != nil {
		for _, path := range compiler.OpenPaths(counts, owners, databases) {
			add(app, path.Consumer, path)
		}
		for _, link := range counts.Spec.Links {
			for _, consumer := range link.Consumers {
				target := neighbours[link.Target]
				if waiting[linkPath(link, consumer)] || compiler.LinkProblem(counts, link, consumer, target, owners, databases) != "" {
					continue
				}
				paths, _ := compiler.LinkPaths(counts, link, target, databases)
				for _, path := range paths {
					add(target, consumer, path)
				}
			}
		}
	}
	switch {
	case len(messages) == 0 && (!failed || meta.FindStatusCondition(app.Status.Conditions, conditionDataLinks) == nil):
		meta.RemoveStatusCondition(&app.Status.Conditions, conditionDataLinks)
		return
	case waits && !failed:
		condition.Status, condition.Reason = metav1.ConditionFalse, "LoginNotReady"
	case away && !failed:
		condition.Status, condition.Reason = metav1.ConditionFalse, "DatabaseAway"
	case failed:
		condition.Status, condition.Reason = metav1.ConditionUnknown, reasonReconcileFailed
		messages = append([]string{"The last reconcile failed, see Ready, so these ways may not be open"}, messages...)
	}
	condition.Message = joinMessages(messages)
	setCondition(&app.Status.Conditions, condition)
}

func linkPath(link choristerv1alpha1.LinkSpec, consumer string) string {
	return fmt.Sprintf("link %q from %s to %s/%s:%d", link.Name, consumer, link.Target, link.TargetDomain, link.Port)
}

// setLinksCondition says for each link whether it is open, and if not, what to do.
// waiting comes from waitingLinks. failed tells that the policies may not be in place,
// so no link counts as open.
func setLinksCondition(app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, databases compiler.Databases, waiting map[string]bool, failed bool) {
	counts := opening.InForce(app)
	if len(counts.Spec.Links) == 0 {
		meta.RemoveStatusCondition(&app.Status.Conditions, "LinksReady")
		return
	}
	condition := metav1.Condition{
		Type:               "LinksReady",
		Status:             metav1.ConditionTrue,
		Reason:             "Open",
		ObservedGeneration: app.Generation,
	}
	var first, closed, open []string
	if failed {
		condition.Status, condition.Reason = metav1.ConditionUnknown, reasonReconcileFailed
		first = []string{"The last reconcile failed, see Ready, so what is said here about links may not be true yet"}
	}
	links := counts.Spec.Links
	if owners == nil {
		links = nil // Nobody knows who owns what, and every link depends on that.
	}
	for _, link := range links {
		for _, consumer := range link.Consumers {
			path := linkPath(link, consumer)
			problem := compiler.LinkProblem(counts, link, consumer, neighbours[link.Target], owners, databases)
			var not []string
			if problem == "" {
				var paths []compiler.Path
				paths, not = compiler.LinkPaths(counts, link, neighbours[link.Target], databases)
				opens := false
				for _, p := range paths {
					admitted, waits := databases.Admitted(p, neighbours[link.Target], compiler.Login{Application: app.Name, Domain: consumer})
					opens = opens || len(admitted.Services) > 0
					for _, name := range waits {
						not = append(not, fmt.Sprintf("the way to ChoDatabase %s opens when %s.%s has its login there", name, app.Name, consumer))
					}
				}
				if !opens {
					problem = redact.Join(not, ", ")
				}
			}
			switch {
			case problem != "":
				condition.Status, condition.Reason = metav1.ConditionFalse, "Closed"
				closed = append(closed, path+" is closed: "+problem)
			case waiting[path]:
				condition.Status, condition.Reason = metav1.ConditionFalse, "Closed"
				closed = append(closed, fmt.Sprintf("%s is closed: waiting for application %q to open its side, see its status", path, link.Target))
			case link.RateLimit != nil || link.CircuitBreaker != nil:
				open = append(open, path+" is open, but its rateLimit and circuitBreaker are not enforced")
			default:
				open = append(open, path+" is open")
			}
			if problem != "" {
				continue
			}
			if len(not) > 0 {
				condition.Status, condition.Reason = metav1.ConditionFalse, "Closed"
				closed = append(closed, path+" is not fully open: "+redact.Join(not, ", "))
			}
		}
	}
	// Closed links are what somebody has to act on, so they come first.
	condition.Message = joinMessages(slices.Concat(first, closed, open))
	setCondition(&app.Status.Conditions, condition)
}

// notRecorded reports what couldn't be closed when the audit log is down too. The
// next attempt closes it, but nobody can tell when that is.
func (r *ChoApplicationReconciler) notRecorded(ctx context.Context, app *choristerv1alpha1.ChoApplication, closeErr, auditErr error) error {
	if closeErr == nil {
		return auditErr
	}
	// writeAudit has saved a copy of its own.
	if err := r.Get(ctx, client.ObjectKeyFromObject(app), app); err != nil {
		return goerrors.Join(closeErr, auditErr, err)
	}
	r.reportFailure(ctx, app, closeErr)
	return goerrors.Join(closeErr, auditErr)
}

// reasonReconcileFailed says that the last round ended in an error.
const reasonReconcileFailed = "ReconcileFailed"

// reasonNoLastBackup says that something waits, because production data would be gone for good.
const reasonNoLastBackup = "NoLastBackup"

// reportFailure sets Ready to False when a reconcile ends in an error.
func (r *ChoApplicationReconciler) reportFailure(ctx context.Context, app *choristerv1alpha1.ChoApplication, err error) {
	if err == nil || errors.IsConflict(err) {
		return // A conflict means somebody else changed the object; the retry sorts it out.
	}
	if waits := (*auditWriteError)(nil); goerrors.As(err, &waits) {
		r.reportWaitingLinks(ctx, app) // writeAudit has reported the rest.
		return
	}
	reason := reasonReconcileFailed
	if ownership.IsRefused(err) {
		reason = reasonNamespaceRefused
	}
	if unsaved := (*lastbackup.Error)(nil); goerrors.As(err, &unsaved) {
		reason = reasonNoLastBackup
	}
	setCondition(&app.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            err.Error(),
		ObservedGeneration: app.Generation,
	})
	if updateErr := r.Status().Update(ctx, app); updateErr != nil {
		logf.FromContext(ctx).Error(updateErr, "Failed to report the error in the status")
	}
}

// reportWaitingLinks updates LinksReady when a reconcile stops because the audit log
// is down. Paths have been closed by then, and a link must not be called open that
// isn't. writeAudit has saved a copy of its own, so this starts from the saved one.
func (r *ChoApplicationReconciler) reportWaitingLinks(ctx context.Context, app *choristerv1alpha1.ChoApplication) {
	log := logf.FromContext(ctx)
	fresh := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(app), fresh); err != nil {
		log.Error(err, "Failed to read ChoApplication to report its links")
		return
	}
	neighbours, err := r.neighbours(ctx, fresh)
	var owners ownership.Owners
	if err == nil {
		owners, err = ownership.ListOwners(ctx, r.Client)
	}
	before := fresh.DeepCopy()
	_, _, pathsErr := r.reportPaths(ctx, fresh, neighbours, owners, true)
	if err = goerrors.Join(err, pathsErr); err != nil {
		log.Error(err, "Failed to look up the links of ChoApplication")
	}
	if equality.Semantic.DeepEqual(before.Status, fresh.Status) {
		return
	}
	if err := r.Status().Update(ctx, fresh); err != nil {
		log.Error(err, "Failed to report the links of ChoApplication")
	}
}

// ensureIsolatedNamespace creates the namespace of a claim of obj, or puts back labels that
// are missing or changed. The Pod Security labels matter for the network as well: a
// pod on the network of its node is outside the reach of every network policy.
func ensureIsolatedNamespace(ctx context.Context, home, target client.Client, obj client.Object, claim ownership.Claim) error {
	desired := maps.Clone(claim.Labels)
	for _, mode := range []string{"enforce", "audit", "warn"} {
		desired[podSecurityKey+mode] = "restricted" // whatever the application says
		// An older version has fewer rules, and without one the settings of the API server decide.
		desired[podSecurityKey+mode+"-version"] = "latest"
	}

	ns := &corev1.Namespace{}
	if err := target.Get(ctx, types.NamespacedName{Name: claim.Namespace}, ns); errors.IsNotFound(err) {
		if err := claim.Check(nil); err != nil {
			return err
		}
		// Whoever deletes a namespace leaves DomainNamespaceGone or SandboxNamespaceGone, and all in it goes too.
		forgetObjects(obj, func(kind, namespace, name string) bool {
			return namespace == claim.Namespace || kind == kindNamespace && name == claim.Namespace
		})
	} else if err != nil {
		return err
	} else if err := claim.Check(ns); err != nil {
		return err
	}
	return putRight(ctx, home, target, obj, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: claim.Namespace, UID: ns.UID, Labels: desired, Annotations: map[string]string{ownership.Annotation: claim.Owner},
	}})
}

// hostNetworkPods lists the pods in a namespace that no network policy can hold.
func hostNetworkPods(ctx context.Context, c client.Client, namespace string) ([]string, error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	var names []string
	for i := range pods.Items {
		if pods.Items[i].Spec.HostNetwork {
			names = append(names, pods.Items[i].Name)
		}
	}
	return names, nil
}
