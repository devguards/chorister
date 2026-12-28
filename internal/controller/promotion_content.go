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
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/registry"
	"github.com/chorister-dev/chorister/internal/validation"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// promotionContent is what a promotion copies: the resources of a sandbox, read
// once. The hash, the scan, the copy and the archiving all work on the same
// objects in memory, so that nothing can change between the check and the copy.
type promotionContent []promotedResource

type promotedResource struct {
	kind   string
	object client.Object
}

// promotedKinds are the kinds that a promotion copies, in the order of copying.
var promotedKinds = []struct {
	kind string
	list func() client.ObjectList
}{
	{"ChoCompute", func() client.ObjectList { return &choristerv1alpha1.ChoComputeList{} }},
	{"ChoDatabase", func() client.ObjectList { return &choristerv1alpha1.ChoDatabaseList{} }},
	{"ChoQueue", func() client.ObjectList { return &choristerv1alpha1.ChoQueueList{} }},
	{kindCache, func() client.ObjectList { return &choristerv1alpha1.ChoCacheList{} }},
	{kindNetwork, func() client.ObjectList { return &choristerv1alpha1.ChoNetworkList{} }},
	{"ChoStorage", func() client.ObjectList { return &choristerv1alpha1.ChoStorageList{} }},
}

// readPromotionContent reads what the sandbox in namespace holds.
func readPromotionContent(ctx context.Context, c client.Reader, namespace string) (promotionContent, error) {
	var content promotionContent
	for _, k := range promotedKinds {
		list := k.list()
		if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
			return nil, fmt.Errorf("listing sandbox %ss: %w", k.kind, err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return nil, fmt.Errorf("listing sandbox %ss: %w", k.kind, err)
		}
		for _, item := range items {
			content = append(content, promotedResource{k.kind, item.(client.Object)})
		}
	}
	return content, nil
}

// checkPlace refuses content with a component that names another application or domain than the one
// that it is for. Its approvers aren't those of that application, and chorister would go by the name in
// production, for instance when it looks for the backup that a database begins with.
func (content promotionContent) checkPlace(place ownership.Place) error {
	for _, r := range content {
		if err := place.Check(r.object); err != nil {
			return fmt.Errorf("the sandbox can't be promoted because of %s %s: %w", r.kind, r.object.GetName(), err)
		}
	}
	return nil
}

// cantReplace says which component in production content would have to give another application or domain, or nothing. The API server takes
// no change of these two, so copying would stop there, with what came before it in production already.
func (content promotionContent) cantReplace(production promotionContent) string {
	for _, r := range production {
		one, named := content.get(r.kind, r.object.GetName()), ownership.Named(r.object)
		if one != nil && ownership.Named(one) != named {
			return fmt.Sprintf("%s %s in production names domain %q of application %q, and nobody can change that. Give yours another name in the sandbox, "+
				"or take it out there, and make a new request. That promotion deletes or archives the one in production", r.kind, r.object.GetName(), named.Domain, named.Application)
		}
	}
	return ""
}

// summary is what approvers and the audit log get to see. The hash covers
// everything copyTo writes.
func (content promotionContent) summary() (*choristerv1alpha1.PromotionContent, error) {
	s := &choristerv1alpha1.PromotionContent{}
	byKey := map[string]hashedResource{} // Marshal sorts the keys, and a list from the cache has no order
	for _, r := range content {
		_, image := promotedSpec(r.object)
		name := r.object.GetName()
		one := r.withoutDefaults()
		byKey[r.kind+"/"+name] = one
		hash, err := contentHash(one)
		if err != nil {
			return nil, err
		}
		s.Resources = append(s.Resources, choristerv1alpha1.PromotedResource{Kind: r.kind, Name: name, Image: registry.WithoutLogin(image), Hash: hash})
	}
	var err error
	s.Hash, err = contentHash(byKey)
	return s, err
}

// hashedResource is what a promotion copies of a resource.
type hashedResource struct {
	Kind   string            `json:"kind"`
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Spec   any               `json:"spec"`
}

func (r promotedResource) hashed() hashedResource {
	spec, _ := promotedSpec(r.object)
	return hashedResource{r.kind, r.object.GetName(), r.object.GetLabels(), spec}
}

// withoutDefaults is what the hash of a resource covers. Only so it is the same in the next
// version of chorister, see specWithoutDefaults: what is approved stays approved, and what a
// promotion put into production goes on being that.
func (r promotedResource) withoutDefaults() hashedResource {
	one := r.hashed()
	one.Spec = specWithoutDefaults(r.object)
	return one
}

// maxChangesLen limits the texts of all changes in a request, which the API server has to store.
const maxChangesLen = 256 << 10

// changes says what copyTo changes in production, for the approvers. It compares all that the
// hash covers, so that a new field shows up without anybody thinking of it here.
func (content promotionContent) changes(production promotionContent, pr *choristerv1alpha1.ChoPromotionRequest) ([]choristerv1alpha1.ComponentChange, error) {
	var changes []choristerv1alpha1.ComponentChange
	room := maxChangesLen
	for _, r := range content {
		change := choristerv1alpha1.ComponentChange{Kind: r.kind, Name: r.object.GetName()}
		after := r.hashed()
		var before any
		if there := production.get(r.kind, change.Name); there != nil {
			old := promotedResource{r.kind, there}
			hash, err := contentHash(old.withoutDefaults())
			if err != nil {
				return nil, err
			}
			l := lifecycleOf(there)
			change.Replaces, change.Archived = hash, l != nil && l.archived()
			if wanted, err := contentHash(r.withoutDefaults()); err != nil {
				return nil, err
			} else if wanted == hash && !change.Archived {
				continue
			}
			before = old.hashed()
		}
		fields, err := diff.Fields(before, after)
		if err != nil {
			return nil, err
		}
		isRestore := func(path string) bool {
			path = strings.TrimPrefix(path, "spec.")
			return r.kind == kindDatabase && (path == choristerv1alpha1.RestoreFromPath || path == choristerv1alpha1.RestoreTimePath)
		}
		// The backup that production begins with comes first. Anybody can make up any number of labels, so they come after what runs.
		place := func(f choristerv1alpha1.FieldChange) int {
			switch {
			case isRestore(f.Path):
				return 0
			case strings.HasPrefix(f.Path, "labels"):
				return 2
			}
			return 1
		}
		slices.SortStableFunc(fields, func(a, b choristerv1alpha1.FieldChange) int { return place(a) - place(b) })
		for _, field := range fields {
			field.Path = strings.TrimPrefix(field.Path, "spec.")
			if before == nil && (field.Path == "kind" || field.Path == "name" ||
				field.Path == "application" && field.To == strconv.Quote(pr.Spec.Application) ||
				field.Path == "domain" && field.To == strconv.Quote(pr.Spec.Domain)) {
				continue // The request says that already.
			}
			if room -= len(field.Path) + len(field.From) + len(field.To); room < 0 && !isRestore(field.Path) {
				change.NotShown++
				continue
			}
			change.Fields = append(change.Fields, field)
		}
		changes = append(changes, change)
	}
	slices.SortFunc(changes, func(a, b choristerv1alpha1.ComponentChange) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name))
	})
	return changes, nil
}

// unseen returns what copyTo would replace now although the approvers saw changes to something
// else: another promotion or an administrator changed it after the request.
func (content promotionContent) unseen(production promotionContent, shown *choristerv1alpha1.PromotionContent) ([]string, error) {
	var unseen []string
	for _, r := range content {
		there := production.get(r.kind, r.object.GetName())
		if there == nil {
			continue // Nothing is replaced: it gets what was there before, with the changes they saw.
		}
		now, err := contentHash(promotedResource{r.kind, there}.withoutDefaults())
		if err != nil {
			return nil, err
		}
		wanted, err := contentHash(r.withoutDefaults())
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(shown.Changes, func(c choristerv1alpha1.ComponentChange) bool {
			return c.Kind == r.kind && c.Name == r.object.GetName()
		})
		if now != wanted && (i < 0 || shown.Changes[i].Replaces != now) {
			unseen = append(unseen, r.kind+"/"+r.object.GetName())
		}
	}
	slices.Sort(unseen)
	return unseen, nil
}

// networks returns the ChoNetworks in content.
func (content promotionContent) networks() (networks []choristerv1alpha1.ChoNetwork) {
	for _, r := range content {
		if network, ok := r.object.(*choristerv1alpha1.ChoNetwork); ok {
			networks = append(networks, *network)
		}
	}
	return networks
}

// samePath says which path two ChoNetworks would have in production, or nothing. Those that production has, and that
// the approvers don't see going away, stay there. chorister publishes such a path for one of them only.
func (content promotionContent) samePath(production promotionContent, shown *choristerv1alpha1.PromotionContent) string {
	networks := content.networks()
	for i := range networks {
		for j := range networks[:i] {
			if paths := compiler.SharedPaths(&networks[j], &networks[i]); len(paths) > 0 {
				return redact.Sprintf("the ChoNetworks %s and %s both declare %s, and only one of them can answer there. Take it out of one of them in the sandbox",
					networks[j].Name, networks[i].Name, opening.Some(paths, ", "))
			}
		}
		for _, there := range content.leftovers(production).networks() {
			if shown.WillRemove(kindNetwork, there.Name) {
				continue
			}
			mine := networks[i].DeepCopy()
			mine.Namespace = there.Namespace
			if paths := compiler.SharedPaths(mine, &there); len(paths) > 0 {
				return redact.Sprintf("ChoNetwork %s declares %s, and ChoNetwork %s, which came into production after this request, does so too. Only one of them can answer there. See why it is there",
					mine.Name, opening.Some(paths, ", "), there.Name)
			}
		}
	}
	return ""
}

// wrongPort says which ChoNetwork publishes a port that its program doesn't have, or nothing.
func (content promotionContent) wrongPort() string {
	for _, network := range content.networks() {
		for _, r := range content {
			if compute, ok := r.object.(*choristerv1alpha1.ChoCompute); ok && compute.Name == network.Name {
				if wrong := compiler.WrongPort(&network, compute); wrong != "" {
					return wrong
				}
			}
		}
	}
	return ""
}

// closedPaths says which paths stay closed though the promotion brings their ChoNetwork into production. A path that
// another one opens isn't among them.
func (content promotionContent) closedPaths() (warnings []string) {
	networks := content.networks()
	for i := range networks {
		elsewhere := make([]string, 0, len(networks))
		for j := range networks {
			elsewhere = append(elsewhere, compiler.SharedPaths(&networks[i], &networks[j])...)
		}
		if closed := staysClosed(&networks[i], networks, elsewhere...); closed != "" {
			warnings = append(warnings, redact.Sprintf("ChoNetwork/%s: these paths stay closed to the internet also after the promotion. %s", networks[i].Name, closed))
		}
	}
	slices.Sort(warnings)
	return warnings
}

// withoutSecrets says which Secrets and keys that a program names aren't in production. The promotion would wait for them,
// and fail in the end, unless only the runs of a cronjob need them. It only speaks of what the program names. One that is there and that the program may not have counts as
// missing, or whoever asks for a promotion could find out by guessing that it is there. The login or the address of
// something in chorister comes by itself.
func (content promotionContent) withoutSecrets(ctx context.Context, target client.Client, app *choristerv1alpha1.ChoApplication, namespace string) (warnings []string, err error) {
	if err := ownership.RequireOwner(ctx, target, namespace, ownership.ApplicationOwner(app)); ownership.IsRefused(err) {
		return nil, nil // It isn't there, or belongs to somebody else. Then the promotion fails anyway.
	} else if err != nil {
		return nil, err
	}
	secrets := map[string]*corev1.Secret{} // nil for one that isn't there
	for _, compute := range content.computes() {
		for _, env := range compute.Spec.Env {
			if env.ValueFrom == nil || env.ValueFrom.SecretKeyRef == nil {
				continue
			}
			ref := env.ValueFrom.SecretKeyRef
			if ptr.Deref(ref.Optional, false) || validation.IsLogin(compute.Spec.Domain, ref.Name) || validation.CheckSecretName(compute.Spec.Domain, ref.Name) != nil {
				continue
			}
			secret, looked := secrets[ref.Name]
			if !looked {
				found := &corev1.Secret{}
				if err := liveGet(ctx, target, client.ObjectKey{Namespace: namespace, Name: ref.Name}, found); err == nil {
					if validation.CheckSecret(compute.Spec.Domain, found) == nil {
						secret = found
					}
				} else if !apierrors.IsNotFound(err) {
					warnings = append(warnings, redact.Sprintf("ChoCompute %s names Secret %s, and chorister couldn't look whether production has it: %s", compute.Name, ref.Name, apierrors.ReasonForError(err)))
					continue
				}
				secrets[ref.Name] = secret
			}
			needs := redact.Sprintf("ChoCompute %s needs Secret %s with the key %s, and production had none of that name that it may use", compute.Name, ref.Name, strconv.Quote(ref.Key))
			if secret != nil {
				if _, has := secret.Data[ref.Key]; has {
					continue
				}
				needs = redact.Sprintf("ChoCompute %s needs the key %s in Secret %s, and production had that Secret without this key", compute.Name, strconv.Quote(ref.Key), ref.Name)
			}
			then := "the program can't start there, and the promotion waits and then fails"
			if compute.Spec.Variant == "cronjob" { // Nobody waits for its runs.
				then = "its runs can't start there, and the promotion doesn't wait for that"
			}
			warnings = append(warnings, needs+redact.Sprintf(" when this was asked for. Until an administrator adds it in %s, %s", namespace, then))
		}
	}
	return warnings, nil
}

func contentHash(content any) (string, error) {
	data, err := json.Marshal(content)
	if err != nil {
		return "", fmt.Errorf("hash resources: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// leftovers returns the computes and networks among the resources in production that
// aren't in content. They hold no data, so a promotion deletes them.
func (content promotionContent) leftovers(production promotionContent) promotionContent {
	var left promotionContent
	for _, r := range production {
		if (r.kind == "ChoCompute" || r.kind == kindNetwork) && !content.names(r.kind)[r.object.GetName()] {
			left = append(left, r)
		}
	}
	return left
}

// orphans returns what holds data in production, isn't archived yet and isn't in content.
func (content promotionContent) orphans(production promotionContent) promotionContent {
	var orphans promotionContent
	for _, r := range production {
		if l := lifecycleOf(r.object); l != nil && !l.archived() && !content.names(r.kind)[r.object.GetName()] {
			orphans = append(orphans, r)
		}
	}
	return orphans
}

// archiveOrphans archives in production what the approvers saw that the promotion archives,
// and keeps it at least as long as they saw.
func (content promotionContent) archiveOrphans(ctx context.Context, target client.Client, namespace string, pr *choristerv1alpha1.ChoPromotionRequest, app *choristerv1alpha1.ChoApplication, goOn func() error) error {
	production, err := readPromotionContent(ctx, target, namespace)
	if err != nil {
		return err
	}
	for _, r := range content.orphans(production) {
		announced := pr.Status.Content.WillArchive(r.kind, r.object.GetName())
		if announced == nil {
			continue
		}
		if err := goOn(); err != nil {
			return err
		}
		if says := replacing(r.object); says != "" { // since asRead looked
			return apierrors.NewConflict(schema.GroupResource{Group: choristerv1alpha1.GroupVersion.Group, Resource: r.kind}, r.object.GetName(), errors.New(says))
		}
		now := metav1.Now()
		until := metav1.NewTime(now.Add(archiveRetention(app)))
		if shown := announced.DeletableAfter; shown != nil && until.Before(shown) {
			until = *shown
		}
		// The claims that it left behind earlier go with it, so not before their own time.
		for _, volume := range app.Status.Volumes {
			if volume.Component == r.kind+"/"+namespace+"/"+r.object.GetName() && until.Before(volume.DeletableAfter) {
				until = *volume.DeletableAfter
			}
		}
		l := lifecycleOf(r.object)
		*l.state, *l.archivedAt, *l.deletableAfter, *l.ready = lifecycleArchived, &now, &until, false
		setCondition(l.conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionFalse,
			Reason:  lifecycleArchived,
			Message: "Resource archived during promotion (removed from sandbox DSL)",
		})
		if err := target.Status().Update(ctx, r.object); err != nil {
			return fmt.Errorf("%s %s: %w", r.kind, r.object.GetName(), err)
		}
		logf.FromContext(ctx).Info("Archived resource", "kind", r.kind, "name", r.object.GetName(), "namespace", namespace)
	}
	return nil
}

// archived returns what is archived in production.
func (production promotionContent) archived() []choristerv1alpha1.ArchivedResource {
	var archived []choristerv1alpha1.ArchivedResource
	for _, r := range production {
		if l := lifecycleOf(r.object); l != nil && l.archived() {
			archived = append(archived, choristerv1alpha1.ArchivedResource{Kind: r.kind, Name: r.object.GetName(), DeletableAfter: *l.deletableAfter})
		}
	}
	return archived
}

// usesArchived says which computes use something that production doesn't have any more after
// the promotion: archived already, or archived by the promotion. shown is what the approvers
// see. Only that is archived and removed, so other computes in production stay there. others
// are the domains that may use this one. They count for what the promotion archives, not for
// what is archived already: that would stop every later promotion of this domain.
func (content promotionContent) usesArchived(production promotionContent, shown *choristerv1alpha1.PromotionContent, others []consumer) []string {
	promoted := content.computes()
	staying := slices.DeleteFunc(content.leftovers(production).computes(), func(c choristerv1alpha1.ChoCompute) bool {
		return shown.WillRemove("ChoCompute", c.Name)
	})
	var uses []string
	for _, r := range production {
		l := lifecycleOf(r.object)
		if l == nil || content.names(r.kind)[r.object.GetName()] {
			continue
		}
		computes, why := promoted, "that is archived"
		if !l.archived() {
			if shown.WillArchive(r.kind, r.object.GetName()) == nil {
				continue
			}
			computes, why = slices.Concat(promoted, staying), "this promotion archives that"
			for _, other := range others {
				for _, use := range other.uses(r) {
					uses = append(uses, use+", and "+why)
				}
			}
		}
		for _, compute := range computes {
			if where := refersTo(&compute, r); where != "" {
				uses = append(uses, fmt.Sprintf("ChoCompute %s uses %s %s in its %s, and %s", compute.Name, r.kind, r.object.GetName(), where, why))
			}
		}
	}
	slices.Sort(uses)
	return slices.Compact(uses) // A consumer is there once for each of its paths.
}

// refersTo returns where compute names the Secret or the address of r, or nothing. An address
// that comes from somewhere else, such as a ConfigMap or the image, can't be seen here.
// Nothing can name a ChoStorage: chorister mounts none and writes no Secret for it.
func refersTo(compute *choristerv1alpha1.ChoCompute, r promotedResource) string {
	domain, ok := servingDomain(r)
	if !ok {
		return ""
	}
	name := r.object.GetName()
	secret := fmt.Sprintf("%s--%s--%s-credentials", domain, strings.ToLower(strings.TrimPrefix(r.kind, "Cho")), name)
	// A name can be any word, so it only counts where a host stands: with a port, with the
	// namespace, in a URL, or after something like HOST=.
	host := hostPattern(domain, name)
	return whereNamed(compute, regexp.MustCompile(`(^|[^\w.-])`+host+`(:\d|\.`+regexp.QuoteMeta(r.object.GetNamespace())+`([^\w-]|$))`+
		`|(//|@|(?i:host|addr|ur[il]|server|endpoint|broker|dsn)[^=\s]*=)`+host+`([/?,]|$)`), secret)
}

// refersFromOutside is refersTo for a compute in the namespace of another domain. From there,
// only an address with the namespace leads to r: without one it is something of its own.
func refersFromOutside(compute *choristerv1alpha1.ChoCompute, r promotedResource) string {
	domain, ok := servingDomain(r)
	if !ok {
		return ""
	}
	return whereNamed(compute, regexp.MustCompile(`(^|[^\w.-])`+hostPattern(domain, r.object.GetName())+
		`\.`+regexp.QuoteMeta(r.object.GetNamespace())+`([^\w-]|$)`), "")
}

// servingDomain returns the domain of something that computes speak to and that holds data.
func servingDomain(r promotedResource) (domain string, ok bool) {
	switch o := r.object.(type) {
	case *choristerv1alpha1.ChoDatabase:
		return o.Spec.Domain, true
	case *choristerv1alpha1.ChoQueue:
		return o.Spec.Domain, true
	case *choristerv1alpha1.ChoCache:
		return o.Spec.Domain, true
	}
	return "", false
}

// hostPattern matches the names of the services. StackGres calls its own after the domain
// and the database.
func hostPattern(domain, name string) string {
	return fmt.Sprintf(`(%s-)?%s(-headless|-replicas)?`, regexp.QuoteMeta(domain), regexp.QuoteMeta(name))
}

// whereNamed returns where compute names the Secret, if there is one, or the address.
func whereNamed(compute *choristerv1alpha1.ChoCompute, address *regexp.Regexp, secret string) string {
	for _, env := range compute.Spec.Env {
		if address.MatchString(env.Name+"="+env.Value) ||
			secret != "" && env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil && env.ValueFrom.SecretKeyRef.Name == secret {
			return "variable " + env.Name
		}
	}
	if slices.ContainsFunc(compute.Spec.Command, address.MatchString) {
		return "command"
	}
	if slices.ContainsFunc(compute.Spec.Args, address.MatchString) {
		return "args"
	}
	return ""
}

// removeOld deletes from production what goes, see goingOut. A path goes before its program, and a program stays if its
// path does, so that nobody gets errors from a path without a program. If one can't be deleted, the others go anyway.
func removeOld(ctx context.Context, target client.Client, goes promotionContent, pr *choristerv1alpha1.ChoPromotionRequest, goOn func() error) error {
	var failed []string
	kept := map[string]bool{} // the names of the ChoNetworks that stay
	remove := func(r promotedResource) error {
		if r.kind == kindNetwork && r.object.GetDeletionTimestamp() == nil {
			before := r.object.DeepCopyObject().(client.Object)
			notePromotion(r.object, pr, true)
			// The note is about this version of it. If there is a later one, copying starts over with that.
			patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
			if err := target.Patch(ctx, r.object, patch); client.IgnoreNotFound(err) != nil {
				return err
			}
		}
		return client.IgnoreNotFound(target.Delete(ctx, r.object))
	}
	for _, networks := range []bool{true, false} {
		for _, r := range goes {
			name := r.object.GetName()
			if (r.kind == kindNetwork) != networks || kept[name] {
				continue
			}
			if err := goOn(); err != nil {
				return err
			}
			if err := remove(r); apierrors.IsConflict(err) {
				return fmt.Errorf("%s %s: %w", r.kind, name, err)
			} else if err != nil {
				failed = append(failed, redact.Sprintf("%s %s: %v", r.kind, name, err))
				kept[name] = networks
			}
		}
	}
	if len(failed) > 0 {
		return errors.New(redact.Join(failed, "; "))
	}
	return nil
}

// promotionAnnotation says, on a ChoNetwork in production, which promotion last changed its
// spec or deleted it, and who was behind that. To the webhook it was the controller.
const promotionAnnotation = "chorister.dev/promotion"

// The fields of that note besides the names. Without noteSeal, somebody could write there, while the webhooks are off, that
// another person asked for a change of the network. The others say which change it is, so that an old note, or the
// one that is still there from the last promotion, doesn't name people for what somebody else did later.
const (
	noteSeal       = "seal"
	noteAt         = "at"
	noteUID        = "uid"        // empty for a new network: the API server gives it one only afterwards
	noteGeneration = "generation" // that the change gives it
	noteSpec       = "spec"       // the hash of what a new one has, instead of the UID
	noteDeletes    = "deletes"
)

func promotionNoteParts(obj client.Object, note map[string]string) vouch.Parts {
	return vouch.Parts{
		{"promotion of a network", obj.GetNamespace(), obj.GetName(), note["promotion"], note["requestedBy"], note["approvedBy"]},
		{note[noteAt], note[noteUID], note[noteGeneration], note[noteSpec], note[noteDeletes]},
	}
}

// notePromotion notes on obj that pr changes its spec to what it has now, or deletes it.
func notePromotion(obj client.Object, pr *choristerv1alpha1.ChoPromotionRequest, deletes bool) {
	approvers := make([]string, 0, len(pr.Status.Approvals))
	for _, a := range pr.Status.Approvals {
		if approval.OfLater(pr, a) {
			continue // It didn't count.
		}
		approvers = append(approvers, a.Approver)
	}
	fields := map[string]string{"promotion": pr.Namespace + "/" + pr.Name, "requestedBy": approval.Requester(pr), "approvedBy": redact.Join(approvers, ", "),
		noteAt: time.Now().UTC().Format(time.RFC3339)}
	generation := obj.GetGeneration()
	if deletes {
		fields[noteDeletes] = "true"
	} else {
		generation++
	}
	fields[noteGeneration] = strconv.FormatInt(generation, 10)
	if fields[noteUID] = string(obj.GetUID()); fields[noteUID] == "" {
		fields[noteSpec] = specHash(obj)
	}
	fields[noteSeal] = vouch.Seal(promotionNoteParts(obj, fields))
	note, _ := json.Marshal(fields) // texts can't fail
	annotations := maps.Clone(obj.GetAnnotations())
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[promotionAnnotation] = string(note)
	obj.SetAnnotations(annotations)
}

func specHash(obj client.Object) string {
	hash, _ := contentHash(specWithoutDefaults(obj)) // plain values can't fail
	return hash
}

// aboutAnotherChange says why a note with a good seal isn't about the last change of obj, or its deletion if it is
// being deleted. Without a reason it returns "".
func aboutAnotherChange(obj client.Object, note map[string]string) string {
	at, err := time.Parse(time.RFC3339, note[noteAt])
	if err != nil {
		return "it is from an earlier version of chorister, which didn't note which change it was about. So it may be about an earlier one"
	}
	deleted := obj.GetDeletionTimestamp()
	fits := note[noteGeneration] == strconv.FormatInt(editedGeneration(obj), 10) && (note[noteDeletes] != "") == (deleted != nil)
	if note[noteUID] == "" {
		fits = fits && opening.Created(obj, at) && note[noteSpec] == specHash(obj)
	} else {
		fits = fits && note[noteUID] == string(obj.GetUID())
	}
	if deleted != nil {
		fits = fits && deleted.Sub(at).Abs() <= maxDeletionTime
	}
	if fits {
		return ""
	}
	return "it is about another change. Each promotion that changes or deletes a ChoNetwork leaves a new note. So look at who has the " +
		"account of chorister's controller, unless another promotion changed the ChoNetwork again before this was in the log"
}

// addPromotion adds to the details of an event about obj the promotion that caused it. In
// a sandbox anybody can write the annotation, so it only counts for what the webhook saw
// the controller do: that changes and deletes components for promotions only.
func addPromotion(obj client.Object, actor string, details map[string]string) {
	note := map[string]string{}
	if actor != auditActorController || json.Unmarshal([]byte(obj.GetAnnotations()[promotionAnnotation]), &note) != nil {
		return
	}
	seal, parts := note[noteSeal], promotionNoteParts(obj, note)
	why := ""
	if vouch.Good(seal, parts) {
		why = aboutAnotherChange(obj, note)
	} else {
		why = vouch.NoSeal(time.Now(), seal, parts)
	}
	if why != "" {
		details[claimedDetail] = redact.Sprintf("promotion %s, requested by %s, approved by %s", note["promotion"], note["requestedBy"], note["approvedBy"])
		details["promotionUnknown"] = "there is a note about the promotion, but " + why
		note = map[string]string{"promotion": auditActorUnknown, "requestedBy": auditActorUnknown, "approvedBy": auditActorUnknown}
	}
	for _, name := range []string{"promotion", "requestedBy", "approvedBy"} {
		details[name] = note[name]
	}
}

// promotedSpec returns the spec of a promoted resource and the image it runs.
func promotedSpec(obj client.Object) (spec any, image string) {
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoCompute:
		return o.Spec, o.Spec.Image
	case *choristerv1alpha1.ChoDatabase:
		return o.Spec, ""
	case *choristerv1alpha1.ChoQueue:
		return o.Spec, ""
	case *choristerv1alpha1.ChoCache:
		return o.Spec, ""
	case *choristerv1alpha1.ChoNetwork:
		return o.Spec, ""
	case *choristerv1alpha1.ChoStorage:
		return o.Spec, ""
	}
	panic(fmt.Sprintf("a promotion doesn't copy %T", obj))
}

// newPromoted returns an empty object of the type of src and a function that
// gives it the spec of src.
func newPromoted(src client.Object) (obj client.Object, setSpec func()) {
	switch s := src.(type) {
	case *choristerv1alpha1.ChoCompute:
		o := &choristerv1alpha1.ChoCompute{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoDatabase:
		o := &choristerv1alpha1.ChoDatabase{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoQueue:
		o := &choristerv1alpha1.ChoQueue{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoCache:
		o := &choristerv1alpha1.ChoCache{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoNetwork:
		o := &choristerv1alpha1.ChoNetwork{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoStorage:
		o := &choristerv1alpha1.ChoStorage{}
		return o, func() { o.Spec = s.Spec }
	}
	panic(fmt.Sprintf("a promotion doesn't copy %T", src))
}

// copyTo creates or updates every resource in namespace of the target cluster. It asks goOn before each.
func (content promotionContent) copyTo(ctx context.Context, target client.Client, namespace string, pr *choristerv1alpha1.ChoPromotionRequest, goOn func() error) error {
	for _, r := range content { // Before anything is copied.
		obj, _ := newPromoted(r.object)
		err := target.Get(ctx, client.ObjectKey{Namespace: namespace, Name: r.object.GetName()}, obj)
		if err == nil {
			err = cantComeBack(ctx, target, obj)
		}
		if client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	production, err := readPromotionContent(ctx, target, namespace)
	if err != nil {
		return err
	}
	if problem := content.cantReplace(production); problem != "" { // since the approvals
		return errors.New(problem)
	}
	gives, err := content.givesUp(ctx, target, namespace, production)
	if err != nil {
		return err
	}
	if err := content.asRead(ctx, target, pr, production, gives); err != nil {
		return err
	}
	for _, r := range content {
		if err := goOn(); err != nil {
			return err
		}
		obj, setSpec := newPromoted(r.object)
		err := target.Get(ctx, client.ObjectKey{Namespace: namespace, Name: r.object.GetName()}, obj)
		if client.IgnoreNotFound(err) != nil {
			return err
		}
		if obj.GetDeletionTimestamp() != nil {
			// It waits for the audit log or a backup. A new spec would go with it.
			return apierrors.NewConflict(schema.GroupResource{Group: choristerv1alpha1.GroupVersion.Group, Resource: r.kind},
				r.object.GetName(), errors.New("the one in production is still being deleted"))
		}
		before := obj.DeepCopyObject()
		db, _ := r.object.(*choristerv1alpha1.ChoDatabase)
		if there, ok := obj.(*choristerv1alpha1.ChoDatabase); ok {
			if another := anotherIsApproved(there, db); another != "" { // since asRead looked
				return apierrors.NewConflict(schema.GroupResource{Group: choristerv1alpha1.GroupVersion.Group, Resource: r.kind}, db.Name, errors.New(another))
			}
		}
		setSpec()
		if r.kind == kindNetwork && !equality.Semantic.DeepEqual(before, obj) {
			obj.SetNamespace(namespace) // A new one doesn't have them yet, and the note is for this one only.
			obj.SetName(r.object.GetName())
			notePromotion(obj, pr, false)
		}
		obj.SetLabels(r.object.GetLabels())
		// Only what the approvers saw. The rest stays, also if the machine went just now.
		one, begins := gives[r.object.GetName()]
		begins = begins && r.kind == kindDatabase && pr.Status.Content != nil && slices.Contains(pr.Status.Content.Warnings, one.says)
		if begins {
			obj.SetAnnotations(map[string]string{givesUpAnnotation: pr.Name + " " + strings.Join(one.uids, " ") + " " + beginsMark + howBegins(db), begunForAnnotation: nameFor(pr)})
		} else if r.kind == kindDatabase && !isReplaced(obj) && obj.GetAnnotations()[begunForAnnotation] != nameFor(pr) {
			// An earlier approval was for the spec before. If chorister deletes already, it has to finish.
			noted := maps.Clone(obj.GetAnnotations())
			delete(noted, givesUpAnnotation)
			delete(noted, begunForAnnotation)
			delete(noted, notReplacedAnnotation)
			obj.SetAnnotations(noted)
		}
		if there, ok := obj.(*choristerv1alpha1.ChoDatabase); ok {
			noteBroughtBy(before.(*choristerv1alpha1.ChoDatabase), there, pr, begins)
		}
		if apierrors.IsNotFound(err) {
			obj.SetNamespace(namespace)
			obj.SetName(r.object.GetName())
			err = target.Create(ctx, obj)
		} else {
			err = target.Update(ctx, obj)
		}
		if err != nil {
			return fmt.Errorf("%s %s: %w", r.kind, r.object.GetName(), err)
		}
		// Last, so that its controller starts with the new spec. If it was deleted since the
		// check, this is a conflict, and copying starts over with the check.
		if l := lifecycleOf(obj); l != nil && l.archived() {
			l.bringBack()
			if err := target.Status().Update(ctx, obj); err != nil {
				return fmt.Errorf("bring back %s %s: %w", r.kind, r.object.GetName(), err)
			}
		}
	}
	return nil
}

// names returns the names of the resources of one kind.
func (content promotionContent) names(kind string) map[string]bool {
	names := map[string]bool{}
	for _, r := range content {
		if r.kind == kind {
			names[r.object.GetName()] = true
		}
	}
	return names
}

func (content promotionContent) computes() []choristerv1alpha1.ChoCompute {
	var computes []choristerv1alpha1.ChoCompute
	for _, r := range content {
		if c, ok := r.object.(*choristerv1alpha1.ChoCompute); ok {
			computes = append(computes, *c)
		}
	}
	return computes
}

// contentDetails adds to event details what the promotion request covers.
func contentDetails(pr *choristerv1alpha1.ChoPromotionRequest, details map[string]string) map[string]string {
	if content := pr.Status.Content; content != nil { // or rejected before the controller saw it
		maps.Copy(details, content.Details())
		if images := withoutDigest(content); len(images) > 0 {
			details["imagesWithoutDigest"] = redact.Join(images, ", ")
		}
	}
	return details
}

// unpromoted returns the resources in the namespaces of an application that aren't as a
// promotion left them: made or changed while the admission rules were off, or before they
// were installed. What a promotion archived isn't looked at.
func unpromoted(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, namespaces []string) ([]*unstructured.Unstructured, error) {
	found, err := findUnpromoted(ctx, c, app, namespaces)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	// The cache can know about a component and not yet about its promotion.
	return findUnpromoted(ctx, liveReader{c}, app, namespaces)
}

// liveReader lists from the API server, not from a cache: a client does that for
// unstructured objects.
type liveReader struct{ client.Client }

func (r liveReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	gvk, err := apiutil.GVKForObject(list, r.Scheme())
	if err != nil {
		return err
	}
	live := &unstructured.UnstructuredList{}
	live.SetGroupVersionKind(gvk)
	if err := r.Client.List(ctx, live, opts...); err != nil {
		return err
	}
	return runtime.DefaultUnstructuredConverter.FromUnstructured(live.UnstructuredContent(), list)
}

// liveGet reads object from the API server, in the same way.
func liveGet(ctx context.Context, c client.Client, key client.ObjectKey, object client.Object) error {
	gvk, err := apiutil.GVKForObject(object, c.Scheme())
	if err != nil {
		return err
	}
	live := &unstructured.Unstructured{}
	live.SetGroupVersionKind(gvk)
	if err := c.Get(ctx, key, live); err != nil {
		return err
	}
	return runtime.DefaultUnstructuredConverter.FromUnstructured(live.UnstructuredContent(), object)
}

// liveClient gets one object from the API server too. After a new start, the cache can have been filled by an API server that
// is behind the others, and what the audit log says for good must not come from that.
type liveClient struct{ liveReader }

func (c liveClient) Get(ctx context.Context, key client.ObjectKey, object client.Object, opts ...client.GetOption) error {
	if _, ok := object.(runtime.Unstructured); ok {
		return c.Client.Get(ctx, key, object, opts...)
	}
	return liveGet(ctx, c.Client, key, object)
}

func findUnpromoted(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication, namespaces []string) ([]*unstructured.Unstructured, error) {
	// Read before and after the components, so that those of a promotion that copies right
	// now are known in both states.
	before, err := readPromoted(ctx, c, app)
	if err != nil {
		return nil, err
	}
	content := make([]promotionContent, len(namespaces))
	for i, namespace := range namespaces {
		if content[i], err = readPromotionContent(ctx, c, namespace); err != nil {
			return nil, err
		}
	}
	after, err := readPromoted(ctx, c, app)
	if err != nil {
		return nil, err
	}
	var found []*unstructured.Unstructured
	for n, namespace := range namespaces {
		there := content[n]
		summary, err := there.summary()
		if err != nil {
			return nil, err
		}
		domain := strings.TrimPrefix(namespace, app.Name+"-")
		approved := append(before[domain], after[domain]...)
		for i, r := range summary.Resources {
			object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(there[i].object)
			if err != nil {
				return nil, err
			}
			o := &unstructured.Unstructured{Object: object}
			o.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(r.Kind))
			lifecycle, _, _ := unstructured.NestedString(object, "status", "lifecycle")
			goes := o.GetDeletionTimestamp() != nil && networkRulesOf(app).Foreign[ruleKey(o)] == "" // One on record counts until it is gone.
			if lifecycle == lifecycleArchived || lifecycle == lifecycleDeletable || goes || slices.Contains(approved, r) {
				continue
			}
			found = append(found, o)
		}
	}
	return found, nil
}

// readPromoted returns, by domain, what promotions left in use in production and what those
// that are at it now put there. The requests of finished ones don't matter: somebody may
// have deleted them.
func readPromoted(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication) (map[string][]choristerv1alpha1.PromotedResource, error) {
	executing, record, err := readRecord(ctx, c, app)
	if err != nil {
		return nil, err
	}
	promoted := map[string][]choristerv1alpha1.PromotedResource{}
	for _, pr := range executing {
		if isCopied(pr) {
			continue // It is in the record.
		}
		promoted[pr.Spec.Domain] = append(promoted[pr.Spec.Domain], pr.Status.Content.Resources...)
	}
	for domain, last := range record {
		for _, component := range last.Resources {
			if component.DeletableAfter == nil {
				promoted[domain] = append(promoted[domain], component.PromotedResource)
			}
		}
	}
	return promoted, nil
}

// readRecord returns the promotions that copy now or wait until what they copied runs, and what the application says about the
// others. A promotion is on record there before it is Copied, so the requests are read first.
func readRecord(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication) (executing []*choristerv1alpha1.ChoPromotionRequest, record map[string]choristerv1alpha1.LastPromotion, err error) {
	var requests choristerv1alpha1.ChoPromotionRequestList
	if err := c.List(ctx, &requests, client.InNamespace(app.Namespace)); err != nil {
		return nil, nil, err
	}
	for i := range requests.Items {
		pr := &requests.Items[i]
		if pr.Spec.Application == app.Name && pr.Status.Content != nil && pr.Status.Phase == choristerv1alpha1.PromotionExecuting {
			executing = append(executing, pr)
		}
	}
	var apps choristerv1alpha1.ChoApplicationList
	if err := c.List(ctx, &apps, client.InNamespace(app.Namespace)); err != nil {
		return nil, nil, err
	}
	for i := range apps.Items {
		if apps.Items[i].Name == app.Name {
			record = apps.Items[i].Status.Promoted
		}
	}
	return executing, record, nil
}

// readProduction returns what is in a namespace of production and isn't being deleted: what
// is in use, and what is archived. It asks the cluster itself, because a cache may not have
// the last copy yet.
func readProduction(ctx context.Context, c client.Client, namespace string) (inUse, archived promotionContent, err error) {
	content, err := readPromotionContent(ctx, liveReader{c}, namespace)
	for _, r := range content {
		if r.object.GetDeletionTimestamp() != nil {
			continue
		}
		if l := lifecycleOf(r.object); l != nil && l.archived() {
			archived = append(archived, r)
		} else {
			inUse = append(inUse, r)
		}
	}
	return inUse, archived, err
}

// recordPromoted notes in the application what a promotion has copied. What an earlier one put
// there and this one left alone stays on record: another promotion can have completed after
// the approvers of this one saw what it removes. So does what somebody else took away, until
// chorister has reported it. seen is when production was read.
func recordPromoted(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, pr *choristerv1alpha1.ChoPromotionRequest, copied []choristerv1alpha1.PromotedResource, inUse, archived promotionContent, seen metav1.Time) error {
	domain, cluster := pr.Spec.Domain, pr.Status.TargetCluster
	old := app.Status.Promoted[domain]
	if old.Cluster != cluster {
		old = choristerv1alpha1.LastPromotion{} // Production moved, and this is about the other one.
	}
	last := choristerv1alpha1.LastPromotion{Request: pr.Name, Cluster: cluster}
	var events []audit.Event
	known := map[string]bool{}
	for _, r := range copied {
		component := choristerv1alpha1.PromotedComponent{PromotedResource: r, Request: pr.Name}
		if obj := inUse.get(r.Kind, r.Name); obj != nil {
			component.UID, component.SeenAt = string(obj.GetUID()), &seen
		}
		if i := slices.IndexFunc(old.Resources, component.Same); i >= 0 && old.Resources[i].Request == pr.Name {
			component.SeenAt = old.Resources[i].SeenAt // The same promotion again.
		}
		last.Resources = append(last.Resources, component)
		known[r.Kind+"/"+r.Name] = true
	}
	for _, was := range old.Resources {
		key := componentKey(app.Name, domain, was.PromotedResource)
		_, reported := app.Status.Missing[key]
		there := inUse.get(was.Kind, was.Name)
		switch kept := archived.get(was.Kind, was.Name); {
		case known[was.Kind+"/"+was.Name]:
			// Somebody deleted it a moment ago, or while nobody looked, and this made a new one.
			if one := lossOf(was, there); one != nil && there != nil && !one.expired && !reported {
				one.domain = domain
				events = append(events, newLossEvent(app, actionMissing, key, one, app.Status.CompleteAt),
					settledBy(app, key, "promotion "+pr.Name+" put a new one there"))
			}
			continue
		case kept != nil:
			was.DeletableAfter = *lifecycleOf(kept).deletableAfter
		case there == nil && reported:
			continue
		case pr.Status.Content.WillRemove(was.Kind, was.Name):
			if gone, says := goneWith(app, pr, was, there, app.Status.CompleteAt); gone {
				events = append(events, says...)
				continue
			}
		}
		last.Resources = append(last.Resources, was)
		known[was.Kind+"/"+was.Name] = true
	}
	for _, r := range archived {
		if name := r.object.GetName(); !known[r.kind+"/"+name] && pr.Status.Content.WillArchive(r.kind, name) != nil {
			last.Resources = append(last.Resources, choristerv1alpha1.PromotedComponent{
				PromotedResource: choristerv1alpha1.PromotedResource{Kind: r.kind, Name: name},
				UID:              string(r.object.GetUID()), SeenAt: &seen, DeletableAfter: *lifecycleOf(r.object).deletableAfter})
		}
	}
	if equality.Semantic.DeepEqual(old.Resources, last.Resources) && (len(copied) == 0 || old.Request == last.Request) {
		return nil
	}
	if app.Status.Promoted == nil {
		app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{}
	}
	app.Status.Promoted[domain] = last
	for key, volume := range app.Status.Volumes {
		for _, component := range last.Resources[:len(copied)] {
			if volume.Component != componentKey(app.Name, domain, component.PromotedResource) {
				continue
			}
			noteLeft(app, component, inUse.get(component.Kind, component.Name), key, &volume)
			for _, shown := range pr.Status.Content.Leaves {
				if key == kindClaim+"/"+app.Name+"-"+domain+"/"+shown.Claim && volume.DeletableAfter.Before(&shown.DeletableAfter) {
					volume.DeletableAfter = &shown.DeletableAfter
				}
			}
			app.Status.Volumes[key] = volume
		}
	}
	return saveRecord(ctx, c, app, events)
}

// saveRecord saves the status of app with what it says about production, and the events about that.
func saveRecord(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, events []audit.Event) error {
	if len(events) == 0 {
		return c.Status().Update(ctx, app)
	}
	var next choristerv1alpha1.AuditedState
	if app.Status.Audited != nil {
		next = *app.Status.Audited.DeepCopy()
	}
	// The controller of the application wakes up from this and delivers the events.
	return saveChange(ctx, c, app, next, events...)
}
