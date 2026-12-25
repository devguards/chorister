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

// Package lastbackup finds the databases in production whose data would be gone for good with a
// deletion. Nobody makes one then yet, so that is each one with data, unless an administrator
// has named it in an annotation of its application.
package lastbackup

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const clusterLabel = "stackgres.io/cluster-name"

// Name is what a database is called in the annotation and in messages: domain/name.
// cluster is the name of its SGCluster.
func Name(domain, cluster string) string {
	return domain + "/" + strings.TrimPrefix(cluster, domain+"-")
}

// WithData returns the names of the SGClusters that have data in a namespace: they are there, or a
// volume claim of theirs is. It goes by those and not by the ChoDatabase, because the data can
// outlive that. A sandbox has no production data, and a namespace that is being deleted
// can't save any more.
func WithData(ctx context.Context, reader client.Reader, namespace string) ([]string, error) {
	ns := &corev1.Namespace{}
	if err := reader.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if _, sandbox := ns.Labels[ownership.LabelSandbox]; sandbox || !ns.DeletionTimestamp.IsZero() {
		return nil, nil
	}
	found := map[string]bool{}
	clusters := &unstructured.UnstructuredList{}
	clusters.SetGroupVersionKind(schema.GroupVersionKind{Group: "stackgres.io", Version: "v1", Kind: "SGClusterList"})
	if err := reader.List(ctx, clusters, client.InNamespace(namespace)); err != nil && !meta.IsNoMatchError(err) && !errors.IsNotFound(err) {
		return nil, fmt.Errorf("look for databases in %s: %w", namespace, err)
	}
	for i := range clusters.Items {
		found[clusters.Items[i].GetName()] = true
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := reader.List(ctx, claims, client.InNamespace(namespace), client.HasLabels{clusterLabel}); err != nil {
		return nil, fmt.Errorf("look for volumes of databases in %s: %w", namespace, err)
	}
	for i := range claims.Items {
		found[claims.Items[i].Labels[clusterLabel]] = true
	}
	return slices.Sorted(maps.Keys(found)), nil
}

// Of returns the databases with data in these domains. If there are some that nobody has
// allowed to delete without a last backup: then err is an *Error. A namespace that belongs to
// somebody else is left out.
func Of(ctx context.Context, reader client.Reader, app *choristerv1alpha1.ChoApplication, domains ...string) (all []string, err error) {
	var unsaved []string
	for _, domain := range domains {
		claim := ownership.ForDomain(app, domain)
		if err := claim.Verify(ctx, reader); ownership.IsRefused(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		clusters, err := WithData(ctx, reader, claim.Namespace)
		if err != nil {
			return nil, err
		}
		for _, cluster := range clusters {
			name := Name(domain, cluster)
			all = append(all, name)
			if !slices.Contains(app.WithoutBackup(), name) {
				unsaved = append(unsaved, name)
			}
		}
	}
	if len(unsaved) > 0 {
		return all, &Error{Kind: "choapplication", Object: app, Unsaved: unsaved}
	}
	return all, nil
}

// OfDatabase returns an *Error if db has production data that nobody has allowed to delete.
// Without an application, that would be said on db itself.
func OfDatabase(ctx context.Context, reader client.Reader, db *choristerv1alpha1.ChoDatabase, cluster string) error {
	clusters, err := WithData(ctx, reader, db.Namespace)
	if err != nil || !slices.Contains(clusters, cluster) {
		return err
	}
	ns := &corev1.Namespace{}
	if err := reader.Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); err != nil {
		return err
	}
	kind, holder, name := "chodatabase", client.Object(db), Name(db.Spec.Domain, cluster)
	if owner := strings.Split(ns.Annotations[ownership.Annotation], "/"); len(owner) == 3 && owner[0] == "ChoApplication" {
		app := &choristerv1alpha1.ChoApplication{}
		if err := reader.Get(ctx, client.ObjectKey{Namespace: owner[1], Name: owner[2]}, app); err == nil {
			kind, holder, name = "choapplication", app, Name(strings.TrimPrefix(ns.Name, app.Name+"-"), cluster)
		} else if !errors.IsNotFound(err) {
			return err
		}
	}
	if slices.Contains(allowed(holder), name) {
		return nil
	}
	return &Error{Kind: kind, Object: holder, Unsaved: []string{name}}
}

func allowed(holder client.Object) []string {
	return choristerv1alpha1.DatabaseNames(holder.GetAnnotations()[choristerv1alpha1.WithoutBackupAnnotation])
}

// Domains returns those that app has or had, as long as their namespaces may be there.
func Domains(app *choristerv1alpha1.ChoApplication) []string {
	names := slices.Collect(maps.Keys(app.Status.DomainNamespaces))
	for _, domain := range app.Spec.Domains {
		names = append(names, domain.Name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// Error says that databases stay, and what to do. Object is where an administrator can allow it.
type Error struct {
	Kind    string
	Object  client.Object
	Unsaved []string
}

func (e *Error) Error() string {
	names := slices.Concat(allowed(e.Object), e.Unsaved)
	slices.Sort(names)
	return fmt.Sprintf("this would delete production data for good: there is no last backup of database %s. chorister makes none before a deletion yet, "+
		"so save the data yourself if somebody needs it. To give it up, an administrator says so on record: "+
		"kubectl annotate --overwrite %s %s -n %s %s=%s",
		strings.Join(e.Unsaved, ", "), e.Kind, e.Object.GetName(), e.Object.GetNamespace(), choristerv1alpha1.WithoutBackupAnnotation, strings.Join(slices.Compact(names), ","))
}

// AllowedBy says for an event who allowed to delete these databases without a last backup, and when.
func AllowedBy(app *choristerv1alpha1.ChoApplication, names ...string) string {
	var lines []string
	for _, name := range names {
		if !slices.Contains(app.WithoutBackup(), name) {
			lines = append(lines, name+", and nobody had allowed it")
			continue
		}
		line := name + ", allowed by an unknown person: the webhook that notes who changes an object was not running"
		for _, e := range edits.Of(app) {
			if e.What == edits.WithoutBackup+name {
				line = fmt.Sprintf("%s, allowed by %s at %s", name, e.User, e.At.UTC().Format(time.RFC3339))
			}
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "; ")
}
