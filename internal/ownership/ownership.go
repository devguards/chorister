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

// Package ownership decides which object a namespace belongs to.
//
// Domains and sandboxes get a namespace each, named by joining names with "-".
// Namespace names are global and applications are not: "bank" can exist twice, in
// two namespaces, and "a-b" with domain "c" makes the same name as "a" with domain
// "b-c". So the name of a namespace and its application label prove nothing. The
// annotation chorister.dev/owner does: it names the one object that may use it.
package ownership

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

const (
	// Annotation on a namespace holds the owner as "Kind/namespace/name". It has no
	// UID on purpose: two objects can't have the same kind, namespace and name at
	// one time, and an application restored from a backup gets a new UID.
	Annotation = "chorister.dev/owner"

	LabelApplication = "chorister.dev/application"
	LabelDomain      = "chorister.dev/domain"
	LabelSandbox     = "chorister.dev/sandbox"

	// reservedPrefix is kept by Kubernetes for its own namespaces. Without this,
	// an application "kube" with a domain "system" means kube-system.
	reservedPrefix = "kube-"
)

// RefusedError says that a namespace belongs to somebody else.
type RefusedError struct{ Namespace, Reason string }

func (e *RefusedError) Error() string {
	return fmt.Sprintf("namespace %s can't be used: %s", e.Namespace, e.Reason)
}

// IsRefused tells whether an error is, or wraps, a RefusedError.
func IsRefused(err error) bool {
	var refused *RefusedError
	return errors.As(err, &refused)
}

// Claim is the wish of one object to use one namespace.
type Claim struct {
	Namespace string
	Owner     string
	Labels    map[string]string
	object    client.Object
}

// ApplicationOwner is the annotation value for the domains of an application.
func ApplicationOwner(app *choristerv1alpha1.ChoApplication) string {
	return "ChoApplication/" + app.Namespace + "/" + app.Name
}

// ForDomain is the claim of an application to the namespace of a domain.
func ForDomain(app *choristerv1alpha1.ChoApplication, domain string) Claim {
	return Claim{
		Namespace: app.Name + "-" + domain,
		Owner:     ApplicationOwner(app),
		Labels:    map[string]string{LabelApplication: app.Name, LabelDomain: domain},
		object:    app,
	}
}

// SandboxNamespace returns the name of the namespace of a sandbox.
func SandboxNamespace(app, domain, name string) string {
	return app + "-" + domain + "-sandbox-" + name
}

// ForSandbox is the claim of a sandbox to its namespace.
func ForSandbox(sandbox *choristerv1alpha1.ChoSandbox) Claim {
	spec := sandbox.Spec
	return Claim{
		Namespace: SandboxNamespace(spec.Application, spec.Domain, spec.Name),
		Owner:     "ChoSandbox/" + sandbox.Namespace + "/" + sandbox.Name,
		Labels:    map[string]string{LabelApplication: spec.Application, LabelDomain: spec.Domain, LabelSandbox: spec.Name},
		object:    sandbox,
	}
}

// Check returns a RefusedError if the claim doesn't hold. ns is the namespace as it
// is now, or nil if it doesn't exist. home reads the cluster with the applications
// and sandboxes; the namespace may be in another one.
func (c Claim) Check(ctx context.Context, home client.Reader, ns *corev1.Namespace) error {
	refuse := func(format string, args ...any) error {
		return &RefusedError{Namespace: c.Namespace, Reason: fmt.Sprintf(format, args...)}
	}
	if strings.HasPrefix(c.Namespace, reservedPrefix) {
		return refuse("names that start with %q are reserved for Kubernetes: choose another name", reservedPrefix)
	}
	if ns == nil {
		return nil
	}
	if owner, ok := ns.Annotations[Annotation]; ok {
		if owner != c.Owner {
			return refuse("it already belongs to %s: choose another name", owner)
		}
		return nil
	}

	// Earlier versions wrote labels only. Anything without them isn't chorister's.
	labels := maps.Clone(ns.Labels)
	maps.DeleteFunc(labels, func(key, _ string) bool {
		return !slices.Contains([]string{LabelApplication, LabelDomain, LabelSandbox}, key)
	})
	if !maps.Equal(labels, c.Labels) {
		return refuse("it exists already and was not made for %s: choose another name, or annotate it with %s=%s to hand it over", c.Owner, Annotation, c.Owner)
	}
	older, err := c.olderClaim(ctx, home)
	if err != nil {
		return err
	}
	if older != "" {
		return refuse("%s is older and has the same claim to it: choose another name", older)
	}
	return nil
}

// Verify is Check for a namespace in the cluster of the application or sandbox.
func (c Claim) Verify(ctx context.Context, home client.Reader) error {
	ns := &corev1.Namespace{}
	err := home.Get(ctx, client.ObjectKey{Name: c.Namespace}, ns)
	if apierrors.IsNotFound(err) {
		return c.Check(ctx, home, nil)
	}
	if err != nil {
		return err
	}
	return c.Check(ctx, home, ns)
}

// olderClaim finds an object from before this one that wants the same labels. An
// earlier version let both use the namespace; from now on the first one has it.
func (c Claim) olderClaim(ctx context.Context, home client.Reader) (string, error) {
	var rivals []Claim
	switch c.object.(type) {
	case *choristerv1alpha1.ChoApplication:
		list := &choristerv1alpha1.ChoApplicationList{}
		if err := home.List(ctx, list); err != nil {
			return "", err
		}
		for i := range list.Items {
			app := &list.Items[i]
			domain := c.Labels[LabelDomain]
			_, had := app.Status.DomainNamespaces[domain]
			if had || slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain }) {
				rivals = append(rivals, ForDomain(app, domain))
			}
		}
	case *choristerv1alpha1.ChoSandbox:
		list := &choristerv1alpha1.ChoSandboxList{}
		if err := home.List(ctx, list); err != nil {
			return "", err
		}
		for i := range list.Items {
			rivals = append(rivals, ForSandbox(&list.Items[i]))
		}
	}
	for _, rival := range rivals {
		if rival.Owner != c.Owner && maps.Equal(rival.Labels, c.Labels) && isOlder(rival, c) {
			return rival.Owner, nil
		}
	}
	return "", nil
}

func isOlder(a, b Claim) bool {
	created, other := a.object.GetCreationTimestamp(), b.object.GetCreationTimestamp()
	if created.Equal(&other) {
		return a.Owner < b.Owner // Timestamps are in seconds. Any fixed order will do.
	}
	return created.Before(&other)
}

// HomeOf returns the namespace of the object in an owner annotation. An application
// and its sandboxes are in the same one.
func HomeOf(owner string) string {
	_, rest, _ := strings.Cut(owner, "/")
	home, _, _ := strings.Cut(rest, "/")
	return home
}

// Owners maps the names of namespaces to their owners.
type Owners map[string]string

// ListOwners reads the owners of all namespaces.
func ListOwners(ctx context.Context, reader client.Reader) (Owners, error) {
	list := &corev1.NamespaceList{}
	if err := reader.List(ctx, list); err != nil {
		return nil, err
	}
	owners := Owners{}
	for i := range list.Items {
		if owner := list.Items[i].Annotations[Annotation]; owner != "" {
			owners[list.Items[i].Name] = owner
		}
	}
	return owners, nil
}

// HasDomain tells whether the namespace of a domain exists and really belongs to
// the application. Policies select namespaces by name, so a policy for a namespace
// that isn't there yet would let in whoever creates it first.
func (o Owners) HasDomain(app *choristerv1alpha1.ChoApplication, domain string) bool {
	return o[app.Name+"-"+domain] == ApplicationOwner(app)
}

// RequireOwner returns a RefusedError unless a namespace exists and belongs to
// owner. It is for those who act in a namespace that another object claimed, on the
// word of an application name: a promotion or a membership in some other namespace
// can name any application.
func RequireOwner(ctx context.Context, reader client.Reader, namespace, owner string) error {
	ns := &corev1.Namespace{}
	if err := reader.Get(ctx, client.ObjectKey{Name: namespace}, ns); client.IgnoreNotFound(err) != nil {
		return err
	}
	if ns.Name == "" {
		return &RefusedError{Namespace: namespace, Reason: "it doesn't exist yet"}
	}
	if current := ns.Annotations[Annotation]; current != owner {
		return &RefusedError{Namespace: namespace, Reason: fmt.Sprintf("it belongs to %q, not to %s", current, owner)}
	}
	return nil
}
