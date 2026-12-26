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
// "b-c". Labels prove nothing either: whoever may create a namespace can write them.
// So only the annotation chorister.dev/owner counts. chorister writes it when it
// creates a namespace, and it names the one object that may use it.
package ownership

import (
	"context"
	"errors"
	"fmt"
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
type RefusedError struct {
	Namespace, Reason string
	Missing           bool // It doesn't exist.
}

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
	}
}

// Check returns a RefusedError if the claim doesn't hold. ns is the namespace as it
// is now, or nil if it doesn't exist.
func (c Claim) Check(ns *corev1.Namespace) error {
	refuse := func(format string, args ...any) error {
		return &RefusedError{Namespace: c.Namespace, Reason: fmt.Sprintf(format, args...)}
	}
	if strings.HasPrefix(c.Namespace, reservedPrefix) {
		return refuse("names that start with %q are reserved for Kubernetes: choose another name", reservedPrefix)
	}
	if ns == nil {
		return nil
	}
	switch owner := ns.Annotations[Annotation]; owner {
	case c.Owner:
		return nil
	case "":
		return refuse("it exists already, without the annotation %s=%s that chorister writes when it creates a namespace: "+
			"choose another name, or delete the namespace if nobody needs it", Annotation, c.Owner)
	default:
		if !ns.DeletionTimestamp.IsZero() {
			return refuse("it belonged to %s, and is being deleted. That can take a few minutes: try again when it is gone", owner)
		}
		return refuse("it already belongs to %s: choose another name", owner)
	}
}

// Verify is Check for a namespace in the cluster of the application or sandbox.
func (c Claim) Verify(ctx context.Context, home client.Reader) error {
	ns := &corev1.Namespace{}
	err := home.Get(ctx, client.ObjectKey{Name: c.Namespace}, ns)
	if apierrors.IsNotFound(err) {
		return c.Check(nil)
	}
	if err != nil {
		return err
	}
	return c.Check(ns)
}

// HomeOf returns the namespace of the object in an owner annotation. An application
// and its sandboxes are in the same one.
func HomeOf(owner string) string {
	_, rest, _ := strings.Cut(owner, "/")
	home, _, _ := strings.Cut(rest, "/")
	return home
}

// ApplicationOf finds the application whose policy limits a ChoNetwork. That is
// the one the namespace belongs to. The spec names an application too, but anybody
// can write a name there, for instance one with a wider allowlist or none at all.
// Without an application it returns nil: chorister didn't make the namespace.
// In a sandbox that is being deleted it returns a RefusedError.
func ApplicationOf(ctx context.Context, reader client.Reader, network *choristerv1alpha1.ChoNetwork) (*choristerv1alpha1.ChoApplication, error) {
	ns := &corev1.Namespace{}
	if err := reader.Get(ctx, client.ObjectKey{Name: network.Namespace}, ns); err != nil {
		return nil, err
	}
	owner, owned := ns.Annotations[Annotation]
	if !owned && ns.Labels[LabelApplication] != "" {
		return nil, &RefusedError{Namespace: ns.Name, Reason: "it has the labels of an application, but no owner: chorister didn't make it"}
	}
	places := []string{network.Namespace, "default"}
	if owned {
		if ns.Labels[LabelApplication] != network.Spec.Application || ns.Labels[LabelDomain] != network.Spec.Domain {
			return nil, &RefusedError{Namespace: ns.Name, Reason: fmt.Sprintf("it is for domain %q of application %q, not %q of %q",
				ns.Labels[LabelDomain], ns.Labels[LabelApplication], network.Spec.Domain, network.Spec.Application)}
		}
		places = []string{HomeOf(owner)}
		// Between the deletion of a sandbox and that of its namespace, nothing in it may be open.
		if name, ok := strings.CutPrefix(owner, "ChoSandbox/"+places[0]+"/"); ok {
			sandbox := &choristerv1alpha1.ChoSandbox{}
			err := reader.Get(ctx, client.ObjectKey{Name: name, Namespace: places[0]}, sandbox)
			if apierrors.IsNotFound(err) { // The last thing before it goes is that its namespace is deleted, which can take minutes.
				return nil, &RefusedError{Namespace: ns.Name, Reason: fmt.Sprintf("sandbox %q is gone", name)}
			} else if err != nil {
				return nil, err
			}
			if !sandbox.DeletionTimestamp.IsZero() {
				return nil, &RefusedError{Namespace: ns.Name, Reason: fmt.Sprintf("sandbox %q is being deleted", name)}
			}
		}
	}
	if network.Spec.Application == "" {
		return nil, nil
	}
	for _, namespace := range places {
		app := &choristerv1alpha1.ChoApplication{}
		err := reader.Get(ctx, client.ObjectKey{Name: network.Spec.Application, Namespace: namespace}, app)
		if err == nil {
			return app, nil
		}
		if !apierrors.IsNotFound(err) {
			return nil, err
		}
	}
	if owned {
		return nil, &RefusedError{Namespace: ns.Name, Reason: fmt.Sprintf("there is no application %q in namespace %s, so nobody can tell what it allows", network.Spec.Application, places[0])}
	}
	return nil, nil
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
		return &RefusedError{Namespace: namespace, Reason: "it doesn't exist yet", Missing: true}
	}
	if current := ns.Annotations[Annotation]; current != owner {
		return &RefusedError{Namespace: namespace, Reason: fmt.Sprintf("it belongs to %q, not to %s", current, owner)}
	}
	return nil
}
