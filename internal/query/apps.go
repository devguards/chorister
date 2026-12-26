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

package query

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// ControlPlaneNamespace is the namespace of chorister itself. Applications usually are there too, but
// they can be in any other one.
const ControlPlaneNamespace = "cho-system"

// ListApplications returns the applications in all namespaces, or in that of chorister for somebody who
// may only read there.
func (q *Querier) ListApplications(ctx context.Context) ([]choristerv1alpha1.ChoApplication, error) {
	var list choristerv1alpha1.ChoApplicationList
	err := q.list(ctx, &list)
	if apierrors.IsForbidden(err) && q.list(ctx, &list, client.InNamespace(ControlPlaneNamespace)) == nil {
		err = nil
	}
	if err != nil {
		return nil, wrapError("ChoApplication", "", "", err)
	}
	return list.Items, nil
}

// GetApplication returns the application with a name, in whatever namespace it is. The webhook lets only
// one have a name.
func (q *Querier) GetApplication(ctx context.Context, name string) (*choristerv1alpha1.ChoApplication, error) {
	var list choristerv1alpha1.ChoApplicationList
	err := q.list(ctx, &list)
	if apierrors.IsForbidden(err) {
		var app choristerv1alpha1.ChoApplication
		if q.get(ctx, client.ObjectKey{Name: name, Namespace: ControlPlaneNamespace}, &app) == nil {
			return &app, nil
		}
		// Not "there is none": it can be in a namespace that this user may not look into.
	}
	if err != nil {
		return nil, wrapError("ChoApplication", name, "", err)
	}
	found := slices.DeleteFunc(list.Items, func(app choristerv1alpha1.ChoApplication) bool { return app.Name != name })
	switch len(found) {
	case 0:
		return nil, wrapError("ChoApplication", name, "", apierrors.NewNotFound(
			schema.GroupResource{Group: choristerv1alpha1.GroupVersion.Group, Resource: "choapplications"}, name))
	case 1:
		return &found[0], nil
	}
	places := make([]string, len(found))
	for i := range found {
		places[i] = found[i].Namespace
	}
	return nil, fmt.Errorf("there are several applications %s, in the namespaces %s: only one of them can work. "+
		"Delete those whose condition Ready is NamespaceRefused", name, strings.Join(places, ", "))
}

// Home returns the namespace of an application, where its sandboxes, memberships and requests are too. A
// member can't read the application, but the namespace of their domain, and that says it.
func (q *Querier) Home(ctx context.Context, app, domain string) (string, error) {
	found, err := q.GetApplication(ctx, app)
	switch {
	case err == nil:
		return found.Namespace, nil
	case apierrors.IsForbidden(err):
		if home := q.homeIn(ctx, app+"-"+domain); home != "" {
			return home, nil
		}
	case !apierrors.IsNotFound(err):
		return "", err
	}
	return ControlPlaneNamespace, nil // What is asked for there says what is wrong.
}

// Overlooked says where else to look when a list is empty, or "" if nothing can be missing. Who may not list
// applications, and gives no domain, gets only what is in cho-system.
func (q *Querier) Overlooked(ctx context.Context, app, domain string) string {
	err := q.list(ctx, &choristerv1alpha1.ChoApplicationList{})
	if !apierrors.IsForbidden(err) || q.homeIn(ctx, app+"-"+domain) != "" {
		return ""
	}
	return "This looked only in the namespace " + ControlPlaneNamespace + ", because you may not list applications. " +
		"If the application is in another one, give --app and a --domain that you are a member of"
}

// homeIn returns the namespace of the application that a namespace of a domain belongs to, or "".
func (q *Querier) homeIn(ctx context.Context, namespace string) string {
	ns := &corev1.Namespace{}
	if q.get(ctx, client.ObjectKey{Name: namespace}, ns) != nil {
		return ""
	}
	return ownership.HomeOf(ns.Annotations[ownership.Annotation])
}

// HomeOfRequest returns the namespace of the promotion or opening request with a name.
func (q *Querier) HomeOfRequest(ctx context.Context, name string) (string, error) {
	var places []string
	for _, kind := range []string{"ChoPromotionRequestList", "ChoOpeningRequestList"} {
		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(kind))
		err := q.list(ctx, list)
		if apierrors.IsForbidden(err) {
			// A member may only list them where the application is. The name of a promotion begins with
			// the namespace of its domain.
			for i := strings.LastIndex(name, "-"); i > 0; i = strings.LastIndex(name[:i], "-") {
				if home := q.homeIn(ctx, name[:i]); home != "" {
					return home, nil
				}
			}
			return ControlPlaneNamespace, nil
		} else if err != nil {
			return "", wrapError(strings.TrimSuffix(kind, "List"), name, "", err)
		}
		for i := range list.Items {
			if list.Items[i].Name == name {
				places = append(places, list.Items[i].Namespace)
			}
		}
	}
	switch slices.Sort(places); {
	case len(places) == 0:
		return ControlPlaneNamespace, nil
	case places[0] != places[len(places)-1]:
		return "", fmt.Errorf("there are several requests %q, in the namespaces %s: say which with --namespace", name, strings.Join(places, ", "))
	}
	return places[0], nil
}
