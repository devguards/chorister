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
	"reflect"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Everything in a namespace goes with it, and that wakes chorister. If somebody makes another one with the same name at once, the cache can still
// have the one of before, and chorister would put back into theirs what it misses. A name says nothing, so placed asks the API server.

// errReplaced says that what somebody wants to write has no place any more. As it comes with a conflict, the next look is at once.
var errReplaced = goerrors.New("chorister writes nothing there")

func isReplacedPlace(err error) bool { return goerrors.Is(err, errReplaced) }

// placed writes what chorister makes for the object of, and only where that has its place. What it doesn't know the place of it writes.
type placed struct {
	client.Client
	of client.Object
}

// placedFor returns c for what chorister writes for of.
func placedFor(c client.Client, of client.Object) client.Client {
	if already, ok := c.(placed); ok && already.of == of {
		return c
	}
	return placed{c, of}
}

// checkPlace returns errReplaced if namespace is there and isn't the one that belongs to of, or that of is in.
func checkPlace(ctx context.Context, c client.Client, of client.Object, namespace string) error {
	var claim ownership.Claim
	switch o := of.(type) {
	case *choristerv1alpha1.ChoApplication:
		domain, isDomain := strings.CutPrefix(namespace, o.Name+"-")
		if namespace == o.Namespace || !isDomain {
			return nil
		}
		claim = ownership.ForDomain(o, domain)
	case *choristerv1alpha1.ChoSandbox:
		if claim = ownership.ForSandbox(o); claim.Namespace != namespace {
			return nil
		}
	default:
		if namespace == "" || namespace != of.GetNamespace() || of.GetUID() == "" {
			return nil
		}
		kind, err := apiutil.GVKForObject(of, c.Scheme())
		if err != nil {
			return err
		}
		now := &unstructured.Unstructured{}
		now.SetGroupVersionKind(kind)
		if err := c.Get(ctx, client.ObjectKeyFromObject(of), now); client.IgnoreNotFound(err) != nil {
			return err
		}
		if now.GetUID() == of.GetUID() {
			return nil // It can't move, so the namespace is the same.
		}
		return replaced(namespace, fmt.Sprintf("the %s %s isn't there any more", kind.Kind, of.GetName()))
	}
	ns, err := liveNamespace(ctx, c, namespace)
	if err != nil || ns.UID == "" {
		return err // The API server refuses to write where there is none.
	}
	if owner := ns.Annotations[ownership.Annotation]; owner == claim.Owner || owner == "" && ns.UID == claim.UID {
		return nil
	}
	return replaced(namespace, "it isn't the one any more that this belongs to: somebody deleted that one and made another with its name")
}

func replaced(namespace, why string) error {
	return fmt.Errorf("%w: %w", errReplaced, errors.NewConflict(corev1.Resource("namespaces"), namespace, goerrors.New(why)))
}

// Create asks before and after: somebody can make the other namespace in between. What got into that goes again.
func (c placed) Create(ctx context.Context, o client.Object, options ...client.CreateOption) error {
	if err := checkPlace(ctx, c.Client, c.of, o.GetNamespace()); err != nil {
		return err
	}
	if err := c.Client.Create(ctx, o, options...); err != nil || o.GetNamespace() == "" {
		return err
	}
	err := checkPlace(ctx, c.Client, c.of, o.GetNamespace())
	if !isReplacedPlace(err) {
		return err
	}
	uid := o.GetUID()
	failed := retry.OnError(retry.DefaultBackoff, func(error) bool { return ctx.Err() == nil }, func() error {
		return client.IgnoreNotFound(c.Client.Delete(ctx, o, client.Preconditions{UID: &uid}))
	})
	if failed != nil {
		logf.FromContext(ctx).Error(failed, "Could not take back what chorister wrote into a namespace that somebody else had just made",
			"kind", reflect.TypeOf(o).Elem().Name(), "namespace", o.GetNamespace(), "name", o.GetName(), "uid", uid)
	}
	return err
}

func (c placed) Update(ctx context.Context, o client.Object, options ...client.UpdateOption) error {
	if err := checkPlace(ctx, c.Client, c.of, o.GetNamespace()); err != nil {
		return err
	}
	return c.Client.Update(ctx, o, options...)
}

func (c placed) Patch(ctx context.Context, o client.Object, patch client.Patch, options ...client.PatchOption) error {
	if err := checkPlace(ctx, c.Client, c.of, o.GetNamespace()); err != nil {
		return err
	}
	return c.Client.Patch(ctx, o, patch, options...)
}

func (c placed) Apply(ctx context.Context, o runtime.ApplyConfiguration, options ...client.ApplyOption) error {
	if named, ok := o.(interface{ GetNamespace() string }); ok {
		if err := checkPlace(ctx, c.Client, c.of, named.GetNamespace()); err != nil {
			return err
		}
	}
	return c.Client.Apply(ctx, o, options...)
}

func (c placed) Delete(ctx context.Context, o client.Object, options ...client.DeleteOption) error {
	if err := checkPlace(ctx, c.Client, c.of, o.GetNamespace()); err != nil {
		return err
	}
	return c.Client.Delete(ctx, o, options...)
}
