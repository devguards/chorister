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
	"fmt"
	"reflect"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
)

// statusTries is how often a status is saved again while others keep changing the rest of the object.
const statusTries = 10

// SavesStatus returns a client that also saves a status when somebody changed the spec, a label
// or an annotation since the object was read. The API server refuses that as a conflict, and
// whoever writes an object about once a second could keep chorister from recording anything about
// it. It stays a conflict if the status itself changed: what is on record in an old one may be out
// of date. A caller goes on with the spec that it has read. The next event brings the new one.
func SavesStatus(c client.Client) client.Client { return statusClient{c} }

type statusClient struct{ client.Client }

func (c statusClient) Status() client.SubResourceWriter {
	return statusWriter{c.Client.Status(), c.Client}
}

type statusWriter struct {
	client.SubResourceWriter
	client client.Client
}

func (w statusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	read := obj.GetResourceVersion()
	err := w.SubResourceWriter.Update(ctx, obj, opts...)
	if !errors.IsConflict(err) {
		return err
	}
	gvk, kindErr := apiutil.GVKForObject(obj, w.client.Scheme())
	if kindErr != nil {
		return err
	}
	content, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if convertErr != nil {
		return err
	}
	for range statusTries {
		latest := &unstructured.Unstructured{}
		latest.SetGroupVersionKind(gvk)
		if err := w.client.Get(ctx, client.ObjectKeyFromObject(obj), latest); err != nil {
			return err
		}
		if latest.GetUID() != obj.GetUID() || !sameStatusAs(ctx, w.client, read, latest) {
			return err
		}
		read = latest.GetResourceVersion()
		latest.Object["status"] = content["status"]
		again := w.SubResourceWriter.Update(ctx, latest, opts...)
		if again == nil {
			content["status"] = latest.Object["status"]
			return takeOver(obj, content, latest)
		}
		if !errors.IsConflict(again) {
			return again
		}
	}
	// No conflict for the callers: what they know isn't old, it just can't be saved now.
	return fmt.Errorf("others change the %s too often to save its status: %s", gvk.Kind, err.Error())
}

// takeOver puts into obj what the API server saved. The spec stays the one that the caller has
// read, with its generation: what it does next is about that one.
func takeOver(obj client.Object, content map[string]any, saved *unstructured.Unstructured) error {
	fresh := reflect.New(reflect.TypeOf(obj).Elem())
	if u, ok := fresh.Interface().(*unstructured.Unstructured); ok {
		u.Object = content
	} else if err := runtime.DefaultUnstructuredConverter.FromUnstructured(content, fresh.Interface()); err != nil {
		return err
	}
	reflect.ValueOf(obj).Elem().Set(fresh.Elem())
	obj.SetResourceVersion(saved.GetResourceVersion())
	obj.SetFinalizers(saved.GetFinalizers()) // Changed as a whole, so an old list would drop somebody's.
	return nil
}

// sameStatusAs tells whether the status is still what it was in an earlier version of the object.
// The API server keeps old versions for some minutes. Without that one, the answer is no.
func sameStatusAs(ctx context.Context, c client.Client, version string, latest *unstructured.Unstructured) bool {
	if version == latest.GetResourceVersion() {
		return true
	}
	then := &unstructured.UnstructuredList{}
	gvk := latest.GroupVersionKind()
	then.SetGroupVersionKind(schema.GroupVersionKind{Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind + "List"})
	err := c.List(ctx, then, &client.ListOptions{
		Namespace:     latest.GetNamespace(),
		FieldSelector: fields.OneTermEqualSelector("metadata.name", latest.GetName()),
		Raw:           &metav1.ListOptions{ResourceVersion: version, ResourceVersionMatch: metav1.ResourceVersionMatchExact},
	})
	return err == nil && len(then.Items) == 1 && then.Items[0].GetUID() == latest.GetUID() &&
		equality.Semantic.DeepEqual(then.Items[0].Object["status"], latest.Object["status"])
}
