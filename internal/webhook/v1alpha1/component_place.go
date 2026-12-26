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

package v1alpha1

import (
	"context"
	"reflect"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// inPlace is around the validator of each kind of component. It refuses one that names another application
// or domain than that of its namespace, before the validator takes these names for true.
type inPlace[T client.Object] struct {
	admission.Validator[T]
	Reader client.Reader
}

// componentsInPlace returns validator with that. It doesn't read from a cache: chorister may have made the namespace just now.
func componentsInPlace[T client.Object](mgr ctrl.Manager, validator admission.Validator[T]) admission.Validator[T] {
	return inPlace[T]{validator, mgr.GetAPIReader()}
}

func (v inPlace[T]) ValidateCreate(ctx context.Context, obj T) (admission.Warnings, error) {
	if err := v.check(ctx, obj); err != nil {
		return nil, err
	}
	return v.Validator.ValidateCreate(ctx, obj)
}

// ValidateUpdate lets through what changes nothing in the spec. chorister puts its finalizer on a component
// that came while the webhooks were off, says in the status what is wrong, and takes the finalizer off again.
func (v inPlace[T]) ValidateUpdate(ctx context.Context, before, obj T) (admission.Warnings, error) {
	if !equality.Semantic.DeepEqual(specOf(before), specOf(obj)) {
		if err := v.check(ctx, obj); err != nil {
			return nil, err
		}
	}
	return v.Validator.ValidateUpdate(ctx, before, obj)
}

func (v inPlace[T]) check(ctx context.Context, obj T) error {
	err := ownership.Belongs(ctx, v.Reader, obj)
	if !ownership.IsRefused(err) {
		return err
	}
	return apierrors.NewInvalid(schema.GroupKind{Group: choristerv1alpha1.GroupVersion.Group, Kind: reflect.TypeOf(obj).Elem().Name()}, obj.GetName(),
		field.ErrorList{field.Invalid(field.NewPath("spec", "application"), ownership.Named(obj).Application, err.Error())})
}

func specOf(obj client.Object) any {
	return reflect.ValueOf(obj).Elem().FieldByName("Spec").Interface()
}
