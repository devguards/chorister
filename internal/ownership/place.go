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

package ownership

import (
	"context"
	"fmt"
	"reflect"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ReasonWrongNamespace is in the condition Ready of a component that names another application or
// domain than that of its namespace.
const ReasonWrongNamespace = "WrongNamespace"

// Place is the domain that a namespace is for, in production or as a sandbox.
type Place struct{ Application, Domain string }

// placeOf goes by the owner that chorister wrote. For a sandbox, that names the sandbox and not its
// domain. The labels say it, which chorister writes in the same step, and the rule "namespaces" of the
// API server keeps others from both. As the name of the namespace has to fit them too, wrong ones could
// at most move the line between application and domain.
func placeOf(ns *corev1.Namespace) (Place, error) {
	kind, rest, _ := strings.Cut(ns.Annotations[Annotation], "/")
	_, name, _ := strings.Cut(rest, "/")
	switch kind {
	case "ChoApplication":
		if domain, ok := strings.CutPrefix(ns.Name, name+"-"); ok && name != "" && domain != "" {
			return Place{name, domain}, nil
		}
	case "ChoSandbox":
		place := Place{ns.Labels[LabelApplication], ns.Labels[LabelDomain]}
		if ns.Name == SandboxNamespace(place.Application, place.Domain, ns.Labels[LabelSandbox]) {
			return place, nil
		}
	}
	return Place{}, &RefusedError{Namespace: ns.Name, Reason: "it has no owner in the annotation " + Annotation + ", or one that doesn't fit its name, so chorister didn't make it for a domain or a sandbox"}
}

// PlaceOf returns what the namespace of that name is for, or a RefusedError if chorister didn't make it.
func PlaceOf(ctx context.Context, reader client.Reader, namespace string) (Place, error) {
	ns := &corev1.Namespace{}
	if err := reader.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return Place{}, err
	}
	return placeOf(ns)
}

// Named returns what the spec of a component says that it belongs to. It works for each kind with
// spec.application and spec.domain, so a new one needs nothing here.
func Named(component client.Object) Place {
	spec := reflect.ValueOf(component).Elem().FieldByName("Spec")
	return Place{spec.FieldByName("Application").String(), spec.FieldByName("Domain").String()}
}

// Belongs returns a RefusedError if a component names another application or domain than that of its
// namespace. Whoever may write into a sandbox can write any name there, and with the one of another
// application would get what is kept for that, such as the backup of its database.
func Belongs(ctx context.Context, reader client.Reader, component client.Object) error {
	place, err := PlaceOf(ctx, reader, component.GetNamespace())
	if err != nil {
		return err
	}
	return place.Check(component)
}

// Check is Belongs for the namespace that p is about.
func (p Place) Check(component client.Object) error {
	named := Named(component)
	if named == p {
		return nil
	}
	return &RefusedError{Namespace: component.GetNamespace(), Reason: fmt.Sprintf("it is for domain %q of application %q, not %q of %q",
		p.Domain, p.Application, named.Domain, named.Application)}
}

// Places maps the names of namespaces to what they are for. One that chorister didn't make isn't there.
type Places map[string]Place

// PlacesOf returns what each of namespaces is for.
func PlacesOf(namespaces []corev1.Namespace) Places {
	places := Places{}
	for i := range namespaces {
		if place, err := placeOf(&namespaces[i]); err == nil {
			places[namespaces[i].Name] = place
		}
	}
	return places
}

// Have tells whether a component is in the namespace of the domain that it names.
func (p Places) Have(component client.Object) bool {
	place, ok := p[component.GetNamespace()]
	return ok && place.Check(component) == nil
}
