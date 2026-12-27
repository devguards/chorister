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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/runtime"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/redact"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/diff"
)

// What chorister reads can change although nobody edits the object: the API server fills in
// the defaults of the kind, and leaves out fields that the kind doesn't have, whenever
// somebody reads it. The generation stays the same then. So chorister keeps hashes of what
// was there after the last edit (status.audited.specParts), and compares them with what it
// reads. What differs opens and starts nothing until somebody edits that part.

// errUnedited stops what would open or start something because of such a change.
var errUnedited = errors.New("the content changed although nobody edited it")

const (
	actionUnedited     = "SpecChangedWithoutEdit"
	actionUneditedOver = "SpecChangedWithoutEditOver"

	uneditedDetail = "changedWithoutEdit"

	// uneditedInterval is how often chorister looks again at an object that it holds back.
	// Nothing tells it when the kind is right again.
	uneditedInterval = time.Minute
)

// contentKind is what chorister ships as the kind of an object.
type contentKind struct {
	// version changes with everything that decides how an object reads, and with how its hashes are written.
	version string
	schema  *structuralschema.Structural
}

// contentKinds are the kinds of this program, by name. An error is one in the program itself.
var contentKinds = sync.OnceValue(func() map[string]func(spec reflect.Type) contentKind {
	shipped, err := admission.Schemas()
	if err != nil {
		panic(err)
	}
	kinds := map[string]func(reflect.Type) contentKind{}
	for _, object := range shipped {
		definition := &apiextensionsv1.CustomResourceDefinition{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, definition); err != nil {
			panic(err)
		}
		props := definition.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
		internal := &apiextensions.JSONSchemaProps{}
		if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(&props, internal, nil); err != nil {
			panic(err)
		}
		structural, err := structuralschema.NewStructural(internal)
		if err != nil {
			panic(err)
		}
		var once sync.Once
		var kind contentKind
		kinds[definition.Spec.Names.Kind] = func(spec reflect.Type) contentKind {
			once.Do(func() { kind = contentKind{shortHash(props, jsonShape(spec), diff.HashFormat()), structural} })
			return kind
		}
	}
	return kinds
})

// jsonShape describes how a type is written as JSON. Whether an empty field is written at all
// is only in its Go type, not in the kind.
func jsonShape(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return t.Kind().String() + " " + jsonShape(t.Elem())
	case reflect.Struct:
		if t.PkgPath() != reflect.TypeFor[choristerv1alpha1.AuditedState]().PkgPath() {
			return t.String() // Those of Kubernetes write themselves.
		}
		var fields []string
		for i := range t.NumField() {
			fields = append(fields, t.Field(i).Tag.Get("json")+" "+jsonShape(t.Field(i).Type))
		}
		return "{" + redact.Join(fields, "; ") + "}"
	}
	return t.String()
}

func specOf(obj client.Object) reflect.Value {
	return reflect.ValueOf(obj).Elem().FieldByName("Spec")
}

func kindOf(obj client.Object) contentKind {
	return contentKinds()[reflect.TypeOf(obj).Elem().Name()](specOf(obj).Type())
}

// specWithDefaults returns the spec of obj as JSON. The defaults that chorister ships count
// as part of it, whether the API server has put them in or not: a new version of chorister
// starts before the kinds are up to date.
func specWithDefaults(obj client.Object) map[string]any {
	data, err := json.Marshal(specOf(obj).Interface())
	if err != nil {
		panic(err) // Only for a Go type that can't be written as JSON, and so for the rest.
	}
	spec := map[string]any{}
	if err := utiljson.Unmarshal(data, &spec); err != nil {
		panic(err)
	}
	defaulting.Default(spec, kindOf(obj).schema)
	return spec
}

// specWithoutDefaults leaves out what has the default that chorister ships. So the next
// version can have a new field with a default, and what it reads is still the same. A default
// that somebody else put into the kind stays in.
func specWithoutDefaults(obj client.Object) map[string]any {
	spec := specWithDefaults(obj)
	dropDefaults(spec, kindOf(obj).schema)
	return spec
}

func dropDefaults(value any, schema *structuralschema.Structural) {
	if schema == nil {
		return
	}
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			dropDefaults(item, schema.Items)
		}
	case map[string]any:
		for name, child := range v {
			props, known := schema.Properties[name]
			if !known {
				if schema.AdditionalProperties != nil {
					dropDefaults(child, schema.AdditionalProperties.Structural)
				}
				continue
			}
			dropDefaults(child, &props)
			if props.Default.Object == nil {
				continue
			}
			shipped := runtime.DeepCopyJSONValue(props.Default.Object)
			defaulting.Default(shipped, &props)
			dropDefaults(shipped, &props)
			if equality.Semantic.DeepEqual(child, shipped) {
				delete(v, name)
			}
		}
	}
}

// specHashes returns the hashes of the spec of obj, see diff.PartHashes.
func specHashes(obj client.Object) map[string]string {
	data, err := json.Marshal(specWithDefaults(obj))
	if err != nil {
		panic(err)
	}
	hashes, err := diff.PartHashes(data)
	if err != nil {
		panic(err)
	}
	return hashes
}

// auditedOf returns status.audited of obj, which every kind has whose content is compared.
func auditedOf(obj client.Object) *choristerv1alpha1.AuditedState {
	return *auditedIn(obj)
}

func auditedIn(obj client.Object) **choristerv1alpha1.AuditedState {
	return reflect.ValueOf(obj).Elem().FieldByName("Status").FieldByName("Audited").Addr().Interface().(**choristerv1alpha1.AuditedState)
}

// noteContent keeps in the status of a component what its spec was after the last edit, and
// what changed since without one. Nobody is told: in a sandbox it can run, and only a
// promotion of it is refused.
func noteContent(ctx context.Context, c client.Client, obj client.Object) error {
	next := &choristerv1alpha1.AuditedState{Generation: editedGeneration(obj), SpecKind: kindOf(obj).version, SpecParts: specHashes(obj)}
	keepUnedited(obj, next, map[string]string{})
	audited := auditedIn(obj)
	if equality.Semantic.DeepEqual(*audited, next) {
		return nil
	}
	*audited = next
	return c.Status().Update(ctx, obj)
}

// readsAnew tells that the hashes on record are those of another version of chorister.
func readsAnew(obj client.Object) bool {
	audited := auditedOf(obj)
	return audited != nil && audited.SpecParts != nil && audited.SpecKind != kindOf(obj).version
}

// unedited returns the parts of the spec that changed without an edit since they were
// recorded, with the hash of what they are now.
func unedited(obj client.Object) map[string]string {
	audited := auditedOf(obj)
	if audited == nil || audited.SpecParts == nil {
		return nil
	}
	hashes := specHashes(obj)
	found := map[string]string{}
	for _, part := range diff.ChangedParts(audited.SpecParts, hashes) {
		before, was := audited.Unedited[part]
		switch {
		case audited.Generation != editedGeneration(obj):
			// Somebody edited it. If the part is still as it was found, that was about another one.
			if !was || before != hashes[part] {
				continue
			}
		case audited.SpecKind != kindOf(obj).version:
			if !was {
				continue
			}
		}
		found[part] = hashes[part]
	}
	return found
}

// uneditedEvents returns the events about a spec that nobody edited since the last event.
func uneditedEvents(obj client.Object, next *choristerv1alpha1.AuditedState) ([]audit.Event, error) {
	audited := auditedOf(obj)
	found, anew := unedited(obj), readsAnew(obj)
	if audited.SpecParts == nil || !anew && maps.Equal(found, audited.Unedited) {
		return nil, nil
	}
	data, err := json.Marshal(specOf(obj).Interface())
	if err != nil {
		return nil, err
	}
	hashes := specHashes(obj)
	details, err := specDetails(data, hashes, audited.SpecParts)
	if err != nil {
		return nil, err
	}
	delete(details, undoneDetail)
	details["generation"] = strconv.FormatInt(editedGeneration(obj), 10)
	next.SpecKind, next.SpecParts = kindOf(obj).version, hashes
	changed := diff.ChangedParts(audited.SpecParts, hashes)
	keepUnedited(obj, next, map[string]string{})

	event := func(action, result, reason string) []audit.Event {
		details["reason"], details["object"] = reason, objectName(obj)
		details[actorUnknownDetail] = "nobody edited this object, so nothing says who caused it. " +
			"Events about the kinds of chorister (Schemas...) tell of changes to those"
		return []audit.Event{newAuditEvent(obj, action, auditActorUnknown, result, details)}
	}
	switch {
	case !maps.Equal(found, audited.Unedited) && len(found) > 0:
		consequence := "Nothing opens or starts because of it"
		switch obj.(type) {
		case *choristerv1alpha1.ChoDomainMembership:
			consequence = "The access goes on, and ends, as somebody wrote it last"
		case *choristerv1alpha1.ChoCluster:
			consequence = "dns, observability, databaseBackups and withoutAuditLog go on as somebody wrote them last. For the rest, chorister goes by what is there now"
		}
		return event(actionUnedited, auditResultFailure, "the content of this object is not the one after its last edit, although it is still generation "+
			details["generation"]+". A default in its kind does that, for instance. "+consequence), nil
	case len(found) == 0 && len(audited.Unedited) > 0:
		delete(details, "changed")
		return event(actionUneditedOver, auditResultSuccess, "the content of this object is again the one after its last edit"), nil
	case len(changed) > len(found):
		return event(strings.TrimPrefix(auditSubjectOf(obj).kind, "Cho")+"ReadDifferently", auditResultSuccess,
			"this is another version of chorister, which can read the same object differently. If the difference doesn't come from the new version, "+
				"something changed the object without an edit at the same time"), nil
	}
	return nil, nil
}

// editedSince returns the event that somebody edited all that had changed without an edit, if
// that is what next, the record of a later generation, says.
func editedSince(obj client.Object, next *choristerv1alpha1.AuditedState, actor string) []audit.Event {
	audited := auditedOf(obj)
	if audited == nil || audited.Generation == editedGeneration(obj) || len(audited.Unedited) == 0 || len(next.Unedited) > 0 {
		return nil
	}
	return []audit.Event{newAuditEvent(obj, actionUneditedOver, actor, auditResultSuccess,
		map[string]string{"object": objectName(obj), "reason": "what changed without an edit was edited since"})}
}

// objectName names obj in events about its content. The evidence goes by it.
func objectName(obj client.Object) string {
	return reflect.TypeOf(obj).Elem().Name() + " " + strings.TrimPrefix(obj.GetNamespace()+"/"+obj.GetName(), "/")
}

// keepUnedited leaves on record what the parts were that changed without an edit and that
// nobody edited since, and says so in the event about an edit.
func keepUnedited(obj client.Object, next *choristerv1alpha1.AuditedState, details map[string]string) {
	audited := auditedOf(obj)
	if audited == nil {
		return
	}
	next.Unedited = unedited(obj)
	for part := range next.Unedited {
		delete(next.SpecParts, part)
		if hash, ok := audited.SpecParts[part]; ok {
			next.SpecParts[part] = hash
		}
	}
	var taken []string
	for _, part := range slices.Sorted(maps.Keys(audited.Unedited)) {
		if _, still := next.Unedited[part]; !still && next.SpecParts[part] != audited.SpecParts[part] {
			taken = append(taken, part)
		}
	}
	if len(audited.Unedited) > 0 && len(diff.ChangedParts(audited.SpecParts, next.SpecParts)) == 0 {
		delete(details, "changed") // It would say that only the order did.
		delete(details, undoneDetail)
		details[uneditedDetail] = "this edit took out what had changed without an edit, so nothing differs from the last one"
	}
	if len(taken) > 0 {
		details[uneditedDetail] = redact.Join(taken, ", ") + " had changed without an edit, and was edited since. That counts as edited now. " +
			"What of it nobody typed in may still be there: compare changedFields"
	}
	if len(next.Unedited) > 0 {
		details["heldBack"] = redact.Join(slices.Sorted(maps.Keys(next.Unedited)), ", ") + " changed without an edit, and this edit was not about that"
	}
}

// uneditedParts names what changed without an edit, with the fields.
func uneditedParts(obj client.Object) []string {
	parts := slices.Sorted(maps.Keys(unedited(obj)))
	hashes := specHashes(obj)
	names := make([]string, 0, len(parts))
	for _, part := range parts {
		var fields []string
		for _, field := range diff.ChangedFields(auditedOf(obj).SpecParts, hashes) {
			if name, ok := strings.CutPrefix(field, part+"/"); ok {
				fields = append(fields, name)
			}
		}
		if len(fields) > 0 {
			part += " (" + redact.Join(fields, ", ") + ")"
		}
		names = append(names, part)
	}
	return names
}

// uneditedMessage says for the status what changed without an edit, and what to do.
func uneditedMessage(obj client.Object) string {
	return joinMessages(append([]string{fmt.Sprintf("Nothing opens or starts because of this object, as its content changed although nobody edited it. "+
		"If what is there now is wrong, take it out with an edit. If it is right, take it out and put it in again. "+
		"The audit log has it under %s. What changed", actionUnedited)}, uneditedParts(obj)...))
}

// checkEdited returns an error with errUnedited if somebody else than an editor changed a
// component of a sandbox. No sandbox has it like this because of a person, so nobody can ask
// for it in production.
func (content promotionContent) checkEdited() error {
	var changed []string
	for _, r := range content {
		if parts := uneditedParts(r.object); len(parts) > 0 {
			changed = append(changed, r.kind+"/"+r.object.GetName()+": "+redact.Join(parts, ", "))
		}
	}
	if len(changed) == 0 {
		return nil
	}
	return fmt.Errorf("%w. If what is there now is wrong, take it out with an edit. If it is right, take it out and put it in again. "+
		"Then ask again. A changed kind (CustomResourceDefinition) does that, which the audit log has under Schemas. %s", errUnedited, redact.Join(changed, "; "))
}
