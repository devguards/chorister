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

// Package admission holds the rules that the API server checks for chorister, for those
// who install them without kustomize.
package admission

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/chorister-dev/chorister/config"
)

// Kinds are the kinds of the rules.
var Kinds = []schema.GroupVersionKind{
	{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "ValidatingAdmissionPolicy"},
	{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "ValidatingAdmissionPolicyBinding"},
}

// WebhookKinds are the kinds of what makes the API server ask chorister's webhooks.
var WebhookKinds = []schema.GroupVersionKind{
	{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "MutatingWebhookConfiguration"},
	{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "ValidatingWebhookConfiguration"},
}

// SchemaKind is the kind of what says which fields chorister's own objects have, and which
// values the API server puts into those that say nothing about a field.
var SchemaKind = schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}

//go:embed policies.yaml
var policies string

// namePrefix is what config/default puts in front of the names.
const namePrefix = "chorister-"

// Objects returns the policies and their bindings for a controller in namespace.
func Objects(namespace string) ([]*unstructured.Unstructured, error) {
	var objects []*unstructured.Unstructured
	for text := range strings.SplitSeq(strings.ReplaceAll(policies, `"cho-system"`, `"`+namespace+`"`), "\n---\n") {
		object := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(text), &object.Object); err != nil {
			return nil, fmt.Errorf("read the admission policies: %w", err)
		}
		object.SetName(namePrefix + object.GetName())
		if name, bound, _ := unstructured.NestedString(object.Object, "spec", "policyName"); bound {
			if err := unstructured.SetNestedField(object.Object, namePrefix+name, "spec", "policyName"); err != nil {
				return nil, err
			}
		}
		objects = append(objects, object)
	}
	return objects, nil
}

// shipped is what chorister is installed with. To build it takes a moment, so that is done once.
var shipped = sync.OnceValues(config.Objects)

// Webhooks returns the configurations of the webhooks of a controller in namespace, as the
// API server stores them. Only the certificate to trust is missing.
func Webhooks(namespace string) ([]*unstructured.Unstructured, error) {
	all, err := shipped()
	if err != nil {
		return nil, fmt.Errorf("read the configurations of the webhooks: %w", err)
	}
	var objects []*unstructured.Unstructured
	for _, object := range all {
		if !slices.Contains(WebhookKinds, object.GroupVersionKind()) {
			continue
		}
		object = object.DeepCopy()
		for _, hook := range hooksOf(object) {
			service, _, err := unstructured.NestedMap(hook, "clientConfig", "service")
			if err != nil {
				return nil, err
			}
			service["namespace"], service["port"] = namespace, int64(443)
			hook["clientConfig"] = map[string]any{"service": service}
			defaults(hook, map[string]any{"matchPolicy": "Equivalent", "namespaceSelector": map[string]any{},
				"objectSelector": map[string]any{}, "timeoutSeconds": int64(10)})
			if object.GetKind() == "MutatingWebhookConfiguration" {
				defaults(hook, map[string]any{"reinvocationPolicy": "Never"})
			}
			everyScope(hook["rules"])
		}
		objects = append(objects, object)
	}
	if len(objects) != len(WebhookKinds) {
		return nil, fmt.Errorf("found %d configurations of the webhooks in this program instead of %d",
			len(objects), len(WebhookKinds))
	}
	return objects, nil
}

// Schemas returns the CustomResourceDefinitions of chorister, as the API server stores them.
func Schemas() ([]*unstructured.Unstructured, error) {
	all, err := shipped()
	if err != nil {
		return nil, fmt.Errorf("read the kinds of chorister: %w", err)
	}
	var objects []*unstructured.Unstructured
	for _, object := range all {
		if object.GroupVersionKind() != SchemaKind {
			continue
		}
		// The API server knows it in this type, so it leaves out the same as this does.
		definition := &apiextensionsv1.CustomResourceDefinition{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, definition); err != nil {
			return nil, fmt.Errorf("read %s: %w", object.GetName(), err)
		}
		apiextensionsv1.SetDefaults_CustomResourceDefinitionSpec(&definition.Spec)
		text, err := json.Marshal(definition)
		if err != nil {
			return nil, err
		}
		stored := &unstructured.Unstructured{}
		if err := stored.UnmarshalJSON(text); err != nil {
			return nil, err
		}
		unstructured.RemoveNestedField(stored.Object, "status")
		objects = append(objects, stored)
	}
	if len(objects) == 0 {
		return nil, errors.New("found no kinds of chorister in this program")
	}
	return objects, nil
}

// WebhookService returns the Service that the API server asks the webhooks of a controller in namespace through.
func WebhookService(namespace string) (*corev1.Service, error) {
	all, err := shipped()
	if err != nil {
		return nil, fmt.Errorf("read the Service of the webhooks: %w", err)
	}
	for _, object := range all {
		if object.GetKind() == "Service" && object.GetName() == namePrefix+"webhook-service" {
			service := &corev1.Service{}
			err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, service)
			service.Namespace = namespace
			return service, err
		}
	}
	return nil, errors.New("this program has no Service of the webhooks")
}

// Rights returns the ClusterRole that chorister is installed with. It is made from what the code says it needs.
var Rights = sync.OnceValues(func() (*rbacv1.ClusterRole, error) {
	all, err := shipped()
	if err != nil {
		return nil, fmt.Errorf("read the rights of chorister: %w", err)
	}
	for _, object := range all {
		if object.GetKind() == "ClusterRole" && object.GetName() == namePrefix+"manager-role" {
			role := &rbacv1.ClusterRole{}
			return role, runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, role)
		}
	}
	return nil, errors.New("this program has no ClusterRole of chorister")
})

// Differences says where a rule in the cluster differs from what chorister ships: the first
// few places, and how many more there are.
func Differences(shipped, have *unstructured.Unstructured) string {
	var places []string
	differ("", content(withDefaults(shipped)), content(have), &places)
	slices.Sort(places)
	const most = 5
	if more := len(places) - most; more > 0 {
		places = append(places[:most], fmt.Sprintf("and %d more", more))
	}
	return strings.Join(places, ", ")
}

func differ(path string, want, have any, places *[]string) {
	if equality.Semantic.DeepEqual(want, have) {
		return
	}
	a, isMap := want.(map[string]any)
	b, both := have.(map[string]any)
	if isMap && both {
		for key := range a {
			if _, there := b[key]; !there {
				*places = append(*places, strings.TrimPrefix(path+"."+key, ".")+" is gone")
			}
		}
		for key, value := range b {
			if old, there := a[key]; there {
				differ(path+"."+key, old, value, places)
			} else {
				*places = append(*places, strings.TrimPrefix(path+"."+key, ".")+" is new: "+short(value))
			}
		}
		return
	}
	before, isList := want.([]any)
	after, both := have.([]any)
	if isList && both && len(before) == len(after) {
		for i := range before {
			differ(fmt.Sprintf("%s[%d]", path, i), before[i], after[i], places)
		}
		return
	}
	*places = append(*places, strings.TrimPrefix(path, ".")+" is now "+short(have))
}

func short(value any) string {
	text, _ := json.Marshal(value) // it came from JSON
	if len(text) > 200 {
		return strings.ToValidUTF8(string(text[:200]), "") + "..."
	}
	return string(text)
}

// hooksOf returns the webhooks in a configuration, to change them in place.
func hooksOf(object *unstructured.Unstructured) []map[string]any {
	list, _ := object.Object["webhooks"].([]any)
	hooks := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if hook, ok := item.(map[string]any); ok {
			hooks = append(hooks, hook)
		}
	}
	return hooks
}

// Trusts returns the certificates that the API server accepts from the webhooks in a
// configuration, as in the object. If they differ among them, that is no certificate.
func Trusts(object *unstructured.Unstructured) string {
	trusted := ""
	for i, hook := range hooksOf(object) {
		bundle, _, _ := unstructured.NestedString(hook, "clientConfig", "caBundle")
		if i > 0 && bundle != trusted {
			return "different ones"
		}
		trusted = bundle
	}
	return trusted
}

// Trust sets the certificates that the API server accepts from the webhooks.
func Trust(object *unstructured.Unstructured, bundle string) {
	for _, hook := range hooksOf(object) {
		if caller, ok := hook["clientConfig"].(map[string]any); ok && bundle != "" {
			caller["caBundle"] = bundle
		}
	}
}

// Rule is one of the objects that chorister ships for the API server to check others by.
type Rule struct {
	// Name is the kind and the name.
	Name string
	// Problem says what is wrong with the one in the cluster, or is empty.
	Problem string
	// Object is the one in the cluster, nil if there is none.
	Object *unstructured.Unstructured
	// Version is that of what chorister ships: a hash of the content.
	Version string
}

// Look compares shipped objects with those in the cluster.
func Look(ctx context.Context, reader client.Reader, shipped []*unstructured.Unstructured) ([]Rule, error) {
	have := map[string]*unstructured.Unstructured{}
	listed := map[schema.GroupVersionKind]bool{}
	rules := make([]Rule, 0, len(shipped))
	for _, object := range shipped {
		kind := object.GroupVersionKind()
		if kind == SchemaKind { // Those of others are large, and there can be hundreds.
			one := &unstructured.Unstructured{}
			one.SetGroupVersionKind(kind)
			err := reader.Get(ctx, client.ObjectKeyFromObject(object), one)
			if client.IgnoreNotFound(err) != nil {
				return nil, err
			}
			if err == nil {
				have[kind.Kind+" "+one.GetName()] = one
			}
		} else if !listed[kind] { // One request for all of a kind.
			listed[kind] = true
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(kind)
			if err := reader.List(ctx, list); err != nil && !meta.IsNoMatchError(err) {
				return nil, err
			}
			for i := range list.Items {
				have[kind.Kind+" "+list.Items[i].GetName()] = &list.Items[i]
			}
		}
		rule := Rule{Name: object.GetKind() + " " + object.GetName()}
		rule.Object = have[rule.Name]
		want := content(withDefaults(object))
		text, err := json.Marshal(want)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(text)
		rule.Version = hex.EncodeToString(sum[:4])
		switch {
		case rule.Object == nil:
			rule.Problem = rule.Name + " is missing"
		case !equality.Semantic.DeepEqual(want, content(rule.Object)):
			rule.Problem = rule.Name + " is not the one of this version of chorister"
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// content is what counts in a rule. Which certificate the webhooks have is not part of it,
// because chorister makes that itself.
func content(object *unstructured.Unstructured) any {
	if object.Object["webhooks"] == nil {
		return object.Object["spec"]
	}
	object = object.DeepCopy()
	for _, hook := range hooksOf(object) {
		unstructured.RemoveNestedField(hook, "clientConfig", "caBundle")
	}
	return object.Object["webhooks"]
}

// Problems says which rules are missing in the cluster, or differ from what Objects, Webhooks
// and Schemas return. An empty answer means that they are installed, not that nobody got round
// them before.
func Problems(ctx context.Context, reader client.Reader, namespace string) ([]string, error) {
	policies, err := Objects(namespace)
	if err != nil {
		return nil, err
	}
	webhooks, err := Webhooks(namespace)
	if err != nil {
		return nil, err
	}
	schemas, err := Schemas()
	if err != nil {
		return nil, err
	}
	rules, err := Look(ctx, reader, slices.Concat(policies, webhooks, schemas))
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, rule := range rules {
		if rule.Problem != "" {
			problems = append(problems, rule.Problem)
		}
	}
	return problems, nil
}

// withDefaults adds what the API server fills in when it stores a policy.
func withDefaults(object *unstructured.Unstructured) *unstructured.Unstructured {
	object = object.DeepCopy()
	constraints, found, _ := unstructured.NestedMap(object.Object, "spec", "matchConstraints")
	if !found {
		return object
	}
	defaults(constraints, map[string]any{
		"matchPolicy": "Equivalent", "namespaceSelector": map[string]any{}, "objectSelector": map[string]any{},
	})
	everyScope(constraints["resourceRules"])
	object.Object["spec"].(map[string]any)["matchConstraints"] = constraints
	return object
}

// defaults sets what isn't set.
func defaults(object, values map[string]any) {
	for key, value := range values {
		if _, set := object[key]; !set {
			object[key] = value
		}
	}
}

func everyScope(rules any) {
	list, _ := rules.([]any)
	for _, rule := range list {
		if content, ok := rule.(map[string]any); ok {
			defaults(content, map[string]any{"scope": "*"})
		}
	}
}
