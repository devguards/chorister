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
	_ "embed"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// Kinds are the kinds of the rules.
var Kinds = []schema.GroupVersionKind{
	{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "ValidatingAdmissionPolicy"},
	{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "ValidatingAdmissionPolicyBinding"},
}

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

// Problems says which rules are missing in the cluster, or differ from what Objects
// returns. An empty answer means that they are installed, not that nobody got round them
// before.
func Problems(ctx context.Context, reader client.Reader, namespace string) ([]string, error) {
	want, err := Objects(namespace)
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, object := range want {
		name := object.GetKind() + " " + object.GetName()
		have := &unstructured.Unstructured{}
		have.SetGroupVersionKind(object.GroupVersionKind())
		err := reader.Get(ctx, client.ObjectKeyFromObject(object), have)
		switch {
		case errors.IsNotFound(err) || meta.IsNoMatchError(err):
			problems = append(problems, name+" is missing")
		case err != nil:
			return nil, err
		case !equality.Semantic.DeepEqual(withDefaults(object).Object["spec"], have.Object["spec"]):
			problems = append(problems, name+" is not the one of this version of chorister")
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
	for key, value := range map[string]any{
		"matchPolicy": "Equivalent", "namespaceSelector": map[string]any{}, "objectSelector": map[string]any{},
	} {
		if _, set := constraints[key]; !set {
			constraints[key] = value
		}
	}
	rules, _ := constraints["resourceRules"].([]any)
	for _, rule := range rules {
		if content, ok := rule.(map[string]any); ok && content["scope"] == nil {
			content["scope"] = "*"
		}
	}
	object.Object["spec"].(map[string]any)["matchConstraints"] = constraints
	return object
}
