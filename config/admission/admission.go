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
	_ "embed"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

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
