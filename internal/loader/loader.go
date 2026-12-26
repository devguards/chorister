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

// Package loader parses multi-document YAML files containing chorister CRD
// manifests into typed API objects.
package loader

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/quantities"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

// Resources holds the typed objects parsed from a YAML file.
type Resources struct {
	Computes  []choristerv1alpha1.ChoCompute
	Databases []choristerv1alpha1.ChoDatabase
	Networks  []choristerv1alpha1.ChoNetwork
	Caches    []choristerv1alpha1.ChoCache
	Queues    []choristerv1alpha1.ChoQueue
	Storages  []choristerv1alpha1.ChoStorage
}

// typeMeta is used to peek at apiVersion and kind before full deserialization.
type typeMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

var expectedGV = choristerv1alpha1.GroupVersion.String() // "chorister.dev/v1alpha1"

// LoadFile parses multi-document YAML from raw bytes and returns typed resources.
func LoadFile(data []byte) (*Resources, error) {
	docs, err := splitYAMLDocuments(data)
	if err != nil {
		return nil, fmt.Errorf("splitting YAML documents: %w", err)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("no YAML documents found in input")
	}

	res := &Resources{}
	for i, doc := range docs {
		if err := parseDocument(res, doc, i+1); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func parseDocument(res *Resources, doc []byte, index int) error {
	// Convert YAML to JSON for consistent unmarshalling.
	jsonData, err := yaml.YAMLToJSONStrict(doc)
	if err != nil && strings.Contains(err.Error(), "already set in map") {
		return fmt.Errorf("a key is there twice. Is a line with --- missing between two objects? %w", err)
	}
	if err != nil {
		return fmt.Errorf("document %d: invalid YAML: %w", index, err)
	}

	var meta typeMeta
	if err := json.Unmarshal(jsonData, &meta); err != nil {
		return fmt.Errorf("document %d: cannot read apiVersion/kind: %w", index, err)
	}

	gv, err := schema.ParseGroupVersion(meta.APIVersion)
	if err != nil {
		return fmt.Errorf("document %d: invalid apiVersion %q: %w", index, meta.APIVersion, err)
	}
	if gv.String() != expectedGV {
		return fmt.Errorf("document %d: unsupported apiVersion %q (expected %s)", index, meta.APIVersion, expectedGV)
	}

	switch meta.Kind {
	case "ChoCompute":
		obj := choristerv1alpha1.ChoCompute{}
		if err := unmarshalInto(jsonData, &obj); err != nil {
			return fmt.Errorf("document %d (ChoCompute): %w", index, err)
		}
		res.Computes = append(res.Computes, obj)
	case "ChoDatabase":
		obj := choristerv1alpha1.ChoDatabase{}
		if err := unmarshalInto(jsonData, &obj); err != nil {
			return fmt.Errorf("document %d (ChoDatabase): %w", index, err)
		}
		res.Databases = append(res.Databases, obj)
	case "ChoNetwork":
		obj := choristerv1alpha1.ChoNetwork{}
		if err := unmarshalInto(jsonData, &obj); err != nil {
			return fmt.Errorf("document %d (ChoNetwork): %w", index, err)
		}
		res.Networks = append(res.Networks, obj)
	case "ChoCache":
		obj := choristerv1alpha1.ChoCache{}
		if err := unmarshalInto(jsonData, &obj); err != nil {
			return fmt.Errorf("document %d (ChoCache): %w", index, err)
		}
		res.Caches = append(res.Caches, obj)
	case "ChoQueue":
		obj := choristerv1alpha1.ChoQueue{}
		if err := unmarshalInto(jsonData, &obj); err != nil {
			return fmt.Errorf("document %d (ChoQueue): %w", index, err)
		}
		res.Queues = append(res.Queues, obj)
	case "ChoStorage":
		obj := choristerv1alpha1.ChoStorage{}
		if err := unmarshalInto(jsonData, &obj); err != nil {
			return fmt.Errorf("document %d (ChoStorage): %w", index, err)
		}
		res.Storages = append(res.Storages, obj)
	default:
		return fmt.Errorf("document %d: unsupported kind %q (expected one of: ChoCompute, ChoDatabase, ChoNetwork, ChoCache, ChoQueue, ChoStorage)", index, meta.Kind)
	}
	return nil
}

// unmarshalInto refuses fields that obj doesn't have. A program can only send what obj has, so the server would never hear of them.
func unmarshalInto(jsonData []byte, obj client.Object) error {
	if _, found := quantities.Tame(jsonData, obj); len(found) > 0 {
		return fmt.Errorf("%s: %w", found[0].Path, quantities.Error(found[0].Text))
	}
	unknown, err := kjson.UnmarshalStrict(jsonData, obj)
	if err != nil || len(unknown) == 0 {
		return err
	}
	names := make([]string, len(unknown))
	for i, field := range unknown {
		names[i] = field.Error()
	}
	return fmt.Errorf("%q can't be used, is something misspelt? %s", obj.GetName(), strings.Join(names, ", "))
}

// splitYAMLDocuments splits a multi-document YAML stream on "---" separators,
// returning non-empty document bodies. Empty lines stand in for what comes before a
// document, so that the parser counts the lines of the file.
func splitYAMLDocuments(data []byte) ([][]byte, error) {
	var docs [][]byte
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024) // up to 1 MB per line
	var current bytes.Buffer
	finish := func() {
		if len(bytes.TrimSpace(current.Bytes())) > 0 {
			docs = append(docs, bytes.Clone(current.Bytes()))
		}
	}

	for lines := 0; scanner.Scan(); lines++ {
		line := scanner.Text()
		// A comment or the document itself can follow on the same line.
		if rest, ok := strings.CutPrefix(line, "---"); ok && (rest == "" || strings.ContainsAny(rest[:1], " \t\r")) {
			finish()
			current.Reset()
			current.WriteString(strings.Repeat("\n", lines))
			line = rest
		}
		current.WriteString(line)
		current.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil && err != io.EOF {
		return nil, err
	}
	finish()
	return docs, nil
}

// Objects returns all resources, set to a domain and its namespace.
func (r *Resources) Objects(namespace, application, domain string) []client.Object {
	all := make([]client.Object, 0, r.Total())
	for i := range r.Computes {
		r.Computes[i].Spec.Application, r.Computes[i].Spec.Domain = application, domain
		all = append(all, &r.Computes[i])
	}
	for i := range r.Databases {
		r.Databases[i].Spec.Application, r.Databases[i].Spec.Domain = application, domain
		all = append(all, &r.Databases[i])
	}
	for i := range r.Networks {
		r.Networks[i].Spec.Application, r.Networks[i].Spec.Domain = application, domain
		all = append(all, &r.Networks[i])
	}
	for i := range r.Caches {
		r.Caches[i].Spec.Application, r.Caches[i].Spec.Domain = application, domain
		all = append(all, &r.Caches[i])
	}
	for i := range r.Queues {
		r.Queues[i].Spec.Application, r.Queues[i].Spec.Domain = application, domain
		all = append(all, &r.Queues[i])
	}
	for i := range r.Storages {
		r.Storages[i].Spec.Application, r.Storages[i].Spec.Domain = application, domain
		all = append(all, &r.Storages[i])
	}
	for _, obj := range all {
		obj.SetNamespace(namespace)
	}
	return all
}

// Total returns the number of resources loaded.
func (r *Resources) Total() int {
	return len(r.Computes) + len(r.Databases) + len(r.Networks) +
		len(r.Caches) + len(r.Queues) + len(r.Storages)
}
