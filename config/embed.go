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

// Package config holds what chorister is installed with, for those who have the binary
// and no checkout of the repository.
package config

import (
	"embed"
	"fmt"
	"io/fs"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

//go:embed */*.yaml crd/bases/*.yaml
var files embed.FS

// Objects returns what "kustomize build config/default" prints. It is made the same way,
// from the same files, so there is no second list of objects that could differ.
func Objects() ([]*unstructured.Unstructured, error) {
	return build(files)
}

func build(source fs.FS) ([]*unstructured.Unstructured, error) {
	memory := filesys.MakeFsInMemory()
	err := fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := fs.ReadFile(source, path)
		if err != nil {
			return err
		}
		return memory.WriteFile(path, content)
	})
	if err != nil {
		return nil, fmt.Errorf("unpack the files of chorister: %w", err)
	}
	built, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(memory, "default")
	if err != nil {
		return nil, fmt.Errorf("build the objects of chorister: %w", err)
	}
	var objects []*unstructured.Unstructured
	for _, resource := range built.Resources() {
		content, err := resource.MarshalJSON()
		if err != nil {
			return nil, err
		}
		object := &unstructured.Unstructured{}
		if err := object.UnmarshalJSON(content); err != nil {
			return nil, err
		}
		// kustomize doesn't know that these are in no namespace, and gives them one.
		if object.GroupVersionKind().Group == "admissionregistration.k8s.io" {
			object.SetNamespace("")
		}
		objects = append(objects, object)
	}
	return objects, nil
}
