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

package loader

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestLoadFile_SingleCompute(t *testing.T) {
	input := []byte(`
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
spec:
  application: myapp
  domain: payments
  image: myregistry/api:v1
`)
	res, err := LoadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Computes) != 1 {
		t.Fatalf("expected 1 compute, got %d", len(res.Computes))
	}
	if res.Computes[0].Name != "api" {
		t.Fatalf("expected name api, got %s", res.Computes[0].Name)
	}
	if res.Computes[0].Spec.Image != "myregistry/api:v1" {
		t.Fatalf("expected image myregistry/api:v1, got %s", res.Computes[0].Spec.Image)
	}
}

func TestLoadFile_MultiDocument(t *testing.T) {
	input := []byte(`---
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
spec:
  application: myapp
  domain: payments
  image: myregistry/api:v1
---
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata:
  name: main
spec:
  application: myapp
  domain: payments
  engine: postgres
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCache
metadata:
  name: sessions
spec:
  application: myapp
  domain: payments
  size: small
`)
	res, err := LoadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total() != 3 {
		t.Fatalf("expected 3 total resources, got %d", res.Total())
	}
	if len(res.Computes) != 1 {
		t.Fatalf("expected 1 compute, got %d", len(res.Computes))
	}
	if len(res.Databases) != 1 {
		t.Fatalf("expected 1 database, got %d", len(res.Databases))
	}
	if len(res.Caches) != 1 {
		t.Fatalf("expected 1 cache, got %d", len(res.Caches))
	}
}

func TestLoadFile_AllSixTypes(t *testing.T) {
	input := []byte(`---
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
spec:
  application: myapp
  domain: payments
  image: myregistry/api:v1
---
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata:
  name: main
spec:
  application: myapp
  domain: payments
  engine: postgres
---
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata:
  name: public
spec:
  application: myapp
  domain: payments
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCache
metadata:
  name: sessions
spec:
  application: myapp
  domain: payments
---
apiVersion: chorister.dev/v1alpha1
kind: ChoQueue
metadata:
  name: events
spec:
  application: myapp
  domain: payments
  type: nats
---
apiVersion: chorister.dev/v1alpha1
kind: ChoStorage
metadata:
  name: uploads
spec:
  application: myapp
  domain: payments
  variant: object
`)
	res, err := LoadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total() != 6 {
		t.Fatalf("expected 6 total resources, got %d", res.Total())
	}
}

func TestLoadFile_EmptyInput(t *testing.T) {
	_, err := LoadFile([]byte(""))
	if err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestLoadFile_UnsupportedKind(t *testing.T) {
	input := []byte(`
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata:
  name: myapp
`)
	_, err := LoadFile(input)
	if err == nil {
		t.Fatal("expected error for unsupported kind")
	}
}

func TestLoadFile_WrongAPIVersion(t *testing.T) {
	input := []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: test
`)
	_, err := LoadFile(input)
	if err == nil {
		t.Fatal("expected error for wrong apiVersion")
	}
}

func TestLoadFile_MissingSeparator(t *testing.T) {
	compute := "apiVersion: chorister.dev/v1alpha1\nkind: ChoCompute\nmetadata: {name: api}\n"
	network := "apiVersion: chorister.dev/v1alpha1\nkind: ChoNetwork\nmetadata: {name: api}\n"

	// The line is that of the file, not of the document.
	_, err := LoadFile([]byte(compute + "---\n" + compute + network))
	if err == nil || !strings.Contains(err.Error(), `line 8: key "apiVersion" already set`) || !strings.Contains(err.Error(), "---") {
		t.Errorf("want the second apiVersion refused with its line, got %v", err)
	}
	_, err = LoadFile([]byte(compute + "---\n" + strings.Replace(network, "name: api", "nme: api", 1)))
	if err == nil || !strings.Contains(err.Error(), "document 2 (ChoNetwork)") {
		t.Errorf("want the second document named as the second, got %v", err)
	}
	// With a comment behind it, the parser would take the first document and drop the rest.
	res, err := LoadFile([]byte(compute + "--- # the way out\n" + network))
	if err != nil || res.Total() != 2 {
		t.Errorf("want both objects, got %+v, %v", res, err)
	}
}

// A field that nobody knows is refused with its name, or somebody believes that it does something.
func TestLoadFile_UnknownFields(t *testing.T) {
	_, err := LoadFile([]byte(`
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata: {name: out}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: api, label: {a: b}}
spec:
  image: "x:1"
  replcias: 3
  Variant: job
  resources: {limits: {cpu: "1"}, limit: {memory: 1Gi}}
`))
	if err == nil {
		t.Fatal("want it refused")
	}
	for _, want := range []string{`(ChoCompute): "api"`, `"metadata.label"`, `"spec.replcias"`, `"spec.Variant"`, `"spec.resources.limit"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s isn't in %q", want, err)
		}
	}
}

// What the repository itself gives people to apply has no unknown field.
func TestLoadFile_OurOwnFiles(t *testing.T) {
	loaded := 0
	for _, dir := range []string{"../../config/samples", "../../test"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			docs, err := splitYAMLDocuments(data)
			if err != nil {
				return err
			}
			for i, doc := range docs {
				if !applied.Match(doc) {
					continue
				}
				res := &Resources{}
				if err := parseDocument(res, doc, i); err != nil {
					t.Errorf("%s: %v", path, err)
				}
				loaded += res.Total()
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if loaded < 20 {
		t.Errorf("only %d objects were there", loaded)
	}
}

var applied = regexp.MustCompile(`(?m)^kind: Cho(Compute|Database|Network|Cache|Queue|Storage)$`)
