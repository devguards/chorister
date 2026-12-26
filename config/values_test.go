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

package config

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// leaf is a field of a CRD that holds a single value, with the way there.
type leaf struct {
	path   []string // "[]" is an item of a list, "{}" a value of a map
	schema apiextensionsv1.JSONSchemaProps
}

func (l leaf) String() string { return strings.Join(l.path, ".") }

// with is an object that has only this field.
func (l leaf) with(value string) string {
	for i := len(l.path) - 1; i >= 0; i-- {
		switch l.path[i] {
		case "[]":
			value = "[" + value + "]"
		case "{}":
			value = `{"x":` + value + "}"
		default:
			value = fmt.Sprintf("{%q:%s}", l.path[i], value)
		}
	}
	return value
}

func leaves(props apiextensionsv1.JSONSchemaProps, path ...string) (found []leaf) {
	below := func(name string, props apiextensionsv1.JSONSchemaProps) {
		found = append(found, leaves(props, append(append([]string{}, path...), name)...)...)
	}
	for name, property := range props.Properties {
		if len(path) > 0 || name == "spec" || name == "status" {
			below(name, property)
		}
	}
	if props.Items != nil {
		below("[]", *props.Items.Schema)
	}
	if props.AdditionalProperties != nil && props.AdditionalProperties.Schema != nil {
		below("{}", *props.AdditionalProperties.Schema)
	}
	if props.XIntOrString || props.Type != "object" && props.Type != "array" {
		found = append(found, leaf{path, props})
	}
	return found
}

// Values that a schema could take although Go can't read them, and some that both take.
var (
	oddTimes = []string{
		"2027-01-01t00:00:00z", "2027-01-01T00:00:00z", "2027-01-01t00:00:00Z", // lower case
		"2026-12-31T23:59:60Z", "2026-12-31T23:59:60.000000Z", // a leap second
		"2027-01-01T24:00:00Z", "2027-02-29T00:00:00Z", "2027-13-01T00:00:00Z",
		"10000-01-01T00:00:00Z", "+10000-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "0000-01-01T00:00:00Z",
		// Go would write these in UTC, and there they are in the year 10000 and in the year 0.
		"9999-12-31T23:59:59-01:00", "9999-12-31T23:59:59.000000-01:00", "0001-01-01T00:00:00+01:00",
		"9999-12-31T23:59:59Z", "9999-12-31T23:59:59.999999Z", "9998-12-31T23:59:59.000000-14:00",
		"2027-01-01T00:00:00+25:00", "2027-01-01T00:00:00+01:75", "2027-01-01T00:00:00.000000+99:99",
		"2027-01-01T00:00:00-00:00", "2027-01-01T00:00:00+0100", "2027-01-01T00:00:00+01",
		"2027-01-01T00:00:00x5Z", "2027-01-01T00:00:00,5Z", "2027-01-01T00:00:00.Z", "2027-01-01T00:00:00:000000Z",
		"2027-01-01T00:00:00Z", "2027-01-01T00:00:00.5Z", "2027-01-01T00:00:00.000Z", "2027-01-01T00:00:00.000000000Z",
		"2027-01-01T00:00:00.123456Z", "2027-01-01T00:00:00.123456+02:00",
		"2027-01-01T00:00:00", "2027-01-01", "2027-01-01 00:00:00Z", " 2027-01-01T00:00:00Z", "2027-01-01T00:00:00Z\n",
		"2027-01-01T00:00Z", "2027-W01-1T00:00:00Z", "1798761600", "",
	}
	oddNumbers = []string{
		"0", "1", "-1", "1.0", "1.5", "1e2", "1e18", "1e19", "1e30", "1e300", "2147483648", "-2147483649",
		"9223372036854775807", "9223372036854775808", "-9223372036854775809", "18446744073709551616",
	}
	oddQuantities = []string{
		"1", "+1", "-1", "1Gi", "1.5", ".5", "1.", "1e3", "1E3", "1E", "1e", "1e1.5", "1e.5", "1e+", "1e-5", "1Ki5",
		"1K", "1k",
		"1e99", "1e2147483648", "1e-2147483649", "1e99999999999999999999", "99999999999999999999999999999999",
		"1 Gi", " 1", "1\n", "", "0x10", "1_000", "Inf", "NaN",
	}
)

func (l leaf) values() (values []string) {
	quote := func(texts []string) {
		for _, text := range texts {
			quoted, _ := json.Marshal(text)
			values = append(values, string(quoted))
		}
	}
	quote([]string{"", "x"})
	quote(oddTimes)
	quote(oddQuantities)
	return append(append(values, oddNumbers...), "null", "true", "[]", "{}")
}

// An object that the API server takes and Go can't read stops everybody who reads objects of
// that kind: one bad object fails the whole list. So whatever a schema takes, chorister reads.
// And what it read it can write back.
func TestGoReadsWhateverTheSchemasTake(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	names, err := fs.Glob(files, "crd/bases/*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatalf("no CRDs: %v", err)
	}
	for _, name := range names {
		content, err := files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := yaml.UnmarshalStrict(content, &crd); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, version := range crd.Spec.Versions {
			kind := choristerv1alpha1.GroupVersion.WithKind(crd.Spec.Names.Kind)
			kind.Version = version.Name
			found := leaves(*version.Schema.OpenAPIV3Schema)
			if len(found) == 0 {
				t.Errorf("%s has no fields", kind.Kind)
			}
			for _, l := range found {
				t.Run(kind.Kind+"/"+l.String(), func(t *testing.T) { readable(t, scheme, kind, l) })
			}
		}
	}
}

func readable(t *testing.T, scheme *runtime.Scheme, kind schema.GroupVersionKind, l leaf) {
	var internal apiextensions.JSONSchemaProps
	err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(&l.schema, &internal, nil)
	if err != nil {
		t.Fatal(err)
	}
	validator, _, err := validation.NewSchemaValidator(&internal)
	if err != nil {
		t.Fatal(err)
	}
	takes := func(value string) bool {
		var decoded any
		if err := utiljson.Unmarshal([]byte(value), &decoded); err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		// Null in a field that isn't nullable: the API server takes it out before anybody reads it,
		// or refuses it.
		if decoded == nil {
			return l.schema.Nullable
		}
		return validator.Validate(decoded).IsValid()
	}

	taken := 0
	for _, value := range l.values() {
		if !takes(value) {
			continue
		}
		taken++
		// What the API server stores and sends is what it wrote, not what it was sent: 1e2 is 100.
		var decoded any
		if err := utiljson.Unmarshal([]byte(l.with(value)), &decoded); err != nil {
			t.Fatal(err)
		}
		stored, err := json.Marshal(decoded)
		if err != nil {
			t.Fatal(err)
		}
		object, err := scheme.New(kind)
		if err != nil {
			t.Fatal(err)
		}
		if err, done := inTime(func() error { return json.Unmarshal(stored, object) }); !done {
			t.Fatalf("the schema takes %s, and to read it takes longer than %s", value, patience)
		} else if err != nil {
			t.Errorf("the schema takes %s, and nobody can read it: %v", value, err)
			continue
		}
		written, err := json.Marshal(object)
		if err != nil {
			t.Errorf("the schema takes %s, and it can't be written: %v", value, err)
			continue
		}
		again := valueAt(t, written, l.path)
		if again != "" && !takes(again) {
			t.Errorf("the schema takes %s, and refuses it as Go writes it: %s", value, again)
		}
	}
	if taken == 0 && len(l.schema.Enum) == 0 && l.schema.Pattern == "" {
		t.Errorf("no value of this test fits here, so it checks nothing")
	}
}

// patience is far more than any value needs, and there is one that Go would work on for hours.
const patience = 3 * time.Second

func inTime(read func() error) (err error, done bool) {
	result := make(chan error, 1)
	go func() { result <- read() }()
	select {
	case err := <-result:
		return err, true
	case <-time.After(patience):
		return nil, false
	}
}

// valueAt returns what a written object has at a path, or "" if it left it out.
func valueAt(t *testing.T, object []byte, path []string) string {
	t.Helper()
	for _, name := range path {
		if name == "[]" {
			var list []json.RawMessage
			if err := json.Unmarshal(object, &list); err != nil {
				t.Fatal(err)
			}
			object = list[0]
			continue
		}
		if name == "{}" {
			name = "x"
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(object, &fields); err != nil {
			t.Fatal(err)
		}
		if object = fields[name]; object == nil {
			return ""
		}
	}
	return string(object)
}
