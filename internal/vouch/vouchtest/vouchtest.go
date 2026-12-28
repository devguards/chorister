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

// Package vouchtest holds the rules for seals to what earlier versions of chorister sealed.
package vouchtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/chorister-dev/chorister/internal/vouch"
)

// writeSeals is the environment variable that has Keeps write the file for a new version.
const writeSeals = "WRITE_SEALS"

// How to add something, for whoever meets a red test.
const howTo = `An update to this version of chorister would find no good seal on what is there: it would close every way in
production, and the audit log would say that somebody wrote past chorister. If you want to add something:
1. Leave the lists in vouch.Parts as they are, and put what is new into a list of its own at the end. For a new field in
   something that is one part as JSON, that list is empty ({}), and the field has omitempty. The comment on vouch.Parts says more.
2. Where the new part is read, a seal from before must give the strictest value. If that isn't what a missing part means
   anyway, ask vouch.Version whether the seal knows it.
3. Run this test once with ` + writeSeals + `=1. That adds a file for the new version. Never change or delete the file of an older one.
4. Test that nobody can change the new field without breaking the seal. This test can't notice a field that is in no list.`

// sample is what is in a file: objects as one version of chorister sealed and saved them.
type sample[T any] struct {
	Bare   *T `json:"bare"`   // with nothing that can be left out
	Filled *T `json:"filled"` // with something in each field
}

// Keeps checks one kind of seal against testdata/seals/NAME-vN.json, which has what version N of its rule
// sealed. That has to stay good. And what is sealed now has to be the same as in the newest file, so
// nobody changes what a seal is for without a new version.
//
// seal puts the seal into the object and returns it.
//
// takenOut is for a kind that was sealed with fields that chorister doesn't have any more: the last version that had
// them. Nobody can read them now, so nobody can tell what the seal of the filled object was for, and it must not be
// good. The one without them has to stay good like any other.
func Keeps[T any](t *testing.T, name string, bare T, seal func(*T) string, good func(*T) bool, takenOut ...int) {
	t.Helper()
	vouch.Use([]byte("the key of the tests"))
	now := sample[T]{&bare, new(T)}
	fill(t, reflect.ValueOf(now.Filled).Elem(), "")
	seals := []string{seal(now.Bare), seal(now.Filled)}
	if !good(now.Bare) || !good(now.Filled) {
		t.Fatalf("%s: chorister doesn't know its own seal", name)
	}
	version := vouch.Version(seals[0])
	for v := 1; v <= version; v++ {
		file := filepath.Join("testdata", "seals", fmt.Sprintf("%s-v%d.json", name, v))
		data, err := os.ReadFile(file) // #nosec G304 -- a file of the tests
		if os.IsNotExist(err) && v == version && os.Getenv(writeSeals) != "" {
			data = write(t, file, now)
		} else if err != nil {
			t.Fatalf("%s: %v. Each version of the rule for this seal needs its file.\n%s", name, err, howTo)
		}
		var then sample[T]
		if err := json.Unmarshal(data, &then); err != nil {
			t.Fatal(err)
		}
		if len(takenOut) > 0 && v <= takenOut[0] {
			if good(then.Filled) {
				t.Errorf("%s: a seal of version %d is good, although it was for fields that nobody can read any more", name, v)
			}
			then.Filled = then.Bare
		}
		if !good(then.Bare) || !good(then.Filled) {
			t.Errorf("%s: what version %d of the rule sealed isn't good any more.\n%s", name, v, howTo)
		}
		if v < version {
			continue
		}
		for i, seal := range seals {
			if !strings.Contains(string(data), seal) {
				t.Errorf("%s: %s is for something else than before, without a new version.\n%s", name, []string{"the seal of an empty object", "the seal"}[i], howTo)
			}
		}
	}
}

func write[T any](t *testing.T, file string, now sample[T]) []byte {
	t.Helper()
	data, err := json.MarshalIndent(now, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSpace(data)
}

// Fill puts something into every field of what v points to, for a part that is text in an object, such as an annotation.
func Fill(t *testing.T, v any) {
	t.Helper()
	fill(t, reflect.ValueOf(v).Elem(), "")
}

// fill puts something into every field of v, so that one that is new shows. A text says where it is.
func fill(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	at := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	switch v.Interface().(type) {
	case time.Time:
		v.Set(reflect.ValueOf(at))
		return
	case metav1.Time:
		v.Set(reflect.ValueOf(metav1.NewTime(at)))
		return
	case metav1.MicroTime:
		v.Set(reflect.ValueOf(metav1.NewMicroTime(at)))
		return
	case resource.Quantity:
		v.Set(reflect.ValueOf(resource.MustParse("1")))
		return
	case metav1.FieldsV1:
		v.Set(reflect.ValueOf(metav1.FieldsV1{Raw: []byte("{}")}))
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(strings.TrimPrefix(path, "."))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint64:
		v.SetUint(1)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem(), path)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, v.Index(0), path)
	case reflect.Map:
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(t, key, path+".key")
		fill(t, value, path)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, value)
	case reflect.Struct:
		for i := range v.NumField() {
			if field := v.Type().Field(i); field.IsExported() {
				fill(t, v.Field(i), path+"."+field.Name)
			}
		}
	default:
		t.Fatalf("%s is a %s, which this can't fill yet", path, v.Kind())
	}
}
