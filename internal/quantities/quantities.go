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

// Package quantities keeps values away from Go that would keep it busy without an end.
//
// resource.Quantity works out "1e2147483648" digit by digit, on one CPU, and nothing stops it: not the
// timeout of a webhook, and not the end of the request. The schemas refuse such a value, but the
// API server asks the webhooks that can change an object before it looks at the schema, and an object can be
// older than the schema.
//
// So whatever reads one of our objects from the outside goes through here before it gets its Go type: what the API server
// sends to a webhook (Tame), and what it answers to a client (Transport). Parse is for a text.
package quantities

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
)

// maxLength is how long a quantity may be. The schemas have it too, see hack/crdvalues.
const maxLength = 64

var (
	// parts takes apart what resource.ParseQuantity works on. All else it refuses at once.
	parts = regexp.MustCompile(`^\s*([+-]?)([0-9]*)(?:\.([0-9]*))?(?:[eE]([+-]?[0-9]+)|([A-Za-z]*))\s*$`)

	// suspicious finds in JSON what could be a quantity with an error. Nearly no object has one, and
	// so nearly none is read twice.
	suspicious = regexp.MustCompile(`[+-]?[0-9.]+[eE][+-]?[0-9]{3,}\s*["\s,}\]]|[0-9.]{60}`)
)

// Error says why nobody should read a quantity. A text that is no quantity at all isn't its business.
func Error(text string) error {
	if len(text) > maxLength {
		return fmt.Errorf("a quantity can't have more than %d characters, and this one has %d", maxLength, len(text))
	}
	if p := parts.FindStringSubmatch(text); p != nil && len(strings.TrimLeft(p[4], "+-")) > 2 {
		return fmt.Errorf("a quantity can't have more than two digits after the e, and this one is %q", text)
	}
	return nil
}

// Parse reads a quantity like resource.ParseQuantity, and refuses one with an Error.
func Parse(text string) (resource.Quantity, error) {
	if err := Error(text); err != nil {
		return resource.Quantity{}, err
	}
	return resource.ParseQuantity(text)
}

// Found is a quantity with an Error.
type Found struct {
	Path, Text string
}

// Tame returns an object in JSON with a value that is fit for use, the nearest there is, instead of each quantity
// with an Error, and what was there. into has the Go type of the object. That says what a quantity is: the value of
// an environment variable may look like one.
func Tame(object []byte, into any) ([]byte, []Found) {
	if !suspicious.Match(object) {
		return object, nil
	}
	content, err := decode(object)
	if err != nil {
		return object, nil // Whoever reads it next hears about it.
	}
	var found []Found
	content = tame(content, reflect.TypeOf(into), "", &found)
	if len(found) == 0 {
		return object, nil
	}
	tamed, err := json.Marshal(content)
	if err != nil {
		return object, nil // It was JSON a moment ago.
	}
	return tamed, found
}

func decode(data []byte) (content any, err error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return content, d.Decode(&content)
}

var quantity = reflect.TypeFor[resource.Quantity]()

func tame(value any, t reflect.Type, path string, found *[]Found) any {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil {
		return value
	}
	if t == quantity {
		text, isText := value.(string)
		if number, isNumber := value.(json.Number); isNumber {
			text, isText = number.String(), true
		}
		if isText && Error(text) != nil {
			*found = append(*found, Found{Path: path, Text: text})
			return nearest(text)
		}
		return value
	}
	switch value := value.(type) {
	case map[string]any:
		for key, below := range value {
			switch t.Kind() {
			case reflect.Map:
				value[key] = tame(below, t.Elem(), path+"["+key+"]", found)
			case reflect.Struct:
				value[key] = tame(below, fieldType(t, key), strings.TrimPrefix(path+"."+key, "."), found)
			}
		}
	case []any:
		if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
			for i := range value {
				value[i] = tame(value[i], t.Elem(), fmt.Sprintf("%s[%d]", path, i), found)
			}
		}
	}
	return value
}

// fieldType returns the type of a field by its name in JSON, or nil. The case doesn't count, as in encoding/json.
func fieldType(t reflect.Type, name string) reflect.Type {
	for i := range t.NumField() {
		field := t.Field(i)
		tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if tag == "" && field.Anonymous {
			inner := field.Type
			if inner.Kind() == reflect.Pointer {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.Struct {
				if found := fieldType(inner, name); found != nil {
					return found
				}
			}
			continue
		}
		if tag == "" {
			tag = field.Name
		}
		if strings.EqualFold(tag, name) {
			return field.Type
		}
	}
	return nil
}

// nearest returns the nearest value that is fit for use for a quantity with an Error. What is too large
// becomes 9P: of that, Go can still count the thousandths. What is too small becomes 1n, as Kubernetes rounds it.
func nearest(text string) string {
	p := parts.FindStringSubmatch(text)
	if p == nil {
		return "not a quantity" // Not the text, which may be megabytes long.
	}
	sign, whole, fraction, suffix := p[1], strings.TrimLeft(p[2], "0"), p[3], p[5]
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0"
	}
	exponent, err := strconv.Atoi(cmp.Or(p[4], "0"))
	if err != nil { // More digits than an int has.
		exponent = 1 << 40
		if strings.HasPrefix(p[4], "-") {
			exponent = -exponent
		}
	}
	// The value is 0.DIGITS times ten to the power of size, and that times the suffix.
	size := len(digits) - len(fraction) + exponent
	switch {
	case size > 16:
		return sign + "9P"
	case size < -9:
		return sign + "1n"
	}
	digits = digits[:min(len(digits), 40)]
	switch {
	case suffix == "":
		return fmt.Sprintf("%s0.%se%d", sign, digits, size)
	case size <= 0:
		return sign + "0." + strings.Repeat("0", -size) + digits + suffix
	}
	digits += strings.Repeat("0", max(size-len(digits), 0))
	return sign + digits[:size] + "." + digits[size:] + suffix
}
