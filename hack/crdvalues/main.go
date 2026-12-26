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

// Command crdvalues is the last step of "make manifests". It narrows the schemas of the CRDs to
// values that Go can read.
//
// controller-gen's schemas take more than that, such as the time "2027-01-01t00:00:00z" with small
// letters. One object with such a value, and a list of all objects of its kind fails, for chorister
// and for everybody else who uses the Go types. controller-gen writes the schema of a metav1.Time or
// a resource.Quantity itself and has no option for this. A marker at each field would do for
// most of it, but the next field would come without one.
//
// config/values_test.go tries values on every field of every CRD.
package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"

	"sigs.k8s.io/yaml"
)

// timePattern only says what "format: date-time" leaves open. The format checks that the day exists
// and that there is no 24th hour and no 60th second.
//   - T and Z are capital letters, and a fraction of a second comes after a dot.
//   - An offset is one that exists: Go doesn't read +25:00.
//   - The year has four digits in UTC, too, because that is how Go writes the time back. The last
//     hour of 9999 at -01:00 is in the year 10000. So from 9000 on, a time has to be in UTC.
const timePattern = `^([1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(\.[0-9]+)?Z` +
	`|[1-8][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(\.[0-9]+)?[+-](0[0-9]|1[0-4]):[0-5][0-9])$`

// anyQuantity is what controller-gen writes for a resource.Quantity. It takes "1e1.5", which Go
// refuses, and "1e2147483648", with which Go would be busy for hours. quantityPattern has at most two
// digits after the e: more than 1e18 of anything doesn't fit into a quantity anyway. The length is that of
// internal/quantities: Go needs seconds for a million digits.
const (
	anyQuantity = `^(\+|-)?(([0-9]+(\.[0-9]*)?)|(\.[0-9]+))` +
		`(([KMGTPE]i)|[numkMGTPE]|([eE](\+|-)?(([0-9]+(\.[0-9]*)?)|(\.[0-9]+))))?$`
	quantityPattern = `^(\+|-)?(([0-9]+(\.[0-9]*)?)|(\.[0-9]+))(([KMGTPE]i)|[numkMGTPE]|([eE](\+|-)?[0-9]{1,2}))?$`
	quantityLength  = 64
)

func main() {
	if len(os.Args) != 2 {
		fail(fmt.Errorf("usage: crdvalues DIRECTORY"))
	}
	names, err := filepath.Glob(filepath.Join(os.Args[1], "*.yaml"))
	if err != nil || len(names) == 0 {
		fail(fmt.Errorf("no CRDs in %s: %v", os.Args[1], err))
	}
	for _, name := range names {
		if err := complete(name); err != nil {
			fail(fmt.Errorf("%s: %w", name, err))
		}
	}
}

func complete(name string) error {
	content, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	var crd map[string]any
	if err := yaml.Unmarshal(content, &crd); err != nil {
		return err
	}
	narrow(crd)
	content, err = yaml.Marshal(crd)
	if err != nil {
		return err
	}
	return os.WriteFile(name, append([]byte("---\n"), content...), 0o644)
}

func narrow(node any) {
	switch node := node.(type) {
	case map[string]any:
		switch {
		case node["format"] == "date-time":
			// A metav1.MicroTime has a pattern from a marker: Go reads it only with six digits
			// after the dot, and the CRD doesn't say which of the two it is.
			setDefault(node, "pattern", timePattern)
			// The API server takes a list for a string that has a format, whatever its type says.
			// These two don't count for a string, and no list has them both.
			node["minItems"], node["maxItems"] = 1, 0
		case node["format"] == "int32":
			// The API server doesn't check this format.
			setDefault(node, "minimum", math.MinInt32)
			setDefault(node, "maximum", math.MaxInt32)
		case node["pattern"] == anyQuantity:
			node["pattern"], node["maxLength"] = quantityPattern, quantityLength
		}
		for _, below := range node {
			narrow(below)
		}
	case []any:
		for _, below := range node {
			narrow(below)
		}
	}
}

func setDefault(node map[string]any, key string, value any) {
	if _, has := node[key]; !has {
		node[key] = value
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "crdvalues:", err)
	os.Exit(1)
}
