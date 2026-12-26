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

package controller

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/chorister-dev/chorister/internal/diff"
)

func jsonSize(t *testing.T, value string) int {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return len(data)
}

func TestSpecDetails(t *testing.T) {
	long := strings.Repeat(`<"`, 20<<10) // takes several bytes per character in JSON
	many := make([]string, 0, 300)
	for i := range 300 {
		many = append(many, fmt.Sprintf(`{"name":"d%d","x":%q}`, i, long[:200]))
	}
	for _, tt := range []struct {
		name, before, after string
		changed             string
		shown               []string
	}{
		{"one field", `{"a":1,"b":[1]}`, `{"a":2,"b":[1]}`, "a", []string{"a"}},
		{"field gone", `{"a":1,"b":[1]}`, `{"a":1}`, "b", []string{"b"}},
		{"an item of a list", `{"l":[{"name":"x","v":1},{"name":"y","v":1}]}`, `{"l":[{"name":"x","v":1},{"name":"y","v":2},{"name":"z"}]}`,
			"l[z], l[y]", []string{"l[z]", "l[y]"}},
		{"two items with one name", `{"l":[{"name":"x","v":1},{"name":"x","v":2}]}`, `{"l":[{"name":"x","v":3},{"name":"x","v":2}]}`, "l", []string{"l"}},
		{"only the order", `{"l":[{"name":"x"},{"name":"y"}]}`, `{"l":[{"name":"y"},{"name":"x"}]}`, "only the order of a list", nil},
		{"nothing", `{"l":[{"name":"x"},{"name":"y"}]}`, `{"l":[{"name":"x"},{"name":"y"}]}`, "", nil},
		{"a short change next to long ones", `{"a":"","b":"","c":"","d":"","e":"","policy":1}`,
			fmt.Sprintf(`{"a":%q,"b":%q,"c":%q,"d":%q,"e":%q,"policy":2}`, long, long, long, long, long), "policy, a, b, c, d, e", []string{"policy"}},
		{"a short change next to many", `{"policy":1}`, fmt.Sprintf(`{"l":[%s],"policy":2}`, strings.Join(many, ",")), "policy, l[d0], ", []string{"policy", "l[d0]"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			known, err := diff.PartHashes([]byte(tt.before))
			if err != nil {
				t.Fatal(err)
			}
			hashes, err := diff.PartHashes([]byte(tt.after))
			if err != nil {
				t.Fatal(err)
			}
			got, err := specDetails([]byte(tt.after), hashes, known)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got["changed"], tt.changed) {
				t.Errorf("changed: got %.200q, want %q", got["changed"], tt.changed)
			}
			if undone := got[undoneDetail] != ""; undone != (tt.changed == "") || undone && got["changed"] != "" {
				t.Errorf("undone: got %q, changed: %q", got[undoneDetail], got["changed"])
			}
			for _, part := range tt.shown {
				if got["spec."+part] == "" {
					t.Errorf("part %s is not shown", part)
				}
			}
			if got["spec"] != tt.after {
				t.Errorf("the spec isn't whole: %.200q", got["spec"])
			}
			twice := 0
			for name, value := range got {
				if strings.HasPrefix(name, "spec.") {
					twice += jsonSize(t, value)
				}
			}
			if twice > maxPartsLen {
				t.Errorf("the parts take %d bytes besides the whole", twice)
			}
			if tooMuch := strings.HasPrefix(tt.name, "a short change"); tooMuch != (got["onlyInSpec"] != "") {
				t.Errorf("parts that are only in spec have to be counted, got %q", got["onlyInSpec"])
			}
			all, shown := strings.Count(got["changed"], ",")+1, 0
			for name := range got {
				if strings.HasPrefix(name, "spec.") {
					shown++
				}
			}
			if want := fmt.Sprintf("%d of %d changed parts ", all-shown, all); got["onlyInSpec"] != "" && !strings.HasPrefix(got["onlyInSpec"], want) {
				t.Errorf("want that %sare only in spec, got %q", want, got["onlyInSpec"])
			}
		})
	}
}
