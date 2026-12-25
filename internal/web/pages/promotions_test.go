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

package pages

import (
	"bytes"
	"os"
	"slices"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	"github.com/chorister-dev/chorister/internal/query"
)

// Whatever a request can be in, somebody can look for.
func TestTheFilterHasEveryPhase(t *testing.T) {
	data, err := os.ReadFile("../../../config/crd/bases/chorister.dev_chopromotionrequests.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var kind apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &kind); err != nil {
		t.Fatal(err)
	}
	values := kind.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["status"].Properties["phase"].Enum
	phases := make([]string, 0, len(values))
	for _, value := range values {
		var phase string
		if err := yaml.Unmarshal(value.Raw, &phase); err != nil {
			t.Fatal(err)
		}
		phases = append(phases, phase)
	}
	if !slices.Contains(phases, "Replaced") {
		t.Fatalf("read the wrong field: %q", phases)
	}
	for _, phase := range phases {
		var page bytes.Buffer
		if err := PromotionsPage(nil, query.PromotionFilter{Status: phase}, nil).Render(t.Context(), &page); err != nil {
			t.Fatal(err)
		}
		if want := `<option value="` + phase + `" selected>`; !bytes.Contains(page.Bytes(), []byte(want)) {
			t.Errorf("the filter lacks %s", want)
		}
	}
}
