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
	"os"
	"testing"

	"k8s.io/apimachinery/pkg/api/equality"
)

// A new folder of config that nobody embeds would be missing only for those without a checkout.
func TestObjectsAreThoseOfTheRepository(t *testing.T) {
	embedded, err := Objects()
	if err != nil {
		t.Fatal(err)
	}
	disk, err := build(os.DirFS("."))
	if err != nil {
		t.Fatal(err)
	}
	if len(embedded) < 60 || !equality.Semantic.DeepEqual(embedded, disk) {
		t.Errorf("the binary has %d objects, config/default has %d, and they differ", len(embedded), len(disk))
	}
}
