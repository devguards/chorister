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
	"fmt"
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/chorister-dev/chorister/internal/validation"
)

// Somebody chooses a size by docs/reference/sizes.md. It says what chorister gives.
func TestPageAboutSizes(t *testing.T) {
	text, err := os.ReadFile("../../docs/reference/sizes.md")
	if err != nil {
		t.Fatal(err)
	}
	_, page, _ := strings.Cut(string(text), "\n## ChoDatabase\n")
	databases, page, _ := strings.Cut(page, "\n## ChoQueue\n")
	queues, caches, found := strings.Cut(page, "\n## ChoCache\n")
	if !found {
		t.Fatal("the page has no longer a part for each of the three kinds")
	}
	const rows = 3
	for part, count := range map[string]int{databases: rows, queues: len(queueSizeMap), caches: len(cacheSizeMap)} {
		if strings.Count(part, "\n| `") != rows || count != rows {
			t.Errorf("not %d sizes: %d in the code, and on the page:\n%s", rows, count, part)
		}
	}
	for _, size := range []string{"small", "medium", "large"} {
		cpu, memory := dbProfileResources(size)
		want := fmt.Sprintf("\n| `%s` | %s | %s | %s |\n", size, cpu, memory, validation.DatabaseVolume(size))
		if !strings.Contains(databases, want) {
			t.Errorf("the part about databases lacks %s", want)
		}
		for part, gets := range map[string]corev1.ResourceRequirements{queues: queueSizeMap[size], caches: cacheSizeMap[size]} {
			want := fmt.Sprintf("\n| `%s` | %s | %s | %s | %s |\n", size, gets.Requests.Cpu(), gets.Limits.Cpu(),
				gets.Requests.Memory(), gets.Limits.Memory())
			if !strings.Contains(part, want) {
				t.Errorf("the page lacks %s in:\n%s", want, part)
			}
		}
	}
}
