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

package v1alpha1

import (
	"os"
	"regexp"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// Somebody copies the first example they see. The API server has to take each as it is, with no field that it doesn't know.
var _ = Describe("The examples in README.md", func() {
	It("are taken as they are", func() {
		for _, name := range []string{"cho-system", "readme"} {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
		}
		text, err := os.ReadFile("../../../README.md")
		Expect(err).NotTo(HaveOccurred())
		kinds := map[string]bool{}
		for _, block := range regexp.MustCompile("(?s)(?:```yaml|<<EOF)\n(.*?)\n(?:```|EOF)").FindAllStringSubmatch(string(text), -1) {
			for example := range strings.SplitSeq(block[1], "\n---\n") {
				obj := &unstructured.Unstructured{}
				Expect(yaml.UnmarshalStrict([]byte(example), &obj.Object)).To(Succeed(), example)
				if obj.GroupVersionKind().Group != "chorister.dev" {
					continue
				}
				obj.SetName("readme")                  // Other tests have an application with the name of the example.
				if obj.GetKind() != "ChoApplication" { // `chorister apply` adds these.
					obj.SetNamespace(homeOf("readme", "readers", "payments"))
					Expect(unstructured.SetNestedField(obj.Object, "readers", "spec", "application")).To(Succeed())
					Expect(unstructured.SetNestedField(obj.Object, "payments", "spec", "domain")).To(Succeed())
				}
				Expect(k8sClient.Create(ctx, obj, client.DryRunAll, client.FieldValidation("Strict"))).To(Succeed(), example)
				kinds[obj.GetKind()] = true
			}
		}
		Expect(kinds).To(HaveLen(4), "ChoApplication, ChoDatabase, ChoCompute and ChoNetwork, got %v", kinds)
	})
})
