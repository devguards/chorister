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
	"path/filepath"
	"regexp"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Somebody copies the first example they see. The API server has to take each as it is, with no field that it doesn't know.
var _ = Describe("The examples in the documents", func() {
	It("are taken as they are", func() {
		for _, name := range []string{"cho-system", "readme"} {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
		}
		home := homeOf("readme", "readers", "payments")
		readers := &choristerv1alpha1.ChoApplication{} // One page publishes a path, which its application has to allow.
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "readme", Name: "readers"}, readers)).To(Succeed())
		readers.Spec.Policy.Network.Ingress = &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true,
			AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://login.example.com"}}}
		Expect(k8sClient.Update(ctx, readers)).To(Succeed())
		files := make([]string, 0, 32)
		for _, pattern := range []string{"../../../README.md", "../../../docs/*.md", "../../../docs/*/*.md"} {
			found, err := filepath.Glob(pattern)
			Expect(err).NotTo(HaveOccurred())
			files = append(files, found...)
		}
		kinds := map[string]int{}
		for _, file := range files {
			text, err := os.ReadFile(file)
			Expect(err).NotTo(HaveOccurred())
			var examples []string
			domains := "" // Two sides of a link stand in two blocks, and only fit together.
			for _, block := range regexp.MustCompile("(?s)(?:```yaml|<<EOF)\n(.*?)\n(?:```|EOF)").FindAllStringSubmatch(string(text), -1) {
				for example := range strings.SplitSeq(block[1], "\n---\n") {
					if strings.HasPrefix(example, "- name: ") {
						domains += "\n" + example
						continue
					}
					examples = append(examples, example)
				}
			}
			if domains != "" {
				examples = append(examples, "domains:"+domains)
			}
			for _, example := range examples {
				where := file + ":\n" + example
				if strings.HasPrefix(example, "domains:") { // A part of an application, to save the reader the rest.
					example = "apiVersion: chorister.dev/v1alpha1\nkind: ChoApplication\nmetadata: {namespace: cho-system}\nspec:\n" +
						"  owners: [platform@example.com]\n" +
						"  policy: {compliance: essential, promotion: {requiredApprovers: 1, allowedRoles: [org-admin]}}\n" +
						"  " + strings.ReplaceAll(example, "\n", "\n  ")
				}
				obj := &unstructured.Unstructured{}
				Expect(yaml.UnmarshalStrict([]byte(example), &obj.Object)).To(Succeed(), where)
				if obj.GroupVersionKind().Group != "chorister.dev" {
					continue
				}
				obj.SetName("readme") // Other tests have an application with the name of the example.
				switch obj.GetKind() {
				case applicationKind, "ChoCluster", "ChoDomainMembership", "ChoSandbox", "ChoPromotionRequest":
				default: // `chorister apply` adds these.
					obj.SetNamespace(home)
					Expect(unstructured.SetNestedField(obj.Object, "readers", "spec", "application")).To(Succeed())
					Expect(unstructured.SetNestedField(obj.Object, "payments", "spec", "domain")).To(Succeed())
				}
				Expect(k8sClient.Create(ctx, obj, client.DryRunAll, client.FieldValidation("Strict"))).To(Succeed(), where)
				kinds[obj.GetKind()]++
			}
		}
		for _, kind := range []string{"ChoApplication", "ChoDatabase", "ChoCompute", "ChoNetwork"} {
			Expect(kinds).To(HaveKey(kind))
		}
	})
})
