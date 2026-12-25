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

package validation

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestSecretsForComputes(t *testing.T) {
	for name, allowed := range map[string]bool{
		"pay--database--main-credentials": true,
		"pay--queue--jobs-credentials":    true,

		"pay--from--shop-auth--main-credentials": true, // The login to a database of another domain.
		"pay--cache--sess-credentials":           true,
		"stripe":                                 true,
		"payroll":                                true,
		"pay-main":                               false, // the superuser
		"pay-main-backup":                        false,
		"pay--database--main-backups":            false,
		"pay-x--credentials":                     false,
		// The superuser of a database that is called x--database--y-credentials.
		"pay-x--database--y-credentials": false,
	} {
		if err := CheckSecretName("pay", name); (err == nil) != allowed {
			t.Errorf("%s: %v", name, err)
		}
	}
	made := func(name string, change func(*corev1.Secret)) *corev1.Secret {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"app": "mine"}}}
		change(s)
		return s
	}
	for what, one := range map[string]struct {
		secret  *corev1.Secret
		allowed bool
	}{
		"of a person": {made("stripe", func(*corev1.Secret) {}), true},
		"of chorister, for computes": {made("pay--queue--jobs-credentials", func(s *corev1.Secret) {
			s.Labels["chorister.dev/domain"] = "pay"
		}), true},
		"of StackGres, by label": {made("other", func(s *corev1.Secret) { s.Labels["stackgres.io/cluster-name"] = "x" }), false},
		"of StackGres, by owner": {made("other", func(s *corev1.Secret) {
			s.OwnerReferences = []metav1.OwnerReference{{APIVersion: "stackgres.io/v1", Kind: "SGCluster", Name: "x"}}
		}), false},
		"of chorister itself":  {made("other", func(s *corev1.Secret) { s.Labels["chorister.dev/domain"] = "pay" }), false},
		"of a service account": {made("other", func(s *corev1.Secret) { s.Type = corev1.SecretTypeServiceAccountToken }), false},
	} {
		if err := CheckSecret("pay", one.secret); (err == nil) != one.allowed {
			t.Errorf("a Secret %s: %v", what, err)
		}
	}
}

// SecretsOf has to know every field of a compute that can name a Secret.
func TestNoOtherFieldNamesASecret(t *testing.T) {
	var found []string
	var walk func(path string, typ reflect.Type, above []reflect.Type)
	walk = func(path string, typ reflect.Type, above []reflect.Type) {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Map:
			walk(path, typ.Elem(), above)
		case reflect.Struct:
			if slices.Contains(above, typ) {
				return
			}
			for i := range typ.NumField() {
				field := typ.Field(i)
				if name := path + "." + field.Name; strings.Contains(field.Name+field.Type.String(), "Secret") || strings.Contains(field.Type.String(), "Volume") {
					found = append(found, name)
				} else {
					walk(name, field.Type, append(slices.Clone(above), typ))
				}
			}
		}
	}
	walk("spec", reflect.TypeFor[choristerv1alpha1.ChoComputeSpec](), nil)
	if want := []string{"spec.Env.ValueFrom.SecretKeyRef"}; !slices.Equal(found, want) {
		t.Errorf("these fields name Secrets: %v. SecretsOf looks at %v", found, want)
	}
}
