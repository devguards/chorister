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
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// SecretsOf returns the names of the Secrets that a compute asks for, with the variable. env is
// the only field that can name one: a compute has no envFrom and no volumes.
func SecretsOf(compute *choristerv1alpha1.ChoCompute) map[string]string {
	secrets := map[string]string{}
	for _, env := range compute.Spec.Env {
		if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
			secrets[env.ValueFrom.SecretKeyRef.Name] = env.Name
		}
	}
	return secrets
}

// IsLogin tells whether a Secret has the name that chorister gives to the login or the address
// of a database, queue or cache of domain, or to the login it has to a database of another one. No Secret of StackGres can be called that, as the
// name of a database doesn't start with a hyphen.
func IsLogin(domain, name string) bool {
	rest, ok := strings.CutPrefix(name, domain+"--")
	return ok && strings.HasSuffix(rest, "-credentials") && slices.ContainsFunc([]string{"database--", "queue--", "cache--", "from--"},
		func(kind string) bool { return strings.HasPrefix(rest, kind) })
}

// CheckSecretName says why a compute of domain may not name a Secret, or returns nil. It goes
// by the name only, so it also holds for a Secret that comes later. StackGres starts the names
// of all its Secrets with that of the database, <domain>-<name>: the login of the superuser, and
// what opens the backups. Chorister does the same with what isn't for computes.
func CheckSecretName(domain, name string) error {
	if !strings.HasPrefix(name, domain+"-") || IsLogin(domain, name) {
		return nil
	}
	return fmt.Errorf("secret %s may belong to a database itself, such as the login of its superuser: names that start with %s- are kept for those. "+
		"To log in to a database, name %s--database--<name>-credentials. Give a Secret of your own another name", name, domain, domain)
}

// CheckSecret says why a compute of domain may not have what is in a Secret, or returns nil. What
// somebody made for the application is fine, and so is what chorister made for computes.
func CheckSecret(domain string, secret *corev1.Secret) error {
	if IsLogin(domain, secret.Name) {
		return nil
	}
	if secret.Type == corev1.SecretTypeServiceAccountToken {
		return fmt.Errorf("secret %s has the token of a service account", secret.Name)
	}
	ours := func(name string) bool {
		return strings.HasPrefix(name, "chorister.dev/") || strings.HasPrefix(name, "stackgres.io/")
	}
	for _, label := range slices.Sorted(maps.Keys(secret.Labels)) { // The same one each time: it goes into a status.
		if ours(label) {
			return fmt.Errorf("secret %s belongs to a component itself, as its label %s says, and isn't for computes", secret.Name, label)
		}
	}
	for _, owner := range secret.OwnerReferences {
		if ours(owner.APIVersion) {
			return fmt.Errorf("secret %s belongs to %s %s and isn't for computes", secret.Name, owner.Kind, owner.Name)
		}
	}
	return nil
}
