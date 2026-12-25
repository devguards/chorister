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

package compiler

import (
	"cmp"
	"fmt"
	"slices"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Login is what another domain gets to log in to a database.
type Login struct {
	Application, Domain string
	// Access is read or write.
	Access string
}

// User is the name of the login in PostgreSQL. The "." tells it from every other user there: neither
// a ChoDatabase nor StackGres can have one in its name. As long as the name of the namespace, it
// fits into the 63 characters that PostgreSQL takes.
func (l Login) User() string { return l.Application + "." + l.Domain }

// Namespace is the one of the consumer in production.
func (l Login) Namespace() string { return l.Application + "-" + l.Domain }

// LoginSecretName is the name of the Secret with the login that domain has to the database called
// name in namespace. Two applications can have a database of the same name.
func LoginSecretName(domain, namespace, name string) string {
	return fmt.Sprintf("%s--from--%s--%s-credentials", domain, namespace, name)
}

// LoginsOf returns who has an open way to the database called name in a domain of app: domains of the
// application itself, and of others that link to it. others are all applications next to app.
func LoginsOf(app *choristerv1alpha1.ChoApplication, others map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, databases Databases, domain, name string) []Login {
	access := choristerv1alpha1.AccessRead
	for _, d := range app.Spec.Domains {
		if d.Name != domain || d.Supplies == nil {
			continue
		}
		for _, database := range d.Supplies.Databases {
			if database.Name == name && database.Access == choristerv1alpha1.AccessWrite {
				access = choristerv1alpha1.AccessWrite
			}
		}
	}
	opens := func(path Path) bool { return path.Kind == KindDatabase && slices.Contains(path.Services, name) }
	var logins []Login
	for _, path := range OpenPaths(app, owners, databases) {
		if path.Supplier == domain && path.Consumer != domain && opens(path) {
			logins = append(logins, Login{app.Name, path.Consumer, access})
		}
	}
	for _, other := range others {
		for _, link := range other.Spec.Links {
			if link.Target != app.Name || link.TargetDomain != domain {
				continue
			}
			if paths, _ := LinkPaths(other, link, app, databases); !slices.ContainsFunc(paths, opens) {
				continue
			}
			for _, consumer := range link.Consumers {
				if LinkProblem(other, link, consumer, app, owners, databases) == "" {
					logins = append(logins, Login{other.Name, consumer, access})
				}
			}
		}
	}
	slices.SortFunc(logins, func(a, b Login) int { return cmp.Compare(a.User(), b.User()) })
	return slices.Compact(logins)
}

// LoginTo returns the login that user has to the database called name in namespace, or nil.
func (d Databases) LoginTo(namespace, name, user string) *choristerv1alpha1.DatabaseConsumer {
	for i := range d.List {
		if d.List[i].Namespace != namespace || d.List[i].Name != name {
			continue
		}
		for j, consumer := range d.List[i].Status.Consumers {
			if consumer.User == user && !consumer.Gone {
				return &d.List[i].Status.Consumers[j]
			}
		}
	}
	return nil
}

// Admitted takes those databases out of path in which consumer hasn't had its login yet, and returns them
// as waits. Until chorister's script ran there, a database can know logins that ended: those of its backup.
func (d Databases) Admitted(path Path, supplier *choristerv1alpha1.ChoApplication, consumer Login) (open Path, waits []string) {
	if path.Kind != KindDatabase {
		return path, nil
	}
	services := path.Services
	path.Services = nil
	for _, name := range services {
		if login := d.LoginTo(supplier.Name+"-"+path.Supplier, name, consumer.User()); login != nil && login.Admitted {
			path.Services = append(path.Services, name)
		} else {
			waits = append(waits, name)
		}
	}
	return path, waits
}
