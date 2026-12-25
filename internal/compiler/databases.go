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
	"context"
	"fmt"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// DatabasePolicy is the name of the policy that lets the pods of databases reach the
// Kubernetes API server.
const DatabasePolicy = "databases"

// LabelServiceAccount is what Cilium calls the service account of a pod.
const LabelServiceAccount = "io.cilium.k8s.policy.serviceaccount"

// DatabasePods are the values of the label "app" of the pods that StackGres makes: those of
// a database, and the one that starts a backup in them.
var DatabasePods = []string{"StackGresCluster", "StackGresBackup"}

// StackGresName is the name of the SGCluster of db, of its SGInstanceProfile and of the
// Service in front of it.
func StackGresName(db *choristerv1alpha1.ChoDatabase) string {
	return db.Spec.Domain + "-" + db.Name
}

// Databases are the databases that there are, and what a policy for them needs to know.
type Databases struct {
	List []choristerv1alpha1.ChoDatabase
	// APIPort is the port on which the Kubernetes API server listens itself, which is not the
	// one of its Service: Cilium sees where a connection really goes.
	APIPort int
}

// ReadDatabases returns the databases in the namespaces that the options say.
func ReadDatabases(ctx context.Context, c client.Reader, opts ...client.ListOption) (Databases, error) {
	list := &choristerv1alpha1.ChoDatabaseList{}
	if err := c.List(ctx, list, opts...); err != nil {
		return Databases{}, fmt.Errorf("read the databases: %w", err)
	}
	if len(list.Items) == 0 {
		return Databases{}, nil
	}
	port, err := apiServerPort(ctx, c)
	return Databases{List: list.Items, APIPort: port}, err
}

// apiServerPort reads the port from the Service that Kubernetes itself keeps for its API
// server. If that says nothing, it is the one of the Service: an error would keep the caller
// from closing paths, also those of applications without a database.
func apiServerPort(ctx context.Context, c client.Reader) (int, error) {
	const usual = 443
	// Unstructured, so that it comes from the API server: a cache may leave out this namespace.
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Service"))
	err := c.Get(ctx, client.ObjectKey{Namespace: metav1.NamespaceDefault, Name: "kubernetes"}, object)
	if errors.IsNotFound(err) {
		return usual, nil
	}
	service := &corev1.Service{}
	if err == nil {
		err = runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, service)
	}
	if err != nil {
		return 0, fmt.Errorf("read the port of the Kubernetes API server: %w", err)
	}
	for _, port := range service.Spec.Ports {
		if port.Name == "https" && port.TargetPort.IntValue() > 0 {
			return port.TargetPort.IntValue(), nil
		}
	}
	return usual, nil
}

// AccountsIn returns the service accounts that StackGres makes for the pods of the databases
// in a namespace.
func (d Databases) AccountsIn(namespace string) []string {
	var accounts []string
	for i := range d.List {
		if db := &d.List[i]; db.Namespace == namespace {
			accounts = append(accounts, StackGresName(db)+"-backup", StackGresName(db)+"-patroni")
		}
	}
	slices.Sort(accounts)
	return accounts
}

// CompileDatabaseAccess lets the pods of the databases in a namespace reach the Kubernetes API
// server, if there are any. Patroni keeps there which instance is the primary one, and without
// it no database starts. StackGres needs no way in: it goes through the API server too.
//
// The label alone isn't enough, because anybody can write it on a pod in their sandbox. But
// only operators run pods with a service account other than "default" (admission rule "rights").
func CompileDatabaseAccess(namespace string, labels map[string]string, databases Databases) []client.Object {
	accounts := databases.AccountsIn(namespace)
	if len(accounts) == 0 {
		return nil
	}
	in := func(key string, values []string) map[string]any {
		list := make([]any, len(values))
		for i, value := range values {
			list[i] = value
		}
		return map[string]any{"key": "k8s:" + key, "operator": "In", "values": list}
	}
	policy := newUnstructured(ciliumNetworkPolicyGVK, namespace, DatabasePolicy)
	policy.SetLabels(labels)
	policy.Object["spec"] = map[string]any{
		"endpointSelector": map[string]any{"matchExpressions": []any{in("app", DatabasePods), in(LabelServiceAccount, accounts)}},
		"egress": []any{map[string]any{
			"toEntities": []any{"kube-apiserver"},
			"toPorts":    []any{map[string]any{"ports": []any{map[string]any{"port": strconv.Itoa(databases.APIPort), "protocol": "TCP"}}}},
		}},
	}
	return []client.Object{policy}
}
