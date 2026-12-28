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
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"

	"github.com/chorister-dev/chorister/internal/redact"
)

// DatabasePolicy is the name of the policy that lets the pods of databases reach the
// Kubernetes API server.
const DatabasePolicy = "databases"

// BackupPolicy is the name of the policy that lets databases reach the bucket for their backups.
const BackupPolicy = "database-backups"

// LabelServiceAccount is what Cilium calls the service account of a pod.
const LabelServiceAccount = "io.cilium.k8s.policy.serviceaccount"

// DatabasePods are the values of the label "app" of the pods that StackGres makes: those of
// a database, and the one that starts a backup in them.
var DatabasePods = []string{"StackGresCluster", "StackGresBackup"}

// StackGresName is the name of the SGCluster of db, of its SGInstanceProfile and of the
// Service in front of it.
func StackGresName(db *choristerv1alpha1.ChoDatabase) string {
	return DomainOf(db) + "-" + db.Name
}

// DomainOf is the domain that what chorister made for db is named after. Nobody can change spec.domain, but whoever may write the CRD can take
// that rule away. So the record of the SGCluster counts, if there is one. Else what was made would run on when db is deleted, and nobody would look after it.
func DomainOf(db *choristerv1alpha1.ChoDatabase) string {
	for key := range db.Status.StackGres { // The other keys of an SGCluster end with a word about it.
		name, isCluster := strings.CutPrefix(key, "SGCluster/")
		if domain, ok := strings.CutSuffix(name, "-"+db.Name); isCluster && ok && domain != "" {
			return domain
		}
	}
	return db.Spec.Domain
}

// Databases are the databases that there are, and what a policy for them needs to know.
type Databases struct {
	List []choristerv1alpha1.ChoDatabase
	// Caches, Queues and Computes are what else a domain can supply.
	Caches   []choristerv1alpha1.ChoCache
	Queues   []choristerv1alpha1.ChoQueue
	Computes []choristerv1alpha1.ChoCompute
	// notRead says that nobody looked at what there is, see Undiscovered.
	notRead bool
	// mayCome says that what isn't there counts as possible, see WhatMayCome.
	mayCome bool
	// APIPort is the port on which the Kubernetes API server listens itself, which is not the
	// one of its Service: Cilium sees where a connection really goes.
	APIPort int
	// Bucket is where the databases in production are backed up to, or nil.
	Bucket *BucketAddress
}

// DatabaseBucket returns what the ChoCluster says about the backups of databases, or nil.
func DatabaseBucket(ctx context.Context, c client.Reader) (*choristerv1alpha1.DatabaseBackupsSpec, error) {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := c.List(ctx, clusters); err != nil {
		return nil, fmt.Errorf("read where databases are backed up to: %w", err)
	}
	for i := range clusters.Items {
		if bucket := clusters.Items[i].Written().DatabaseBackups; bucket != nil {
			return bucket, nil
		}
	}
	return nil, nil
}

// BackupSecretName is the name of the Secret with the key of the bucket, next to db.
func BackupSecretName(db *choristerv1alpha1.ChoDatabase) string {
	return DomainOf(db) + "--database--" + db.Name + "-backups"
}

// PostgresVersion is the major version of the databases that chorister makes.
const PostgresVersion = "16"

// RestoreFolder returns the bucket and the folder in it of the backup that db names in
// spec.restoreFrom. It refuses one of another database: that would bring the data of others, and
// under a user and a name that the Secret of db doesn't open.
func RestoreFolder(db *choristerv1alpha1.ChoDatabase) (bucket, folder string, err error) {
	bucket, folder, _ = strings.Cut(strings.TrimPrefix(db.Spec.RestoreFrom, "s3://"), "/")
	own := "sgbackups.stackgres.io/" + db.Spec.Application + "-" + db.Spec.Domain + "/" + StackGresName(db) + "/"
	// What is left is the time when that database was made, and the version.
	at, version, _ := strings.Cut(strings.TrimPrefix(folder, own), "/")
	switch {
	case !strings.HasPrefix(folder, own) || at == "":
		return "", "", redact.Errorf("%q isn't a backup of this database. Those begin with s3://<bucket>/%s", db.Spec.RestoreFrom, own)
	case version != PostgresVersion:
		return "", "", redact.Errorf("%q isn't a backup of PostgreSQL %s, which chorister runs", db.Spec.RestoreFrom, PostgresVersion)
	}
	return bucket, folder, nil
}

// RestoreTimeProblem says why nobody can have db back as it was at spec.restoreTime, whatever is in the bucket, or nothing.
func RestoreTimeProblem(db *choristerv1alpha1.ChoDatabase) string {
	if at := db.Spec.RestoreTime; at != nil && at.After(time.Now()) {
		return fmt.Sprintf("spec.restoreTime is in the future: %s. Name a time that is over", at.UTC().Format(time.RFC3339))
	}
	return ""
}

// BucketAddress is where a bucket is.
type BucketAddress struct {
	Host string
	Port int
	// Service and Namespace are those of a bucket in this cluster. Pods are the labels of the pods
	// behind it. The network policies know those and their port, and not the Service.
	Service, Namespace string
	Pods               map[string]string
}

// AddressOf reads the endpoint of a bucket. It refuses one that the policies can't tell from
// others, and one that would get the backups over the internet unencrypted.
func AddressOf(endpoint string) (BucketAddress, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return BucketAddress{}, err
	}
	at := BucketAddress{Host: u.Hostname(), Port: map[string]int{"http": 80, "https": 443}[u.Scheme]}
	if port := u.Port(); port != "" {
		if at.Port, err = strconv.Atoi(port); err != nil {
			return BucketAddress{}, err
		}
	}
	if at.Port < 1 || at.Port > 65535 || at.Host == "" {
		return BucketAddress{}, fmt.Errorf("%q has no usable host and port", endpoint)
	}
	if parts := strings.Split(at.Host, "."); len(parts) >= 3 && parts[2] == "svc" {
		at.Service, at.Namespace = parts[0], parts[1]
		return at, nil
	}
	if _, err := netip.ParseAddr(at.Host); err == nil || !strings.Contains(at.Host, ".") {
		return BucketAddress{}, fmt.Errorf("%q is neither a full name nor a Service in this cluster (<service>.<namespace>.svc)", at.Host)
	}
	if u.Scheme != "https" {
		return BucketAddress{}, errors.New("outside this cluster it has to be https, or anybody on the way could read the backups")
	}
	return at, nil
}

// ReadDatabases returns the databases, and what else a domain can supply, in the namespaces that
// the options say.
func ReadDatabases(ctx context.Context, c client.Reader, opts ...client.ListOption) (Databases, error) {
	databases, err := ReadSupplied(ctx, c, opts...)
	if err != nil || len(databases.List) == 0 {
		return databases, err
	}
	if databases.Bucket, err = bucketAddress(ctx, c); err != nil {
		return Databases{}, err
	}
	databases.APIPort, err = apiServerPort(ctx, c)
	return databases, err
}

// ReadSupplied is ReadDatabases for somebody who asks only what a domain can supply.
func ReadSupplied(ctx context.Context, c client.Reader, opts ...client.ListOption) (Databases, error) {
	list, caches := &choristerv1alpha1.ChoDatabaseList{}, &choristerv1alpha1.ChoCacheList{}
	queues, computes := &choristerv1alpha1.ChoQueueList{}, &choristerv1alpha1.ChoComputeList{}
	for what, into := range map[string]client.ObjectList{"databases": list, "caches": caches, "queues": queues, "computes": computes} {
		if err := c.List(ctx, into, opts...); err != nil {
			return Databases{}, fmt.Errorf("read the %s: %w", what, err)
		}
	}
	return Databases{List: list.Items, Caches: caches.Items, Queues: queues.Items, Computes: computes.Items}, nil
}

// bucketAddress returns where the bucket is, or nil if there is none that a way can lead to:
// nothing listens under that address then either.
func bucketAddress(ctx context.Context, c client.Reader) (*BucketAddress, error) {
	bucket, err := DatabaseBucket(ctx, c)
	if err != nil || bucket == nil {
		return nil, err
	}
	at, err := AddressOf(bucket.Endpoint)
	if err != nil {
		return nil, nil // The webhook refuses such a one. Other policies don't wait for this.
	}
	if at.Service == "" {
		return &at, nil
	}
	service, endpoints := &corev1.Service{}, &corev1.Endpoints{} //nolint:staticcheck // One object with all ports.
	key := client.ObjectKey{Namespace: at.Namespace, Name: at.Service}
	if found, err := live(ctx, c, "Service", key, service); err != nil || !found || len(service.Spec.Selector) == 0 {
		return nil, err
	}
	for _, port := range service.Spec.Ports {
		if int(port.Port) != at.Port {
			continue
		}
		if at.Port = port.TargetPort.IntValue(); at.Port == 0 { // It has a name, that the pods explain.
			if _, err := live(ctx, c, "Endpoints", key, endpoints); err != nil {
				return nil, err
			}
			for _, subset := range endpoints.Subsets {
				for _, end := range subset.Ports {
					if end.Name == port.Name {
						at.Port = int(end.Port)
					}
				}
			}
		}
		at.Pods = service.Spec.Selector
	}
	if at.Pods == nil || at.Port == 0 {
		return nil, nil
	}
	return &at, nil
}

// live reads an object from the API server itself: a cache may leave out its namespace.
func live(ctx context.Context, c client.Reader, kind string, key client.ObjectKey, into any) (bool, error) {
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind(kind))
	if err := c.Get(ctx, key, object); apierrors.IsNotFound(err) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("read %s %s: %w", kind, key, err)
	}
	return true, runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, into)
}

// apiServerPort reads the port from the Service that Kubernetes itself keeps for its API
// server. If that says nothing, it is the one of the Service: an error would keep the caller
// from closing paths, also those of applications without a database.
func apiServerPort(ctx context.Context, c client.Reader) (int, error) {
	const usual = 443
	service := &corev1.Service{}
	if found, err := live(ctx, c, "Service", client.ObjectKey{Namespace: metav1.NamespaceDefault, Name: "kubernetes"}, service); err != nil {
		return 0, fmt.Errorf("find the port of the Kubernetes API server: %w", err)
	} else if !found {
		return usual, nil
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
//
// In production, the databases themselves reach their bucket too. dns are the servers that they
// ask for its name if it is outside the cluster. For a sandbox, databases.Bucket has to be nil.
func CompileDatabaseAccess(namespace string, labels map[string]string, databases Databases, dns choristerv1alpha1.DNSSpec) []client.Object {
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
	bucket := databases.Bucket
	if bucket == nil {
		return []client.Object{policy}
	}
	toBucket := map[string]any{"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": strconv.Itoa(bucket.Port), "protocol": "TCP"}}}}}
	egress := []any{toBucket}
	if bucket.Service != "" {
		labels := map[string]any{"k8s:io.kubernetes.pod.namespace": bucket.Namespace}
		for key, value := range bucket.Pods {
			labels["k8s:"+key] = value
		}
		toBucket["toEndpoints"] = []any{map[string]any{"matchLabels": labels}}
	} else {
		name := map[string]any{"matchName": bucket.Host}
		toBucket["toFQDNs"] = []any{name}
		egress = append(dnsRules([]any{name}, dns.Servers), toBucket)
	}
	// The pod that starts a backup sends nothing there: the database does.
	backups := newUnstructured(ciliumNetworkPolicyGVK, namespace, BackupPolicy)
	backups.SetLabels(labels)
	backups.Object["spec"] = map[string]any{
		"endpointSelector": map[string]any{"matchExpressions": []any{in("app", DatabasePods[:1]), in(LabelServiceAccount, accounts)}},
		"egress":           egress,
	}
	return []client.Object{policy, backups}
}
