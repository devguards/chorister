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

// Package multicluster provides multi-cluster client management for the chorister controller.
// It reads cluster registrations from ChoCluster.spec.clusters and builds K8s clients
// for remote clusters from kubeconfig Secrets.
package multicluster

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/quantities"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ClusterRole defines the purpose of a registered cluster.
type ClusterRole string

const (
	// ClusterRoleSandbox designates a cluster for sandbox workloads.
	ClusterRoleSandbox ClusterRole = "sandbox"
	// ClusterRoleProduction designates a cluster for production workloads.
	ClusterRoleProduction ClusterRole = "production"
)

// remoteTimeout ends a request to a registered cluster that doesn't answer. Without it, one
// such cluster could hold up the work for all others.
const remoteTimeout = 15 * time.Second

// ClientBuilder builds a controller-runtime client from raw kubeconfig bytes.
// Override in tests to return fake clients without needing a real cluster.
type ClientBuilder func(kubeconfigData []byte, scheme *runtime.Scheme) (client.Client, error)

// ClientFactory provides K8s clients for the home cluster and registered remote clusters.
//
// The home cluster is where chorister CRDs live. Remote clusters are registered
// via ChoCluster.spec.clusters and their kubeconfig Secrets in cho-system.
//
// Without registered clusters, everything is in the home cluster.
type ClientFactory interface {
	// Local returns the home cluster client (where CRDs live).
	Local() client.Client

	// ClientFor returns a client for the named cluster, or for the home cluster if the name
	// is empty. It returns an error if the cluster isn't registered or has no client.
	ClientFor(ctx context.Context, clusterName string) (client.Client, error)

	// ClientForRole returns a client for the first cluster with the given role and the name
	// of that cluster. If the ChoCluster names none, that is the home cluster, without a
	// name. If it names one that has no client, that is an error: work meant for another
	// cluster must not land in this one.
	ClientForRole(ctx context.Context, role ClusterRole) (c client.Client, clusterName string, err error)

	// Refresh rebuilds the clients of the clusters in the ChoCluster from their kubeconfig
	// Secrets. Those without a usable one have no client then, also if they had one before.
	Refresh(ctx context.Context) error
}

// FactoryConfig configures a new ClientFactory.
type FactoryConfig struct {
	// Local is the home cluster client (where chorister CRDs live).
	Local client.Client

	// Scheme is the runtime scheme for building remote clients.
	Scheme *runtime.Scheme

	// Namespace is the namespace where kubeconfig Secrets are stored.
	// Defaults to "cho-system".
	Namespace string

	// ClientBuilder overrides the default function that builds a client from kubeconfig bytes.
	// Used in tests to inject fake clients.
	ClientBuilder ClientBuilder
}

type factory struct {
	local         client.Client
	scheme        *runtime.Scheme
	namespace     string
	clientBuilder ClientBuilder

	mu sync.RWMutex
	// remotes has what the last Refresh made of an entry as it was then. An entry that
	// changed since isn't in it.
	remotes map[choristerv1alpha1.ClusterRegistryEntry]connection
}

// connection is the client of a cluster, or why there is none.
type connection struct {
	client client.Client
	err    error
}

// NewFactory creates a ClientFactory with the given configuration.
// The factory starts with no remote clusters; call Refresh() to load them.
func NewFactory(cfg FactoryConfig) ClientFactory {
	ns := cfg.Namespace
	if ns == "" {
		ns = "cho-system"
	}
	builder := cfg.ClientBuilder
	if builder == nil {
		builder = defaultClientBuilder
	}
	return &factory{
		local:         cfg.Local,
		scheme:        cfg.Scheme,
		namespace:     ns,
		clientBuilder: builder,
	}
}

func (f *factory) Local() client.Client {
	return f.local
}

func (f *factory) ClientFor(ctx context.Context, clusterName string) (client.Client, error) {
	if clusterName == "" {
		return f.local, nil
	}
	entries, err := f.registered(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Name == clusterName {
			return f.remote(entry)
		}
	}
	return nil, fmt.Errorf("cluster %q isn't registered under spec.clusters of the ChoCluster", clusterName)
}

func (f *factory) ClientForRole(ctx context.Context, role ClusterRole) (client.Client, string, error) {
	entries, err := f.registered(ctx)
	if err != nil {
		return nil, "", err
	}
	for _, entry := range entries {
		if entry.Role == string(role) {
			c, err := f.remote(entry)
			return c, entry.Name, err
		}
	}
	return f.local, "", nil
}

// registered returns the clusters that the ChoCluster names now.
func (f *factory) registered(ctx context.Context) ([]choristerv1alpha1.ClusterRegistryEntry, error) {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := f.local.List(ctx, clusters); err != nil {
		return nil, fmt.Errorf("reading which clusters are registered: %w", err)
	}
	var entries []choristerv1alpha1.ClusterRegistryEntry
	for i := range clusters.Items {
		entries = append(entries, clusters.Items[i].Spec.Clusters...)
	}
	return entries, nil
}

func (f *factory) remote(entry choristerv1alpha1.ClusterRegistryEntry) (client.Client, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	remote, ok := f.remotes[entry]
	if !ok {
		remote.err = errors.New("its kubeconfig hasn't been read yet")
	}
	if remote.err != nil {
		return nil, fmt.Errorf("no connection to the %s cluster %s: %w", entry.Role, entry.Name, remote.err)
	}
	return remote.client, nil
}

func (f *factory) Refresh(ctx context.Context) error {
	entries, err := f.registered(ctx)
	if err != nil {
		return err
	}
	remotes := make(map[choristerv1alpha1.ClusterRegistryEntry]connection, len(entries))
	var errs []error
	for _, entry := range entries {
		c, err := f.connect(ctx, entry)
		if err != nil {
			errs = append(errs, fmt.Errorf("cluster %q: %w", entry.Name, err))
		}
		remotes[entry] = connection{c, err}
	}

	f.mu.Lock()
	f.remotes = remotes
	f.mu.Unlock()

	return errors.Join(errs...)
}

// connect builds the client of a registered cluster from its kubeconfig Secret.
func (f *factory) connect(ctx context.Context, entry choristerv1alpha1.ClusterRegistryEntry) (client.Client, error) {
	secret := &corev1.Secret{}
	if err := f.local.Get(ctx, types.NamespacedName{Namespace: f.namespace, Name: entry.SecretRef}, secret); err != nil {
		return nil, fmt.Errorf("reading kubeconfig Secret %q: %w", entry.SecretRef, err)
	}
	kubeconfigData, ok := secret.Data["kubeconfig"]
	if !ok {
		return nil, fmt.Errorf("secret %q is missing the \"kubeconfig\" key", entry.SecretRef)
	}
	c, err := f.clientBuilder(kubeconfigData, f.scheme)
	if err != nil {
		return nil, fmt.Errorf("building its client: %w", err)
	}
	return c, nil
}

// defaultClientBuilder builds a real K8s client from kubeconfig bytes.
func defaultClientBuilder(kubeconfigData []byte, s *runtime.Scheme) (client.Client, error) {
	restConfig, err := clientcmd.RESTConfigFromKubeConfig(kubeconfigData)
	if err != nil {
		return nil, fmt.Errorf("parsing kubeconfig: %w", err)
	}
	restConfig.Timeout = remoteTimeout
	quantities.Transport(restConfig)
	c, err := client.New(restConfig, client.Options{Scheme: s})
	if err != nil {
		return nil, fmt.Errorf("creating client: %w", err)
	}
	return c, nil
}
