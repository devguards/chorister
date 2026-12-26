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

package main

import (
	"fmt"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/quantities"
	"github.com/spf13/cobra"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type contextKey string

const (
	clientContextKey        contextKey = "chorister-client"
	kubeClientsetContextKey contextKey = "chorister-kube-clientset"
	usernameContextKey      contextKey = "chorister-username"
)

// newCLIScheme registers every type the CLI reads or writes: the chorister CRDs
// plus the built-in Kubernetes kinds (Namespaces, Events, NetworkPolicies, ...).
func newCLIScheme() (*runtime.Scheme, error) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("register Kubernetes scheme: %w", err)
	}
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("register chorister scheme: %w", err)
	}
	return scheme, nil
}

// getClient retrieves the controller-runtime client from command context,
// or builds one from kubeconfig if not injected (production path).
// Honors --server and --kubeconfig persistent flags for multi-cluster independence.
func getClient(cmd *cobra.Command) (client.Client, error) {
	if c, ok := cmd.Context().Value(clientContextKey).(client.Client); ok {
		return c, nil
	}

	scheme, err := newCLIScheme()
	if err != nil {
		return nil, err
	}
	restConfig, err := loadConfig(cmd)
	if err != nil {
		return nil, err
	}

	// What the server says about something that it takes. Without this, nobody sees it.
	restConfig.WarningHandler = rest.NewWarningWriter(cmd.ErrOrStderr(), rest.WarningWriterOptions{Deduplicate: true})

	c, err := client.New(restConfig, client.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}
	return c, nil
}

// loadConfig says which cluster to talk to, and as whom. It honors the flags --server and
// --kubeconfig.
func loadConfig(cmd *cobra.Command) (*rest.Config, error) {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	configOverrides := &clientcmd.ConfigOverrides{}
	if kc, _ := cmd.Flags().GetString("kubeconfig"); kc != "" {
		loadingRules.ExplicitPath = kc
	}
	if server, _ := cmd.Flags().GetString("server"); server != "" {
		configOverrides.ClusterInfo.Server = server
	}
	restConfig, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, configOverrides).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	// The API server itself says when it is too much. The client's own limit would only make
	// setup wait.
	restConfig.QPS = -1
	quantities.Transport(restConfig)
	return restConfig, nil
}

// getKubeClientset returns a native Kubernetes clientset built from kubeconfig.
// This is needed for operations the controller-runtime client does not support,
// such as streaming pod logs.
// In tests, a fake kubernetes.Interface may be injected via the command context.
// Honors --server and --kubeconfig persistent flags for multi-cluster independence.
func getKubeClientset(cmd *cobra.Command) (kubernetes.Interface, error) {
	if cs, ok := cmd.Context().Value(kubeClientsetContextKey).(kubernetes.Interface); ok {
		return cs, nil
	}
	restConfig, err := loadConfig(cmd)
	if err != nil {
		return nil, err
	}

	cs, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes clientset: %w", err)
	}
	return cs, nil
}

// currentUsername resolves the identity of the authenticated caller via the
// SelfSubjectReview API. Identity is never taken from user-supplied flags:
// approvals and promotion requests must be attributable to the credential
// that made them.
// In tests, a fixed username may be injected via the command context.
func currentUsername(cmd *cobra.Command) (string, error) {
	if u, ok := cmd.Context().Value(usernameContextKey).(string); ok && u != "" {
		return u, nil
	}

	cs, err := getKubeClientset(cmd)
	if err != nil {
		return "", err
	}

	review, err := cs.AuthenticationV1().SelfSubjectReviews().Create(
		cmd.Context(), &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("resolve caller identity (SelfSubjectReview): %w", err)
	}
	if review.Status.UserInfo.Username == "" {
		return "", fmt.Errorf("cluster returned an empty identity for the current credentials")
	}
	return review.Status.UserInfo.Username, nil
}
