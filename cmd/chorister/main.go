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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/kubeversion"
	"github.com/chorister-dev/chorister/internal/loader"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/report"
	"github.com/chorister-dev/chorister/internal/scanning"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	// controlPlaneNamespace is the canonical namespace for all chorister
	// control-plane CRDs (ChoApplication, ChoSandbox, ChoPromotionRequest, etc.).
	controlPlaneNamespace = "cho-system"
)

var (
	// Set via -ldflags at build time.
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	root := newRootCmd()
	// An error can quote what a server answered, so it is printed here and not by cobra.
	root.SilenceErrors = true
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", safeError(err))
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "chorister",
		Short: "Opinionated infrastructure platform for Kubernetes",
		Long: `chorister is an opinionated infrastructure platform that runs as a K8s operator.
It provides sandbox-first workflow, deterministic promotion, and compliance built in.`,
		SilenceUsage: true,
	}

	// Persistent flags available to all subcommands.
	root.PersistentFlags().String("server", "", "Kubernetes API server URL for the home cluster (overrides kubeconfig context)")
	root.PersistentFlags().String("kubeconfig", "", "Path to kubeconfig file (overrides KUBECONFIG env)")

	root.AddCommand(
		newVersionCmd(),
		newSetupCmd(),
		newLoginCmd(),
		newServeCmd(),
		newApplyCmd(),
		newSandboxCmd(),
		newDiffCmd(),
		newStatusCmd(),
		newPromoteCmd(),
		newApproveCmd(),
		newRejectCmd(),
		newRequestsCmd(),
		newLogsCmd(),
		newEventsCmd(),
		newAdminCmd(),
		newExportCmd(),
		newGetCmd(),
		newWaitCmd(),
		newDocsCmd(root),
	)

	return root
}

// --- version ---

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "version",
		Short:   "Print build information",
		Example: "  chorister version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("chorister %s (commit: %s, built: %s)\n", version, commit, date)
		},
	}
}

// --- setup ---

func newSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Bootstrap chorister controller and CRDs into the cluster",
		Long: `Installs the controller Deployment and CRDs into cho-system namespace, then creates a default
ChoCluster CRD to trigger stack bootstrap. Idempotent: running twice is safe.

Needs Kubernetes ` + kubeversion.Oldest + ` or later, and changes nothing on an older cluster.`,
		Example: `  chorister setup
  chorister setup --dry-run
  chorister setup --image ghcr.io/chorister-dev/chorister:v0.1.0 --wait`,
		RunE: func(cmd *cobra.Command, args []string) error {
			dryRun, _ := cmd.Flags().GetBool("dry-run")
			image, _ := cmd.Flags().GetString("image")
			wait, _ := cmd.Flags().GetBool("wait")
			crdDir, _ := cmd.Flags().GetString("crd-dir")

			if dryRun {
				fmt.Fprintln(cmd.OutOrStdout(), "Dry run: would create namespace cho-system")
				fmt.Fprintln(cmd.OutOrStdout(), "Dry run: would install CRDs into the cluster")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Dry run: would install the admission policies")
				fmt.Fprintln(cmd.OutOrStdout(), "Dry run: would deploy chorister controller manager")
				if image != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "Dry run: would use image %s\n", image)
				}
				fmt.Fprintln(cmd.OutOrStdout(), "Dry run: would create default ChoCluster to bootstrap operator stack")
				if wait {
					fmt.Fprintln(cmd.OutOrStdout(), "Dry run: would wait for controller to become ready")
				}
				return nil
			}

			c, err := getClient(cmd)
			if err != nil {
				return fmt.Errorf("connecting to cluster: %w", err)
			}

			// Before anything changes. The controller would refuse to start.
			kube, err := getKubeClientset(cmd)
			if err != nil {
				return fmt.Errorf("connecting to cluster: %w", err)
			}
			if err := kubeversion.Check(kube.Discovery()); err != nil {
				return err
			}

			out := cmd.OutOrStdout()

			// Step 1: Create cho-system namespace.
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: controlPlaneNamespace,
					Labels: map[string]string{
						"control-plane":                "controller-manager",
						"app.kubernetes.io/name":       "chorister",
						"app.kubernetes.io/managed-by": "chorister-cli",
					},
				},
			}
			if err := applyObject(cmd, c, ns, ns.Name, ""); err != nil {
				return fmt.Errorf("creating namespace %s: %w", controlPlaneNamespace, err)
			}
			fmt.Fprintf(out, "Namespace %s ready\n", controlPlaneNamespace)

			// Step 2: Install CRDs from config/crd/bases/.
			crdCount, err := installCRDs(cmd, c, crdDir)
			if err != nil {
				return fmt.Errorf("installing CRDs: %w", err)
			}
			fmt.Fprintf(out, "Installed %d CRDs\n", crdCount)

			// Step 3: Install the admission policies, before there is anything to protect.
			guards, err := admission.Objects(controlPlaneNamespace)
			if err != nil {
				return err
			}
			for _, guard := range guards {
				if err := applyObject(cmd, c, guard, guard.GetName(), ""); err != nil {
					return fmt.Errorf("installing %s %s: %w", guard.GetKind(), guard.GetName(), err)
				}
			}
			_, _ = fmt.Fprintln(out, "Admission policies ready")

			// Step 4: Create default ChoCluster.
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "default",
					Namespace: controlPlaneNamespace,
				},
				Spec: choristerv1alpha1.ChoClusterSpec{},
			}
			if err := applyObject(cmd, c, cluster, cluster.Name, controlPlaneNamespace); err != nil {
				return fmt.Errorf("creating default ChoCluster: %w", err)
			}
			fmt.Fprintln(out, "Default ChoCluster created")

			// Step 5: Deploy controller manager.
			if image != "" {
				dep := setupControllerDeployment(image)
				if err := applyObject(cmd, c, dep, dep.GetName(), controlPlaneNamespace); err != nil {
					return fmt.Errorf("deploying controller manager: %w", err)
				}
				fmt.Fprintf(out, "Controller manager deployed with image %s\n", image)
			}

			// Step 6: Wait for controller readiness if requested.
			if wait && image != "" {
				fmt.Fprintln(out, "Waiting for controller to become ready...")
				if err := waitForDeployment(cmd.Context(), c, controlPlaneNamespace, "chorister-controller-manager", 120*time.Second, out); err != nil {
					return fmt.Errorf("waiting for controller: %w", err)
				}
				fmt.Fprintln(out, "Controller is ready")
			}

			fmt.Fprintln(out, "Setup complete")
			return nil
		},
	}
	cmd.Flags().Bool("dry-run", false, "Print what would be done without making changes")
	cmd.Flags().String("image", "", "Controller manager image (e.g. ghcr.io/chorister-dev/chorister:v0.1.0)")
	cmd.Flags().Bool("wait", false, "Wait for controller to become ready")
	cmd.Flags().String("crd-dir", "config/crd/bases", "Directory containing CRD YAML files")
	return cmd
}

// applyObject creates or updates a single K8s object (idempotent).
func applyObject(cmd *cobra.Command, c client.Client, obj client.Object, name, ns string) error {
	existing := obj.DeepCopyObject().(client.Object)
	key := types.NamespacedName{Name: name, Namespace: ns}
	if err := c.Get(cmd.Context(), key, existing); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return err
		}
		return c.Create(cmd.Context(), obj)
	}
	obj.SetResourceVersion(existing.GetResourceVersion())
	return c.Update(cmd.Context(), obj)
}

// installCRDs reads CRD YAML files from the given directory and applies them.
func installCRDs(cmd *cobra.Command, c client.Client, crdDir string) (int, error) {
	entries, err := os.ReadDir(crdDir)
	if err != nil {
		return 0, fmt.Errorf("reading CRD directory %s: %w", crdDir, err)
	}

	count := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(crdDir, entry.Name()))
		if err != nil {
			return count, fmt.Errorf("reading %s: %w", entry.Name(), err)
		}

		obj := &unstructured.Unstructured{}
		if err := yaml.Unmarshal(data, &obj.Object); err != nil {
			return count, fmt.Errorf("parsing %s: %w", entry.Name(), err)
		}

		// CRDs are cluster-scoped (no namespace).
		name := obj.GetName()
		existing := &unstructured.Unstructured{}
		existing.SetGroupVersionKind(obj.GroupVersionKind())
		key := types.NamespacedName{Name: name}
		if getErr := c.Get(cmd.Context(), key, existing); getErr != nil {
			if client.IgnoreNotFound(getErr) != nil {
				return count, fmt.Errorf("checking CRD %s: %w", name, getErr)
			}
			if createErr := c.Create(cmd.Context(), obj); createErr != nil {
				return count, fmt.Errorf("creating CRD %s: %w", name, createErr)
			}
		} else {
			obj.SetResourceVersion(existing.GetResourceVersion())
			if updateErr := c.Update(cmd.Context(), obj); updateErr != nil {
				return count, fmt.Errorf("updating CRD %s: %w", name, updateErr)
			}
		}
		count++
	}
	return count, nil
}

// setupControllerDeployment returns a Deployment for the controller manager.
func setupControllerDeployment(image string) *unstructured.Unstructured {
	dep := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "chorister-controller-manager",
				"namespace": controlPlaneNamespace,
				"labels": map[string]any{
					"control-plane":                "controller-manager",
					"app.kubernetes.io/name":       "chorister",
					"app.kubernetes.io/managed-by": "chorister-cli",
				},
			},
			"spec": map[string]any{
				"replicas": int64(1),
				"selector": map[string]any{
					"matchLabels": map[string]any{
						"control-plane":          "controller-manager",
						"app.kubernetes.io/name": "chorister",
					},
				},
				"template": map[string]any{
					"metadata": map[string]any{
						"labels": map[string]any{
							"control-plane":          "controller-manager",
							"app.kubernetes.io/name": "chorister",
						},
					},
					"spec": map[string]any{
						"securityContext": map[string]any{
							"runAsNonRoot": true,
						},
						"serviceAccountName":            "controller-manager",
						"terminationGracePeriodSeconds": int64(10),
						"containers": []any{
							map[string]any{
								"name":    "manager",
								"image":   image,
								"command": []any{"/manager"},
								"args":    []any{"--leader-elect", "--health-probe-bind-address=:8081"},
								"securityContext": map[string]any{
									"readOnlyRootFilesystem":   true,
									"allowPrivilegeEscalation": false,
								},
								"livenessProbe": map[string]any{
									"httpGet": map[string]any{
										"path": "/healthz",
										"port": int64(8081),
									},
									"initialDelaySeconds": int64(15),
									"periodSeconds":       int64(20),
								},
								"readinessProbe": map[string]any{
									"httpGet": map[string]any{
										"path": "/readyz",
										"port": int64(8081),
									},
									"initialDelaySeconds": int64(5),
									"periodSeconds":       int64(10),
								},
								"resources": map[string]any{
									"limits": map[string]any{
										"cpu":    "500m",
										"memory": "128Mi",
									},
									"requests": map[string]any{
										"cpu":    "10m",
										"memory": "64Mi",
									},
								},
							},
						},
					},
				},
			},
		},
	}
	return dep
}

// waitForDeployment polls a Deployment until its ready replicas match the desired replicas.
func waitForDeployment(ctx context.Context, c client.Client, namespace, name string, timeout time.Duration, out io.Writer) error {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		dep := &unstructured.Unstructured{}
		dep.SetGroupVersionKind(deploymentGVK())
		if err := c.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, dep); err != nil {
			if time.Now().After(deadline) {
				return fmt.Errorf("timeout waiting for Deployment %s/%s: %w", namespace, name, err)
			}
			// Deployment may not exist yet; wait.
		} else {
			replicas, _, _ := unstructured.NestedInt64(dep.Object, "spec", "replicas")
			if replicas == 0 {
				replicas = 1
			}
			readyReplicas, _, _ := unstructured.NestedInt64(dep.Object, "status", "readyReplicas")
			if readyReplicas >= replicas {
				return nil
			}
			fmt.Fprintf(out, "  %d/%d replicas ready...\n", readyReplicas, replicas)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("timeout after %s waiting for Deployment %s/%s to become ready", timeout, namespace, name)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func deploymentGVK() schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}
}

// --- login ---

func newLoginCmd() *cobra.Command {
	var issuerURL string
	var clientID string

	cmd := &cobra.Command{
		Use:     "login",
		Short:   "Authenticate via OIDC",
		Long:    `Initiates an OIDC device-flow authentication and stores credentials for subsequent CLI calls. The OIDC provider is configured in the ChoCluster resource.`,
		Example: "  chorister login --issuer https://idp.example.com --client-id chorister-cli",
		RunE: func(cmd *cobra.Command, args []string) error {
			if issuerURL == "" {
				return fmt.Errorf("--issuer is required")
			}
			if clientID == "" {
				return fmt.Errorf("--client-id is required")
			}
			return runLogin(cmd, issuerURL, clientID)
		},
	}

	cmd.Flags().StringVar(&issuerURL, "issuer", os.Getenv("CHORISTER_OIDC_ISSUER"), "OIDC issuer URL")
	cmd.Flags().StringVar(&clientID, "client-id", os.Getenv("CHORISTER_OIDC_CLIENT_ID"), "OIDC client ID")
	return cmd
}

func runLogin(cmd *cobra.Command, issuerURL, clientID string) error {
	ctx := cmd.Context()
	out := cmd.OutOrStdout()

	// 1. OIDC discovery
	discoveryURL := issuerURL + "/.well-known/openid-configuration"
	httpClient := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return fmt.Errorf("create discovery request: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("OIDC discovery failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OIDC discovery returned %d", resp.StatusCode)
	}

	var discovery struct {
		TokenEndpoint               string `json:"token_endpoint"`
		DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&discovery); err != nil {
		return fmt.Errorf("parse OIDC discovery: %w", err)
	}
	if discovery.DeviceAuthorizationEndpoint == "" {
		return fmt.Errorf("OIDC provider does not support device authorization flow")
	}

	// 2. Request device code
	deviceReq, err := http.NewRequestWithContext(ctx, http.MethodPost, discovery.DeviceAuthorizationEndpoint,
		strings.NewReader(url.Values{
			"client_id": {clientID},
			"scope":     {"openid email profile"},
		}.Encode()))
	if err != nil {
		return fmt.Errorf("create device auth request: %w", err)
	}
	deviceReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	deviceResp, err := httpClient.Do(deviceReq)
	if err != nil {
		return fmt.Errorf("device authorization request failed: %w", err)
	}
	defer deviceResp.Body.Close()

	if deviceResp.StatusCode != http.StatusOK {
		return fmt.Errorf("device authorization returned %d", deviceResp.StatusCode)
	}

	var deviceCode struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.NewDecoder(deviceResp.Body).Decode(&deviceCode); err != nil {
		return fmt.Errorf("parse device code response: %w", err)
	}

	// 3. Show user the verification URL
	fmt.Fprintf(out, "Open this URL in your browser:\n  %s\n\n", deviceCode.VerificationURI)
	fmt.Fprintf(out, "Enter code: %s\n\n", deviceCode.UserCode)
	if deviceCode.VerificationURIComplete != "" {
		fmt.Fprintf(out, "Or open directly: %s\n\n", deviceCode.VerificationURIComplete)
	}
	fmt.Fprintf(out, "Waiting for authentication...\n")

	// 4. Poll for token
	interval := max(time.Duration(deviceCode.Interval)*time.Second, 5*time.Second)
	deadline := time.Now().Add(time.Duration(deviceCode.ExpiresIn) * time.Second)

	var tokenResult struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
	}

	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("device code expired, please try again")
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}

		pollReq, err := http.NewRequestWithContext(ctx, http.MethodPost, discovery.TokenEndpoint,
			strings.NewReader(url.Values{
				"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
				"device_code": {deviceCode.DeviceCode},
				"client_id":   {clientID},
			}.Encode()))
		if err != nil {
			return fmt.Errorf("create token request: %w", err)
		}
		pollReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		tokenResp, err := httpClient.Do(pollReq)
		if err != nil {
			continue // retry on transient errors
		}

		_ = json.NewDecoder(tokenResp.Body).Decode(&tokenResult)
		tokenResp.Body.Close()

		switch tokenResult.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
			continue
		case "":
			// success
		default:
			return fmt.Errorf("token error: %s", tokenResult.Error)
		}

		if tokenResult.IDToken != "" || tokenResult.AccessToken != "" {
			break
		}
	}

	// 5. Store in kubeconfig
	token := tokenResult.IDToken
	if token == "" {
		token = tokenResult.AccessToken
	}

	if err := storeTokenInKubeconfig(issuerURL, clientID, token, tokenResult.RefreshToken); err != nil {
		return fmt.Errorf("store token: %w", err)
	}

	fmt.Fprintf(out, "Login successful. Token stored in kubeconfig.\n")
	return nil
}

func storeTokenInKubeconfig(issuerURL, clientID, token, refreshToken string) error {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	config, err := loadingRules.Load()
	if err != nil {
		return fmt.Errorf("load kubeconfig: %w", err)
	}

	authName := "chorister-oidc"
	config.AuthInfos[authName] = &clientcmdapi.AuthInfo{
		AuthProvider: &clientcmdapi.AuthProviderConfig{
			Name: "oidc",
			Config: map[string]string{
				"idp-issuer-url": issuerURL,
				"client-id":      clientID,
				"id-token":       token,
				"refresh-token":  refreshToken,
			},
		},
	}

	return clientcmd.WriteToFile(*config, loadingRules.GetDefaultFilename())
}

// --- apply ---

func newApplyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply DSL to a sandbox (always sandbox, never production)",
		Long:  `Reads the DSL file and creates/updates CRDs in the target sandbox namespace. Refuses to target production namespaces. Use 'chorister promote' to move changes to production.`,
		Example: `  chorister apply --domain payments --sandbox alice --file infra.yaml
  chorister apply -d payments -s alice -f infra.yaml`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			sandbox, _ := cmd.Flags().GetString("sandbox")
			filePath, _ := cmd.Flags().GetString("file")
			appName, _ := cmd.Flags().GetString("app")

			if sandbox == "" {
				return fmt.Errorf("--sandbox is required: chorister apply always targets a sandbox, not production")
			}
			if domain == "" {
				return fmt.Errorf("--domain is required")
			}

			// Reject any sandbox name that looks like a production target
			if sandbox == "production" || sandbox == "prod" {
				return fmt.Errorf("cannot apply to production: sandbox name %q is a reserved production identifier. Use `chorister promote` to promote sandbox changes to production", sandbox)
			}

			if filePath == "" {
				return fmt.Errorf("--file is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return fmt.Errorf("connecting to cluster: %w", err)
			}

			// Auto-resolve app name if not specified.
			if appName == "" {
				q := query.NewQuerier(c)
				apps, listErr := q.ListApplications(cmd.Context())
				if listErr != nil {
					return fmt.Errorf("listing applications: %w", listErr)
				}
				if len(apps) == 1 {
					appName = apps[0].Name
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			data, err := os.ReadFile(filePath)
			if err != nil {
				return fmt.Errorf("reading file %s: %w", filePath, err)
			}

			res, err := loader.LoadFile(data)
			if err != nil {
				return fmt.Errorf("parsing file: %w", err)
			}

			ns := fmt.Sprintf("%s-%s-sandbox-%s", appName, domain, sandbox)
			var created, updated int

			// Before anything is written, so that a refusal doesn't leave half of the file behind.
			if err := checkIngress(cmd.Context(), c, appName, domain, res.Networks); err != nil {
				return err
			}

			// Apply all resources, setting namespace and app/domain fields.
			for i := range res.Computes {
				obj := &res.Computes[i]
				obj.Namespace = ns
				obj.Spec.Application = appName
				obj.Spec.Domain = domain
				c2, u2, applyErr := applyResource(cmd, c, obj, obj.Name, ns)
				if applyErr != nil {
					return applyErr
				}
				created += c2
				updated += u2
			}
			for i := range res.Databases {
				obj := &res.Databases[i]
				obj.Namespace = ns
				obj.Spec.Application = appName
				obj.Spec.Domain = domain
				c2, u2, applyErr := applyResource(cmd, c, obj, obj.Name, ns)
				if applyErr != nil {
					return applyErr
				}
				created += c2
				updated += u2
			}
			for i := range res.Networks {
				obj := &res.Networks[i]
				obj.Namespace = ns
				obj.Spec.Application = appName
				obj.Spec.Domain = domain
				c2, u2, applyErr := applyResource(cmd, c, obj, obj.Name, ns)
				if applyErr != nil {
					return applyErr
				}
				created += c2
				updated += u2
			}
			for i := range res.Caches {
				obj := &res.Caches[i]
				obj.Namespace = ns
				obj.Spec.Application = appName
				obj.Spec.Domain = domain
				c2, u2, applyErr := applyResource(cmd, c, obj, obj.Name, ns)
				if applyErr != nil {
					return applyErr
				}
				created += c2
				updated += u2
			}
			for i := range res.Queues {
				obj := &res.Queues[i]
				obj.Namespace = ns
				obj.Spec.Application = appName
				obj.Spec.Domain = domain
				c2, u2, applyErr := applyResource(cmd, c, obj, obj.Name, ns)
				if applyErr != nil {
					return applyErr
				}
				created += c2
				updated += u2
			}
			for i := range res.Storages {
				obj := &res.Storages[i]
				obj.Namespace = ns
				obj.Spec.Application = appName
				obj.Spec.Domain = domain
				c2, u2, applyErr := applyResource(cmd, c, obj, obj.Name, ns)
				if applyErr != nil {
					return applyErr
				}
				created += c2
				updated += u2
			}

			// Record activity on the sandbox so idle-based auto-destroy
			// measures real inactivity, not time since creation. Best-effort:
			// a failed stamp must not fail the apply.
			sbList := &choristerv1alpha1.ChoSandboxList{}
			if listErr := c.List(cmd.Context(), sbList, client.InNamespace(controlPlaneNamespace)); listErr == nil {
				for i := range sbList.Items {
					sb := &sbList.Items[i]
					if sb.Spec.Application == appName && sb.Spec.Domain == domain && sb.Spec.Name == sandbox {
						now := metav1.Now()
						sb.Status.LastApplyTime = &now
						if updErr := c.Status().Update(cmd.Context(), sb); updErr != nil {
							fmt.Fprintf(cmd.ErrOrStderr(), "warning: failed to record sandbox activity time: %v\n", updErr)
						}
						break
					}
				}
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Applied %d resources to sandbox %s (created: %d, updated: %d)\n",
				res.Total(), ns, created, updated)
			return nil
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("sandbox", "s", "", "Target sandbox name")
	cmd.Flags().StringP("file", "f", "", "YAML file to apply")
	cmd.Flags().String("app", "", "Application name (auto-detected if only one exists)")
	return cmd
}

// checkIngress refuses ingress that the application doesn't allow, with the rules of the
// webhook and the controller.
func checkIngress(
	ctx context.Context, c client.Client, appName, domain string, networks []choristerv1alpha1.ChoNetwork,
) error {
	var problems []string
	var app *choristerv1alpha1.ChoApplication
	for _, network := range networks {
		if network.Spec.Ingress == nil {
			continue
		}
		if app == nil {
			var err error
			if app, err = query.NewQuerier(c).GetApplication(ctx, appName); err != nil {
				return err
			}
		}
		network.Spec.Application, network.Spec.Domain = appName, domain
		ingress, _ := validation.ValidateNetwork(&network, app)
		problems = append(problems, ingress...)
	}
	if len(problems) > 0 {
		return fmt.Errorf("nothing was applied: %s", strings.Join(problems, "; "))
	}
	return nil
}

// applyResource creates or updates a single resource in the cluster.
// Returns (created, updated, error) where created+updated is 0 or 1.
func applyResource(cmd *cobra.Command, c client.Client, obj client.Object, name, ns string) (int, int, error) {
	existing := obj.DeepCopyObject().(client.Object)
	err := c.Get(cmd.Context(), types.NamespacedName{Name: name, Namespace: ns}, existing)
	if err != nil {
		if client.IgnoreNotFound(err) != nil {
			return 0, 0, fmt.Errorf("checking existing %s/%s: %w", ns, name, err)
		}
		// Resource does not exist — create it.
		if createErr := c.Create(cmd.Context(), obj); createErr != nil {
			return 0, 0, fmt.Errorf("creating %s/%s: %w", ns, name, createErr)
		}
		return 1, 0, nil
	}
	// Resource exists — update it, preserving the resource version.
	obj.SetResourceVersion(existing.GetResourceVersion())
	if updateErr := c.Update(cmd.Context(), obj); updateErr != nil {
		return 0, 0, fmt.Errorf("updating %s/%s: %w", ns, name, updateErr)
	}
	return 0, 1, nil
}

// --- sandbox ---

func newSandboxCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sandbox",
		Short: "Manage sandbox lifecycle",
		Long:  `Create, list, inspect, and destroy sandboxes. Sandboxes are isolated namespaces for development and testing. All 'chorister apply' changes target a sandbox — use 'chorister promote' to push to production.`,
	}

	cmd.AddCommand(
		newSandboxCreateCmd(),
		newSandboxDestroyCmd(),
		newSandboxListCmd(),
		newSandboxStatusCmd(),
	)
	return cmd
}

func newSandboxCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new sandbox",
		Long:  `Provisions a new isolated namespace for development. The sandbox inherits the domain's resource limits and network policies but is fully isolated from production.`,
		Example: `  chorister sandbox create --domain payments --name alice
  chorister sandbox create --domain payments --name feature-x --app myproduct`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			name, _ := cmd.Flags().GetString("name")
			app, _ := cmd.Flags().GetString("app")
			owner, _ := cmd.Flags().GetString("owner")

			if domain == "" {
				return fmt.Errorf("--domain is required")
			}
			if name == "" {
				return fmt.Errorf("--name is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			if app == "" {
				apps, qerr := q.ListApplications(cmd.Context())
				if qerr != nil {
					return qerr
				}
				if len(apps) == 1 {
					app = apps[0].Name
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			if owner == "" {
				owner = "cli-user"
			}

			sb := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{
					GenerateName: app + "-" + domain + "-",
					Namespace:    controlPlaneNamespace,
				},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: app,
					Domain:      domain,
					Name:        name,
					Owner:       owner,
				},
			}
			if err := c.Create(cmd.Context(), sb); err != nil {
				return fmt.Errorf("create ChoSandbox: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Sandbox %q created for domain %s in application %s (namespace will be provisioned by controller)\n", name, domain, app)
			return nil
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("name", "n", "", "Sandbox name")
	cmd.Flags().String("app", "", "Application name")
	cmd.Flags().String("owner", "", "Sandbox owner identity (defaults to cli-user)")
	return cmd
}

func newSandboxDestroyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "destroy",
		Short: "Destroy a sandbox and all its resources",
		Long:  `Permanently deletes a sandbox namespace and all resources within it. This action is irreversible. Stateful resources (databases, queues) will be deleted without archiving.`,
		Example: `  chorister sandbox destroy --domain payments --name alice
  chorister sandbox destroy --domain payments --name alice --app myproduct`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			name, _ := cmd.Flags().GetString("name")
			app, _ := cmd.Flags().GetString("app")

			if domain == "" {
				return fmt.Errorf("--domain is required")
			}
			if name == "" {
				return fmt.Errorf("--name is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			if app == "" {
				apps, qerr := q.ListApplications(cmd.Context())
				if qerr != nil {
					return qerr
				}
				if len(apps) == 1 {
					app = apps[0].Name
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			var list choristerv1alpha1.ChoSandboxList
			if err := c.List(cmd.Context(), &list); err != nil {
				return fmt.Errorf("list ChoSandboxes: %w", err)
			}

			var target *choristerv1alpha1.ChoSandbox
			for i := range list.Items {
				sb := &list.Items[i]
				if sb.Spec.Application == app && sb.Spec.Domain == domain && sb.Spec.Name == name {
					target = sb
					break
				}
			}
			if target == nil {
				return fmt.Errorf("sandbox %q not found in domain %s of application %s", name, domain, app)
			}

			if err := c.Delete(cmd.Context(), target); err != nil {
				return fmt.Errorf("delete ChoSandbox: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Sandbox %q deleted from domain %s in application %s (controller will clean up namespace)\n", name, domain, app)
			return nil
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("name", "n", "", "Sandbox name")
	cmd.Flags().String("app", "", "Application name")
	return cmd
}

func newSandboxListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List sandboxes",
		Long:  `Lists all sandboxes with owner, domain, age, last-apply time, estimated cost, and idle warning. Filter by domain or application.`,
		Example: `  chorister sandbox list
  chorister sandbox list --domain payments
  chorister sandbox list --app myproduct --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			app, _ := cmd.Flags().GetString("app")

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			var sandboxes []query.SandboxInfo
			if domain != "" {
				// Resolve app
				if app == "" {
					apps, qerr := q.ListApplications(cmd.Context())
					if qerr != nil {
						return qerr
					}
					if len(apps) == 1 {
						app = apps[0].Name
					} else {
						return fmt.Errorf("--app is required when multiple applications exist")
					}
				}
				sandboxes, err = q.ListSandboxesByDomain(cmd.Context(), app, domain)
			} else {
				sandboxes, err = q.ListAllSandboxes(cmd.Context(), app)
			}
			if err != nil {
				return err
			}

			td := report.SandboxListReport(sandboxes)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, sandboxes, &td)
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Filter by domain")
	cmd.Flags().String("app", "", "Filter by application name")
	addOutputFlag(cmd)
	return cmd
}

// --- diff ---

func newDiffCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare sandbox vs production",
		Long:  `Shows resource-level differences between sandbox and production namespaces: added, changed, removed resources.`,
		Example: `  chorister diff --domain payments --sandbox alice
  chorister diff --domain payments --sandbox alice --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			sandbox, _ := cmd.Flags().GetString("sandbox")
			app, _ := cmd.Flags().GetString("app")

			if domain == "" {
				return fmt.Errorf("--domain is required")
			}
			if sandbox == "" {
				return fmt.Errorf("--sandbox is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			// Resolve app
			if app == "" {
				apps, qerr := q.ListApplications(cmd.Context())
				if qerr != nil {
					return qerr
				}
				if len(apps) == 1 {
					app = apps[0].Name
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			// Compute namespace names
			sandboxNS := fmt.Sprintf("%s-%s-sandbox-%s", app, domain, sandbox)
			prodNS := fmt.Sprintf("%s-%s", app, domain)

			// Fetch resources from both namespaces
			sandboxRes, err := q.ListDomainResources(cmd.Context(), sandboxNS)
			if err != nil {
				return fmt.Errorf("fetching sandbox resources: %w", err)
			}
			prodRes, err := q.ListDomainResources(cmd.Context(), prodNS)
			if err != nil {
				return fmt.Errorf("fetching production resources: %w", err)
			}

			// Convert to unstructured for diff comparison
			sandboxObjs, err := domainResourcesToUnstructured(sandboxRes)
			if err != nil {
				return fmt.Errorf("converting sandbox resources: %w", err)
			}
			prodObjs, err := domainResourcesToUnstructured(prodRes)
			if err != nil {
				return fmt.Errorf("converting production resources: %w", err)
			}

			result := diff.Compare(sandboxObjs, prodObjs)

			outputFmt := getOutputFormat(cmd)
			switch outputFmt {
			case "json":
				return renderJSON(cmd.OutOrStdout(), result)
			case "yaml":
				return renderYAML(cmd.OutOrStdout(), result)
			default:
				fmt.Fprint(cmd.OutOrStdout(), diff.Format(result))
				return nil
			}
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("sandbox", "s", "", "Source sandbox name")
	cmd.Flags().String("app", "", "Application name")
	addOutputFlag(cmd)
	return cmd
}

// domainResourcesToUnstructured converts DomainResources into a flat list
// of unstructured objects for use with diff.Compare().
func domainResourcesToUnstructured(dr *query.DomainResources) ([]*unstructured.Unstructured, error) {
	scheme := runtime.NewScheme()
	_ = choristerv1alpha1.AddToScheme(scheme)

	var result []*unstructured.Unstructured
	convert := func(obj client.Object) error {
		data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			return err
		}
		u := &unstructured.Unstructured{Object: data}
		result = append(result, u)
		return nil
	}

	for i := range dr.Computes {
		dr.Computes[i].SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoCompute"))
		if err := convert(&dr.Computes[i]); err != nil {
			return nil, err
		}
	}
	for i := range dr.Databases {
		dr.Databases[i].SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoDatabase"))
		if err := convert(&dr.Databases[i]); err != nil {
			return nil, err
		}
	}
	for i := range dr.Queues {
		dr.Queues[i].SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoQueue"))
		if err := convert(&dr.Queues[i]); err != nil {
			return nil, err
		}
	}
	for i := range dr.Caches {
		dr.Caches[i].SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoCache"))
		if err := convert(&dr.Caches[i]); err != nil {
			return nil, err
		}
	}
	for i := range dr.Storages {
		dr.Storages[i].SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoStorage"))
		if err := convert(&dr.Storages[i]); err != nil {
			return nil, err
		}
	}
	for i := range dr.Networks {
		dr.Networks[i].SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind("ChoNetwork"))
		if err := convert(&dr.Networks[i]); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// --- status ---

func newStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status [domain]",
		Short: "Show domain health across environments",
		Long: `Show health summary for all domains in an application, or detailed status for a specific domain.

Without a domain argument, lists all domains with their phase, resource counts, and isolation state.
With a domain argument, shows production resource health and all active sandboxes.`,
		Example: `  # Show all domains for a single-app cluster
  chorister status

  # Show all domains for a specific application
  chorister status --app myproduct

  # Show detailed status for the payments domain
  chorister status payments --app myproduct`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			appName, _ := cmd.Flags().GetString("app")
			format := getOutputFormat(cmd)

			// If a specific domain is given, show domain detail + sandboxes
			if len(args) > 0 {
				domainName := args[0]

				// Resolve app if not provided
				if appName == "" {
					apps, err := q.ListApplications(cmd.Context())
					if err != nil {
						return err
					}
					if len(apps) == 1 {
						appName = apps[0].Name
					} else {
						return fmt.Errorf("--app is required when multiple applications exist")
					}
				}

				domains, err := q.ListDomainsByApp(cmd.Context(), appName)
				if err != nil {
					return err
				}
				var found *query.DomainInfo
				for i := range domains {
					if domains[i].Name == domainName {
						found = &domains[i]
						break
					}
				}
				if found == nil {
					return fmt.Errorf("domain %q not found in application %q", domainName, appName)
				}

				var resources *query.DomainResources
				if found.Namespace != "" {
					resources, err = q.ListDomainResources(cmd.Context(), found.Namespace)
					if err != nil {
						return err
					}
				} else {
					resources = &query.DomainResources{}
				}

				sandboxes, err := q.ListSandboxesByDomain(cmd.Context(), appName, domainName)
				if err != nil {
					return err
				}

				ss := report.DomainStatusReport(*found, resources, sandboxes)
				if format == "table" {
					renderStatusSummary(cmd.OutOrStdout(), &ss)
					if len(sandboxes) > 0 {
						fmt.Fprintln(cmd.OutOrStdout(), "")
						fmt.Fprintln(cmd.OutOrStdout(), "Sandboxes:")
						td := report.SandboxListReport(sandboxes)
						renderTable(cmd.OutOrStdout(), &td)
					}
					return nil
				}
				return renderOutput(cmd.OutOrStdout(), format, ss, nil)
			}

			// No domain arg: show summary for all domains
			if appName == "" {
				apps, err := q.ListApplications(cmd.Context())
				if err != nil {
					return err
				}
				if len(apps) == 1 {
					appName = apps[0].Name
				} else if len(apps) == 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "No applications found")
					return nil
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			domains, err := q.ListDomainsByApp(cmd.Context(), appName)
			if err != nil {
				return err
			}

			td := report.DomainListReport(domains)
			return renderOutput(cmd.OutOrStdout(), format, domains, &td)
		},
	}
	cmd.Flags().String("app", "", "Application name")
	addOutputFlag(cmd)
	return cmd
}

// --- promote ---

func newPromoteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "promote",
		Short: "Create a ChoPromotionRequest to promote sandbox to production",
		Long: `Creates a ChoPromotionRequest that moves a sandbox's compiled resources into production.
The controller handles approval gating (if configured) and security scan requirements.`,
		Example: `  chorister promote --domain payments --sandbox alice
  chorister promote --domain payments --sandbox alice --app myproduct`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			sandbox, _ := cmd.Flags().GetString("sandbox")
			app, _ := cmd.Flags().GetString("app")

			if domain == "" {
				return fmt.Errorf("--domain is required")
			}
			if sandbox == "" {
				return fmt.Errorf("--sandbox is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			// Resolve app
			if app == "" {
				apps, qerr := q.ListApplications(cmd.Context())
				if qerr != nil {
					return fmt.Errorf("find the application, name it with --app instead: %w", qerr)
				}
				if len(apps) == 1 {
					app = apps[0].Name
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			// Check if domain is isolated. Members can't read the application. Then the
			// controller tells them, which refuses the promotion as well.
			choApp, err := q.GetApplication(cmd.Context(), app)
			if apierrors.IsForbidden(err) {
				choApp = &choristerv1alpha1.ChoApplication{}
			} else if err != nil {
				return err
			}
			if choApp.IsIsolated(domain) {
				return fmt.Errorf("domain %s is isolated — promotions are blocked during isolation", domain)
			}

			requestedBy, err := currentUsername(cmd)
			if err != nil {
				return fmt.Errorf("resolving caller identity: %w", err)
			}

			pr := &choristerv1alpha1.ChoPromotionRequest{
				ObjectMeta: metav1.ObjectMeta{
					GenerateName: fmt.Sprintf("%s-%s-", app, domain),
					Namespace:    controlPlaneNamespace,
				},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{
					Application: app,
					Domain:      domain,
					Sandbox:     sandbox,
					RequestedBy: requestedBy,
				},
			}

			if err := c.Create(cmd.Context(), pr); err != nil {
				return fmt.Errorf("create ChoPromotionRequest: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "ChoPromotionRequest created: domain=%s sandbox=%s\n", domain, sandbox)
			return nil
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("sandbox", "s", "", "Source sandbox name")
	cmd.Flags().String("app", "", "Application name")
	return cmd
}

// --- approve ---

func newApproveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approve [promotion-id]",
		Short: "Approve a ChoPromotionRequest",
		Long: `Records your approval on a pending ChoPromotionRequest. When the required number of
approvals is reached, the controller begins executing the promotion.

Without --confirm it only shows what you would approve: the resources and images that the sandbox held when the
promotion was requested. If the sandbox changes after that, the promotion fails and has to be requested again.

You need an active membership in the domain with one of the roles that the application's promotion policy counts.`,
		Example: `  chorister approve myproduct-payments-abc123
  chorister approve myproduct-payments-abc123 --confirm`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			namespace, _ := cmd.Flags().GetString("namespace")
			if namespace == "" {
				namespace = controlPlaneNamespace
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}

			approver, err := currentUsername(cmd)
			if err != nil {
				return fmt.Errorf("resolving caller identity: %w", err)
			}

			pr := &choristerv1alpha1.ChoPromotionRequest{}
			if err := c.Get(cmd.Context(), types.NamespacedName{Name: name, Namespace: namespace}, pr); err != nil {
				return fmt.Errorf("get ChoPromotionRequest %q: %w", name, err)
			}

			role, err := approval.Approve(cmd.Context(), c, pr, approver, time.Now())
			if err != nil {
				return err
			}
			if err := printPromotionContent(cmd.OutOrStdout(), pr); err != nil {
				return err
			}
			if confirm, _ := cmd.Flags().GetBool("confirm"); !confirm {
				return fmt.Errorf("approval requires --confirm flag. Review the resources above and re-run with --confirm")
			}
			if err := c.Status().Update(cmd.Context(), pr); err != nil {
				return fmt.Errorf("update ChoPromotionRequest status: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Approval recorded on %q by %s (role: %s)\n", name, approver, role)
			return nil
		},
	}
	cmd.Flags().String("namespace", "", "Namespace of the promotion request (defaults to cho-system)")
	cmd.Flags().Bool("confirm", false, "Confirm the approval")
	return cmd
}

// printPromotionContent shows what a promotion request covers.
func printPromotionContent(w io.Writer, pr *choristerv1alpha1.ChoPromotionRequest) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Promotion of sandbox %q to production, application %q domain %q, requested by %s:\n",
		pr.Spec.Sandbox, pr.Spec.Application, pr.Spec.Domain, pr.Spec.RequestedBy)
	for _, r := range pr.Status.Content.Resources {
		fmt.Fprintf(&b, "  %s\n", r)
	}
	if len(pr.Status.Content.Resources) == 0 {
		b.WriteString("  nothing: the sandbox is empty\n")
	}
	for _, r := range pr.Status.Content.Removes {
		fmt.Fprintf(&b, "  removes from production: %s\n", r)
	}
	if problem := approval.ImagesProblem(pr); problem != "" {
		fmt.Fprintf(&b, "Warning: %s\n", problem)
	}
	fmt.Fprintf(&b, "Content hash: %s\n", pr.Status.Content.Hash)
	_, err := io.WriteString(w, b.String())
	return err
}

// --- reject ---

func newRejectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reject [promotion-id]",
		Short: "Reject a ChoPromotionRequest",
		Long: `Permanently rejects a pending ChoPromotionRequest and records who did it.
You need an active membership in a role that counts, as for an approval, or be the
requester withdrawing your own request. The sandbox remains intact; a new
promotion request must be created to try again.`,
		Example: "  chorister reject myproduct-payments-abc123",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			namespace, _ := cmd.Flags().GetString("namespace")
			if namespace == "" {
				namespace = controlPlaneNamespace
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}

			pr := &choristerv1alpha1.ChoPromotionRequest{}
			if err := c.Get(cmd.Context(), types.NamespacedName{Name: name, Namespace: namespace}, pr); err != nil {
				return fmt.Errorf("get ChoPromotionRequest %q: %w", name, err)
			}

			user, err := currentUsername(cmd)
			if err != nil {
				return fmt.Errorf("resolving caller identity: %w", err)
			}
			if err := approval.Reject(cmd.Context(), c, pr, user, "CLI", time.Now()); err != nil {
				return err
			}

			if err := c.Status().Update(cmd.Context(), pr); err != nil {
				return fmt.Errorf("update ChoPromotionRequest status: %w", err)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Promotion request %q rejected by %s\n", name, user)
			return nil
		},
	}
	cmd.Flags().String("namespace", "", "Namespace of the promotion request (defaults to cho-system)")
	return cmd
}

// --- requests ---

func newRequestsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "requests",
		Short: "List promotion requests",
		Long:  `Lists ChoPromotionRequests with their current phase, approval count, and age. Supports filtering by application, domain, and status.`,
		Example: `  chorister requests
  chorister requests --status pending
  chorister requests --domain payments --app myproduct`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, _ := cmd.Flags().GetString("app")
			domain, _ := cmd.Flags().GetString("domain")
			status, _ := cmd.Flags().GetString("status")

			filters := query.PromotionFilter{
				App:    app,
				Domain: domain,
				Status: status,
			}

			promotions, err := q.ListPromotionRequests(cmd.Context(), filters)
			if err != nil {
				return err
			}

			td := report.PromotionListReport(promotions)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, promotions, &td)
		},
	}
	cmd.Flags().String("app", "", "Filter by application name")
	cmd.Flags().String("domain", "", "Filter by domain name")
	cmd.Flags().String("status", "", "Filter by status: pending, approved, rejected, all")
	addOutputFlag(cmd)
	return cmd
}

// --- admin ---

func newAdminCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Platform administration commands (org-admin only)",
		Long:  `Platform administration: manage applications, domains, members, compliance, FinOps, vulnerability reports, and cluster upgrades. These commands require org-admin role.`,
	}

	cmd.AddCommand(
		newAdminAppCmd(),
		newAdminDomainCmd(),
		newAdminClusterCmd(),
		newAdminMemberCmd(),
		newAdminComplianceCmd(),
		newAdminAccessCmd(),
		newAdminEvidenceCmd(),
		newAdminAuditCmd(),
		newAdminFinOpsCmd(),
		newAdminQuotasCmd(),
		newAdminVulnerabilitiesCmd(),
		newAdminScanCmd(),
		newAdminIsolateCmd(),
		newAdminUnisolateCmd(),
		newAdminResourceCmd(),
		newAdminUpgradeCmd(),
		newAdminExportConfigCmd(),
	)
	return cmd
}

func newAdminAppCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "app",
		Short: "Manage applications",
		Long:  `List, inspect, create, and delete ChoApplication resources. An application is the top-level boundary that owns domains, policies, and quotas.`,
	}

	cmd.AddCommand(
		newAdminAppListCmd(),
		newAdminAppGetCmd(),
		newAdminAppDeleteCmd(),
		newAdminAppCreateCmd(),
		newAdminAppSetPolicyCmd(),
	)
	return cmd
}

func newAdminAppCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create [name]",
		Short: "Create a ChoApplication",
		Long:  `Creates a new ChoApplication resource with the specified owners, compliance level, and initial domains.`,
		Example: `  chorister admin app create myproduct --owners admin@corp.com
  chorister admin app create myproduct --owners admin@corp.com,lead@corp.com --compliance standard --domains payments,auth`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			owners, _ := cmd.Flags().GetStringSlice("owners")
			compliance, _ := cmd.Flags().GetString("compliance")
			domainNames, _ := cmd.Flags().GetStringSlice("domains")
			requiredApprovers, _ := cmd.Flags().GetInt("required-approvers")

			if len(owners) == 0 {
				return fmt.Errorf("--owners is required: at least one owner email must be specified")
			}

			domains := make([]choristerv1alpha1.DomainSpec, 0, len(domainNames))
			for _, d := range domainNames {
				domains = append(domains, choristerv1alpha1.DomainSpec{
					Name:        d,
					Sensitivity: "internal",
				})
			}

			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      name,
					Namespace: controlPlaneNamespace,
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: owners,
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: compliance,
						Promotion: choristerv1alpha1.PromotionPolicy{
							RequiredApprovers: requiredApprovers,
							AllowedRoles:      []string{"org-admin"},
						},
					},
					Domains: domains,
				},
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			if err := c.Create(cmd.Context(), app); err != nil {
				return fmt.Errorf("create ChoApplication %s: %w", name, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Application %s created with %d domain(s)\n", name, len(domains))
			return nil
		},
	}
	cmd.Flags().StringSlice("owners", nil, "Owner email addresses (required)")
	cmd.Flags().String("compliance", "essential", "Compliance profile: essential, standard, regulated")
	cmd.Flags().StringSlice("domains", nil, "Initial domain names")
	cmd.Flags().Int("required-approvers", 1, "Number of required promotion approvers")
	return cmd
}

func newAdminAppListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all applications",
		Example: `  chorister admin app list
  chorister admin app list --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			apps, err := q.ListApplications(cmd.Context())
			if err != nil {
				return err
			}

			td := report.AppListReport(apps)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, apps, &td)
		},
	}
	addOutputFlag(cmd)
	return cmd
}

func newAdminAppGetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Show application details",
		Example: `  chorister admin app get myproduct
  chorister admin app get myproduct --output yaml`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			app, err := q.GetApplication(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			domains, err := q.ListDomainsByApp(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			format := getOutputFormat(cmd)
			ss := report.AppDetailReport(app, domains)
			if format == "table" {
				renderStatusSummary(cmd.OutOrStdout(), &ss)
				if len(domains) > 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "")
					fmt.Fprintln(cmd.OutOrStdout(), "Domains:")
					td := report.DomainListReport(domains)
					renderTable(cmd.OutOrStdout(), &td)
				}
				return nil
			}
			return renderOutput(cmd.OutOrStdout(), format, ss, nil)
		},
	}
	addOutputFlag(cmd)
	return cmd
}

func newAdminAppDeleteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete an application",
		Long:  `Deletes the ChoApplication and all owned domains. Use --dry-run to preview impact. Requires --confirm to proceed. The controller handles cascade deletion via owner references.`,
		Example: `  chorister admin app delete myproduct --dry-run
  chorister admin app delete myproduct --confirm`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			app, err := q.GetApplication(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			domains, err := q.ListDomainsByApp(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			dryRun, _ := cmd.Flags().GetBool("dry-run")
			confirm, _ := cmd.Flags().GetBool("confirm")

			// Print impact summary
			fmt.Fprintf(cmd.OutOrStdout(), "Application: %s\n", app.Name)
			fmt.Fprintf(cmd.OutOrStdout(), "Domains to be deleted: %d\n", len(domains))
			for _, d := range domains {
				ns := d.Namespace
				if ns == "" {
					ns = "(not yet created)"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  - %s (namespace: %s)\n", safeText(d.Name), safeText(ns))
			}

			if dryRun {
				fmt.Fprintln(cmd.OutOrStdout(), "\nDry run: no changes made")
				return nil
			}

			if !confirm {
				return fmt.Errorf("deletion requires --confirm flag. Review the resources above and re-run with --confirm")
			}

			if err := c.Delete(cmd.Context(), app); err != nil {
				return fmt.Errorf("delete ChoApplication %s: %w", app.Name, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "\nChoApplication %s deleted. Controller will clean up owned resources.\n", app.Name)
			return nil
		},
	}
	cmd.Flags().Bool("confirm", false, "Confirm deletion")
	cmd.Flags().Bool("dry-run", false, "Show what would be deleted without making changes")
	return cmd
}

func newAdminAppSetPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set-policy <name>",
		Short: "Update application policy",
		Long:  `Updates the policy for a ChoApplication. Only flags that are explicitly set are changed; unspecified fields retain their current values.`,
		Example: `  chorister admin app set-policy myproduct --compliance standard
  chorister admin app set-policy myproduct --required-approvers 2 --require-security-scan
  chorister admin app set-policy myproduct --max-idle-days 7 --archive-retention 90d`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			appName := args[0]
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
			}

			changed := false
			if cmd.Flags().Changed("compliance") {
				v, _ := cmd.Flags().GetString("compliance")
				app.Spec.Policy.Compliance = v
				changed = true
			}
			if cmd.Flags().Changed("required-approvers") {
				v, _ := cmd.Flags().GetInt("required-approvers")
				app.Spec.Policy.Promotion.RequiredApprovers = v
				changed = true
			}
			if cmd.Flags().Changed("require-security-scan") {
				v, _ := cmd.Flags().GetBool("require-security-scan")
				app.Spec.Policy.Promotion.RequireSecurityScan = v
				changed = true
			}
			if cmd.Flags().Changed("archive-retention") {
				v, _ := cmd.Flags().GetString("archive-retention")
				app.Spec.Policy.ArchiveRetention = v
				changed = true
			}
			if cmd.Flags().Changed("max-idle-days") {
				v, _ := cmd.Flags().GetInt("max-idle-days")
				if app.Spec.Policy.Sandbox == nil {
					app.Spec.Policy.Sandbox = &choristerv1alpha1.SandboxPolicy{}
				}
				app.Spec.Policy.Sandbox.MaxIdleDays = &v
				changed = true
			}

			if !changed {
				return fmt.Errorf("no policy flags specified; use --compliance, --required-approvers, --require-security-scan, --archive-retention, or --max-idle-days")
			}

			if err := c.Update(cmd.Context(), app); err != nil {
				return fmt.Errorf("update ChoApplication %s: %w", appName, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Policy updated for application %s\n", appName)
			return nil
		},
	}
	cmd.Flags().String("compliance", "", "Compliance profile: essential, standard, regulated")
	cmd.Flags().Int("required-approvers", 0, "Number of required promotion approvers")
	cmd.Flags().Bool("require-security-scan", false, "Gate promotion on security scan results")
	cmd.Flags().String("archive-retention", "", "Archive retention duration (e.g. 30d, 90d, 1y)")
	cmd.Flags().Int("max-idle-days", 0, "Maximum sandbox idle days before auto-destroy")
	return cmd
}

func newAdminDomainCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "domain",
		Short: "Manage domains",
		Long:  `List, inspect, create, delete, and configure domains within applications. Domains are bounded contexts (DDD) that own a set of resources and enforce a sensitivity level.`,
	}

	cmd.AddCommand(
		newAdminDomainListCmd(),
		newAdminDomainGetCmd(),
		newAdminDomainDeleteCmd(),
		newAdminDomainSetSensitivityCmd(),
		newAdminDomainCreateCmd(),
	)
	return cmd
}

func newAdminDomainCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create [name]",
		Short: "Create a domain within an application",
		Long:  `Adds a new domain to an existing ChoApplication. The domain is appended to the application's domains list and the controller creates the namespace.`,
		Example: `  chorister admin domain create payments --app myproduct
  chorister admin domain create payments --app myproduct --sensitivity confidential`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domainName := args[0]
			appName, _ := cmd.Flags().GetString("app")
			sensitivity, _ := cmd.Flags().GetString("sensitivity")

			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}

			app := &choristerv1alpha1.ChoApplication{}
			if err := c.Get(cmd.Context(), types.NamespacedName{Name: appName, Namespace: controlPlaneNamespace}, app); err != nil {
				return fmt.Errorf("get ChoApplication %s: %w", appName, err)
			}

			// Check if domain already exists
			for _, d := range app.Spec.Domains {
				if d.Name == domainName {
					return fmt.Errorf("domain %q already exists in application %s", domainName, appName)
				}
			}

			app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{
				Name:        domainName,
				Sensitivity: sensitivity,
			})

			if err := c.Update(cmd.Context(), app); err != nil {
				return fmt.Errorf("update ChoApplication %s: %w", appName, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Domain %s added to application %s (sensitivity: %s)\n", domainName, appName, sensitivity)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("sensitivity", "internal", "Data sensitivity level: public, internal, confidential, restricted")
	return cmd
}

func newAdminDomainListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List domains across applications",
		Example: `  chorister admin domain list
  chorister admin domain list --app myproduct
  chorister admin domain list --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			appFilter, _ := cmd.Flags().GetString("app")

			domains, err := q.ListAllDomains(cmd.Context(), appFilter)
			if err != nil {
				return err
			}

			td := report.DomainListReport(domains)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, domains, &td)
		},
	}
	cmd.Flags().String("app", "", "Filter by application name")
	addOutputFlag(cmd)
	return cmd
}

func newAdminDomainGetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Show domain details",
		Example: `  chorister admin domain get payments --app myproduct
  chorister admin domain get payments --app myproduct --output yaml`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			domains, err := q.ListDomainsByApp(cmd.Context(), appName)
			if err != nil {
				return err
			}

			// Find the requested domain
			var found *query.DomainInfo
			for i := range domains {
				if domains[i].Name == args[0] {
					found = &domains[i]
					break
				}
			}
			if found == nil {
				return fmt.Errorf("domain %q not found in application %q", args[0], appName)
			}

			// Get resources if namespace exists
			var resources *query.DomainResources
			if found.Namespace != "" {
				resources, err = q.ListDomainResources(cmd.Context(), found.Namespace)
				if err != nil {
					return err
				}
				found.ResourceCount = resources.TotalCount()
			} else {
				resources = &query.DomainResources{}
			}

			format := getOutputFormat(cmd)
			ss := report.DomainDetailReport(*found, resources)
			if format == "table" {
				renderStatusSummary(cmd.OutOrStdout(), &ss)
				if resources.TotalCount() > 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "")
					fmt.Fprintln(cmd.OutOrStdout(), "Resources:")
					td := report.DomainResourcesTable(resources)
					renderTable(cmd.OutOrStdout(), &td)
				}
				return nil
			}
			return renderOutput(cmd.OutOrStdout(), format, ss, nil)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

func newAdminDomainDeleteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a domain from an application",
		Long:  `Removes the domain from ChoApplication.spec.domains. The controller handles namespace cleanup. Stateful resources enter the archive lifecycle. Use --dry-run to preview impact.`,
		Example: `  chorister admin domain delete payments --app myproduct --dry-run
  chorister admin domain delete payments --app myproduct --confirm`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
			}

			domainName := args[0]

			// Verify domain exists
			var domainFound bool
			for _, d := range app.Spec.Domains {
				if d.Name == domainName {
					domainFound = true
					break
				}
			}
			if !domainFound {
				return fmt.Errorf("domain %q not found in application %q", domainName, appName)
			}

			dryRun, _ := cmd.Flags().GetBool("dry-run")
			confirm, _ := cmd.Flags().GetBool("confirm")

			ns := ""
			if app.Status.DomainNamespaces != nil {
				ns = app.Status.DomainNamespaces[domainName]
			}

			// Print impact
			fmt.Fprintf(cmd.OutOrStdout(), "Domain: %s\n", domainName)
			fmt.Fprintf(cmd.OutOrStdout(), "Application: %s\n", appName)
			if ns != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Namespace: %s\n", ns)

				resources, resErr := q.ListDomainResources(cmd.Context(), ns)
				if resErr == nil && resources.TotalCount() > 0 {
					fmt.Fprintf(cmd.OutOrStdout(), "Resources in namespace: %d\n", resources.TotalCount())
					if len(resources.Databases) > 0 || len(resources.Queues) > 0 || len(resources.Storages) > 0 {
						fmt.Fprintln(cmd.OutOrStdout(), "⚠ Warning: stateful resources (databases, queues, storage) will enter archive lifecycle")
					}
				}
			}

			if dryRun {
				fmt.Fprintln(cmd.OutOrStdout(), "\nDry run: no changes made")
				return nil
			}

			if !confirm {
				return fmt.Errorf("deletion requires --confirm flag. Review the impact above and re-run with --confirm")
			}

			// Remove domain from application spec
			newDomains := make([]choristerv1alpha1.DomainSpec, 0, len(app.Spec.Domains)-1)
			for _, d := range app.Spec.Domains {
				if d.Name != domainName {
					newDomains = append(newDomains, d)
				}
			}
			app.Spec.Domains = newDomains

			if err := c.Update(cmd.Context(), app); err != nil {
				return fmt.Errorf("update ChoApplication %s: %w", appName, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "\nDomain %s removed from application %s. Controller will handle cleanup.\n", domainName, appName)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().Bool("confirm", false, "Confirm deletion")
	cmd.Flags().Bool("dry-run", false, "Show what would be deleted without making changes")
	return cmd
}

func newAdminMemberCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "member",
		Short: "Manage domain memberships",
		Long:  `Add, remove, list, and audit ChoDomainMembership resources. Memberships grant RBAC roles within a domain. Restricted domains and regulated applications require an expiry date.`,
	}

	cmd.AddCommand(
		newAdminMemberAddCmd(),
		newAdminMemberListCmd(),
		newAdminMemberAuditCmd(),
		newAdminMemberRemoveCmd(),
	)
	return cmd
}

func newAdminMemberRemoveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove a member from a domain",
		Long:  `Deletes a ChoDomainMembership resource, revoking the identity's access to the domain. The controller will clean up the associated RoleBindings.`,
		Example: `  chorister admin member remove --app myproduct --domain payments --identity alice@corp.com
  chorister admin member remove --app myproduct --domain payments --identity alice@corp.com --confirm`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			domainName, _ := cmd.Flags().GetString("domain")
			identity, _ := cmd.Flags().GetString("identity")
			confirm, _ := cmd.Flags().GetBool("confirm")

			if appName == "" {
				return fmt.Errorf("--app is required")
			}
			if domainName == "" {
				return fmt.Errorf("--domain is required")
			}
			if identity == "" {
				return fmt.Errorf("--identity is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}

			// Find matching membership
			var memberships choristerv1alpha1.ChoDomainMembershipList
			if err := c.List(cmd.Context(), &memberships); err != nil {
				return fmt.Errorf("list memberships: %w", err)
			}

			var target *choristerv1alpha1.ChoDomainMembership
			for i := range memberships.Items {
				m := &memberships.Items[i]
				if m.Spec.Application == appName && m.Spec.Domain == domainName && m.Spec.Identity == identity {
					target = m
					break
				}
			}
			if target == nil {
				return fmt.Errorf("no membership found for identity %q in domain %s/%s", identity, appName, domainName)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Membership: %s\n", target.Name)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Identity: %s\n", safeText(target.Spec.Identity))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Role:     %s\n", safeText(target.Spec.Role))
			fmt.Fprintf(cmd.OutOrStdout(), "  Domain:   %s/%s\n", appName, domainName)

			if !confirm {
				return fmt.Errorf("removal requires --confirm flag")
			}

			if err := c.Delete(cmd.Context(), target); err != nil {
				return fmt.Errorf("delete ChoDomainMembership %s: %w", target.Name, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "\nMembership %s removed. Controller will clean up RoleBindings.\n", target.Name)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("domain", "", "Domain name (required)")
	cmd.Flags().String("identity", "", "Identity to remove (required)")
	cmd.Flags().Bool("confirm", false, "Confirm removal")
	return cmd
}

func newAdminMemberAddCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add a member to a domain",
		Long:  `Creates a ChoDomainMembership granting the identity a role in the specified domain. For restricted domains or regulated applications, --expires-at is required.`,
		Example: `  chorister admin member add --app myproduct --domain payments --identity alice@corp.com --role developer
  chorister admin member add --app myproduct --domain hr --identity bob@corp.com --role viewer --expires-at 2026-12-31T00:00:00Z`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			domainName, _ := cmd.Flags().GetString("domain")
			identity, _ := cmd.Flags().GetString("identity")
			role, _ := cmd.Flags().GetString("role")
			expiresAt, _ := cmd.Flags().GetString("expires-at")
			source, _ := cmd.Flags().GetString("source")

			if appName == "" {
				return fmt.Errorf("--app is required")
			}
			if domainName == "" {
				return fmt.Errorf("--domain is required")
			}
			if identity == "" {
				return fmt.Errorf("--identity is required")
			}
			if role == "" {
				return fmt.Errorf("--role is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			// Validate: check if domain is restricted → require --expires-at
			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return fmt.Errorf("get application %q: %w", appName, err)
			}

			isRestricted := false
			for _, d := range app.Spec.Domains {
				if d.Name == domainName {
					if d.Sensitivity == "restricted" {
						isRestricted = true
					}
					break
				}
			}

			isRegulated := app.Spec.Policy.Compliance == "regulated"
			if (isRestricted || isRegulated) && expiresAt == "" {
				if isRestricted {
					return fmt.Errorf("--expires-at is required for restricted domain %q", domainName)
				}
				return fmt.Errorf("--expires-at is required for regulated application %q", appName)
			}

			// Build the ChoDomainMembership
			membership := &choristerv1alpha1.ChoDomainMembership{}
			membership.GenerateName = appName + "-" + domainName + "-"
			membership.Namespace = controlPlaneNamespace
			membership.Spec.Application = appName
			membership.Spec.Domain = domainName
			membership.Spec.Identity = identity
			membership.Spec.Role = role
			if source != "" {
				membership.Spec.Source = source
			}

			if expiresAt != "" {
				t, err := time.Parse(time.RFC3339, expiresAt)
				if err != nil {
					return fmt.Errorf("--expires-at must be in RFC3339 format (e.g. 2026-12-31T00:00:00Z): %w", err)
				}
				membership.Spec.ExpiresAt = &metav1.Time{Time: t}
			}

			if err := c.Create(cmd.Context(), membership); err != nil {
				return fmt.Errorf("create ChoDomainMembership: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Membership added: %s as %s in %s/%s\n", identity, role, appName, domainName)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("domain", "", "Domain name (required)")
	cmd.Flags().String("identity", "", "User identity / email (required)")
	cmd.Flags().String("role", "", "Role: org-admin, domain-admin, developer, viewer (required)")
	cmd.Flags().String("expires-at", "", "Expiry date in RFC3339 format (required for restricted/regulated)")
	cmd.Flags().String("source", "manual", "Source: manual or oidc-group")
	return cmd
}

func newAdminMemberListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List domain members",
		Example: `  chorister admin member list --app myproduct
  chorister admin member list --app myproduct --domain payments --role developer
  chorister admin member list --app myproduct --include-expired`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			appName, _ := cmd.Flags().GetString("app")
			domainName, _ := cmd.Flags().GetString("domain")
			role, _ := cmd.Flags().GetString("role")
			includeExpired, _ := cmd.Flags().GetBool("include-expired")

			members, err := q.ListMemberships(cmd.Context(), query.MemberFilter{
				App:            appName,
				Domain:         domainName,
				Role:           role,
				IncludeExpired: includeExpired,
			})
			if err != nil {
				return err
			}

			td := report.MemberListReport(members)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, members, &td)
		},
	}
	cmd.Flags().String("app", "", "Filter by application name")
	cmd.Flags().String("domain", "", "Filter by domain name")
	cmd.Flags().String("role", "", "Filter by role")
	cmd.Flags().Bool("include-expired", false, "Include expired memberships")
	addOutputFlag(cmd)
	return cmd
}

func newAdminMemberAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Audit memberships for access that expired, soon expires or never ends",
		Long: `Scans all memberships in the application and flags those that expired or expire
within 30 days, and those on restricted domains without an expiry. Whether somebody
still uses their access is not looked at.`,
		Example: `  chorister admin member audit --app myproduct
  chorister admin member audit --app myproduct --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			result, err := report.MembershipAuditReport(cmd.Context(), q, appName)
			if err != nil {
				return err
			}

			td := report.MemberAuditTableReport(result)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, result, &td)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

func newAdminComplianceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compliance",
		Short: "Compliance reporting",
		Long: `Generate compliance reports and status summaries. The compliance profile of the application
(essential/standard/regulated) decides which checks are made. Each names the controls it supports in
SOC 2, ISO/IEC 27001:2022 and the CIS Kubernetes Benchmark. No check satisfies a control by itself.`,
	}
	cmd.AddCommand(
		newAdminComplianceReportCmd(),
		newAdminComplianceStatusCmd(),
	)
	return cmd
}

func newAdminComplianceReportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Full compliance report for an application",
		Long: `Checks the cluster: Pod Security level and default-deny
policies of every domain namespace, encryption of the volumes in use, who reaches the
audit log, kube-bench result, Tetragon status and expiry of memberships.

The evidence says what was looked at. What could not be checked is Unknown,
never Pass.`,
		Example: `  chorister admin compliance report --app myproduct
  chorister admin compliance report --app myproduct --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
			}

			result, err := report.ComplianceReport(cmd.Context(), q, app)
			if err != nil {
				return err
			}

			td := report.ComplianceCheckTableReport(result)
			format := getOutputFormat(cmd)
			if format == "table" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n\n", result.Note)
			}
			return renderOutput(cmd.OutOrStdout(), format, result, &td)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

func newAdminComplianceStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "status",
		Short:   "Compliance status summary for an application",
		Example: `  chorister admin compliance status --app myproduct`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
			}

			result, err := report.ComplianceReport(cmd.Context(), q, app)
			if err != nil {
				return err
			}

			summary := report.ComplianceStatusSummary(result)
			format := getOutputFormat(cmd)
			if format == "table" {
				renderStatusSummary(cmd.OutOrStdout(), &summary)
				return nil
			}
			return renderOutput(cmd.OutOrStdout(), format, summary, nil)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

func newAdminIsolateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "isolate",
		Short: "Cut a domain off from everything outside it and freeze its promotions",
		Long: `Closes the network of a domain in both directions: other domains, links, internet ingress, egress
and DNS. Connections that are already open are cut too. Promotions to the domain are refused. Use it
during an incident.

It works by the annotation chorister.dev/isolate-<domain>=true on the ChoApplication. The controller
closes the network at once, also while the audit log is down. This command waits until it has.

What stays possible: traffic between the pods of the domain, and traffic from the node a pod runs on to
the pod (Kubernetes checks the health of pods that way). Nothing is stopped or deleted. Sandboxes of the
domain have namespaces of their own and are not affected.`,
		Example: `  chorister admin isolate --domain payments --app myproduct`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domainName, _ := cmd.Flags().GetString("domain")
			if domainName == "" {
				return fmt.Errorf("--domain is required")
			}
			app, _ := cmd.Flags().GetString("app")
			if app == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			choApp, err := q.GetApplication(cmd.Context(), app)
			if err != nil {
				return err
			}

			if !slices.ContainsFunc(choApp.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool {
				return d.Name == domainName
			}) {
				return fmt.Errorf("application %s has no domain %q, so nothing was isolated", app, domainName)
			}
			annotationKey := choristerv1alpha1.IsolateAnnotationPrefix + domainName
			patch := client.MergeFrom(choApp.DeepCopy())
			if choApp.Annotations == nil {
				choApp.Annotations = make(map[string]string)
			}
			choApp.Annotations[annotationKey] = "true"
			if err := c.Patch(cmd.Context(), choApp, patch); err != nil {
				return fmt.Errorf("patch ChoApplication %s: %w", app, err)
			}

			timeout, _ := cmd.Flags().GetDuration("timeout")
			if err := waitForIsolation(cmd.Context(), c, app+"-"+domainName, timeout); err != nil {
				return fmt.Errorf("promotions of domain %s are blocked, but ITS NETWORK MAY STILL BE OPEN: %w. "+
					"The controller closes it as soon as it can; look at its log and at the status of ChoApplication %s",
					domainName, err, app)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), `Domain %s in application %s is isolated.
Closed: all traffic between it and other domains, links, the internet and DNS. Promotions are blocked.
Still possible: traffic between its own pods, and from the node a pod runs on. Its sandboxes are not affected.
`, domainName, app)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name")
	cmd.Flags().String("domain", "", "Domain name to isolate")
	cmd.Flags().Duration("timeout", 30*time.Second, "How long to wait until the network is closed")
	return cmd
}

// waitForIsolation waits until the policy that cuts off an isolated domain is in place.
func waitForIsolation(ctx context.Context, c client.Client, namespace string, timeout time.Duration) error {
	policy := &unstructured.Unstructured{}
	policy.SetAPIVersion("cilium.io/v2")
	policy.SetKind("CiliumNetworkPolicy")
	var last error
	err := wait.PollUntilContextTimeout(ctx, 500*time.Millisecond, timeout, true, func(ctx context.Context) (bool, error) {
		last = c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: compiler.IsolatedPolicy}, policy)
		return last == nil, nil
	})
	if err != nil {
		return fmt.Errorf("after %s: %w", timeout, last)
	}
	return nil
}

func newAdminUnisolateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "unisolate",
		Short:   "Restore a previously isolated domain",
		Example: `  chorister admin unisolate --domain payments --app myproduct`,
		Long: `Removes the chorister.dev/isolate-<domain> annotation. As soon as the audit log has recorded that,
the controller opens the paths that are declared and carries out promotions again. While the log is down the
network stays closed and promotions wait.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domainName, _ := cmd.Flags().GetString("domain")
			if domainName == "" {
				return fmt.Errorf("--domain is required")
			}
			app, _ := cmd.Flags().GetString("app")
			if app == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			choApp, err := q.GetApplication(cmd.Context(), app)
			if err != nil {
				return err
			}

			annotationKey := choristerv1alpha1.IsolateAnnotationPrefix + domainName
			if choApp.Annotations == nil || choApp.Annotations[annotationKey] == "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Domain %s in application %s is not currently isolated.\n", domainName, app)
				return nil
			}

			patch := client.MergeFrom(choApp.DeepCopy())
			delete(choApp.Annotations, annotationKey)
			if err := c.Patch(cmd.Context(), choApp, patch); err != nil {
				return fmt.Errorf("patch ChoApplication %s: %w", app, err)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), `Domain %s in application %s is no longer isolated.
Promotions are possible again.
Its declared network paths open once the audit log has recorded this. While the log is down they stay closed.
`, domainName, app)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name")
	cmd.Flags().String("domain", "", "Domain name to restore")
	return cmd
}

func newAdminResourceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "resource",
		Short: "Manage resources (e.g. list, delete archived)",
		Long:  `List all resources in a domain or delete resources that have entered the Archived/Deletable lifecycle state after domain deletion.`,
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List all resources in a domain",
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			domainName, _ := cmd.Flags().GetString("domain")
			archived, _ := cmd.Flags().GetBool("archived")

			if appName == "" {
				return fmt.Errorf("--app is required")
			}
			if domainName == "" {
				return fmt.Errorf("--domain is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			// Get domain namespace
			domains, err := q.ListDomainsByApp(cmd.Context(), appName)
			if err != nil {
				return err
			}
			var namespace string
			for _, d := range domains {
				if d.Name == domainName {
					namespace = d.Namespace
					break
				}
			}
			if namespace == "" {
				return fmt.Errorf("domain %q not found or has no namespace", domainName)
			}

			resources, err := q.ListDomainResources(cmd.Context(), namespace)
			if err != nil {
				return err
			}

			td := report.ResourceListReport(resources, archived)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, resources, &td)
		},
	}
	listCmd.Flags().String("app", "", "Application name (required)")
	listCmd.Flags().String("domain", "", "Domain name (required)")
	listCmd.Flags().Bool("archived", false, "Only show resources in Archived/Deletable lifecycle state")
	listCmd.Flags().String("type", "", "Filter by resource type: database, compute, queue, cache, storage")
	addOutputFlag(listCmd)
	cmd.AddCommand(listCmd)

	deleteCmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete an archived resource",
		RunE: func(cmd *cobra.Command, args []string) error {
			archived, _ := cmd.Flags().GetString("archived")
			if archived == "" {
				return fmt.Errorf("--archived <resource> is required. Usage: chorister admin resource delete --archived <resource-name> --type <database|queue|storage> --namespace <ns>")
			}

			resourceType, _ := cmd.Flags().GetString("type")
			if resourceType == "" {
				resourceType = "database" // default
			}

			namespace, _ := cmd.Flags().GetString("namespace")
			if namespace == "" {
				return fmt.Errorf("--namespace is required. Specify the production namespace containing the archived resource")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			obj, err := q.GetResource(cmd.Context(), resourceType, archived, namespace)
			if err != nil {
				return fmt.Errorf("get %s %q in namespace %q: %w", resourceType, archived, namespace, err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Deleting archived %s %q in namespace %q\n", resourceType, archived, namespace)
			if err := c.Delete(cmd.Context(), obj); err != nil {
				return fmt.Errorf("delete %s %q: %w", resourceType, archived, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Archived %s %q deleted successfully.\n", resourceType, archived)
			return nil
		},
	}
	deleteCmd.Flags().String("archived", "", "Name of the archived resource to delete")
	deleteCmd.Flags().String("type", "database", "Resource type: database, queue, or storage")
	deleteCmd.Flags().String("namespace", "", "Namespace containing the resource")
	cmd.AddCommand(deleteCmd)

	return cmd
}

func newAdminUpgradeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Record controller revisions for an upgrade (doesn't deploy one)",
		Long: `Records which controller revision is the canary and which the stable one. It doesn't deploy a
controller yet: start the canary yourself, with its revision, before you use --promote.
From then on only a controller of the stable revision looks after namespaces without a revision label.

--revision sets the chorister.dev/canary-revision annotation on ChoCluster. Nothing acts on it yet.
--promote updates spec.controllerRevision and clears the canary annotation.
--rollback removes the canary annotation without changing the stable revision.`,
		Example: `  chorister admin upgrade --revision v1.3.0
  chorister admin upgrade --promote v1.3.0
  chorister admin upgrade --rollback v1.3.0`,
		RunE: func(cmd *cobra.Command, args []string) error {
			revision, _ := cmd.Flags().GetString("revision")
			promote, _ := cmd.Flags().GetString("promote")
			rollback, _ := cmd.Flags().GetString("rollback")

			if revision == "" && promote == "" && rollback == "" {
				return fmt.Errorf("one of --revision, --promote, or --rollback is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			cluster, err := q.GetCluster(cmd.Context())
			if err != nil {
				return fmt.Errorf("get ChoCluster: %w", err)
			}

			patch := client.MergeFrom(cluster.DeepCopy())
			if cluster.Annotations == nil {
				cluster.Annotations = make(map[string]string)
			}

			switch {
			case revision != "":
				cluster.Annotations["chorister.dev/canary-revision"] = revision
				if err := c.Patch(cmd.Context(), cluster, patch); err != nil {
					return fmt.Errorf("set canary revision on ChoCluster: %w", err)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Recorded canary revision %q next to stable %q. "+
					"chorister doesn't deploy it: start that controller yourself.\n",
					revision, cluster.Spec.ControllerRevision)
				fmt.Fprintf(cmd.OutOrStdout(), "Use --promote %s to make it the stable default when ready.\n", revision)
			case promote != "":
				cluster.Spec.ControllerRevision = promote
				delete(cluster.Annotations, "chorister.dev/canary-revision")
				if err := c.Patch(cmd.Context(), cluster, patch); err != nil {
					return fmt.Errorf("promote revision on ChoCluster: %w", err)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Revision %q is now the stable default (spec.controllerRevision updated).\n", promote)
			case rollback != "":
				canary := cluster.Annotations["chorister.dev/canary-revision"]
				if canary == "" {
					return fmt.Errorf("no canary revision is currently deployed")
				}
				if canary != rollback {
					return fmt.Errorf("canary revision is %q, not %q", canary, rollback)
				}
				delete(cluster.Annotations, "chorister.dev/canary-revision")
				if err := c.Patch(cmd.Context(), cluster, patch); err != nil {
					return fmt.Errorf("remove canary revision from ChoCluster: %w", err)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Canary revision %q is no longer recorded; "+
					"its controller, if you started one, still runs. "+
					"Stable revision remains %q.\n",
					rollback, cluster.Spec.ControllerRevision)
			}
			return nil
		},
	}
	cmd.Flags().String("revision", "", "Record a controller revision as canary")
	cmd.Flags().String("promote", "", "Promote a canary revision to stable")
	cmd.Flags().String("rollback", "", "Forget the canary revision")
	return cmd
}

// --- admin audit (CLI-6.1) ---

func newAdminAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Query the audit log for platform events",
		Long: `Queries the Loki audit log for chorister platform events: promotions, approvals, member changes, isolation events, and resource deletions.

The Loki URL is read from the CHORISTER_LOKI_URL environment variable.
Without it, the Loki that the ChoCluster runs is used, by default
http://loki.cho-monitoring.svc.cluster.local:3100, which only resolves inside the cluster.`,
		Example: `  chorister admin audit --since 24h
  chorister admin audit --domain payments --actor alice@corp.com
  chorister admin audit --action promote --since 7d
  chorister admin audit verify`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			domain, _ := cmd.Flags().GetString("domain")
			action, _ := cmd.Flags().GetString("action")
			actor, _ := cmd.Flags().GetString("actor")
			limit, _ := cmd.Flags().GetInt("limit")
			if limit < 1 {
				return fmt.Errorf("--limit must be at least 1")
			}
			since, err := auditSince(cmd)
			if err != nil {
				return err
			}
			lokiURL, err := auditLokiURL(cmd.Context(), q)
			if err != nil {
				return err
			}

			entries, more, err := q.QueryAuditLog(cmd.Context(), lokiURL, query.AuditFilter{
				Domain: domain,
				Action: action,
				Actor:  actor,
				Since:  since,
				Limit:  limit,
			})
			if err != nil {
				return err
			}
			if more {
				cmd.PrintErrf("Only the newest %d events are shown. Use a higher --limit to see older ones.\n", limit)
			}

			td := report.AuditReport(entries)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, entries, &td)
		},
	}
	cmd.Flags().String("domain", "", "Filter by domain name")
	cmd.Flags().String("action", "", "Filter by action type (e.g. create, delete, promote)")
	cmd.Flags().String("actor", "", "Filter by actor email")
	cmd.Flags().String("since", "24h", "Show events since (e.g. 24h, 7d)")
	cmd.Flags().Int("limit", 100, "Maximum number of audit entries to return, newest first")
	addOutputFlag(cmd)
	cmd.AddCommand(newAdminAuditVerifyCmd())
	return cmd
}

func newAdminAuditVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Check that nobody changed or removed audit events",
		Long: `Checks the audit log in Loki for events that were changed, removed, swapped or added by hand.

Each event has a number, a hash over its content and the hash of the event before it. The cluster keeps the number
and hash of the last event in ConfigMap cho-system/chorister-audit-head, so events cut off at the end show too.
Fails if anything is wrong.

Without --since, the log has to be there from event 1 on. If the oldest events are missing, Loki's retention may have
removed them, or somebody did. The output says how old the oldest event left is: compare that with the retention
period. The command fails, unless --accept-expired says that it was the retention. It accepts nothing else, and not if
the log is younger than a day, which Loki always keeps. With --since, the log may begin in the middle, and the output
says where. Events that were written while the command ran are named, but not checked.

Someone who can change both Loki and that ConfigMap can write a new log that passes. To notice that, keep the last
event's number and hash, which this command prints, in a place they can't reach, and compare.`,
		Example: `  chorister admin audit verify
  chorister admin audit verify --accept-expired
  chorister admin audit verify --since 30d --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			var since time.Duration // the whole log
			if cmd.Flags().Changed("since") {
				if since, err = auditSince(cmd); err != nil {
					return err
				}
			}
			lokiURL, err := auditLokiURL(cmd.Context(), q)
			if err != nil {
				return err
			}
			result, err := q.VerifyAuditLog(cmd.Context(), lokiURL, since)
			if err != nil {
				return err
			}
			if accept, _ := cmd.Flags().GetBool("accept-expired"); accept {
				result.AcceptExpired()
			}

			td := report.AuditChainReport(result)
			if err := renderOutput(cmd.OutOrStdout(), getOutputFormat(cmd), result, &td); err != nil {
				return err
			}
			if len(result.Problems) > 0 {
				hint := ""
				if slices.ContainsFunc(result.Problems, func(p audit.ChainProblem) bool { return p.Kind == audit.KindExpired }) {
					hint = ". If you know that Loki's retention removed the oldest events, --accept-expired accepts that"
				}
				return fmt.Errorf("the audit log did not pass: %d problem(s)%s", len(result.Problems), hint)
			}
			return nil
		},
	}
	cmd.Flags().String("since", "", "Check only events since (e.g. 30d, 1y) instead of the whole log")
	cmd.Flags().Bool("accept-expired", false,
		"Accept that the oldest events are missing, because Loki's retention removed them")
	addOutputFlag(cmd)
	return cmd
}

// auditSince reads --since as a period into the past.
func auditSince(cmd *cobra.Command) (time.Duration, error) {
	s, _ := cmd.Flags().GetString("since")
	since, err := validation.ParseRetentionDuration(s)
	if err != nil {
		return 0, fmt.Errorf("--since: invalid duration %q (use e.g. 24h, 7d): %w", s, err)
	}
	if since <= 0 {
		return 0, fmt.Errorf("--since: invalid duration %q (use e.g. 24h, 7d)", s)
	}
	return since, nil
}

// auditLokiURL returns the Loki that holds the audit log.
func auditLokiURL(ctx context.Context, q *query.Querier) (string, error) {
	if lokiURL := os.Getenv("CHORISTER_LOKI_URL"); lokiURL != "" {
		return lokiURL, nil
	}
	cluster, err := q.GetCluster(ctx)
	if err != nil {
		return "", fmt.Errorf("can't tell where Loki runs, set CHORISTER_LOKI_URL: %w", err)
	}
	lokiURL := audit.ClusterLokiURL(cluster)
	if lokiURL == "" {
		return "", fmt.Errorf("observability is switched off in ChoCluster %s, so it runs no Loki: "+
			"set CHORISTER_LOKI_URL if the audit log is kept elsewhere", cluster.Name)
	}
	return lokiURL, nil
}

// --- admin finops (CLI-7.1, CLI-7.2) ---

func newAdminFinOpsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "finops",
		Short: "FinOps cost reporting and budget tracking",
		Long:  `Cost reporting and budget tracking across domains and sandboxes. Rates are sourced from ChoCluster.spec.rates. Sandbox costs include idle-warning detection.`,
	}
	cmd.AddCommand(
		newAdminFinOpsReportCmd(),
		newAdminFinOpsBudgetCmd(),
	)
	return cmd
}

func newAdminFinOpsReportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Cost breakdown by domain and sandbox",
		Example: `  chorister admin finops report --app myproduct
  chorister admin finops report --app myproduct --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			result, err := report.FinOpsReport(cmd.Context(), q, appName)
			if err != nil {
				return err
			}

			td := report.FinOpsTableReport(result)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, result, &td)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

func newAdminFinOpsBudgetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "budget",
		Short: "Budget utilization per domain",
		Example: `  chorister admin finops budget --app myproduct
  chorister admin finops budget --app myproduct --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			result, err := report.BudgetReport(cmd.Context(), q, appName)
			if err != nil {
				return err
			}

			td := report.BudgetTableReport(result)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, result, &td)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

// --- admin quotas (CLI-7.3) ---

func newAdminQuotasCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "quotas",
		Short: "Resource quota utilization per domain",
		Long:  `Shows CPU, memory, storage, and pod count utilization versus ResourceQuota limits for each domain namespace.`,
		Example: `  chorister admin quotas --app myproduct
  chorister admin quotas --app myproduct --domain payments`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			domainFilter, _ := cmd.Flags().GetString("domain")

			result, err := report.QuotaReport(cmd.Context(), q, appName, domainFilter)
			if err != nil {
				return err
			}

			td := report.QuotaTableReport(result)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, result, &td)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("domain", "", "Filter to a specific domain")
	addOutputFlag(cmd)
	return cmd
}

// --- admin domain set-sensitivity (CLI-8.3) ---

func newAdminDomainSetSensitivityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set-sensitivity <domain-name>",
		Short: "Set the sensitivity level for a domain",
		Long: `Updates a domain's sensitivity level. Sensitivity can be escalated but never reduced below the application's compliance baseline.

Sensitivity levels (ascending): public < internal < confidential < restricted
Compliance minimums: essential=public, standard=internal, regulated=confidential`,
		Example: `  chorister admin domain set-sensitivity payments --app myproduct --level confidential
  chorister admin domain set-sensitivity hr --app myproduct --level restricted`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domainName := args[0]
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}
			level, _ := cmd.Flags().GetString("level")
			if level == "" {
				return fmt.Errorf("--level is required (public|internal|confidential|restricted)")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
			}

			// Validate sensitivity escalation rules
			sensitivityRank := map[string]int{
				"public": 0, "internal": 1, "confidential": 2, "restricted": 3,
			}
			complianceMinSensitivity := map[string]string{
				"essential": "public", "standard": "internal", "regulated": "confidential",
			}
			minLevel := complianceMinSensitivity[app.Spec.Policy.Compliance]
			if sensitivityRank[level] < sensitivityRank[minLevel] {
				return fmt.Errorf("sensitivity level %q is below minimum %q for compliance profile %q", level, minLevel, app.Spec.Policy.Compliance)
			}

			// Find and update the domain sensitivity
			found := false
			for i := range app.Spec.Domains {
				if app.Spec.Domains[i].Name == domainName {
					app.Spec.Domains[i].Sensitivity = level
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("domain %q not found in application %q", domainName, appName)
			}

			if err := c.Update(cmd.Context(), app); err != nil {
				return fmt.Errorf("update application: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Domain %q sensitivity set to %q in application %q\n", domainName, level, appName)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("level", "", "Sensitivity level: public, internal, confidential, restricted (required)")
	return cmd
}

// --- admin export-config (CLI-10.2) ---

func newAdminExportConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export-config",
		Short: "Export application configuration as CRD YAML for backup or migration",
		Long:  `Exports ChoApplication and ChoDomainMembership CRDs as YAML files to a local directory. Use for disaster recovery, cluster migration, or configuration audits.`,
		Example: `  chorister admin export-config --app myproduct
  chorister admin export-config --app myproduct --output-dir ./backup/2026-04-15`,
		RunE: func(cmd *cobra.Command, args []string) error {
			appName, _ := cmd.Flags().GetString("app")
			if appName == "" {
				return fmt.Errorf("--app is required")
			}
			outputDir, _ := cmd.Flags().GetString("output-dir")
			if outputDir == "" {
				outputDir = filepath.Join(".", "backup")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
			}

			// Create output directory
			if err := os.MkdirAll(outputDir, 0750); err != nil {
				return fmt.Errorf("create output directory: %w", err)
			}

			// Export ChoApplication
			appFile := filepath.Join(outputDir, appName+"-application.yaml")
			app.TypeMeta = metav1.TypeMeta{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoApplication"}
			cleanExportMeta(&app.ObjectMeta)
			appBytes, err := yaml.Marshal(app)
			if err != nil {
				return fmt.Errorf("marshal application: %w", err)
			}
			if err := os.WriteFile(appFile, appBytes, 0600); err != nil {
				return fmt.Errorf("write application YAML: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Exported: %s\n", appFile)

			// Export memberships - fetch full CRDs directly.
			var memberList choristerv1alpha1.ChoDomainMembershipList
			if lerr := c.List(cmd.Context(), &memberList); lerr != nil {
				return fmt.Errorf("list memberships: %w", lerr)
			}
			var activeMembers []choristerv1alpha1.ChoDomainMembership
			for _, m := range memberList.Items {
				if m.Spec.Application == appName {
					activeMembers = append(activeMembers, m)
				}
			}
			if len(activeMembers) > 0 {
				membersFile := filepath.Join(outputDir, appName+"-memberships.yaml")
				var allMemberBytes []byte
				for i, m := range activeMembers {
					m.TypeMeta = metav1.TypeMeta{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoDomainMembership"}
					cleanExportMeta(&m.ObjectMeta)
					data, merr := yaml.Marshal(m)
					if merr != nil {
						return fmt.Errorf("marshal membership %s: %w", m.Name, merr)
					}
					if i > 0 {
						allMemberBytes = append(allMemberBytes, []byte("---\n")...)
					}
					allMemberBytes = append(allMemberBytes, data...)
				}
				if err := os.WriteFile(membersFile, allMemberBytes, 0600); err != nil {
					return fmt.Errorf("write memberships YAML: %w", err)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Exported: %s (%d membership(s))\n", membersFile, len(activeMembers))
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Export complete: %s\n", outputDir)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("output-dir", "./backup", "Directory to write exported YAML files")
	return cmd
}

// --- admin cluster (CLI-2) ---

func newAdminClusterCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Cluster status and operator management",
		Long:  `Inspect ChoCluster status, operator health, CIS benchmark results, and observability stack readiness.`,
	}
	cmd.AddCommand(
		newAdminClusterStatusCmd(),
		newAdminClusterRequirementsCmd(),
	)
	return cmd
}

func newAdminClusterStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show cluster status and operator health",
		Example: `  chorister admin cluster status
  chorister admin cluster status --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			cluster, err := q.GetCluster(cmd.Context())
			if err != nil {
				return err
			}

			ss := report.ClusterStatusReport(cluster)
			format := getOutputFormat(cmd)
			if format == "table" {
				renderStatusSummary(cmd.OutOrStdout(), &ss)
				return nil
			}
			return renderOutput(cmd.OutOrStdout(), format, ss, nil)
		},
	}
	addOutputFlag(cmd)
	return cmd
}

func newAdminClusterRequirementsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "requirements",
		Short: "Show what chorister uses and doesn't install itself, such as Cilium",
		Long: `Shows what the controller saw the last time it looked, a few minutes ago at most. With
--output yaml also the commands that install or repair what is missing.`,
		Example: `  chorister admin cluster requirements
  chorister admin cluster requirements --output yaml`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			cluster, err := q.GetCluster(cmd.Context())
			if err != nil {
				return err
			}

			td := report.RequirementsReport(cluster.Status.Requirements)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, cluster.Status.Requirements, &td)
		},
	}
	addOutputFlag(cmd)
	return cmd
}

// --- sandbox status (CLI-3.3) ---

func newSandboxStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show detailed sandbox status",
		Long:  `Shows owner, age, estimated cost, last-apply time, idle warning, resource breakdown, and conditions for a specific sandbox.`,
		Example: `  chorister sandbox status --domain payments --name alice
  chorister sandbox status --domain payments --name alice --app myproduct --output json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			name, _ := cmd.Flags().GetString("name")
			app, _ := cmd.Flags().GetString("app")

			if domain == "" {
				return fmt.Errorf("--domain is required")
			}
			if name == "" {
				return fmt.Errorf("--name is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			// Resolve app
			if app == "" {
				apps, qerr := q.ListApplications(cmd.Context())
				if qerr != nil {
					return qerr
				}
				if len(apps) == 1 {
					app = apps[0].Name
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			detail, err := q.GetSandbox(cmd.Context(), app, domain, name)
			if err != nil {
				return err
			}

			ss := report.SandboxDetailReport(detail)
			format := getOutputFormat(cmd)
			if format == "table" {
				renderStatusSummary(cmd.OutOrStdout(), &ss)
				if detail.Resources != nil && detail.Resources.TotalCount() > 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "")
					fmt.Fprintln(cmd.OutOrStdout(), "Resources:")
					td := report.DomainResourcesTable(detail.Resources)
					renderTable(cmd.OutOrStdout(), &td)
				}
				return nil
			}
			return renderOutput(cmd.OutOrStdout(), format, ss, nil)
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("name", "n", "", "Sandbox name")
	cmd.Flags().String("app", "", "Application name")
	addOutputFlag(cmd)
	return cmd
}

// --- logs (CLI-3.2) ---

func newLogsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "logs [component]",
		Short: "Stream logs from a sandbox component",
		Long: `Resolves the sandbox namespace from --domain and --sandbox, then streams logs from the matching pod.
Components are matched by the chorister.dev/component label.

Omit the component argument to list available components in the sandbox.
Always targets a sandbox — use kubectl for production log access.`,
		Example: `  # List available components in a sandbox
  chorister logs --domain payments --sandbox alice

  # Stream logs from the api component
  chorister logs api --domain payments --sandbox alice --follow

  # Show last 50 lines
  chorister logs api --domain payments --sandbox alice --tail 50`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			sandbox, _ := cmd.Flags().GetString("sandbox")
			app, _ := cmd.Flags().GetString("app")

			if sandbox == "" {
				return fmt.Errorf("--sandbox is required: logs always target a sandbox. Use kubectl for production logs")
			}
			if domain == "" {
				return fmt.Errorf("--domain is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			if app == "" {
				apps, qerr := q.ListApplications(cmd.Context())
				if qerr != nil {
					return qerr
				}
				if len(apps) == 1 {
					app = apps[0].Name
				} else {
					return fmt.Errorf("--app is required when multiple applications exist")
				}
			}

			// Get sandbox namespace from ChoSandbox status.
			detail, err := q.GetSandbox(cmd.Context(), app, domain, sandbox)
			if err != nil {
				return fmt.Errorf("get sandbox: %w", err)
			}
			if detail.Namespace == "" {
				return fmt.Errorf("sandbox %q has no namespace yet (controller may still be provisioning)", sandbox)
			}
			ns := detail.Namespace

			cs, err := getKubeClientset(cmd)
			if err != nil {
				return err
			}

			follow, _ := cmd.Flags().GetBool("follow")
			tail, _ := cmd.Flags().GetInt64("tail")
			previous, _ := cmd.Flags().GetBool("previous")
			container, _ := cmd.Flags().GetString("container")

			// Build label selector: narrow to component if arg provided.
			labelSelector := "chorister.dev/component"
			if len(args) > 0 {
				labelSelector = "chorister.dev/component=" + args[0]
			}

			podList, err := cs.CoreV1().Pods(ns).List(cmd.Context(), metav1.ListOptions{
				LabelSelector: labelSelector,
			})
			if err != nil {
				return fmt.Errorf("list pods in %s: %w", ns, err)
			}

			// No component arg: list available components and exit.
			if len(args) == 0 {
				if len(podList.Items) == 0 {
					fmt.Fprintf(cmd.OutOrStdout(), "No components found in sandbox %q (namespace %s)\n", sandbox, ns)
					return nil
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Available components in sandbox %q:\n", sandbox)
				seen := make(map[string]bool)
				for _, pod := range podList.Items {
					comp := pod.Labels["chorister.dev/component"]
					if comp != "" && !seen[comp] {
						fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", comp)
						seen[comp] = true
					}
				}
				return nil
			}

			if len(podList.Items) == 0 {
				return fmt.Errorf("no pods found for component %q in sandbox %q (namespace %s)", args[0], sandbox, ns)
			}

			podName := podList.Items[0].Name
			logOpts := &corev1.PodLogOptions{
				Follow:    follow,
				Previous:  previous,
				Container: container,
				TailLines: &tail,
			}
			stream, err := cs.CoreV1().Pods(ns).GetLogs(podName, logOpts).Stream(cmd.Context())
			if err != nil {
				return fmt.Errorf("stream logs from pod %s: %w", podName, err)
			}
			defer stream.Close()

			_, err = io.Copy(cmd.OutOrStdout(), stream)
			return err
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("sandbox", "s", "", "Target sandbox name")
	cmd.Flags().String("app", "", "Application name")
	cmd.Flags().BoolP("follow", "f", false, "Follow log output")
	cmd.Flags().Int64("tail", 100, "Number of recent log lines to show")
	cmd.Flags().Bool("previous", false, "Show logs from previous container instance")
	cmd.Flags().String("container", "", "Container name")
	return cmd
}

// --- events (CLI-3.5) ---

func newEventsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "events",
		Short: "List chorister-related Kubernetes events",
		Long:  `Lists Kubernetes Events related to chorister resources. Scope to a domain or sandbox to narrow results. Defaults to the last hour with a limit of 100 events.`,
		Example: `  chorister events
  chorister events --domain payments --since 24h
  chorister events --domain payments --sandbox alice`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			sandbox, _ := cmd.Flags().GetString("sandbox")
			app, _ := cmd.Flags().GetString("app")
			sinceStr, _ := cmd.Flags().GetString("since")
			limit, _ := cmd.Flags().GetInt("limit")

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			// Resolve namespace from flags
			namespace := ""
			if domain != "" || sandbox != "" {
				if app == "" {
					apps, qerr := q.ListApplications(cmd.Context())
					if qerr != nil {
						return qerr
					}
					if len(apps) == 1 {
						app = apps[0].Name
					} else {
						return fmt.Errorf("--app is required when multiple applications exist")
					}
				}
				if sandbox != "" && domain != "" {
					namespace = app + "-" + domain + "-sbx-" + sandbox
				} else if domain != "" {
					namespace = app + "-" + domain
				}
			}

			since, err := parseDuration(sinceStr)
			if err != nil {
				return fmt.Errorf("invalid --since value %q: %w", sinceStr, err)
			}

			events, err := q.ListChoristerEvents(cmd.Context(), namespace, since, limit)
			if err != nil {
				return err
			}

			td := report.EventListReport(events)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, events, &td)
		},
	}
	cmd.Flags().String("domain", "", "Filter by domain")
	cmd.Flags().String("sandbox", "", "Filter by sandbox")
	cmd.Flags().String("app", "", "Application name")
	cmd.Flags().String("since", "1h", "Show events since duration (e.g. 1h, 24h)")
	cmd.Flags().Int("limit", 100, "Maximum number of events to show")
	addOutputFlag(cmd)
	return cmd
}

// --- admin vulnerabilities (CLI-5) ---

func newAdminVulnerabilitiesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vulnerabilities",
		Short: "Vulnerability report management",
		Long:  `List and inspect ChoVulnerabilityReport resources. Reports are generated by automated image scans and are used as a promotion gate for regulated applications.`,
	}
	cmd.AddCommand(
		newAdminVulnListCmd(),
		newAdminVulnGetCmd(),
	)
	return cmd
}

func newAdminVulnListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List vulnerability reports across domains",
		Example: `  chorister admin vulnerabilities list --app myproduct
  chorister admin vulnerabilities list --app myproduct --severity critical`,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			app, _ := cmd.Flags().GetString("app")
			domain, _ := cmd.Flags().GetString("domain")
			severity, _ := cmd.Flags().GetString("severity")

			filters := query.VulnFilter{
				App:         app,
				Domain:      domain,
				MinSeverity: severity,
			}

			reports, err := q.ListVulnerabilityReports(cmd.Context(), filters)
			if err != nil {
				return err
			}

			td := report.VulnSummaryReport(reports)
			format := getOutputFormat(cmd)
			return renderOutput(cmd.OutOrStdout(), format, reports, &td)
		},
	}
	cmd.Flags().String("app", "", "Filter by application name")
	cmd.Flags().String("domain", "", "Filter by domain name")
	cmd.Flags().String("severity", "", "Minimum severity: critical, high, all")
	addOutputFlag(cmd)
	return cmd
}

func newAdminVulnGetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <domain>",
		Short: "Show vulnerability report details for a domain",
		Example: `  chorister admin vulnerabilities get payments --app myproduct
  chorister admin vulnerabilities get payments --app myproduct --output json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			app, _ := cmd.Flags().GetString("app")
			if app == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			detail, err := q.GetVulnerabilityReport(cmd.Context(), app, args[0])
			if err != nil {
				return err
			}

			format := getOutputFormat(cmd)
			if format == "table" {
				// Print summary header
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Domain:   %s\n", safeText(detail.Domain))
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Scanner:  %s\n", safeText(detail.Scanner))
				fmt.Fprintf(cmd.OutOrStdout(), "Critical: %d\n", detail.CriticalCount)
				fmt.Fprintf(cmd.OutOrStdout(), "High:     %d\n", detail.HighCount)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Status:   %s\n", safeText(detail.Phase))
				if len(detail.Findings) > 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "")
					fmt.Fprintln(cmd.OutOrStdout(), "Findings:")
					td := report.VulnDetailReport(detail)
					renderTable(cmd.OutOrStdout(), &td)
				}
				return nil
			}
			return renderOutput(cmd.OutOrStdout(), format, detail, nil)
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	addOutputFlag(cmd)
	return cmd
}

// --- admin scan (CLI-5.3) ---

func newAdminScanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Ask for a vulnerability scan now",
		Long: `Asks the controller to scan the images that run in production, without waiting for the daily scan,
by an annotation on the application. The scan starts within a minute, or after the one that is running.
See the result with chorister admin vulnerabilities list.`,
		Example: `  chorister admin scan --app myproduct
  chorister admin scan --app myproduct --domain payments`,
		RunE: func(cmd *cobra.Command, args []string) error {
			app, _ := cmd.Flags().GetString("app")
			domainFilter, _ := cmd.Flags().GetString("domain")

			if app == "" {
				return fmt.Errorf("--app is required")
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			application, err := query.NewQuerier(c).GetApplication(cmd.Context(), app)
			if err != nil {
				return err
			}
			if !approval.StrictCompliance(application) {
				return fmt.Errorf("application %s has compliance %q: only standard and regulated applications are scanned",
					app, application.Spec.Policy.Compliance)
			}

			patch := client.MergeFrom(application.DeepCopy())
			if application.Annotations == nil {
				application.Annotations = map[string]string{}
			}
			now := time.Now().UTC().Format(time.RFC3339Nano)
			var domains []string
			for _, d := range application.Spec.Domains {
				if domainFilter == "" || d.Name == domainFilter {
					application.Annotations[scanning.RequestAnnotation+d.Name] = now
					domains = append(domains, d.Name)
				}
			}
			if len(domains) == 0 {
				return fmt.Errorf("application %s has no domain %q", app, domainFilter)
			}
			if err := c.Patch(cmd.Context(), application, patch); err != nil {
				return fmt.Errorf("annotate ChoApplication %s: %w", app, err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Asked for a vulnerability scan of %s. "+
				"See chorister admin vulnerabilities list --app %s\n",
				strings.Join(domains, ", "), app)
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("domain", "", "Scan specific domain only")
	return cmd
}

// parseDuration parses a duration string like "30m", "24h", "7d".
func parseDuration(s string) (time.Duration, error) {
	if s == "" {
		return time.Hour, nil
	}
	return validation.ParseRetentionDuration(s)
}

// --- export ---

func newExportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export domain Cho CRDs as static YAML for GitOps",
		Long:  `Fetches all Cho CRDs from a live domain namespace and writes them as static YAML manifests to a directory. Suitable for backup, cluster migration, or GitOps workflows.`,
		Example: `  chorister export --domain payments
  chorister export --domain payments --app myproduct --output ./gitops/payments`,
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, _ := cmd.Flags().GetString("domain")
			appName, _ := cmd.Flags().GetString("app")
			output, _ := cmd.Flags().GetString("output")

			if domain == "" {
				return fmt.Errorf("--domain is required")
			}
			return runExport(cmd, appName, domain, output)
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().String("app", "", "Application name")
	cmd.Flags().StringP("output", "o", "./export", "Output directory")
	return cmd
}

func runExport(cmd *cobra.Command, appName, domain, outputDir string) error {
	c, err := getClient(cmd)
	if err != nil {
		return err
	}
	q := query.NewQuerier(c)

	// Resolve app.
	if appName == "" {
		apps, qerr := q.ListApplications(cmd.Context())
		if qerr != nil {
			return qerr
		}
		if len(apps) == 1 {
			appName = apps[0].Name
		} else {
			return fmt.Errorf("--app is required when multiple applications exist")
		}
	}

	// Find domain namespace from ChoApplication status.
	choApp, err := q.GetApplication(cmd.Context(), appName)
	if err != nil {
		return err
	}
	ns := ""
	if choApp.Status.DomainNamespaces != nil {
		ns = choApp.Status.DomainNamespaces[domain]
	}
	if ns == "" {
		return fmt.Errorf("domain %q in application %q has no namespace (controller may not have reconciled it yet)", domain, appName)
	}

	// List all Cho CRDs in the domain namespace.
	resources, err := q.ListDomainResources(cmd.Context(), ns)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	outputPath := filepath.Join(outputDir, domain+".yaml")
	var buf []byte
	sep := []byte("---\n")

	const apiVersion = "chorister.dev/v1alpha1"
	appendYAML := func(kind string, obj any) error {
		data, merr := yaml.Marshal(obj)
		if merr != nil {
			return fmt.Errorf("marshal %s: %w", kind, merr)
		}
		if len(buf) > 0 {
			buf = append(buf, sep...)
		}
		buf = append(buf, data...)
		return nil
	}

	for i := range resources.Computes {
		r := resources.Computes[i]
		r.TypeMeta = metav1.TypeMeta{APIVersion: apiVersion, Kind: "ChoCompute"}
		cleanExportMeta(&r.ObjectMeta)
		if err := appendYAML("ChoCompute", r); err != nil {
			return err
		}
	}
	for i := range resources.Databases {
		r := resources.Databases[i]
		r.TypeMeta = metav1.TypeMeta{APIVersion: apiVersion, Kind: "ChoDatabase"}
		cleanExportMeta(&r.ObjectMeta)
		if err := appendYAML("ChoDatabase", r); err != nil {
			return err
		}
	}
	for i := range resources.Queues {
		r := resources.Queues[i]
		r.TypeMeta = metav1.TypeMeta{APIVersion: apiVersion, Kind: "ChoQueue"}
		cleanExportMeta(&r.ObjectMeta)
		if err := appendYAML("ChoQueue", r); err != nil {
			return err
		}
	}
	for i := range resources.Caches {
		r := resources.Caches[i]
		r.TypeMeta = metav1.TypeMeta{APIVersion: apiVersion, Kind: "ChoCache"}
		cleanExportMeta(&r.ObjectMeta)
		if err := appendYAML("ChoCache", r); err != nil {
			return err
		}
	}
	for i := range resources.Storages {
		r := resources.Storages[i]
		r.TypeMeta = metav1.TypeMeta{APIVersion: apiVersion, Kind: "ChoStorage"}
		cleanExportMeta(&r.ObjectMeta)
		if err := appendYAML("ChoStorage", r); err != nil {
			return err
		}
	}
	for i := range resources.Networks {
		r := resources.Networks[i]
		r.TypeMeta = metav1.TypeMeta{APIVersion: apiVersion, Kind: "ChoNetwork"}
		cleanExportMeta(&r.ObjectMeta)
		if err := appendYAML("ChoNetwork", r); err != nil {
			return err
		}
	}

	if len(buf) == 0 {
		buf = fmt.Appendf(nil, "# chorister export: app=%s domain=%s namespace=%s\n# No Cho CRDs found in domain namespace.\n", appName, domain, ns)
	}

	if err := os.WriteFile(outputPath, buf, 0o600); err != nil {
		return fmt.Errorf("write export: %w", err)
	}

	total := resources.TotalCount()
	fmt.Fprintf(cmd.OutOrStdout(), "Exported %d resource(s) from domain %s (namespace %s) to %s\n", total, domain, ns, outputPath)
	return nil
}

// cleanExportMeta strips runtime-assigned fields that should not be re-applied.
func cleanExportMeta(meta *metav1.ObjectMeta) {
	meta.ResourceVersion = ""
	meta.UID = ""
	meta.Generation = 0
	meta.ManagedFields = nil
}

// --- get <type> <name> (CLI-8.2) ---

func newGetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <type> <name>",
		Short: "Inspect a chorister resource (compute, database, queue, cache, storage, network, sandbox, promotion)",
		Long: `Shows the full spec and status of a specific chorister resource.

Resource types: compute, database, queue, cache, storage, network, sandbox, promotion

Use --app and --domain to resolve the namespace automatically, or pass --namespace directly.`,
		Example: `  chorister get database ledger --domain payments --app myproduct
  chorister get compute api --domain payments --app myproduct --output yaml
  chorister get sandbox alice --namespace myproduct-payments-sbx-alice`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			kind := args[0]
			name := args[1]
			namespace, _ := cmd.Flags().GetString("namespace")
			appName, _ := cmd.Flags().GetString("app")
			domainName, _ := cmd.Flags().GetString("domain")

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			// Resolve namespace from domain if not given directly
			if namespace == "" && appName != "" && domainName != "" {
				domains, err := q.ListDomainsByApp(cmd.Context(), appName)
				if err != nil {
					return fmt.Errorf("list domains: %w", err)
				}
				for _, d := range domains {
					if d.Name == domainName {
						namespace = d.Namespace
						break
					}
				}
			}

			obj, err := q.GetResource(cmd.Context(), kind, name, namespace)
			if err != nil {
				return err
			}

			format := getOutputFormat(cmd)
			if format == "" {
				format = "yaml"
			}
			return renderOutput(cmd.OutOrStdout(), format, obj, nil)
		},
	}
	cmd.Flags().String("namespace", "", "Kubernetes namespace (alternative to --app + --domain)")
	cmd.Flags().String("app", "", "Application name (used with --domain to resolve namespace)")
	cmd.Flags().String("domain", "", "Domain name (used with --app to resolve namespace)")
	addOutputFlag(cmd)
	return cmd
}

// --- wait (CLI-10.1) ---

func newWaitCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "wait",
		Short: "Wait for a chorister resource to reach a condition",
		Long: `Blocks until a chorister resource reaches the specified condition, then exits 0.
Exits 1 if the timeout is reached before the condition is met.

Conditions: Ready, Completed, Approved, Failed
Resource types: compute, database, queue, cache, storage, sandbox, promotion`,
		Example: `  chorister wait --for Ready --type sandbox --name alice --namespace myproduct-payments-sbx-alice
  chorister wait --for Approved --type promotion --name myproduct-payments-abc123 --timeout 10m
  chorister wait --for Completed --type promotion --name myproduct-payments-abc123`,
		RunE: func(cmd *cobra.Command, args []string) error {
			condition, _ := cmd.Flags().GetString("for")
			resourceType, _ := cmd.Flags().GetString("type")
			name, _ := cmd.Flags().GetString("name")
			namespace, _ := cmd.Flags().GetString("namespace")
			timeoutStr, _ := cmd.Flags().GetString("timeout")

			if condition == "" {
				return fmt.Errorf("--for is required (e.g. Ready, Completed, Approved)")
			}
			if resourceType == "" {
				return fmt.Errorf("--type is required (e.g. compute, database, sandbox, promotion)")
			}
			if name == "" {
				return fmt.Errorf("--name is required")
			}

			timeout := 5 * time.Minute
			if timeoutStr != "" {
				var err error
				timeout, err = time.ParseDuration(timeoutStr)
				if err != nil {
					return fmt.Errorf("--timeout: invalid duration %q: %w", timeoutStr, err)
				}
			}

			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)

			fmt.Fprintf(cmd.OutOrStdout(), "Waiting for %s/%s condition=%q (timeout=%s)...\n", resourceType, name, condition, timeout)
			if err := q.WaitForCondition(cmd.Context(), resourceType, name, namespace, condition, timeout); err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Condition %q met on %s/%s\n", condition, resourceType, name)
			return nil
		},
	}
	cmd.Flags().String("for", "", "Condition to wait for (e.g. Ready, Completed, Approved, Failed)")
	cmd.Flags().String("type", "", "Resource type (compute, database, queue, cache, storage, sandbox, promotion)")
	cmd.Flags().String("name", "", "Resource name")
	cmd.Flags().String("namespace", "", "Kubernetes namespace")
	cmd.Flags().String("timeout", "5m", "Maximum wait duration")
	return cmd
}

// --- docs ---

// newDocsCmd generates Markdown documentation for all commands.
// It is hidden from the help output but available as `chorister docs`.
func newDocsCmd(root *cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "docs",
		Short:  "Generate Markdown reference documentation",
		Long:   `Writes one Markdown file per command to the specified output directory. Suitable for publishing to a docs site or checking into a repository.`,
		Hidden: true,
		Example: `  chorister docs
  chorister docs --output-dir ./docs/cli`,
		RunE: func(cmd *cobra.Command, args []string) error {
			outputDir, _ := cmd.Flags().GetString("output-dir")
			if outputDir == "" {
				outputDir = "./docs/cli"
			}
			if err := os.MkdirAll(outputDir, 0750); err != nil {
				return fmt.Errorf("create output directory: %w", err)
			}
			if err := doc.GenMarkdownTree(root, outputDir); err != nil {
				return fmt.Errorf("generate docs: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Documentation written to %s\n", outputDir)
			return nil
		},
	}
	cmd.Flags().String("output-dir", "./docs/cli", "Directory to write Markdown files")
	return cmd
}
