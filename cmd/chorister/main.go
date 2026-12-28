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
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/loader"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/redact"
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
		Short: "Run applications on Kubernetes with walls between their parts, and evidence for audits",
		Long: `chorister runs an application on Kubernetes with walls between its parts, the domains. One
reaches another only where that is declared and somebody else approved it. You try changes in a sandbox, a
closed room of your own, and ask for a promotion to bring them into production. What happens is written into an
audit log.

These commands talk to the cluster of your kubeconfig, with your rights there. Where to begin:
  chorister status      how things are in the domains
  chorister requests    what waits for an approval
  chorister apply       puts a file into your sandbox
  chorister setup       installs chorister into a cluster`,
		SilenceUsage: true,
	}

	// Persistent flags available to all subcommands.
	root.PersistentFlags().String("server", "", "Kubernetes API server URL for the home cluster (overrides kubeconfig context)")
	root.PersistentFlags().String("kubeconfig", "", "Path to kubeconfig file (overrides KUBECONFIG env)")

	root.AddCommand(
		newVersionCmd(),
		newSetupCmd(),
		newUninstallCmd(),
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
	)

	return root
}

// --- version ---

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build information",
		Long: `Says which version of this program you have, and from which commit it was built. Name both when
you report a problem.`,
		Example: "  chorister version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("chorister %s (commit: %s, built: %s)\n", version, commit, date)
		},
	}
}

// --- login ---

func newLoginCmd() *cobra.Command {
	var issuerURL string
	var clientID string

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Log in with the identity provider of your company",
		Long: `Logs you in with the identity provider of your company (OIDC), if your cluster trusts it. It
shows an address and a code: open the address in a browser and type the code there. Then it writes the login
into your kubeconfig, so that kubectl and chorister use it. You don't need this if kubectl works for you
already. Whoever runs the cluster knows the address of the provider and the client ID. They can also be in the
environment variables CHORISTER_OIDC_ISSUER and CHORISTER_OIDC_CLIENT_ID.`,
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
		Short: "Put a file into your sandbox (never into production)",
		Long: `Reads a file with programs, databases and so on, and puts them into your sandbox. The file
doesn't have to say to which application and domain they belong. For production, ask with chorister promote.

If one part of the file is refused, nothing of it is applied. That includes a field that doesn't exist, such as
a misspelt one. What the sandbox has and the file doesn't stays there.`,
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
				if apierrors.IsForbidden(listErr) {
					return fmt.Errorf("--app is required, because you may not list the applications: %w", listErr)
				} else if listErr != nil {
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
			objects := res.Objects(ns, appName, domain)

			// First without writing, so that a refusal doesn't leave half of the file behind. A chorister in the cluster
			// that is older than this program names the fields that it doesn't know, and doesn't drop them.
			trials := client.WithFieldValidation(client.NewDryRunClient(c), metav1.FieldValidationStrict)
			for _, obj := range objects {
				trial := obj.DeepCopyObject().(client.Object)
				if _, _, err := applyResource(cmd, trials, trial, obj.GetName(), ns); err != nil {
					return fmt.Errorf("nothing was applied: %w", err)
				}
			}
			var created, updated int
			for _, obj := range objects {
				c2, u2, err := applyResource(cmd, c, obj, obj.GetName(), ns)
				if err != nil {
					return fmt.Errorf("%d of %d resources were applied before this failed: %w", created+updated, len(objects), err)
				}
				created += c2
				updated += u2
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
			return 0, 0, fmt.Errorf("creating %s %s/%s: %w", obj.GetObjectKind().GroupVersionKind().Kind, ns, name, createErr)
		}
		return 1, 0, nil
	}
	// Resource exists — update it. What isn't in the file stays, above all the finalizers: the webhook
	// refuses to remove those of chorister.
	// The UID and the version say which object, and which state of it, this is about: if somebody else changed it
	// since, the API server refuses the update, and theirs isn't lost unseen.
	obj.SetUID(existing.GetUID())
	obj.SetResourceVersion(existing.GetResourceVersion())
	obj.SetFinalizers(existing.GetFinalizers())
	obj.SetOwnerReferences(existing.GetOwnerReferences())
	obj.SetLabels(merged(existing.GetLabels(), obj.GetLabels()))
	obj.SetAnnotations(merged(existing.GetAnnotations(), obj.GetAnnotations()))
	if updateErr := c.Update(cmd.Context(), obj); updateErr != nil {
		return 0, 0, fmt.Errorf("updating %s %s/%s: %w", obj.GetObjectKind().GroupVersionKind().Kind, ns, name, updateErr)
	}
	return 0, 1, nil
}

// merged returns what is in base or in over, which wins.
func merged(base, over map[string]string) map[string]string {
	all := map[string]string{}
	maps.Copy(all, base)
	maps.Copy(all, over)
	return all
}

// --- sandbox ---

func newSandboxCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sandbox",
		Short: "Make, list and remove sandboxes",
		Long: `A sandbox is a closed namespace that belongs to one person, for trying things. It begins empty,
reaches no other domain, and never touches production. An administrator makes it, and its owner works in it.`,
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
		Short: "Make a sandbox for somebody",
		Long: `Makes an empty sandbox in a domain for one person. This takes an administrator. Name the person
with --owner: only the owner, with a membership in the domain, can work in it.`,
		Example: `  chorister sandbox create --domain payments --name alice --owner alice@corp.com
  chorister sandbox create --domain payments --name feature-x --owner alice@corp.com --app myproduct`,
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
			if owner == "" {
				return fmt.Errorf("--owner is required: only the owner can work in a sandbox. " +
					"Give the name that Kubernetes knows the person by, such as alice@corp.com")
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

			home, err := q.Home(cmd.Context(), app, domain)
			if err != nil {
				return err
			}
			sb := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{
					GenerateName: app + "-" + domain + "-",
					Namespace:    home,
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
	cmd.Flags().String("owner", "",
		"Who works in it, by the name that Kubernetes knows them by (required)")
	return cmd
}

func newSandboxDestroyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "destroy",
		Short: "Delete a sandbox with everything in it",
		Long: `Deletes a sandbox with everything in it, also its databases, at once and for good. Nothing is
archived and there is no backup. This takes an administrator. Production isn't touched.`,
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

			target, err := q.FindSandbox(cmd.Context(), app, domain, name)
			problem := fmt.Sprintf("find it in domain %s of application %s", domain, app)
			if err == nil {
				err, problem = c.Delete(cmd.Context(), target), "delete ChoSandbox"
			}
			if apierrors.IsForbidden(err) {
				return fmt.Errorf("a platform admin destroys sandboxes. "+
					"A role in a domain doesn't allow that, even to the owner: %w", err)
			}
			if err != nil {
				return fmt.Errorf("%s: %w", problem, err)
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
		Long: `Lists all sandboxes with owner, domain, age, when somebody last changed something in them,
estimated cost, and whether they are removed soon because nobody uses them.
Filter by domain or application. Members see their own.`,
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

			if len(sandboxes) == 0 {
				sayOverlooked(cmd, q, app, domain, "")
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
		Short: "Compare your sandbox with production",
		Long:  `Shows what a promotion of this sandbox would add to production, change and remove. It changes nothing.`,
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
		Short: "Show how the domains are",
		Long: `Without a domain, lists the domains of an application: how each is, how much runs in it, and
whether it is isolated. With one, shows whether each part of it in production is ready, and its sandboxes.`,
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
			if err := renderOutput(cmd.OutOrStdout(), format, domains, &td); err != nil || format != "table" {
				return err
			}
			app, err := q.GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
			}
			waits := meta.FindStatusCondition(app.Status.Conditions, opening.Condition)
			if waits != nil && waits.Status == metav1.ConditionFalse {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n%s\n", safeText(waits.Message))
			}
			return nil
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
		Short: "Ask to bring your sandbox into production",
		Long: `Asks to make production what the sandbox is. What production has and the sandbox
doesn't is removed or archived. promote shows that first, and nothing happens before somebody approves.
Somebody else has to approve: not you, and nobody who changed the sandbox. chorister requests shows for whom it waits.
If the application asks for it, the images are scanned first.`,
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
			// webhook tells them, which refuses the request.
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

			home, err := q.Home(cmd.Context(), app, domain)
			if err != nil {
				return err
			}
			pr := &choristerv1alpha1.ChoPromotionRequest{
				ObjectMeta: metav1.ObjectMeta{
					GenerateName: fmt.Sprintf("%s-%s-", app, domain),
					Namespace:    home,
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

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ChoPromotionRequest created: domain=%s sandbox=%s\n", domain, sandbox)
			return showRequested(cmd, c, pr)
		},
	}
	cmd.Flags().StringP("domain", "d", "", "Target domain")
	cmd.Flags().StringP("sandbox", "s", "", "Source sandbox name")
	cmd.Flags().String("app", "", "Application name")
	return cmd
}

// contentWait is how long promote waits to show what the promotion changes. The controller has
// to look into the sandbox first.
var contentWait = 15 * time.Second

// showRequested shows requesters what the approvers will see. The request is made whether that
// works or not.
func showRequested(cmd *cobra.Command, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest) error {
	seen := func(ctx context.Context) (bool, error) {
		err := c.Get(ctx, client.ObjectKeyFromObject(pr), pr)
		// The phase comes last: some reasons to refuse it are looked at after the content.
		return pr.Status.Content != nil && pr.Status.Phase != "" || pr.Status.Phase == choristerv1alpha1.PromotionFailed, err
	}
	err := wait.PollUntilContextTimeout(cmd.Context(), time.Second/2, contentWait, true, seen)
	if pr.Status.Content != nil {
		if err := printPromotionContent(cmd.OutOrStdout(), pr); err != nil {
			return err
		}
	}
	if pr.Status.Phase == choristerv1alpha1.PromotionFailed {
		return fmt.Errorf("nothing changes in production. Promotion %s: %s", pr.Name, query.PromotionState(pr))
	}
	if query.PromotionWaitsFor(pr) != "" {
		return fmt.Errorf("the request is made, and chorister tries again by itself, but %s. "+
			"See how it is with: chorister get promotion %s", query.PromotionState(pr), pr.Name)
	}
	if pr.Status.Content != nil {
		return nil
	}
	why := "chorister hasn't looked into the sandbox yet"
	if err != nil && !wait.Interrupted(err) {
		why = err.Error()
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(),
		"What it changes, and what production loses, can't be shown now: %s. "+
			"See it later with: chorister get promotion %s\n", why, pr.Name)
	return err
}

// --- approve ---

func newApproveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approve [request]",
		Short: "Approve a promotion, or what an application wants to open",
		Long: `Records your approval on a pending request, see chorister requests. When the required number of
approvals is reached, the controller begins executing the promotion, or opens what the request says.

Whoever changed an application since the last approval can't approve what it opens.

Without --confirm it only shows what you would approve: the resources and images that the sandbox held when the
promotion was requested. If the sandbox changes after that, the promotion fails and has to be requested again.

You need an active membership in the domain with one of the roles that the application's promotion policy counts.`,
		Example: `  chorister approve myproduct-payments-abc123
  chorister approve myproduct-payments-abc123 --confirm
  chorister approve myproduct-opens-68c6550855 --confirm`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			namespace, _ := cmd.Flags().GetString("namespace")
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			if namespace == "" {
				if namespace, err = query.NewQuerier(c).HomeOfRequest(cmd.Context(), name); err != nil {
					return err
				}
			}

			approver, err := currentUsername(cmd)
			if err != nil {
				return fmt.Errorf("resolving caller identity: %w", err)
			}

			pr := &choristerv1alpha1.ChoPromotionRequest{}
			err = c.Get(cmd.Context(), types.NamespacedName{Name: name, Namespace: namespace}, pr)
			if apierrors.IsNotFound(err) {
				return decideOpening(cmd, c, namespace, name, approver, true)
			} else if apierrors.IsForbidden(err) {
				return noRightToRequest(name, namespace, approver)
			} else if err != nil {
				return fmt.Errorf("get ChoPromotionRequest %q: %w", name, err)
			}

			var role string
			approve := func() (err error) {
				role, err = approval.Approve(cmd.Context(), c, pr, approver, time.Now())
				return err
			}
			if err := approve(); err != nil {
				return err
			}
			if err := printPromotionContent(cmd.OutOrStdout(), pr); err != nil {
				return err
			}
			if confirm, _ := cmd.Flags().GetBool("confirm"); !confirm {
				return fmt.Errorf("nothing is approved yet. If this is what should go into production, run it again with --confirm")
			}
			if err := approval.Save(cmd.Context(), c, pr, approve); err != nil {
				return fmt.Errorf("update ChoPromotionRequest status: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Approval recorded on %q by %s (role: %s)\n", name, approver, role)
			return nil
		},
	}
	cmd.Flags().String("namespace", "", "Namespace of the request (found by itself if not given)")
	cmd.Flags().Bool("confirm", false, "Confirm the approval")
	return cmd
}

// sayOverlooked warns beside an empty list if there can be something that it doesn't show.
func sayOverlooked(cmd *cobra.Command, q *query.Querier, app, domain, or string) {
	if where := q.Overlooked(cmd.Context(), app, domain); where != "" {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), where+or)
	}
}

// noRightToRequest is what somebody hears who may not read a request.
func noRightToRequest(name, namespace, user string) error {
	return fmt.Errorf("%w. If the application is in another namespace, name that with --namespace",
		approval.NoRight(name, namespace, user))
}

// decideOpening approves or rejects what an application wants to open.
func decideOpening(cmd *cobra.Command, c client.Client, namespace, name, user string, approve bool) error {
	req := &choristerv1alpha1.ChoOpeningRequest{}
	err := c.Get(cmd.Context(), types.NamespacedName{Name: name, Namespace: namespace}, req)
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("there is no request %q in namespace %s: chorister requests lists them. "+
			"If the application is in another namespace, name that with --namespace", name, namespace)
	} else if err != nil {
		return fmt.Errorf("get ChoOpeningRequest %q: %w", name, err)
	}
	var role string
	decide := func() (err error) {
		if approve {
			role, err = approval.ApproveOpening(cmd.Context(), c, req, user, time.Now())
			return err
		}
		return approval.RejectOpening(cmd.Context(), c, req, user, time.Now())
	}
	if err := decide(); err != nil {
		return err
	}
	var b strings.Builder
	safeLine(&b, "Application %q wants to open in production:", req.Spec.Application)
	for _, o := range req.Spec.Opens {
		safeLine(&b, "  %s", o.Text)
	}
	if len(req.Status.WrittenBy) > 0 {
		safeLine(&b, "Changed since the last approval by: %s", strings.Join(req.Status.WrittenBy, ", "))
	}
	if req.Status.Remarks != "" {
		safeLine(&b, "Note: %s", req.Status.Remarks)
	}
	if _, err := io.WriteString(cmd.OutOrStdout(), b.String()); err != nil {
		return err
	}
	if approve {
		if confirm, _ := cmd.Flags().GetBool("confirm"); !confirm {
			// The webhook knows more than this program. Whoever can't approve hears it now, and not after --confirm.
			if err := c.Status().Update(cmd.Context(), req.DeepCopy(), client.DryRunAll); apierrors.IsForbidden(err) {
				return fmt.Errorf("nothing is approved, and you can't approve it: %w", err)
			}
			return fmt.Errorf("nothing is approved yet. If this is what should open, run it again with --confirm")
		}
	}
	if err := approval.SaveOpening(cmd.Context(), c, req, decide); err != nil {
		return fmt.Errorf("update ChoOpeningRequest status: %w", err)
	}
	done := fmt.Sprintf("Rejected by %s: it stays closed", user)
	if approve {
		done = fmt.Sprintf("Approval recorded by %s (role: %s). It opens as soon as nothing more is missing: "+
			"chorister requests --app %s", user, role, req.Spec.Application)
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), safeText(done))
	return err
}

// printPromotionContent shows what a promotion request covers.
func printPromotionContent(w io.Writer, pr *choristerv1alpha1.ChoPromotionRequest) error {
	var b strings.Builder
	safeLine(&b, "Promotion of sandbox %q to production, application %q domain %q, requested by %s:",
		pr.Spec.Sandbox, pr.Spec.Application, pr.Spec.Domain, pr.Spec.RequestedBy)
	for _, restore := range pr.Status.Content.Restores() {
		safeLine(&b, "  %s", restore)
	}
	// Then what production loses, because that follows from what is missing, which nobody sees in the sandbox.
	for _, r := range pr.Status.Content.Removes {
		safeLine(&b, "  removes from production: %s, which the sandbox doesn't have", r)
	}
	for _, r := range pr.Status.Content.Archives {
		safeLine(&b, "  archives in production: %s. The sandbox doesn't have it", r)
	}
	if waits := query.PromotionInClear(pr); waits != "" {
		safeLine(&b, "  note: %s", waits)
	}
	for _, warning := range pr.Status.Content.Warnings {
		safeLine(&b, "  note: %s", warning)
	}
	for _, r := range pr.Status.Content.StartsWith {
		safeLine(&b, "  old data: %s", r)
	}
	for _, r := range pr.Status.Content.Leaves {
		safeLine(&b, "  doesn't use any more in production: %s", r)
	}
	if editors := pr.Status.Content.EditorsText(); editors != "" {
		safeLine(&b, "  changed in the sandbox since the last promotion by: %s", editors)
	}
	for _, way := range pr.Status.Content.Ways {
		safeLine(&b, "  %s", way)
	}
	for i := range pr.Status.Content.Changes {
		change := &pr.Status.Content.Changes[i]
		safeLine(&b, "  %s", change.What())
		for _, line := range change.Lines() {
			safeLine(&b, "    %s", line)
		}
		if change.NotShown > 0 {
			safeLine(&b, "    and %d more fields, for which the request has no room: compare the sandbox with production",
				change.NotShown)
		}
	}
	if len(pr.Status.Content.Resources) == 0 {
		b.WriteString("  nothing: the sandbox is empty\n")
	} else if same := pr.Status.Content.Unchanged(); same > 0 {
		safeLine(&b, "  components that stay as they are in production: %d", same)
	}
	for _, r := range pr.Status.Content.Archived {
		safeLine(&b, "  archived in production before: %s", r)
	}
	safeLine(&b, "Content hash: %s", pr.Status.Content.Hash)
	_, err := io.WriteString(w, b.String())
	return err
}

// --- reject ---

func newRejectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reject [request]",
		Short: "Reject a promotion, or what an application wants to open",
		Long: `Permanently rejects a pending request and records who did it.
You need an active membership in a role that counts, as for an approval, or be the
requester withdrawing your own request. The sandbox remains intact; a new
promotion request must be created to try again. What an application wants to open stays closed
until it wants something else, or somebody deletes the request.`,
		Example: "  chorister reject myproduct-payments-abc123",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			namespace, _ := cmd.Flags().GetString("namespace")
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			if namespace == "" {
				if namespace, err = query.NewQuerier(c).HomeOfRequest(cmd.Context(), name); err != nil {
					return err
				}
			}

			user, err := currentUsername(cmd)
			if err != nil {
				return fmt.Errorf("resolving caller identity: %w", err)
			}

			pr := &choristerv1alpha1.ChoPromotionRequest{}
			err = c.Get(cmd.Context(), types.NamespacedName{Name: name, Namespace: namespace}, pr)
			if apierrors.IsNotFound(err) {
				return decideOpening(cmd, c, namespace, name, user, false)
			} else if apierrors.IsForbidden(err) {
				return noRightToRequest(name, namespace, user)
			} else if err != nil {
				return fmt.Errorf("get ChoPromotionRequest %q: %w", name, err)
			}
			reject := func() error { return approval.Reject(cmd.Context(), c, pr, user, "CLI", time.Now()) }
			if err := reject(); err != nil {
				return err
			}

			if err := approval.Save(cmd.Context(), c, pr, reject); err != nil {
				return fmt.Errorf("update ChoPromotionRequest status: %w", err)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Promotion request %q rejected by %s\n", name, user)
			return nil
		},
	}
	cmd.Flags().String("namespace", "", "Namespace of the request (found by itself if not given)")
	return cmd
}

// --- requests ---

func newRequestsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "requests",
		Short: "List promotion requests, and what applications want to open",
		Long: `Lists ChoPromotionRequests with their current phase, approval count, and age, and then what applications want
to open in production, with who has to approve it. Supports filtering by application, domain, and status.

InForce means that all of what the request opened is approved and still declared, PartlyInForce that somebody took a
part of it back since, and Closed that nothing of it holds any more. A link to another application is open only while
that one declares it too: chorister admin access shows what is open.

A change that isn't in the audit log yet has no request. It stands below the tables, with the reason.`,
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
			namespace, _ := cmd.Flags().GetString("namespace")

			filters := query.PromotionFilter{
				App:       app,
				Domain:    domain,
				Status:    status,
				Namespace: namespace,
			}

			promotions, err := q.ListPromotionRequests(cmd.Context(), filters)
			if err != nil {
				return err
			}

			openings, err := q.ListOpeningRequests(cmd.Context(), filters)
			if err != nil {
				return err
			}

			waiting, err := q.ListWaiting(cmd.Context(), filters)
			if apierrors.IsForbidden(err) {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "You may not list applications, so this doesn't say whether a change of "+
					"one waits for the audit log. Until the log has it, there is no request for it")
			} else if err != nil {
				return err
			}

			if len(promotions)+len(openings)+len(waiting) == 0 && namespace == "" {
				sayOverlooked(cmd, q, app, domain, ", or --namespace")
			}
			td := report.PromotionListReport(promotions)
			format := getOutputFormat(cmd)
			if err := renderOutput(cmd.OutOrStdout(), format, struct {
				Promotions []query.PromotionInfo
				Openings   []query.OpeningInfo
				Waiting    []query.WaitingInfo `json:",omitempty" yaml:",omitempty"`
			}{promotions, openings, waiting}, &td); err != nil || format != "table" {
				return err
			}
			defer sayWaiting(cmd.OutOrStdout(), waiting)
			if len(openings) == 0 {
				return nil
			}
			td = report.OpeningListReport(openings)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nWhat applications want to open in production:")
			renderTable(cmd.OutOrStdout(), &td)
			for _, o := range openings {
				if len(o.Cant) > 0 {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nThese can't approve %s:\n", safeText(o.Name))
				}
				for _, why := range o.Cant {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", safeText(why))
				}
				if o.Closed != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nTaken back since %s was approved: %s\n",
						safeText(o.Name), safeText(o.Closed))
				}
			}
			return nil
		},
	}
	cmd.Flags().String("app", "", "Filter by application name")
	cmd.Flags().String("domain", "", "Filter by domain name")
	cmd.Flags().String("status", "",
		"Filter by status: pending, approved, executing, completed, rejected, failed, replaced, inforce, partlyinforce, "+
			"closed, all")
	cmd.Flags().String("namespace", "", "Look only in this namespace (if not given, in all that you may read)")
	addOutputFlag(cmd)
	return cmd
}

// sayWaiting says which changes nobody can approve yet, because the audit log doesn't have them.
func sayWaiting(out io.Writer, waiting []query.WaitingInfo) {
	for _, w := range waiting {
		if !w.Changed {
			_, _ = fmt.Fprintf(out, "\nThe audit log takes no events, so approvals for application %s don't count yet, "+
				"and a new change waits: %s\n",
				safeText(w.Application), safeText(w.Why))
			continue
		}
		_, _ = fmt.Fprintf(out, "\nThe latest change of application %s waits until the audit log has it. "+
			"Before that, nothing new opens and nobody can approve it.\n",
			safeText(w.Application))
		if w.Why == "" {
			w.Why = "chorister hasn't said. It takes a few seconds. If it stays, see whether the controller runs"
		}
		_, _ = fmt.Fprintf(out, "  Why: %s\n", safeText(w.Why))
		if len(w.ChangedBy) > 0 {
			_, _ = fmt.Fprintf(out, "  Changed by: %s\n", safeText(strings.Join(w.ChangedBy, ", ")))
		}
		for _, o := range w.Opens {
			_, _ = fmt.Fprintf(out, "  To be approved: %s\n", safeText(o))
		}
	}
}

// --- admin ---

func newAdminCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Commands for whoever runs the platform",
		Long: `Commands for whoever runs the platform: applications, domains, people, checks, evidence, costs.
They take the rights of an administrator of the cluster. A role in an application, org-admin included, doesn't
give those.`,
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
		Long: `List, look at, make and delete applications. An application has domains, people and rules, such
as who may approve.`,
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
		Short: "Make an application",
		Long: `Makes an application with its first domains. chorister then makes a namespace for each domain, called
<application>-<domain>. That is production. Links between the domains and everything else you add to the
ChoApplication later, with kubectl edit or kubectl apply.
--owners says who is responsible. It gives them no rights: see chorister admin member add.
Approvals count from people with the role org-admin.`,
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
		Long:  `Lists the applications that you may read, with their domains and how strict they are.`,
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
		Long:  `Shows one application: its domains with their namespaces, its rules, and the conditions that say how it is.`,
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
		Long: `Deletes the application with everything in it: the namespaces of its domains, sandboxes,
memberships and requests for promotions. Rights go first, and the audit log has each. Before a database in
production goes, chorister makes a last backup. If it can't, for example because no place for backups is set up,
it refuses, and says how to give up the data by name. --dry-run shows what would go. Without --confirm nothing
is deleted.`,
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

			dependents, err := dependentsOf(cmd.Context(), c, app)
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
			_, _ = fmt.Fprint(cmd.OutOrStdout(), dependents)
			if err := sayLastBackup(cmd, c, app, lastbackup.Domains(app)...); err != nil {
				return err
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(),
				"\nChoApplication %s is being deleted, with all of the above. "+
					"The namespaces go last, when their pods have stopped:\n"+
					"kubectl get namespaces -l chorister.dev/application=%s\n", app.Name, app.Name)
			return nil
		},
	}
	cmd.Flags().Bool("confirm", false, "Confirm deletion")
	cmd.Flags().Bool("dry-run", false, "Show what would be deleted without making changes")
	return cmd
}

// dependentsOf lists what the controller deletes together with an application. Who may delete it may not
// have the right to see all of that. Then the list says so, because it isn't what the deletion depends on.
func dependentsOf(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) (string, error) {
	sandboxes := &choristerv1alpha1.ChoSandboxList{}
	members := &choristerv1alpha1.ChoDomainMembershipList{}
	requests := &choristerv1alpha1.ChoPromotionRequestList{}
	openings := &choristerv1alpha1.ChoOpeningRequestList{}
	hidden := map[client.ObjectList]error{}
	for _, list := range []client.ObjectList{sandboxes, members, requests, openings} {
		if err := c.List(ctx, list, client.InNamespace(app.Namespace)); apierrors.IsForbidden(err) {
			hidden[list] = err
		} else if err != nil {
			return "", fmt.Errorf("list what goes with application %s: %w", app.Name, err)
		}
	}
	var out strings.Builder
	section := func(title string, list client.ObjectList, lines []string) {
		if err := hidden[list]; err != nil {
			fmt.Fprintf(&out, "%s to be deleted: all of the application. You may not list them: %s\n",
				title, safeText(err.Error()))
			return
		}
		fmt.Fprintf(&out, "%s to be deleted: %d\n", title, len(lines))
		for _, line := range lines {
			fmt.Fprintf(&out, "  - %s\n", safeText(line))
		}
	}
	var lines []string
	for _, sb := range sandboxes.Items {
		if sb.Spec.Application == app.Name {
			lines = append(lines, fmt.Sprintf("%s in domain %s, of %s", sb.Spec.Name, sb.Spec.Domain, sb.Spec.Owner))
		}
	}
	section("Sandboxes", sandboxes, lines)
	lines = nil
	for _, m := range members.Items {
		if m.Spec.Application == app.Name {
			lines = append(lines, fmt.Sprintf("%s, %s in domain %s", m.Spec.Identity, m.Spec.Role, m.Spec.Domain))
		}
	}
	section("Memberships", members, lines)
	lines = nil
	for _, pr := range requests.Items {
		if pr.Spec.Application == app.Name {
			phase := cmp.Or(pr.Status.Phase, choristerv1alpha1.PromotionPending)
			lines = append(lines, fmt.Sprintf("%s (%s)", pr.Name, phase))
		}
	}
	section("Promotion requests", requests, lines)
	lines = nil
	for _, o := range openings.Items {
		if o.Spec.Application == app.Name {
			lines = append(lines, fmt.Sprintf("%s (%s)", o.Name, cmp.Or(o.Status.Phase, choristerv1alpha1.OpeningPending)))
		}
	}
	section("Requests for links", openings, lines)
	return out.String(), nil
}

func newAdminAppSetPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set-policy <name>",
		Short: "Change the rules of an application",
		Long: `Changes rules of an application. What you don't name stays as it is. Rules that make production
less protected or easier to change wait until somebody else approves them, see chorister requests.`,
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
	cmd.Flags().Bool("require-security-scan", false,
		"Promote only images that were scanned and have no critical vulnerability")
	cmd.Flags().String("archive-retention", "", "Archive retention duration (e.g. 30d, 90d, 1y)")
	cmd.Flags().Int("max-idle-days", 0, "Remove a sandbox in which nobody changed anything for this many days")
	return cmd
}

func newAdminDomainCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "domain",
		Short: "Manage domains",
		Long: `List, look at, make, change and delete domains. A domain is a part of the application that
belongs together, such as payments, with its own namespace, people and databases. Between domains everything is
closed that isn't declared.`,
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
		Short: "Add a domain to an application",
		Long: `Adds a domain to an application. chorister makes its namespace, <application>-<domain>, and
closes it to all others. A domain can't get another name later. Who works in it you say with chorister admin
member add.`,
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

			app, err := query.NewQuerier(c).GetApplication(cmd.Context(), appName)
			if err != nil {
				return err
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
		Long: `Lists the domains of one application or of all, with their namespaces, how sensitive their data
is, and whether one is isolated.`,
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
		Long: `Shows one domain in production: its namespace, how sensitive its data is, whether it is
isolated, and what runs in it.`,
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
		Long: `Takes the domain out of the application. chorister then deletes its namespace with everything in
it: programs, databases, queues, caches and storage. Before a database in production goes, chorister makes a
last backup, or refuses if it can't. --dry-run shows what would go. Without --confirm nothing is deleted.`,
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
						_, _ = fmt.Fprintln(cmd.OutOrStdout(),
							"⚠ Warning: the data in databases, queues and storage is deleted too, and not archived")
					}
				}
			}
			if err := sayLastBackup(cmd, c, app, domainName); err != nil {
				return err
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
		Short: "Say who may work in a domain",
		Long: `Give people access and take it away. A membership says who, in which domain, with which role,
and until when. In restricted domains and regulated applications it has to have an end.`,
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
		Short: "Take away somebody's access to a domain",
		Long: `Takes away somebody's access to one domain, at once. Do it for each domain that they are in:
chorister admin member list. Their sandboxes stay: chorister sandbox destroy. Without --confirm it only shows
the membership.`,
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
		Short: "Give somebody a role in a domain",
		Long: `Gives somebody a role in one domain.
  developer      works in their own sandboxes, sees production, asks for promotions
  viewer         sees, and can't ask for promotions
  domain-admin   like a developer, and approves if the application counts this role
  org-admin      the same, and if the application counts this role, it approves in all of its domains
--identity is the name that Kubernetes knows somebody by: they see it with kubectl auth whoami.
In restricted domains and regulated applications, --expires-at has to say when the access ends.
Whoever shall approve a change needs the role before somebody makes that change.`,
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
			unread := apierrors.IsForbidden(err)
			if unread { // Whoever may write memberships may not see applications. The webhook can, and warns.
				app = &choristerv1alpha1.ChoApplication{}
				app.Namespace, err = q.Home(cmd.Context(), appName, domainName)
			}
			if err != nil {
				return fmt.Errorf("get application %q: %w", appName, err)
			}

			app = opening.InForceUnverified(app) // as the webhook does
			if why := validation.EndRequired(app, domainName); why != "" && expiresAt == "" {
				return fmt.Errorf("--expires-at is required. %s", why)
			}

			// Build the ChoDomainMembership
			membership := &choristerv1alpha1.ChoDomainMembership{}
			membership.GenerateName = appName + "-" + domainName + "-"
			membership.Namespace = app.Namespace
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

			given := membership.Spec.Role
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Membership added: %s as %s in %s/%s\n", identity, given, appName, domainName)
			if unread {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "You may not read applications, so nothing here checked "+
					"that there is an application %s with the domain %s. The condition Ready says whether the membership "+
					"gives the role: kubectl describe chodomainmembership %s -n %s\n",
					appName, domainName, membership.Name, membership.Namespace)
			}
			if given != role {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "You asked for %s. Something in the cluster made %s of it, "+
					"such as a mutating webhook of another program. If that is too much, take it away again: "+
					"kubectl delete chodomainmembership %s -n %s\n", role, given, membership.Name, membership.Namespace)
			}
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
		Short: "List who has access",
		Long: `Lists who has which role in which domain, and until when. What has ended is left out, unless you
add --include-expired.`,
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
		Short: "Find access that expired, soon expires or never ends",
		Long: `Scans all memberships in the application and flags those that expired or expire
within 30 days, and those without an expiry in restricted domains and regulated applications. Whether somebody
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
		Short: "Check an application for an audit",
		Long: `Check an application against the rules of its level (compliance: essential, standard or
regulated), which decides what is checked. Each check names the controls it supports in SOC 2, ISO/IEC
27001:2022 and the CIS Kubernetes Benchmark. No check satisfies a control by itself.`,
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

			clientset, err := getKubeClientset(cmd)
			if err != nil {
				return err
			}
			result, err := report.ComplianceReport(cmd.Context(), q, agentLogs(clientset), app)
			if err != nil {
				return err
			}

			td := report.ComplianceCheckTableReport(result)
			format := getOutputFormat(cmd)
			if format == "table" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n\n", safeText(result.Note))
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
		Use:   "status",
		Short: "Compliance status summary for an application",
		Long: `The short form of chorister admin compliance report: how many of its checks passed, failed or
couldn't be made.`,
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

			clientset, err := getKubeClientset(cmd)
			if err != nil {
				return err
			}
			result, err := report.ComplianceReport(cmd.Context(), q, agentLogs(clientset), app)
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
closes the network at once, also while the audit log is down. This command waits until it has. If nothing is
closed after 15 seconds, it says so and how to close it by hand, and goes on trying.

What stays possible: traffic between the pods of the domain, and traffic from the node a pod runs on to
the pod (Kubernetes checks the health of pods that way). Nothing is deleted.
Programs go on running, but a database stops within about 30 seconds, because it can't reach Kubernetes any more. It
comes back with its data. Sandboxes of the domain have namespaces of their own and are not affected.`,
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
			already, changed := choApp.IsIsolated(domainName), ""
			if already {
				changed = "It was isolated already, so nothing changed.\n"
			}
			patch := client.MergeFrom(choApp.DeepCopy())
			if choApp.Annotations == nil {
				choApp.Annotations = make(map[string]string)
			}
			choApp.Annotations[annotationKey] = "true"
			late := sayLate(cmd.ErrOrStderr(), isolationPatience, func(patched bool) string {
				state := "is NOT isolated yet: chorister hasn't let the change through"
				if patched {
					state = "is blocked for promotions, but ITS NETWORK MAY STILL BE OPEN: chorister hasn't closed it"
				}
				return fmt.Sprintf("After %s, domain %s %s. This command goes on trying. "+
					"To close the network now, without chorister, see \"Break-glass\" in SECURITY_COMPLIANCE.md",
					isolationPatience, domainName, state)
			})
			defer late.done()
			// When the machine of one controller is lost, the API server goes on asking that one for
			// up to a minute, and the other one in between. Who isolates a domain can't wait.
			said := false
			err = until(cmd.Context(), waitForWebhooks, func(ctx context.Context) (string, error) {
				if already { // Then there is nothing to ask chorister for, and it can be away.
					return "", nil
				}
				err := c.Patch(ctx, choApp, patch)
				if !apierrors.IsInternalError(err) {
					return "", err
				}
				if !said {
					late.write(fmt.Sprintf("chorister doesn't answer. Trying again for %s", waitForWebhooks))
					said = true
				}
				return err.Error(), nil
			})
			if err != nil && said {
				return fmt.Errorf("domain %s is NOT isolated, because chorister didn't answer, %w. "+
					"See: kubectl -n %s get pods -l control-plane=controller-manager. "+
					"To close the network without chorister, see \"Break-glass\" in SECURITY_COMPLIANCE.md",
					domainName, err, controlPlaneNamespace)
			}
			if err != nil {
				return fmt.Errorf("patch ChoApplication %s: %w", app, err)
			}
			late.patched.Store(true)

			timeout, _ := cmd.Flags().GetDuration("timeout")
			if err := waitForIsolation(cmd.Context(), c, app+"-"+domainName, timeout); err != nil {
				return fmt.Errorf("promotions of domain %s are blocked, but ITS NETWORK MAY STILL BE OPEN: %w. "+
					"The controller closes it as soon as it can; look at its log and at the status of ChoApplication %s",
					domainName, err, app)
			}
			late.done()
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), `Domain %s in application %s is isolated.
%sClosed: all traffic between it and other domains, links, the internet and DNS. Promotions are blocked.
Still possible: traffic between its own pods, and from the node a pod runs on. Its sandboxes are not affected.
`, domainName, app, changed)
			if stops := databasesStop(cmd.Context(), c, app+"-"+domainName); stops != "" {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), safeText(stops))
			}
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name")
	cmd.Flags().String("domain", "", "Domain name to isolate")
	cmd.Flags().Duration("timeout", 30*time.Second, "How long to wait until the network is closed")
	return cmd
}

// isolationPatience is after how long isolate says that the network isn't closed yet. The API server
// can ask a lost controller for up to a minute, and another one answers in between, so trying goes on.
var isolationPatience = 15 * time.Second

// lateNote is a line that appears if something takes long.
type lateNote struct {
	w       io.Writer
	patched atomic.Bool
	timer   *time.Timer
	mu      sync.Mutex
	over    bool
}

// sayLate writes what say returns after this time, unless done was called before.
func sayLate(w io.Writer, after time.Duration, say func(patched bool) string) *lateNote {
	note := &lateNote{w: w}
	note.mu.Lock()
	defer note.mu.Unlock()
	note.timer = time.AfterFunc(after, func() {
		note.mu.Lock()
		defer note.mu.Unlock()
		if !note.over {
			_, _ = fmt.Fprintln(w, say(note.patched.Load()))
		}
	})
	return note
}

// write writes a line of the command itself, but not into the one that comes late.
func (n *lateNote) write(line string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, _ = fmt.Fprintln(n.w, line)
}

// done waits for a line that is being written, and lets none come after it.
func (n *lateNote) done() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.over = true
	n.timer.Stop()
}

// databasesStop says which databases of an isolated domain stop, or nothing if it has none.
func databasesStop(ctx context.Context, c client.Client, namespace string) string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	list := &choristerv1alpha1.ChoDatabaseList{}
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return "If the domain has databases, they stop within about 30 seconds, " +
			"and come back with their data after the isolation."
	}
	names := make([]string, 0, len(list.Items))
	for i := range list.Items {
		names = append(names, list.Items[i].Name)
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	return "These databases stop within about 30 seconds, and come back with their data after the isolation: " +
		redact.Join(names, ", ") + "."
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
		Short: "See what a domain has, and delete what is archived",
		Long:  `See what a domain has in production, and delete for good what a promotion took out of it.`,
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List all resources in a domain",
		Long: `Lists what a domain has in production: programs, databases, queues, caches, storage. With
--archived only what a promotion took out. Its data stays for at least 30 days, and comes back if a promotion
has it again.`,
		Example: `  chorister admin resource list --app myproduct --domain payments
  chorister admin resource list --app myproduct --domain payments --archived`,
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
		Long: `Deletes what a promotion took out of production, with its data, once its time is over (Deletable).
This takes the rights of a platform admin, who may delete in that namespace. A role in a domain,
org-admin included, only lets its holder look at production.`,
		Example: `  chorister admin resource delete --archived ledger --namespace myproduct-payments
  chorister admin resource delete --archived jobs --type queue --namespace myproduct-payments`,
		RunE: func(cmd *cobra.Command, args []string) error {
			archived, _ := cmd.Flags().GetString("archived")
			if archived == "" {
				return fmt.Errorf("--archived <resource> is required. Usage: chorister admin resource delete --archived " +
					"<resource-name> --type <database|queue|cache|storage> --namespace <ns>")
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

			const who = "a platform admin does this: a role in a domain, org-admin included, " +
				"only lets its holder look at production"
			obj, err := q.GetResource(cmd.Context(), resourceType, archived, namespace)
			if apierrors.IsForbidden(err) {
				return fmt.Errorf("%s: %w", who, err)
			}
			if err != nil {
				return fmt.Errorf("get %s %q in namespace %q: %w", resourceType, archived, namespace, err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Deleting archived %s %q in namespace %q\n", resourceType, archived, namespace)
			err = c.Delete(cmd.Context(), obj)
			// Not if an admission rule refuses.
			if apierrors.IsForbidden(err) && strings.Contains(err.Error(), "cannot delete resource") {
				return fmt.Errorf("%s: %w", who, err)
			}
			if err != nil {
				return fmt.Errorf("delete %s %q: %w", resourceType, archived, err)
			}
			if err := c.Get(cmd.Context(), client.ObjectKeyFromObject(obj), obj); err == nil {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(),
					"It is being deleted. If that takes long, its condition Ready says what it waits for, such as a last backup.")
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Archived %s %q deleted successfully.\n", resourceType, archived)
			return nil
		},
	}
	deleteCmd.Flags().String("archived", "", "Name of the archived resource to delete")
	deleteCmd.Flags().String("type", "database", "Resource type: database, queue, cache or storage")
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
		Short: "Show who did what, from the audit log",
		Long: `Shows who did what: promotions, approvals, links, people, domains that were isolated, things
that were deleted. The newest comes first. --action takes the exact name of an event, as the column ACTION shows
it.

The log is in Loki. --loki-url says where, or the environment variable CHORISTER_LOKI_URL. Without either, it is
the one that the ChoCluster runs, by default http://loki.cho-monitoring.svc:3100, which only resolves inside the
cluster. From outside, and when chorister was uninstalled and no ChoCluster says where Loki is:

  kubectl port-forward -n cho-monitoring svc/loki 3100:3100
  chorister admin audit --loki-url http://localhost:3100`,
		Example: `  chorister admin audit --since 24h
  chorister admin audit --domain payments --actor alice@corp.com
  chorister admin audit --action PromotionCompleted --since 7d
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
			lokiURL, err := auditLokiURL(cmd, q)
			if err != nil {
				return err
			}

			q.Progress = progress(cmd)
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
	cmd.Flags().String("action", "",
		"Only events with exactly this name, e.g. PromotionCompleted, MembershipGranted, DomainIsolated")
	cmd.Flags().String("actor", "", "Filter by actor email")
	cmd.Flags().String("since", "24h", "Show events since (e.g. 24h, 7d)")
	cmd.Flags().Int("limit", 100, "Maximum number of audit entries to return, newest first")
	addOutputFlag(cmd)
	addLokiFlag(cmd)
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
the log is younger than a day, which Loki always keeps. With --since, the log begins in the middle, and the last
event from before that has to be there too, so that nobody can take out the first ones of the period.
Events that were written while the command ran are named, but not checked.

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
			q.Progress = progress(cmd)
			var since time.Duration // the whole log
			if cmd.Flags().Changed("since") {
				if since, err = auditSince(cmd); err != nil {
					return err
				}
			}
			lokiURL, err := auditLokiURL(cmd, q)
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
	addLokiFlag(cmd)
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

func addLokiFlag(cmd *cobra.Command) {
	cmd.Flags().String("loki-url", "", "Address of the Loki with the audit log, e.g. http://localhost:3100 "+
		"(default: CHORISTER_LOKI_URL, or where the ChoCluster runs it)")
}

// notKnown says that an object isn't there, or that the cluster has no such kind, as after
// "chorister uninstall".
func notKnown(err error) bool { return apierrors.IsNotFound(err) || meta.IsNoMatchError(err) }

// auditLokiURL returns the Loki that holds the audit log.
func auditLokiURL(cmd *cobra.Command, q *query.Querier) (string, error) {
	if lokiURL, _ := cmd.Flags().GetString("loki-url"); lokiURL != "" {
		return lokiURL, nil
	}
	if lokiURL := os.Getenv("CHORISTER_LOKI_URL"); lokiURL != "" {
		return lokiURL, nil
	}
	cluster, err := q.GetCluster(cmd.Context())
	if notKnown(err) {
		return "", fmt.Errorf("the cluster has no ChoCluster that says where Loki runs. "+
			"If chorister was uninstalled, the audit log is still there: "+
			"kubectl port-forward -n %s svc/loki 3100:3100, then --loki-url http://localhost:3100 "+
			"(another namespace if the ChoCluster named one): %w",
			audit.MonitoringNamespace(&choristerv1alpha1.ChoCluster{}), err)
	}
	if err != nil {
		return "", fmt.Errorf("can't tell where Loki runs, give --loki-url: %w", err)
	}
	lokiURL := audit.ClusterLokiURL(cluster)
	if lokiURL == "" {
		return "", fmt.Errorf("observability is switched off in ChoCluster %s, so it runs no Loki: "+
			"give --loki-url if the audit log is kept elsewhere", cluster.Name)
	}
	return lokiURL, nil
}

// --- admin finops (CLI-7.1, CLI-7.2) ---

func newAdminFinOpsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "finops",
		Short: "Estimate what sandboxes cost",
		Long: `Estimates of what sandboxes cost. They are only there if the ChoCluster has rates
(spec.finops.rates), and they are no bill: they go by what the programs ask for, not by what they use.`,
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
		Long:  `Shows what each sandbox costs in a month, by estimate, and which ones nobody uses.`,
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
		Short: "How much of its budget a domain has used",
		Long: `Shows how much of its budget each domain has used up with its sandboxes, by estimate. The budget is
policy.sandbox.defaultBudgetPerDomain of the application. Over it, chorister makes no new sandbox there.`,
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
		Short: "How much each domain has asked for, and may have",
		Long: `Shows how much CPU, memory, storage and how many pods each domain has asked for in production,
next to the most that it may have.`,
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
		Short: "Say how sensitive the data of a domain is",
		Long: `Says how sensitive the data of a domain is. From least to most: public, internal, confidential, restricted.
From confidential on, disks have to be encrypted. In a restricted domain, access also has to end some day, nothing
comes in from the internet, and other domains only get HTTP through.
A lower level than before waits until somebody else approves it. The application sets the lowest one that is
possible: public if its compliance is essential, internal if it is standard, confidential if it is regulated.`,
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
		Short: "Write an application and its people into files",
		Long: `Writes the ChoApplication and its memberships into YAML files. Approvals aren't in them: in
another cluster somebody has to approve again what opens. What runs in a domain is written by chorister export.`,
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
		Short: "See how chorister is in this cluster",
		Long:  `See how chorister itself is in this cluster, and what it needs from it.`,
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
		Short: "Show how chorister is in this cluster",
		Long: `Shows what chorister says about itself in the ChoCluster: whether what it needs is there,
whether the audit log and the monitoring run, and what is wrong.`,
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
		Short: "Show how a sandbox is",
		Long: `Shows owner, age, estimated cost, when somebody last changed something in it,
when it is removed if nobody uses it, resource breakdown, and conditions for a specific sandbox.`,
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
		Short: "Show the logs of a program in your sandbox",
		Long: `Resolves the sandbox namespace from --domain and --sandbox, then streams logs from the pod of the
component: a ChoCompute, ChoQueue or ChoCache. The pods of a database belong to StackGres, so ask
kubectl for their logs.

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
			labelSelector := ownership.LabelApplication + ",app"
			if len(args) > 0 {
				labelSelector = ownership.LabelApplication + ",app=" + args[0]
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
					comp := pod.Labels["app"]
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
		Short: "Show what Kubernetes and chorister said about a domain lately",
		Long: `Lists events of Kubernetes about what chorister runs, such as an image that can't be found. Look
here if a program doesn't start. Kubernetes forgets them after an hour or so. For who did what, see chorister
admin audit.`,
		Example: `  chorister events
  chorister events --domain payments --since 24h
  chorister events --sandbox alice`,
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
			if sandbox != "" && (domain == "" || app == "") {
				box, err := q.FindSandbox(cmd.Context(), app, domain, sandbox)
				if err != nil {
					return err
				}
				app, domain = box.Spec.Application, box.Spec.Domain
			}
			if domain != "" {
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
				if sandbox != "" {
					namespace = ownership.SandboxNamespace(app, domain, sandbox)
				} else {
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
		Short: "See known holes in the images",
		Long: `See known holes in the images that run in production. chorister scans them before a promotion and each day, if
the compliance of the application is standard or regulated.`,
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
		Long:  `Lists for each domain how many critical and high holes the last scan found, and when that was.`,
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
		Long: `Shows each hole that the last scan of a domain found: the image, the package, how bad it is, and
which version repairs it.`,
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
				of := "what runs in production"
				if detail.Promotion != "" {
					of = "promotion " + detail.Promotion + ". There is no scan of what runs in production"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Scan of:  %s\n", safeText(of))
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
					app, opening.InForceUnverified(application).Spec.Policy.Compliance)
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
		Short: "Write what a domain has in production into a file",
		Long: `Writes what a domain has in production into one YAML file: programs, databases, queues, caches, storage and
ways out. Only what was declared, not the data in it.`,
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
		Short: "Look at one thing: a program, a database, a sandbox, a promotion",
		Long: `Shows what was declared for one thing, and how it is.

Resource types: compute, database, queue, cache, storage, network, sandbox, promotion

Components need a namespace: use --namespace, or --app and --domain for production if you may read applications.
A sandbox and a promotion are found by their name. How a promotion is and why comes last, on standard error.
The table leaves out some details, and what looks like a secret. It shows the values of ordinary variables, so a key
belongs into a Secret. With --output yaml or json you get all of it.`,
		Example: `  chorister get database ledger --domain payments --app myproduct
  chorister get compute api --domain payments --app myproduct --output yaml
  chorister get compute api --namespace myproduct-payments-sandbox-alice
  chorister get sandbox alice
  chorister get promotion myproduct-payments-abc123`,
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
			if namespace == "" && appName != "" && domainName != "" && !strings.EqualFold(kind, "promotion") {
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

			switch format := getOutputFormat(cmd); format {
			case "json", "yaml":
				err = renderOutput(cmd.OutOrStdout(), format, obj, nil)
			default:
				err = renderObject(cmd.OutOrStdout(), obj)
			}
			if err != nil {
				return err
			}
			// Below the object, and not part of it for a program that reads the output.
			if pr, ok := obj.(*choristerv1alpha1.ChoPromotionRequest); ok {
				_, err = fmt.Fprintf(cmd.ErrOrStderr(), "Promotion %s: %s\n", name, safeText(query.PromotionState(pr)))
			}
			return err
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
		Short: "Wait until something is ready, approved or completed",
		Long: `Blocks until a chorister resource reaches the specified condition, then exits 0.
Exits 1 if the timeout is reached before the condition is met, and says how things are. Exits 1 at once
if waiting can't help: you may not read the resource, there is no such sandbox (both after 20 seconds
for a sandbox, as it may be new), or the promotion ended in another way.

Conditions: Ready, Completed, Approved, Failed
Resource types: compute, database, queue, cache, storage, network, sandbox, promotion

You may wait for a sandbox if you own it and your membership works, or if you may read all of them.`,
		Example: `  chorister wait --for Ready --type sandbox --name alice
  chorister wait --for Ready --type database --name ledger --namespace myproduct-payments-sandbox-alice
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
	cmd.Flags().String("type", "", "Resource type (compute, database, queue, cache, storage, network, sandbox, promotion)")
	cmd.Flags().String("name", "", "Resource name")
	cmd.Flags().String("namespace", "", "Namespace of the resource. "+
		"A sandbox and a promotion are where their application is: cho-system if not given")
	cmd.Flags().String("timeout", "5m", "Maximum wait duration")
	return cmd
}

// sayLastBackup returns an error if data of these domains can't be saved before it is deleted, and
// says so if chorister makes a last backup first.
func sayLastBackup(cmd *cobra.Command, c client.Reader, app *choristerv1alpha1.ChoApplication,
	domains ...string) error {
	_, err := lastbackup.Of(cmd.Context(), c, app, domains...)
	if apierrors.IsForbidden(err) { // The webhook looks too, with chorister's own rights.
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Databases in production: you may not see whether they have a last backup, "+
			"so chorister looks when you delete: %s\n", safeText(err.Error()))
		return nil
	}
	if lastbackup.Refusal(err) != nil {
		return err
	}
	if err != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Not at once: %s\n", safeText(err.Error()))
	}
	return nil
}
