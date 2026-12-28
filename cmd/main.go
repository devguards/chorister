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
	"crypto/tls"
	"flag"
	"os"
	"slices"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/controller"
	"github.com/chorister-dev/chorister/internal/kubeversion"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/quantities"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
	webhookv1alpha1 "github.com/chorister-dev/chorister/internal/webhook/v1alpha1"
	"github.com/chorister-dev/chorister/internal/webhookcert"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var controllerRevision string
	var auditSink string
	var lokiURL string
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "",
		"The directory that contains the webhook certificate. Without it, chorister makes and renews one itself.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&controllerRevision, "controller-revision", os.Getenv("CONTROLLER_REVISION"),
		"Controller revision name for blue-green upgrades. Only reconciles matching namespaces.")
	flag.StringVar(&auditSink, "audit-sink", "auto",
		"Audit event sink: auto (the Loki the ChoCluster runs, stdout until it is up), "+
			"loki (the one at --loki-url) or none (discard).")
	flag.StringVar(&lokiURL, "loki-url", os.Getenv("LOKI_URL"),
		"Loki base URL for audit logging (required when --audit-sink=loki, replaces the detected one with auto).")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(redact.Logger(zap.New(zap.UseFlagOptions(&opts))))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// The metrics answer with the certificate of the webhooks, unless they get their own.
	certificate := &webhookcert.Keeper{Namespace: controller.Namespace()}
	// nolint:goconst
	ownCertificate := os.Getenv("ENABLE_WEBHOOKS") != "false" && webhookCertPath == ""
	if ownCertificate {
		tlsOpts = append(tlsOpts, certificate.UseIn)
	}

	webhookServerOptions := webhook.Options{
		TLSOpts: tlsOpts,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhookv1alpha1.NewServer(webhookServerOptions, scheme)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.23.3/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.23.3/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		// A certificate from files only counts without one from UseIn.
		metricsServerOptions.TLSOpts = append(slices.Clone(tlsOpts), func(c *tls.Config) { c.GetCertificate = nil })
		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	config := ctrl.GetConfigOrDie()
	quantities.Transport(config)
	cluster, err := discovery.NewDiscoveryClientForConfig(config)
	if err == nil {
		err = kubeversion.Check(cluster)
	}
	if err != nil {
		setupLog.Error(err, "Refused to start on this cluster")
		os.Exit(1)
	}

	// The certificate, the kinds and the audit log need a client that doesn't read from a cache.
	directClient, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		setupLog.Error(err, "Failed to create the client without a cache")
		os.Exit(1)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		setupLog.Error(err, "Failed to create the client for the logs of Cilium")
		os.Exit(1)
	}
	// Before the cache reads anything, because the API server can leave out fields as long as its kinds are older.
	gate := controller.NewSchemaGate(directClient, clientset.Discovery().RESTClient())
	if err := gate.Look(context.Background()); err != nil {
		setupLog.Error(err, "Could not learn which kinds the API server serves yet")
	}

	options := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "103673db.chorister.dev",
		// The next one takes over at once, not after 15 seconds in which nobody does the work.
		// That is safe because the program ends when the manager does.
		LeaderElectionReleaseOnCancel: true,
		// Every start and end of a pod in the cluster changes another one of the rest.
		Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{
			&discoveryv1.EndpointSlice{}: {Label: controller.WatchedSlices()},
		}},
		NewClient: func(config *rest.Config, options client.Options) (client.Client, error) {
			c, err := client.New(config, options)
			return gate.Client(controller.SavesStatus(c)), err
		},
	}
	var lease *controller.WatchLease
	if enableLeaderElection {
		if lease, err = controller.NewWatchLease(config, options.LeaderElectionID); err != nil {
			setupLog.Error(err, "Failed to set up the leader election")
			os.Exit(1)
		}
		options.LeaderElectionResourceLockInterface = lease
	}
	mgr, err := ctrl.NewManager(config, options)
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	if err := gate.AddTo(mgr); err != nil {
		setupLog.Error(err, "Failed to set up the wait for the kinds of chorister")
		os.Exit(1)
	}
	// Whatever goes by what chorister wrote before waits for them. What puts the installation right doesn't.
	held := gate.Hold(mgr, 0)

	if ownCertificate {
		certificate.Client = directClient
		if err := certificate.Ensure(context.Background()); err != nil {
			setupLog.Error(err, "Failed to set up the certificate of the webhooks")
			os.Exit(1)
		}
		if err := mgr.Add(certificate); err != nil {
			setupLog.Error(err, "Failed to set up the renewal of the certificate of the webhooks")
			os.Exit(1)
		}
	}
	if err := vouch.Load(context.Background(), directClient, controller.Namespace()); err != nil {
		setupLog.Error(err, "Failed to get the key that approvals are sealed with")
		os.Exit(1)
	}
	if err := mgr.Add(&vouch.Watch{Client: directClient, Namespace: controller.Namespace()}); err != nil {
		setupLog.Error(err, "Failed to set up the watch on the key that approvals are sealed with")
		os.Exit(1)
	}
	room := controller.AuditRoom(directClient, mgr.GetClient(), nil)
	auditLogger, err := audit.NewLogger(auditSink, lokiURL, directClient, room, controller.LokiPod(directClient))
	if err != nil {
		setupLog.Error(err, "Failed to set up the audit log")
		os.Exit(1)
	}
	if err := held.Add(&controller.AuditMonitor{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), AuditLogger: auditLogger,
	}); err != nil {
		setupLog.Error(err, "Failed to set up the check of the audit log")
		os.Exit(1)
	}
	setupLog.Info("Audit logging configured", "sink", auditSink)

	// Initialize multi-cluster client factory.
	clusterClients := multicluster.NewFactory(multicluster.FactoryConfig{
		Local:  mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	})

	if err := held.Add(&controller.VulnerabilityMonitor{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		ClusterClients: clusterClients,
	}); err != nil {
		setupLog.Error(err, "Failed to set up vulnerability scanning")
		os.Exit(1)
	}

	if err := held.Add(&controller.AccessMonitor{
		Client:    mgr.GetClient(),
		AgentLogs: access.NewAgentLogs(clientset),
	}); err != nil {
		setupLog.Error(err, "Failed to set up the comparison of declared and actual access")
		os.Exit(1)
	}

	if err := (&controller.ChoApplicationReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
		AuditLogger:    auditLogger,
		ClusterClients: clusterClients,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoApplication")
		os.Exit(1)
	}
	if err := (&controller.ChoComputeReconciler{
		Client:             mgr.GetClient(),
		Scheme:             mgr.GetScheme(),
		ControllerRevision: controllerRevision,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoCompute")
		os.Exit(1)
	}
	if err := (&controller.ChoDatabaseReconciler{
		Client:             mgr.GetClient(),
		APIReader:          mgr.GetAPIReader(),
		Scheme:             mgr.GetScheme(),
		ControllerRevision: controllerRevision,
		AuditLogger:        auditLogger,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoDatabase")
		os.Exit(1)
	}
	if err := (&controller.ChoQueueReconciler{
		Client:             mgr.GetClient(),
		Scheme:             mgr.GetScheme(),
		ControllerRevision: controllerRevision,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoQueue")
		os.Exit(1)
	}
	if err := (&controller.ChoCacheReconciler{
		Client:             mgr.GetClient(),
		Scheme:             mgr.GetScheme(),
		ControllerRevision: controllerRevision,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoCache")
		os.Exit(1)
	}
	if err := (&controller.ChoStorageReconciler{
		Client:             mgr.GetClient(),
		Scheme:             mgr.GetScheme(),
		ControllerRevision: controllerRevision,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoStorage")
		os.Exit(1)
	}
	if err := (&controller.ChoNetworkReconciler{
		Client:             mgr.GetClient(),
		Scheme:             mgr.GetScheme(),
		ControllerRevision: controllerRevision,
		AuditLogger:        auditLogger,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoNetwork")
		os.Exit(1)
	}
	if err := (&controller.GatewayReconciler{
		Client:             mgr.GetClient(),
		ControllerRevision: controllerRevision,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "Gateway")
		os.Exit(1)
	}
	if err := (&controller.ChoDomainMembershipReconciler{
		Client:      mgr.GetClient(),
		APIReader:   mgr.GetAPIReader(),
		Scheme:      mgr.GetScheme(),
		AuditLogger: auditLogger,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoDomainMembership")
		os.Exit(1)
	}
	if err := (&controller.ChoPromotionRequestReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
		AuditLogger:    auditLogger,
		ClusterClients: clusterClients,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoPromotionRequest")
		os.Exit(1)
	}
	if err := (&controller.ChoVulnerabilityReportReconciler{
		Client:      mgr.GetClient(),
		AuditLogger: auditLogger,
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoVulnerabilityReport")
		os.Exit(1)
	}
	webhooksOff := os.Getenv("ENABLE_WEBHOOKS") == "false"
	var webhookGuard *controller.WebhookGuard
	if !webhooksOff {
		webhookGuard = &controller.WebhookGuard{Client: directClient, Cache: mgr.GetCache(), OwnCertificate: ownCertificate}
		if err := mgr.Add(webhookGuard); err != nil {
			setupLog.Error(err, "Failed to set up the watch on the configurations of the webhooks")
			os.Exit(1)
		}
	}
	var serviceGuard *controller.ServiceGuard
	if !webhooksOff {
		serviceGuard = controller.NewServiceGuard(directClient, mgr.GetCache())
		if err := mgr.Add(serviceGuard); err != nil {
			setupLog.Error(err, "Failed to set up the watch on the Service of the webhooks")
			os.Exit(1)
		}
	}
	schemaGuard := &controller.SchemaGuard{Client: directClient, Cache: mgr.GetCache(), Gate: gate}
	if err := mgr.Add(schemaGuard); err != nil {
		setupLog.Error(err, "Failed to set up the watch on the kinds of chorister")
		os.Exit(1)
	}
	policyGuard := &controller.PolicyGuard{Client: directClient, Cache: mgr.GetCache()}
	if err := mgr.Add(policyGuard); err != nil {
		setupLog.Error(err, "Failed to set up the watch on the admission policies")
		os.Exit(1)
	}
	rights := controller.NewRightsMonitor(directClient)
	if err := mgr.Add(rights); err != nil {
		setupLog.Error(err, "Failed to set up the check of chorister's own rights")
		os.Exit(1)
	}
	if err := (&controller.ChoClusterReconciler{
		Rights:         rights,
		Service:        serviceGuard,
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Webhooks:       webhookGuard,
		WebhooksOff:    webhooksOff,
		Schemas:        schemaGuard,
		Policies:       policyGuard,
		Lease:          lease,
		Scheme:         mgr.GetScheme(),
		AuditLogger:    auditLogger,
		ClusterClients: clusterClients,
		AgentLogs:      access.NewAgentLogs(clientset),
	}).SetupWithManager(gate.Hold(mgr, controller.ClusterWaits)); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoCluster")
		os.Exit(1)
	}
	if err := (&controller.ChoSandboxReconciler{
		Client:         mgr.GetClient(),
		Scheme:         mgr.GetScheme(),
		AuditLogger:    auditLogger,
		ClusterClients: clusterClients,
		APIReader:      mgr.GetAPIReader(),
	}).SetupWithManager(held); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ChoSandbox")
		os.Exit(1)
	}
	if webhooksOff {
		setupLog.Info("Webhooks are off, so no approval can be given and nothing gets promoted that needs one")
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoApplicationWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoApplication")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoNetworkWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoNetwork")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoPromotionRequestWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoPromotionRequest")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoDomainMembershipWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoDomainMembership")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoComputeWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoCompute")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoDatabaseWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoDatabase")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoQueueWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoQueue")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoCacheWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoCache")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoStorageWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoStorage")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoSandboxWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoSandbox")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoClusterWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoCluster")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoVulnerabilityReportWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoVulnerabilityReport")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupEditsWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "Edits")
			os.Exit(1)
		}
	}
	// nolint:goconst
	if os.Getenv("ENABLE_WEBHOOKS") != "false" {
		if err := webhookv1alpha1.SetupChoOpeningRequestWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create webhook", "webhook", "ChoOpeningRequest")
			os.Exit(1)
		}
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	// The Service of the webhooks sends requests to this pod as soon as it is ready.
	ready := healthz.Ping
	if !webhooksOff {
		ready = webhookServer.StartedChecker()
	}
	if err := mgr.AddReadyzCheck("readyz", ready); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}
