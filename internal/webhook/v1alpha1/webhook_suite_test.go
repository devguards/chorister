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

package v1alpha1

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
	// +kubebuilder:scaffold:imports
)

// These tests use Ginkgo (BDD-style Go testing framework). Refer to
// http://onsi.github.io/ginkgo/ to learn more about Ginkgo.

var (
	ctx           context.Context
	cancel        context.CancelFunc
	k8sClient     client.Client
	webhookClient client.Client // What the webhooks see. Its cache is a little behind.
	cfg           *rest.Config
	testEnv       *envtest.Environment
)

func TestAPIs(t *testing.T) {
	RegisterFailHandler(Fail)
	vouch.Use([]byte("the key of the tests"))

	RunSpecs(t, "Webhook Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	ctx, cancel = context.WithCancel(context.TODO())

	var err error
	err = choristerv1alpha1.AddToScheme(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())

	// +kubebuilder:scaffold:scheme

	By("bootstrapping test environment")
	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: false,

		WebhookInstallOptions: envtest.WebhookInstallOptions{
			Paths: []string{filepath.Join("..", "..", "..", "config", "webhook")},
		},
	}

	// Kubernetes 1.36 has MutatingAdmissionPolicies without being asked, and those before it only like this.
	testEnv.ControlPlane.GetAPIServer().Configure().
		Append("feature-gates", "MutatingAdmissionPolicy=true").
		Append("runtime-config", "admissionregistration.k8s.io/v1beta1=true")

	// Retrieve the first found binary directory to allow running tests from IDEs
	if getFirstFoundEnvTestBinaryDir() != "" {
		testEnv.BinaryAssetsDirectory = getFirstFoundEnvTestBinaryDir()
	}

	// cfg is defined in this file globally.
	cfg, err = testEnv.Start()
	Expect(err).NotTo(HaveOccurred())
	Expect(cfg).NotTo(BeNil())

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClient).NotTo(BeNil())

	// start webhook server using Manager.
	webhookInstallOptions := &testEnv.WebhookInstallOptions
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme.Scheme,
		WebhookServer: NewServer(webhook.Options{
			Host:    webhookInstallOptions.LocalServingHost,
			Port:    webhookInstallOptions.LocalServingPort,
			CertDir: webhookInstallOptions.LocalServingCertDir,
		}, scheme.Scheme),
		LeaderElection: false,
		Metrics:        metricsserver.Options{BindAddress: "0"},
	})
	Expect(err).NotTo(HaveOccurred())
	webhookClient = mgr.GetClient()

	err = SetupChoApplicationWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoNetworkWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoPromotionRequestWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoDomainMembershipWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoComputeWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoDatabaseWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoQueueWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoCacheWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoStorageWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoSandboxWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoClusterWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoVulnerabilityReportWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupEditsWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupChoOpeningRequestWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	// +kubebuilder:scaffold:webhook

	go func() {
		defer GinkgoRecover()
		err = mgr.Start(ctx)
		Expect(err).NotTo(HaveOccurred())
	}()

	// wait for the webhook server to get ready.
	dialer := &net.Dialer{Timeout: time.Second}
	addrPort := fmt.Sprintf("%s:%d", webhookInstallOptions.LocalServingHost, webhookInstallOptions.LocalServingPort)
	Eventually(func() error {
		conn, err := tls.DialWithDialer(dialer, "tcp", addrPort, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			return err
		}

		return conn.Close()
	}).Should(Succeed())
})

// Nearly no test here runs the controllers. So what earlier ones deleted would still be there, waiting for the audit log.
var _ = BeforeEach(func() {
	for kind := range scheme.Scheme.KnownTypes(choristerv1alpha1.GroupVersion) {
		if choristerv1alpha1.AuditFinalizer(kind) == "" {
			continue
		}
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(kind + "List"))
		Expect(k8sClient.List(ctx, list)).To(Succeed())
		for i := range list.Items {
			if obj := &list.Items[i]; obj.GetDeletionTimestamp() != nil {
				obj.SetFinalizers(nil)
				Expect(client.IgnoreNotFound(k8sClient.Update(ctx, obj))).To(Succeed())
			}
		}
	}
})

var _ = AfterSuite(func() {
	By("tearing down the test environment")
	cancel()
	Eventually(func() error {
		return testEnv.Stop()
	}, time.Minute, time.Second).Should(Succeed())
})

// getFirstFoundEnvTestBinaryDir locates the first binary in the specified path.
// ENVTEST-based tests depend on specific binaries, usually located in paths set by
// controller-runtime. When running tests directly (e.g., via an IDE) without using
// Makefile targets, the 'BinaryAssetsDirectory' must be explicitly configured.
//
// This function streamlines the process by finding the required binaries, similar to
// setting the 'KUBEBUILDER_ASSETS' environment variable. To ensure the binaries are
// properly set up, run 'make setup-envtest' beforehand.
func getFirstFoundEnvTestBinaryDir() string {
	basePath := filepath.Join("..", "..", "..", "bin", "k8s")
	entries, err := os.ReadDir(basePath)
	if err != nil {
		logf.Log.Error(err, "Failed to read directory", "path", basePath)
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(basePath, entry.Name())
		}
	}
	return ""
}

// withoutWebhooks lets something happen while chorister's webhooks are gone.
func withoutWebhooks(do func()) {
	mutating, validating := &admissionregistrationv1.MutatingWebhookConfigurationList{}, &admissionregistrationv1.ValidatingWebhookConfigurationList{}
	Expect(k8sClient.List(ctx, mutating)).To(Succeed())
	Expect(k8sClient.List(ctx, validating)).To(Succeed())
	configs := make([]client.Object, 0, len(mutating.Items)+len(validating.Items))
	for i := range mutating.Items {
		configs = append(configs, &mutating.Items[i])
	}
	for i := range validating.Items {
		configs = append(configs, &validating.Items[i])
	}
	Expect(configs).NotTo(BeEmpty())
	config := rest.CopyConfig(cfg)
	config.QPS, config.Impersonate = -1, rest.ImpersonationConfig{UserName: "somebody@x", Groups: []string{"system:masters"}}
	person, err := client.New(config, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	on := func() bool { // Only chorister makes these, and that is up to the webhook.
		return apierrors.IsForbidden(person.Create(ctx, &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: "default"},
			Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "x", Opens: []choristerv1alpha1.Opening{{Text: "x"}}}}, client.DryRunAll))
	}
	for _, config := range configs {
		Expect(k8sClient.Delete(ctx, config)).To(Succeed())
	}
	Eventually(on).WithTimeout(20 * time.Second).Should(BeFalse())
	defer func() {
		for _, config := range configs {
			config.SetResourceVersion("")
			config.SetUID("")
			Expect(k8sClient.Create(ctx, config)).To(Succeed())
		}
		Eventually(on).WithTimeout(20 * time.Second).Should(BeTrue())
		time.Sleep(time.Second) // for the other one of the two
	}()
	do()
}
