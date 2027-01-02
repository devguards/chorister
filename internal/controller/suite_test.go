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

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/registry"
	"github.com/chorister-dev/chorister/internal/vouch"
	// +kubebuilder:scaffold:imports
)

// These tests use Ginkgo (BDD-style Go testing framework). Refer to
// http://onsi.github.io/ginkgo/ to learn more about Ginkgo.

var (
	ctx       context.Context
	cancel    context.CancelFunc
	testEnv   *envtest.Environment
	cfg       *rest.Config
	k8sClient client.Client
)

// What a new test has to keep to:
//   - make test (or make test-controller) runs these tests in four processes. Each has an API server
//     of its own and gets any of the tests in any order, so no test may count on another one.
//   - The answers of the API server are kept until the next write, see reads_test.go. A client of
//     its own needs a copy of cfg (rest.CopyConfig), or the others don't notice what it writes.
//   - Entry(...) is evaluated when the suite begins, long before the test runs. Give it a function
//     if a time is in it.
//   - Don't wait for time to pass and don't expect that a step takes less than some seconds. Give
//     the reconciler a clock (now), and compare with a time taken before and one taken after.
func TestControllers(t *testing.T) {
	RegisterFailHandler(Fail)
	vouch.Use([]byte("the key of the tests"))

	RunSpecs(t, "Controller Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	ctx, cancel = context.WithCancel(context.TODO())

	var err error
	err = choristerv1alpha1.AddToScheme(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())

	// +kubebuilder:scaffold:scheme

	By("bootstrapping test environment")
	testEnv = newAPIServer()

	// The processes that we start collect their garbage less often. That saves a sixth of all the work.
	Expect(os.Setenv("GOGC", "400")).To(Succeed())

	// cfg is defined in this file globally.
	cfg, err = testEnv.Start()
	Expect(err).NotTo(HaveOccurred())
	Expect(cfg).NotTo(BeNil())
	if os.Getenv("TEST_EVERY_READ") == "" {
		cfg.WrapTransport = (&reads{writes: map[string]int{}, answers: map[string]map[string]*reading{}}).wrap
	}

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClient).NotTo(BeNil())
	k8sClient = asWebhook{k8sClient}
	// chorister runs in this namespace, so it is there before anything else.
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cho-system"}})).To(Succeed())
})

// newAPIServer returns an API server of our kinds that isn't running yet.
func newAPIServer() *envtest.Environment {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases"), filepath.Join("testdata", "crds")},
		ErrorIfCRDPathMissing: true,
		// On a busy machine it takes more than the 20 and 10 seconds that it gets otherwise.
		ControlPlaneStartTimeout: 2 * time.Minute, ControlPlaneStopTimeout: time.Minute,
	}
	env.CRDInstallOptions.MaxTime = time.Minute
	// Retrieve the first found binary directory to allow running tests from IDEs
	if getFirstFoundEnvTestBinaryDir() != "" {
		env.BinaryAssetsDirectory = getFirstFoundEnvTestBinaryDir()
	}
	// It needn't wait for the disk: nobody needs the data after a power cut.
	env.ControlPlane.Etcd = &envtest.Etcd{}
	env.ControlPlane.Etcd.Configure().Append("unsafe-no-fsync")
	return env
}

// nextSecond waits until the clock shows another second. The API keeps times in whole seconds.
func nextSecond() {
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 10*time.Millisecond)))
}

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
	basePath := filepath.Join("..", "..", "bin", "k8s")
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

// deleteCluster deletes a cluster that a test reconciled, which has a finalizer then.
func deleteCluster(cluster *choristerv1alpha1.ChoCluster) {
	GinkgoHelper()
	// If it stays, the next test that asks where the monitoring stack is finds the one of this test.
	Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster); err != nil {
			return client.IgnoreNotFound(err)
		}
		cluster.Finalizers = nil
		return client.IgnoreNotFound(k8sClient.Update(ctx, cluster))
	})).To(Succeed())
	Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cluster))).To(Succeed())
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(MatchError(apierrors.IsNotFound, "IsNotFound"))
}

// digestOf is the digest that the tests' stand-in for a registry gives an image.
func digestOf(image string) string {
	sum := sha256.Sum256([]byte(image))
	return "@sha256:" + hex.EncodeToString(sum[:])
}

func init() {
	resolveImage = func(_ context.Context, image string, _ []registry.Credentials) (string, error) {
		return image + digestOf(image), nil
	}
}

// memberWith makes sure that identity has role for pr, and that this is on record.
func memberWith(role, identity string, pr *choristerv1alpha1.ChoPromotionRequest) *choristerv1alpha1.ChoDomainMembership {
	ctx := context.Background()
	id := sha256.Sum256([]byte(role + identity + pr.Spec.Application + pr.Spec.Domain))
	m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Namespace: pr.Namespace, Name: "member-" + hex.EncodeToString(id[:5])},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: pr.Spec.Application, Domain: pr.Spec.Domain, Identity: identity, Role: role}}
	ExpectWithOffset(2, client.IgnoreAlreadyExists(k8sClient.Create(ctx, m))).To(Succeed())
	ExpectWithOffset(2, k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
	m.Status.Phase, m.Status.Audited = membershipActive, &choristerv1alpha1.AuditedState{Revision: 1, Generation: m.Generation}
	ExpectWithOffset(2, k8sClient.Status().Update(ctx, m)).To(Succeed())
	return m
}

// decided puts the seals of the webhook on the decisions in pr, which these tests write
// without one, and gives the approvers the roles they name.
func decided(pr *choristerv1alpha1.ChoPromotionRequest) *choristerv1alpha1.ChoPromotionRequest {
	for i, a := range pr.Status.Approvals {
		memberWith(a.Role, a.Approver, pr)
		ExpectWithOffset(1, approval.Seal(context.Background(), k8sClient, pr, &pr.Status.Approvals[i])).To(Succeed())
	}
	if pr.Status.Rejection != nil {
		approval.SealRejection(pr)
	}
	return pr
}

// approved puts all in force that app declares now, as if a second person had approved it: what an
// application opens in production stays closed until then. For tests about something else: they
// call it after each change of the spec that opens a way. How an approval comes about, and that
// nothing opens without one, is in internal/webhook/v1alpha1/openings_test.go.
func approved(app *choristerv1alpha1.ChoApplication) { approvedIn(k8sClient, app) }

func approvedIn(c client.Client, app *choristerv1alpha1.ChoApplication) {
	GinkgoHelper()
	others := &choristerv1alpha1.ChoApplicationList{}
	Expect(c.List(ctx, others, client.InNamespace(app.Namespace))).To(Succeed())
	in := &choristerv1alpha1.InForce{Generation: app.Generation, Others: opening.Others(app, others.Items)}
	content := opening.AllOf(app)
	content.Others = map[string]string{}
	for _, other := range in.Others {
		content.Others[other.Name] = other.UID
	}
	in.Spec = content.Text()
	Expect(opening.Seal(app, in)).To(Succeed())
	live := &choristerv1alpha1.ChoApplication{}
	Expect(c.Get(ctx, client.ObjectKeyFromObject(app), live)).To(Succeed())
	Expect(live.Generation).To(Equal(app.Generation), "save the spec first")
	before := live.DeepCopy()
	live.Status.InForce = in
	Expect(c.Status().Patch(ctx, live, client.MergeFrom(before))).To(Succeed()) // The controllers may run and write too.
	app.Status.InForce, app.ResourceVersion = in, live.ResourceVersion

	// Whoever approved a link with app before app was there does it again now, as chorister asks them to.
	for i := range others.Items {
		other := &others.Items[i]
		if other.Name == app.Name || !opening.Names(other, app.Name) || other.Status.InForce == nil || other.Status.InForce.Generation != other.Generation {
			continue
		}
		if content, err := opening.Parse(other.Status.InForce.Spec); err == nil && content.Others[app.Name] != string(app.UID) {
			approvedIn(c, other)
		}
	}
}

// asWebhook does with each change of an application what chorister's webhook does, which these tests don't
// have: it notes what is kept of what was approved. Without that note chorister takes the strictest rules.
// Of a membership, it notes who wrote it, and of a promotion request, who asked. A sandbox namespace gets the
// labels that go with its owner.
type asWebhook struct{ client.Client }

func (c asWebhook) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if ns, ok := obj.(*corev1.Namespace); ok {
		// The controller of a sandbox writes the labels in one step with the owner. See madeByChorister.
		production, sandbox, _ := strings.Cut(ns.Name, "-sandbox-")
		if dash := strings.LastIndex(production, "-"); dash > 0 && ns.Annotations[ownership.Annotation] == "ChoSandbox/default/"+ns.Name && ns.Labels[labelDomain] == "" {
			metav1.SetMetaDataLabel(&ns.ObjectMeta, labelApplication, production[:dash])
			metav1.SetMetaDataLabel(&ns.ObjectMeta, labelDomain, production[dash+1:])
			metav1.SetMetaDataLabel(&ns.ObjectMeta, labelSandbox, sandbox)
		}
	}
	if m, ok := obj.(*choristerv1alpha1.ChoDomainMembership); ok {
		after := m.DeepCopy()
		after.Generation = 1
		metav1.SetMetaDataAnnotation(&m.ObjectMeta, approval.WrittenAnnotation, approval.WrittenNote(nil, after, "granter@example.com"))
	}
	if pr, ok := obj.(*choristerv1alpha1.ChoPromotionRequest); ok {
		metav1.SetMetaDataAnnotation(&pr.ObjectMeta, approval.AskedAnnotation, approval.AskedNote(pr, pr.Spec.RequestedBy))
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c asWebhook) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if m, ok := obj.(*choristerv1alpha1.ChoDomainMembership); ok {
		before, after := &choristerv1alpha1.ChoDomainMembership{}, m.DeepCopy()
		if c.Get(ctx, client.ObjectKeyFromObject(m), before) == nil && !equality.Semantic.DeepEqual(before.Spec, m.Spec) {
			after.Generation = before.Generation + 1
			metav1.SetMetaDataAnnotation(&m.ObjectMeta, approval.WrittenAnnotation, approval.WrittenNote(before, after, "granter@example.com"))
		}
	}
	app, ok := obj.(*choristerv1alpha1.ChoApplication)
	before, after := &choristerv1alpha1.ChoApplication{}, app.DeepCopy()
	if ok && c.Get(ctx, client.ObjectKeyFromObject(app), before) == nil && c.Client.Update(ctx, after, client.DryRunAll) == nil { // This one has the defaults.
		note := before.Annotations[opening.Annotation]
		if !equality.Semantic.DeepEqual(before.Spec, after.Spec) {
			after.Generation = before.Generation + 1
			note = opening.Note(before, after, "somebody@example.com")
		}
		if note != "" {
			metav1.SetMetaDataAnnotation(&app.ObjectMeta, opening.Annotation, note)
		}
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c asWebhook) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	app, ok := obj.(*choristerv1alpha1.ChoApplication)
	before := &choristerv1alpha1.ChoApplication{}
	ok = ok && c.Get(ctx, client.ObjectKeyFromObject(app), before) == nil
	if err := c.Client.Patch(ctx, obj, patch, opts...); err != nil || !ok || equality.Semantic.DeepEqual(before.Spec, app.Spec) {
		return err
	}
	saved := app.DeepCopy()
	metav1.SetMetaDataAnnotation(&app.ObjectMeta, opening.Annotation, opening.Note(before, app, "somebody@example.com"))
	return c.Client.Patch(ctx, app, client.MergeFrom(saved), opts...)
}
