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
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	apiversion "k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// The steps follow each other on one real API server. Nothing else runs there: no
// Deployment gets pods, so pretendController plays what the controller would do.
func TestSetup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server := &envtest.Environment{}
	cfg, err := server.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := server.Stop(); err != nil {
			t.Error(err)
		}
	}()
	cfg.QPS = -1
	scheme, err := newCLIScheme()
	if err != nil {
		t.Fatal(err)
	}
	if err := apiextensionsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	connect := func(cfg *rest.Config) client.Client {
		c, err := client.New(cfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := connect(cfg)
	withLogs := rest.CopyConfig(cfg)
	withLogs.Wrap(func(next http.RoundTripper) http.RoundTripper { return ciliumLog{next} })
	kube, err := kubernetes.NewForConfig(withLogs)
	if err != nil {
		t.Fatal(err)
	}
	poll, rollout := setupPoll, waitForRollout
	setupPoll, waitForRollout = 50*time.Millisecond, 2*time.Second
	defer func() { setupPoll, waitForRollout = poll, rollout }()

	const image = "example.com/chorister:v1"
	run := func(args ...string) string {
		t.Helper()
		out, err := executeCmdWithClientAndKube(c, kube, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	refused := func(c client.Client, why string, args ...string) {
		t.Helper()
		if out, err := executeCmdWithClientAndKube(c, kube, args...); err == nil || !strings.Contains(out+err.Error(), why) {
			t.Fatalf("%v: got %v, want %q\n%s", args, err, why, out)
		}
	}
	says := func(out string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("%q isn't in\n%s", want, out)
			}
		}
	}
	nothingInstalled := func() {
		t.Helper()
		err := c.Get(ctx, client.ObjectKey{Name: controlPlaneNamespace}, &corev1.Namespace{})
		if !apierrors.IsNotFound(err) {
			t.Fatalf("something was changed: %v", err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// change retries, because pretendController writes the status of the same objects.
	change := func(o client.Object, do func()) {
		t.Helper()
		must(retry.RetryOnConflict(retry.DefaultBackoff, func() error {
			if err := c.Get(ctx, client.ObjectKeyFromObject(o), o); err != nil {
				return err
			}
			do()
			return c.Update(ctx, o, client.FieldOwner("kubectl-edit"))
		}))
	}
	controller := func() *appsv1.Deployment {
		t.Helper()
		d := &appsv1.Deployment{}
		must(c.Get(ctx, client.ObjectKey{Namespace: controlPlaneNamespace, Name: controllerName}, d))
		return d
	}

	// Who can't, and where it can't.
	somebody := rest.CopyConfig(cfg)
	somebody.Impersonate = rest.ImpersonationConfig{UserName: "vic"}
	refused(connect(somebody), "isn't a cluster administrator", "setup", "--image", image)
	_, err = executeCmdWithClientAndKube(c, clusterOfVersion("v1.32.9"), "setup", "--image", image)
	if err == nil || !strings.Contains(err.Error(), "needs Kubernetes 1.33 or later, and this cluster runs v1.32.9") {
		t.Errorf("setup on an old Kubernetes: %v", err)
	}
	refused(c, "Cilium isn't installed", "setup", "--image", image)
	nothingInstalled()

	pretendCilium(t, cfg, c)
	must(c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "openshift-dns"}}))
	must(c.Create(ctx, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "openshift-dns", Name: "dns-default"},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"dns": "default"}, Ports: []corev1.ServicePort{{Port: 53, Protocol: corev1.ProtocolUDP,
				TargetPort: intstr.FromInt(5353)}}}}))
	refused(c, "which one to run: --image", "setup")
	says(run("setup", "--dry-run", "--image", image), "cilium works", "stackgres (optional)",
		"create Namespace cho-system", "create Deployment cho-system/"+controllerName, " 0 updated, 0 unchanged")
	nothingInstalled()

	// A controller that doesn't start.
	refused(c, "the controller doesn't run", "setup", "--image", image)
	if clusters := (&choristerv1alpha1.ChoClusterList{}); c.List(ctx, clusters) != nil || len(clusters.Items) > 0 {
		t.Error("there is a ChoCluster before there is a controller")
	}

	go pretendController(ctx, c, cfg.CAData)
	waitForRollout = 20 * time.Second
	says(run("setup", "--image", image), "Objects: 0 created, 0 updated", "created ChoCluster default",
		"its audit log takes events")
	if got := controller().Spec.Template.Spec.Containers[0].Image; got != image {
		t.Errorf("the controller has the image %s", got)
	}

	// What people configured stays.
	cluster := &choristerv1alpha1.ChoCluster{}
	must(c.Get(ctx, client.ObjectKey{Name: "default"}, cluster))
	if dns := cluster.Spec.DNS; dns == nil || len(dns.Servers) != 1 || dns.Servers[0].Namespace != "openshift-dns" ||
		dns.Servers[0].Port != 5353 {
		t.Errorf("the ChoCluster has the DNS setting %v", dns)
	}
	change(cluster, func() { cluster.Spec.GatewayClassName = "ours" })
	d := controller()
	replicas := int32(3)
	change(d, func() {
		d.Spec.Replicas = &replicas
		d.Spec.Template.Spec.Containers[0].Args = append(d.Spec.Template.Spec.Containers[0].Args, "--loki-url=http://ours")
	})
	out := run("setup")
	says(out, "Somebody set the replicas", "Somebody set the args", "Objects: 0 created, 0 updated")
	d = controller()
	args := strings.Join(d.Spec.Template.Spec.Containers[0].Args, " ")
	if *d.Spec.Replicas != 3 || !strings.Contains(args, "http://ours") {
		t.Errorf("setup changed what somebody set: %d replicas, %s", *d.Spec.Replicas, args)
	}
	must(c.Get(ctx, client.ObjectKey{Name: "default"}, cluster))
	if cluster.Spec.GatewayClassName != "ours" {
		t.Error("setup changed the ChoCluster")
	}
	webhooks := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	must(c.Get(ctx, client.ObjectKey{Name: "chorister-validating-webhook-configuration"}, webhooks))
	if len(webhooks.Webhooks[0].ClientConfig.CABundle) == 0 {
		t.Error("setup took the certificate out of the webhooks")
	}

	// The pod is ready, but the API server doesn't reach the webhooks.
	silent := &admissionregistrationv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "silent"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{{Name: "silent.chorister.dev",
			FailurePolicy:           ptr.To(admissionregistrationv1.Fail),
			SideEffects:             ptr.To(admissionregistrationv1.SideEffectClassNone),
			AdmissionReviewVersions: []string{"v1"},
			ClientConfig:            admissionregistrationv1.WebhookClientConfig{URL: ptr.To("https://127.0.0.1:1/")},
			Rules: []admissionregistrationv1.RuleWithOperations{{
				Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update},
				Rule: admissionregistrationv1.Rule{APIGroups: []string{"chorister.dev"}, APIVersions: []string{"*"},
					Resources: []string{"choclusters"}}}}}}}
	must(c.Create(ctx, silent))
	time.Sleep(time.Second) // until the API server knows it
	webhooksAnswer := waitForWebhooks
	waitForWebhooks = time.Second
	refused(c, "the webhooks don't answer: Internal error occurred: failed calling webhook", "setup")
	waitForWebhooks = webhooksAnswer
	must(c.Delete(ctx, silent))

	// The pod is ready, and the one before it still has the work. What the ChoCluster says is from that one.
	lease := &coordinationv1.Lease{}
	must(c.Get(ctx, client.ObjectKey{Namespace: controlPlaneNamespace, Name: "manager"}, lease))
	lease.Spec.HolderIdentity = ptr.To("before_1")
	must(c.Update(ctx, lease))
	auditLog := waitForAuditLog
	waitForAuditLog = time.Second
	refused(c, "the new version doesn't do its work, not after 1s: its pod is ready, but hasn't taken over the work",
		"setup")
	waitForAuditLog = auditLog
	lease.Spec.HolderIdentity = ptr.To("manager_1")
	must(c.Update(ctx, lease))

	// A Loki that doesn't start is no error, because it may have no disk. Setup says why, with the pod.
	noImage := "loki: pod loki-1: ImagePullBackOff: no such image"
	pretendedCluster.Store(&[]metav1.Condition{
		{Type: "AuditReady", Status: metav1.ConditionFalse, Reason: string(audit.StateStdout),
			Message: "No Loki has taken one", LastTransitionTime: metav1.Now()},
		{Type: "MonitoringRunning", Status: metav1.ConditionFalse, Reason: "NotRunning",
			Message: noImage, LastTransitionTime: metav1.Now()}})
	time.Sleep(200 * time.Millisecond) // until the pretended controller has written it
	waitForAuditLog = time.Second
	says(run("setup"), "Waiting for the audit log\n  "+noImage, "No Loki has taken one ("+noImage+"). To look again")
	waitForAuditLog = auditLog
	pretendedCluster.Store(nil)

	// Another change stops setup, and so does nothing before it.
	change(d, func() { d.Spec.Template.Spec.ServiceAccountName = "other" })
	policy := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
	policy.Name = "chorister-rights"
	must(c.Delete(ctx, policy))
	refused(c, ".spec.template.spec.serviceAccountName", "setup")
	if err := c.Get(ctx, client.ObjectKeyFromObject(policy), policy); !apierrors.IsNotFound(err) {
		t.Errorf("setup stopped after it had changed something: %v", err)
	}
	says(run("setup", "--dry-run", "--force"), "create ValidatingAdmissionPolicyBinding chorister-rights",
		"update Deployment cho-system/"+controllerName, "1 created, 1 updated")
	if controller().Spec.Template.Spec.ServiceAccountName != "other" {
		t.Error("a dry run changed the Deployment")
	}

	// Something an older version had.
	must(c.Apply(ctx, client.ApplyConfigurationFromUnstructured(oldRole()), client.FieldOwner(setupManager)))
	says(run("setup", "--force", "--image", "example.com/chorister:v2"), "1 created, 1 updated",
		"ClusterRole chorister-old")
	d = controller()
	if got := d.Spec.Template.Spec; *d.Spec.Replicas != 2 || got.ServiceAccountName != controllerName ||
		len(got.Containers[0].Args) != 3 || got.Containers[0].Image != "example.com/chorister:v2" {
		t.Errorf("--force left the Deployment as it was: %+v", d.Spec)
	}

	itself := rest.CopyConfig(cfg) // Nobody else may do the next things.
	itself.Impersonate = rest.ImpersonationConfig{UserName: "controller",
		Groups: []string{"system:masters", "system:serviceaccounts:cho-system"},
		Extra:  map[string][]string{"authentication.kubernetes.io/pod-name": {"a"}}}

	// The kinds of another version. Only the controller may change them, so setup waits for that.
	kind := &apiextensionsv1.CustomResourceDefinition{}
	must(c.Get(ctx, client.ObjectKey{Name: "choapplications.chorister.dev"}, kind))
	right := kind.Spec.DeepCopy()
	kind.Spec.Versions[0].AdditionalPrinterColumns = nil
	must(connect(itself).Update(ctx, kind))
	says(run("setup", "--dry-run"), " 1 updated",
		"left to the controller: CustomResourceDefinition choapplications.chorister.dev")
	waitForRollout = time.Second
	refused(c, "the controller didn't update its kinds and the admission policies: not after 1s: "+
		"CustomResourceDefinition choapplications.chorister.dev is not the one", "setup")
	waitForRollout = 20 * time.Second
	kind.Spec = *right
	must(connect(itself).Update(ctx, kind))
	says(run("setup"), " 0 updated")

	// A policy that somebody added to. The controller puts it right, and setup waits for that.
	volumes := &admissionregistrationv1.ValidatingAdmissionPolicy{}
	volumes.Name = "chorister-volumes"
	must(c.Get(ctx, client.ObjectKeyFromObject(volumes), volumes))
	shipped := volumes.Spec.DeepCopy()
	change(volumes, func() {
		volumes.Spec.MatchConditions = append(volumes.Spec.MatchConditions,
			admissionregistrationv1.MatchCondition{Name: "never", Expression: "false"})
	})
	says(run("setup", "--dry-run"), "left to the controller: ValidatingAdmissionPolicy chorister-volumes")
	waitForRollout = time.Second
	refused(c, "ValidatingAdmissionPolicy chorister-volumes is not the one", "setup")
	waitForRollout = 20 * time.Second
	change(volumes, func() { volumes.Spec = *shipped })
	says(run("setup"), " 0 updated")

	// Uninstall.
	app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}}, "", "essential")
	app.CreationTimestamp = metav1.Time{}
	must(c.Create(ctx, app))
	refused(c, "ChoApplication cho-system/shop", "uninstall", "--confirm")
	refused(c, "first: chorister admin evidence collect --app shop", "uninstall", "--confirm")
	// What is left of an application that is gone, next to one that is there. Nobody deletes the first with the
	// second, and a command for it mustn't take away what belongs to the second.
	must(c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team"}}))
	left := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: "gone-1", Namespace: "team"},
		Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "gone", Opens: []choristerv1alpha1.Opening{{Text: "x"}}}}
	member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "ada",
		Namespace: controlPlaneNamespace}, Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "shop",
		Domain: "pay", Identity: "ada@example.com", Role: "developer"}}
	must(c.Create(ctx, left))
	must(c.Create(ctx, member))
	const deletes = "chorister admin app delete shop --confirm\n" +
		"kubectl delete -n team choopeningrequest/gone-1"
	refused(c, deletes, "uninstall", "--confirm")
	_, err = executeCmdWithClientAndKube(c, kube, "uninstall", "--confirm")
	if err == nil || !strings.HasSuffix(err.Error(), deletes) {
		t.Errorf("uninstall says more than %q: %v", deletes, err)
	}
	must(c.Delete(ctx, left))
	must(c.Delete(ctx, member))
	must(c.Delete(ctx, app))
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay",
		Labels: map[string]string{"chorister.dev/application": "shop"}}}
	must(connect(itself).Create(ctx, namespace))
	refused(c, "Namespace shop-pay", "uninstall", "--confirm")
	refused(c, "chorister is in use", "uninstall", "--confirm")
	must(connect(itself).Delete(ctx, namespace)) // In envtest it stays like this for ever.
	refused(c, "is being deleted already", "uninstall", "--confirm")
	must(c.Get(ctx, client.ObjectKeyFromObject(namespace), namespace))
	delete(namespace.Labels, "chorister.dev/application") // Nobody finishes that here.
	must(connect(itself).Update(ctx, namespace))
	refused(c, "run it again with --confirm", "uninstall")
	refused(c, "chorister admin evidence collect --app <app> --loki-url http://localhost:3100", "uninstall")
	loki := lokitest.New(t)
	logger := audit.NewChainLogger(connect(itself), audit.NewLokiLogger(loki.URL))
	for _, action := range []string{audit.ActionApplicationDeleted, "ClusterDeleted"} {
		event := audit.Event{ID: action, Action: action, Actor: "ada@example.com", Resource: "ChoCluster/default"}
		if action == audit.ActionApplicationDeleted {
			event.Resource, event.Namespace, event.Application = "ChoApplication/shop", controlPlaneNamespace, "shop"
		}
		must(logger.Log(ctx, event))
	}
	controller()

	change(cluster, func() { cluster.Finalizers = []string{"chorister.dev/cluster-audit"} })
	waitForUninstall = time.Second
	refused(c, "doesn't write the end of the ChoCluster default into the audit log, not after 1s: Loki is gone",
		"uninstall", "--confirm")
	controller()
	change(cluster, func() { cluster.Finalizers = nil })
	waitForUninstall = 20 * time.Second
	says(run("uninstall", "--confirm"), "deleted ClusterRole chorister-old",
		"deleted CustomResourceDefinition choapplications.chorister.dev",
		"kubectl delete namespace cho-system cho-monitoring")
	must(c.Get(ctx, client.ObjectKey{Name: controlPlaneNamespace}, &corev1.Namespace{}))
	nothingLeft(t, c)

	// Evidence without chorister. A new client doesn't know the kinds any more.
	t.Setenv("CHORISTER_LOKI_URL", "")
	c = connect(cfg)
	bundle := filepath.Join(t.TempDir(), "bundle")
	collect := []string{"admin", "evidence", "collect", "--app", "shop", "--output", bundle}
	refused(c, "kubectl port-forward -n cho-monitoring svc/loki 3100:3100, then --loki-url", collect...)
	says(run(append(collect, "--loki-url", loki.URL)...), "The application was deleted at", "by ada@example.com (event 1)")
	says(run("admin", "evidence", "verify", bundle, "--allow-unknown-origin"), "the bundle of a deleted application")
	says(run("admin", "audit", "verify", "--loki-url", loki.URL), "2")
}

func nothingLeft(t *testing.T, c client.Client) {
	t.Helper()
	for _, list := range []client.ObjectList{
		&rbacv1.ClusterRoleBindingList{}, &rbacv1.ClusterRoleList{}, &apiextensionsv1.CustomResourceDefinitionList{},
		&admissionregistrationv1.ValidatingAdmissionPolicyList{},
		&admissionregistrationv1.ValidatingAdmissionPolicyBindingList{},
		&admissionregistrationv1.ValidatingWebhookConfigurationList{},
		&admissionregistrationv1.MutatingWebhookConfigurationList{},
		&appsv1.DeploymentList{}, &corev1.ServiceAccountList{}, &corev1.ServiceList{},
	} {
		if err := c.List(t.Context(), list); err != nil {
			t.Fatal(err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if name := item.(client.Object).GetName(); strings.Contains(name, "chorister") {
				t.Errorf("%T %s is still there", item, name)
			}
		}
	}
}

func clusterOfVersion(name string) kubernetes.Interface {
	cs := kubernetesfake.NewClientset()
	cs.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &apiversion.Info{GitVersion: name}
	return cs
}

func oldRole() *unstructured.Unstructured {
	role := &unstructured.Unstructured{}
	role.SetAPIVersion("rbac.authorization.k8s.io/v1")
	role.SetKind("ClusterRole")
	role.SetName("chorister-old")
	role.SetLabels(map[string]string{"app.kubernetes.io/name": "chorister"})
	return role
}

// ciliumLog answers for the log of the pretended agent, because no kubelet has one.
type ciliumLog struct{ http.RoundTripper }

func (c ciliumLog) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(r.URL.Path, "/pods/cilium/log") {
		return c.RoundTripper.RoundTrip(r)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader("msg=\"x\"\nmsg=\"  --enable-policy='default'\"\nmsg=\"x\"\n"))}, nil
}

// pretendCilium makes what the check of Cilium looks at.
func pretendCilium(t *testing.T, cfg *rest.Config, c client.Client) {
	t.Helper()
	kinds := make([]*apiextensionsv1.CustomResourceDefinition, 0, 2)
	for kind, plural := range map[string]string{
		"CiliumNetworkPolicy": "ciliumnetworkpolicies", "CiliumEndpoint": "ciliumendpoints",
	} {
		keep := true
		kinds = append(kinds, &apiextensionsv1.CustomResourceDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: plural + ".cilium.io"},
			Spec: apiextensionsv1.CustomResourceDefinitionSpec{
				Group: "cilium.io", Scope: apiextensionsv1.NamespaceScoped,
				Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: kind, Plural: plural},
				Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v2", Served: true, Storage: true,
					Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
						Type: "object", XPreserveUnknownFields: &keep}}}},
			},
		})
	}
	if _, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{CRDs: kinds}); err != nil {
		t.Fatal(err)
	}
	agent := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium",
			Labels: map[string]string{"k8s-app": "cilium"}},
		Spec: corev1.PodSpec{NodeName: "a", HostNetwork: true,
			Containers: []corev1.Container{{Name: "agent", Image: "cilium"}}},
	}
	for _, object := range []client.Object{
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "a"}}, agent,
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-config"},
			Data: map[string]string{"enable-policy": "default"}},
	} {
		if err := c.Create(context.Background(), object); err != nil {
			t.Fatal(err)
		}
	}
	agent.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := c.Status().Update(context.Background(), agent); err != nil {
		t.Fatal(err)
	}
}

// pretendedCluster has other conditions for the ChoCluster than that all is well.
var pretendedCluster atomic.Pointer[[]metav1.Condition]

// pretendController says that the Deployment runs and that Loki takes events, writes a
// certificate into the webhooks as the controller does, and has the API server not call them.
// When the Deployment is deleted it goes on for a second, and puts back what somebody deletes.
func pretendController(ctx context.Context, c client.Client, server []byte) {
	off := []admissionregistrationv1.MatchCondition{{Name: "off", Expression: "false"}}
	webhooks := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	for ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond)
		validating := &admissionregistrationv1.ValidatingWebhookConfiguration{}
		if c.Get(ctx, client.ObjectKey{Name: "chorister-validating-webhook-configuration"}, validating) == nil {
			for i := range validating.Webhooks {
				validating.Webhooks[i].ClientConfig.CABundle = server
				validating.Webhooks[i].MatchConditions = off
			}
			_ = c.Update(ctx, validating)
		}
		mutating := &admissionregistrationv1.MutatingWebhookConfiguration{}
		if c.Get(ctx, client.ObjectKey{Name: "chorister-mutating-webhook-configuration"}, mutating) == nil {
			for i := range mutating.Webhooks {
				mutating.Webhooks[i].MatchConditions = off
			}
			_ = c.Update(ctx, mutating)
		}
		d := &appsv1.Deployment{}
		err := c.Get(ctx, client.ObjectKey{Namespace: controlPlaneNamespace, Name: controllerName}, d)
		if apierrors.IsNotFound(err) && webhooks.Name != "" {
			for range 20 {
				time.Sleep(50 * time.Millisecond)
				webhooks.ResourceVersion, webhooks.UID = "", ""
				_ = c.Create(ctx, webhooks)
			}
			_ = c.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: controlPlaneNamespace, Name: "manager"}})
			webhooks = &admissionregistrationv1.ValidatingWebhookConfiguration{}
		}
		if err == nil {
			webhooks = validating
			n := *d.Spec.Replicas
			d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation,
				Replicas: n, UpdatedReplicas: n, ReadyReplicas: n, AvailableReplicas: n}
			_ = c.Status().Update(ctx, d)
			in := metav1.ObjectMeta{Namespace: controlPlaneNamespace, Name: "manager", Labels: d.Spec.Template.Labels}
			_ = c.Create(ctx, &corev1.Pod{ObjectMeta: in,
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "manager", Image: "a"}}}})
			_ = c.Create(ctx, &coordinationv1.Lease{ObjectMeta: in,
				Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("manager_1")}})
		}
		cluster := &choristerv1alpha1.ChoCluster{}
		if c.Get(ctx, client.ObjectKey{Name: "default"}, cluster) == nil {
			cluster.Status.Conditions = []metav1.Condition{{Type: "AuditReady", Status: metav1.ConditionTrue,
				Reason: string(audit.StateLoki), Message: "Loki is gone", LastTransitionTime: metav1.Now()}}
			if other := pretendedCluster.Load(); other != nil {
				cluster.Status.Conditions = *other
			}
			_ = c.Status().Update(ctx, cluster)
		}
	}
}
