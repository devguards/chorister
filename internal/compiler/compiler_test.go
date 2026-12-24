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
	"reflect"
	"testing"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// ---------------------------------------------------------------------------
// 1A.1 — Compilation unit tests
// ---------------------------------------------------------------------------

// Skipped compiler tests for compute, database, queue, cache, and storage PVC
// were removed — those resources are handled by direct reconcilers, not the compiler.

// --- ChoNetwork compilation ---

// Only what is declared open to everybody reaches the gateway, and exactly that path.
func TestCompileNetwork_IngressHTTPRoute(t *testing.T) {
	network := &choristerv1alpha1.ChoNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "public-api", Namespace: "myapp-payments"},
		Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "myapp",
			Domain:      "payments",
			Ingress: &choristerv1alpha1.NetworkIngressSpec{
				From: "internet",
				Port: 443,
				Routes: []choristerv1alpha1.NetworkRouteSpec{
					{Path: "/healthz", Auth: "none"},
					{Path: "/api/*"},
					{Path: "/default"},
					{Path: "/all/*", Auth: "none"},                                     // Can cover a path that asks for a login.
					{Path: "/hook", Auth: "none", HMAC: true},                          // Nobody checks the signature.
					{Path: "/role", Auth: "none", Claims: map[string]string{"r": "a"}}, // Nor the claim.
					{Path: "/both", Auth: "none"}, {Path: "/both"},                     // Contradicts itself.
					{Path: "/a/../admin", Auth: "none"}, {Path: "/a//b", Auth: "none"}, // Another path in disguise.
					{Path: "/a%2fb", Auth: "none"}, {Path: "relative", Auth: "none"}, {Auth: "none"},
				},
			},
		},
	}
	route := CompileIngressHTTPRoute(network)
	if route.GetKind() != "HTTPRoute" || route.GetName() != "public-api-ingress" {
		t.Fatalf("unexpected route %s %s", route.GetKind(), route.GetName())
	}
	want := []any{map[string]any{
		"matches":     []any{map[string]any{"path": map[string]any{"type": "Exact", "value": "/healthz"}}},
		"backendRefs": []any{map[string]any{"name": "public-api", "port": int64(443)}},
	}}
	if got := getSpec(t, route)["rules"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The ports come from the approval, not from a guess, and nobody gets out to a host that
// isn't approved, not even with a question about its name.
func TestCompileNetwork_EgressCiliumPolicy(t *testing.T) {
	network := &choristerv1alpha1.ChoNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "external", Namespace: "myapp-payments"},
		Spec: choristerv1alpha1.ChoNetworkSpec{
			Application: "myapp",
			Domain:      "payments",
			Egress:      &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.stripe.com", "evil.example.com"}},
		},
	}
	policy := CompileEgressCiliumPolicy(network, []choristerv1alpha1.EgressTarget{
		{Host: "api.stripe.com", Port: 8443}, {Host: "unused.example.com", Port: 443}, {Host: "api.stripe.com", Port: 443},
	})
	name := map[string]any{"matchName": "api.stripe.com"}
	want := []any{dnsRule([]any{name}), map[string]any{
		"toFQDNs": []any{name},
		"toPorts": []any{map[string]any{"ports": []any{
			map[string]any{"port": "8443", "protocol": "TCP"}, map[string]any{"port": "443", "protocol": "TCP"},
		}}},
	}}
	if got := getSpec(t, policy)["egress"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if policy := CompileEgressCiliumPolicy(network, nil); policy != nil {
		t.Fatalf("nothing is approved, got %v", policy)
	}
}

// Only the gateway, only one port, only the pods of the service behind the route.
func TestCompileNetwork_IngressCiliumPolicy(t *testing.T) {
	policy := CompileIngressCiliumPolicy(&choristerv1alpha1.ChoNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "public-api", Namespace: "myapp-payments"},
		Spec:       choristerv1alpha1.ChoNetworkSpec{Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080}},
	})
	want := map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "public-api"}},
		"ingress": []any{map[string]any{
			"fromEntities": []any{"ingress"},
			"toPorts":      []any{map[string]any{"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}}}},
		}},
	}
	if got := getSpec(t, policy); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func getSpec(t *testing.T, obj *unstructured.Unstructured) map[string]any {
	t.Helper()
	spec, ok := obj.Object["spec"].(map[string]any)
	if !ok {
		t.Fatalf("expected spec map, got %T", obj.Object["spec"])
	}
	return spec
}

// ---------------------------------------------------------------------------
// Phase 15.2 — Tetragon TracingPolicy
// ---------------------------------------------------------------------------

func TestCompileTetragonTracingPolicy(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "secure-app"},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "regulated",
			},
			Domains: []choristerv1alpha1.DomainSpec{
				{Name: "vault", Sensitivity: "restricted"},
			},
		},
	}

	policy := CompileTetragonTracingPolicy(app, app.Spec.Domains[0])
	if policy == nil {
		t.Fatal("expected non-nil policy")
	}

	if policy.GetKind() != "TracingPolicyNamespaced" {
		t.Errorf("expected TracingPolicyNamespaced, got %s", policy.GetKind())
	}
	if policy.GetNamespace() != "secure-app-vault" {
		t.Errorf("expected namespace secure-app-vault, got %s", policy.GetNamespace())
	}
	if policy.GetName() != "vault-runtime-tracing" {
		t.Errorf("expected name vault-runtime-tracing, got %s", policy.GetName())
	}

	labels := policy.GetLabels()
	if labels["chorister.dev/component"] != "runtime-security" {
		t.Errorf("expected runtime-security label, got %s", labels["chorister.dev/component"])
	}

	spec := getSpec(t, policy)
	kprobes, ok := spec["kprobes"].([]any)
	if !ok || len(kprobes) < 2 {
		t.Fatalf("expected at least 2 kprobes, got %v", spec["kprobes"])
	}
}

// ---------------------------------------------------------------------------
// Phase 16.1 — cert-manager Certificate
// ---------------------------------------------------------------------------

func TestCompileCertManagerCertificate(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "secure-app"},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Domains: []choristerv1alpha1.DomainSpec{
				{Name: "api", Sensitivity: "confidential"},
			},
		},
	}

	cert := CompileCertManagerCertificate(app, app.Spec.Domains[0])
	if cert == nil {
		t.Fatal("expected non-nil certificate")
	}

	if cert.GetKind() != "Certificate" {
		t.Errorf("expected Certificate, got %s", cert.GetKind())
	}
	if cert.GetNamespace() != "secure-app-api" {
		t.Errorf("expected namespace secure-app-api, got %s", cert.GetNamespace())
	}
	if cert.GetName() != "api-tls" {
		t.Errorf("expected name api-tls, got %s", cert.GetName())
	}

	spec := getSpec(t, cert)
	if spec["secretName"] != "api-tls-secret" {
		t.Errorf("expected secretName api-tls-secret, got %v", spec["secretName"])
	}

	issuerRef, ok := spec["issuerRef"].(map[string]any)
	if !ok {
		t.Fatal("expected issuerRef map")
	}
	if issuerRef["name"] != "chorister-cluster-issuer" {
		t.Errorf("expected issuer name chorister-cluster-issuer, got %v", issuerRef["name"])
	}
	if issuerRef["kind"] != "ClusterIssuer" {
		t.Errorf("expected issuer kind ClusterIssuer, got %v", issuerRef["kind"])
	}

	dnsNames, ok := spec["dnsNames"].([]any)
	if !ok || len(dnsNames) != 2 {
		t.Fatalf("expected 2 DNS names, got %v", spec["dnsNames"])
	}
}

// ---------------------------------------------------------------------------
// H.2 / H.3 — Object storage kro RGD compilation
// ---------------------------------------------------------------------------

func TestCompileObjectStorageRGD_S3(t *testing.T) {
	size := resource.MustParse("50Gi")
	storage := &choristerv1alpha1.ChoStorage{
		ObjectMeta: metav1.ObjectMeta{Name: "media-bucket", Namespace: "myapp-media"},
		Spec: choristerv1alpha1.ChoStorageSpec{
			Application:   "myapp",
			Domain:        "media",
			Variant:       "object",
			ObjectBackend: "s3",
			Size:          &size,
		},
	}

	rgd := CompileObjectStorageRGD(storage)
	if rgd == nil {
		t.Fatal("expected non-nil RGD")
	}

	if rgd.GetKind() != "ResourceGraphDefinition" {
		t.Errorf("expected kind ResourceGraphDefinition, got %s", rgd.GetKind())
	}
	if rgd.GroupVersionKind().Group != "kro.run" {
		t.Errorf("expected group kro.run, got %s", rgd.GroupVersionKind().Group)
	}
	if rgd.GetName() != "media-bucket-object-storage" {
		t.Errorf("expected name media-bucket-object-storage, got %s", rgd.GetName())
	}
	if rgd.GetNamespace() != "myapp-media" {
		t.Errorf("expected namespace myapp-media, got %s", rgd.GetNamespace())
	}

	labels := rgd.GetLabels()
	if labels["chorister.dev/application"] != "myapp" {
		t.Errorf("expected application label myapp, got %s", labels["chorister.dev/application"])
	}
	if labels["chorister.dev/variant"] != "object" {
		t.Errorf("expected variant label object, got %s", labels["chorister.dev/variant"])
	}

	spec := getSpec(t, rgd)
	schemaField, ok := spec["schema"].(map[string]any)
	if !ok {
		t.Fatal("expected schema field in spec")
	}
	if schemaField["kind"] != "ObjectStorageClaim" {
		t.Errorf("expected schema kind ObjectStorageClaim, got %v", schemaField["kind"])
	}

	schemaSpec, ok := schemaField["spec"].(map[string]any)
	if !ok {
		t.Fatal("expected spec in schema")
	}
	if schemaSpec["backend"] != "s3" {
		t.Errorf("expected backend s3, got %v", schemaSpec["backend"])
	}
	if schemaSpec["size"] != "50Gi" {
		t.Errorf("expected size 50Gi, got %v", schemaSpec["size"])
	}

	resources, ok := spec["resources"].([]any)
	if !ok || len(resources) != 1 {
		t.Fatalf("expected 1 resource, got %v", spec["resources"])
	}
	res := resources[0].(map[string]any)
	if res["id"] != "bucket" {
		t.Errorf("expected resource id bucket, got %v", res["id"])
	}
	tmpl := res["template"].(map[string]any)
	if tmpl["apiVersion"] != "s3.aws.upbound.io/v1beta1" {
		t.Errorf("expected s3 apiVersion, got %v", tmpl["apiVersion"])
	}
	if tmpl["kind"] != "Bucket" {
		t.Errorf("expected Bucket kind, got %v", tmpl["kind"])
	}
}

func TestCompileObjectStorageRGD_GCS(t *testing.T) {
	size := resource.MustParse("100Gi")
	storage := &choristerv1alpha1.ChoStorage{
		ObjectMeta: metav1.ObjectMeta{Name: "assets-bucket", Namespace: "myapp-assets"},
		Spec: choristerv1alpha1.ChoStorageSpec{
			Application:   "myapp",
			Domain:        "assets",
			Variant:       "object",
			ObjectBackend: "gcs",
			Size:          &size,
		},
	}

	rgd := CompileObjectStorageRGD(storage)
	spec := getSpec(t, rgd)
	resources := spec["resources"].([]any)
	tmpl := resources[0].(map[string]any)["template"].(map[string]any)
	if tmpl["apiVersion"] != "storage.gcp.upbound.io/v1beta1" {
		t.Errorf("expected gcs apiVersion, got %v", tmpl["apiVersion"])
	}
}

func TestCompileObjectStorageRGD_DefaultSize(t *testing.T) {
	storage := &choristerv1alpha1.ChoStorage{
		ObjectMeta: metav1.ObjectMeta{Name: "no-size", Namespace: "myapp-data"},
		Spec: choristerv1alpha1.ChoStorageSpec{
			Application:   "myapp",
			Domain:        "data",
			Variant:       "object",
			ObjectBackend: "s3",
			// Size is nil — should default to 10Gi
		},
	}

	rgd := CompileObjectStorageRGD(storage)
	spec := getSpec(t, rgd)
	schemaSpec := spec["schema"].(map[string]any)["spec"].(map[string]any)
	if schemaSpec["size"] != "10Gi" {
		t.Errorf("expected default size 10Gi, got %v", schemaSpec["size"])
	}
}
