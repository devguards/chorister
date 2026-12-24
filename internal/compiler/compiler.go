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

// Package compiler transforms chorister CRD specs into Kubernetes manifests.
package compiler

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var (
	gatewayGVK                = schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "Gateway"}
	httpRouteGVK              = schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "HTTPRoute"}
	ciliumNetworkPolicyGVK    = schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"}
	tetragonTracingPolicyGVK  = schema.GroupVersionKind{Group: "cilium.io", Version: "v1alpha1", Kind: "TracingPolicyNamespaced"}
	certManagerCertificateGVK = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "Certificate"}
	kroRGDGVK                 = schema.GroupVersionKind{Group: "kro.run", Version: "v1alpha1", Kind: "ResourceGraphDefinition"}
)

// CompileIngressCiliumPolicy lets the gateway in, on the port and pods of the service that
// the route of the ChoNetwork leads to. "ingress" is the name Cilium gives its gateway.
// A plain NetworkPolicy can't name it: the gateway isn't a pod and has no namespace.
func CompileIngressCiliumPolicy(network *choristerv1alpha1.ChoNetwork) *unstructured.Unstructured {
	policy := newUnstructured(ciliumNetworkPolicyGVK, network.Namespace, network.Name+"-ingress")
	policy.Object["spec"] = map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": network.Name}},
		"ingress": []any{map[string]any{
			"fromEntities": []any{"ingress"},
			"toPorts": []any{map[string]any{
				"ports": []any{map[string]any{"port": strconv.Itoa(network.Spec.Ingress.Port), "protocol": "TCP"}},
			}},
		}},
	}
	return policy
}

// PublicPaths returns the paths of an ingress that chorister publishes: those declared
// open to everybody. Nothing checks tokens, claims or signatures yet, so a path that asks
// for one stays off the gateway. That also goes for an open path with a wildcard, because
// it can cover one that asks for a login.
func PublicPaths(ingress *choristerv1alpha1.NetworkIngressSpec) []string {
	open := func(route choristerv1alpha1.NetworkRouteSpec) bool {
		return route.Auth == "none" && !route.HMAC && len(route.Claims) == 0
	}
	var paths []string
	for _, route := range ingress.Routes {
		if open(route) && plainPath.MatchString(route.Path) && path.Clean(route.Path) == route.Path &&
			!slices.ContainsFunc(ingress.Routes, func(other choristerv1alpha1.NetworkRouteSpec) bool {
				return other.Path == route.Path && !open(other)
			}) {
			paths = append(paths, route.Path)
		}
	}
	return paths
}

var plainPath = regexp.MustCompile(`^/[-/A-Za-z0-9_.~]*$`)

// CompileIngressHTTPRoute leads the public paths of a ChoNetwork, and only them, from the
// gateway to the service with its name.
func CompileIngressHTTPRoute(network *choristerv1alpha1.ChoNetwork) *unstructured.Unstructured {
	route := newUnstructured(httpRouteGVK, network.Namespace, network.Name+"-ingress")
	paths := PublicPaths(network.Spec.Ingress)
	matches := make([]any, 0, len(paths))
	for _, public := range paths {
		matches = append(matches, map[string]any{"path": map[string]any{"type": "Exact", "value": public}})
	}
	route.Object["spec"] = map[string]any{
		"parentRefs": []any{
			map[string]any{"name": GatewayName},
		},
		"hostnames": []any{publicHost(network.Spec.Application, network.Spec.Domain)},
		"rules": []any{
			map[string]any{
				"matches": matches,
				"backendRefs": []any{
					map[string]any{
						"name": network.Name,
						"port": int64(network.Spec.Ingress.Port), // An int can't be copied by DeepCopy.
					},
				},
			},
		},
	}
	return route
}

// GatewayName is the name of the way in from the internet to a domain, in its namespace.
const GatewayName = "chorister-internet-gateway"

func publicHost(app, domain string) string {
	return fmt.Sprintf("%s-%s.chorister.internal", app, domain)
}

// CompileGateway returns the gateway that the routes of a domain refer to. It opens nothing
// by itself: that takes a route, and only those in its own namespace count. What it carries
// isn't encrypted, which is one more reason to keep paths with a login off it. The defaults
// of the API server are spelled out, so that the result can be compared.
func CompileGateway(app, domain, class string) *unstructured.Unstructured {
	gateway := newUnstructured(gatewayGVK, app+"-"+domain, GatewayName)
	gateway.Object["spec"] = map[string]any{
		"gatewayClassName": class,
		"listeners": []any{map[string]any{
			"name": "http", "port": int64(80), "protocol": "HTTP", "hostname": publicHost(app, domain),
			"allowedRoutes": map[string]any{
				"namespaces": map[string]any{"from": "Same"},
				"kinds":      []any{map[string]any{"group": httpRouteGVK.Group, "kind": httpRouteGVK.Kind}},
			},
		}},
	}
	return gateway
}

// CompileEgressCiliumPolicy lets a domain out to the hosts it names, on the ports that the
// application approved for each. Hosts nobody approved are left out. Without any other it
// returns nil.
func CompileEgressCiliumPolicy(network *choristerv1alpha1.ChoNetwork, approved []choristerv1alpha1.EgressTarget) *unstructured.Unstructured {
	rules := compileEgressRules(network.Spec.Egress.Allowlist, approved)
	if rules == nil {
		return nil
	}
	policy := newUnstructured(ciliumNetworkPolicyGVK, network.Namespace, network.Name+"-egress")
	policy.Object["spec"] = map[string]any{
		"endpointSelector": map[string]any{
			"matchLabels": map[string]any{
				"chorister.dev/application": network.Spec.Application,
				"chorister.dev/domain":      network.Spec.Domain,
			},
		},
		"egress": rules,
	}
	return policy
}

func newUnstructured(gvk schema.GroupVersionKind, namespace, name string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(gvk)
	obj.SetNamespace(namespace)
	obj.SetName(name)
	return obj
}

// CompileTetragonTracingPolicy generates the policy that makes Tetragon log what the
// pods of a restricted domain or a regulated application run and which password files
// they open. It is the kind that lives in a namespace and covers the pods there. The
// plain TracingPolicy has no namespace, so applications would overwrite each other's.
func CompileTetragonTracingPolicy(app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec) *unstructured.Unstructured {
	policy := newUnstructured(tetragonTracingPolicyGVK, app.Name+"-"+domain.Name, domain.Name+"-runtime-tracing")
	policy.SetLabels(map[string]string{
		"chorister.dev/application": app.Name,
		"chorister.dev/domain":      domain.Name,
		"chorister.dev/component":   "runtime-security",
	})
	policy.Object["spec"] = map[string]any{
		"kprobes": []any{
			map[string]any{
				"call":    "sys_execve",
				"syscall": true,
				"args":    []any{map[string]any{"index": int64(0), "type": "string"}},
			},
			map[string]any{
				"call":    "sys_openat",
				"syscall": true,
				"args":    []any{map[string]any{"index": int64(1), "type": "string"}},
				"selectors": []any{map[string]any{
					"matchArgs": []any{map[string]any{
						"index":    int64(1),
						"operator": "Prefix",
						"values":   []any{"/etc/shadow", "/etc/passwd"},
					}},
				}},
			},
		},
	}
	return policy
}

// CompileCertManagerCertificate generates a cert-manager Certificate for a domain.
func CompileCertManagerCertificate(app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec) *unstructured.Unstructured {
	nsName := fmt.Sprintf("%s-%s", app.Name, domain.Name)
	certName := fmt.Sprintf("%s-tls", domain.Name)

	cert := &unstructured.Unstructured{}
	cert.SetGroupVersionKind(certManagerCertificateGVK)
	cert.SetNamespace(nsName)
	cert.SetName(certName)
	cert.SetLabels(map[string]string{
		"chorister.dev/application": app.Name,
		"chorister.dev/domain":      domain.Name,
	})

	cert.Object["spec"] = map[string]any{
		"secretName": fmt.Sprintf("%s-tls-secret", domain.Name),
		"issuerRef": map[string]any{
			"name":  "chorister-cluster-issuer",
			"kind":  "ClusterIssuer",
			"group": "cert-manager.io",
		},
		"dnsNames": []any{
			fmt.Sprintf("%s-%s.chorister.internal", app.Name, domain.Name),
			fmt.Sprintf("*.%s-%s.chorister.internal", app.Name, domain.Name),
		},
	}

	return cert
}

// compileEgressRules lets a domain look up the hosts and connect to them. Cilium only
// knows the addresses of a host from the answers it has seen pass by.
func compileEgressRules(hosts []string, approved []choristerv1alpha1.EgressTarget) []any {
	var names, connect []any
	for _, host := range hosts {
		var ports []any
		for _, target := range approved {
			if target.Host == host {
				ports = append(ports, map[string]any{"port": strconv.Itoa(target.Port), "protocol": "TCP"})
			}
		}
		if ports == nil {
			continue
		}
		name := map[string]any{"matchName": host}
		names = append(names, name)
		connect = append(connect, map[string]any{
			"toFQDNs": []any{name},
			"toPorts": []any{map[string]any{"ports": ports}},
		})
	}
	if names == nil {
		return nil
	}
	return append([]any{dnsRule(names)}, connect...)
}

// CompileObjectStorageRGD generates a kro ResourceGraphDefinition that provisions
// an S3-compatible bucket (via Crossplane or ACK) and exposes endpoint/credentials
// to consuming workloads.
func CompileObjectStorageRGD(storage *choristerv1alpha1.ChoStorage) *unstructured.Unstructured {
	rgd := newUnstructured(kroRGDGVK, storage.Namespace, storage.Name+"-object-storage")
	rgd.SetLabels(map[string]string{
		"chorister.dev/application": storage.Spec.Application,
		"chorister.dev/domain":      storage.Spec.Domain,
		"chorister.dev/variant":     "object",
	})

	sizeStr := "10Gi"
	if storage.Spec.Size != nil {
		sizeStr = storage.Spec.Size.String()
	}

	backend := storage.Spec.ObjectBackend
	if backend == "" {
		backend = "s3"
	}

	rgd.Object["spec"] = map[string]any{
		"schema": map[string]any{
			"apiVersion": "v1alpha1",
			"kind":       "ObjectStorageClaim",
			"spec": map[string]any{
				"backend": backend,
				"size":    sizeStr,
				"application": map[string]any{
					"name":   storage.Spec.Application,
					"domain": storage.Spec.Domain,
				},
			},
			"status": map[string]any{
				"endpoint":             "",
				"bucketName":           "",
				"credentialsSecretRef": "",
			},
		},
		"resources": []any{
			map[string]any{
				"id": "bucket",
				"template": map[string]any{
					"apiVersion": crossplaneAPIVersion(backend),
					"kind":       crossplaneKind(backend),
					"metadata": map[string]any{
						"name": fmt.Sprintf("%s-%s-%s", storage.Spec.Application, storage.Spec.Domain, storage.Name),
					},
					"spec": map[string]any{
						"forProvider": map[string]any{
							"region": "us-east-1",
						},
					},
				},
			},
		},
	}

	return rgd
}

func crossplaneAPIVersion(backend string) string {
	switch backend {
	case "gcs":
		return "storage.gcp.upbound.io/v1beta1"
	case "azure":
		return "storage.azure.upbound.io/v1beta1"
	default:
		return "s3.aws.upbound.io/v1beta1"
	}
}

func crossplaneKind(backend string) string {
	switch backend {
	case "gcs":
		return "Bucket"
	case "azure":
		return "Account"
	default:
		return "Bucket"
	}
}
