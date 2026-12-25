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
	"cmp"
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// UsualDNS is how most clusters look up names.
func UsualDNS() choristerv1alpha1.DNSSpec {
	return choristerv1alpha1.DNSSpec{
		ClusterDomain: "cluster.local",
		Servers:       []choristerv1alpha1.DNSServer{{Namespace: "kube-system", PodLabels: map[string]string{"k8s-app": "kube-dns"}, Port: 53}},
	}
}

// ClusterDNS returns how the cluster looks up names according to its ChoCluster. What that
// doesn't say is as usual.
func ClusterDNS(ctx context.Context, c client.Reader) (choristerv1alpha1.DNSSpec, error) {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := c.List(ctx, clusters); err != nil {
		return choristerv1alpha1.DNSSpec{}, fmt.Errorf("read the DNS setting of the ChoCluster: %w", err)
	}
	for i := range clusters.Items {
		if dns := clusters.Items[i].Written().DNS; dns != nil {
			return DNSOrUsual(*dns), nil
		}
	}
	return UsualDNS(), nil
}

// DNSOrUsual fills in what a setting leaves out.
func DNSOrUsual(dns choristerv1alpha1.DNSSpec) choristerv1alpha1.DNSSpec {
	usual := UsualDNS()
	dns.ClusterDomain = cmp.Or(dns.ClusterDomain, usual.ClusterDomain)
	if len(dns.Servers) == 0 {
		dns.Servers = usual.Servers
	}
	return dns
}
