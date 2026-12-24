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
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
)

// nodeConfig returns a function that asks the kubelet of a node for its settings.
func nodeConfig(kube kubernetes.Interface) func(context.Context, string) ([]byte, error) {
	return func(ctx context.Context, node string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return kube.CoreV1().RESTClient().Get().Resource("nodes").Name(node).SubResource("proxy").Suffix("configz").DoRaw(ctx)
	}
}

// checkDNS finds out how pods look up names and says so. The network policies allow only
// what the ChoCluster names, so a new one gets what is found. One that exists stays as it is.
func (i *installer) checkDNS(ctx context.Context) error {
	cluster, err := i.cluster(ctx)
	if err != nil {
		return err
	}
	now := compiler.UsualDNS()
	if cluster != nil && cluster.Spec.DNS != nil {
		now = compiler.DNSOrUsual(*cluster.Spec.DNS)
	}
	found, problems, err := i.findDNS(ctx, now)
	if err != nil {
		return fmt.Errorf("find out how the cluster looks up names: %w", err)
	}
	i.say("DNS: %s", describeDNS(found))
	for _, problem := range problems {
		i.say("DNS: %s", problem)
	}
	switch {
	case reflect.DeepEqual(found, now):
	case cluster != nil:
		setting, err := json.Marshal(map[string]any{"spec": map[string]any{"dns": found}})
		if err != nil {
			return err
		}
		i.say("DNS: the ChoCluster %s says something else: %s. Setup doesn't change it. If domains can't look up names:",
			cluster.Name, describeDNS(now))
		i.say("    kubectl patch chocluster %s --type merge -p '%s'", cluster.Name, setting)
	default:
		i.dns = &found
	}
	return nil
}

func describeDNS(dns choristerv1alpha1.DNSSpec) string {
	servers := make([]string, 0, len(dns.Servers))
	for _, s := range dns.Servers {
		servers = append(servers, fmt.Sprintf("port %d of the pods %s in %s", s.Port, labels.FormatLabels(s.PodLabels),
			s.Namespace))
	}
	return fmt.Sprintf("names of the cluster end in %s, and %s answers", dns.ClusterDomain, strings.Join(servers, " or "))
}

// findDNS asks a node where it sends the pods with their questions, and looks for the pods
// behind that address. What it can't find out stays as in now, and problems says so.
func (i *installer) findDNS(ctx context.Context, now choristerv1alpha1.DNSSpec) (
	found choristerv1alpha1.DNSSpec, problems []string, err error,
) {
	found = now
	nodes := &corev1.NodeList{}
	if err := i.List(ctx, nodes); err != nil {
		return found, nil, err
	}
	var kubelet struct {
		Config struct {
			ClusterDomain string   `json:"clusterDomain"`
			ClusterDNS    []string `json:"clusterDNS"`
		} `json:"kubeletconfig"`
	}
	why := "the cluster has no nodes"
	for n := range nodes.Items[:min(len(nodes.Items), 3)] {
		name := nodes.Items[n].Name
		data, err := i.nodeConfig(ctx, name)
		if err == nil {
			err = json.Unmarshal(data, &kubelet)
		}
		if err == nil && kubelet.Config.ClusterDomain != "" {
			why = ""
			break
		}
		why = fmt.Sprintf("node %s doesn't tell its settings", name)
		if err != nil {
			why += fmt.Sprintf(" (%v)", err)
		}
	}
	if why == "" {
		found.ClusterDomain = strings.TrimSuffix(kubelet.Config.ClusterDomain, ".")
	} else {
		problems = append(problems, fmt.Sprintf("setup couldn't find out what names of the cluster end in, because %s. It "+
			"assumes %s", why, now.ClusterDomain))
	}

	services := &corev1.ServiceList{}
	if err := i.List(ctx, services); err != nil {
		return found, nil, err
	}
	service := func(is func(*corev1.Service) bool) *corev1.Service {
		if n := slices.IndexFunc(services.Items, func(s corev1.Service) bool { return is(&s) }); n >= 0 {
			return &services.Items[n]
		}
		return nil
	}
	asked := service(func(s *corev1.Service) bool {
		return slices.ContainsFunc(s.Spec.ClusterIPs, func(ip string) bool {
			return slices.Contains(kubelet.Config.ClusterDNS, ip)
		})
	})
	if asked == nil { // A cache on the node, or nobody told.
		asked = service(func(s *corev1.Service) bool {
			return s.Namespace == "kube-system" && s.Name == "kube-dns" ||
				s.Namespace == "openshift-dns" && s.Name == "dns-default"
		})
	}
	if asked == nil || len(asked.Spec.Selector) == 0 {
		return found, append(problems, "setup couldn't find the pods that answer. If the above is wrong, domains can't look "+
			"up names. Then set spec.dns of the ChoCluster"), nil
	}
	port, err := i.dnsPort(ctx, asked)
	if err != nil {
		return found, nil, err
	}
	found.Servers = []choristerv1alpha1.DNSServer{{Namespace: asked.Namespace, PodLabels: asked.Spec.Selector, Port: port}}

	caches := &corev1.PodList{}
	cache := choristerv1alpha1.DNSServer{Namespace: "kube-system",
		PodLabels: map[string]string{"k8s-app": "node-local-dns"}, Port: 53}
	if err := i.List(ctx, caches, client.InNamespace(cache.Namespace),
		client.MatchingLabels(cache.PodLabels)); err != nil {
		return found, nil, err
	}
	if slices.ContainsFunc(caches.Items, func(p corev1.Pod) bool { return !p.Spec.HostNetwork }) {
		found.Servers = append(found.Servers, cache)
	}
	at := ""
	if n := slices.IndexFunc(kubelet.Config.ClusterDNS, onNode); n >= 0 {
		at = ", at " + kubelet.Config.ClusterDNS[n]
	}
	// Such a cache can also answer at the address of the DNS service. The node doesn't say so.
	if at != "" || slices.ContainsFunc(caches.Items, func(p corev1.Pod) bool { return p.Spec.HostNetwork }) {
		problems = append(problems, "there is a cache on the network of the nodes"+at+". Domains can't ask it: for a "+
			"network policy it is the node itself, with everything that runs there, "+
			"so chorister doesn't open it. Run the cache as pods with a network of their own, as in "+
			"https://docs.cilium.io/en/stable/network/kubernetes/local-redirect-policy/#node-local-dns-cache")
	}
	return found, problems, nil
}

// onNode tells whether an address exists only on the node itself.
func onNode(address string) bool {
	ip, err := netip.ParseAddr(address)
	return err == nil && ip.IsLinkLocalUnicast()
}

// dnsPort returns the port on which the pods of a DNS service listen. Policies see that one,
// and not the one of the service.
func (i *installer) dnsPort(ctx context.Context, service *corev1.Service) (int32, error) {
	n := slices.IndexFunc(service.Spec.Ports, func(p corev1.ServicePort) bool {
		return p.Port == 53 && p.Protocol == corev1.ProtocolUDP
	})
	if n < 0 {
		return 53, nil
	}
	port := service.Spec.Ports[n]
	if port.TargetPort.Type == intstr.Int && port.TargetPort.IntVal > 0 {
		return port.TargetPort.IntVal, nil
	}
	endpoints := &discoveryv1.EndpointSliceList{}
	if err := i.List(ctx, endpoints, client.InNamespace(service.Namespace),
		client.MatchingLabels{discoveryv1.LabelServiceName: service.Name}); err != nil {
		return 0, err
	}
	for _, slice := range endpoints.Items {
		for _, p := range slice.Ports {
			if p.Name != nil && *p.Name == port.Name && p.Port != nil {
				return *p.Port, nil
			}
		}
	}
	return 53, nil
}
