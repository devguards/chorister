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

package selfcheck

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/config/admission"
)

// LeadsElsewhere says how a Service differs from the one that leads to chorister, or nothing.
func LeadsElsewhere(want, have *corev1.Service) string {
	var differences []string
	differ := func(what, want, have string) {
		if want != have {
			differences = append(differences, fmt.Sprintf("%s %s instead of %s", what, have, want))
		}
	}
	ports := func(s *corev1.Service) string {
		all := make([]string, 0, len(s.Spec.Ports))
		for _, port := range s.Spec.Ports {
			all = append(all, fmt.Sprintf("%d to %s/%s", port.Port, port.TargetPort.String(), port.Protocol))
		}
		return strings.Join(all, ", ")
	}
	kind := func(t corev1.ServiceType) string {
		if t == "" {
			return string(corev1.ServiceTypeClusterIP)
		}
		return string(t)
	}
	differ("selector", labels.FormatLabels(want.Spec.Selector), labels.FormatLabels(have.Spec.Selector))
	differ("ports", ports(want), ports(have))
	differ("type", kind(want.Spec.Type), strings.TrimSpace(kind(have.Spec.Type)+" "+have.Spec.ExternalName))
	differ("addresses from outside", "none", strings.Join(append(slices.Clone(have.Spec.ExternalIPs), "none")[:max(1, len(have.Spec.ExternalIPs))], ", "))
	differ("pods that aren't ready", "left out", map[bool]string{false: "left out", true: "used"}[have.Spec.PublishNotReadyAddresses])
	if len(differences) == 0 {
		return ""
	}
	return "the Service " + have.Name + " led elsewhere: " + strings.Join(differences, ", ")
}

// FromKubernetes says whether an EndpointSlice says that Kubernetes made it for the Service. Anybody can write that.
func FromKubernetes(slice *discoveryv1.EndpointSlice) bool {
	return slice.Labels[discoveryv1.LabelManagedBy] == "endpointslice-controller.k8s.io"
}

// ForeignSlice says where an EndpointSlice leads that isn't chorister's.
func ForeignSlice(slice *discoveryv1.EndpointSlice) string {
	return "the EndpointSlice " + slice.Name + " led to " + LeadsTo(slice) + ", which isn't chorister"
}

// LeadsTo names the addresses of an EndpointSlice.
func LeadsTo(slice *discoveryv1.EndpointSlice) string {
	var all []string
	for _, endpoint := range slice.Endpoints {
		for _, address := range endpoint.Addresses {
			for _, port := range slice.Ports {
				if port.Port != nil {
					all = append(all, net.JoinHostPort(address, strconv.Itoa(int(*port.Port))))
				} else {
					all = append(all, address+" on every port")
				}
			}
		}
	}
	slices.Sort(all)
	if len(all) > 5 {
		all = append(all[:5], fmt.Sprintf("%d more", len(all)-5))
	}
	return strings.Join(append(all, "nothing")[:max(1, len(all))], ", ")
}

// WrongSlices returns the EndpointSlices of the Service that aren't those of Kubernetes for the pods of chorister.
// unsure says that Kubernetes may only be a little behind with one.
func WrongSlices(ctx context.Context, c client.Reader, service *corev1.Service) (wrong []*discoveryv1.EndpointSlice, unsure bool, _ error) {
	list := &discoveryv1.EndpointSliceList{}
	if err := c.List(ctx, list, client.InNamespace(service.Namespace), client.MatchingLabels{discoveryv1.LabelServiceName: service.Name}); err != nil {
		return nil, false, fmt.Errorf("list where the Service of the webhooks leads: %w", err)
	}
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(service.Namespace), client.MatchingLabels(service.Spec.Selector)); err != nil {
		return nil, false, fmt.Errorf("list the pods of chorister: %w", err)
	}
	own := map[string]bool{}
	for _, pod := range pods.Items {
		owner := metav1.GetControllerOf(&pod)
		if owner == nil || owner.Kind != "ReplicaSet" || !strings.HasPrefix(owner.Name, Account+"-") || pod.Spec.ServiceAccountName != Account {
			continue
		}
		for _, ip := range pod.Status.PodIPs {
			own[ip.IP] = true
		}
	}
	for i := range list.Items {
		slice := &list.Items[i]
		ours := FromKubernetes(slice) && !slices.ContainsFunc(slice.Endpoints, func(e discoveryv1.Endpoint) bool {
			return slices.ContainsFunc(e.Addresses, func(address string) bool { return !own[address] })
		}) && !slices.ContainsFunc(slice.Ports, func(p discoveryv1.EndpointPort) bool {
			return p.Port == nil || !slices.ContainsFunc(service.Spec.Ports, func(s corev1.ServicePort) bool { return s.TargetPort.IntVal == *p.Port })
		})
		if !ours {
			wrong, unsure = append(wrong, slice), unsure || FromKubernetes(slice)
		}
	}
	return wrong, unsure, nil
}

// ServiceProblems says what is wrong with the way to the webhooks now. It is for others who want to know; the
// controller also puts it right, and sees what was wrong for a moment.
func ServiceProblems(ctx context.Context, c client.Reader, namespace string) ([]string, error) {
	want, err := admission.WebhookService(namespace)
	if err != nil {
		return nil, err
	}
	have := &corev1.Service{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(want), have); errors.IsNotFound(err) {
		return []string{Missing(want)}, nil
	} else if err != nil {
		return nil, err
	}
	var problems []string
	if wrong := LeadsElsewhere(want, have); wrong != "" {
		problems = append(problems, wrong)
	}
	wrong, _, err := WrongSlices(ctx, c, want)
	for _, slice := range wrong {
		problems = append(problems, ForeignSlice(slice))
	}
	return problems, err
}

// Missing says that the Service isn't there.
func Missing(service *corev1.Service) string { return "the Service " + service.Name + " is missing" }
