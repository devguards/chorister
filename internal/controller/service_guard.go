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
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/chorister-dev/chorister/config/admission"
)

// behind is how long an EndpointSlice of Kubernetes may still name a pod of chorister that is gone, or one that
// a changed Service led to.
const behind = 3 * time.Second

// controllerDeployment is what the pods of chorister come from, and their ServiceAccount.
const controllerDeployment = "chorister-controller-manager"

// ServiceGuard watches the way from the API server to chorister's webhooks: the Service, and the
// EndpointSlices that say which addresses are behind it. It puts the Service back. An EndpointSlice of
// somebody else it only reports, like a network policy of somebody else: it can't know what that is for.
//
// Who leads the way elsewhere gets nothing through, because the API server trusts only chorister's certificate.
type ServiceGuard struct {
	// Client must not read from a cache.
	Client client.Client
	Cache  cache.Cache

	watch selfWatch
	wake  chan struct{}

	mu sync.Mutex
	// passed are the versions of the Service and of the EndpointSlices since the last look. Somebody can change
	// one and put it back before that.
	passed []client.Object

	// Only putBack uses these. judged are the last versions that were wrong and that it has seen already, uid is
	// that of the Service then.
	judged []string
	uid    types.UID
}

// NewServiceGuard returns one that the controller of the ChoCluster can ask.
func NewServiceGuard(c client.Client, from cache.Cache) *ServiceGuard {
	return &ServiceGuard{Client: c, Cache: from, watch: newSelfWatch(), wake: make(chan struct{}, 1)}
}

// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=list;watch

// Start looks whenever something happens to the Service or its EndpointSlices, and every minute.
func (g *ServiceGuard) Start(ctx context.Context) error {
	const what = "Service of the webhooks"
	service, err := admission.WebhookService(Namespace())
	if err != nil {
		return err
	}
	for _, kind := range []client.Object{&corev1.Service{}, &discoveryv1.EndpointSlice{}} {
		informer, err := g.Cache.GetInformer(ctx, kind)
		if err != nil {
			return fmt.Errorf("watch the %s: %w", what, err)
		}
		note := func(o any) {
			if gone, ok := o.(toolscache.DeletedFinalStateUnknown); ok {
				o = gone.Obj
			}
			if object, ok := o.(client.Object); ok && object.GetNamespace() == service.Namespace &&
				(object.GetName() == service.Name || object.GetLabels()[discoveryv1.LabelServiceName] == service.Name) {
				g.note(object)
			}
		}
		if _, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
			// Both, because an EndpointSlice can be taken away from the Service by its label.
			AddFunc: note, UpdateFunc: func(before, after any) { note(before); note(after) }, DeleteFunc: note,
		}); err != nil {
			return fmt.Errorf("watch the %s: %w", what, err)
		}
	}
	return whenever(ctx, g.wake, what, g.putBack)
}

func (g *ServiceGuard) note(object client.Object) {
	g.mu.Lock()
	g.passed = append(g.passed, object)
	g.passed = g.passed[max(0, len(g.passed)-50):]
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// putBack makes the Service what chorister ships, and says what else is wrong with the way to the webhooks.
func (g *ServiceGuard) putBack(ctx context.Context) error {
	g.mu.Lock()
	passed := g.passed
	g.passed = nil
	g.mu.Unlock()
	err := g.look(ctx, passed)
	if err != nil {
		g.watch.saw(nil, err)
	}
	return err
}

func (g *ServiceGuard) look(ctx context.Context, passed []client.Object) error {
	want, err := admission.WebhookService(Namespace())
	if err != nil {
		return err
	}
	var problems, clients []string
	add := func(problem string, by client.Object) {
		if problem == "" {
			return
		}
		if !slices.Contains(problems, problem) {
			problems = append(problems, problem)
		}
		if by != nil {
			g.judged = append(g.judged, version(by))
			g.judged = g.judged[max(0, len(g.judged)-100):]
			if who := writtenWith(by); who != "" && !slices.Contains(clients, who) {
				clients = append(clients, who)
			}
		}
	}

	have := &corev1.Service{}
	err = g.Client.Get(ctx, client.ObjectKeyFromObject(want), have)
	missing := errors.IsNotFound(err)
	if err != nil && !missing {
		return fmt.Errorf("read the Service of the webhooks: %w", err)
	}
	wrong := ""
	if missing {
		add("the Service "+want.Name+" is missing", nil)
		g.uid = ""
	} else {
		wrong = leadsElsewhere(want, have)
		add(wrong, have)
		if g.uid != "" && g.uid != have.UID {
			add("the Service "+want.Name+" was deleted and made again", have)
		}
		g.uid = have.UID
	}
	for _, object := range passed {
		if slices.Contains(g.judged, version(object)) {
			continue // This is news only to the watch.
		}
		switch o := object.(type) {
		case *corev1.Service:
			add(leadsElsewhere(want, o), o)
		case *discoveryv1.EndpointSlice:
			if !fromKubernetes(o) {
				add(foreignSlice(o), o)
			}
		}
	}
	// First on record what was wrong: this may not be able to put it right.
	if len(problems) > 0 {
		g.watch.saw(slices.Clone(problems), nil, clients...)
	}
	log := logf.FromContext(ctx).WithName("webhook-guard")
	switch {
	case missing:
		if err := g.Client.Create(ctx, want.DeepCopy()); err != nil && !errors.IsAlreadyExists(err) {
			return fmt.Errorf("make the Service of the webhooks: %w", err)
		}
		log.Info("Put back the Service of the webhooks that was missing")
	case wrong != "":
		fixed := have.DeepCopy()
		fixed.Spec.Type, fixed.Spec.Selector, fixed.Spec.Ports = corev1.ServiceTypeClusterIP, want.Spec.Selector, want.Spec.Ports
		fixed.Spec.ExternalName, fixed.Spec.ExternalIPs, fixed.Spec.PublishNotReadyAddresses = "", nil, false
		fixed.Spec.ExternalTrafficPolicy, fixed.Spec.HealthCheckNodePort, fixed.Spec.AllocateLoadBalancerNodePorts = "", 0, nil
		fixed.Spec.LoadBalancerClass, fixed.Spec.LoadBalancerSourceRanges, fixed.Spec.LoadBalancerIP = nil, nil, ""
		if err := g.Client.Update(ctx, fixed); err != nil {
			return fmt.Errorf("put the Service of the webhooks right: %w", err)
		}
		log.Info("Put right the Service of the webhooks that was changed", "problem", wrong)
	}

	problems, clients = nil, nil
	slicesWrong, unsure, err := g.wrongSlices(ctx, want)
	if err != nil {
		return err
	}
	if unsure {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(behind):
		}
		if slicesWrong, _, err = g.wrongSlices(ctx, want); err != nil {
			return err
		}
	}
	for _, slice := range slicesWrong {
		add(foreignSlice(slice), slice)
	}
	g.watch.saw(problems, nil, clients...)
	return nil
}

func version(o client.Object) string { return string(o.GetUID()) + "/" + o.GetResourceVersion() }

// leadsElsewhere says how a Service differs from the one that leads to chorister, or nothing.
func leadsElsewhere(want, have *corev1.Service) string {
	var differences []string
	differ := func(what, want, have string) {
		if want != have {
			differences = append(differences, fmt.Sprintf("%s %s instead of %s", what, have, want))
		}
	}
	ports := func(s *corev1.Service) string {
		var all []string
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

// fromKubernetes says whether an EndpointSlice says that Kubernetes made it for the Service. Anybody can write that.
func fromKubernetes(slice *discoveryv1.EndpointSlice) bool {
	return slice.Labels[discoveryv1.LabelManagedBy] == "endpointslice-controller.k8s.io"
}

// foreignSlice says where an EndpointSlice leads.
func foreignSlice(slice *discoveryv1.EndpointSlice) string {
	var all []string
	for _, endpoint := range slice.Endpoints {
		for _, address := range endpoint.Addresses {
			for _, port := range slice.Ports {
				if port.Port != nil {
					all = append(all, net.JoinHostPort(address, strconv.Itoa(int(*port.Port))))
				}
			}
		}
	}
	slices.Sort(all)
	if len(all) > 5 {
		all = append(all[:5], fmt.Sprintf("%d more", len(all)-5))
	}
	return "the EndpointSlice " + slice.Name + " led to " + strings.Join(append(all, "nothing")[:max(1, len(all))], ", ") + ", which isn't chorister"
}

// wrongSlices returns the EndpointSlices of the Service that aren't those of Kubernetes for the pods of chorister.
// unsure says that Kubernetes may only be a little behind with one.
func (g *ServiceGuard) wrongSlices(ctx context.Context, service *corev1.Service) (wrong []*discoveryv1.EndpointSlice, unsure bool, _ error) {
	list := &discoveryv1.EndpointSliceList{}
	if err := g.Client.List(ctx, list, client.InNamespace(service.Namespace), client.MatchingLabels{discoveryv1.LabelServiceName: service.Name}); err != nil {
		return nil, false, fmt.Errorf("list where the Service of the webhooks leads: %w", err)
	}
	pods := &corev1.PodList{}
	if err := g.Client.List(ctx, pods, client.InNamespace(service.Namespace), client.MatchingLabels(service.Spec.Selector)); err != nil {
		return nil, false, fmt.Errorf("list the pods of chorister: %w", err)
	}
	own := map[string]bool{}
	for _, pod := range pods.Items {
		owner := metav1.GetControllerOf(&pod)
		if owner == nil || owner.Kind != "ReplicaSet" || !strings.HasPrefix(owner.Name, controllerDeployment+"-") || pod.Spec.ServiceAccountName != controllerDeployment {
			continue
		}
		for _, ip := range pod.Status.PodIPs {
			own[ip.IP] = true
		}
	}
	for i := range list.Items {
		slice := &list.Items[i]
		ours := fromKubernetes(slice) && !slices.ContainsFunc(slice.Endpoints, func(e discoveryv1.Endpoint) bool {
			return slices.ContainsFunc(e.Addresses, func(address string) bool { return !own[address] })
		}) && !slices.ContainsFunc(slice.Ports, func(p discoveryv1.EndpointPort) bool {
			return p.Port == nil || !slices.ContainsFunc(service.Spec.Ports, func(s corev1.ServicePort) bool { return s.TargetPort.IntVal == *p.Port })
		})
		if !ours {
			wrong, unsure = append(wrong, slice), unsure || fromKubernetes(slice)
		}
	}
	return wrong, unsure, nil
}
