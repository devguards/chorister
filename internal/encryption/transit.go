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

// Package encryption finds out whether Cilium encrypts the traffic between nodes.
package encryption

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// NotCovered is what Cilium doesn't encrypt, by its documentation, even where it is on.
const NotCovered = "Cilium encrypts what pods send to pods on other nodes. It doesn't encrypt between pods on the same node, " +
	"to or from a node itself and pods on its network, or what enters or leaves the cluster"

// HowToTurnOn is what an administrator has to change.
const HowToTurnOn = "Turn on transparent encryption in Cilium for the whole cluster: with Helm, " +
	"encryption.enabled=true and encryption.type=wireguard, then restart its agents"

// wireguardKey, on a CiliumNode, is the public key of the node.
const wireguardKey = "network.cilium.io/wg-pub-key"

// Transit is what the nodes say about encryption of the traffic between them.
type Transit struct {
	// Status is True when every node encrypts, False when one says that it
	// doesn't, and Unknown when that can't be told, also because they do it in different ways.
	Status metav1.ConditionStatus
	// OneNode says that Status is True only because there is no other node to send something to.
	OneNode bool
	// Detail says what was found, for people.
	Detail string
}

// InTransit asks every node of the cluster whether it encrypts.
//
// The agent of Cilium writes into the CiliumNode of its node, when it starts, which key
// the others must use to send it something. That is what it runs with. The setting in
// Cilium's ConfigMap only says what the next agent to start will try: on a kernel that can't
// do it, the agent stops. The key stays when an agent is gone, so it counts only while
// the agent is ready.
func InTransit(ctx context.Context, c client.Client) Transit {
	unknown := func(err error) Transit {
		return Transit{Status: metav1.ConditionUnknown, Detail: fmt.Sprintf("could not read what the nodes encrypt: %v", err)}
	}
	ciliumNodes := &unstructured.UnstructuredList{}
	ciliumNodes.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNodeList"})
	if err := c.List(ctx, ciliumNodes); meta.IsNoMatchError(err) || errors.IsNotFound(err) {
		return Transit{Status: metav1.ConditionUnknown, Detail: "this cluster doesn't run Cilium, and chorister can't read other network plugins"}
	} else if err != nil {
		return unknown(err)
	}
	nodes := &corev1.NodeList{}
	if err := c.List(ctx, nodes); err != nil {
		return unknown(err)
	}
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.MatchingLabels{"k8s-app": "cilium"}); err != nil {
		return unknown(err)
	}

	byName := map[string]*unstructured.Unstructured{}
	for i := range ciliumNodes.Items {
		byName[ciliumNodes.Items[i].GetName()] = &ciliumNodes.Items[i]
	}
	agents := map[string]*corev1.Pod{}
	for i := range pods.Items {
		// Anybody can put the label on a pod of their own, few can start one on the node's network.
		if pod := &pods.Items[i]; pod.Spec.HostNetwork && podReady(pod) {
			agents[pod.Spec.NodeName] = pod
		}
	}

	var on, off, unclear []string
	ways := map[string]bool{}
	for i := range nodes.Items {
		name := nodes.Items[i].Name
		node, agent := byName[name], agents[name]
		if node == nil {
			unclear = append(unclear, name+" (no CiliumNode)")
			continue
		}
		if agent == nil {
			unclear = append(unclear, name+" (its Cilium agent isn't ready)")
			continue
		}
		how, err := howEncrypted(ctx, c, node, agent.Namespace)
		switch {
		case err != nil:
			unclear = append(unclear, fmt.Sprintf("%s (%v)", name, err))
		case how == "":
			off = append(off, name)
		default:
			on = append(on, name+" ("+how+")")
			ways[how] = true
		}
	}
	switch {
	case len(nodes.Items) == 1 && len(on) == 0:
		return Transit{Status: metav1.ConditionTrue, OneNode: true, Detail: "the cluster has one node, so nothing goes from node to node. " +
			"That node isn't known to encrypt, so turn encryption on before you add another one"}
	case len(off) > 0:
		return Transit{Status: metav1.ConditionFalse, Detail: "nodes that don't encrypt: " + list(off)}
	case len(unclear) > 0:
		return Transit{Status: metav1.ConditionUnknown, Detail: "can't tell whether these nodes encrypt: " + list(unclear)}
	case len(ways) > 1:
		return Transit{Status: metav1.ConditionUnknown, Detail: "some nodes encrypt with WireGuard and others with IPsec, so they may not encrypt to each other: " + list(on)}
	case len(on) == 0:
		return Transit{Status: metav1.ConditionUnknown, Detail: "no nodes found"}
	}
	return Transit{Status: metav1.ConditionTrue, Detail: "nodes that encrypt: " + list(on)}
}

// howEncrypted returns what the traffic to a node is encrypted with, or "".
func howEncrypted(ctx context.Context, c client.Client, node *unstructured.Unstructured, namespace string) (string, error) {
	key, _, _ := unstructured.NestedInt64(node.Object, "spec", "encryption", "key")
	switch {
	case node.GetAnnotations()[wireguardKey] == "" && key == 0:
		return "", nil
	case node.GetAnnotations()[wireguardKey] == "":
		return "IPsec", nil
	case key != 0:
		return "WireGuard", nil
	}
	// With encryption between the nodes themselves on top, those of the control plane opt
	// out of that part and show no key. Their pods still encrypt. A key left over from
	// before it was turned off looks the same.
	config := &corev1.ConfigMap{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "cilium-config"}, config); err != nil {
		return "", err
	}
	if config.Data["enable-wireguard"] != "true" {
		return "", nil
	}
	return "WireGuard", nil
}

func podReady(pod *corev1.Pod) bool {
	return slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
		return c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue
	})
}

// list names the first of them: a cluster can have hundreds.
func list(names []string) string {
	slices.Sort(names)
	const most = 10
	if len(names) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
	}
	return strings.Join(names, ", ")
}
