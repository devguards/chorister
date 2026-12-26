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

package scanning

import (
	"cmp"
	"context"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/registry"
)

// Who chose an image that no ChoCompute names. The application's team can't change it.
const (
	fromChorister = "chorister"
	fromStackGres = "StackGres"
)

// RunningImage is an image that runs in a domain, or is about to.
type RunningImage struct {
	Address string
	From    string // see VulnerabilityFinding
}

// RunningImages returns the images of the pods in a namespace that haven't ended, whoever
// started them, and those that a ChoCompute is going to start, sorted by address. Where the
// node says which digest it runs behind a tag, that is in the address. A login isn't.
func RunningImages(ctx context.Context, c client.Reader, namespace string) ([]RunningImage, error) {
	pods, computes := &corev1.PodList{}, &choristerv1alpha1.ChoComputeList{}
	queues, caches := &choristerv1alpha1.ChoQueueList{}, &choristerv1alpha1.ChoCacheList{}
	for _, list := range []client.ObjectList{pods, computes, queues, caches} {
		if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
	}
	own := map[string]bool{} // the names of what chorister runs with an image it chose
	for _, queue := range queues.Items {
		own[queue.Name] = true
	}
	for _, cache := range caches.Items {
		own[cache.Name] = true
	}

	from := map[string]string{}
	for _, compute := range computes.Items {
		if compute.Spec.Image != "" {
			from[registry.WithoutLogin(compute.Spec.Image)] = ""
		}
	}
	for _, pod := range pods.Items {
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		who := ""
		if pod.Labels["stackgres.io/cluster-name"] != "" {
			who = fromStackGres
		} else if own[pod.Labels["app"]] {
			who = fromChorister
		}
		running := map[string]string{}
		for _, status := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses) {
			running[status.Name] = status.ImageID
		}
		add := func(container, image string) {
			address := registry.WithoutLogin(registry.Running(image, running[container]))
			if _, known := from[address]; !known {
				from[address] = who
			}
		}
		for _, container := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
			add(container.Name, container.Image)
		}
		for _, container := range pod.Spec.EphemeralContainers {
			add(container.Name, container.Image)
		}
	}

	images := make([]RunningImage, 0, len(from))
	for address, who := range from {
		images = append(images, RunningImage{address, who})
	}
	slices.SortFunc(images, func(a, b RunningImage) int { return cmp.Compare(a.Address, b.Address) })
	return images, nil
}

// Describe names a finding in a few words.
func Describe(f choristerv1alpha1.VulnerabilityFinding) string {
	text := f.ID
	if f.Package != "" {
		text += " (" + f.Package + ")"
	}
	text += " in " + f.Image
	if f.From != "" {
		text += " (comes with " + f.From + ")"
	}
	return text
}

// WhoUpdates says how to get a newer version of the images with findings that the
// application's team can't change. It is empty if there are none.
func WhoUpdates(findings []choristerv1alpha1.VulnerabilityFinding) string {
	var ways []string
	for from, way := range map[string]string{
		fromChorister: "What comes with chorister can only change with a newer version of chorister, if there is one (chorister setup)",
		fromStackGres: "What comes with StackGres can only change with a newer version of the StackGres operator, if there is one",
	} {
		if slices.ContainsFunc(findings, func(f choristerv1alpha1.VulnerabilityFinding) bool { return f.From == from }) {
			ways = append(ways, way+", not in the application")
		}
	}
	slices.Sort(ways)
	return redact.Join(ways, ". ")
}
