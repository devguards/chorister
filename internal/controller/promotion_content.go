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
	"encoding/json"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// promotionContent is what a promotion copies: the resources of a sandbox, read
// once. The hash, the scan, the copy and the archiving all work on the same
// objects in memory, so that nothing can change between the check and the copy.
type promotionContent []promotedResource

type promotedResource struct {
	kind   string
	object client.Object
}

// promotedKinds are the kinds that a promotion copies, in the order of copying.
var promotedKinds = []struct {
	kind string
	list func() client.ObjectList
}{
	{"ChoCompute", func() client.ObjectList { return &choristerv1alpha1.ChoComputeList{} }},
	{"ChoDatabase", func() client.ObjectList { return &choristerv1alpha1.ChoDatabaseList{} }},
	{"ChoQueue", func() client.ObjectList { return &choristerv1alpha1.ChoQueueList{} }},
	{"ChoCache", func() client.ObjectList { return &choristerv1alpha1.ChoCacheList{} }},
	{"ChoNetwork", func() client.ObjectList { return &choristerv1alpha1.ChoNetworkList{} }},
	{"ChoStorage", func() client.ObjectList { return &choristerv1alpha1.ChoStorageList{} }},
}

// readPromotionContent reads what the sandbox in namespace holds.
func readPromotionContent(ctx context.Context, c client.Reader, namespace string) (promotionContent, error) {
	var content promotionContent
	for _, k := range promotedKinds {
		list := k.list()
		if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
			return nil, fmt.Errorf("listing sandbox %ss: %w", k.kind, err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return nil, fmt.Errorf("listing sandbox %ss: %w", k.kind, err)
		}
		for _, item := range items {
			content = append(content, promotedResource{k.kind, item.(client.Object)})
		}
	}
	return content, nil
}

// summary is what approvers and the audit log get to see. The hash covers
// everything copyTo writes.
func (content promotionContent) summary() (*choristerv1alpha1.PromotionContent, error) {
	type hashed struct {
		Kind   string            `json:"kind"`
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels,omitempty"`
		Spec   any               `json:"spec"`
	}
	s := &choristerv1alpha1.PromotionContent{}
	byKey := map[string]hashed{} // Marshal sorts the keys, and a list from the cache has no order
	for _, r := range content {
		spec, image := promotedSpec(r.object)
		name := r.object.GetName()
		byKey[r.kind+"/"+name] = hashed{r.kind, name, r.object.GetLabels(), spec}
		s.Resources = append(s.Resources, choristerv1alpha1.PromotedResource{Kind: r.kind, Name: name, Image: image})
	}
	data, err := json.Marshal(byKey)
	if err != nil {
		return nil, fmt.Errorf("hash sandbox contents: %w", err)
	}
	sum := sha256.Sum256(data)
	s.Hash = hex.EncodeToString(sum[:])
	return s, nil
}

// promotedSpec returns the spec of a promoted resource and the image it runs.
func promotedSpec(obj client.Object) (spec any, image string) {
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoCompute:
		return o.Spec, o.Spec.Image
	case *choristerv1alpha1.ChoDatabase:
		return o.Spec, ""
	case *choristerv1alpha1.ChoQueue:
		return o.Spec, ""
	case *choristerv1alpha1.ChoCache:
		return o.Spec, ""
	case *choristerv1alpha1.ChoNetwork:
		return o.Spec, ""
	case *choristerv1alpha1.ChoStorage:
		return o.Spec, ""
	}
	panic(fmt.Sprintf("a promotion doesn't copy %T", obj))
}

// newPromoted returns an empty object of the type of src and a function that
// gives it the spec of src.
func newPromoted(src client.Object) (obj client.Object, setSpec func()) {
	switch s := src.(type) {
	case *choristerv1alpha1.ChoCompute:
		o := &choristerv1alpha1.ChoCompute{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoDatabase:
		o := &choristerv1alpha1.ChoDatabase{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoQueue:
		o := &choristerv1alpha1.ChoQueue{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoCache:
		o := &choristerv1alpha1.ChoCache{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoNetwork:
		o := &choristerv1alpha1.ChoNetwork{}
		return o, func() { o.Spec = s.Spec }
	case *choristerv1alpha1.ChoStorage:
		o := &choristerv1alpha1.ChoStorage{}
		return o, func() { o.Spec = s.Spec }
	}
	panic(fmt.Sprintf("a promotion doesn't copy %T", src))
}

// copyTo creates or updates every resource in namespace of the target cluster.
func (content promotionContent) copyTo(ctx context.Context, target client.Client, namespace string) error {
	for _, r := range content {
		obj, setSpec := newPromoted(r.object)
		err := target.Get(ctx, client.ObjectKey{Namespace: namespace, Name: r.object.GetName()}, obj)
		if client.IgnoreNotFound(err) != nil {
			return err
		}
		setSpec()
		obj.SetLabels(r.object.GetLabels())
		if apierrors.IsNotFound(err) {
			obj.SetNamespace(namespace)
			obj.SetName(r.object.GetName())
			err = target.Create(ctx, obj)
		} else {
			err = target.Update(ctx, obj)
		}
		if err != nil {
			return fmt.Errorf("%s %s: %w", r.kind, r.object.GetName(), err)
		}
	}
	return nil
}

// names returns the names of the resources of one kind.
func (content promotionContent) names(kind string) map[string]bool {
	names := map[string]bool{}
	for _, r := range content {
		if r.kind == kind {
			names[r.object.GetName()] = true
		}
	}
	return names
}

func (content promotionContent) computes() []choristerv1alpha1.ChoCompute {
	var computes []choristerv1alpha1.ChoCompute
	for _, r := range content {
		if c, ok := r.object.(*choristerv1alpha1.ChoCompute); ok {
			computes = append(computes, *c)
		}
	}
	return computes
}

// contentDetails adds to event details what the promotion request covers.
func contentDetails(pr *choristerv1alpha1.ChoPromotionRequest, details map[string]string) map[string]string {
	content := pr.Status.Content
	if content == nil {
		return details // rejected before the controller saw it
	}
	resources := make([]string, 0, len(content.Resources))
	for _, r := range content.Resources {
		resources = append(resources, r.String())
	}
	details["contentHash"] = content.Hash
	details["resources"] = strings.Join(resources, ", ")
	if images := withoutDigest(content); len(images) > 0 {
		details["imagesWithoutDigest"] = strings.Join(images, ", ")
	}
	return details
}
