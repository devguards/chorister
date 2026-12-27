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

package ownership

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestTheNameOfAnEndingNamespaceComesBack(t *testing.T) {
	now := metav1.Now()
	for says, deleted := range map[string]*metav1.Time{"choose another name": nil, "try again when it is gone": &now} {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deleted, Annotations: map[string]string{Annotation: "ChoSandbox/x/old"}}}
		if err := (Claim{Namespace: "shop-pay-sandbox-dana", Owner: "ChoSandbox/x/new"}).Check(ns); !IsRefused(err) || !strings.HasSuffix(err.Error(), says) {
			t.Errorf("deleted %v: %v", deleted, err)
		}
	}
}

// The namespace of a sandbox stays for a while after the sandbox is gone, for minutes if its machine is lost.
func TestNothingIsAllowedInASandboxThatGoesOrIsGone(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, choristerv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	now := metav1.Now()
	in := func(namespace, name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: namespace, Name: name}
	}
	there, goes := &choristerv1alpha1.ChoSandbox{ObjectMeta: in("x", "shop-dana")}, &choristerv1alpha1.ChoSandbox{ObjectMeta: in("x", "shop-dana")}
	goes.DeletionTimestamp, goes.Finalizers = &now, []string{"x/y"}
	network := &choristerv1alpha1.ChoNetwork{ObjectMeta: in("shop-pay-sandbox-dana", "out"), Spec: choristerv1alpha1.ChoNetworkSpec{Application: "shop", Domain: "pay"}}
	for says, sandbox := range map[string]*choristerv1alpha1.ChoSandbox{"": there, "is being deleted": goes, "is gone": nil} {
		objects := []client.Object{&choristerv1alpha1.ChoApplication{ObjectMeta: in("x", "shop")},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: network.Namespace, Annotations: map[string]string{Annotation: "ChoSandbox/x/shop-dana"},
				Labels: map[string]string{LabelApplication: "shop", LabelDomain: "pay", LabelSandbox: "dana"}}}}
		if sandbox != nil {
			objects = append(objects, sandbox)
		}
		app, err := ApplicationOf(t.Context(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(), network)
		if says == "" && (err != nil || app == nil) || says != "" && (!IsRefused(err) || !strings.HasSuffix(err.Error(), says)) {
			t.Errorf("%q: %v, %v", says, app, err)
		}
	}
}

// Whoever acts in a namespace that goes loses it with that. A new one comes, so nobody was refused.
func TestANamespaceThatGoesIsAsGoodAsMissing(t *testing.T) {
	const owner = "ChoApplication/x/shop"
	now := metav1.Now()
	for name, one := range map[string]struct {
		owner   string
		deleted *metav1.Time
		missing bool
		says    string
	}{
		"it goes":                     {owner, &now, true, "it is being deleted"},
		"it stays":                    {owner, nil, false, ""},
		"somebody else has it, still": {"ChoApplication/y/shop", &now, false, "it belongs to"},
	} {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", DeletionTimestamp: one.deleted, Annotations: map[string]string{Annotation: one.owner}}}
		if one.deleted != nil {
			ns.Finalizers = []string{"x/y"} // The fake client has no other way to show one that goes.
		}
		c := fake.NewClientBuilder().WithObjects(ns).Build()
		err := RequireOwner(t.Context(), c, "shop-pay", owner)
		refused, _ := err.(*RefusedError)
		if (err != nil) != (one.says != "") || err != nil && (refused == nil || refused.Missing != one.missing || !strings.Contains(err.Error(), one.says)) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
