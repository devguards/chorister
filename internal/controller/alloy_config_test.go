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
	"regexp"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// withMetrics returns the application shop with the domain web, and the component api in it.
func withMetrics() (*choristerv1alpha1.ChoApplication, *corev1.Namespace, *choristerv1alpha1.ChoCompute) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system", Annotations: map[string]string{}},
		Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}}}}
	claim := ownership.ForDomain(app, "web")
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace, Labels: claim.Labels, Annotations: map[string]string{ownership.Annotation: claim.Owner}}}
	return app, namespace, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: claim.Namespace},
		Spec: choristerv1alpha1.ChoComputeSpec{Application: "shop", Domain: "web", Metrics: &choristerv1alpha1.MetricsSpec{Port: 9090, Path: "/metrics"}}}
}

// The collector asks who declared metrics in production, and nobody else. It gets no rights.
func TestCollectorAsksWhoDeclaredMetrics(t *testing.T) {
	collected := func(change func(app *choristerv1alpha1.ChoApplication)) []string {
		app, namespace, api := withMetrics()
		change(app)
		silent, sandbox, posing := api.DeepCopy(), api.DeepCopy(), api.DeepCopy()
		silent.Name, silent.Spec.Metrics = "silent", nil
		sandbox.Name, sandbox.Namespace = "dana", "shop-web-sandbox-dana"
		posing.Name, posing.Spec.Domain = "posing", "elsewhere"
		other := app.DeepCopy() // The same names in another namespace: the domain isn't its.
		other.Namespace, other.Annotations = "default", nil
		r := newLokiReconciler(t, []client.Object{app, other, namespace, api, silent, sandbox, posing}...)
		if err := r.reconcileObservability(context.Background(), &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}, false); err != nil {
			t.Fatal(err)
		}
		config := &corev1.ConfigMap{}
		if err := r.Get(context.Background(), types.NamespacedName{Name: alloyConfigMap, Namespace: monitoringNS}, config); err != nil {
			t.Fatal(err)
		}
		if token := deployment(t, r, "alloy").Spec.Template.Spec.AutomountServiceAccountToken; token == nil || *token {
			t.Error("the collector gets a token for the Kubernetes API")
		}
		asked := regexp.MustCompile(`names = \["(.*)"\]`).FindAllStringSubmatch(config.Data[alloyConfigFile], -1)
		names := make([]string, 0, len(asked))
		for _, found := range asked {
			names = append(names, found[1])
		}
		return names
	}
	if got, want := collected(func(*choristerv1alpha1.ChoApplication) {}), []string{"api--metrics.shop-web.svc.cluster.local"}; !slices.Equal(got, want) {
		t.Errorf("asks %v, want %v", got, want)
	}
	if got := collected(func(app *choristerv1alpha1.ChoApplication) {
		app.Annotations[choristerv1alpha1.IsolateAnnotationPrefix+"web"] = "true"
	}); len(got) > 0 {
		t.Errorf("asks %v in an isolated domain", got)
	}
}

// The API server and the cache list objects in any order. Another text would restart the collector.
func TestCollectorConfigHasOneOrder(t *testing.T) {
	_, _, api := withMetrics()
	other, bank := api.DeepCopy(), api.DeepCopy()
	other.Name, bank.Namespace = "worker", "bank-office"
	one := alloyConfig([]choristerv1alpha1.ChoCompute{*api, *other, *bank}, "cluster.local")
	if two := alloyConfig([]choristerv1alpha1.ChoCompute{*other, *bank, *api}, "cluster.local"); one != two {
		t.Errorf("the same components in another order give\n%s\ninstead of\n%s", two, one)
	}
}
