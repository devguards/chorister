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
	"os"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// quiet says for each image that chorister starts what keeps it from asking or telling its maker
// something by itself. Nothing means: somebody looked, and it doesn't.
var quiet = map[string][]string{
	lokiImage:      {"reporting_enabled: false"},
	mimirImage:     {"-usage-stats.enabled=false"},
	alloyImage:     {"--disable-reporting"},
	dragonflyImage: {"--version_check=false"},
	grafanaImage: {
		"GF_ANALYTICS_REPORTING_ENABLED=false",
		"GF_ANALYTICS_CHECK_FOR_UPDATES=false",
		"GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false",
		"GF_NEWS_NEWS_FEED_ENABLED=false",
		"GF_SECURITY_DISABLE_GRAVATAR=true",
		"GF_PLUGINS_PREINSTALL_DISABLED=true",
		"GF_PLUGINS_PUBLIC_KEY_RETRIEVAL_DISABLED=true",
	},
	natsImage:      nil, // asks only servers that its configuration names
	kubeBenchImage: nil, // reports only with --asff or --pgsql
}

// A cluster with a company's data in it doesn't tell the makers of its programs that it exists.
// A new image fails here until somebody has looked what it sends.
func TestNoProgramCallsHome(t *testing.T) {
	ctx := context.Background()
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	if err := r.reconcileKubeBench(ctx, &choristerv1alpha1.ChoCluster{}); err != nil {
		t.Fatal(err)
	}
	caches := &ChoCacheReconciler{Client: r.Client, Scheme: r.Scheme}
	for name, spec := range map[string]choristerv1alpha1.ChoCacheSpec{
		"plain":    {},
		"persists": {HA: true, Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}},
	} {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop"}, Spec: spec}
		deploy := caches.reconcileDeployment
		if name == "persists" {
			deploy = func(ctx context.Context, made *maker, cache *choristerv1alpha1.ChoCache) error {
				return caches.reconcileStatefulSet(ctx, made, cache, resource.MustParse("1Gi"))
			}
		}
		if err := r.Create(ctx, cache); err != nil {
			t.Fatal(err)
		}
		if err := deploy(ctx, newMaker(r.Client, cache), cache); err != nil {
			t.Fatal(err)
		}
	}
	queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "queue", Namespace: "shop"}}
	if err := r.Create(ctx, queue); err != nil {
		t.Fatal(err)
	}
	queues := &ChoQueueReconciler{Client: r.Client, Scheme: r.Scheme}
	if err := queues.reconcileStatefulSet(ctx, newMaker(r.Client, queue), queue, resource.MustParse("1Gi"), "", ""); err != nil {
		t.Fatal(err)
	}

	pods := map[string]corev1.PodSpec{}
	deployments, sets, jobs := &appsv1.DeploymentList{}, &appsv1.StatefulSetList{}, &batchv1.CronJobList{}
	configs := &corev1.ConfigMapList{}
	for _, err := range []error{r.List(ctx, deployments), r.List(ctx, sets), r.List(ctx, jobs), r.List(ctx, configs)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range deployments.Items {
		pods[d.Name] = d.Spec.Template.Spec
	}
	for _, s := range sets.Items {
		pods[s.Name] = s.Spec.Template.Spec
	}
	for _, j := range jobs.Items {
		pods[j.Name] = j.Spec.JobTemplate.Spec.Template.Spec
	}

	seen := map[string]bool{}
	for name, pod := range pods {
		container := pod.Containers[0]
		seen[container.Image] = true
		settings := slices.Clone(container.Args)
		for _, env := range container.Env {
			settings = append(settings, env.Name+"="+env.Value)
		}
		for _, volume := range pod.Volumes {
			for _, config := range configs.Items {
				if volume.ConfigMap != nil && volume.ConfigMap.Name == config.Name {
					for _, file := range config.Data {
						for line := range strings.Lines(file) {
							settings = append(settings, strings.TrimSpace(line))
						}
					}
				}
			}
		}
		for _, want := range quiet[container.Image] {
			if !slices.Contains(settings, want) {
				t.Errorf("%s runs without %s", name, want)
			}
		}
	}

	// The scanner runs in chorister's own container.
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dockerfile), "aquasec/trivy:0.58.") {
		t.Error("another trivy: later ones report their use and look for new versions, " +
			"unless scanOneImage adds --disable-telemetry and --skip-version-check")
	}

	code, err := os.ReadFile("images.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range imageInCode.FindAllStringSubmatch(string(code), -1) {
		if _, looked := quiet[match[1]]; !looked || !seen[match[1]] {
			t.Errorf("%s: look what it sends or fetches by itself, and add it to this test", match[1])
		}
	}
}
