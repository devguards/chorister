//go:build docker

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
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/query"
)

// These tests run the monitoring stack's real images, exactly as the controller
// deploys them: the arguments, environment, files, volumes, user and
// restrictions are read from the Deployment it writes. They need Docker, root (to
// hand a volume to the pod's group) and the network, so `make test` leaves them out:
//
//	go test -tags docker -run Image ./internal/controller

const (
	containerPrefix = "cho-lokilane-" // to find leftovers with docker ps
	s3MockImage     = "adobe/s3mock@sha256:ab01a6946750f451ca215a47e91030695b260e4003b8a5a6201d25029b8fca92"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// podVolumes holds the volumes of a pod that outlive it, by claim name.
type podVolumes map[string]string

// startPod runs the only container of the Deployment and publishes its
// port on localhost. dockerArgs and podArgs are added to what the controller asks for.
func startPod(t *testing.T, r *ChoClusterReconciler, deploy *appsv1.Deployment, hostPort int, kept podVolumes, dockerArgs, podArgs []string) string {
	t.Helper()
	ctx := context.Background()
	pod := deploy.Spec.Template.Spec
	c := pod.Containers[0]
	container := containerPrefix + deploy.Name
	args := []string{"run", "-d", "--name", container,
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", hostPort, c.Ports[0].ContainerPort)}

	group := 0
	if sc := pod.SecurityContext; sc != nil {
		if sc.RunAsUser != nil && sc.RunAsGroup != nil {
			args = append(args, "--user", fmt.Sprintf("%d:%d", *sc.RunAsUser, *sc.RunAsGroup))
		}
		if sc.FSGroup != nil {
			group = int(*sc.FSGroup)
			args = append(args, "--group-add", strconv.Itoa(group))
		}
	}
	if sc := c.SecurityContext; sc != nil {
		if sc.ReadOnlyRootFilesystem != nil && *sc.ReadOnlyRootFilesystem {
			args = append(args, "--read-only")
		}
		if sc.AllowPrivilegeEscalation != nil && !*sc.AllowPrivilegeEscalation {
			args = append(args, "--security-opt", "no-new-privileges")
		}
		if sc.Capabilities != nil {
			for _, drop := range sc.Capabilities.Drop {
				args = append(args, "--cap-drop", string(drop))
			}
		}
	}
	if c.WorkingDir != "" {
		args = append(args, "-w", c.WorkingDir)
	}
	for _, env := range c.Env {
		args = append(args, "-e", env.Name+"="+env.Value)
	}

	mounts := map[string]string{}
	for _, m := range c.VolumeMounts {
		mounts[m.Name] = m.MountPath
	}
	for _, v := range pod.Volumes {
		switch {
		case v.ConfigMap != nil:
			cm := &corev1.ConfigMap{}
			if err := r.Get(ctx, types.NamespacedName{Name: v.ConfigMap.Name, Namespace: monitoringNS}, cm); err != nil {
				t.Fatal(err)
			}
			dir := sharedDir(t, 0o755, 0)
			paths := map[string]string{} // Without a list, each file has the name of its key.
			for _, item := range v.ConfigMap.Items {
				paths[item.Key] = item.Path
			}
			for file, content := range cm.Data {
				path := filepath.Join(dir, cmp.Or(paths[file], file))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			args = append(args, "-v", dir+":"+mounts[v.Name]+":ro")
		case v.Secret != nil:
			secret := &corev1.Secret{}
			if err := r.Get(ctx, types.NamespacedName{Name: v.Secret.SecretName, Namespace: monitoringNS}, secret); err != nil {
				t.Fatal(err)
			}
			dir := sharedDir(t, 0o755, 0)
			for file, content := range secret.Data {
				if err := os.WriteFile(filepath.Join(dir, file), content, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			args = append(args, "-v", dir+":"+mounts[v.Name]+":ro")
		case v.EmptyDir != nil:
			args = append(args, "--tmpfs", mounts[v.Name]+":mode=0777")
		case v.PersistentVolumeClaim != nil:
			claim := v.PersistentVolumeClaim.ClaimName
			if err := r.Get(ctx, types.NamespacedName{Name: claim, Namespace: monitoringNS}, &corev1.PersistentVolumeClaim{}); err != nil {
				t.Fatal(err)
			}
			if kept[claim] == "" {
				// A fresh volume belongs to root. Kubernetes gives it to fsGroup only.
				kept[claim] = sharedDir(t, 0o775|fs.ModeSetgid, group)
			}
			args = append(args, "-v", kept[claim]+":"+mounts[v.Name])
		default:
			t.Fatalf("volume %s: this test doesn't know its kind", v.Name)
		}
	}

	args = append(append(args, dockerArgs...), c.Image)
	args = append(append(args, c.Args...), podArgs...)
	docker(t, args...)
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", "--tail", "15", container).CombinedOutput()
			t.Logf("last lines of %s:\n%s", container, logs)
		}
		removePod(container)
	})
	return fmt.Sprintf("http://127.0.0.1:%d", hostPort)
}

// removePod ends a container the hard way, like a node that fails.
func removePod(container string) {
	_ = exec.Command("docker", "rm", "-f", container).Run()
}

func sharedDir(t *testing.T, mode fs.FileMode, group int) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chown(dir, 0, group); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	return dir
}

func eventually(t *testing.T, limit time.Duration, what string, check func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(time.Second) {
		if check() {
			return
		}
	}
	t.Fatalf("not within %s: %s", limit, what)
}

func answers(url string) func() bool {
	return func() bool {
		resp, err := http.Get(url)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
}

func writeEvents(t *testing.T, r *ChoClusterReconciler, url string, actions ...string) {
	t.Helper()
	logger := audit.NewChainLogger(r.Client, audit.NewLokiLogger(url))
	for _, action := range actions {
		if err := logger.Log(context.Background(), audit.Event{Timestamp: time.Now(), Action: action, Resource: "Test/x", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
}

// checkEvents reads the audit log back, the way `chorister admin audit` does.
func checkEvents(t *testing.T, r *ChoClusterReconciler, url string, want int) {
	t.Helper()
	q := query.NewQuerier(r.Client)
	events, _, err := q.QueryAuditLog(context.Background(), url, query.AuditFilter{Since: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != want {
		t.Errorf("read %d events, want %d: %+v", len(events), want, events)
	}
	report, err := q.VerifyAuditLog(context.Background(), url, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Problems) > 0 {
		t.Errorf("problems in the audit log: %+v", report.Problems)
	}
}

func TestLokiImage(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	volumes := podVolumes{}
	url := startPod(t, r, lokiDeployment(t, r), 13210, volumes, nil, nil)
	eventually(t, time.Minute, "Loki ready", answers(url+"/ready"))
	writeEvents(t, r, url, "First", "Second")
	checkEvents(t, r, url, 2)

	// A new pod gets the volume and nothing else of the old one.
	removePod(containerPrefix + "loki")
	startPod(t, r, lokiDeployment(t, r), 13210, volumes, nil, nil)
	eventually(t, time.Minute, "the new Loki ready", answers(url+"/ready"))
	writeEvents(t, r, url, "Third")
	checkEvents(t, r, url, 3)

	resp, err := http.Post(url+`/loki/api/v1/delete?start=1&query=%7Bjob%3D%22chorister-audit%22%7D`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("deleting audit events on request: got %s, want it refused", resp.Status)
	}
}

// Loki's own check of the file for each place it can keep data, unchanged.
func TestLokiImageAcceptsConfig(t *testing.T) {
	for _, provider := range []choristerv1alpha1.CloudProviderSpec{
		{Provider: "aws", Region: "eu-west-1"}, {Provider: "aws"}, {Provider: "gcp"}, {Provider: "azure"},
	} {
		r := deployStack(t, choristerv1alpha1.ChoClusterSpec{CloudProvider: &provider})
		startPod(t, r, lokiDeployment(t, r), 13214, podVolumes{}, nil, []string{"-verify-config"})
		if code := docker(t, "wait", containerPrefix+"loki"); code != "0" {
			t.Errorf("%+v: exit code %s, %s", provider, code, docker(t, "logs", containerPrefix+"loki"))
		}
		removePod(containerPrefix + "loki")
	}
}

// Loki has to delete old logs, and has to leave audit events of the same age.
func TestLokiImageRetention(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{Observability: &choristerv1alpha1.ObservabilitySpec{
		Retention: &choristerv1alpha1.RetentionSpec{Logs: "1d"},
	}})
	volumes := podVolumes{}
	// Only the waiting times differ from the real thing (10 minutes and 2 hours).
	hurry := []string{"-compactor.compaction-interval=15s", "-compactor.retention-delete-delay=1s"}
	url := startPod(t, r, lokiDeployment(t, r), 13211, volumes, nil, hurry)
	eventually(t, time.Minute, "Loki ready", answers(url+"/ready"))

	old := time.Now().Add(-3 * day).UnixNano()
	body := fmt.Sprintf(`{"streams":[{"stream":{"job":"app"},"values":[["%d","old"]]},{"stream":{"job":%q},"values":[["%d","old"]]}]}`,
		old, audit.LokiJob, old)
	if resp, err := http.Post(url+"/loki/api/v1/push", "application/json", strings.NewReader(body)); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("push: %v %v", resp, err)
	}
	// Loki files a stream's lines when they are complete, or when asked to.
	if resp, err := http.Post(url+"/flush", "", nil); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("flush: %v %v", resp, err)
	}
	stored := func() (files int) {
		_ = filepath.WalkDir(filepath.Join(volumes[dataClaim("loki")], "chunks"), func(path string, d fs.DirEntry, _ error) error {
			if d != nil && !d.IsDir() && !strings.Contains(path, "/index/") {
				files++
			}
			return nil
		})
		return files
	}
	eventually(t, 30*time.Second, "both streams on the disk", func() bool { return stored() == 2 })
	docker(t, "restart", containerPrefix+"loki") // publishes the index at once
	eventually(t, 3*time.Minute, "the old application log deleted", func() bool { return stored() == 1 })

	// What is left has to be the audit event.
	eventually(t, time.Minute, "Loki ready", answers(url+"/ready"))
	events, _, err := query.NewQuerier(r.Client).QueryAuditLog(context.Background(), url, query.AuditFilter{Since: 5 * day})
	if err != nil || len(events) != 1 {
		t.Errorf("read %d audit events (%v), want the old one", len(events), err)
	}
}

// With a bucket: the generated file, against a stand-in for S3. Not covered: real
// credentials and the real address, which are replaced here.
func TestLokiImageWithBucket(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{
		CloudProvider: &choristerv1alpha1.CloudProviderSpec{Provider: "aws", Region: "eu-west-1"},
	})
	address := startS3(t, 13213, "cho-observability-c-logs")
	url := startPod(t, r, lokiDeployment(t, r), 13212, podVolumes{},
		[]string{"-e", "AWS_ACCESS_KEY_ID=test", "-e", "AWS_SECRET_ACCESS_KEY=test"},
		[]string{"-common.storage.s3.endpoint=http://" + address, "-common.storage.s3.force-path-style=true"})
	eventually(t, time.Minute, "Loki ready", answers(url+"/ready"))
	writeEvents(t, r, url, "First", "Second")
	if _, err := http.Post(url+"/flush", "", nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the events in the bucket", func() bool {
		return bodyHas("http://127.0.0.1:13213/cho-observability-c-logs?list-type=2&prefix=fake/", "<Key>fake/")
	})
	checkEvents(t, r, url, 2)
}

// startS3 runs a stand-in for S3 with one bucket and returns its address for
// other containers.
func startS3(t *testing.T, hostPort int, bucket string) string {
	t.Helper()
	s3 := containerPrefix + "s3"
	docker(t, "run", "-d", "--name", s3, "-p", fmt.Sprintf("127.0.0.1:%d:9090", hostPort),
		"-e", "COM_ADOBE_TESTING_S3MOCK_STORE_INITIAL_BUCKETS="+bucket, s3MockImage)
	t.Cleanup(func() { removePod(s3) })
	eventually(t, time.Minute, "S3 stand-in", answers(fmt.Sprintf("http://127.0.0.1:%d/%s?list-type=2", hostPort, bucket)))
	return docker(t, "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", s3) + ":9090"
}

func bodyHas(url, text string) bool {
	resp, err := http.Get(url)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	return strings.Contains(body.String(), text)
}

// The rest of the stack has to start and answer on the port of its Service.
func TestOtherImages(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	port := 13220
	for name, ready := range map[string]string{
		"mimir": "/ready", "alloy": "/-/ready", "grafana": "/api/health",
	} {
		port++
		url := startPod(t, r, deployment(t, r, name), port, podVolumes{}, nil, nil)
		t.Run(name, func(t *testing.T) {
			eventually(t, 90*time.Second, name+" ready", answers(url+ready))
			if name == "mimir" {
				checkMetrics(t, url)
			}
		})
	}
}

// Metrics of a component get to Mimir, with the names of the component on them, whatever it says,
// and Grafana shows them.
func TestCollectorImage(t *testing.T) {
	app, namespace, api := withMetrics()
	r := newLokiReconciler(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "test"}}, app, namespace, api)
	if err := r.reconcileObservability(context.Background(), &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}, false); err != nil {
		t.Fatal(err)
	}
	network := containerPrefix + "metrics"
	docker(t, "network", "create", network)
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", network).Run() }) // after the containers
	on := func(name string) []string { return []string{"--network", network, "--network-alias", name} }

	page := sharedDir(t, 0o755, 0)
	if err := os.WriteFile(filepath.Join(page, "metrics"), []byte("orders_total{application=\"bank\"} 7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	component := containerPrefix + "component"
	docker(t, slices.Concat([]string{"run", "-d", "--name", component, "-v", page + ":/www:ro"}, on("api--metrics.shop-web.svc.cluster.local"),
		[]string{"busybox:1.36", "httpd", "-f", "-p", "9090", "-h", "/www"})...)
	t.Cleanup(func() { removePod(component) })
	mimir := startPod(t, r, deployment(t, r, "mimir"), 13241, podVolumes{}, on("mimir"), nil)
	eventually(t, 90*time.Second, "Mimir ready", answers(mimir+"/ready"))
	startPod(t, r, deployment(t, r, "alloy"), 13242, podVolumes{}, on("alloy"), nil)

	query := `orders_total{application="shop",domain="web",component="api",exported_application="bank"}`
	eventually(t, 3*time.Minute, "the metric of the component in Mimir", func() bool {
		return bodyHas(mimir+"/prometheus/api/v1/query?query="+url.QueryEscape(query), `"7"`)
	})

	grafana := startPod(t, r, deployment(t, r, "grafana"), 13243, podVolumes{}, on("grafana"), nil)
	eventually(t, 90*time.Second, "Grafana ready", answers(grafana+"/api/health"))
	checkDashboard(t, r, grafana)
}

// checkDashboard asks Grafana what each chart of its dashboard shows, and what there is to choose from.
func checkDashboard(t *testing.T, r *ChoClusterReconciler, grafana string) {
	t.Helper()
	login := &corev1.Secret{}
	if err := r.Get(context.Background(), types.NamespacedName{Name: grafanaLoginSecret, Namespace: monitoringNS}, login); err != nil {
		t.Fatal(err)
	}
	ask := func(method, path, body string) (int, string) {
		t.Helper()
		request, err := http.NewRequest(method, grafana+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.SetBasicAuth("admin", string(login.Data["password"]))
		request.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var answer bytes.Buffer
		_, _ = answer.ReadFrom(resp.Body)
		return resp.StatusCode, answer.String()
	}
	eventually(t, 30*time.Second, "the dashboard in Grafana", func() bool {
		code, _ := ask(http.MethodGet, "/api/dashboards/uid/chorister-components", "")
		return code == http.StatusOK
	})
	choice := strings.NewReplacer("$application", "shop", "$domain", "web", "$component", "api", "$metric", "orders_total")
	_, dashboard := grafanaFiles(t, r)
	for _, panel := range dashboard.Panels {
		for _, target := range panel.Targets {
			query, _ := json.Marshal(map[string]any{"from": "now-15m", "to": "now", "queries": []any{map[string]any{"refId": "A",
				"datasource": map[string]string{"uid": "mimir"}, "expr": choice.Replace(target.Expr), "range": true, "intervalMs": 60000, "maxDataPoints": 100}}})
			// A rate needs two values, a minute apart.
			eventually(t, 3*time.Minute, panel.Title+" shows something", func() bool {
				code, answer := ask(http.MethodPost, "/api/ds/query", string(query))
				return code == http.StatusOK && strings.Contains(answer, `"values":[[`)
			})
		}
	}
	for _, variable := range dashboard.Templating.List {
		match := regexp.MustCompile(`^label_values\((.+), (\w+)\)$`).FindStringSubmatch(variable.Query)
		if match == nil {
			t.Fatalf("%s: %s", variable.Name, variable.Query)
		}
		want := choice.Replace("$" + variable.Name)
		if _, answer := ask(http.MethodGet, "/api/datasources/uid/mimir/resources/api/v1/label/"+match[2]+"/values?match[]="+
			url.QueryEscape(choice.Replace(match[1])), ""); !strings.Contains(answer, `"`+want+`"`) {
			t.Errorf("%s: no %s to choose from: %s", variable.Name, want, answer)
		}
	}
}

// Mimir's metrics go to a stand-in for S3 here.
func TestMimirImageWithBucket(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{
		CloudProvider: &choristerv1alpha1.CloudProviderSpec{Provider: "aws", Region: "eu-west-1"},
	})
	address := startS3(t, 13231, "cho-observability-c-metrics")
	url := startPod(t, r, deployment(t, r, "mimir"), 13230, podVolumes{},
		[]string{"-e", "AWS_ACCESS_KEY_ID=test", "-e", "AWS_SECRET_ACCESS_KEY=test"},
		[]string{"-blocks-storage.s3.endpoint=" + address, "-blocks-storage.s3.insecure=true", "-blocks-storage.s3.bucket-lookup-type=path"})
	eventually(t, 90*time.Second, "Mimir ready", answers(url+"/ready"))
	checkMetrics(t, url)
}

// The metrics outlive a pod that ends without a word.
func TestMimirImageKeepsMetrics(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	volumes := podVolumes{}
	url := startPod(t, r, deployment(t, r, "mimir"), 13232, volumes, nil, nil)
	eventually(t, 90*time.Second, "Mimir ready", answers(url+"/ready"))
	checkMetrics(t, url)
	removePod(containerPrefix + "mimir")
	startPod(t, r, deployment(t, r, "mimir"), 13232, volumes, nil, nil)
	eventually(t, 90*time.Second, "Mimir ready again", answers(url+"/ready"))
	eventually(t, 10*time.Second, "the metric from before", func() bool {
		return bodyHas(url+"/prometheus/api/v1/query?query=up_test", `"7"`)
	})
}

// checkMetrics writes a value to Mimir and reads it back.
func checkMetrics(t *testing.T, url string) {
	t.Helper()
	metric := fmt.Sprintf(`{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"up_test","gauge":{"dataPoints":[{"timeUnixNano":"%d","asDouble":7}]}}]}]}]}`,
		time.Now().UnixNano())
	resp, err := http.Post(url+"/otlp/v1/metrics", "application/json", strings.NewReader(metric))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("write a metric: %v %v", resp, err)
	}
	eventually(t, 10*time.Second, "the metric read back", func() bool {
		return bodyHas(url+"/prometheus/api/v1/query?query=up_test", `"7"`)
	})
}

// Grafana lets nobody in but with the password of its Secret.
func TestGrafanaImageAsksForItsOwnPassword(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	url := startPod(t, r, deployment(t, r, "grafana"), 13251, podVolumes{}, nil, nil)
	eventually(t, 90*time.Second, "Grafana ready", answers(url+"/api/health"))
	status := func(method, path, user, password string) int {
		t.Helper()
		request, err := http.NewRequest(method, url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			request.SetBasicAuth(user, password)
		}
		resp, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for _, path := range []string{"/api/user", "/api/datasources", "/api/search"} {
		if got := status(http.MethodGet, path, "admin", "admin"); got != http.StatusUnauthorized {
			t.Errorf("GET %s with the login of the image: %d", path, got)
		}
		if got := status(http.MethodGet, path, "", ""); got != http.StatusUnauthorized {
			t.Errorf("GET %s without a login: %d", path, got)
		}
	}
	if got := status(http.MethodPost, "/api/user/signup", "", ""); got == http.StatusOK {
		t.Error("anybody can sign up")
	}

	secret := &corev1.Secret{}
	if err := r.Get(context.Background(), types.NamespacedName{Name: "grafana-login", Namespace: monitoringNS}, secret); err != nil {
		t.Fatal(err)
	}
	if got := status(http.MethodGet, "/api/datasources", string(secret.Data["username"]), string(secret.Data["password"])); got != http.StatusOK {
		t.Errorf("with the password of the Secret: %d", got)
	}
	if logs := docker(t, "logs", containerPrefix+"grafana"); strings.Contains(logs, string(secret.Data["password"])) {
		t.Error("the password stands in the log of Grafana")
	}
}
