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
package access

import (
	"maps"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	web = "shop-web"
	set = "true"
)

// shop is an application with the policies chorister writes for it: payments uses auth,
// which is restricted, and web uses a domain of the application bank. Payments has a
// ChoNetwork. Each namespace runs the pods api and db.
func shop(t *testing.T, change func(shop *choristerv1alpha1.ChoApplication)) *Input {
	t.Helper()
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system", Annotations: map[string]string{}},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Policy: choristerv1alpha1.ApplicationPolicy{Network: &choristerv1alpha1.AppNetworkPolicy{
				Egress:  &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "api.example.com", Port: 443}}},
				Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://i.example.com"}}},
			}},
			Domains: []choristerv1alpha1.DomainSpec{
				{Name: "payments", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
				{Name: "auth", Sensitivity: "restricted", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
				{Name: "web"},
			},
			Links: []choristerv1alpha1.LinkSpec{{Name: "pricing", Target: "bank", TargetDomain: "pricing", Port: 8080, Consumers: []string{"web"}}},
		}}
	bank := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "pricing", Supplies: &choristerv1alpha1.SupplySpec{
			Services: []string{"api"}, Port: 8080, Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "shop", Domain: "web"}}}}}}}
	network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop-payments"}, Spec: choristerv1alpha1.ChoNetworkSpec{
		Application: "shop", Domain: "payments",
		Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080,
			Auth:   &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://i.example.com/k", Issuer: "https://i.example.com"}},
			Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/open", Auth: "none"}, {Path: "/closed"}}},
		Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.example.com"}},
	}}
	if change != nil {
		change(app)
	}
	in := &Input{App: app, DNS: compiler.UsualDNS(), Applications: []choristerv1alpha1.ChoApplication{*app, *bank}, Networks: []choristerv1alpha1.ChoNetwork{*network}}

	addNamespace := func(name, owner string, labels map[string]string) {
		all := map[string]string{corev1.LabelMetadataName: name}
		pod := map[string]string{}
		for key, value := range labels {
			all[key], pod[key] = value, value
		}
		ns := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: all}}
		if owner != "" {
			ns.Annotations = map[string]string{ownership.Annotation: owner}
		}
		in.Namespaces = append(in.Namespaces, ns)
		for _, service := range []string{"api", "db"} {
			labels := map[string]string{"app": service}
			maps.Copy(labels, pod)
			in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: service, Namespace: name, Labels: labels},
				Status: corev1.PodStatus{Phase: corev1.PodRunning}})
		}
	}
	for _, a := range []*choristerv1alpha1.ChoApplication{app, bank} {
		for _, domain := range a.Spec.Domains {
			claim := ownership.ForDomain(a, domain.Name)
			addNamespace(claim.Namespace, claim.Owner, claim.Labels)
		}
	}
	addNamespace("outside", "", nil)
	for i := range in.Pods {
		if pod := &in.Pods[i]; pod.Namespace == web && pod.Name == "api" {
			pod.Spec.Containers = []corev1.Container{{Ports: []corev1.ContainerPort{{Name: "web", ContainerPort: 3000}}}}
		}
	}
	in.Namespaces = append(in.Namespaces, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}})
	in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system", Labels: map[string]string{"k8s-app": "kube-dns"}}})

	apps := map[string]*choristerv1alpha1.ChoApplication{"shop": app, "bank": bank}
	for _, a := range apps {
		for _, domain := range a.Spec.Domains {
			for _, o := range slices.Concat(compiler.CompileDomainPolicies(a, domain.Name, owners(in), in.DNS, in.Databases), compiler.CompileLinkPolicies(a, domain.Name, apps, owners(in), in.Databases)) {
				switch o := o.(type) {
				case *networkingv1.NetworkPolicy:
					in.NetworkPolicies = append(in.NetworkPolicies, *o)
				case *unstructured.Unstructured:
					in.CiliumPolicies = append(in.CiliumPolicies, *o)
				}
			}
		}
	}
	objects, problems := validation.CompileNetwork(network, app, compiler.UsualDNS())
	if len(problems) > 0 && len(app.Annotations) == 0 {
		t.Fatal(problems)
	}
	for _, o := range objects {
		if o.GetKind() == kindCiliumPolicy {
			in.CiliumPolicies = append(in.CiliumPolicies, *o)
		}
	}
	return in
}

// bad adds a policy that somebody wrote by hand.
func bad(t *testing.T, in *Input, text string) {
	t.Helper()
	o := unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(text), &o.Object); err != nil {
		t.Fatal(err)
	}
	if o.GetKind() != kindNetworkPolicy {
		in.CiliumPolicies = append(in.CiliumPolicies, o)
		return
	}
	policy := networkingv1.NetworkPolicy{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &policy); err != nil {
		t.Fatal(err)
	}
	in.NetworkPolicies = append(in.NetworkPolicies, policy)
}

func rows(m *Matrix, verdict Verdict) []string {
	var found []string
	for i := range m.Rows {
		if r := &m.Rows[i]; r.Verdict == verdict {
			line := r.From + " -> " + r.To + " " + r.Ports
			if len(r.Only) > 0 {
				line += " only " + strings.Join(r.Only, ", ")
			}
			found = append(found, line)
		}
	}
	return found
}

func expect(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %s\nwant %s", what, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// A cluster can have its DNS servers somewhere else, and a cache in front of them.
func TestDNSOfTheClusterIsDeclared(t *testing.T) {
	in := shop(t, nil)
	in.DNS = choristerv1alpha1.DNSSpec{ClusterDomain: "corp.example", Servers: []choristerv1alpha1.DNSServer{
		{Namespace: "kube-system", PodLabels: map[string]string{"k8s-app": "node-local-dns"}, Port: 53},
		{Namespace: "openshift-dns", PodLabels: map[string]string{"dns": "default"}, Port: 5353}}}
	in.Namespaces = append(in.Namespaces, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "openshift-dns"}})
	in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "openshift-dns", Labels: map[string]string{"dns": "default"}}})
	const namespace = "shop-web"
	var closed []string
	for _, line := range rows(Compare(in), Closed) {
		if strings.HasPrefix(line, namespace) {
			closed = append(closed, line)
		}
	}
	expect(t, "closed with the usual policy", closed,
		"shop-web (all pods) -> kube-system/node-local-dns TCP 53, UDP 53",
		"shop-web (all pods) -> openshift-dns (other pods) TCP 5353, UDP 5353")
	for i := range in.CiliumPolicies {
		if p := &in.CiliumPolicies[i]; p.GetName() == "allow-dns" {
			p.Object["spec"] = compiler.CompileAllowDNS(p.GetNamespace(), nil, in.DNS).(*unstructured.Unstructured).Object["spec"]
		}
	}
	for _, line := range rows(Compare(in), Open) {
		if strings.HasPrefix(line, namespace) && strings.Contains(line, "lookups") {
			closed = slices.DeleteFunc(closed, func(c string) bool { return line == c+" only lookups of names in corp.example" })
		}
	}
	expect(t, "closed with the policy for these servers", closed)
}

// The pods of a database need the API server. A pod that only has their label gets nothing.
func TestWayOfADatabaseIsDeclared(t *testing.T) {
	in := shop(t, nil)
	in.Databases = compiler.Databases{APIPort: 6443, List: []choristerv1alpha1.ChoDatabase{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-web", Name: "main"},
		Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "web"}}}}
	for name, account := range map[string]string{"web-main-0": "web-main-patroni", "posing": "default"} {
		in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop-web", Labels: map[string]string{"app": "StackGresCluster"}},
			Spec: corev1.PodSpec{ServiceAccountName: account}, Status: corev1.PodStatus{Phase: corev1.PodRunning}})
	}
	ways := func(verdict Verdict) (found []string) {
		m := Compare(in)
		for i := range m.Rows {
			if r := &m.Rows[i]; r.Verdict == verdict && r.To == "the Kubernetes API server" {
				for _, end := range m.Ends {
					if end.Name == r.From && len(end.Pods) > 0 {
						found = append(found, strings.Join(end.Pods, ",")+" "+r.Ports)
					}
				}
			}
		}
		return found
	}
	expect(t, "closed without the policy", ways(Closed), "shop-web/web-main-0 TCP 6443")
	for _, o := range compiler.CompileDatabaseAccess("shop-web", nil, in.Databases, in.DNS) {
		in.CiliumPolicies = append(in.CiliumPolicies, *o.(*unstructured.Unstructured))
	}
	expect(t, "open with it", ways(Open), "shop-web/web-main-0 TCP 6443")
	if n := Compare(in).Count(); n.NotDeclared+n.Closed+n.Unknown != 0 {
		t.Errorf("differences: %v", Compare(in).Differences())
	}
}

// The collector gets to the metrics of a component that says where they are, with that one
// request, and gets nowhere else. Who only has its label or runs next to it gets nowhere.
func TestWayToTheMetricsIsDeclared(t *testing.T) {
	collected := func(t *testing.T, change func(shop *choristerv1alpha1.ChoApplication), domain string) *Input {
		in := shop(t, change)
		in.Metrics = compiler.Metrics{Collector: "cho-monitoring", Computes: []choristerv1alpha1.ChoCompute{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-" + domain, Name: "api"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "shop", Domain: domain, Metrics: &choristerv1alpha1.MetricsSpec{Port: 8080, Path: "/app.metrics"}}}}}
		in.Namespaces = append(in.Namespaces, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cho-monitoring"}})
		for at, name := range map[string]string{"cho-monitoring/alloy": "alloy", "cho-monitoring/grafana": "grafana", "outside/posing": "alloy"} {
			namespace, pod, _ := strings.Cut(at, "/")
			in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: pod, Namespace: namespace, Labels: map[string]string{"app": name}},
				Status: corev1.PodStatus{Phase: corev1.PodRunning}})
		}
		return in
	}
	monitoring := func(m *Matrix, verdict Verdict) []string {
		return slices.DeleteFunc(rows(m, verdict), func(row string) bool {
			return !strings.Contains(row, "cho-monitoring") && !strings.Contains(row, "alloy")
		})
	}
	for _, domain := range []string{"web", "auth"} { // The second one is restricted.
		in := collected(t, nil, domain)
		row := "cho-monitoring/alloy -> shop-" + domain + "/api TCP 8080 only HTTP requests with method GET and path /app\\.metrics"
		expect(t, "closed without the policy", monitoring(Compare(in), Closed), strings.TrimSuffix(row, " only HTTP requests with method GET and path /app\\.metrics"))
		for _, o := range compiler.CompileMetricsAccess(in.App, domain, in.Metrics) {
			in.CiliumPolicies = append(in.CiliumPolicies, *o.(*unstructured.Unstructured))
		}
		m := Compare(in)
		expect(t, "open with it", monitoring(m, Open), row)
		if n := m.Count(); n.NotDeclared+n.Closed+n.Unknown != 0 {
			t.Errorf("differences: %v", m.Differences())
		}
		if i := slices.IndexFunc(m.Rows, func(r Row) bool { return r.From == "cho-monitoring/alloy" }); i < 0 || !slices.Equal(m.Rows[i].DeclaredBy, []string{"metrics of ChoCompute shop-" + domain + "/api"}) {
			t.Error("the row doesn't say which ChoCompute declares it")
		}
		in.Metrics.Computes[0].Spec.Metrics = nil
		if m := Compare(in); len(monitoring(m, NotDeclared)) != 1 {
			t.Errorf("open without a declaration: %v", m.Differences())
		}
	}
	in := collected(t, func(shop *choristerv1alpha1.ChoApplication) {
		shop.Annotations[choristerv1alpha1.IsolateAnnotationPrefix+"web"] = set
	}, "web")
	if policies := compiler.CompileMetricsAccess(in.App, "web", in.Metrics); len(policies) != 0 {
		t.Errorf("an isolated domain is open to the collector: %v", policies)
	}
	expect(t, "open in an isolated domain", monitoring(Compare(in), Open))
}

// Where databases are backed up to, only they reach it, wherever it is.
func TestWayToTheBucketIsDeclared(t *testing.T) {
	for want, bucket := range map[string]*compiler.BucketAddress{
		"shop-web/web-main-0 -> s3.example.com TCP 443":  {Host: "s3.example.com", Port: 443},
		"shop-web/web-main-0 -> kube-system/s3 TCP 9090": {Host: "s3.kube-system.svc", Port: 9090, Service: "s3", Namespace: "kube-system", Pods: map[string]string{"app": "s3"}},
	} {
		in := shop(t, nil)
		in.Databases = compiler.Databases{APIPort: 6443, Bucket: bucket, List: []choristerv1alpha1.ChoDatabase{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-web", Name: "main"},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "web"}}}}
		run := func(namespace, name, app, account string) {
			in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: map[string]string{"app": app}},
				Spec: corev1.PodSpec{ServiceAccountName: account}, Status: corev1.PodStatus{Phase: corev1.PodRunning}})
		}
		run("shop-web", "web-main-0", "StackGresCluster", "web-main-patroni")
		run("shop-web", "posing", "StackGresCluster", "default")
		run("shop-web", "starts-backup", "StackGresBackup", "web-main-backup")
		run("kube-system", "s3", "s3", "default")
		for _, o := range compiler.CompileDatabaseAccess("shop-web", nil, in.Databases, in.DNS) {
			in.CiliumPolicies = append(in.CiliumPolicies, *o.(*unstructured.Unstructured))
		}
		m := Compare(in)
		pods := map[string]string{}
		for _, end := range m.Ends {
			pods[end.Name] = strings.Join(end.Pods, ",")
		}
		var open []string
		for i := range m.Rows {
			r := &m.Rows[i]
			if to := strings.Fields(want)[2]; r.Verdict == Open && pods[r.From] != "" && (r.To == to || pods[r.To] == to) && r.From != r.To {
				open = append(open, pods[r.From]+" -> "+to+" "+r.Ports)
			}
		}
		expect(t, "open to the bucket", open, want)
		if n := m.Count(); n.NotDeclared+n.Closed != 0 {
			t.Errorf("differences: %v", m.Differences())
		}
	}
}

// While chorister makes the last backup of a database, its domain is closed but for what the database needs and what is within it.
func TestDomainThatWasTakenOut(t *testing.T) {
	in := shop(t, nil)
	in.App.Spec.Domains, in.App.Spec.Links = in.App.Spec.Domains[:2], nil // without web
	in.App.Status.DomainNamespaces = map[string]string{"payments": "shop-payments", "auth": "shop-auth", "web": "shop-web"}
	in.Applications[0] = *in.App
	in.Databases = compiler.Databases{APIPort: 6443, Bucket: &compiler.BucketAddress{Host: "s3.example.com", Port: 443},
		List: []choristerv1alpha1.ChoDatabase{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-web", Name: "main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "web"}}}}
	in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-main-0", Namespace: "shop-web", Labels: map[string]string{"app": "StackGresCluster"}},
		Spec: corev1.PodSpec{ServiceAccountName: "web-main-patroni"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}})
	in.NetworkPolicies = slices.DeleteFunc(in.NetworkPolicies, func(p networkingv1.NetworkPolicy) bool { return p.Namespace == "shop-web" })
	in.CiliumPolicies = slices.DeleteFunc(in.CiliumPolicies, func(p unstructured.Unstructured) bool { return p.GetNamespace() == "shop-web" })
	in.NetworkPolicies = append(in.NetworkPolicies, *compiler.CompileDefaultDeny("shop-web", nil), *compiler.CompileAllowSameNamespace("shop-web", nil))
	for _, o := range append(compiler.CompileDatabaseAccess("shop-web", nil, in.Databases, in.DNS), compiler.CompileAllowDNS("shop-web", nil, in.DNS)) {
		in.CiliumPolicies = append(in.CiliumPolicies, *o.(*unstructured.Unstructured))
	}
	ofWeb := func(m *Matrix, verdict Verdict) []string {
		return slices.DeleteFunc(rows(m, verdict), func(row string) bool { return !strings.Contains(row, "shop-web") })
	}
	m := Compare(in)
	open := strings.Join(ofWeb(m, Open), "\n")
	for _, way := range []string{"s3.example.com TCP 443", "the Kubernetes API server TCP 6443", "kube-system/kube-dns TCP 53", "shop-web (all pods) everything"} {
		if !strings.Contains(open, way) {
			t.Errorf("no way to %s in:\n%s", way, open)
		}
	}
	if n := m.Count(); n.NotDeclared+n.Closed+n.Unknown != 0 {
		t.Errorf("differences: %v", m.Differences())
	}

	in.NetworkPolicies = append(in.NetworkPolicies, networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "shop-web"}, Spec: networkingv1.NetworkPolicySpec{
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}, Ingress: []networkingv1.NetworkPolicyIngressRule{{}}}})
	if got := ofWeb(Compare(in), NotDeclared); len(got) == 0 {
		t.Error("somebody opened the domain that was taken out, and the matrix doesn't have it")
	}
}

// Chorister leaves the policies within the domain, for the lookups and for the metrics there, too, until the namespace has gone.
func TestDomainWithoutADatabaseThatWasTakenOut(t *testing.T) {
	in := shop(t, nil)
	in.App.Spec.Domains, in.App.Spec.Links = in.App.Spec.Domains[:2], nil // without web
	in.App.Status.DomainNamespaces = map[string]string{"payments": "shop-payments", "auth": "shop-auth", "web": "shop-web"}
	in.Applications[0] = *in.App
	in.NetworkPolicies = slices.DeleteFunc(in.NetworkPolicies, func(p networkingv1.NetworkPolicy) bool { return p.Namespace == "shop-web" })
	in.CiliumPolicies = slices.DeleteFunc(in.CiliumPolicies, func(p unstructured.Unstructured) bool { return p.GetNamespace() == "shop-web" })
	in.NetworkPolicies = append(in.NetworkPolicies, *compiler.CompileDefaultDeny("shop-web", nil), *compiler.CompileAllowSameNamespace("shop-web", nil))
	in.CiliumPolicies = append(in.CiliumPolicies, *compiler.CompileAllowDNS("shop-web", nil, in.DNS).(*unstructured.Unstructured))
	in.Metrics = compiler.Metrics{Collector: "cho-monitoring", Computes: []choristerv1alpha1.ChoCompute{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-web", Name: "api"},
		Spec: choristerv1alpha1.ChoComputeSpec{Application: "shop", Domain: "web", Metrics: &choristerv1alpha1.MetricsSpec{Port: 8080, Path: "/m"}}}}}
	in.Namespaces = append(in.Namespaces, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cho-monitoring"}})
	in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "alloy", Namespace: "cho-monitoring", Labels: map[string]string{"app": compiler.CollectorApp}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning}})
	for _, o := range compiler.CompileMetricsAccess(in.App, "web", in.Metrics) {
		in.CiliumPolicies = append(in.CiliumPolicies, *o.(*unstructured.Unstructured))
	}
	if m := Compare(in); m.Count().NotDeclared+m.Count().Closed+m.Count().Unknown != 0 {
		t.Errorf("differences: %v", m.Differences())
	}
}

func TestWhatChoristerWritesIsAsDeclared(t *testing.T) {
	m := Compare(shop(t, nil))
	const dns = " -> kube-system/kube-dns TCP 53, UDP 53 only "
	expect(t, "open", rows(m, Open),
		"shop-auth (all pods)"+dns+"lookups of names in cluster.local",
		"shop-auth (all pods) -> shop-auth (all pods) everything",
		"shop-payments (all pods) -> shop-auth/api TCP 8080 only HTTP requests",
		"shop-payments (all pods) -> shop-payments (all pods) everything",
		"shop-payments (other pods) -> api.example.com TCP 443",
		"shop-payments (other pods)"+dns+"lookups of api.example.com, lookups of names in cluster.local",
		"shop-payments (other pods) (none runs now)"+dns+"lookups of names in cluster.local",
		"shop-payments/api -> api.example.com TCP 443",
		"shop-payments/api"+dns+"lookups of api.example.com, lookups of names in cluster.local",
		"shop-payments/api (none runs now)"+dns+"lookups of names in cluster.local",
		"shop-web (all pods) -> bank-pricing/api TCP 8080",
		"shop-web (all pods)"+dns+"lookups of names in cluster.local",
		"shop-web (all pods) -> shop-web (all pods) everything",
		"the internet through the gateway -> shop-payments/api TCP 8080")
	if n := m.Count(); n.NotDeclared+n.Closed+n.Unknown != 0 {
		t.Errorf("differences: %v", m.Differences())
	}
}

// The policies and what they do were tried with real traffic on Cilium 1.18, except where
// it says so.
func TestPoliciesWrittenByHand(t *testing.T) {
	const (
		network = "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: bad, namespace: shop-web}, spec: {podSelector: {}, "
		cilium  = "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: bad, namespace: shop-web}, "
	)
	everywhere := []string{"Cilium's health checks", "any other namespace (all pods)", "kube-system (all pods)", "pods that Cilium doesn't manage",
		"pods that are just starting", "the Kubernetes API server", "the internet (any address outside the cluster)", "the internet through the gateway", "the other nodes"}
	from := func(peers []string, to string) (all []string) {
		for _, peer := range peers {
			all = append(all, peer+" -> "+to)
		}
		return all
	}
	for _, c := range []struct {
		name, policy                 string
		notDeclared, unknown, closed []string
	}{
		{name: "everybody comes in", policy: network + "policyTypes: [Ingress], ingress: [{}]}}",
			notDeclared: from(everywhere, "shop-web (all pods) everything")},
		{name: "two halves of the internet", policy: network + "policyTypes: [Ingress], ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/1}}, {ipBlock: {cidr: 128.0.0.0/1}}]}]}}",
			notDeclared: from([]string{"addresses 0.0.0.0/1", "addresses 128.0.0.0/1"}, "shop-web (all pods) everything"),
			unknown:     from([]string{"the Kubernetes API server", "the other nodes"}, "shop-web (all pods) everything")},
		{name: "a label that no namespace has yet", policy: network + "policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {team: x}}}]}]}}",
			notDeclared: []string{"namespaces labelled team=x (all pods) -> shop-web (all pods) everything"}},
		{name: "one side only", policy: network + "policyTypes: [Egress], egress: [{to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop-auth}}}]}]}}"},
		{name: "a range of ports", policy: network + "policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: outside}}}], ports: [{port: 8000, endPort: 8100}]}]}}",
			notDeclared: []string{"outside (all pods) -> shop-web (all pods) TCP 8000-8100"}},
		{name: "a plain rule beside the one for HTTP", policy: strings.Replace(network, "namespace: shop-web", "namespace: shop-auth", 1) +
			"policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop-payments}}}], ports: [{port: 8080}]}]}}"},
		{name: "a plain rule beside the one for DNS", policy: network + "policyTypes: [Egress], egress: [{to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}}], ports: [{port: 53, protocol: UDP}]}]}}",
			notDeclared: lines("shop-web (all pods) -> kube-system", " (other pods) UDP 53", "/kube-dns UDP 53 only lookups of *")},
		{name: "everywhere but one namespace", policy: cilium + "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchExpressions: [{key: 'k8s:io.kubernetes.pod.namespace', operator: NotIn, values: [shop-auth]}]}]}]}}",
			notDeclared: from(everywhere, "shop-web (all pods) everything")},
		{name: "specs beside spec", policy: cilium + "specs: [{endpointSelector: {matchLabels: {app: db}}, egress: [{toEntities: [kube-apiserver]}]}]}",
			notDeclared: []string{"shop-web/db -> the Kubernetes API server everything"}},
		{name: "rules that open nothing", policy: cilium + "spec: {endpointSelector: {}, ingress: [{}], egress: [{toEndpoints: []}]}}"},
		{name: "pods of the own namespace", policy: cilium + "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {app: api}}]}]}}"},
		{name: "pods that have some label", policy: network + "policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: outside}}, podSelector: {matchExpressions: [{key: team, operator: Exists}]}}]}]}}",
			notDeclared: []string{"outside (pods labelled team) -> shop-web (all pods) everything"}},
		{name: "a range with an exception", policy: network + "policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 10.0.0.0/8, except: [10.1.0.0/16]}}], ports: [{port: 5432}]}, {to: [{ipBlock: {cidr: 10.1.2.0/24}}], ports: [{port: 6432}]}]}}",
			notDeclared: lines("shop-web (all pods) -> ", "addresses 10.0.0.0/8 except 10.1.0.0/16 TCP 5432", "addresses 10.1.2.0/24 TCP 6432"),
			unknown:     lines("shop-web (all pods) -> ", "the Kubernetes API server TCP 5432, TCP 6432", "the node a pod runs on TCP 5432, TCP 6432", "the other nodes TCP 5432, TCP 6432")},
		{name: "a named port", policy: network + "policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: outside}}}], ports: [{port: web}]}]}}",
			notDeclared: []string{"outside (all pods) -> shop-web/api TCP 3000"},
			unknown:     []string{"outside (all pods) -> shop-web (other pods) (none runs now) TCP all"}},
		{name: "a refusal", policy: cilium + "spec: {endpointSelector: {}, egressDeny: [{toEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': bank-pricing}}]}]}}",
			closed: []string{"shop-web (all pods) -> bank-pricing/api TCP 8080"}},
		{name: "questions about any host name", policy: cilium + "spec: {endpointSelector: {}, egress: [{toEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': kube-system, 'k8s:k8s-app': kube-dns}}], toPorts: [{ports: [{port: '53', protocol: UDP}], rules: {dns: [{matchPattern: '*'}]}}]}]}}",
			notDeclared: []string{"shop-web (all pods) -> kube-system/kube-dns UDP 53 only lookups of *, lookups of names in cluster.local"}}, // not tried
		{name: "authentication", policy: cilium + "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': outside}}], authentication: {mode: required}}]}}",
			unknown: []string{"outside (all pods) -> shop-web (all pods) everything"}},
		{name: "a refusal that can't be read", policy: cilium + "spec: {endpointSelector: {matchLabels: {app: db}}, egressDeny: [{toServices: [{k8sService: {serviceName: x}}]}]}}", // not tried
			unknown: []string{"shop-web/db -> bank-pricing/api TCP 8080", "shop-web/db -> kube-system/kube-dns TCP 53, UDP 53 only lookups of names in cluster.local",
				"shop-web/db -> shop-web (all pods) everything"}},
		{name: "the whole cluster", policy: "{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: bad}, spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': shop-web}}, " +
			"ingress: [{fromEndpoints: [{}], toPorts: [{ports: [{port: '9090', protocol: TCP}]}]}]}}",
			notDeclared: from([]string{"any other namespace (all pods)", "kube-system (all pods)"}, "shop-web (all pods) TCP 9090")},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := shop(t, nil)
			bad(t, in, c.policy)
			m := Compare(in)
			expect(t, "not declared", rows(m, NotDeclared), c.notDeclared...)
			expect(t, "unknown", rows(m, Unknown), c.unknown...)
			expect(t, "closed", rows(m, Closed), c.closed...)
		})
	}
}

func lines(from string, to ...string) (all []string) {
	for _, other := range to {
		all = append(all, from+other)
	}
	return all
}

func TestWhetherAPolicyCloses(t *testing.T) {
	for policy, want := range map[string]string{
		"ingress: [{}]": "shop-web (all pods) -> outside (all pods) everything",
		"ingress: [{}], egress: [{}], enableDefaultDeny: {ingress: false}": "outside (all pods) -> shop-web (all pods) everything",
	} {
		in := shop(t, nil)
		in.NetworkPolicies = slices.DeleteFunc(in.NetworkPolicies, func(p networkingv1.NetworkPolicy) bool { return p.Namespace == web })
		in.CiliumPolicies = slices.DeleteFunc(in.CiliumPolicies, func(p unstructured.Unstructured) bool { return p.GetNamespace() == web })
		bad(t, in, "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: only, namespace: shop-web}, spec: {endpointSelector: {}, "+policy+"}}")
		bad(t, in, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: none, namespace: outside}, spec: {podSelector: {matchLabels: {app: nothing}}}}")
		open := slices.DeleteFunc(rows(Compare(in), NotDeclared), func(line string) bool { return !strings.Contains(line, "outside (all") })
		expect(t, policy, open, want)
	}
}

// Nobody has made a namespace yet that isn't declared, but somebody could.
func TestNamespaceOfTomorrow(t *testing.T) {
	in := shop(t, nil)
	in.Namespaces = slices.DeleteFunc(in.Namespaces, func(ns corev1.Namespace) bool { return ns.Name == "outside" || ns.Name == "kube-system" })
	bad(t, in, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: bad, namespace: shop-web}, spec: {podSelector: {}, "+
		"policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {}, podSelector: {matchLabels: {role: x}}}]}]}}")
	expect(t, "not declared", rows(Compare(in), NotDeclared), "any other namespace (pods labelled role=x) -> shop-web (all pods) everything")
}

func TestMissingPolicies(t *testing.T) {
	in := shop(t, nil)
	in.CiliumPolicies = slices.DeleteFunc(in.CiliumPolicies, func(o unstructured.Unstructured) bool { return strings.HasPrefix(o.GetName(), "allow-ingress-from") })
	m := Compare(in)
	expect(t, "closed", rows(m, Closed), "shop-payments (all pods) -> shop-auth/api TCP 8080")
	expect(t, "not declared", rows(m, NotDeclared))

	in.NetworkPolicies, in.CiliumPolicies = nil, nil
	if open := rows(Compare(in), NotDeclared); !slices.Contains(open, "any other namespace (all pods) -> shop-auth (all pods) everything") {
		t.Errorf("without policies everything is open, got %v", open)
	}
}

// Without the rule for HTTP, nothing limits the traffic to requests.
func TestDeclaredForRequestsOnly(t *testing.T) {
	in := shop(t, nil)
	in.CiliumPolicies = slices.DeleteFunc(in.CiliumPolicies, func(o unstructured.Unstructured) bool { return strings.HasPrefix(o.GetName(), "allow-ingress-from") })
	bad(t, in, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: bad, namespace: shop-auth}, spec: {podSelector: {}, "+
		"policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop-payments}}}], ports: [{port: 8080}]}]}}")
	expect(t, "not declared", rows(Compare(in), NotDeclared), "shop-payments (all pods) -> shop-auth/api TCP 8080")
}

func TestIsolatedDomain(t *testing.T) {
	isolate := func(app *choristerv1alpha1.ChoApplication) {
		app.Annotations[choristerv1alpha1.IsolateAnnotationPrefix+"payments"] = set
	}
	m := Compare(shop(t, isolate))
	expect(t, "closed", rows(m, Closed), "shop-payments (all pods) -> kube-system/kube-dns TCP 53, UDP 53", "shop-payments (all pods) -> shop-auth/api TCP 8080",
		"shop-payments (other pods) -> api.example.com TCP 443", "shop-payments/api -> api.example.com TCP 443",
		"the internet through the gateway -> shop-payments/api TCP 8080")
	expect(t, "not declared", rows(m, NotDeclared))

	open := shop(t, nil) // The policies as if nobody had isolated it.
	isolate(open.App)
	if n := Compare(open).Count(); n.NotDeclared == 0 || n.Closed != 0 {
		t.Errorf("an isolated domain that is open has to show: %+v", n)
	}
}

// The repair for an isolated domain is made in a sandbox, so that keeps its ways out. Production has none.
func TestSandboxOfAnIsolatedDomain(t *testing.T) {
	sandbox := choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "dana", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoSandboxSpec{Application: "shop", Domain: "payments", Name: "dana"}}
	claim := ownership.ForSandbox(&sandbox)
	from := claim.Namespace + "/api -> api.example.com TCP 443"
	for _, recorded := range []bool{true, false} {
		in := shop(t, func(app *choristerv1alpha1.ChoApplication) {
			app.Annotations[choristerv1alpha1.IsolateAnnotationPrefix+"payments"] = set
			app.Status.Audited = &choristerv1alpha1.AuditedState{}
			if recorded {
				app.Status.Audited.Facts = []string{"payments"}
			}
		})
		in.Sandboxes = append(in.Sandboxes, sandbox)
		labels := map[string]string{corev1.LabelMetadataName: claim.Namespace}
		maps.Copy(labels, claim.Labels)
		in.Namespaces = append(in.Namespaces, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace, Labels: labels,
			Annotations: map[string]string{ownership.Annotation: claim.Owner}}})
		pod := map[string]string{"app": "api"}
		maps.Copy(pod, claim.Labels)
		in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: claim.Namespace, Labels: pod}, Status: corev1.PodStatus{Phase: corev1.PodRunning}})
		network := in.Networks[0].DeepCopy()
		network.Namespace, network.Spec.Ingress = claim.Namespace, nil
		network.Status.Audited = &choristerv1alpha1.AuditedState{}
		in.Networks = append(in.Networks, *network)
		in.NetworkPolicies = append(in.NetworkPolicies, *compiler.CompileDefaultDeny(claim.Namespace, nil), *compiler.CompileAllowSameNamespace(claim.Namespace, nil))

		// Nothing opens before the log has the isolation, and then it isn't called closed on purpose.
		for _, row := range Compare(in).Rows {
			if row.From+" -> "+row.To+" "+row.Ports == from && (row.isolated || row.unrecorded == recorded) {
				t.Errorf("recorded %v: %+v", recorded, row)
			}
		}
		objects, _ := validation.CompileNetwork(network, in.App, in.DNS)
		for _, o := range objects {
			in.CiliumPolicies = append(in.CiliumPolicies, *o)
		}
		m := Compare(in)
		if !slices.Contains(rows(m, Open), from) {
			t.Errorf("the sandbox has no way out: %v", rows(m, Open))
		}
		expect(t, "not declared", rows(m, NotDeclared))
		if !slices.Contains(rows(m, Closed), "shop-payments/api -> api.example.com TCP 443") {
			t.Errorf("production isn't closed: %v", rows(m, Closed))
		}
	}
}

// A ChoNetwork can name a path that its application forbids. That doesn't declare it.
func TestForbiddenPathWithoutLogin(t *testing.T) {
	in := shop(t, nil) // The policies as if it were still allowed.
	in.App.Spec.Policy.Network.Ingress.AllowAnonymousRoutes = false
	m := Compare(in)
	expect(t, "not declared", rows(m, NotDeclared), "the internet through the gateway -> shop-payments/api TCP 8080")
	if !slices.ContainsFunc(m.NotAgreed, func(problem string) bool { return strings.Contains(problem, `path "/open"`) }) {
		t.Errorf("want the refused path named, got %v", m.NotAgreed)
	}
}

func TestWhatNoPolicyStops(t *testing.T) {
	in := shop(t, nil)
	in.Pods = append(in.Pods,
		corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "outside"}, Spec: corev1.PodSpec{HostNetwork: true, NodeName: "n1"}},
		corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "sneaky", Namespace: "shop-web"}, Spec: corev1.PodSpec{HostNetwork: true, NodeName: "n1"}})
	m := Compare(in)
	expect(t, "on the node's network", m.OnNodeNetwork, "outside/agent on n1", "shop-web/sneaky on n1")
	expect(t, "not declared", rows(m, NotDeclared), "shop-web/sneaky -> anywhere everything")

	in = shop(t, nil)
	in.NotEnforced = []NotEnforced{{Why: "it is turned off", Nodes: []string{"n1"}}}
	expect(t, "not declared", rows(Compare(in), NotDeclared), "anywhere -> every domain's pods on the node n1 everything")

	in = shop(t, nil)
	in.Namespaces = slices.DeleteFunc(in.Namespaces, func(ns corev1.Namespace) bool { return ns.Name == web })
	if n := Compare(in).Count(); n.Unknown != 1 {
		t.Errorf("a domain without a namespace has to count as unknown: %+v", n)
	}
}

// A domain that supplies its database, cache and queue opens one port of each, to the domain that
// declares it. Everything else that somebody could try stays closed.
func TestWayToTheDataOfAnotherDomain(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system"}}
	app.Spec.Domains = []choristerv1alpha1.DomainSpec{
		{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api", "main", "hot", "jobs"}, Port: 8080}},
		{Name: "other"},
		{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{
			{Domain: "auth", Services: []string{"main"}, Port: 5432}, {Domain: "auth", Services: []string{"hot"}, Port: 6379}, {Domain: "auth", Services: []string{"jobs"}, Port: 4222}}},
	}
	sandbox := choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "dana", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoSandboxSpec{Application: "shop", Domain: "web", Name: "dana"}}
	in := &Input{App: app, DNS: compiler.UsualDNS(), Applications: []choristerv1alpha1.ChoApplication{*app}, Sandboxes: []choristerv1alpha1.ChoSandbox{sandbox}}
	claims := make([]ownership.Claim, 0, 1+len(app.Spec.Domains))
	claims = append(claims, ownership.ForSandbox(&sandbox))
	for _, domain := range app.Spec.Domains {
		claims = append(claims, ownership.ForDomain(app, domain.Name))
	}
	run := func(namespace, name string, labels map[string]string) {
		in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels}, Status: corev1.PodStatus{Phase: corev1.PodRunning}})
	}
	for _, claim := range claims {
		in.Namespaces = append(in.Namespaces, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace,
			Labels: map[string]string{corev1.LabelMetadataName: claim.Namespace}, Annotations: map[string]string{ownership.Annotation: claim.Owner}}})
		at := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: claim.Namespace} }
		for _, name := range []string{"main", "beside"} {
			in.Databases.List = append(in.Databases.List, choristerv1alpha1.ChoDatabase{ObjectMeta: at(name), Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "auth"}})
			run(claim.Namespace, name+"-0", map[string]string{"app": "StackGresCluster", "stackgres.io/cluster-name": "auth-" + name})
		}
		in.Databases.Caches = append(in.Databases.Caches, choristerv1alpha1.ChoCache{ObjectMeta: at("hot")})
		in.Databases.Queues = append(in.Databases.Queues, choristerv1alpha1.ChoQueue{ObjectMeta: at("jobs")})
		for _, name := range []string{"api", "hot", "jobs"} {
			run(claim.Namespace, name, map[string]string{"app": name})
		}
		run(claim.Namespace, "backup", map[string]string{"app": "StackGresBackup", "stackgres.io/cluster-name": "auth-main"})
	}
	write := func() {
		in.NetworkPolicies, in.CiliumPolicies = nil, nil
		for _, domain := range app.Spec.Domains {
			for _, o := range compiler.CompileDomainPolicies(app, domain.Name, owners(in), in.DNS, in.Databases) {
				if policy, ok := o.(*networkingv1.NetworkPolicy); ok {
					in.NetworkPolicies = append(in.NetworkPolicies, *policy)
				}
			}
		}
		in.NetworkPolicies = append(in.NetworkPolicies, *compiler.CompileDefaultDeny(claims[0].Namespace, nil), *compiler.CompileAllowSameNamespace(claims[0].Namespace, nil))
	}
	between := func(verdict Verdict) (found []string) {
		for _, line := range rows(Compare(in), verdict) {
			from, to, _ := strings.Cut(line, " -> ")
			// The sandboxes and domains themselves are open inside.
			if fromPlace, _, _ := strings.Cut(from, " "); strings.HasPrefix(to, "shop-") && !strings.HasPrefix(to, strings.SplitN(fromPlace, "/", 2)[0]+" ") && !strings.HasPrefix(to, strings.SplitN(fromPlace, "/", 2)[0]+"/") {
				found = append(found, line)
			}
		}
		return found
	}
	for i := range in.Databases.List {
		if in.Databases.List[i].Namespace == "shop-auth" && in.Databases.List[i].Name == "main" {
			in.Databases.List[i].Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{User: "shop.web", Access: "write", Secret: "s", Admitted: true}, {User: "bank.web", Access: "read", Secret: "s", Admitted: true}}
		}
	}
	ways := []string{"shop-web (all pods) -> shop-auth/auth-main TCP 6432", "shop-web (all pods) -> shop-auth/hot TCP 6379", "shop-web (all pods) -> shop-auth/jobs TCP 4222"}
	write()
	expect(t, "open", between(Open), ways...)
	expect(t, "not declared", between(NotDeclared))
	expect(t, "closed", between(Closed))
	var by []string
	for _, row := range Compare(in).Rows {
		if row.To == "shop-auth/auth-main" && row.Ports == "TCP 6432" {
			by = append(by, row.DeclaredBy...)
		}
	}
	expect(t, "declared by", by, "consumes of all programs of domain web, supplies of domain auth: ChoDatabase main, port 5432 of its Service, login shop.web to main (write)")

	// Until PostgreSQL knows the login, chorister itself keeps the way closed.
	for i := range in.Databases.List {
		if db := &in.Databases.List[i]; db.Namespace == "shop-auth" && db.Name == "main" {
			db.Status.Consumers[0].Admitted = false
			write()
			expect(t, "closed without the login", between(Closed), ways[0])
			for _, row := range Compare(in).Rows {
				if row.To == "shop-auth/auth-main" && row.Verdict == Closed && (!row.waits || row.Why != "chorister opens it when the database knows the login of the consumer") {
					t.Errorf("doesn't say why: %+v", row)
				}
			}
			db.Status.Consumers[0].Admitted = true
			for _, row := range Compare(in).Rows {
				if row.Verdict == Closed && row.waits {
					t.Errorf("the database knows the login, so this is a difference: %+v", row)
				}
			}
			write()
		}
	}

	// For one program: the way of the whole domain is too wide now, on both sides.
	app.Spec.Domains[2].Consumes[0].Computes = []string{"api"}
	in.Databases.Computes = []choristerv1alpha1.ChoCompute{{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop-web"}}}
	narrow := "shop-web/api -> shop-auth/auth-main TCP 6432"
	if more := between(NotDeclared); !slices.Contains(more, "shop-web/hot -> shop-auth/auth-main TCP 6432") || slices.Contains(more, narrow) {
		t.Errorf("open to more than the one: %v", more)
	}
	write()
	expect(t, "open to one", between(Open), ways[1], ways[2], narrow)
	expect(t, "not declared for one", between(NotDeclared))
	for _, row := range Compare(in).Rows {
		if row.From == "shop-web/api" && row.To == "shop-auth/auth-main" {
			expect(t, "declared for one", row.DeclaredBy, "consumes of ChoCompute api of domain web, supplies of domain auth: ChoDatabase main, port 5432 of its Service, login shop.web to main (write)")
		}
	}
	app.Spec.Domains[2].Consumes[0].Computes = nil
	write()

	// The comparison doesn't go by the policies that chorister would write.
	in.Databases.List[2].Status.Lifecycle = "Archived" // main of auth
	expect(t, "open but archived", between(NotDeclared), ways[0])
	write()
	expect(t, "open after that", between(Open), ways[1:]...)
	expect(t, "not declared after that", between(NotDeclared))
	in.NetworkPolicies = nil
	bad(t, in, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: x, namespace: shop-auth}, spec: {podSelector: {}, policyTypes: [Ingress]}}")
	expect(t, "without the policies", between(Closed), ways[1:]...)
}

// Two ChoNetworks with the same path: only the one that it belongs to declares a way in.
func TestAPathOfAnotherNetworkIsNotDeclared(t *testing.T) {
	in := shop(t, nil)
	first := in.Networks[0].DeepCopy()
	path := compiler.PublicPaths(first.Spec.Ingress)
	second := first.DeepCopy()
	second.Name = "zz-second"
	second.Spec.Ingress.Routes = []choristerv1alpha1.NetworkRouteSpec{{Path: path[0], Auth: "none"}}
	in.Networks = append(in.Networks, *second)
	declared, _ := declarations(in, map[string]string{first.Namespace: first.Spec.Domain})
	var by []string
	for _, d := range declared {
		if strings.HasSuffix(d.by, " ingress") {
			by = append(by, d.by)
		}
	}
	if !slices.Equal(by, []string{"ChoNetwork " + first.Namespace + "/" + first.Name + " ingress"}) {
		t.Errorf("declared by %v", by)
	}
}
