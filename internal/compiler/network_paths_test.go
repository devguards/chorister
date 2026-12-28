package compiler

import (
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestAPathBelongsToOneNetwork(t *testing.T) {
	made := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	network := func(name string, age int, routes ...choristerv1alpha1.NetworkRouteSpec) choristerv1alpha1.ChoNetwork {
		return choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop-web", CreationTimestamp: metav1.NewTime(made.Add(-time.Duration(age) * time.Hour))},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: "shop", Domain: "web", Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Routes: routes}}}
	}
	open := func(path string) choristerv1alpha1.NetworkRouteSpec {
		return choristerv1alpha1.NetworkRouteSpec{Path: path, Auth: "none"}
	}
	asks := func(path string) choristerv1alpha1.NetworkRouteSpec {
		return choristerv1alpha1.NetworkRouteSpec{Path: path}
	}
	onRecord := func(n choristerv1alpha1.ChoNetwork, path string) choristerv1alpha1.ChoNetwork {
		n.Status.Audited = &choristerv1alpha1.AuditedState{Facts: []string{OpenFact + IngressPath(&n, path)}}
		return n
	}
	elsewhere := network("b", 2, open("/a"))
	elsewhere.Namespace, elsewhere.Spec.Domain = "shop-api", "api"
	sandbox := network("b", 2, open("/a"))
	sandbox.Namespace = "shop-web-sandbox-dana"
	for name, tt := range map[string]struct {
		a, b   choristerv1alpha1.ChoNetwork
		shared []string
		first  string // whose it is
	}{
		"both open":                  {network("a", 1, open("/a")), network("b", 2, open("/a")), []string{"/a"}, "b"},
		"of the same age":            {network("a", 1, open("/a")), network("b", 1, open("/a")), []string{"/a"}, "a"},
		"the younger one is open":    {onRecord(network("a", 1, open("/a")), "/a"), network("b", 2, open("/a")), []string{"/a"}, "a"},
		"a login, and it was first":  {network("a", 3, asks("/a")), network("b", 2, open("/a")), []string{"/a"}, "a"},
		"a login on one that opened": {network("a", 3, asks("/a")), onRecord(network("b", 2, open("/a")), "/a"), []string{"/a"}, "b"},
		"nobody publishes it":        {network("a", 1, asks("/a")), network("b", 2, asks("/a")), nil, ""},
		"one below the other":        {network("a", 1, open("/a")), network("b", 2, open("/a/b"), asks("/a/"), asks("/a/*")), nil, ""},
		"in a sandbox":               {network("a", 1, open("/a")), sandbox, nil, ""},
		"another domain":             {network("a", 1, open("/a")), elsewhere, nil, ""},
	} {
		if got, back := SharedPaths(&tt.a, &tt.b), SharedPaths(&tt.b, &tt.a); !slices.Equal(got, tt.shared) || !slices.Equal(back, tt.shared) {
			t.Errorf("%s: share %v and %v, want %v", name, got, back, tt.shared)
		}
		all := []choristerv1alpha1.ChoNetwork{tt.a, tt.b}
		for i, one := range all {
			own, others := OwnPaths(&one, all)
			loses := tt.first != "" && tt.first != one.Name
			if want := len(one.Spec.Ingress.Routes); loses && (len(own.Spec.Ingress.Routes) != want-1 || others["/a"] != tt.first) || !loses && (len(own.Spec.Ingress.Routes) != want || len(others) > 0) {
				t.Errorf("%s: %s has %v of its own, and %v belong to others", name, one.Name, own.Spec.Ingress.Routes, others)
			}
			if len(all[i].Spec.Ingress.Routes) == 0 {
				t.Errorf("%s: OwnPaths changed what it got", name)
			}
		}
	}
	a, b := network("a", 1), onRecord(network("b", 2, open("/a")), "/a")
	b.Spec.Ingress.Port = 9090
	b = onRecord(b, "/a")
	if got := StillOpen(&a, []choristerv1alpha1.ChoNetwork{a, b}, []string{"internet to shop/web:8080/a without a login", "internet to shop/web:8080/b without a login", "shop/web to a.example:443"}); !slices.Equal(got, []string{"/a through ChoNetwork b"}) {
		t.Errorf("still open: %v", got)
	}
}

func TestWrongPort(t *testing.T) {
	compute := func(port *int32) *choristerv1alpha1.ChoCompute {
		return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Spec: choristerv1alpha1.ChoComputeSpec{Port: port}}
	}
	for name, tt := range map[string]struct {
		auth    string
		port    int
		compute *choristerv1alpha1.ChoCompute
		want    string
	}{
		"as the program has it":    {"none", 8080, compute(ptr.To[int32](8080)), ""},
		"another one":              {"none", 9090, compute(ptr.To[int32](8080)), "ingress.port of ChoNetwork web is 9090, but ChoCompute web has port 8080, so nothing answers there"},
		"none":                     {"none", 8080, compute(nil), "ingress.port of ChoNetwork web is 8080, but ChoCompute web has no port, so nothing answers there"},
		"nothing published anyway": {"", 9090, compute(ptr.To[int32](8080)), ""},
	} {
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Spec: choristerv1alpha1.ChoNetworkSpec{
			Ingress: &choristerv1alpha1.NetworkIngressSpec{Port: tt.port, Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/a", Auth: tt.auth}}}}}
		if got := WrongPort(network, tt.compute); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	if got := WrongPort(&choristerv1alpha1.ChoNetwork{}, compute(nil)); got != "" {
		t.Errorf("without ingress: %q", got)
	}
}
