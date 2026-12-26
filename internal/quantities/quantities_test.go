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

package quantities

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// endless are values that keep Go busy: with some, reading them is enough, with others comparing them. The digits are
// for how the time grows: a million of them took 1.2 seconds.
var endless = map[string]string{
	"1e2147483648":                           "9P",
	"-1e2147483648":                          "-9P",
	"1e-2147483648":                          "1n",
	"1e2147483647":                           "9P",
	"1e99999999999999999999999":              "9P",
	"1e-99999999999999999999999":             "1n",
	"12345678901234567890123e9999999":        "9P",
	"0e2147483648":                           "0",
	strings.Repeat("7", 3_000_000):           "9P",
	"0." + strings.Repeat("0", 99_999):       "0",
	"0." + strings.Repeat("0", 99_999) + "1": "1n",
	strings.Repeat("0", 99_999) + "250m":     "250m",
	strings.Repeat("0", 99_999) + "1.5Gi":    "1.5Gi",
	"0." + strings.Repeat("3", 99_999) + "k": "333.333333333",
	"0.05e002":                               "5",
	strings.Repeat("0", 99_999) + "120":      "120",
}

func inTime(t *testing.T, what string, do func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		do()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%.60s keeps Go busy", what)
	}
}

// use does what chorister does with quantities.
func use(q *resource.Quantity) {
	other := resource.MustParse("1.5")
	_ = q.Cmp(other)
	other.Add(*q)
	_, _, _, _ = q.Value(), q.MilliValue(), q.AsApproximateFloat64(), q.DeepCopy()
	_, _ = json.Marshal(other)
}

func TestTame(t *testing.T) {
	for text, want := range endless {
		if Error(text) == nil {
			t.Errorf("%.60s has no error", text)
		}
		app := fmt.Appendf(nil, `{"spec":{"policy":{"quotas":{"defaultPerDomain":{"cpu":%q,"memory":"1e99"}}}}}`, text)
		inTime(t, text, func() {
			tamed, found := Tame(app, &choristerv1alpha1.ChoApplication{})
			if len(found) != 1 || found[0].Path != "spec.policy.quotas.defaultPerDomain.cpu" || found[0].Text != text {
				t.Errorf("%.60s: found %.200v", text, found)
			}
			read := &choristerv1alpha1.ChoApplication{}
			if err := json.Unmarshal(tamed, read); err != nil {
				t.Errorf("%.60s: %v", text, err)
				return
			}
			quota := read.Spec.Policy.Quotas.DefaultPerDomain
			use(&quota.CPU)
			use(&quota.Memory)
			if expected := resource.MustParse(want); quota.CPU.Cmp(expected) != 0 {
				if diff := quota.CPU.AsApproximateFloat64()/expected.AsApproximateFloat64() - 1; diff > 1e-9 || diff < -1e-9 {
					t.Errorf("%.60s became %s, not %s", text, quota.CPU.String(), want)
				}
			}
			if _, err := Parse(text); err == nil {
				t.Errorf("Parse takes %.60s", text)
			}
		})
	}
}

func TestTameLeavesAlone(t *testing.T) {
	for _, text := range []string{"1", "1.5Gi", "1e18", "250m", "1e99", "", "none", strings.Repeat("1", 64)} {
		if err := Error(text); err != nil {
			t.Error(text, err)
		}
	}
	// Not a quantity, though it looks like one.
	compute := `{"metadata":{"annotations":{"a":"1e2147483648"}},"spec":{"env":[{"name":"LIMIT","value":"1e2147483648"}],"args":["1e2147483648"]}}`
	if tamed, found := Tame([]byte(compute), &choristerv1alpha1.ChoCompute{}); string(tamed) != compute || len(found) > 0 {
		t.Errorf("%v %s", found, tamed)
	}
}

// Whatever types come later, each quantity in them is found.
func TestTameFindsEveryQuantity(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	total := 0
	for gvk := range scheme.AllKnownTypes() {
		into, err := scheme.New(gvk)
		if err != nil || gvk.Group != choristerv1alpha1.GroupVersion.Group || strings.HasSuffix(gvk.Kind, "List") {
			continue
		}
		wrong := 0
		content, err := json.Marshal(wrongQuantities(reflect.TypeOf(into).Elem(), &wrong))
		if err != nil {
			t.Fatal(err)
		}
		total += wrong
		tamed, found := Tame(content, into)
		if len(found) != wrong {
			t.Errorf("%s has %d quantities, and %d are found", gvk.Kind, wrong, len(found))
			continue
		}
		inTime(t, gvk.Kind, func() {
			if err := json.Unmarshal(tamed, into); err != nil {
				t.Errorf("%s: %v", gvk.Kind, err)
			}
		})
	}
	if total < 20 {
		t.Errorf("only %d quantities in all kinds", total)
	}
}

// wrongQuantities returns the JSON of a type in which every quantity is wrong, and nothing else is there.
func wrongQuantities(t reflect.Type, count *int) any {
	switch {
	case t == quantity:
		*count++
		return "1e2147483648"
	case t.Kind() == reflect.Pointer:
		return wrongQuantities(t.Elem(), count)
	case t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8:
		if one := wrongQuantities(t.Elem(), count); one != nil {
			return []any{one}
		}
	case t.Kind() == reflect.Map:
		if one := wrongQuantities(t.Elem(), count); one != nil {
			return map[string]any{"a": one}
		}
	case t.Kind() == reflect.Struct:
		fields := map[string]any{}
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if one := wrongQuantities(t.Field(i).Type, count); one != nil && name != "" && name != "-" {
				fields[name] = one
			}
		}
		if len(fields) > 0 {
			return fields
		}
	}
	return nil
}

// Somebody saved such a value before the schema refused it. All others can still use the command line and
// the page, and the controller works.
func TestTransport(t *testing.T) {
	one := func(name, cpu string) string {
		return fmt.Sprintf(`{"apiVersion":"chorister.dev/v1alpha1","kind":"ChoApplication","metadata":{"name":%q,"namespace":"a"},`+
			`"spec":{"policy":{"quotas":{"defaultPerDomain":{"cpu":%q}}}}}`, name, cpu)
	}
	bad := one("bad", "1e2147483648")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/apis/chorister.dev/v1alpha1":
			_, _ = fmt.Fprint(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"chorister.dev/v1alpha1","resources":[`+
				`{"name":"choapplications","namespaced":true,"kind":"ChoApplication","verbs":["get","list","watch"]}]}`)
		case r.URL.Path == "/api":
			_, _ = fmt.Fprint(w, `{"kind":"APIVersions","versions":["v1"]}`)
		case r.URL.Path == "/apis":
			_, _ = fmt.Fprint(w, `{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"chorister.dev","versions":[`+
				`{"groupVersion":"chorister.dev/v1alpha1","version":"v1alpha1"}],"preferredVersion":{"groupVersion":"chorister.dev/v1alpha1","version":"v1alpha1"}}]}`)
		case r.URL.Query().Get("watch") != "":
			for _, object := range []string{one("good", "1"), bad, one("good", "2")} {
				_, _ = fmt.Fprintf(w, `{"type":"ADDED","object":%s}`+"\n", object)
				w.(http.Flusher).Flush()
			}
			<-r.Context().Done()
		case strings.HasSuffix(r.URL.Path, "/bad"):
			_, _ = fmt.Fprint(w, bad)
		default:
			_, _ = fmt.Fprintf(w, `{"apiVersion":"chorister.dev/v1alpha1","kind":"ChoApplicationList","metadata":{"resourceVersion":"7"},"items":[%s,%s]}`, one("good", "1"), bad)
		}
	}))
	defer server.CloseClientConnections()
	scheme := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	config := &rest.Config{Host: server.URL}
	Transport(config)
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	cpu := func(o runtime.Object) string {
		return o.(*choristerv1alpha1.ChoApplication).Spec.Policy.Quotas.DefaultPerDomain.CPU.String()
	}
	inTime(t, "a client", func() {
		app := &choristerv1alpha1.ChoApplication{}
		if err := c.Get(t.Context(), client.ObjectKey{Namespace: "a", Name: "bad"}, app); err != nil || cpu(app) != "9P" {
			t.Errorf("get: %v %v", err, app)
		}
		apps := &choristerv1alpha1.ChoApplicationList{}
		if err := c.List(t.Context(), apps); err != nil || len(apps.Items) != 2 || apps.ResourceVersion != "7" || cpu(&apps.Items[0]) != "1" || cpu(&apps.Items[1]) != "9P" {
			t.Errorf("list: %v %v", err, apps)
		}
		events, err := c.Watch(t.Context(), apps)
		if err != nil {
			t.Error(err)
			return
		}
		defer events.Stop()
		for _, want := range []string{"1", "9P", "2"} {
			if event := <-events.ResultChan(); event.Type != "ADDED" || cpu(event.Object) != want {
				t.Errorf("watch: %v, not %s", event, want)
			}
		}
	})
}
