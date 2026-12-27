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
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

func declaredWeb() *appsv1.Deployment {
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web"}}
	d.Spec.Template.Labels = map[string]string{"app": "web"}
	d.Spec.Template.Spec = corev1.PodSpec{ServiceAccountName: "web",
		Volumes:    []corev1.Volume{{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}},
		Containers: []corev1.Container{{Name: "web", Image: "good:1", Command: []string{"serve"}, Env: []corev1.EnvVar{{Name: "LOG", Value: "info"}}}}}
	return d
}

// changesOf is what the log gets about a Deployment that somebody changed.
func changesOf(t *testing.T, change func(*appsv1.Deployment)) (names []string, values map[string]choristerv1alpha1.AlteredValue, text string) {
	t.Helper()
	got := declaredWeb()
	change(got)
	changed, err := alteredValues(declaredWeb(), got)
	if err != nil {
		t.Fatal(err)
	}
	values = map[string]choristerv1alpha1.AlteredValue{}
	for _, one := range valuesOf(changed) {
		values[one.Field] = one
	}
	return namesOf(changed), values, strings.Join(namesOf(changed), ", ") + valuesText(changed)
}

const (
	inWeb       = "spec.template.spec.containers[web]."
	othersImage = "evil.example.com/miner:1"
)

func TestLabelsHideNoOtherImage(t *testing.T) {
	names, values, _ := changesOf(t, func(d *appsv1.Deployment) {
		for i := range 40 {
			d.Spec.Template.Labels[fmt.Sprintf("a%02d", i)] = "x"
			d.Spec.Template.Spec.Containers[0].Env = append(d.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{Name: fmt.Sprintf("A%02d", i), Value: "x"})
		}
		spec := &d.Spec.Template.Spec
		spec.HostNetwork, spec.ServiceAccountName = true, "admin"
		spec.Containers[0].Image, spec.Containers[0].Command = othersImage, []string{"sh", "-c", "mine --token abcdef", "--password", "hunter2"}
		spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: ptr.To(true)}
		spec.Volumes[0].VolumeSource = corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}
		spec.Containers[0].Env[0].Value = "private"
	})
	if len(names) != 40+40+8 {
		t.Errorf("%d fields: %q", len(names), names)
	}
	if first := strings.Join(shorten(names, "elsewhere"), ", "); !strings.HasPrefix(first, inWeb+"command, "+inWeb+"image, ") || !strings.HasSuffix(first, ", and 68 more, all elsewhere") {
		t.Errorf("the short text is %q", first)
	}
	for field, want := range map[string][2]string{
		inWeb + "image":                         {`"good:1"`, strconv.Quote(othersImage)},
		inWeb + "command":                       {`["serve"]`, `["sh","-c","mine --token ***","--password","***"]`},
		inWeb + "securityContext":               {notThere, `{"privileged":true}`},
		"spec.template.spec.hostNetwork":        {notThere, `true`},
		"spec.template.spec.serviceAccountName": {`"web"`, `"admin"`},
		inWeb + "env[A00]":                      {notThere, `{"name":"A00","value":"***"}`},
	} {
		if got := values[field]; got.Was != want[0] || got.Is != want[1] {
			t.Errorf("%s: %q became %q, want %q", field, got.Was, got.Is, want)
		}
	}
	if got := values["spec.template.spec.volumes[tmp].hostPath"]; !strings.Contains(got.Is, `"path":"/"`) {
		t.Errorf("the volume: %+v", got)
	}
}

func TestSecretsStayOutOfChangedFields(t *testing.T) {
	names, _, text := changesOf(t, func(d *appsv1.Deployment) {
		c := &d.Spec.Template.Spec.Containers[0]
		c.Image = "user:hunter2@registry.example.com/web:1"
		c.Env = []corev1.EnvVar{{Name: "LOG", Value: "hunter2"}, {Name: "NEW", Value: "hunter2"}}
		c.LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/", HTTPHeaders: []corev1.HTTPHeader{{Name: "X-A", Value: "hunter2"}}}}}
		d.Spec.Template.Annotations = map[string]string{"example.com/note": "hunter2"}
		d.Spec.Template.Labels["note"] = "hunter2"
		d.Spec.Template.Spec.Containers = append(d.Spec.Template.Spec.Containers, corev1.Container{Name: "more", Image: "more:1", Env: c.Env})
	})
	if strings.Contains(text, "hunter2") || len(names) < 6 {
		t.Errorf("%q", text)
	}
	was, is := &corev1.ConfigMap{Data: map[string]string{"nats.conf": "port: 1\n"}}, &corev1.ConfigMap{Data: map[string]string{"nats.conf": "port: 2\npassword: hunter2\nmy_token hunter2\n"}}
	changed, err := alteredValues(was, is)
	if err != nil {
		t.Fatal(err)
	}
	if text := valuesText(changed); strings.Contains(text, "hunter2") || !strings.Contains(text, "port: 2") {
		t.Errorf("settings: %s", text)
	}
	for _, c := range [][2]client.Object{{&corev1.ConfigMap{}, is}, {&corev1.Secret{}, &corev1.Secret{Data: map[string][]byte{"a": []byte("hunter2")}}},
		{&corev1.Secret{Data: map[string][]byte{"a": []byte("x"), "b": nil}}, &corev1.Secret{Data: map[string][]byte{"a": []byte("hunter2")}}}} {
		changed, err := alteredValues(c[0], c[1])
		if err != nil {
			t.Fatal(err)
		}
		if text := valuesText(changed); len(changed) != 1 || strings.Contains(text, "hunter2") || strings.Contains(text, "aHVudGVyMg") {
			t.Errorf("%T: %v, %s", c[0], namesOf(changed), text)
		}
	}
}

// Whoever has more to change than there is room for must not hide what it is.
func TestManyAndLongFieldsHideNothing(t *testing.T) {
	names, values, text := changesOf(t, func(d *appsv1.Deployment) {
		c := &d.Spec.Template.Spec.Containers[0]
		for i := range 5000 {
			d.Spec.Template.Labels[fmt.Sprintf("a%04d", i)] = "x"
			c.Env = append(c.Env, corev1.EnvVar{Name: fmt.Sprintf("A%04d], x.image", i), Value: "x"})
		}
		c.Args = []string{strings.Repeat("x", 100000)}
		c.Image = "other:1"
	})
	if len(text) > (maxNames+maxValues)*3/2 {
		t.Errorf("it takes %d bytes", len(text))
	}
	if names[0] != inWeb+"args" || names[1] != inWeb+"image" {
		t.Errorf("first are %q", names[:3])
	}
	last := names[len(names)-1]
	if !strings.Contains(last, "5000 spec.template.metadata.labels") || !strings.Contains(last, " spec.template.spec.containers.env") || !strings.HasPrefix(last, andMore) {
		t.Errorf("the rest is %q", last)
	}
	if got := values[inWeb+"image"]; got.Is != `"other:1"` {
		t.Errorf("the image: %+v", got)
	}
	if got := values[inWeb+"args"].Is; !strings.Contains(got, "more characters]") {
		t.Errorf("the arguments don't say that they are cut: %.200q", got)
	}
}

func TestShare(t *testing.T) {
	for _, c := range []struct {
		lengths    []int
		room, want int
	}{{nil, 100, 100}, {[]int{10, 20}, 100, 100}, {[]int{10, 200, 300}, 100, 45}, {[]int{100, 100}, 100, 50}} {
		if got := share(c.lengths, c.room); got != c.want {
			t.Errorf("%v in %d: %d, want %d", c.lengths, c.room, got, c.want)
		}
	}
}

func TestChangesByAnotherJob(t *testing.T) {
	was := &batchv1.Job{}
	was.Spec.Template.Spec.Containers = []corev1.Container{{Name: "a", Image: "a:1"}, {Name: "b", Image: "b:1"}}
	is := was.DeepCopy()
	is.Spec.Template.Spec.Containers = is.Spec.Template.Spec.Containers[:1]
	changed, err := alteredValues(was, is)
	if err != nil {
		t.Fatal(err)
	}
	if got := valuesOf(changed); len(got) != 1 || got[0].Is != notThere || !strings.Contains(got[0].Was, `"b:1"`) {
		t.Errorf("a container that was taken away: %+v", got)
	}
}

// The first 2000 characters of a policy must not hide what it opens after them.
func TestFoundSpecIsWhole(t *testing.T) {
	policy := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
		"egress":  []any{map[string]any{"toPorts": strings.Repeat("x", 5000)}},
		"ingress": []any{map[string]any{"fromEntities": []any{"world"}}}, "command": []any{"mine"}}}}
	if text := foundSpec(policy); !strings.Contains(text, `"fromEntities":["world"]`) || !strings.Contains(text, `"command":["mine"]`) || !json.Valid([]byte(text)) {
		t.Errorf("%.100s", text)
	}
	long, short := strings.Repeat("x", 300000), strings.Repeat("y", 3000)
	limitTexts([]*string{&long, &short}, 10000)
	if len(short) != 3000 || len(long) > 7100 || !strings.HasSuffix(long, "... (cut off, 293000 bytes more)") {
		t.Errorf("%d and %d: %s", len(short), len(long), long[len(long)-50:])
	}
}

// Kubernetes takes 256 KiB of annotations. If the note about a change didn't fit, the rule would stay open.
func TestNoteOnAPutBackRuleHasRoom(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	k := &ruleKeeper{obj: &choristerv1alpha1.ChoApplication{}, saved: map[string]string{}}
	changes := make([]ruleChange, 0, 2*maxPutBack)
	for range 2 * maxPutBack {
		long := strings.Repeat(`"`, maxFound)
		changes = append(changes, ruleChange{What: "was changed", Spec: long, Fields: long, Values: long})
	}
	rule := &unstructured.Unstructured{Object: map[string]any{}}
	k.notePutBack("NetworkPolicy/a/b", rule, changes)
	if length := len(rule.GetAnnotations()[putBackAnnotation]); length > 200<<10 {
		t.Errorf("the note takes %d bytes", length)
	}
	if len(changes[0].Spec) != maxFound {
		t.Error("what goes into the log was cut too")
	}
	const key = "NetworkPolicy/a/b"
	if got := k.putBackOn(key, rule); len(got) != maxPutBack || got[0].Fields == "" {
		t.Errorf("read %d changes", len(got))
	}
	k.notePutBack(key, rule, []ruleChange{{What: "was changed", Fields: "spec.egress", Values: "[]"}})
	note := rule.GetAnnotations()
	if got := k.putBackOn(key, rule); len(got) != 1 {
		t.Errorf("read %+v", got)
	}
	for _, others := range []string{"spec.ingress", ""} {
		rule.SetAnnotations(map[string]string{putBackAnnotation: strings.Replace(note[putBackAnnotation], "spec.egress", others, 1)})
		if got := k.putBackOn(key, rule); got != nil {
			t.Errorf("somebody else wrote %q into the note, and it counts: %+v", others, got)
		}
	}
}

// An update of chorister that shows more of a value than the version before it isn't one more change.
func TestValuesThatAnEarlierVersionHid(t *testing.T) {
	since := metav1.NewTime(time.Now().Add(-time.Hour))
	hid := choristerv1alpha1.AlteredObject{Kind: "SGPostgresConfig", Name: "a", Fields: []string{"spec.auth"}, By: "x", Kept: true, Since: since, Written: since,
		Values: []choristerv1alpha1.AlteredValue{{Field: "spec.auth", Was: `{"auth":"***"}`, Is: `{"auth":"***"} (another value, but not shown)`}}}
	shows := func(is string) choristerv1alpha1.AlteredObject {
		one := *hid.DeepCopy()
		one.Values = []choristerv1alpha1.AlteredValue{{Field: "spec.auth", Was: `{"auth":"scram"}`, Is: is}}
		one.Written = metav1.Now()
		return one
	}
	for is, same := range map[string]bool{`{"auth":"trust"}`: true, `{"auth":"trust","more":1}`: false} {
		db := &choristerv1alpha1.ChoDatabase{Status: choristerv1alpha1.ChoDatabaseStatus{Altered: []choristerv1alpha1.AlteredObject{*hid.DeepCopy()}}}
		noteAltered(context.Background(), fake.NewClientBuilder().WithScheme(scheme.Scheme).Build(), db, shows(is))
		if got := reflect.DeepEqual(db.Status.Altered[0], hid); got != same {
			t.Errorf("%s in the status of a database: %+v", is, db.Status.Altered[0])
		}
		compute := &choristerv1alpha1.ChoCompute{Status: choristerv1alpha1.ChoComputeStatus{Altered: []choristerv1alpha1.AlteredObject{*hid.DeepCopy()}}}
		m := newMaker(nil, compute)
		m.found = append(m.found, shows(is))
		m.finish(context.Background(), compute, &compute.Status.Conditions, ctrl.Result{})
		if got := reflect.DeepEqual(compute.Status.Altered[0].Values, hid.Values); got != same {
			t.Errorf("%s in the status of a component: %+v", is, compute.Status.Altered[0])
		}
	}
	pod := &stackPod{pod: &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "u", Generation: 1}}, fields: []changedField{{path: "containers[a].env[auth]", is: "***"}}}
	before := pod.exact()
	pod.fields[0].is = "scram"
	if pod.exact() != before {
		t.Error("a pod of the monitoring stack that is as before counts as another one")
	}
	if pod.fields[0].path = "containers[b].env[auth]"; pod.exact() == before {
		t.Error("another field is the same")
	}
}
