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
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"
)

func TestLooksLike(t *testing.T) {
	for _, test := range []struct {
		name, a, b, c string
		likes         bool
	}{
		{"a number", "token-1", "token-2", "token-17", true},
		{"numbers that begin the same", "token-1", "token-12", "token-9", true},
		{"a number without a separator", "TOKEN1", "TOKEN2", "TOKEN9", true},
		{"random letters", "token-x7k2p", "token-9fk4d", "token-bbcdf", true},
		{"random letters that are the same by chance", "token-x7k2p", "token-x9k4p", "token-bbcdf", true},
		{"random letters in between", "/run/x7k2p/token", "/run/9fk4d/token", "/run/bbcdf/token", true},
		{"another name", "TOKEN_1", "TOKEN_2", "LD_PRELOAD", false},
		{"another name with the same beginning", "TOKEN_1", "TOKEN_2", "TOKEN_LIBRARY", false},
		{"another path", "/run/x7k2p", "/run/9fk4d", "/usr/bin", false},
		{"a path further down", "/run/x7k2p", "/run/9fk4d", "/run/x7k2p/bin", false},
		{"another end", "/run/x7k2p/token", "/run/9fk4d/token", "/run/bbcdf/bin", false},
		{"nothing in between", "token-1", "token-2", "token-", false},
		{"nothing in common", "x7k2p", "9fk4d", "bbcdf", false},
		{"only a separator in common", "/x7k2p", "/9fk4d", "/bin", false},
		{"other letters", "token-x7k2p", "token-9fk4d", "token-BIN", false},
	} {
		if got := looksLike(test.a, test.b, test.c, true); got != test.likes {
			t.Errorf("%s: %s after %s and %s: %v", test.name, test.c, test.a, test.b, got)
		}
	}
	if !looksLike("x7k2p", "9fk4d", "bbcdf", false) || looksLike("x7k2p", "9fk4d", "/usr/bin/lib.so", false) {
		t.Error("the value of a variable can be all random, but not another kind of text")
	}
}

// A webhook that gives a volume, its mount and a variable another name in each pod. Each case changes the third pod beside that.
func TestWhatVariesInAPod(t *testing.T) {
	pod := func(id string) *corev1.PodSpec {
		return &corev1.PodSpec{
			Volumes: []corev1.Volume{{Name: "data"}, {Name: "token-" + id, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "token"}}}},
			Containers: []corev1.Container{{Name: "loki", Image: "loki:1", Env: []corev1.EnvVar{{Name: "MODE", Value: "one"}, {Name: "ID", Value: id}, {Name: "TOKEN_" + id, Value: "x"}},
				VolumeMounts: []corev1.VolumeMount{{Name: "data", MountPath: "/data"}, {Name: "token-" + id, MountPath: "/var/run/token"}}}},
		}
	}
	for name, test := range map[string]struct {
		change func(*corev1.PodSpec)
		// all, if it isn't nil, changes all three.
		all  func(p *corev1.PodSpec, id string)
		fits bool
	}{
		"nothing else":        {fits: true},
		"another image":       {change: func(p *corev1.PodSpec) { p.Containers[0].Image = "loki:2" }},
		"another fixed value": {change: func(p *corev1.PodSpec) { p.Containers[0].Env[0].Value = "two" }},
		"one more variable": {change: func(p *corev1.PodSpec) {
			p.Containers[0].Env = append(p.Containers[0].Env, corev1.EnvVar{Name: "TOKEN_ccc"})
		}},
		"another variable":          {change: func(p *corev1.PodSpec) { p.Containers[0].Env[2].Name = "LD_PRELOAD" }},
		"one variable less":         {change: func(p *corev1.PodSpec) { p.Containers[0].Env = p.Containers[0].Env[:2] }},
		"another order":             {change: func(p *corev1.PodSpec) { e := p.Containers[0].Env; e[1], e[2] = e[2], e[1] }},
		"another place of the same": {change: func(p *corev1.PodSpec) { p.Containers[0].VolumeMounts[1].MountPath = "/usr/bin" }},
		"another Secret in it":      {change: func(p *corev1.PodSpec) { p.Volumes[1].Secret.SecretName = "other" }},
		"another kind of volume": {change: func(p *corev1.PodSpec) {
			p.Volumes[1].Secret, p.Volumes[1].EmptyDir = nil, &corev1.EmptyDirVolumeSource{}
		}},
		"more rights": {change: func(p *corev1.PodSpec) {
			p.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: ptr.To(true)}
		}},
		"the network of the node": {change: func(p *corev1.PodSpec) { p.HostNetwork = true }},
		"what is empty":           {change: func(p *corev1.PodSpec) { p.SecurityContext = &corev1.PodSecurityContext{} }, fits: true},
		"a container that is called otherwise": {all: func(p *corev1.PodSpec, id string) {
			p.Containers = append(p.Containers, corev1.Container{Name: "sidecar-" + id, Image: "mesh:1"})
		}},
		"an argument that is another one": {all: func(p *corev1.PodSpec, id string) { p.Containers[0].Args = []string{"--id=" + id} }},
		"another user in each": {all: func(p *corev1.PodSpec, id string) {
			p.Containers[0].SecurityContext = &corev1.SecurityContext{RunAsUser: ptr.To(int64(id[0]))}
		}},
	} {
		var contents [3]map[string]any
		for i, id := range []string{"x7k2p", "9fk4d", "bbcdf"} {
			spec := pod(id)
			if test.all != nil {
				test.all(spec, id)
			}
			if test.change != nil && i == 2 {
				test.change(spec)
			}
			var err error
			if contents[i], err = podContent(spec, false); err != nil {
				t.Fatal(err)
			}
		}
		v := newVariation()
		if got := v.fits("", contents[0], contents[1], contents[2]); got != test.fits {
			t.Errorf("%s: fits: %v", name, got)
		}
		if name == "nothing else" {
			if len(v.lists) != 4 || !v.lists["volumes"] || !v.lists["containers[loki].env"] || !v.lists["containers[loki].volumeMounts"] || !v.lists["containers[loki].env[ID].value"] {
				t.Errorf("got %v, and any other name would be news with each pod", v.lists)
			}
			if len(v.fields) != 4 || !v.fields["volumes[token-bbcdf]"] {
				t.Errorf("got %v", v.fields)
			}
		}
	}
}
