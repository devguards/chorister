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

package kubeversion

import (
	"errors"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/version"
)

type cluster struct {
	info version.Info
	err  error
}

func (c cluster) ServerVersion() (*version.Info, error) { return &c.info, c.err }

func TestCheck(t *testing.T) {
	for name, tt := range map[string]struct {
		cluster
		want string // of the error
	}{
		"the oldest":                 {cluster{info: version.Info{GitVersion: "v1.33.0"}}, ""},
		"with what a provider adds":  {cluster{info: version.Info{GitVersion: "v1.33.5-gke.1080000"}}, ""},
		"newer, more digits":         {cluster{info: version.Info{GitVersion: "v1.100.1+k3s1"}}, ""},
		"too old":                    {cluster{info: version.Info{GitVersion: "v1.32.13-eks-1"}}, "runs v1.32.13-eks-1"},
		"new, and acting as new":     {cluster{info: version.Info{GitVersion: "v1.34.1", EmulationMajor: "1", EmulationMinor: "33"}}, ""},
		"new, but acting as too old": {cluster{info: version.Info{GitVersion: "v1.34.1", EmulationMajor: "1", EmulationMinor: "32"}}, "runs 1.32"},
		"no version":                 {cluster{}, `says ""`},
		"no answer":                  {cluster{err: errors.New("no route")}, "no route"},
	} {
		if err := Check(tt.cluster); (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", name, err, tt.want)
		}
	}
}
