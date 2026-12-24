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

package compiler

import (
	"reflect"
	"strings"
	"testing"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestResolvePaths(t *testing.T) {
	type consumes = []choristerv1alpha1.ConsumeRef
	const badPort = 70000
	tests := []struct {
		name     string
		consumes consumes
		supplies *choristerv1alpha1.SupplySpec
		want     []string // services of the one path, nil for no path
		problem  string
	}{
		{"both agree", consumes{{Domain: "auth", Services: []string{"api"}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api", "db"}, Port: 80}, []string{"api"}, ""},
		{"two lines share a path", consumes{{Domain: "auth", Services: []string{"web", "api"}, Port: 80}, {Domain: "auth", Services: []string{"db", "api"}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api", "db", "web"}, Port: 80}, []string{"api", "db", "web"}, ""},
		{"one service too many", consumes{{Domain: "auth", Services: []string{"api", "db"}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 80}, []string{"api"}, `add "db" to the supplies of "auth"`},
		{"no service named", consumes{{Domain: "auth", Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 80}, nil, "without naming a service"},
		{"name no pod can have", consumes{{Domain: "auth", Services: []string{"a b", ""}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"a b", ""}, Port: 80}, nil, "not a valid service name"},
		{"port out of range", consumes{{Domain: "auth", Services: []string{"api"}, Port: badPort}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: badPort}, nil, "not between 1 and 65535"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := &choristerv1alpha1.ChoApplication{Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
				{Name: "pay", Consumes: tt.consumes}, {Name: "auth", Supplies: tt.supplies},
			}}}
			paths, problems := ResolvePaths(app)
			var want []Path
			if tt.want != nil {
				want = []Path{{Consumer: "pay", Supplier: "auth", Port: tt.supplies.Port, Services: tt.want}}
			}
			if !reflect.DeepEqual(paths, want) {
				t.Errorf("paths = %+v, want %+v", paths, want)
			}
			if got := strings.Join(problems, "; "); (tt.problem == "") != (got == "") || !strings.Contains(got, tt.problem) {
				t.Errorf("problems = %q, want %q", got, tt.problem)
			}
		})
	}
}
