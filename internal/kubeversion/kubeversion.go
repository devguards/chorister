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

// Package kubeversion refuses versions of Kubernetes on which chorister can't keep its word.
package kubeversion

import (
	"fmt"

	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/client-go/discovery"
)

// Oldest is the oldest version chorister runs on. Before it, Kubernetes deletes the content
// of a namespace in any order. So the network policies can go first, and a pod that takes
// long to stop can be reached by everybody until it does.
const Oldest = "1.33"

// Check returns an error if the cluster is older, or if nobody can tell.
func Check(cluster discovery.ServerVersionInterface) error {
	info, err := cluster.ServerVersion()
	if err != nil {
		return fmt.Errorf("ask the cluster for its version of Kubernetes: %w", err)
	}
	// An API server can act as an older one, for example during an upgrade.
	acts := info.GitVersion
	if info.EmulationMajor != "" && info.EmulationMinor != "" {
		acts = info.EmulationMajor + "." + info.EmulationMinor
	}
	found, err := version.ParseGeneric(acts)
	if err != nil {
		return fmt.Errorf("the cluster says %q for its version of Kubernetes: %w", acts, err)
	}
	if found.LessThan(version.MustParseGeneric(Oldest)) {
		return fmt.Errorf("chorister needs Kubernetes %s or later, and this cluster runs %s. "+
			"Older versions can delete the network policies of a namespace before its pods, which leaves those pods open", Oldest, acts)
	}
	return nil
}
