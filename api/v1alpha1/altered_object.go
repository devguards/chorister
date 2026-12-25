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

package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// AlteredObject is something that chorister made for a component, like a Deployment, and
// that came out differently or was changed by somebody else.
type AlteredObject struct {
	Kind string `json:"kind"`
	Name string `json:"name"`

	// fields are the names of what differs, without the values.
	Fields []string `json:"fields"`

	// by says who changed it, as far as chorister can tell.
	By string `json:"by"`

	// since is when chorister first saw it.
	Since metav1.Time `json:"since"`

	// written is when chorister last tried to put it right.
	Written metav1.Time `json:"written"`

	// putBack says that it is right again. It stays here for a while, in case it comes back.
	// +optional
	PutBack bool `json:"putBack,omitempty"`

	// kept says that chorister can't put it right, because StackGres made it and not chorister.
	// +optional
	Kept bool `json:"kept,omitempty"`

	// left are the pods that still run what it said before it was right again.
	// +optional
	Left string `json:"left,omitempty"`
}
