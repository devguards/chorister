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

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/controller"
	"github.com/chorister-dev/chorister/internal/encryption"
)

// The API server of the tests has neither nodes nor Cilium, and a promotion waits until every node encrypts.
func init() {
	controller.InTransit = func(context.Context, client.Client) encryption.Transit {
		return encryption.Transit{Status: metav1.ConditionTrue, Detail: "nodes that encrypt: a (WireGuard)"}
	}
}
