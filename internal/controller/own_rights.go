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
	"fmt"
	"slices"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/selfcheck"
)

// rightsInterval is how often chorister asks which rights it has. That is one request.
const rightsInterval = 30 * time.Second

// noNamespace is what the API server is asked about, because it wants a namespace. No namespace can have this
// name, so the answer has only what chorister may do everywhere: in its own namespace it has a few more rights,
// and those would hide that it lost the same one for the namespaces of applications.
const noNamespace = "-"

// RightsMonitor compares what chorister may do with what it was installed with. Without a right it closes
// nothing and repairs nothing, and otherwise only its log would say so.
type RightsMonitor struct {
	// Client must not read from a cache.
	Client client.Client

	watch selfWatch
}

// NewRightsMonitor returns one that the controller of the ChoCluster can ask.
func NewRightsMonitor(c client.Client) *RightsMonitor {
	return &RightsMonitor{Client: c, watch: newSelfWatch()}
}

// Start runs until ctx ends. The manager runs it on the leader only.
func (m *RightsMonitor) Start(ctx context.Context) error {
	wait.UntilWithContext(ctx, m.look, rightsInterval)
	return nil
}

func (m *RightsMonitor) look(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, rightsInterval)
	defer cancel()
	missing, err := m.missing(ctx)
	if errors.IsForbidden(err) {
		// Every account may ask that, unless somebody took that away too.
		m.watch.saw([]string{"chorister can't find out which rights it has (create selfsubjectrulesreviews.authorization.k8s.io)"}, nil)
		return
	}
	m.watch.saw(selfcheck.InWords(missing), err)
}

// missing returns the rights that chorister was installed with and doesn't have.
func (m *RightsMonitor) missing(ctx context.Context) ([]selfcheck.Right, error) {
	role, err := admission.Rights()
	if err != nil {
		return nil, err
	}
	review := &authorizationv1.SelfSubjectRulesReview{Spec: authorizationv1.SelfSubjectRulesReviewSpec{Namespace: noNamespace}}
	if err := m.Client.Create(ctx, review); err != nil {
		return nil, fmt.Errorf("ask which rights chorister has: %w", err)
	}
	var missing []selfcheck.Right
	notInstalled := selfcheck.NotInstalled(m.Client.RESTMapper())
	for _, one := range selfcheck.Split(role) {
		if slices.ContainsFunc(review.Status.ResourceRules, func(have authorizationv1.ResourceRule) bool {
			return selfcheck.Gives(rbacv1.PolicyRule{Verbs: have.Verbs, APIGroups: have.APIGroups, Resources: have.Resources, ResourceNames: have.ResourceNames}, one)
		}) {
			continue
		}
		if review.Status.Incomplete {
			// Not every way to give rights can list them. Each can answer a question.
			ask := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: one.Attributes()}}
			if err := m.Client.Create(ctx, ask); err != nil {
				return nil, fmt.Errorf("ask whether chorister may %s %s: %w", one.Verb, one.Kind(), err)
			}
			if ask.Status.Allowed {
				continue
			}
		}
		if notInstalled(one) {
			continue
		}
		missing = append(missing, one)
	}
	return missing, nil
}
