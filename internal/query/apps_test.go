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

package query

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

func TestListApplications(t *testing.T) {
	s := newScheme()
	app1 := newTestApp("product-a", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	app2 := newTestApp("product-b", []choristerv1alpha1.DomainSpec{{Name: "auth"}}, "Ready", "standard")
	app3 := newTestApp("product-c", []choristerv1alpha1.DomainSpec{{Name: "billing"}}, "Pending", "regulated")

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app1, app2, app3).Build()
	q := NewQuerier(fc)

	apps, err := q.ListApplications(context.Background())
	if err != nil {
		t.Fatalf("ListApplications error: %v", err)
	}
	if len(apps) != 3 {
		t.Fatalf("Expected 3 apps, got %d", len(apps))
	}
}

func TestGetApplication(t *testing.T) {
	s := newScheme()
	app := newTestApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments"},
		{Name: "auth"},
	}, "Ready", "standard")

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()
	q := NewQuerier(fc)

	got, err := q.GetApplication(context.Background(), "myproduct")
	if err != nil {
		t.Fatalf("GetApplication error: %v", err)
	}
	if got.Name != "myproduct" {
		t.Fatalf("Expected name 'myproduct', got %s", got.Name)
	}
	if len(got.Spec.Domains) != 2 {
		t.Fatalf("Expected 2 domains, got %d", len(got.Spec.Domains))
	}
}

func TestGetApplication_NotFound(t *testing.T) {
	s := newScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()
	q := NewQuerier(fc)

	_, err := q.GetApplication(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("Expected error for nonexistent application")
	}
}

const team = "team"

// inTeam is what belongs to an application that isn't in the namespace of chorister.
func inTeam() []client.Object {
	app := newTestApp("shop", []choristerv1alpha1.DomainSpec{{Name: "web"}}, "Ready", "essential")
	app.Namespace = team
	at := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: team} }
	return []client.Object{app,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-web", Annotations: map[string]string{ownership.Annotation: "ChoApplication/team/shop"}}},
		&choristerv1alpha1.ChoPromotionRequest{ObjectMeta: at("shop-web-abc12"), Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "shop", Domain: "web"}},
		&choristerv1alpha1.ChoOpeningRequest{ObjectMeta: at("shop-opens-0123"), Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "shop"}}}
}

func TestApplicationInAnotherNamespace(t *testing.T) {
	s := newScheme()
	_ = corev1.AddToScheme(s)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(inTeam()...).Build()
	q, ctx := NewQuerier(c), context.Background()
	if app, err := q.GetApplication(ctx, "shop"); err != nil || app.Namespace != team {
		t.Fatalf("want the application in team, got %v, %v", app, err)
	}
	if _, err := q.GetApplication(ctx, "shpo"); !apierrors.IsNotFound(err) {
		t.Errorf("want that there is none, got %v", err)
	}
	if home, err := q.HomeOfRequest(ctx, "shop-opens-0123"); err != nil || home != team {
		t.Errorf("want the opening request in team, got %q, %v", home, err)
	}

	// Two of one name are only there if one came past the webhook. Taking either would be a guess.
	second := newTestApp("shop", nil, "Ready", "essential")
	if err := c.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	if _, err := q.GetApplication(ctx, "shop"); err == nil || apierrors.IsNotFound(err) || !strings.Contains(err.Error(), "cho-system, team") {
		t.Errorf("want both namespaces named, got %v", err)
	}
}

// A member can read neither the application nor what is in other namespaces, but the namespace of their domain.
func TestMemberFindsTheirApplication(t *testing.T) {
	s := newScheme()
	_ = corev1.AddToScheme(s)
	no := func(what string) error { return apierrors.NewForbidden(schema.GroupResource{Resource: what}, "", nil) }
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(inTeam()...).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*choristerv1alpha1.ChoApplication); ok {
				return no("choapplications")
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if (&client.ListOptions{}).ApplyOptions(opts).Namespace != team {
				return no("everything")
			}
			return c.List(ctx, list, opts...)
		}}).Build()
	q, ctx := NewQuerier(c), context.Background()
	if _, err := q.GetApplication(ctx, "shop"); !apierrors.IsForbidden(err) {
		t.Errorf("nobody can say here that there is none, got %v", err)
	}
	if home, err := q.Home(ctx, "shop", "web"); err != nil || home != team {
		t.Errorf("want team, got %q, %v", home, err)
	}
	if home, err := q.HomeOfRequest(ctx, "shop-web-abc12"); err != nil || home != team {
		t.Errorf("want team, got %q, %v", home, err)
	}
	if got, err := q.ListPromotionRequests(ctx, PromotionFilter{App: "shop", Domain: "web"}); err != nil || len(got) != 1 {
		t.Errorf("want one request, got %v, %v", got, err)
	}
	if got, err := q.ListOpeningRequests(ctx, PromotionFilter{Namespace: team}); err != nil || len(got) != 1 {
		t.Errorf("want one request, got %v, %v", got, err)
	}
	if _, err := q.ListOpeningRequests(ctx, PromotionFilter{}); err == nil || !strings.Contains(err.Error(), "--namespace") {
		t.Errorf("want to hear of --namespace, got %v", err)
	}
}
