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
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// chorister writes an event just after the check has read the end of the chain.
func TestVerifyAuditLog_WhileEventsComeIn(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	loki.Add(time.Now().Add(-300*24*time.Hour), `{"action":"old"}`)
	cluster := fake.NewClientBuilder().WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	if err := logger.Log(ctx, audit.Event{Action: "a"}); err != nil {
		t.Fatal(err)
	}
	reads := 0
	busy := interceptor.NewClient(cluster, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			err := c.Get(ctx, key, obj, opts...)
			if reads++; reads == 1 {
				if err := logger.Log(ctx, audit.Event{Action: "b"}); err != nil {
					t.Error(err)
				}
			}
			return err
		},
	})

	r, err := NewQuerier(busy).VerifyAuditLog(ctx, loki.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(r.Notes, "\n")
	if len(r.Problems) != 0 || r.Verified != 1 || !strings.Contains(notes, "event 2 was written while") ||
		!strings.Contains(notes, "1 event(s) without a hash") {
		t.Errorf("want no problem, and notes on the new event and the old one, got %+v", r)
	}
	r, err = NewQuerier(busy).VerifyAuditLog(ctx, loki.URL, time.Hour)
	if err != nil || len(r.Problems) != 0 || r.Verified != 2 || len(r.Notes) != 0 {
		t.Errorf("want both events checked and nothing older, got %+v, %v", r, err)
	}
}
