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
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

// WebhookGuard puts the configurations of the webhooks back as soon as somebody changes or
// deletes them: until then everybody with the rights can change applications, memberships
// and requests unchecked. It does that by itself, because the controller of the ChoCluster
// can be busy with the audit log, and closing doesn't wait for that. What happened gets on
// record there, by the UID and the generation (rules.go).
//
// Only the leader does this. During an update, the old and the new version would else each
// put back their own.
type WebhookGuard struct {
	// Client must not read from a cache.
	Client client.Client
	Cache  cache.Cache
	// OwnCertificate says that chorister made the certificate of the webhooks (package
	// webhookcert), so it knows which one the API server has to trust.
	OwnCertificate bool

	mu sync.Mutex
	// bundles are the certificates that a configuration had when it was last right, for
	// those that chorister didn't make. writers are the programs that changed one.
	bundles map[string]string
	writers []string
}

// Start looks whenever something happens to the configurations, and every minute.
func (g *WebhookGuard) Start(ctx context.Context) error {
	log := logf.FromContext(ctx).WithName("webhook-guard")
	wake := make(chan struct{}, 1)
	poke := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	for _, kind := range admission.WebhookKinds {
		object := &metav1.PartialObjectMetadata{}
		object.SetGroupVersionKind(kind)
		informer, err := g.Cache.GetInformer(ctx, object)
		if err != nil {
			return fmt.Errorf("watch the configurations of the webhooks: %w", err)
		}
		if _, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
			AddFunc:    func(any) { poke() },
			UpdateFunc: func(any, any) { poke() },
			DeleteFunc: func(any) { poke() },
		}); err != nil {
			return fmt.Errorf("watch the configurations of the webhooks: %w", err)
		}
	}
	for {
		again := time.Minute
		if err := g.putBack(ctx); err != nil {
			log.Error(err, "Failed to put back the configurations of the webhooks")
			again = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-time.After(again):
		}
	}
}

// putBack makes the configurations what chorister ships.
func (g *WebhookGuard) putBack(ctx context.Context) error {
	shipped, err := admission.Webhooks(Namespace())
	if err != nil {
		return err
	}
	rules, err := admission.Look(ctx, g.Client, shipped)
	if err != nil {
		return err
	}
	trusted, err := g.trusted(ctx)
	if err != nil {
		return err
	}
	log := logf.FromContext(ctx).WithName("webhook-guard")
	for i, rule := range rules {
		wrongCertificate := rule.Object != nil && trusted != "" && admission.Trusts(rule.Object) != trusted
		if rule.Problem == "" && !wrongCertificate {
			g.remember(rule.Name, admission.Trusts(rule.Object))
			continue
		}
		want := shipped[i]
		bundle := trusted
		if bundle == "" {
			bundle = g.remembered(rule.Name)
		}
		admission.Trust(want, bundle)
		if rule.Object == nil {
			if err := g.Client.Create(ctx, want); err != nil && !errors.IsAlreadyExists(err) {
				return err
			}
			log.Info("Put back a configuration of the webhooks that was missing", "rule", rule.Name)
			continue
		}
		g.note(rule.Object)
		fixed := rule.Object.DeepCopy()
		fixed.Object["webhooks"] = want.Object["webhooks"]
		if err := g.Client.Update(ctx, fixed); err != nil {
			return err
		}
		log.Info("Put right a configuration of the webhooks that was changed", "rule", rule.Name)
	}
	return nil
}

// trusted returns the certificates that the API server has to accept from the webhooks, as
// in the configurations, or "" if chorister didn't make them.
func (g *WebhookGuard) trusted(ctx context.Context) (string, error) {
	if !g.OwnCertificate {
		return "", nil
	}
	secret := &corev1.Secret{}
	if err := g.Client.Get(ctx, client.ObjectKey{Namespace: Namespace(), Name: webhookcert.SecretName}, secret); err != nil {
		return "", fmt.Errorf("read the certificate of the webhooks: %w", err)
	}
	return base64.StdEncoding.EncodeToString(secret.Data[webhookcert.CAKey]), nil
}

func (g *WebhookGuard) remember(name, bundle string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.bundles == nil {
		g.bundles = map[string]string{}
	}
	g.bundles[name] = bundle
}

func (g *WebhookGuard) remembered(name string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.bundles[name]
}

// note keeps which program changed an object last, before chorister writes over that. It
// says what somebody used, not who it was.
func (g *WebhookGuard) note(object *unstructured.Unstructured) {
	var last metav1.ManagedFieldsEntry
	for _, field := range object.GetManagedFields() {
		if field.Time != nil && (last.Time == nil || field.Time.After(last.Time.Time)) {
			last = field
		}
	}
	if last.Time == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.writers) < 10 {
		g.writers = append(g.writers, fmt.Sprintf("%s at %s", last.Manager, last.Time.UTC().Format(time.RFC3339)))
	}
}

// clients returns which programs changed the configurations since the last time, if known.
func (g *WebhookGuard) clients() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	clients := strings.Join(g.writers, "; ")
	g.writers = nil
	return clients
}
