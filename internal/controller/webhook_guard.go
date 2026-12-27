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
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/redact"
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
	// those that chorister didn't make.
	bundles map[string]string
	changes changesSeen
}

// Start looks whenever something happens to the configurations, and every minute.
func (g *WebhookGuard) Start(ctx context.Context) error {
	return keepRight(ctx, g.Cache, "configurations of the webhooks", g.putBack, admission.WebhookKinds...)
}

// keepRight calls putBack whenever something happens to an object of these kinds, and every minute.
func keepRight(ctx context.Context, from cache.Cache, what string, putBack func(context.Context) error, kinds ...schema.GroupVersionKind) error {
	wake, err := wokenBy(ctx, from, what, kinds...)
	if err != nil {
		return err
	}
	return whenever(ctx, wake, what, putBack)
}

// wokenBy returns a channel that gets something whenever something happens to an object of these kinds.
func wokenBy(ctx context.Context, from cache.Cache, what string, kinds ...schema.GroupVersionKind) (<-chan struct{}, error) {
	wake := make(chan struct{}, 1)
	poke := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	for _, kind := range kinds {
		object := &metav1.PartialObjectMetadata{}
		object.SetGroupVersionKind(kind)
		informer, err := from.GetInformer(ctx, object)
		if err != nil {
			return nil, fmt.Errorf("watch the %s: %w", what, err)
		}
		if _, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
			AddFunc:    func(any) { poke() },
			UpdateFunc: func(any, any) { poke() },
			DeleteFunc: func(any) { poke() },
		}); err != nil {
			return nil, fmt.Errorf("watch the %s: %w", what, err)
		}
	}
	return wake, nil
}

// whenever calls putBack at the start, whenever something is in wake, and every minute.
func whenever(ctx context.Context, wake <-chan struct{}, what string, putBack func(context.Context) error) error {
	log := logf.FromContext(ctx).WithName("guard")
	for {
		again := time.Minute
		if err := putBack(ctx); err != nil {
			log.Error(err, "Failed to put back the "+what)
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
		g.changes.note(shipped[i], rule.Object)
		fixed := rule.Object.DeepCopy()
		fixed.Object["webhooks"] = want.Object["webhooks"]
		if err := g.Client.Update(ctx, fixed); err != nil {
			return err
		}
		g.changes.fix(rule.Name)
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

// SchemaGuard does the same for the kinds of chorister (CustomResourceDefinitions). A default
// that somebody adds to one is in every object that chorister reads from then on, although
// nobody edited it. It also brings them up to date for a new version of chorister, because the
// admission rule "schemas" lets nobody else.
type SchemaGuard struct {
	// Client must not read from a cache.
	Client client.Client
	Cache  cache.Cache

	// Gate has to see what this puts right.
	Gate *SchemaGate

	changes changesSeen
}

// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=list;watch;create
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,resourceNames=choapplications.chorister.dev;chocaches.chorister.dev;choclusters.chorister.dev;chocomputes.chorister.dev;chodatabases.chorister.dev;chodomainmemberships.chorister.dev;chonetworks.chorister.dev;choopeningrequests.chorister.dev;chopromotionrequests.chorister.dev;choqueues.chorister.dev;chosandboxes.chorister.dev;chostorages.chorister.dev;chovulnerabilityreports.chorister.dev,verbs=get;update

// Start looks whenever something happens to a kind, and every minute.
func (g *SchemaGuard) Start(ctx context.Context) error {
	return keepRight(ctx, g.Cache, "kinds of chorister", g.putBack, admission.SchemaKind)
}

// putBack makes the kinds what chorister ships. An object that somebody wrote in the meantime
// keeps what the API server put in; see unedited.go.
func (g *SchemaGuard) putBack(ctx context.Context) error {
	if g.Gate != nil {
		if err := g.Gate.Look(ctx); err != nil {
			return err
		}
	}
	shipped, err := admission.Schemas()
	if err != nil {
		return err
	}
	return putSpecsRight(ctx, g.Client, shipped, true, &g.changes)
}

// PolicyGuard does the same for the admission policies and their bindings. It leaves one that
// is gone away: that is how an administrator gets past them in an emergency, see "Break-glass"
// in SECURITY_COMPLIANCE.md. A changed one is no such sign, it looks as if it still protected.
type PolicyGuard struct {
	// Client must not read from a cache.
	Client client.Client
	Cache  cache.Cache

	changes changesSeen
}

// Kubernetes can't limit "create" by name, and with it chorister could make rules for everything.
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,resourceNames=chorister-network-policies;chorister-rights;chorister-namespaces;chorister-promotions;chorister-components;chorister-volumes;chorister-parts;chorister-services;chorister-connections;chorister-own-namespace;chorister-monitoring;chorister-schemas;chorister-declarations,verbs=update

// Start looks whenever something happens to a policy or a binding, and every minute.
func (g *PolicyGuard) Start(ctx context.Context) error {
	return keepRight(ctx, g.Cache, "admission policies", g.putBack, admission.Kinds...)
}

// putBack makes the policies and bindings that are there what chorister ships.
func (g *PolicyGuard) putBack(ctx context.Context) error {
	shipped, err := admission.Objects(Namespace())
	if err != nil {
		return err
	}
	return putSpecsRight(ctx, g.Client, shipped, false, &g.changes)
}

// putSpecsRight gives the objects in the cluster the spec of those that chorister ships, and
// makes the missing ones if create is set.
func putSpecsRight(ctx context.Context, c client.Client, shipped []*unstructured.Unstructured, create bool, changes *changesSeen) error {
	rules, err := admission.Look(ctx, c, shipped)
	if err != nil {
		return err
	}
	log := logf.FromContext(ctx).WithName("guard")
	for i, rule := range rules {
		switch {
		case rule.Problem == "":
		case rule.Object != nil:
			fixed := rule.Object.DeepCopy()
			fixed.Object["spec"] = shipped[i].DeepCopy().Object["spec"]
			if err := c.Update(ctx, fixed); err != nil {
				return err
			}
			changes.note(shipped[i], rule.Object)
			changes.fix(rule.Name)
			log.Info("Put right a rule that was changed", "rule", rule.Name)
		case create:
			if err := c.Create(ctx, shipped[i].DeepCopy()); err != nil && !errors.IsAlreadyExists(err) {
				return err
			}
			log.Info("Put back a rule that was missing", "rule", rule.Name)
		}
	}
	return nil
}

// changesSeen are the changes that a guard put right and that aren't on record yet: which
// program made them, and what they were.
type changesSeen struct {
	mu   sync.Mutex
	list []string
	// fixed is when the guard last put each rule right. That stays, as whoever looks may find it wrong before and right after that.
	fixed map[string]time.Time
}

func (c *changesSeen) fix(rule string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fixed == nil {
		c.fixed = map[string]time.Time{}
	}
	c.fixed[rule] = time.Now()
}

// fixedAt returns when the guard last put a rule right, or zero if it didn't.
func (c *changesSeen) fixedAt(rule string) time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fixed[rule]
}

// note keeps who changed an object last, before chorister writes over that. It says what
// somebody used, not who it was.
func (c *changesSeen) note(shipped, object *unstructured.Unstructured) {
	text := writtenWith(object)
	if text == "" {
		return
	}
	if !slices.Contains(admission.WebhookKinds, shipped.GroupVersionKind()) {
		text += fmt.Sprintf(" in %s: %s", shipped.GetName(), admission.Differences(shipped, object))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.list) < 10 {
		c.list = append(c.list, text)
	}
}

// writtenWith says which program changed the content of an object last and when, or nothing if the object doesn't.
func writtenWith(object client.Object) string {
	last := lastWrite(object)
	if last.Time == nil {
		return ""
	}
	return clientOf(last, doubtful(object, last.Time, nil))
}

// lastWrite is the last change of the content of an object, without a time if the object doesn't say. Whoever wrote only metadata, such as a
// label, changed none of that.
func lastWrite(object client.Object) metav1.ManagedFieldsEntry {
	return lastWriteOf(object, noteOfFields.hasContent)
}

func lastWriteOf(object client.Object, counts func(noteOfFields) bool) (last metav1.ManagedFieldsEntry) {
	for _, entry := range object.GetManagedFields() {
		note := noteOfFields{entry: entry}
		isKnown := entry.FieldsV1 != nil && json.Unmarshal(entry.FieldsV1.Raw, &note.fields) == nil
		if entry.Time != nil && entry.Subresource == "" && (!isKnown || counts(note)) && (last.Time == nil || entry.Time.After(last.Time.Time)) {
			last = entry
		}
	}
	return last
}

// take returns the changes since the last time, if known.
func (c *changesSeen) take() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	changes := redact.Join(c.list, "; ")
	c.list = nil
	return changes
}
