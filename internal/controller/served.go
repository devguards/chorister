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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/redact"
)

// An API server whose kinds (CustomResourceDefinitions) are those of an older version of chorister drops the
// fields that only this version has: when it saves an object, and when somebody reads one. Then a seal that
// chorister wrote is gone, and a missing seal otherwise means that somebody else wrote something. This is so for a
// moment in each update that brings new fields, as the new version itself brings its kinds.
//
// So nothing of chorister judges or writes anything before the API server serves all fields of this version.
// SchemaGate decides that once for all kinds and controllers, in each process:
//   - What Hold adds to the manager starts only then. What the cache read before is read again.
//   - The webhooks answer meanwhile, but don't write what would be dropped (Client).
//   - If a field goes later, the process ends. The next one waits like after an update, and has nothing in its
//     cache that lacks a field.
//
// chorister-schemas lets nobody but chorister change the kinds. Whoever gets round that and keeps SchemaGuard from
// putting them right also stops chorister, as if they had ended its pods: nobody gets anything, and the log of
// the controller, the condition SchemasInstalled and the audit log say why.

const (
	// servedAfter is how much longer to wait once one API server serves the kinds. There can be several, and
	// each learns of a change by itself.
	servedAfter = 5 * time.Second
	// ClusterWaits is how long the controller of the ChoCluster waits at most: it is what says that the kinds are wrong.
	ClusterWaits = time.Minute
)

// SchemaGate knows whether the API server serves the kinds of this version.
type SchemaGate struct {
	// API must not read from a cache.
	API client.Client
	// REST reads what the API server says about itself.
	REST rest.Interface

	mgr ctrl.Manager

	mu sync.Mutex
	// looked says that there was a look, and failed when one last didn't get an answer.
	looked bool
	failed time.Time
	// missing has a field for each kind that lacks one, or did until servedAfter ago, and lacked when that was seen
	// last. have has the kinds as they are.
	missing map[string]string
	lacked  map[string]time.Time
	have    map[string][]map[string]any
	// started says that somebody who gets events from the cache didn't wait for the end.
	started bool
	open    chan struct{}
	ends    chan error
}

// NewSchemaGate returns a gate that is closed until the first look.
func NewSchemaGate(api client.Client, server rest.Interface) *SchemaGate {
	return &SchemaGate{API: api, REST: server, lacked: map[string]time.Time{}, open: make(chan struct{}), ends: make(chan error, 1)}
}

// NeedLeaderElection says that every process does this: each has a cache and webhooks.
func (g *SchemaGate) NeedLeaderElection() bool { return false }

func (g *SchemaGate) isOpen() bool {
	select {
	case <-g.open:
		return true
	default:
		return false
	}
}

// Look asks the API server which fields it serves. The first look has to come before the cache reads anything.
func (g *SchemaGate) Look(ctx context.Context) error {
	missing, have, err := g.compare(ctx, !g.isOpen())
	g.mu.Lock()
	defer g.mu.Unlock()
	first := !g.looked
	g.looked = true
	if err != nil {
		g.failed = time.Now()
		return err
	}
	for kind := range missing {
		g.lacked[kind] = time.Now()
	}
	for kind, field := range g.missing {
		if missing[kind] == "" && time.Since(g.lacked[kind]) < servedAfter {
			missing[kind] = field
		}
	}
	g.missing, g.have = missing, have
	switch {
	case len(missing) > 0:
		if g.isOpen() {
			g.end(fmt.Errorf("the API server no longer has the kinds of this version of chorister (it lacks %s), so chorister starts again and waits for them",
				redact.Join(slices.Sorted(maps.Values(missing)), ", ")))
		}
		return nil
	case g.isOpen() || time.Since(g.failed) < servedAfter:
		return nil
	case first:
	case g.started:
		g.end(errors.New("the API server serves the kinds of this version of chorister now, so chorister starts again and reads everything with them"))
		return nil
	default:
		if err := g.readAgain(ctx); err != nil {
			return err
		}
	}
	g.have = nil
	close(g.open)
	return nil
}

// readAgain empties the cache of the kinds of chorister. What the API server left out there before doesn't come by
// itself, because nothing happens to the object. Only the webhooks have read from the cache so far.
func (g *SchemaGate) readAgain(ctx context.Context) error {
	if g.mgr == nil {
		return nil
	}
	for kind := range g.mgr.GetScheme().KnownTypes(choristerv1alpha1.GroupVersion) {
		gvk := choristerv1alpha1.GroupVersion.WithKind(kind)
		typed, err := g.mgr.GetScheme().New(gvk)
		if err != nil {
			return err
		}
		object, ok := typed.(client.Object)
		if !ok {
			continue // a list
		}
		metadata, content := &metav1.PartialObjectMetadata{}, &unstructured.Unstructured{}
		metadata.SetGroupVersionKind(gvk)
		content.SetGroupVersionKind(gvk)
		for _, cached := range []client.Object{object, metadata, content} {
			if err := g.mgr.GetCache().RemoveInformer(ctx, cached); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *SchemaGate) end(why error) {
	select {
	case g.ends <- why:
	default:
	}
}

// Lacks returns a field of a kind that the API server drops, or may drop still, or "".
func (g *SchemaGate) Lacks(kind string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.missing[kind]
}

// compare returns a field that is missing for each kind that lacks one: in the CustomResourceDefinition, which
// shows a change at once, or with inUse also in what is in use, which follows.
func (g *SchemaGate) compare(ctx context.Context, inUse bool) (missing map[string]string, have map[string][]map[string]any, _ error) {
	shipped, err := admission.Schemas()
	if err != nil {
		return nil, nil, err
	}
	installed, err := admission.Look(ctx, g.API, shipped)
	if err != nil {
		return nil, nil, fmt.Errorf("read the kinds of chorister: %w", err)
	}
	var served map[string]map[string]any
	if inUse {
		if served, err = g.served(ctx); err != nil {
			return nil, nil, err
		}
	}
	missing, have = map[string]string{}, map[string][]map[string]any{}
	for i, object := range shipped {
		kind, _, _ := unstructured.NestedString(object.Object, "spec", "names", "kind")
		have[kind] = []map[string]any{schemaIn(installed[i].Object)}
		if inUse {
			have[kind] = append(have[kind], served[kind])
		}
		for _, known := range have[kind] {
			for _, part := range []string{"spec", "status"} {
				if field := lacking(property(schemaIn(object), part), property(known, part), kind+"."+part); field != "" && missing[kind] == "" {
					missing[kind] = field
				}
			}
		}
	}
	return missing, have, nil
}

// served returns the kinds that are in use.
func (g *SchemaGate) served(ctx context.Context) (map[string]map[string]any, error) {
	version := choristerv1alpha1.GroupVersion.String()
	kinds := map[string]map[string]any{}
	text, err := g.REST.Get().AbsPath("/openapi/v3/apis/" + version).DoRaw(ctx)
	if err != nil {
		if client.IgnoreNotFound(err) == nil {
			return kinds, nil
		}
		return nil, fmt.Errorf("ask the API server which fields of %s it serves: %w", version, err)
	}
	var document struct {
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(text, &document); err != nil {
		return nil, fmt.Errorf("read which fields of %s the API server serves: %w", version, err)
	}
	for name, content := range document.Components.Schemas {
		kinds[name[strings.LastIndex(name, ".")+1:]] = content
	}
	return kinds, nil
}

// schemaIn returns what a CustomResourceDefinition says about the version that this chorister uses.
func schemaIn(definition *unstructured.Unstructured) map[string]any {
	if definition == nil {
		return nil
	}
	versions, _, _ := unstructured.NestedSlice(definition.Object, "spec", "versions")
	for _, v := range versions {
		version, _ := v.(map[string]any)
		if version["name"] == choristerv1alpha1.GroupVersion.Version {
			schema, _, _ := unstructured.NestedMap(version, "schema", "openAPIV3Schema")
			return schema
		}
	}
	return nil
}

func property(schema map[string]any, name string) map[string]any {
	properties, _ := schema["properties"].(map[string]any)
	one, _ := properties[name].(map[string]any)
	return one
}

func keepsAll(schema map[string]any) bool {
	return schema["x-kubernetes-preserve-unknown-fields"] == true
}

// lacking returns the first field in want that an API server with have would drop, or "".
func lacking(want, have map[string]any, path string) string {
	switch {
	case want == nil || keepsAll(have):
		return ""
	case have == nil:
		return path
	}
	fields, _ := want["properties"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if field := lacking(property(want, name), property(have, name), path+"."+name); field != "" {
			return field
		}
	}
	for _, each := range []string{"items", "additionalProperties"} {
		inner, _ := want[each].(map[string]any)
		known, _ := have[each].(map[string]any)
		if field := lacking(inner, known, path+"[]"); field != "" {
			return field
		}
	}
	return ""
}

// dropped returns the first field of value that an API server with have would drop, or "".
func dropped(value any, have map[string]any, path string) string {
	if keepsAll(have) {
		return ""
	}
	switch value := value.(type) {
	case map[string]any:
		each, _ := have["additionalProperties"].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(value)) {
			known := property(have, name)
			if known == nil {
				known = each
			}
			if known == nil {
				return path + "." + name
			}
			if field := dropped(value[name], known, path+"."+name); field != "" {
				return field
			}
		}
	case []any:
		items, _ := have["items"].(map[string]any)
		for i, item := range value {
			if field := dropped(item, items, fmt.Sprintf("%s[%d]", path, i)); field != "" {
				return field
			}
		}
	}
	return ""
}

// Start looks whenever a kind changes, and every minute. Until the API server serves everything, it looks every second.
func (g *SchemaGate) Start(ctx context.Context) error {
	log := logf.FromContext(ctx).WithName("schema-gate")
	wake, err := wokenBy(ctx, g.mgr.GetCache(), "kinds of chorister", admission.SchemaKind)
	if err != nil {
		return err
	}
	var said time.Time
	for {
		err := g.Look(ctx)
		again := time.Minute
		if !g.isOpen() {
			again = time.Second
			g.mu.Lock()
			missing := maps.Clone(g.missing)
			g.mu.Unlock()
			if time.Since(said) >= time.Minute {
				said = time.Now()
				if err != nil {
					log.Error(err, "Could not learn which kinds the API server serves, so chorister decides and writes nothing until it can")
				} else {
					log.Info("The API server does not serve the kinds of this version of chorister yet, so chorister decides and writes nothing until it does",
						"missing", slices.Sorted(maps.Values(missing)))
				}
			}
		} else if err != nil {
			log.Error(err, "Failed to look which kinds the API server serves")
		} else if !said.IsZero() {
			said = time.Time{}
			log.Info("The API server serves the kinds of this version of chorister now")
		}
		select {
		case <-ctx.Done():
			return nil
		case why := <-g.ends:
			return why
		case <-wake:
		case <-time.After(again):
		}
	}
}

// Hold returns mgr for whatever has to wait: what is added to it starts when the API server serves the kinds, or
// after at most, if that isn't zero.
func (g *SchemaGate) Hold(mgr ctrl.Manager, atMost time.Duration) ctrl.Manager {
	return heldManager{mgr, g, atMost}
}

type heldManager struct {
	ctrl.Manager
	gate   *SchemaGate
	atMost time.Duration
}

func (m heldManager) Add(what manager.Runnable) error {
	if always, ok := what.(manager.LeaderElectionRunnable); ok && !always.NeedLeaderElection() {
		return fmt.Errorf("%T runs in every process, so it can't wait for the kinds", what)
	}
	return m.Manager.Add(manager.RunnableFunc(func(ctx context.Context) error {
		if !m.gate.wait(ctx, m.atMost) {
			return nil
		}
		return what.Start(ctx)
	}))
}

// wait returns false if ctx ended before.
func (g *SchemaGate) wait(ctx context.Context, atMost time.Duration) bool {
	var over <-chan time.Time
	if atMost > 0 {
		over = time.After(atMost)
	}
	select {
	case <-ctx.Done():
		return false
	case <-g.open:
	case <-over:
		g.mu.Lock()
		defer g.mu.Unlock()
		g.started = g.started || !g.isOpen()
	}
	return true
}

// AddTo makes mgr run the gate.
func (g *SchemaGate) AddTo(mgr ctrl.Manager) error {
	g.mgr = mgr
	return mgr.Add(g)
}

// Client returns c for the webhooks, which can't wait: it refuses to write what the API server would drop.
func (g *SchemaGate) Client(c client.Client) client.Client { return gatedClient{c, g} }

type gatedClient struct {
	client.Client
	gate *SchemaGate
}

func (c gatedClient) check(obj client.Object) error {
	if c.gate.isOpen() {
		return nil
	}
	gvk, err := apiutil.GVKForObject(obj, c.Scheme())
	if err != nil || gvk.Group != choristerv1alpha1.GroupVersion.Group {
		return err
	}
	if _, partly := obj.(*metav1.PartialObjectMetadata); partly {
		return nil
	}
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return err
	}
	c.gate.mu.Lock()
	have := c.gate.have[gvk.Kind]
	c.gate.mu.Unlock()
	for _, part := range []string{"spec", "status"} {
		if value, there := content[part]; there && !reflect.ValueOf(value).IsZero() {
			for _, known := range have {
				if field := dropped(value, property(known, part), gvk.Kind+"."+part); field != "" {
					return fmt.Errorf("the API server would drop %s, as it does not serve the kinds of this version of chorister yet; try again in a moment", field)
				}
			}
		}
	}
	return nil
}

func (c gatedClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if err := c.check(obj); err != nil {
		return err
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c gatedClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := c.check(obj); err != nil {
		return err
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c gatedClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if err := c.check(obj); err != nil {
		return err
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c gatedClient) Status() client.SubResourceWriter { return gatedStatus{c.Client.Status(), c} }

type gatedStatus struct {
	client.SubResourceWriter
	client gatedClient
}

func (s gatedStatus) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if err := s.client.check(obj); err != nil {
		return err
	}
	return s.SubResourceWriter.Update(ctx, obj, opts...)
}

func (s gatedStatus) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	if err := s.client.check(obj); err != nil {
		return err
	}
	return s.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}
