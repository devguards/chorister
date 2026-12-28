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

package evidence

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/report"
)

// Request says what to collect.
type Request struct {
	// App is nil for CollectDeleted.
	App *choristerv1alpha1.ChoApplication
	// Collector is who asks, as the cluster knows them.
	Collector string
	Tool      string
	Now       time.Time
	AgentLogs *access.AgentLogs
	// AuditLog reads the log of the period, and the Beginnings before it.
	AuditLog func(context.Context) (*audit.Excerpt, error)
	Since    time.Duration
}

// Collect reads the cluster. A source that fails is named in the manifest, and the rest
// is collected all the same.
func Collect(ctx context.Context, c client.Client, r Request) (*Bundle, error) {
	b, err := newBundle(ctx, c, r, r.App.Name)
	if err != nil {
		return nil, err
	}
	add := b.add

	application, err := collectDeclared(ctx, c, r.App)
	applicationErr := err // Added below, when the rest that can have events of it is there.

	var matrix *access.Matrix
	var policies []unstructured.Unstructured
	in, err := access.Load(ctx, c, r.AgentLogs, r.App)
	if err == nil {
		matrix = access.Compare(in)
		policies, err = in.Policies(matrix)
		for i := range policies {
			clean(&policies[i])
		}
		byName(policies, func(p *unstructured.Unstructured) client.Object { return p })
	}
	add(accessFile, matrix, err)
	add(policiesFile, policies, err)

	promotions := &choristerv1alpha1.ChoPromotionRequestList{}
	err = c.List(ctx, promotions, client.InNamespace(r.App.Namespace))
	for i := range promotions.Items {
		if p := &promotions.Items[i]; p.Spec.Diff != "" {
			p.Spec.Diff = redact.Hidden // It can quote anything that the change is about.
		}
	}
	requests := own(promotions.Items, r.App.Name, func(p *choristerv1alpha1.ChoPromotionRequest) (client.Object, string) {
		return p, p.Spec.Application
	})
	add(promotionsFile, requests, err)
	memberships := &choristerv1alpha1.ChoDomainMembershipList{}
	err = c.List(ctx, memberships)
	members := own(memberships.Items, r.App.Name, func(m *choristerv1alpha1.ChoDomainMembership) (client.Object, string) {
		return m, m.Spec.Application
	})
	add(membershipsFile, members, err)
	if applicationErr == nil {
		application.NotLogged = collectNotLogged(application, members, requests)
	}
	add(applicationFile, application, applicationErr)
	scans := &choristerv1alpha1.ChoVulnerabilityReportList{}
	err = c.List(ctx, scans, client.InNamespace(r.App.Namespace))
	add(scansFile, own(scans.Items, r.App.Name, func(s *choristerv1alpha1.ChoVulnerabilityReport) (client.Object, string) {
		return s, s.Spec.Application
	}), err)

	compliance, err := report.ComplianceReport(ctx, query.NewQuerier(c), r.AgentLogs, r.App)
	add(complianceFile, compliance, err)

	// Last, so that it has what happened while the rest was read.
	log, err := r.AuditLog(ctx)
	if err != nil {
		add(auditLogFile, nil, err)
		return b, b.close()
	}
	return b, b.addLog(log, members)
}

func newBundle(ctx context.Context, c client.Client, r Request, application string) (*Bundle, error) {
	system := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: "kube-system"}, system); err != nil {
		return nil, fmt.Errorf("find out which cluster this is: %w", err)
	}
	now := r.Now.UTC()
	return &Bundle{Files: map[string][]byte{}, Manifest: &Manifest{
		Format: format, Application: application, CollectedAt: now, CollectedBy: r.Collector,
		Cluster: string(system.UID), Tool: r.Tool, Period: Period{From: now.Add(-r.Since), To: now},
		Missing: []Missing{}, Files: []File{},
	}}, nil
}

func (b *Bundle) add(name string, v any, err error) {
	var data []byte
	if err == nil {
		data, err = encodeShown(v)
	}
	if err != nil {
		b.Manifest.Missing = append(b.Manifest.Missing, Missing{name, redact.Text(err.Error())})
		return
	}
	b.Files[name] = data
}

// addLog adds the audit log, with what is needed from before its period, and closes the bundle.
func (b *Bundle) addLog(log *audit.Excerpt, memberships []choristerv1alpha1.ChoDomainMembership) error {
	b.Manifest.Period = Period{From: log.From, To: log.Read}
	log.Keep(stillOpen(log, b.Manifest.Application, memberships))
	b.add(auditLogFile, log, nil)
	return b.close()
}

// encodeShown writes v without what may be a secret. The audit log stays as it is stored,
// or its hashes would be wrong: there, this happened before it was written.
func encodeShown(v any) ([]byte, error) {
	if _, isLog := v.(*audit.Excerpt); isLog {
		return encode(v)
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var fields any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&fields); err != nil {
		return nil, err
	}
	if data, err = json.Marshal(redact.Fields(fields)); err != nil {
		return nil, err
	}
	shown := reflect.New(reflect.TypeOf(v)) // back into its type, for the order of the fields
	if err := json.Unmarshal(data, shown.Interface()); err != nil {
		return nil, err
	}
	return encode(shown.Interface())
}

// close writes the summary, the page and the manifest.
func (b *Bundle) close() error {
	summary, err := render(b.Manifest, b.Files)
	if err != nil {
		return err
	}
	b.Files[SummaryFile], b.Files[PageFile] = summary, page(summary)
	b.Manifest.Files = append(b.Manifest.Files, b.entry(PageFile, "What the other files say, in words, as a page for a browser. Start here"),
		b.entry(SummaryFile, "The same as plain text (Markdown)"))
	for _, s := range sources {
		if b.Files[s.name] != nil {
			b.Manifest.Files = append(b.Manifest.Files, b.entry(s.name, s.about))
		}
	}
	b.Files[ManifestFile], err = encode(b.Manifest)
	return err
}

func (b *Bundle) entry(name, about string) File {
	return File{Name: name, SHA256: checksum(b.Files[name]), Size: len(b.Files[name]), About: about}
}

// collectCluster returns what the ChoClusters say about what their events are about, or nil if there is none to read. The log
// can lack the event that something is over, and then only this shows it.
func collectCluster(ctx context.Context, c client.Client) *clusterNow {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := c.List(ctx, clusters); err != nil || len(clusters.Items) == 0 {
		return nil
	}
	now := &clusterNow{Guests: []string{}, Policies: []string{}, Parts: []string{}, Unedited: []string{}}
	named := func(key string) string {
		kind, name, _ := strings.Cut(key, "/")
		return kind + " " + strings.TrimPrefix(name, "/")
	}
	for i := range clusters.Items {
		cluster := &clusters.Items[i]
		audited := cluster.Status.Audited
		if audited == nil {
			return nil // chorister lost what it knew, or hasn't looked yet.
		}
		for _, fact := range audited.Facts {
			if guest, ok := strings.CutPrefix(fact, compiler.GuestFact); ok {
				key, _ := compiler.KeyAndState(guest)
				now.Guests = append(now.Guests, named(key))
			}
			if part, ok := strings.CutPrefix(fact, compiler.StackFact); ok && now.Parts != nil {
				key, _ := compiler.KeyAndState(part)
				now.Parts = append(now.Parts, named(key))
			}
		}
		if cluster.Status.Monitoring == nil {
			now.Parts = nil // It hasn't looked at them yet, or its record was refused.
		}
		if rules := cluster.Status.Rules; rules == nil {
			now.Policies = nil
		} else if now.Policies != nil {
			for _, key := range slices.Sorted(maps.Keys(rules.Foreign)) {
				now.Policies = append(now.Policies, named(key))
			}
		}
		for _, one := range notLoggedIn("ChoCluster", cluster, audited, cluster.Status.Rules) {
			if e := one.Event; e == nil || !slices.ContainsFunc(remarkable, func(kind struct{ found, gone, detail string }) bool {
				return (kind.gone == e.Action || kind.found == e.Action) && (kind.detail == "" || kind.detail == ofItself)
			}) {
				now.NotLogged = append(now.NotLogged, one)
			} else {
				now.Waiting = append(now.Waiting, waitingEvent{Action: e.Action, At: e.Timestamp.UTC(), Until: e.Details["until"], UntilUnknown: e.Details[untilUnknown], Repeated: e.Details["repeated"],
					Still: e.Details["problems"], From: e.Details["from"], NotBefore: e.Details["notBefore"], Reason: e.Details["reason"], Client: e.Details["client"], RepeatedClients: e.Details[repeatedClients],
					Problems: strings.Join(slices.DeleteFunc([]string{e.Details["problems"], e.Details["previous.problems"], e.Details[repeatedProblems]}, func(text string) bool { return text == "" }), "; ")})
			}
		}
		if len(audited.Unedited) > 0 {
			now.Unedited = append(now.Unedited, "ChoCluster "+cluster.Name)
		}
	}
	return now
}

func collectDeclared(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) (*declared, error) {
	sandboxes := &choristerv1alpha1.ChoSandboxList{}
	if err := c.List(ctx, sandboxes, client.InNamespace(app.Namespace)); err != nil {
		return nil, fmt.Errorf("read the sandboxes: %w", err)
	}
	networks := &choristerv1alpha1.ChoNetworkList{}
	if err := c.List(ctx, networks); err != nil {
		return nil, fmt.Errorf("read the ChoNetworks: %w", err)
	}
	namespaces := &corev1.NamespaceList{}
	if err := c.List(ctx, namespaces); err != nil {
		return nil, fmt.Errorf("read which application each namespace is for: %w", err)
	}
	all := slices.Clone(namespaces.Items)
	// By the namespace, as anybody can write another application into the spec. Then the ChoNetwork would be in
	// the evidence of that one, and missing here.
	namespaces.Items = slices.DeleteFunc(namespaces.Items, func(ns corev1.Namespace) bool {
		return ownership.HomeOf(ns.Annotations[ownership.Annotation]) != app.Namespace
	})
	places := ownership.PlacesOf(namespaces.Items)
	// Read again, so that it is as new as the rest.
	name := client.ObjectKeyFromObject(app)
	app = &choristerv1alpha1.ChoApplication{}
	if err := c.Get(ctx, name, app); err != nil {
		return nil, fmt.Errorf("read the application: %w", err)
	}
	clean(app)
	// Checksums that also cover what is left out below.
	noChecksums := func(audited *choristerv1alpha1.AuditedState) {
		if audited != nil {
			audited.SpecParts = nil
		}
	}
	noChecksums(app.Status.Audited)
	for i := range networks.Items {
		noChecksums(networks.Items[i].Status.Audited)
	}
	return &declared{
		Application: *app,
		Cluster:     collectCluster(ctx, c),
		NotCompared: collectNotCompared(ctx, c, app.Name, namespaces.Items, places, withoutOwner(app, all)...),
		Sandboxes: own(sandboxes.Items, app.Name, func(s *choristerv1alpha1.ChoSandbox) (client.Object, string) {
			return s, s.Spec.Application
		}),
		Networks: own(networks.Items, app.Name, func(n *choristerv1alpha1.ChoNetwork) (client.Object, string) {
			return n, places[n.Namespace].Application
		}),
	}, nil
}

// own returns the items of one application, always in the same order.
func own[T any](items []T, app string, of func(*T) (client.Object, string)) []T {
	mine := []T{}
	for i := range items {
		object, application := of(&items[i])
		if application == app {
			clean(object)
			mine = append(mine, items[i])
		}
	}
	byName(mine, func(item *T) client.Object { object, _ := of(item); return object })
	return mine
}

func byName[T any](items []T, of func(*T) client.Object) {
	slices.SortFunc(items, func(a, b T) int {
		x, y := of(&a), of(&b)
		return cmp.Or(cmp.Compare(x.GetNamespace(), y.GetNamespace()), cmp.Compare(kindOf(x), kindOf(y)), cmp.Compare(x.GetName(), y.GetName()))
	})
}

func kindOf(o runtime.Object) string { return o.GetObjectKind().GroupVersionKind().Kind }

// clean removes bookkeeping. The copy that kubectl keeps in an annotation can hold text
// that was taken out of the object since.
func clean(o client.Object) {
	o.SetManagedFields(nil)
	o.SetResourceVersion("")
	if annotations := o.GetAnnotations(); annotations[corev1.LastAppliedConfigAnnotation] != "" {
		delete(annotations, corev1.LastAppliedConfigAnnotation)
		o.SetAnnotations(annotations)
	}
}
