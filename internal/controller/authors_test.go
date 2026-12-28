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
	"fmt"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

const (
	miner    = "example.com/miner:1"
	harmless = "harmless"
)

// aPast is a second that is over, so that the notes of two people have different times.
func aPast() { time.Sleep(1100 * time.Millisecond) }

// Anybody can write thousands of fields into an object, and all of them can differ.
func TestWhoWroteThousandsOfFields(t *testing.T) {
	const many = 5000
	names, env, changed := map[string]any{}, make([]any, 0, many), make([]changedField, 0, 2*many)
	labels := map[string]any{}
	for i := range many {
		name := fmt.Sprintf("N%d", i)
		env = append(env, map[string]any{"name": name, "value": "x"})
		names[fmt.Sprintf(`k:{"name":%q}`, name)] = map[string]any{".": map[string]any{}, "f:name": map[string]any{}, "f:value": map[string]any{}}
		labels["f:"+name] = map[string]any{}
		changed = append(changed, changedField{path: "spec.containers[main].env[" + name + "]", is: "x"}, changedField{path: "metadata.labels[" + name + "]", is: "x"})
	}
	note := func(manager string, at int64, fields map[string]any) metav1.ManagedFieldsEntry {
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return metav1.ManagedFieldsEntry{Manager: manager, Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.Unix(at, 0)), FieldsV1: &metav1.FieldsV1{Raw: raw}}
	}
	object := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "main", "env": env}}}}}
	object.SetManagedFields([]metav1.ManagedFieldsEntry{
		note("mallory", 1, map[string]any{"f:spec": map[string]any{"f:containers": map[string]any{`k:{"name":"main"}`: map[string]any{"f:env": names}}}}),
		note("eve", 2, map[string]any{"f:metadata": map[string]any{"f:labels": labels}})})
	began := time.Now()
	wrote := authorsOf(object, changed)
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("it took %s", took)
	}
	if len(wrote.named) != 2 || len(wrote.left) != 0 || len(wrote.named[0].fields) != many || wrote.named[0].entry.Manager != "mallory" || len(wrote.named[1].fields) != many {
		t.Errorf("%d are named, and %d fields are left", len(wrote.named), len(wrote.left))
	}
}

// The API server doesn't keep who only changed the order of a list. Whoever wrote one of its entries didn't have to.
func TestNobodyIsNamedForAnotherOrder(t *testing.T) {
	entry := func(name string) any { return map[string]any{"name": name} }
	object := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"env": []any{entry("B"), entry("A")}}}}
	object.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "innocent", Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.Unix(1, 0)),
		FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:env":{"k:{\"name\":\"A\"}":{".":{},"f:name":{}}}}}`)}}})
	if wrote := authorsOf(object, []changedField{{path: "spec.env", was: anyList([]string{"A", "B"}), is: anyList([]string{"B", "A"})}}); len(wrote.named) != 0 {
		t.Errorf("%s is named", wrote.named[0])
	}
	if wrote := authorsOf(object, []changedField{{path: "spec.env", was: anyList([]string{"B"}), is: anyList([]string{"B", "A"})}}); len(wrote.named) != 1 {
		t.Error("who added one isn't named")
	}
}

// forged has the notes of the API server on an object say that somebody else wrote what this one did, and at another time.
func forged(object client.Object, manager string, at time.Time) {
	notes := object.GetManagedFields()
	for i := range notes {
		if notes[i].Manager == manager {
			notes[i].Manager, notes[i].Time = "innocent", ptr.To(metav1.NewTime(at))
		}
	}
	object.SetManagedFields(notes)
}

// exactClocks has a second make a difference: tests can't wait until what they made is older than clocksDiffer.
func exactClocks() {
	before := clocksDiffer
	clocksDiffer = 0
	DeferCleanup(func() { clocksDiffer = before })
}

// The time in a note of the API server is what whoever wrote the object last wanted it to be.
func TestWhichTimesAreInDoubt(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	at := func(ago time.Duration) *metav1.Time { return ptr.To(metav1.NewTime(now.Add(-ago))) }
	object := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: *at(48 * time.Hour)}}
	for name, one := range map[string]struct {
		at, since *metav1.Time
		want      string
	}{
		"no time":                               {nil, at(time.Hour), ""},
		"nothing to compare with":               {at(24 * time.Hour), nil, ""},
		"after chorister":                       {at(time.Minute), at(time.Hour), ""},
		"before chorister":                      {at(24 * time.Hour), at(time.Hour), "before chorister itself wrote this, at " + at(time.Hour).UTC().Format(time.RFC3339)},
		"before chorister by another clock":     {at(time.Hour + 50*time.Second), at(time.Hour), ""},
		"before the object":                     {at(72 * time.Hour), nil, "before this object was made, at " + object.CreationTimestamp.UTC().Format(time.RFC3339)},
		"before the object, by another clock":   {at(48*time.Hour + 50*time.Second), nil, ""},
		"tomorrow":                              {at(-24 * time.Hour), at(time.Hour), "that is still to come"},
		"now, by a clock that is a bit ahead":   {at(-50 * time.Second), at(time.Hour), ""},
		"the one of chorister is what is wrong": {at(24 * time.Hour), at(-24 * time.Hour), ""},
	} {
		want := one.want
		if want != "" {
			want = " (" + want + ", so neither the name nor the time can be relied on)"
		}
		if got := doubtful(object, one.at, one.since); got != want {
			t.Errorf("%s: %q instead of %q", name, got, want)
		}
	}
	if got := doubtful(&appsv1.Deployment{}, at(time.Hour), &metav1.Time{}); got != "" {
		t.Errorf("without any time to compare with: %q", got)
	}
}

// An owner and what else somebody wrote are told of in the same way, and a time that nobody can rely on isn't the one from which it counts.
func TestWhoWroteOwnersAtATimeThatCantBe(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	owner := []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "u-1"}}
	object := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{OwnerReferences: owner, CreationTimestamp: metav1.NewTime(now.Add(-48 * time.Hour)),
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "innocent", Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.NewTime(now.Add(-24 * time.Hour))),
			FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:metadata":{"f:ownerReferences":{"k:{\"uid\":\"u-1\"}":{}}}}`)}}}}}
	if by, at := whoWroteOwners(object, owner, nil); at == nil || strings.Contains(by, "relied") {
		t.Errorf("%q at %v, although that can be", by, at)
	}
	if by, at := whoWroteOwners(object, owner, ptr.To(metav1.NewTime(now.Add(-time.Hour)))); at != nil || !strings.Contains(by, `"innocent", at `) || !strings.Contains(by, "before chorister itself wrote this") {
		t.Errorf("%q at %v, although chorister wrote it after that", by, at)
	}
}

// Both have their own way to say who it was: what StackGres made, and the volume that went for an owner.
func TestAForgedTimeIsInDoubtAlsoForADatabaseAndALostVolume(t *testing.T) {
	made, before := time.Now().Truncate(time.Second).Add(-48*time.Hour), metav1.NewTime(time.Now().Truncate(time.Second).Add(-96*time.Hour))
	note := func(fields string) []metav1.ManagedFieldsEntry {
		return []metav1.ManagedFieldsEntry{{Manager: "innocent", Operation: metav1.ManagedFieldsOperationUpdate, Time: &before, FieldsV1: &metav1.FieldsV1{Raw: []byte(fields)}}}
	}
	cluster := &unstructured.Unstructured{Object: map[string]any{"kind": "SGCluster", "spec": map[string]any{"instances": int64(1)}}}
	cluster.SetCreationTimestamp(metav1.NewTime(made))
	cluster.SetManagedFields(note(`{"f:spec":{"f:instances":{}}}`))
	if by := whoWrote(cluster, []changedField{{path: "spec.instances"}}); !strings.Contains(by, "innocent") || !strings.Contains(by, notRelied) {
		t.Errorf("no doubt about %q", by)
	}

	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "files", UID: "u-2", CreationTimestamp: metav1.NewTime(made),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "u-1"}},
		ManagedFields:   note(`{"f:metadata":{"f:ownerReferences":{"k:{\"uid\":\"u-1\"}":{}}}}`)}}
	event := audit.Event{Actor: auditActorUnknown, Details: map[string]string{"uid": "u-2"}}
	noteWent(t.Context(), &event, kindClaim+"/shop/files", &loss{there: claim})
	if by := event.Details["client"]; !strings.Contains(by, "innocent") || !strings.Contains(by, notRelied) {
		t.Errorf("no doubt about %q: %v", by, event.Details)
	}
}

// What is hashed of a Secret can't have a doubt in it: that goes when a time to come has come, and an earlier version of chorister had none. Either
// would look like a change by whoever is named there.
func TestNoDoubtInWhatIsHashedOfASecret(t *testing.T) {
	secret := &corev1.Secret{Data: map[string][]byte{"host": []byte("x")}}
	secret.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "innocent", Operation: metav1.ManagedFieldsOperationUpdate,
		Time: ptr.To(metav1.NewTime(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC))), FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{"f:host":{}}}`)}}}
	if got := secretContent(secret)["host"]; got != `who calls itself "innocent", at 9999-01-01T00:00:00Z` {
		t.Errorf("it is %q", got)
	}
	if by := strangerOf(secret, "data", "host", nil); !strings.Contains(by, "still to come") {
		t.Errorf("no doubt about %q", by)
	}
}

// Each look finds again who is on record already, in another order and with other fields.
func TestWhoIsKnownAlreadyIsNamedOnce(t *testing.T) {
	who := func(name string, second int) string {
		return fmt.Sprintf("who calls itself %q, at 2026-01-01T00:00:%02dZ", name, second)
	}
	const inDoubt = " (that is still to come" + notRelied
	for name, one := range map[string]struct{ last, by, want string }{
		"the first":                      {"", who("a", 1), who("a", 1)},
		"the same":                       {who("a", 1), who("a", 1), who("a", 1)},
		"in another order":               {who("a", 1) + "; " + who("b", 2), who("b", 2) + "; " + who("c", 3) + "; " + who("a", 1), who("a", 1) + "; " + who("b", 2) + "; " + who("c", 3)},
		"another time":                   {who("a", 1), who("a", 2), who("a", 1) + "; " + who("a", 2)},
		"part of a name":                 {who("ab", 1), who("b", 1), who("ab", 1) + "; " + who("b", 1)},
		"fewer fields":                   {who("a", 1) + " (data[x], data[y])", who("a", 1) + " (data[y]); " + who("b", 2) + " (data[x])", who("a", 1) + " (data[x], data[y]); " + who("b", 2) + " (data[x])"},
		"it was for all fields":          {who("a", 1), who("a", 1) + " (data[y]); " + who("b", 2) + " (data[x])", who("a", 1) + "; " + who("b", 2) + " (data[x])"},
		"it is for all fields":           {who("a", 1) + " (data[y])", who("a", 1), who("a", 1) + " (data[y])"},
		"another field in that second":   {who("a", 1) + " (data[x])", who("a", 1) + " (data[x], data[y])", who("a", 1) + " (data[x]); " + who("a", 1) + " (data[x], data[y])"},
		"a time that has come":           {who("a", 1) + inDoubt + " (data[x])", who("a", 1) + " (data[x])", who("a", 1) + inDoubt + " (data[x])"},
		"a time to come":                 {who("a", 1) + inDoubt, who("a", 1) + inDoubt, who("a", 1) + inDoubt},
		"more to say":                    {who("a", 1), who("a", 1) + ". Somebody had deleted it", who("a", 1) + "; " + who("a", 1) + ". Somebody had deleted it"},
		"more to say, again":             {who("a", 1) + ". Somebody had deleted it", who("b", 2) + "; " + who("a", 1) + ". Somebody had deleted it", who("a", 1) + ". Somebody had deleted it; " + who("b", 2)},
		"nothing more to say":            {who("a", 1) + ". Somebody had deleted it", who("a", 1), who("a", 1) + ". Somebody had deleted it"},
		"nobody is known":                {nameless, nameless, nameless},
		"nobody for another field":       {nameless + " (data[x])", nameless + " (data[y])", nameless + " (data[x]); " + nameless + " (data[y])"},
		"a name that looks like two":     {who(`x"; who calls itself "a`, 1), who("a", 1), who(`x"; who calls itself "a`, 1) + "; " + who("a", 1)},
		"a name with what is between":    {who("a; b", 1), who("a; b", 1) + "; " + who("b", 1), who("a; b", 1) + "; " + who("b", 1)},
		"those before are named":         {who("a", 1) + "; " + who("b", 2), "1 who wrote before these; " + who("b", 2) + "; " + who("c", 3), who("a", 1) + "; " + who("b", 2) + "; " + who("c", 3)},
		"those before are counted":       {"2 who wrote before these; " + who("a", 1), "3 who wrote before these; " + who("b", 2), "2 who wrote before these; " + who("a", 1) + "; " + who("b", 2)},
		"those before are more":          {who("a", 1), "2 who wrote before these; " + who("b", 2), who("a", 1) + "; 2 who wrote before these; " + who("b", 2)},
		"what is cut stays as it says":   {who("a", 1) + "; who ca... (cut off, 7 bytes more)", who("b", 2), who("a", 1) + "; who ca... (cut off, 7 bytes more)"},
		"no more than there is room for": {strings.Repeat("x", maxBy), who("a", 1) + strings.Repeat(" ", 100), strings.Repeat("x", maxBy) + "... (cut off, 147 bytes more)"},
	} {
		got := joinBy(one.last, one.by)
		if got != one.want {
			t.Errorf("%s:\n%s\ninstead of\n%s", name, got, one.want)
		}
		if again := joinBy(got, one.by); again != got {
			t.Errorf("%s: another look makes it\n%s\ninstead of\n%s", name, again, got)
		}
	}
}

func TestWhoeverWritesAStatusDidNotMakeIt(t *testing.T) {
	const maker = "kubectl-create"
	made := metav1.NewTime(time.Unix(1000, 0))
	note := func(manager, fields string, after time.Duration) metav1.ManagedFieldsEntry {
		return metav1.ManagedFieldsEntry{Manager: manager, Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.NewTime(made.Add(after))), FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(fields)}}
	}
	for _, after := range []time.Duration{0, time.Minute} {
		backup := &unstructured.Unstructured{Object: map[string]any{}}
		backup.SetCreationTimestamp(made)
		backup.SetManagedFields([]metav1.ManagedFieldsEntry{ // as the API server sorts them for an SGBackup, whose status has no subresource
			note("fabric8-kubernetes-client", `{"f:status":{"f:process":{}}}`, after), note(maker, `{"f:spec":{"f:sgCluster":{}}}`, 0)})
		if got := lastWrite(backup).Manager; got != maker {
			t.Errorf("%s later: %s wrote it last", after, got)
		}
		if got := lastWriteOf(backup, noteOfFields.hasState).Manager; got != maker {
			t.Errorf("%s later: %s wrote its state last", after, got)
		}
		if by := authorsOf(backup, []changedField{{path: uidPath}}).named; len(by) != 1 || by[0].entry.Manager != maker {
			t.Errorf("%s later: made by %v", after, by)
		}
	}
}

var _ = Describe("Who changed something", func() {
	ctx := context.Background()
	homes := 0
	var web *choristerv1alpha1.ChoCompute
	var webhook func(client.Object) // what one would do to a Deployment that chorister writes
	look := func() []choristerv1alpha1.AlteredObject {
		GinkgoHelper()
		change := func(o client.Object) {
			if _, ok := o.(*appsv1.Deployment); ok && webhook != nil {
				webhook(o)
			}
		}
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		c := interceptor.NewClient(direct, interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
			change(o)
			return c.Update(ctx, o, options...)
		}, Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
			change(o)
			return c.Create(ctx, o, options...)
		}})
		_, err = (&ChoComputeReconciler{Scheme: k8sClient.Scheme(), Client: c}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(web)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
		return web.Status.Altered
	}
	edit := func(as client.FieldOwner, change func(d *appsv1.Deployment)) {
		GinkgoHelper()
		d := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), d)).To(Succeed())
		change(d)
		Expect(k8sClient.Update(ctx, d, as)).To(Succeed())
	}
	label := func(d *appsv1.Deployment) { d.Labels["note"] = harmless }
	container := func(d *appsv1.Deployment) *corev1.Container { return &d.Spec.Template.Spec.Containers[0] }
	names := func(manager string) string { return fmt.Sprintf("who calls itself %q, at ", manager) }
	BeforeEach(func() {
		homes++
		webhook = nil
		app := fmt.Sprintf("author-%d", homes)
		web = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: homeOf(app, "api")},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app, Domain: "api", Image: "example.com/web:1", Port: ptr.To(int32(80)), Env: []corev1.EnvVar{{Name: "MODE", Value: "plain"}}}}
		Expect(k8sClient.Create(ctx, web)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, web))).To(Succeed()) })
		Expect(look()).To(BeEmpty())
		Expect(look()).To(BeEmpty())
	})

	DescribeTable("is a webhook only if what chorister wrote came back like this", func(take func(o client.Object), field, by string) {
		same := func() {
			GinkgoHelper()
			version := web.ResourceVersion
			aPast()
			look()
			Expect(web.ResourceVersion).To(Equal(version))
		}
		// declares says that something else is declared, a while after what was found last: until then chorister doesn't write again.
		declares := func(image string) {
			GinkgoHelper()
			for i := range web.Status.Altered {
				web.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			}
			Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
			web.Spec.Image = image
			Expect(k8sClient.Update(ctx, web)).To(Succeed())
		}
		aPast()
		edit("mallory", func(d *appsv1.Deployment) { take(d) })
		found := look()
		Expect(found).To(ConsistOf(And(HaveField("Fields", ConsistOf(field)), HaveField("By", by), HaveField("From", BeNil()), HaveField("PutBack", true))))
		same()

		By("something else that a webhook does beside it")
		webhook = func(o client.Object) { o.(*appsv1.Deployment).Spec.Template.Labels["mesh"] = harmless }
		declares("example.com/web:2")
		Expect(look()).To(ConsistOf(HaveField("By", onTheWay(nil))))
		edit("mallory", func(d *appsv1.Deployment) { take(d) })
		found = look()
		Expect(found).To(ConsistOf(HaveField("Fields", ConsistOf(field, "spec.template.metadata.labels[mesh]"))))
		Expect(found[0].By).To(Equal(onTheWay(nil) + " (spec.template.metadata.labels[mesh]); " + somebodyUnknown + " (" + field + ")"))

		By("a webhook that does the same")
		webhook = take
		declares("example.com/web:3")
		for range 3 {
			Expect(look()).To(ConsistOf(And(HaveField("Fields", ConsistOf(field)), HaveField("By", onTheWay(nil)), HaveField("PutBack", false))))
		}
		same()
	},
		Entry("the owner", func(o client.Object) { o.SetOwnerReferences(nil) }, ownersPath, tookOwnerOff),
		Entry("the note", func(o client.Object) { o.SetAnnotations(nil) }, "metadata.annotations["+writtenAnnotation+"]", somebodyUnknown),
		Entry("a label", func(o client.Object) {
			labels := o.GetLabels()
			delete(labels, labelDomain)
			o.SetLabels(labels)
		}, "metadata.labels["+labelDomain+"]", somebodyUnknown),
		Entry("a label that says something else", func(o client.Object) {
			labels := o.GetLabels()
			labels[labelDomain] = harmless
			o.SetLabels(labels)
			o.SetManagedFields([]metav1.ManagedFieldsEntry{{}})
		}, "metadata.labels["+labelDomain+"]", somebodyUnknown),
	)

	DescribeTable("is who wrote the fields that differ, and not who wrote something else after that", func(change func(*appsv1.Deployment), by func() []string) {
		aPast()
		before := time.Now().Truncate(time.Second) // The API server notes no more than seconds.
		edit("mallory", change)
		written := time.Now()
		aPast()
		edit("innocent", label)
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).NotTo(ContainSubstring("innocent"))
		for _, one := range by() {
			Expect(found[0].By).To(ContainSubstring(one))
		}
		if strings.Contains(found[0].By, "mallory") {
			Expect(found[0].From).NotTo(BeNil())
			Expect(found[0].By).To(ContainSubstring(found[0].From.UTC().Format(time.RFC3339)), "the time is of the one who is named")
			Expect(found[0].From.Time).To(And(BeTemporally(">=", before), BeTemporally("<=", written)))
		} else {
			Expect(found[0].From).To(BeNil())
		}
	},
		Entry("the image", func(d *appsv1.Deployment) { container(d).Image = miner }, func() []string { return []string{names("mallory")} }),
		Entry("a variable more", func(d *appsv1.Deployment) {
			container(d).Env = append(container(d).Env, corev1.EnvVar{Name: "MORE", Value: "1"})
		}, func() []string { return []string{names("mallory")} }),
		Entry("a label of the pods", func(d *appsv1.Deployment) { d.Spec.Template.Labels["more"] = "1" }, func() []string { return []string{names("mallory")} }),
		Entry("something taken away, and the API server doesn't keep by whom", func(d *appsv1.Deployment) { container(d).Env = nil }, func() []string { return []string{somebodyUnknown} }),
		Entry("something changed and something taken away", func(d *appsv1.Deployment) { container(d).Env, container(d).Image = nil, miner },
			func() []string {
				return []string{names("mallory"), "(spec.template.spec.containers[web].image)", somebodyUnknown + " (spec.template.spec.containers[web].env)"}
			}),
	)

	Describe("with a name and a time that whoever did it chose", func() {
		var made, wrote time.Time
		const doubt = ", so neither the name nor the time can be relied on)"
		changes := func(says func() time.Time) {
			GinkgoHelper()
			aPast()
			edit("mallory", func(d *appsv1.Deployment) { container(d).Image = miner })
			edit("mallory2", func(d *appsv1.Deployment) { forged(d, "mallory", says()) })
		}
		innocent := func(at time.Time) string { return names("innocent") + at.UTC().Format(time.RFC3339) }
		BeforeEach(func() {
			exactClocks()
			aPast()
			aPast()
			web.Spec.Env[0].Value = "fancy" // So chorister writes it once more.
			Expect(k8sClient.Update(ctx, web)).To(Succeed())
			Expect(look()).To(BeEmpty())
			d := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), d)).To(Succeed())
			made, wrote = d.CreationTimestamp.Time, lastWrite(d).Time.Time
			Expect(wrote).To(BeTemporally(">", made.Add(time.Second)))
		})

		DescribeTable("says so if it can't be true, and doesn't count from then", func(says func() time.Time, why func() string) {
			changes(says)
			found := look()
			Expect(found).To(ConsistOf(And(HaveField("By", innocent(says())+" ("+why()+doubt), HaveField("From", BeNil()), HaveField("Fields", ConsistOf("spec.template.spec.containers[web].image")))))
			version := web.ResourceVersion
			for range 2 {
				aPast()
				Expect(look()).To(Equal(found))
			}
			Expect(web.ResourceVersion).To(Equal(version))
		},
			Entry("before the object was there", func() time.Time { return made.Add(-48 * time.Hour) }, func() string { return "before this object was made, at " + made.UTC().Format(time.RFC3339) }),
			Entry("before chorister wrote it", func() time.Time { return wrote.Add(-time.Second) }, func() string { return "before chorister itself wrote this, at " + wrote.UTC().Format(time.RFC3339) }),
			Entry("in the year 9999", func() time.Time { return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) }, func() string { return "that is still to come" }),
		)

		It("doubts nothing without a record of when chorister wrote it, as from an earlier version", func() {
			Expect((*recordsIn(web))[0].At).NotTo(BeNil())
			(*recordsIn(web))[0].At = nil
			Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
			before := wrote.Add(-time.Second)
			changes(func() time.Time { return before })
			Expect(look()).To(ConsistOf(And(HaveField("By", innocent(before)), HaveField("From.Time", BeTemporally("==", before)))))
		})

		It("doubts nothing because chorister has taken an owner off after that", func() {
			aPast()
			edit("mallory", func(d *appsv1.Deployment) { container(d).Image = miner })
			at := time.Now()
			aPast()
			edit("eve", func(d *appsv1.Deployment) {
				d.OwnerReferences = append(d.OwnerReferences, metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "u-1"})
			})
			aPast()
			edit(client.FieldOwner(ourName()), func(d *appsv1.Deployment) { d.OwnerReferences = d.OwnerReferences[:1] }) // as ownerGuard does it
			found := look()
			Expect(found).To(HaveLen(1))
			Expect(found[0].By).To(And(HavePrefix(names("mallory")), Not(ContainSubstring("relied"))))
			Expect(found[0].From.Time).To(BeTemporally("~", at, 2*time.Second))
		})
	})

	It("is each of them for what they wrote", func() {
		edit("mallory", func(d *appsv1.Deployment) { container(d).Image = miner })
		aPast()
		edit("eve", func(d *appsv1.Deployment) {
			container(d).Env = append(container(d).Env, corev1.EnvVar{Name: "MORE", Value: "1"})
		})
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).To(MatchRegexp(`^who calls itself "mallory", at \S+ \(spec\.template\.spec\.containers\[web\]\.image\); who calls itself "eve", at \S+ \(spec\.template\.spec\.containers\[web\]\.env\[MORE\]\)$`))
		Expect(found[0].By).To(ContainSubstring(found[0].From.UTC().Format(time.RFC3339)+" (spec.template.spec.containers[web].image)"), "since the first of them")
	})

	It("isn't who only applied what was there by then", func() {
		edit("mallory", func(d *appsv1.Deployment) { container(d).Image = miner })
		aPast()
		same := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"labels": map[string]any{"note": harmless}},
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": miner}}}}}}}
		same.SetGroupVersionKind(appsv1.SchemeGroupVersion.WithKind(kindDeployment))
		same.SetNamespace(web.Namespace)
		same.SetName(web.Name)
		Expect(k8sClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(same), client.FieldOwner("innocent"))).To(Succeed())
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).To(MatchRegexp(`^who calls itself "mallory", at \S+$`))
	})

	It("is who made another object in its place, and not who labelled that", func() {
		d := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), d)).To(Succeed())
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		d.ObjectMeta = metav1.ObjectMeta{Namespace: d.Namespace, Name: d.Name, Labels: d.Labels, Annotations: d.Annotations, OwnerReferences: d.OwnerReferences}
		container(d).Env = nil
		Expect(k8sClient.Create(ctx, d, client.FieldOwner("mallory"))).To(Succeed())
		aPast()
		edit("innocent", label)
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Fields).To(ContainElement("metadata.uid"))
		Expect(found[0].By).To(MatchRegexp(`^who calls itself "mallory", at \S+\. Somebody had deleted the one that chorister made$`))
	})

	It("names nobody when chorister made another one, couldn't save that, and somebody labelled it", func() {
		d := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), d)).To(Succeed())
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		(*recordsIn(web))[0].Writing = true
		sealRecord(web)
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		d.ObjectMeta = metav1.ObjectMeta{Namespace: d.Namespace, Name: d.Name, Labels: d.Labels, Annotations: d.Annotations, OwnerReferences: d.OwnerReferences}
		Expect(k8sClient.Create(ctx, d, client.FieldOwner(ourName()))).To(Succeed())
		aPast()
		edit("innocent", label)
		found := look()
		Expect(found).To(HaveLen(1))
		Expect(found[0].By).To(HavePrefix("somebody who deleted it, before "))
		Expect(found[0].From).To(BeNil())
	})

	It("stays who changed the address of a cache first, also after the second one and somebody who only labels it", func() {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "one", Namespace: web.Namespace}, Spec: choristerv1alpha1.ChoCacheSpec{Application: web.Spec.Application, Domain: "api", Size: "small"}}
		Expect(k8sClient.Create(ctx, cache)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cache))).To(Succeed()) })
		look := func() []choristerv1alpha1.AlteredObject {
			GinkgoHelper()
			_, err := (&ChoCacheReconciler{Scheme: k8sClient.Scheme(), Client: k8sClient}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cache)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cache), cache)).To(Succeed())
			return cache.Status.Altered
		}
		write := func(as client.FieldOwner, change func(*corev1.Secret)) string {
			GinkgoHelper()
			aPast()
			secret := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: cache.Namespace, Name: cacheSecret(cache)}, secret)).To(Succeed())
			change(secret)
			Expect(k8sClient.Update(ctx, secret, as)).To(Succeed())
			return lastWrite(secret).Time.UTC().Format(time.RFC3339)
		}
		Expect(look()).To(BeEmpty())
		Expect(look()).To(BeEmpty())

		first := write("mallory", func(s *corev1.Secret) { s.Data["host"] = []byte("elsewhere") })
		Expect(look()).To(ConsistOf(HaveField("By", names("mallory")+first)))
		second := write("eve", func(s *corev1.Secret) { s.Data["host"] = []byte("nowhere") })
		write("innocent", func(s *corev1.Secret) { s.Labels["note"] = harmless })
		for range 3 {
			found := look()
			Expect(found).To(ConsistOf(And(HaveField("By", names("mallory")+first+"; "+names("eve")+second), HaveField("Fields", ConsistOf("data[host]")), HaveField("Values", HaveLen(2)))))
			Expect(found[0].From.UTC().Format(time.RFC3339)).To(Equal(first))
			write("innocent", func(s *corev1.Secret) { s.Labels["note"] += "x" })
		}
	})
})
