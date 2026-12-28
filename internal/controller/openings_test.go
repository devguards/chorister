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
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// openingsTest has an application of ann, whose link waits until ben approves it, and only the part of the
// controller that decides about that. What a person or the webhook does, it writes itself: some of it can only
// happen while the webhooks are off.
type openingsTest struct {
	*testing.T
	client.Client
	log      *audit.MemoryLogger
	r        *ChoApplicationReconciler
	failSave error // for the next status of a request

	failCreate error // for each new request
}

func (o *openingsTest) must(err error) {
	o.Helper()
	if err != nil {
		o.Fatal(err)
	}
}

func newOpeningsTest(t *testing.T) *openingsTest {
	t.Helper()
	vouch.Use([]byte("the key of the tests"))
	scheme := runtime.NewScheme()
	o := &openingsTest{T: t, log: audit.NewMemoryLogger()}
	o.must(choristerv1alpha1.AddToScheme(scheme))
	o.must(corev1.AddToScheme(scheme))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "default", UID: "1", Generation: 1, CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Policy:  choristerv1alpha1.ApplicationPolicy{Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}}},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}},
			Links:   []choristerv1alpha1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 8080, Consumers: []string{"web"}}}},
		Status: choristerv1alpha1.ChoApplicationStatus{Audited: &choristerv1alpha1.AuditedState{Generation: 1}}}
	app.Annotations = map[string]string{opening.Annotation: opening.Note(nil, app, "ann")}
	ben := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "ben", Namespace: "default", UID: "2", Generation: 1, CreationTimestamp: metav1.Now()},
		Spec:   choristerv1alpha1.ChoDomainMembershipSpec{Application: "shop", Domain: "web", Identity: "ben", Role: "domain-admin"},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Audited: &choristerv1alpha1.AuditedState{Generation: 1}}}
	ben.Annotations = map[string]string{approval.WrittenAnnotation: approval.WrittenNote(nil, ben, "root")}
	made := 0
	o.Client = fake.NewClientBuilder().WithScheme(scheme).WithObjects(app, ben).
		WithStatusSubresource(&choristerv1alpha1.ChoApplication{}, &choristerv1alpha1.ChoOpeningRequest{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if o.failCreate != nil {
					return o.failCreate
				}
				made++
				obj.SetUID(types.UID(fmt.Sprintf("made-%d", made)))
				return c.Create(ctx, obj, opts...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if _, ok := obj.(*choristerv1alpha1.ChoOpeningRequest); ok && o.failSave != nil {
					err := o.failSave
					o.failSave = nil
					return err
				}
				return c.SubResource(sub).Update(ctx, obj, opts...)
			}}).Build()
	o.r = &ChoApplicationReconciler{Client: o.Client, Scheme: scheme, AuditLogger: o.log}
	return o
}

func (o *openingsTest) app() *choristerv1alpha1.ChoApplication {
	o.Helper()
	app := &choristerv1alpha1.ChoApplication{}
	o.must(o.Get(o.Context(), client.ObjectKey{Namespace: "default", Name: "shop"}, app))
	return app
}

// settle lets the controller look, as often as it would be woken.
func (o *openingsTest) settle() {
	o.Helper()
	for range 3 {
		o.must(o.r.closeRequests(o.Context(), o.app()))
		o.must(o.r.settleOpenings(o.Context(), o.app()))
	}
}

// edit saves a change of user as it is with the webhooks on.
func (o *openingsTest) edit(user string, change func(*choristerv1alpha1.ChoApplicationSpec)) {
	o.Helper()
	before := o.app()
	after := before.DeepCopy()
	change(&after.Spec)
	after.Generation++
	after.Annotations[opening.Annotation] = opening.Note(before, after, user)
	o.must(o.Update(o.Context(), after))
}

func (o *openingsTest) requests(phase string) []choristerv1alpha1.ChoOpeningRequest {
	o.Helper()
	list := &choristerv1alpha1.ChoOpeningRequestList{}
	o.must(o.List(o.Context(), list))
	return slices.DeleteFunc(list.Items, func(r choristerv1alpha1.ChoOpeningRequest) bool { return r.Status.Phase != phase })
}

// waiting returns the only request that waits.
func (o *openingsTest) waiting() *choristerv1alpha1.ChoOpeningRequest {
	o.Helper()
	list := o.requests(choristerv1alpha1.OpeningPending)
	if len(list) != 1 {
		o.Fatalf("%d requests wait: %+v", len(list), list)
	}
	return &list[0]
}

// approve puts an approval of ben into req, with the seal of the webhook or without.
func (o *openingsTest) approve(req *choristerv1alpha1.ChoOpeningRequest, sealed bool) {
	o.Helper()
	a := choristerv1alpha1.PromotionApproval{Approver: "ben", Role: "domain-admin", ApprovedAt: metav1.Now()}
	if sealed {
		approval.SealOpening(req, &a)
	}
	req.Status.Approvals = append(req.Status.Approvals, a)
	o.must(o.Status().Update(o.Context(), req))
}

func (o *openingsTest) open() bool {
	o.Helper()
	return len(opening.InForce(o.app()).Spec.Links) > 0
}

func (o *openingsTest) wantOpen(want bool) {
	o.Helper()
	if o.open() != want {
		o.Fatalf("the link is open: %v, want %v", !want, want)
	}
}

func (o *openingsTest) logged(action string) (count int) {
	for _, e := range o.log.GetEvents() {
		if e.Action == action {
			count++
		}
	}
	return count
}

func (o *openingsTest) wantLogged(action string, want int) {
	o.Helper()
	if n := o.logged(action); n != want {
		o.Errorf("%d events %s, want %d", n, action, want)
	}
}

// A link that is taken back closes at once, also while the log takes nothing. If somebody declares it again before there is
// room, all of it is one event, and what is declared then looks as if nothing had happened in between.
func TestAnEventSaysWhatWasClosedInBetween(t *testing.T) {
	o := newOpeningsTest(t)
	noted := func(user string, change func(*choristerv1alpha1.ChoApplicationSpec)) {
		t.Helper()
		before := o.app()
		o.edit(user, change)
		after := o.app()
		edit := edits.Edit{User: user, What: edits.Spec, At: time.Now(), Generation: after.Generation}
		for _, what := range opening.Closes(before, after) {
			edit.Closed = append(edit.Closed, edits.Closing(edit.At, what))
		}
		list, err := edits.Add(edits.Of(after), after.Status.Audited.Edits, edit)
		o.must(err)
		after.Annotations[edits.Annotation] = edits.Encode(after, list)
		o.must(o.Update(o.Context(), after))
	}
	record := func() error {
		app := o.app()
		return auditSpec(o.Context(), o.Client, o.r.AuditLogger, app, app.Spec)
	}
	o.settle()
	o.approve(o.waiting(), true)
	o.settle()
	o.wantOpen(true)

	o.r.AuditLogger = fullLog{}
	links := o.app().Spec.Links
	owners := func(who string) func(*choristerv1alpha1.ChoApplicationSpec) {
		return func(s *choristerv1alpha1.ChoApplicationSpec) { s.Owners = []string{who} }
	}
	noted("ann", owners("ann"))
	if err := record(); err == nil {
		t.Fatal("the log is full")
	}
	noted("olga", noLink)
	noted("ann", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links = links })
	noted("ann", owners("zoe"))
	o.wantOpen(false)
	o.r.AuditLogger = o.log
	o.must(record())
	var said []string
	for _, e := range o.log.GetEvents() {
		if strings.HasPrefix(e.Action, "Application") {
			_, what, _ := strings.Cut(e.Details["takenBack"], " ")
			said = append(said, strings.Join([]string{e.Actor, e.Action, e.Details["generation"], what}, "|"))
			in, err := opening.Parse(e.Details["inForce"])
			if last := e.Details["generation"] == "5"; last != (err == nil) || last && len(in.Links) > 0 {
				t.Errorf("the event about generation %s says that %q is in force", e.Details["generation"], e.Details["inForce"])
			}
		}
	}
	if want := []string{"ann|ApplicationChanged|2|", "olga|ApplicationEdited|3|everything in shop/web may reach bank/api on port 8080, once bank lets it in too", "ann|ApplicationChanged|5|"}; !slices.Equal(said, want) {
		t.Errorf("the log says\n%s\nwant\n%s", strings.Join(said, "\n"), strings.Join(want, "\n"))
	}
	o.settle()
	o.approve(o.waiting(), true)
	o.settle()
	o.wantOpen(true)

	noted("ann", owners("ann"))
	o.must(record())
	if all := o.log.GetEvents(); all[len(all)-1].Details["inForce"] != "" {
		t.Error("one change says itself what became of it")
	}
}

// noLink takes the link of ann back.
func noLink(s *choristerv1alpha1.ChoApplicationSpec) { s.Links = nil }

func TestOpeningNeedsAGoodApproval(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	o.wantOpen(false)

	// Somebody writes it into the status while the webhooks are off, also as one that the log has already.
	for _, recorded := range []int{0, 1} {
		forged := o.waiting()
		forged.Status.Recorded = recorded
		o.approve(forged, false)
		o.settle()
		o.wantOpen(false)
		o.wantLogged(actionOpeningIgnored, recorded+1)
		o.wantLogged(actionOpeningApproved, 0)
		if status := o.waiting().Status; len(status.Approvals) > 0 || status.Recorded != 0 {
			t.Fatalf("what nobody admitted stands in the way of ben: %+v", status)
		}
	}
	last := o.log.GetEvents()[len(o.log.GetEvents())-1]
	if last.Actor != auditActorUnknown || last.Details["named"] != "ben" {
		t.Errorf("the event has to name ben, but not as the one who did it: %+v", last)
	}

	o.approve(o.waiting(), true)
	o.settle()
	o.wantOpen(true)
	o.wantLogged(actionOpeningIgnored, 2)
	o.wantLogged(actionOpeningApproved, 1)
}

// A rejection that nobody admitted doesn't end the request, whether it says so or not, and the log has it.
func TestForgedRejection(t *testing.T) {
	for _, phase := range []string{choristerv1alpha1.OpeningPending, choristerv1alpha1.OpeningRejected} {
		o := newOpeningsTest(t)
		o.settle()
		req := o.waiting()
		req.Status.Phase, req.Status.Rejection = phase, &choristerv1alpha1.PromotionRejection{RejectedBy: "ben", Role: "domain-admin", RejectedAt: metav1.Now()}
		o.must(o.Status().Update(o.Context(), req))
		o.settle()
		o.wantLogged(actionOpeningRejected, 0)
		o.wantLogged(actionRejectionIgnored, 1)
		o.approve(o.waiting(), true)
		o.settle()
		o.wantOpen(true)
	}
}

type fullLog struct{}

func (fullLog) Log(context.Context, audit.Event) error { return errors.New("no space left") }

func TestNothingOpensWithoutTheAuditLog(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	o.approve(o.waiting(), true)
	o.r.AuditLogger = fullLog{}
	for range 3 {
		if err := o.r.settleOpenings(o.Context(), o.app()); err == nil {
			t.Error("the approval isn't in the log, and the controller goes on")
		}
	}
	o.wantOpen(false)
	o.r.AuditLogger = o.log
	o.settle()
	o.wantOpen(true)
}

// The note about the last edit is chorister's own and good. It still says what was in force before somebody
// wrote into the status, so without a mark for the refusal, it would open the link again at the next look.
func TestRefusedStatusStaysRefused(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	o.approve(o.waiting(), true)
	o.settle()
	o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Owners = []string{"b@x"} })
	o.settle()
	o.wantOpen(true)

	app := o.app()
	if in := app.Status.InForce; in.Generation != app.Generation {
		t.Errorf("nothing waits in generation %d, and %d is in force", app.Generation, in.Generation)
	}
	app.Status.InForce.ApprovedBy = []string{"zoe"}
	o.must(o.Status().Update(o.Context(), app))
	o.settle()
	o.wantOpen(false)
	o.wantLogged(actionInForceRefused, 1)
}

// Whoever made the application at the other end can't approve a link to it, also when its note began anew since and
// only names somebody who changed it later. An old status.inForce has a good seal, and has chorister ask again who that is.
func TestWhoMadeTheOtherApplicationStaysAnAuthor(t *testing.T) {
	for _, first := range []bool{true, false} { // Whether chorister looked at shop before the change of carl.
		o := newOpeningsTest(t)
		bank := func(by string) *choristerv1alpha1.ChoApplication {
			b := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "default", Generation: 1, CreationTimestamp: metav1.Now()},
				Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
			b.Annotations = map[string]string{opening.Annotation: opening.Note(nil, b, by)}
			o.must(o.Create(o.Context(), b))
			return b
		}
		b := bank("bob")
		o.settle()
		o.approve(o.waiting(), true)
		o.settle()
		o.wantOpen(true)
		old := o.app().Status.InForce.DeepCopy()

		o.must(o.Delete(o.Context(), b))
		b = bank("ben")
		if first {
			o.settle()
		}
		b.Status.Audited = &choristerv1alpha1.AuditedState{Generation: 1}
		o.must(o.Status().Update(o.Context(), b))
		o.must(o.r.settleOpenings(o.Context(), b)) // Nothing waits in it, so its next note begins anew.
		after := b.DeepCopy()
		after.Spec.Owners, after.Generation = []string{"c@x"}, 2
		after.Annotations[opening.Annotation] = opening.Note(b, after, "carl")
		o.must(o.Update(o.Context(), after))
		app := o.app()
		app.Status.InForce = old
		o.must(o.Status().Update(o.Context(), app))

		o.settle()
		o.approve(o.waiting(), true)
		o.settle()
		if err := approval.NotAuthor(o.app(), "ben"); o.open() || err == nil {
			t.Errorf("ben made the other bank and approved the link to it alone. Open: %v, refused: %v", o.open(), err)
		}
		o.wantLogged(actionInForceRefused, 0) // Nothing in it is wrong.
	}
}

// Only the request that chorister made itself, for what is wanted now, can stand for it. Any other
// one in its place goes, and a new one comes.
func TestRequestInThePlaceOfTheRealOne(t *testing.T) {
	for name, change := range map[string]func(*choristerv1alpha1.ChoOpeningRequest){
		"with another text":      func(r *choristerv1alpha1.ChoOpeningRequest) { r.Spec.Opens[0].Text = "nothing much" },
		"without its owner":      func(r *choristerv1alpha1.ChoOpeningRequest) { r.OwnerReferences = nil },
		"replaced before":        func(r *choristerv1alpha1.ChoOpeningRequest) { r.Status.Phase = choristerv1alpha1.OpeningReplaced },
		"said to be in force":    func(r *choristerv1alpha1.ChoOpeningRequest) { r.Status.Phase = choristerv1alpha1.OpeningInForce },
		"the real one, for once": nil,
	} {
		t.Run(name, func(t *testing.T) {
			o := newOpeningsTest(t)
			o.settle()
			real := o.waiting()
			other := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: real.Name, Namespace: real.Namespace, OwnerReferences: real.OwnerReferences},
				Spec: *real.Spec.DeepCopy(), Status: *real.Status.DeepCopy()}
			if change != nil {
				change(other)
			}
			real.Finalizers = nil
			o.must(o.Update(o.Context(), real))
			o.must(o.Delete(o.Context(), real))
			status := other.Status
			o.must(o.Create(o.Context(), other))
			other.Status = status
			o.approve(other, true)
			o.settle()
			if change == nil {
				o.wantOpen(true)
				return
			}
			o.wantOpen(false)
			now := o.waiting()
			if now.UID == other.UID || len(now.Status.Approvals) != 0 || !strings.Contains(now.Spec.Opens[0].Text, "may reach") || !metav1.IsControlledBy(now, o.app()) {
				t.Errorf("the request is %+v", now)
			}
		})
	}
}

func TestRejectionByHandDoesntCount(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	req := o.waiting()
	req.Status.Phase = choristerv1alpha1.OpeningRejected
	req.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "ben", Role: "domain-admin", RejectedAt: metav1.Now()}
	o.must(o.Status().Update(o.Context(), req))
	o.settle()
	o.wantLogged(actionOpeningRejected, 0)
	req = o.waiting()

	req.Status.Phase = choristerv1alpha1.OpeningRejected
	req.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "ben", Role: "domain-admin", RejectedAt: metav1.Now()}
	approval.SealOpeningRejection(req)
	o.must(o.Status().Update(o.Context(), req))
	o.settle()
	o.wantLogged(actionOpeningRejected, 1)
	if n := len(o.requests(choristerv1alpha1.OpeningRejected)); n != 1 {
		t.Errorf("%d rejected requests, want 1", n)
	}
	o.wantOpen(false)
}

// An approver can't know which kind a name is. chorister does, and nothing opens on the wrong port.
func TestTheRequestSaysWhatCantOpen(t *testing.T) {
	at := func(name, namespace string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: namespace}
	}
	bank := &choristerv1alpha1.ChoApplication{ObjectMeta: at("bank", "default"), Spec: choristerv1alpha1.ChoApplicationSpec{
		Domains: []choristerv1alpha1.DomainSpec{{Name: "api", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"ledger"}, Port: 8080,
			Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "other", Domain: "web"}}}}, {Name: "web"}},
		Links: []choristerv1alpha1.LinkSpec{{Name: "back", Target: "shop", TargetDomain: "db", Port: 5555, Consumers: []string{"web"}}}}}
	const (
		says    = "This opens nothing as it is, also once it is approved: "
		link    = says + `link "pay" of application shop: it uses port 8080 but "api" supplies ChoDatabase "ledger" on port 5432.`
		consume = says + `domain "web" consumes "db" service "main", which is a ChoCache, on port 5555: that kind is supplied on port 6379 only.`
		back    = says + `link "back" of application bank: it uses port 5555 but "db" supplies ChoCache "main" on port 6379.`
	)
	o := newOpeningsTest(t)
	remarks := func() string {
		o.settle()
		return o.waiting().Status.Remarks
	}
	o.must(o.Create(o.Context(), bank))
	if got := remarks(); strings.Contains(got, says) {
		t.Errorf("nobody knows yet what ledger is: %s", got)
	}
	o.must(o.Create(o.Context(), &choristerv1alpha1.ChoDatabase{ObjectMeta: at("ledger", "bank-api")}))
	o.must(o.Create(o.Context(), &choristerv1alpha1.ChoCache{ObjectMeta: at("main", "shop-db-sandbox-ann")}))
	if got := remarks(); !strings.Contains(got, `link "pay" of application shop: nothing answers there on port 8080.`) || strings.Contains(got, "ledger") {
		t.Errorf("bank doesn't let shop in, and the request says: %s", got)
	}
	bank.Spec.Domains[0].Supplies.Consumers[0].Application = o.app().Name
	o.must(o.Update(o.Context(), bank))
	if got := remarks(); !strings.Contains(got, link) {
		t.Errorf("no word about the link: %s", got)
	}
	o.edit("ann", func(spec *choristerv1alpha1.ChoApplicationSpec) {
		spec.Domains[0].Consumes = []choristerv1alpha1.ConsumeRef{{Domain: "db", Services: []string{"main"}, Port: 5555}}
		spec.Domains = append(spec.Domains, choristerv1alpha1.DomainSpec{Name: "db", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"main"}, Port: 5555}})
	})
	if got := remarks(); !strings.Contains(got, link) || !strings.Contains(got, consume) || strings.Contains(got, back) {
		t.Errorf("says %s", got)
	}
	o.edit("ann", func(spec *choristerv1alpha1.ChoApplicationSpec) {
		spec.Links = nil
		spec.Domains[1].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: "bank", Domain: "web"}}
	})
	if got := remarks(); strings.Contains(got, link) || !strings.Contains(got, back) {
		t.Errorf("says %s", got)
	}
}

// Whoever edits the application at the other end decides how many links it has. If the request had a line for each, it
// would get too big to save, and nothing in shop would go on.
func TestTheLinksOfAnotherApplicationDontFillTheRequest(t *testing.T) {
	bank := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "default"}, Spec: choristerv1alpha1.ChoApplicationSpec{
		Domains: []choristerv1alpha1.DomainSpec{{Name: "api", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"ledger"}, Port: 80}}}}}
	for i := range 1500 {
		bank.Spec.Links = append(bank.Spec.Links, choristerv1alpha1.LinkSpec{Name: fmt.Sprintf("a%d", i), Target: "shop", TargetDomain: "web", Port: 7000, Consumers: []string{"api"}})
	}
	o := newOpeningsTest(t)
	o.edit("ann", func(spec *choristerv1alpha1.ChoApplicationSpec) {
		web := &choristerv1alpha1.SupplySpec{Port: 8080, Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "bank", Domain: "api"}}}
		for i := range 25 {
			name := fmt.Sprintf("store-%d-with-a-usual-name-for-it", i)
			web.Services = append(web.Services, name)
			o.must(o.Create(o.Context(), &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop-web"}}))
		}
		spec.Domains[0].Supplies = web
	})
	o.must(o.Create(o.Context(), bank))
	o.settle()
	remarks := o.waiting().Status.Remarks
	if len(remarks) > 20<<10 {
		t.Errorf("%d bytes of remarks", len(remarks))
	}
	// What is wrong with shop's own link doesn't get lost among those.
	for _, want := range []string{`link "pay" of application shop: `, `link "a0" of application bank: `, "and 1490 more"} {
		if !strings.Contains(remarks, want) {
			t.Errorf("no %q in: %.3000s", want, remarks)
		}
	}
}

// A condition holds less than what an application can open at once. What people have to do about it stands before that.
func TestALongRequestSaysFirstWhatToDo(t *testing.T) {
	o := newOpeningsTest(t)
	o.edit("ann", func(spec *choristerv1alpha1.ChoApplicationSpec) {
		for i := range 200 {
			link := spec.Links[0]
			link.Name = fmt.Sprintf("pay-%d", i)
			link.Port = 8081 + i
			spec.Links = append(spec.Links, link)
		}
	})
	o.settle()
	req := o.waiting()
	says := func(first string, wants ...string) {
		t.Helper()
		app := o.app()
		o.must(o.r.settleOpenings(o.Context(), app))
		message := meta.FindStatusCondition(app.Status.Conditions, opening.Condition).Message
		if len(message) < 8<<10 || !strings.HasPrefix(message, first) {
			t.Errorf("no %q in front of %d bytes: %.200s", first, len(message), message)
		}
		for _, want := range wants {
			if !strings.Contains(message, want) {
				t.Errorf("no %q in: %.400s", want, message)
			}
		}
	}
	says("Closed until somebody else approves: chorister approve "+req.Name+" --namespace default. ",
		"What is missing: 1 more person with the role domain-admin in domain web. ", "What it opens: ")

	req.Status.Phase = choristerv1alpha1.OpeningRejected
	req.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "ben", Role: "domain-admin", RejectedAt: metav1.Now()}
	approval.SealOpeningRejection(req)
	o.must(o.Status().Update(o.Context(), req))
	o.settle()
	says("Request "+req.Name+": Rejected by ben. ", "delete this request. ", "Closed: ")
}

// The request that was approved stays as it is, for whoever looks later, and doesn't count a second time.
func TestLinkThatComesBackGetsARequestOfItsOwn(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	first := o.waiting()
	o.approve(first, true)
	o.settle()
	links := o.app().Spec.Links
	o.edit("ann", noLink)
	o.settle()
	o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links = links })
	o.settle()
	o.wantOpen(false)
	if second := o.waiting(); second.Name == first.Name || len(second.Status.Approvals) != 0 {
		t.Errorf("the second request is %s with %v", second.Name, second.Status.Approvals)
	}
	if old := o.requests(choristerv1alpha1.OpeningClosed); len(old) != 1 || old[0].Name != first.Name {
		t.Errorf("the approved request isn't there any more: %+v", old)
	}
	// Somebody approves it again, and it is that one which holds.
	second := o.waiting()
	o.approve(second, true)
	o.settle()
	o.wantOpen(true)
	if old := o.requests(choristerv1alpha1.OpeningInForce); len(old) != 1 || old[0].Name != second.Name {
		t.Errorf("in force are %+v", old)
	}
}

// Whoever reads InForce believes that the way is open. A request says it only as long as all of what it opened is.
func TestARequestSaysWhatWasClosedSince(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	first := o.waiting()
	o.approve(first, true)
	o.settle()
	wants := func(name, phase string, closed ...string) {
		t.Helper()
		req := &choristerv1alpha1.ChoOpeningRequest{}
		o.must(o.Get(o.Context(), client.ObjectKey{Namespace: "default", Name: name}, req))
		if req.Status.Phase != phase || (req.Status.Closed == "") != (len(closed) == 0) {
			t.Errorf("%s is %s, want %s: %q", name, req.Status.Phase, phase, req.Status.Closed)
		}
		for _, text := range closed {
			if !strings.Contains(req.Status.Closed, text) {
				t.Errorf("%s doesn't say that %q closed: %q", name, text, req.Status.Closed)
			}
		}
	}
	o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) {
		s.Links = append(s.Links, choristerv1alpha1.LinkSpec{Name: "mail", Target: "post", TargetDomain: "out", Port: 25, Consumers: []string{"web"}})
		s.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "example.com", Port: 443}}}}
	})
	o.settle()
	second := o.waiting()
	o.approve(second, true)
	o.settle()
	wants(first.Name, choristerv1alpha1.OpeningInForce)
	wants(second.Name, choristerv1alpha1.OpeningInForce)

	o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links = s.Links[1:] })
	// The way closes before anything is on record, so the request says so then, too.
	o.must(o.r.closeRequests(o.Context(), o.app()))
	wants(first.Name, choristerv1alpha1.OpeningClosed, "bank/api on port 8080")
	wants(second.Name, choristerv1alpha1.OpeningInForce)

	o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Policy.Network = nil })
	o.settle()
	wants(second.Name, choristerv1alpha1.OpeningPartlyInForce, "example.com on port 443")
	o.edit("ann", noLink)
	o.settle()
	wants(second.Name, choristerv1alpha1.OpeningClosed, "example.com on port 443", "post/out on port 25")
}

// Another application in the same namespace has a request too, and that is none of our business.
func TestRequestOfAnotherApplicationIsLeftAlone(t *testing.T) {
	o := newOpeningsTest(t)
	other := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: "bank-opens", Namespace: "default"}, Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "bank"}}
	o.must(o.Create(o.Context(), other))
	o.settle()
	o.must(o.Get(o.Context(), client.ObjectKeyFromObject(other), other))
	if other.Status.Phase != "" {
		t.Errorf("it is %s", other.Status.Phase)
	}
}

// chorister stops after it put the link in force, and before it could say so in the request.
func TestRequestInForceIsNotCalledReplaced(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	req := o.waiting()
	o.approve(req, true)
	o.must(o.r.recordDecisions(o.Context(), o.app(), req))
	o.failSave = errors.New("stopped")
	if err := o.r.settleOpenings(o.Context(), o.app()); err == nil {
		t.Fatal("the status of the request was saved")
	}
	o.wantOpen(true)
	if phase := o.waiting().Status.Phase; phase != choristerv1alpha1.OpeningPending {
		t.Fatalf("the request is %s already", phase)
	}
	o.settle()
	if n := len(o.requests(choristerv1alpha1.OpeningInForce)); n != 1 {
		t.Errorf("%d requests in force: %+v", n, o.requests(choristerv1alpha1.OpeningReplaced))
	}
	o.wantLogged(actionOpeningReplaced, 0)
}

// Other applications have to look again when more or less of one is in force, and only then.
func TestComesInForceWakesOthers(t *testing.T) {
	before := &choristerv1alpha1.ChoApplication{}
	before.Status.InForce = &choristerv1alpha1.InForce{Spec: "a", Generation: 1}
	other, same := before.DeepCopy(), before.DeepCopy()
	other.Status.InForce.Spec = "b"
	same.Status.Conditions = []metav1.Condition{{Type: "Ready", LastTransitionTime: metav1.NewTime(time.Unix(5, 0))}}
	if !comesInForce.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: other}) {
		t.Error("something else is in force, and nobody looks")
	}
	if comesInForce.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: same}) {
		t.Error("everybody looks, and nothing else is in force")
	}
}

// Each line of a request names all programs that get the way. Many services for many programs make one that etcd
// doesn't take, although the application is small. The webhook refuses that. If it was off, the rest of the
// application goes on, and its conditions say why nobody can approve.
func TestARequestThatNothingCanStore(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	o.approve(o.waiting(), true)
	o.settle()
	small := o.app().Spec
	o.edit("ann", func(spec *choristerv1alpha1.ChoApplicationSpec) {
		all := choristerv1alpha1.ConsumeRef{Domain: "data", Port: 8080}
		for i := range 250 {
			all.Computes, all.Services = append(all.Computes, fmt.Sprintf("a-program-with-a-name-%d", i)), append(all.Services, fmt.Sprintf("service-%d", i))
		}
		spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{all}}, {Name: "data", Supplies: &choristerv1alpha1.SupplySpec{Services: all.Services, Port: 8080}}}
	})
	app := o.app()
	o.must(o.r.settleOpenings(t.Context(), app))
	condition := meta.FindStatusCondition(app.Status.Conditions, opening.Condition)
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.ObservedGeneration != app.Generation || !strings.Contains(condition.Message, "Name fewer programs or services at once") {
		t.Errorf("the condition is %+v", condition)
	}
	if list := o.requests(choristerv1alpha1.OpeningPending); len(list) > 0 {
		t.Errorf("it asked with %s", list[0].Name)
	}
	if in := opening.InForce(app); len(in.Spec.Links) != 1 || len(in.Spec.Domains[0].Consumes) > 0 {
		t.Errorf("in force is %+v", in.Spec)
	}

	o.edit("ann", func(spec *choristerv1alpha1.ChoApplicationSpec) {
		*spec = small
		spec.Links = append(spec.Links, choristerv1alpha1.LinkSpec{Name: "more", Target: "bank", TargetDomain: "api", Port: 9090, Consumers: []string{"web"}})
	})
	app = o.app()
	o.failCreate = errors.New("etcdserver: request is too large")
	if err := o.r.settleOpenings(t.Context(), app); !errors.Is(err, o.failCreate) {
		t.Errorf("got %v", err)
	}
	if condition := meta.FindStatusCondition(app.Status.Conditions, opening.Condition); condition.Status != metav1.ConditionFalse || condition.ObservedGeneration != app.Generation {
		t.Errorf("nothing says that something waits: %+v", condition)
	}
}

// While something waits, a membership that comes or changes can change who is able to approve it. So the request says
// it again. Otherwise nothing looks at the memberships of an application.
func TestMembershipWakesWhatWaits(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	app := o.app()
	olga := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "olga", Namespace: app.Namespace}, Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name}}
	meta.SetStatusCondition(&app.Status.Conditions, metav1.Condition{Type: opening.Condition, Status: metav1.ConditionFalse, Reason: "WaitsForApproval"})
	o.must(o.Status().Update(o.Context(), app))
	if got := o.r.waitsForApprovers(o.Context(), olga); len(got) != 1 || got[0].NamespacedName != client.ObjectKeyFromObject(app) {
		t.Errorf("shop waits, and olga wakes %v", got)
	}
	meta.SetStatusCondition(&app.Status.Conditions, metav1.Condition{Type: opening.Condition, Status: metav1.ConditionTrue, Reason: "Approved"})
	o.must(o.Status().Update(o.Context(), app))
	if got := o.r.waitsForApprovers(o.Context(), olga); len(got) != 0 {
		t.Errorf("nothing waits, and olga wakes %v", got)
	}
}

// Somebody installs an older version of chorister, which can't check what the later one sealed. It closes what it can't
// check. When the later one is back, all is as before, and nobody has to approve anything.
func TestOlderVersionInBetween(t *testing.T) {
	link := func(s *choristerv1alpha1.ChoApplicationSpec) {
		s.Links = []choristerv1alpha1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 8080, Consumers: []string{"web"}}}
	}
	owners := func(s *choristerv1alpha1.ChoApplicationSpec) { s.Owners = []string{"b@x"} }
	for name, test := range map[string]struct {
		older           bool // that it was the older one that sealed what is in force
		before, between func(*openingsTest)
		open            bool
		again, waits    int
	}{
		"nothing else happened": {open: true, again: 1},
		"another change waits": {before: func(o *openingsTest) {
			o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) {
				s.Links = append(s.Links, s.Links[0])
				s.Links[1].Port = 9
			})
			o.settle()
		}, open: true, again: 1, waits: 1},
		"only the note about a change is of the later one": {older: true, before: func(o *openingsTest) {
			vouch.AsLater(1) // In an update, the new webhook answers while the old controller still decides.
			o.edit("ann", owners)
		}, open: true, again: 1},
		"an older one still": {between: func(o *openingsTest) {
			app := o.app() // The version between the two refused it, and has another seal than the oldest.
			app.Status.InForce.Seal = "v2:of the one between"
			o.must(o.Status().Update(o.Context(), app))
			o.settle()
			o.wantLogged(actionInForceRefused, 2)
		}, open: true, again: 1},
		"somebody changed the application": {between: func(o *openingsTest) { o.edit("ann", owners); o.settle() }, waits: 1},
		"it was taken out and approved again": {between: func(o *openingsTest) {
			o.edit("ann", noLink)
			o.settle()
			o.edit("ann", link)
			o.settle()
			ben := &choristerv1alpha1.ChoDomainMembership{} // The later one sealed who wrote it, so it has to be made again.
			o.must(o.Get(o.Context(), client.ObjectKey{Namespace: "default", Name: "ben"}, ben))
			ben.Annotations[approval.WrittenAnnotation] = approval.WrittenNote(nil, ben, "root")
			o.must(o.Update(o.Context(), ben))
			o.approve(o.waiting(), true)
			o.settle()
			o.wantOpen(true)
		}, open: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() { vouch.AsLater(0) })
			if !test.older {
				vouch.AsLater(1)
			}
			o := newOpeningsTest(t)
			o.settle()
			o.approve(o.waiting(), true)
			o.settle()
			if test.before != nil {
				test.before(o)
			}
			was := o.app().Status.InForce

			vouch.AsLater(0)
			o.settle()
			o.wantOpen(false)
			o.wantLogged(actionInForceRefused, 1)
			o.wantLogged(actionInForceAgain, 0)
			for _, e := range o.log.GetEvents() {
				if e.Action == actionInForceRefused && (e.Actor != auditActorUnknown || !strings.Contains(e.Details["reason"], "So a later version of chorister may have made it, or somebody wrote that number") ||
					!strings.Contains(e.Details["reason"], "install the later one again")) {
					t.Errorf("the log doesn't say what can be behind it, and what helps: %+v", e)
				}
			}
			if said := o.waiting().Status.WaitsFor; !strings.HasPrefix(said, "A later version of chorister may have sealed what was approved") || !strings.Contains(said, "Save what shop declares") {
				t.Errorf("the request says %q", said)
			}
			if test.between != nil {
				test.between(o)
			}

			vouch.AsLater(1)
			o.settle()
			o.wantOpen(test.open)
			o.wantLogged(actionInForceAgain, test.again)
			if n := len(o.requests(choristerv1alpha1.OpeningPending)); n != test.waits {
				t.Errorf("%d requests wait, want %d", n, test.waits)
			}
			now := o.app().Status
			if now.InForceOfLater != nil {
				t.Errorf("it was needed, or is no use any more, and is still there: %+v", now.InForceOfLater)
			}
			if test.again > 0 && (!slices.Equal(now.InForce.ApprovedBy, was.ApprovedBy) || now.InForce.Request != was.Request || !now.InForce.Since.Equal(was.Since)) {
				t.Errorf("in force is %+v, and was %+v", now.InForce, was)
			}
		})
	}
}

// A link with one of its two approvals doesn't open when the later version is back, and has lost that one. So the
// older version must not say that all of it counts again.
func TestHalfApprovedBeforeAnOlderVersion(t *testing.T) {
	t.Cleanup(func() { vouch.AsLater(0) })
	vouch.AsLater(1)
	o := newOpeningsTest(t)
	o.settle()
	o.approve(o.waiting(), true)
	o.settle()
	o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Policy.Promotion.RequiredApprovers = 2 })
	o.settle()
	o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) {
		s.Links = append(s.Links, s.Links[0])
		s.Links[1].Port = 9
	})
	o.settle()
	o.approve(o.waiting(), true)
	o.settle()
	if got := o.waiting().Status.Approvals; len(got) != 1 {
		t.Fatalf("it should wait with one approval: %+v", got)
	}
	vouch.AsLater(0)
	o.settle()
	if said := o.waiting().Status.WaitsFor; strings.Contains(said, "all that was approved") ||
		!strings.Contains(said, "what was open then counts again without an approval") || !strings.Contains(said, "What still waited then has lost the approvals that it had") {
		t.Errorf("the request says %q", said)
	}
	if closed := o.requests(choristerv1alpha1.OpeningClosed); len(closed) != 1 || !strings.Contains(closed[0].Status.Closed, "a later version of chorister may have sealed it") {
		t.Errorf("closed are %+v", closed)
	}
	vouch.AsLater(1)
	o.settle()
	o.wantOpen(true)
	if holds := o.requests(choristerv1alpha1.OpeningInForce); len(holds) != 1 || holds[0].Status.Closed != "" {
		t.Errorf("in force are %+v", holds)
	}
	o.wantLogged(actionInForceAgain, 1)
	if got := o.waiting().Status.Approvals; len(got) != 0 {
		t.Errorf("the approvals count again after all: %+v", got)
	}
}

// In an update, the new webhook seals what somebody decides, and the old controller can't check it yet.
func TestADecisionOfALaterVersionWaits(t *testing.T) {
	const later = "the seal there names version 2 of its rule"
	begin := func(t *testing.T, decide func(*openingsTest)) *openingsTest {
		t.Cleanup(func() { vouch.AsLater(0) })
		o := newOpeningsTest(t)
		o.settle()
		vouch.AsLater(1)
		decide(o)
		vouch.AsLater(0)
		o.settle()
		o.wantOpen(false)
		for _, action := range []string{actionOpeningIgnored, actionRejectionIgnored, actionOpeningApproved, actionOpeningRejected} {
			o.wantLogged(action, 0)
		}
		return o
	}
	bens := func(o *openingsTest) { o.approve(o.waiting(), true) }
	t.Run("an approval", func(t *testing.T) {
		o := begin(t, bens)
		if status := o.waiting().Status; len(status.Approvals) != 1 || status.Recorded != 0 || !strings.Contains(status.WaitsFor, "One approval doesn't count here: "+later) || strings.Contains(status.WaitsFor, "ben") {
			t.Errorf("the request says %+v", status)
		}
		vouch.AsLater(1)
		o.settle()
		o.wantOpen(true)
		o.wantLogged(actionOpeningApproved, 1)
	})
	t.Run("an approval, and the same person again", func(t *testing.T) {
		o := begin(t, bens)
		o.approve(o.waiting(), true)
		o.settle()
		o.wantOpen(true)
		o.wantLogged(actionOpeningApproved, 1)
	})
	t.Run("an approval, before one that has no seal", func(t *testing.T) {
		o := begin(t, bens)
		o.approve(o.waiting(), false)
		o.settle()
		if status := o.waiting().Status; len(status.Approvals) != 1 || vouch.Version(status.Approvals[0].Seal) != 2 {
			t.Errorf("the request says %+v", status)
		}
		o.wantLogged(actionOpeningIgnored, 1)
	})
	t.Run("a rejection", func(t *testing.T) {
		o := begin(t, func(o *openingsTest) {
			req := o.waiting()
			req.Status.Phase = choristerv1alpha1.OpeningRejected
			req.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "ben", Role: "domain-admin", RejectedAt: metav1.Now()}
			approval.SealOpeningRejection(req)
			o.must(o.Status().Update(o.Context(), req))
		})
		rejected := o.requests(choristerv1alpha1.OpeningRejected)
		if len(rejected) != 1 || rejected[0].Status.Rejection == nil || !strings.Contains(rejected[0].Status.WaitsFor, later) || !strings.Contains(rejected[0].Status.WaitsFor, "delete this request") {
			t.Fatalf("the requests say %+v", rejected)
		}
		vouch.AsLater(1)
		o.settle()
		o.wantOpen(false)
		o.wantLogged(actionOpeningRejected, 1)
	})
}

// Anybody who may write a status can write the number of a later version. They get no further than with any other
// seal that doesn't fit: it closes, it opens again only by an approval, and what they wrote never counts.
func TestMadeUpLaterVersion(t *testing.T) {
	for _, seal := range []string{"made up", "v1:made up", "v9:made up", "v9:"} {
		t.Run(seal, func(t *testing.T) {
			o := newOpeningsTest(t)
			o.settle()
			app := o.app()
			real := app.Status.InForce.DeepCopy()
			forged := &choristerv1alpha1.InForce{Spec: opening.AllOf(app).Text(), Generation: app.Generation, ApprovedBy: []string{"ben"}, Seal: seal}
			app.Status.InForce = forged
			o.must(o.Status().Update(o.Context(), app))
			o.settle()
			o.wantOpen(false)
			o.wantLogged(actionInForceRefused, 1)

			// In the place where the refused ones of a later version are, too.
			for _, there := range []*choristerv1alpha1.InForce{forged, real} {
				app = o.app()
				app.Status.InForceOfLater = there
				o.must(o.Status().Update(o.Context(), app))
				o.settle()
				o.wantOpen(false)
			}
			o.wantLogged(actionInForceRefused, 1)
			o.wantLogged(actionInForceAgain, 1) // of the real one, which opens nothing

			o.edit("ann", noLink)
			o.settle()
			o.edit("ann", func(s *choristerv1alpha1.ChoApplicationSpec) {
				s.Links = []choristerv1alpha1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 8080, Consumers: []string{"web"}}}
			})
			o.settle()
			o.wantOpen(false)
			o.approve(o.waiting(), true)
			o.settle()
			o.wantOpen(true)
		})
	}
}

// Older versions of chorister knew links with auth and kept them closed. Who wrote one can't approve it alone now that it would open.
func TestLinkApprovedWithALoginOpensByASecondPerson(t *testing.T) {
	o := newOpeningsTest(t)
	o.settle()
	o.approve(o.waiting(), true)
	o.settle()
	o.wantOpen(true)
	app := o.app()
	app.Status.InForce.Spec = strings.Replace(app.Status.InForce.Spec, `"port":8080,`, `"port":8080,"auth":{"type":"jwt"},`, 1)
	o.must(opening.Seal(app, app.Status.InForce))
	o.must(o.Status().Update(o.Context(), app))
	o.settle()
	nobodyYet := func(when string) {
		t.Helper()
		o.wantOpen(false)
		for _, who := range []string{"ann", "ben"} {
			if approval.NotAuthor(o.app(), who) == nil {
				t.Errorf("%s: %s may approve the link, and nothing says any more who wrote it", when, who)
			}
		}
		if waits := o.waiting().Status.WaitsFor; !strings.Contains(waits, "declare it again") {
			t.Errorf("%s: the request doesn't say what to do: %q", when, waits)
		}
	}
	nobodyYet("after the update")
	links := o.app().Spec.Links
	o.edit("pol", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Owners = []string{"zoe"} })
	o.settle()
	nobodyYet("after somebody changed something else")

	o.edit("pol", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links = nil })
	o.settle()
	o.edit("pol", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links = links })
	o.settle()
	if approval.NotAuthor(o.app(), "pol") == nil {
		t.Error("pol wrote it, and may approve it")
	}
	o.approve(o.waiting(), true)
	o.settle()
	o.wantOpen(true)
}

// The hashes of another version of chorister can differ without an edit, and whoever edits something else then isn't named for them.
func TestEditRightAfterAnUpdateNamesNoParts(t *testing.T) {
	o := newOpeningsTest(t)
	app := o.app()
	app.Status.Audited = &choristerv1alpha1.AuditedState{Generation: 1, SpecKind: "older", SpecParts: specHashes(app)}
	app.Status.Audited.SpecParts["links[pay]"] = "of the older version"
	o.must(o.Status().Update(o.Context(), app))
	o.edit("pol", func(s *choristerv1alpha1.ChoApplicationSpec) { s.Owners = []string{"zoe"} })
	app = o.app()
	o.must(auditSpec(o.Context(), o.Client, o.r.AuditLogger, app, app.Spec))
	events := o.log.GetEvents()
	e := events[len(events)-1]
	if e.Action != "ApplicationChanged" || e.Details["changed"] != "" || e.Details["spec.links[pay]"] != "" || !strings.Contains(e.Details["note"], "another version of chorister") || !strings.Contains(e.Details["spec"], "zoe") {
		t.Errorf("got %s by %s: %v", e.Action, e.Actor, e.Details)
	}
}
