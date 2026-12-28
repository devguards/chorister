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

package approval

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// These are what somebody writes in the place of a good value.
const other, viewer = "other", "viewer"

// waits is an application that ann wrote, with a link of web that waits for two people, and the request for it.
func waits(t *testing.T) (*choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoOpeningRequest) {
	t.Helper()
	vouch.Use([]byte("the key of the tests"))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: ns, UID: "1", Generation: 1, CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Policy:  choristerv1alpha1.ApplicationPolicy{Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"org-admin", "domain-admin"}}},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}, {Name: "db"}},
			Links:   []choristerv1alpha1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 8080, Consumers: []string{"web"}}}}}
	app.Annotations = map[string]string{opening.Annotation: opening.Note(nil, app, "ann")}
	req := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: "shop-opens", Namespace: ns, UID: "r1"}, Spec: opening.Request(app)}
	return app, req
}

// admin is a membership that lets user decide about web.
func admin(user string, change func(*choristerv1alpha1.ChoDomainMembership)) *choristerv1alpha1.ChoDomainMembership {
	m := membership("m-"+strings.ToLower(user), "shop", "web", user, "domain-admin", change)
	m.Generation, m.CreationTimestamp, m.Status.Audited.Generation = 1, metav1.Now(), 1
	m.Annotations = map[string]string{WrittenAnnotation: WrittenNote(nil, m, "root")}
	return m
}

// admitted puts approvals into req as the webhook and the audit log leave them.
func admitted(req *choristerv1alpha1.ChoOpeningRequest, users ...string) {
	for _, user := range users {
		a := choristerv1alpha1.PromotionApproval{Approver: user, Role: "domain-admin", ApprovedAt: metav1.Now()}
		SealOpening(req, &a)
		req.Status.Approvals = append(req.Status.Approvals, a)
	}
	req.Status.Recorded = len(req.Status.Approvals)
}

// Somebody can write an approval in the name of ben while the webhooks are off. ben can still approve.
func TestForgedApprovalKeepsNobodyAway(t *testing.T) {
	app, req := waits(t)
	c := newClient(t, admin("ben", nil)).Build()
	approves := func() error {
		_, err := MayDecide(context.Background(), c, app, req, "ben", "domain-admin", true, time.Now())
		return err
	}
	req.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "ben", Role: "domain-admin", Seal: "made up"}}
	if err := approves(); err != nil {
		t.Errorf("a made up approval keeps the real one away: %v", err)
	}
	admitted(req, "ben")
	if err := approves(); err == nil || !strings.Contains(err.Error(), "already approved") {
		t.Errorf("ben has approved, and may again: %v", err)
	}
}

// Whoever only made the application at the other end of a link didn't change this one.
func TestAuthorsDidWhatIsSaid(t *testing.T) {
	const zoe = "zoe"
	app, _ := waits(t)
	if a := changedBy(opening.Look(app)); len(a) != 1 || a[0].name != "ann" || a[0].did != `changed application "shop"` {
		t.Errorf("ann wrote it: %+v", a)
	}
	app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.AllOf(app).Text(), Generation: 1, Others: []choristerv1alpha1.OtherApplication{{Name: "bank", UID: "b1", WrittenBy: []string{zoe}, Since: metav1.Now()}}}
	if err := opening.Seal(app, app.Status.InForce); err != nil {
		t.Fatal(err)
	}
	if a := changedBy(opening.Look(app)); len(a) != 1 || a[0].name != zoe || a[0].did != `made or changed application "bank", which "shop" has a link with` {
		t.Errorf("zoe only made bank: %+v", a)
	}
}

// Two people have to approve. ben has, and here the second one counts, or there is something wrong with them.
func TestStateOfCountsOnlyGoodApprovals(t *testing.T) {
	past := &metav1.Time{Time: time.Now().Add(-time.Minute)}
	for name, test := range map[string]struct {
		change func(*choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoOpeningRequest)
		dora   func(*choristerv1alpha1.ChoDomainMembership)
		waits  string
	}{
		"two people": {},
		"the same person twice": {change: func(_ *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) {
			req.Status.Approvals = nil
			admitted(req, "ben", "ben")
		}, waits: "1 more person"},
		"the same person in another spelling": {change: func(_ *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) {
			req.Status.Approvals = nil
			admitted(req, "ben", "Ben")
		}, waits: "1 more person"},
		"not in the audit log yet": {change: func(_ *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) {
			req.Status.Recorded = 1
		}, waits: "1 more person"},
		"written by hand": {change: func(_ *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) {
			req.Status.Approvals[1].Seal = req.Status.Approvals[0].Seal
		}, waits: "1 more person"},
		"by an author": {change: func(app *choristerv1alpha1.ChoApplication, _ *choristerv1alpha1.ChoOpeningRequest) {
			app.Annotations[opening.Annotation] = opening.Note(nil, app, "dora")
		}, waits: "1 more person"},
		"role taken out of those that count": {change: func(app *choristerv1alpha1.ChoApplication, _ *choristerv1alpha1.ChoOpeningRequest) {
			app.Spec.Policy.Promotion.AllowedRoles = []string{"org-admin"}
			app.Annotations[opening.Annotation] = opening.Note(nil, app, "ann")
		}, waits: "2 more people with the role org-admin in any domain of shop"},
		"role that ended since":  {dora: func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = past }, waits: "1 more person"},
		"role that is changed":   {dora: func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Role = viewer }, waits: "1 more person"},
		"role in another domain": {dora: func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Domain = "db" }, waits: "1 more person"},
		"role in another app":    {dora: func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Application = "bank" }, waits: "1 more person"},
		"org-admin of all of it": {dora: func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Domain, m.Spec.Role = "db", "org-admin" }},
		"authors that nobody knows": {change: func(app *choristerv1alpha1.ChoApplication, _ *choristerv1alpha1.ChoOpeningRequest) {
			app.Annotations = nil
		}, waits: "doesn't know everybody"},
	} {
		t.Run(name, func(t *testing.T) {
			app, req := waits(t)
			admitted(req, "ben", "dora")
			if test.change != nil {
				test.change(app, req)
			}
			c := newClient(t, admin("ben", nil), admin("Ben", func(m *choristerv1alpha1.ChoDomainMembership) { m.Name = "m-ben2" }), admin("dora", test.dora)).Build()
			state, err := StateOf(context.Background(), c, app, req, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if test.waits == "" && state.WaitsFor != "" || !strings.Contains(state.WaitsFor, test.waits) {
				t.Errorf("waits for %q, want %q", state.WaitsFor, test.waits)
			}
			if want := []string{"ben", "dora"}; test.waits == "" && !slices.Equal(state.By, want) {
				t.Errorf("by %v, want %v", state.By, want)
			}
		})
	}
}

// "1 more person with the role org-admin" helps nobody who sees an org-admin right there. So it says why that one can't.
func TestStateOfSaysWhyNobodyWhoIsThereCanApprove(t *testing.T) {
	past := &metav1.Time{Time: time.Now().Add(-time.Minute)}
	olga := admin("olga", nil)
	annMadeOlga := func() { olga.Annotations[WrittenAnnotation] = WrittenNote(nil, olga, "ann") }
	finn := admin("finn", nil)
	finn.Status.Audited = nil
	const helps = ". What helps: somebody who has no part in what waits gives one more person the role (chorister admin member add), or deletes one of these memberships and makes it again. " +
		"Whoever may read shop and the memberships sees which: chorister requests --app shop --namespace " + ns
	const few = ". Too few of those who have the role can approve this: "
	for name, test := range map[string]struct {
		members []*choristerv1alpha1.ChoDomainMembership
		says    string   // the request, to everybody
		names   []string // to those who may read the memberships
	}{
		"made by the author afterwards": {
			members: []*choristerv1alpha1.ChoDomainMembership{olga},
			says:    few + "1 because somebody who has a part in what waits wrote the membership after that" + helps,
			names:   []string{`the membership m-olga of "olga" doesn't count for this: ann wrote it, and also changed application "shop", before that. Somebody whom no author made an approver has to approve`},
		},
		"the author": {
			members: []*choristerv1alpha1.ChoDomainMembership{admin("ann", nil)},
			says:    few + "1 because they changed shop since the last approval" + helps,
			names:   []string{`"ann" changed application "shop" since the last approval, so somebody else has to approve`},
		},
		"all sorts": {
			members: []*choristerv1alpha1.ChoDomainMembership{admin("ann", nil), olga, admin("eve", func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = past }),
				admin("ida", func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = past }), finn, admin("system:serviceaccount:ci:bot", func(m *choristerv1alpha1.ChoDomainMembership) { m.Name = "m-bot" }),
				admin("gus", func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Domain = "db" }), admin("hal", func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Role = viewer })},
			says: few + "1 because a service account has the role, and this takes a person; 1 because somebody who has a part in what waits wrote the membership after that; " +
				"1 because the audit log doesn't have the latest change of the membership yet; 2 because the membership ended or gives no rights; 1 because they changed shop since the last approval" + helps,
			names: []string{`"ann" changed`, `"system:serviceaccount:ci:bot" is a service account`, `the membership m-eve of "eve" ended at`, `the membership m-finn of "finn" gives no role until`,
				`the membership m-ida of "ida" ended at`, "the membership m-olga"},
		},
		"somebody else can": {members: []*choristerv1alpha1.ChoDomainMembership{olga, admin("ben", nil), admin("Ben", func(m *choristerv1alpha1.ChoDomainMembership) { m.Name = "m-ben2" })}},
		"nobody has it":     {},
	} {
		t.Run(name, func(t *testing.T) {
			app, req := waits(t)
			app.Spec.Policy.Promotion.RequiredApprovers = 1
			app.Annotations[opening.Annotation] = opening.Note(nil, app, "ann")
			annMadeOlga() // after ann changed shop
			c := newClient(t, test.members...).Build()
			state, err := StateOf(context.Background(), c, app, req, time.Now())
			if want := "1 more person with the role org-admin or domain-admin in domain web" + test.says; err != nil || state.WaitsFor != want {
				t.Fatalf("waits for %q, %v, want %q", state.WaitsFor, err, want)
			}
			vouch.Use(nil) // The command line has no key.
			who, err := WhoCant(context.Background(), c, app, req, time.Now())
			for _, names := range [][]string{state.Cant, who} {
				if err != nil || !slices.EqualFunc(names, test.names, strings.HasPrefix) {
					t.Errorf("names %q, %v, want %q", names, err, test.names)
				}
			}
		})
	}
	// Two are needed. ben has approved and olga can't, so it takes one more. Whoever approved isn't named as one who can't.
	app, req := waits(t)
	annMadeOlga()
	admitted(req, "ben", "olga")
	state, err := StateOf(context.Background(), newClient(t, admin("ben", nil), olga).Build(), app, req, time.Now())
	if want := "1 more person with the role org-admin or domain-admin in domain web. Some approvals don't count: 1 because somebody who has a part in what waits wrote the membership after that" + helps; err != nil || state.WaitsFor != want {
		t.Errorf("waits for %q, %v, want %q", state.WaitsFor, err, want)
	}
	if len(state.Cant) != 1 || !strings.HasPrefix(state.Cant[0], "the membership m-olga") {
		t.Errorf("names %q", state.Cant)
	}
}

// An org-admin counts for every domain, so nobody should look for one person for each.
func TestStateOfSaysThatOneOrgAdminIsEnough(t *testing.T) {
	const both = "1 more person with the role domain-admin or org-admin in domain db, and 1 more person with the role domain-admin or org-admin in domain web"
	for name, test := range map[string]struct {
		roles []string
		want  string
	}{
		"only org-admins": {[]string{"org-admin"}, "1 more person with the role org-admin in any domain of shop"},
		"other roles too": {[]string{"domain-admin", "org-admin"}, both + ". The same org-admin counts for each of these, whatever domain they have the role in"},
		"no org-admin":    {[]string{"domain-admin"}, strings.ReplaceAll(both, " or org-admin", "")},
	} {
		t.Run(name, func(t *testing.T) {
			app, req := waits(t)
			app.Spec.Policy.Promotion.AllowedRoles, app.Spec.Policy.Promotion.RequiredApprovers = test.roles, 1
			app.Annotations[opening.Annotation] = opening.Note(nil, app, "ann")
			req.Spec.Opens = append(req.Spec.Opens, choristerv1alpha1.Opening{Domain: "db", Text: "something"})
			state, err := StateOf(context.Background(), newClient(t).Build(), app, req, time.Now())
			if err != nil || state.WaitsFor != test.want {
				t.Errorf("waits for %q, %v, want %q", state.WaitsFor, err, test.want)
			}
		})
	}
}

// Whoever writes to the status of a request by hand can copy a good approval there from another one. It is good
// only where it was given, and as it was given.
func TestDecisionsAreSealedAsAWhole(t *testing.T) {
	type decision struct {
		name     string
		approval func(*choristerv1alpha1.PromotionApproval)
		reject   func(*choristerv1alpha1.PromotionRejection)
		request  func(*choristerv1alpha1.ChoOpeningRequest)
	}
	for _, test := range []decision{
		{name: "nothing"},
		{name: "who", approval: func(a *choristerv1alpha1.PromotionApproval) { a.Approver = "zoe" }, reject: func(r *choristerv1alpha1.PromotionRejection) { r.RejectedBy = "zoe" }},
		{name: "role", approval: func(a *choristerv1alpha1.PromotionApproval) { a.Role = viewer }, reject: func(r *choristerv1alpha1.PromotionRejection) { r.Role = viewer }},
		{name: "time", approval: func(a *choristerv1alpha1.PromotionApproval) { a.ApprovedAt = metav1.Unix(5, 0) }, reject: func(r *choristerv1alpha1.PromotionRejection) { r.RejectedAt = metav1.Unix(5, 0) }},
		{name: "remark", approval: func(a *choristerv1alpha1.PromotionApproval) { a.Remark = "" }},
		{name: "a request made again", request: func(r *choristerv1alpha1.ChoOpeningRequest) { r.UID = "r2" }},
		{name: "a request with another name", request: func(r *choristerv1alpha1.ChoOpeningRequest) { r.Name = other }},
		{name: "a request in another namespace", request: func(r *choristerv1alpha1.ChoOpeningRequest) { r.Namespace = other }},
		{name: "a request that says something else", request: func(r *choristerv1alpha1.ChoOpeningRequest) { r.Spec.Opens[0].Text = other }},
		{name: "a request for something else", request: func(r *choristerv1alpha1.ChoOpeningRequest) { r.Spec.Checksum = other }},
	} {
		_, req := waits(t)
		a := choristerv1alpha1.PromotionApproval{Approver: "ben", Role: "domain-admin", ApprovedAt: metav1.Unix(9, 0), Remark: "ann made ben an approver"}
		SealOpening(req, &a)
		req.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "ben", Role: "domain-admin", RejectedAt: metav1.Unix(9, 0)}
		SealOpeningRejection(req)
		if test.request != nil {
			test.request(req)
		}
		if test.approval != nil {
			test.approval(&a)
		}
		if test.reject != nil {
			test.reject(req.Status.Rejection)
		}
		same := test.request == nil
		if good, want := OpeningSealed(req, a), same && test.approval == nil; good != want {
			t.Errorf("%s changed: the seal of the approval is good: %v", test.name, good)
		}
		if good, want := OpeningRejectionSealed(req), same && test.reject == nil; good != want {
			t.Errorf("%s changed: the seal of the rejection is good: %v", test.name, good)
		}
	}
	// A rejection and an approval by the same person are not the same.
	_, req := waits(t)
	req.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "ben", Role: "domain-admin", RejectedAt: metav1.Unix(9, 0)}
	SealOpeningRejection(req)
	if OpeningSealed(req, choristerv1alpha1.PromotionApproval{Approver: "ben", Role: "domain-admin", ApprovedAt: metav1.Unix(9, 0), Seal: req.Status.Rejection.Seal}) {
		t.Error("the seal of a rejection is good for an approval")
	}
}

// Who approves has read one request. If somebody makes it again meanwhile, they have to look again.
func TestSaveOpeningDecidesAgainOnlyAboutTheSameRequest(t *testing.T) {
	for _, uid := range []types.UID{"r1", "r2"} {
		_, req := waits(t)
		saves, decides := 0, 0
		c := newClient(t).WithObjects(func() client.Object { now := req.DeepCopy(); now.UID = uid; return now }()).
			WithStatusSubresource(&choristerv1alpha1.ChoOpeningRequest{}).WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if saves++; saves == 1 { // Somebody wrote to it since.
					return apierrors.NewConflict(schema.GroupResource{Resource: "choopeningrequests"}, obj.GetName(), nil)
				}
				return c.SubResource(sub).Update(ctx, obj, opts...)
			}}).Build()
		err := SaveOpening(context.Background(), c, req, func() error {
			decides++
			req.Status.WaitsFor = fmt.Sprint("decided ", decides)
			return nil
		})
		now := &choristerv1alpha1.ChoOpeningRequest{}
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(req), now); err != nil {
			t.Fatal(err)
		}
		if uid == "r1" && (err != nil || saves != 2 || decides != 1 || now.Status.WaitsFor != "decided 1") {
			t.Errorf("the same request: %v, saved %d times, decided %d times, now %q", err, saves, decides, now.Status.WaitsFor)
		}
		if uid == "r2" && (err == nil || !strings.Contains(err.Error(), "was made again") || decides != 0 || now.Status.WaitsFor != "") {
			t.Errorf("another request: %v, decided %d times, now %q", err, decides, now.Status.WaitsFor)
		}
	}
}

// Nobody can approve what somebody declared while the webhooks were off. The request has to say all that it takes
// to get out of that, also about the memberships, and not send people from one refusal to the next.
func TestStateOfNamesMembershipsToRenew(t *testing.T) {
	app, req := waits(t)
	app.Generation, app.Annotations = 2, nil // The strictest rules hold: web is restricted, and org-admins approve.
	orgAdmin := func(change func(*choristerv1alpha1.ChoDomainMembership)) func(*choristerv1alpha1.ChoDomainMembership) {
		return func(m *choristerv1alpha1.ChoDomainMembership) {
			m.Spec.Role = "org-admin"
			change(m)
		}
	}
	later := &metav1.Time{Time: time.Now().Add(time.Hour)}
	good := admin("ben", orgAdmin(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = later }))
	undated := admin("cleo", orgAdmin(func(*choristerv1alpha1.ChoDomainMembership) {}))
	unknown := admin("dora", orgAdmin(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.ExpiresAt = later }))
	unknown.Annotations = nil
	unknown2 := unknown.DeepCopy()
	unknown2.Name = "m-dora2"
	elsewhere := admin("eve", orgAdmin(func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Application = "bank" }))
	// The cache of the controller lists them in any order, and the text stays the same.
	c := newClient(t, good, undated, unknown, unknown2, elsewhere, admin("finn", nil)).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			err := c.List(ctx, list, opts...)
			if l, ok := list.(*choristerv1alpha1.ChoDomainMembershipList); ok {
				slices.Reverse(l.Items)
			}
			return err
		}}).Build()
	state, err := StateOf(t.Context(), c, app, req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 people with the role org-admin who didn't change shop", "need an expiresAt", "sensitivity: restricted for web",
		"make them again if chorister doesn't know who wrote them, which is so for 2. Memberships without an expiresAt yet: 1. Somebody who doesn't change shop has to do that. Whoever may read"} {
		if !strings.Contains(state.WaitsFor, want) || strings.Contains(state.WaitsFor, "m-") {
			t.Errorf("no %q in, or a name: %s", want, state.WaitsFor)
		}
	}
	names := []string{`the membership m-cleo of "cleo" has no expiresAt yet`, `the membership m-dora of "dora": chorister doesn't know who wrote it`, `the membership m-dora2 of "dora": chorister doesn't know who wrote it`}
	if who, err := WhoCant(t.Context(), c, app, req, time.Now()); err != nil || !slices.Equal(state.Cant, names) || !slices.Equal(who, names) {
		t.Errorf("names %q and to the command line %q, %v", state.Cant, who, err)
	}
	for i := range app.Spec.Domains { // Somebody did the first half of it.
		app.Spec.Domains[i].Sensitivity = "restricted"
	}
	if state, err = StateOf(t.Context(), c, app, req, time.Now()); err != nil || !strings.Contains(state.WaitsFor, "need an expiresAt") {
		t.Errorf("app declares its domains as restricted by now, and this no longer says what the memberships need (%v): %s", err, state.WaitsFor)
	}
}

// A regulated application asks for an end in each of its domains, not only in the restricted ones.
func TestStateOfNamesMembershipsWithoutAnEndInARegulatedApplication(t *testing.T) {
	app, req := waits(t)
	app.Spec.Policy.Compliance = "regulated"
	app.Spec.Policy.Promotion.AllowedRoles = []string{"domain-admin"}
	app.Generation, app.Annotations = 2, nil // Nobody knows who wrote this, but chorister put down which rules hold.
	app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.AllOf(app).Rules().Text(), Generation: 1, Refused: 2}
	if err := opening.Seal(app, app.Status.InForce); err != nil {
		t.Fatal(err)
	}
	state, err := StateOf(t.Context(), newClient(t, admin("ben", nil)).Build(), app, req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"need an expiresAt", "Memberships without an expiresAt yet: 1"} {
		if !strings.Contains(state.WaitsFor, want) {
			t.Errorf("no %q in: %s", want, state.WaitsFor)
		}
	}
}

// While the strictest rules hold, a membership without an expiresAt gives no rights. Whoever has one reads why.
func TestMayDecideSaysWhyAMembershipGivesNoRole(t *testing.T) {
	app, req := waits(t)
	c := newClient(t, admin("ben", func(m *choristerv1alpha1.ChoDomainMembership) {
		m.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "ExpiryRequired", Message: "Restricted domain membership requires expiresAt to be set"}}
	})).Build()
	_, err := MayDecide(t.Context(), c, app, req, "ben", "", true, time.Now())
	if err == nil || !strings.Contains(err.Error(), "that the audit log knows. The membership m-ben gives no rights: Restricted domain membership requires expiresAt to be set") {
		t.Errorf("says %v", err)
	}
	changed := admin("ben", nil)
	changed.Generation++
	c = newClient(t, changed).Build()
	if _, err := MayDecide(t.Context(), c, app, req, "ben", "", true, time.Now()); err == nil || !strings.Contains(err.Error(), "The membership m-ben gives no role until the audit log has its latest change") {
		t.Errorf("says %v", err)
	}
}

// The command line can't check the seal under the note about who wrote a membership. The controller can, and says so there.
func TestWhoCantKnowsWhatTheControllerSaidOfANote(t *testing.T) {
	app, req := waits(t)
	olga := admin("olga", nil)
	SayWritersKnown(olga)
	if len(olga.Status.Conditions) > 0 {
		t.Errorf("says of a good note %v", olga.Status.Conditions)
	}
	olga.Annotations[WrittenAnnotation] = strings.Replace(olga.Annotations[WrittenAnnotation], `"root"`, `"ruth"`, 1)
	cant := func() []string {
		who, err := WhoCant(t.Context(), newClient(t, olga).Build(), app, req, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return who
	}
	if who := cant(); len(who) > 0 {
		t.Errorf("names %q before the controller has looked", who)
	}
	SayWritersKnown(olga)
	if who := cant(); len(who) != 1 || !strings.HasPrefix(who[0], "chorister doesn't know everybody who wrote the membership m-olga") {
		t.Errorf("names %q", who)
	}
	olga.Generation = 2 // Somebody changed it, and the controller hasn't looked at that.
	olga.Annotations[WrittenAnnotation] = WrittenNote(nil, olga, "root")
	olga.Status.Audited.Generation = 2
	if who := cant(); len(who) > 0 {
		t.Errorf("goes by what was said of an older version: %q", who)
	}
	SayWritersKnown(olga)
	if len(olga.Status.Conditions) > 0 {
		t.Errorf("still says %v", olga.Status.Conditions)
	}
}

// Somebody of another application may read their own membership and all requests, and no list of the memberships.
func TestWhoCantSaysNothingToWhoMayNotListTheMemberships(t *testing.T) {
	app, req := waits(t)
	c := newClient(t, admin("ann", nil)).WithInterceptorFuncs(interceptor.Funcs{List: func(_ context.Context, _ client.WithWatch, _ client.ObjectList, _ ...client.ListOption) error {
		return apierrors.NewForbidden(schema.GroupResource{Resource: "chodomainmemberships"}, "", nil)
	}}).Build()
	if who, err := WhoCant(t.Context(), c, app, req, time.Now()); err != nil || len(who) > 0 {
		t.Errorf("names %q, %v", who, err)
	}
}
