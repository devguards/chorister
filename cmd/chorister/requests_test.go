package main

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Ada adds a link while the audit log is full. chorister asks nobody to approve it yet, so the list of requests was
// empty, as if nothing had to be done.
func TestRequestsShowsWhatWaitsForTheAuditLog(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	const why = "Audit sink write failed: less than 512 MiB are left"
	app := func(name string, recorded int64, ready string) *choristerv1alpha1.ChoApplication {
		before := testApp(name, []choristerv1alpha1.DomainSpec{{Name: "web"}}, "", "essential")
		before.Namespace, before.UID, before.Generation = controlPlaneNamespace, "1", 1
		app := before.DeepCopy()
		app.Generation = 2
		app.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 8080,
			Consumers: []string{"web"}}}
		const ada = "ada@example.com"
		list, err := edits.Add(nil, 0, edits.Edit{User: ada, What: edits.Spec, At: time.Now(), Generation: 2})
		if err != nil {
			t.Fatal(err)
		}
		app.Annotations = map[string]string{opening.Annotation: opening.Note(before, app, ada),
			edits.Annotation: edits.Encode(app, list)}
		app.Status.Audited = &choristerv1alpha1.AuditedState{Generation: recorded}
		if ready != "" {
			app.Status.Conditions = []metav1.Condition{{Type: "AuditReady", Status: metav1.ConditionFalse,
				Reason: ready, Message: why}}
		}
		return app
	}
	closed := &choristerv1alpha1.ChoOpeningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-opens-1", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "shop",
			Opens: []choristerv1alpha1.Opening{{Domain: "web", Text: "web may reach post/out"}}},
		Status: choristerv1alpha1.ChoOpeningRequestStatus{Phase: choristerv1alpha1.OpeningClosed, Closed: "all of post/out"}}
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(closed,
		app("shop", 1, choristerv1alpha1.ReasonAuditWriteFailed), app("quick", 1, ""),
		app("done", 2, ""), app("calm", 2, "Unavailable")).Build()
	run := func(args ...string) string {
		t.Helper()
		out, err := executeCmdWithClient(c, append([]string{"requests"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := run("--app", "shop")
	for _, want := range []string{"The latest change of application shop waits until the audit log has it",
		"Why: " + why, "Changed by: ada@example.com",
		"To be approved: everything in shop/web may reach bank/api on port 8080", "Closed",
		"Taken back since shop-opens-1 was approved: all of post/out"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	out = run("--app", "quick", "--status", "pending", "--domain", "web")
	if !strings.Contains(out, "It takes a few seconds") {
		t.Errorf("it should say that this is normal:\n%s", out)
	}
	if out := run("--app", "calm"); !strings.Contains(out, "approvals for application calm don't count yet") {
		t.Errorf("an approval would wait:\n%s", out)
	}
	for _, args := range [][]string{{"--app", "done"}, {"--app", "shop", "--status", "closed"},
		{"--app", "shop", "--domain", "else"}} {
		if out := run(args...); strings.Contains(out, "audit log") {
			t.Errorf("%v: nothing waits here:\n%s", args, out)
		}
	}
	out = run("--app", "shop", "--output", "json")
	if !strings.Contains(out, `"Why": "`+why) ||
		!strings.Contains(out, `"Closed": "all of post/out"`) {
		t.Errorf("the JSON hasn't got it:\n%s", out)
	}
}
