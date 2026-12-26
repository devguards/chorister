package v1alpha1

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	jsonpatch "gomodules.xyz/jsonpatch/v2"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/cputime"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/opening/openingtest"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Whoever takes something out of an application has to wait for two webhooks, and the API server doesn't wait long for
// either. What they do must not take the square of what the application says.
func TestTakingBackFromALongApplicationInTime(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	recorder := &editRecorder{controllerUser: "chorister", client: c, reader: c}
	validator := &ChoApplicationCustomValidator{Reader: c}
	for _, long := range openingtest.All() {
		// edit returns the edit that takes one out of n, as the API server sends it.
		edit := func(n int) (admission.Request, *choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoApplication) {
			before, after := long.App(n, false), long.App(n, true)
			before.Annotations = map[string]string{opening.Annotation: opening.Note(nil, before, "ann")}
			in := &choristerv1alpha1.InForce{Spec: opening.AllOf(before).Text(), Generation: 1}
			if err := opening.Seal(before, in); err != nil {
				t.Fatal(err)
			}
			before.Status.InForce = in
			after.Status, after.Annotations = before.Status, before.Annotations
			raw := func(app *choristerv1alpha1.ChoApplication) runtime.RawExtension {
				data, _ := json.Marshal(app)
				return runtime.RawExtension{Raw: data}
			}
			return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Update, Kind: metav1.GroupVersionKind{Kind: applicationKind},
				UserInfo: authenticationv1.UserInfo{Username: "bob"}, OldObject: raw(before), Object: raw(after)}}, before, after
		}
		t.Run(long.Name+", who and what", func(t *testing.T) {
			cputime.NotTheSquare(t, long.Most, func(n int) func() {
				req, _, _ := edit(n)
				return func() {
					if response := recorder.Handle(context.Background(), req); !response.Allowed {
						t.Errorf("%d: %s", n, response.Result.Message)
					}
				}
			})
		})
		t.Run(long.Name+", whether it may", func(t *testing.T) {
			cputime.NotTheSquare(t, long.Most, func(n int) func() {
				req, before, after := edit(n)
				response := recorder.Handle(context.Background(), req)
				if !response.Allowed || response.Result != nil && response.Result.Code != http.StatusOK {
					t.Fatalf("%d: %+v", n, response.Result)
				}
				after.Annotations, after.Generation = noted(response.Patches), 2
				return func() {
					if _, err := validator.ValidateUpdate(context.Background(), before, after); err != nil {
						t.Errorf("%d: %.300s", n, err)
					}
				}
			})
		})
	}
}

// noted returns the annotations that a webhook adds.
func noted(patches []jsonpatch.Operation) map[string]string {
	annotations := map[string]string{}
	for _, p := range patches {
		if text, ok := p.Value.(string); ok {
			name := p.Path[len("/metadata/annotations/"):]
			annotations["chorister.dev/"+name[len("chorister.dev~1"):]] = text
		}
	}
	return annotations
}
