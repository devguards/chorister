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

package v1alpha1

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The real API server decides here: it takes 262,144 bytes for all annotations of an object, and two of them are notes of
// chorister, one of which is as long as the spec.
var _ = Describe("The biggest application that the webhooks let in", func() {
	as := func(user string) client.Client {
		config := rest.CopyConfig(cfg)
		config.QPS, config.Impersonate = -1, rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
		c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return c
	}
	// A name as long as an email address is.
	person := func(i int) string { return fmt.Sprintf("firstname.lastname-%d@department.example.com", i) }
	link := func(i int, target, consumer string) choristerv1alpha1.LinkSpec {
		return choristerv1alpha1.LinkSpec{Name: fmt.Sprintf("l%d", i), Target: target, TargetDomain: "pay", Port: 80, Consumers: []string{consumer}}
	}
	domain := func(i int) string { return fmt.Sprintf("d%d", i) }

	for name, spec := range map[string]func(n int) choristerv1alpha1.ChoApplicationSpec{
		"links to one application": func(n int) (s choristerv1alpha1.ChoApplicationSpec) {
			s.Domains = []choristerv1alpha1.DomainSpec{{Name: "d0"}, {Name: "d1"}}
			for i := range n {
				s.Links = append(s.Links, link(i, fmt.Sprintf("bank-with-a-rather-long-name-%d", i%2), "d0"))
			}
			return s
		},
		"links to many applications": func(n int) (s choristerv1alpha1.ChoApplicationSpec) {
			s.Domains = []choristerv1alpha1.DomainSpec{{Name: "d0"}, {Name: "d1"}}
			for i := range n {
				s.Links = append(s.Links, link(i, fmt.Sprintf("a%d", i), "d0"))
			}
			return s
		},
		"domains": func(n int) (s choristerv1alpha1.ChoApplicationSpec) {
			for i := range n {
				s.Domains = append(s.Domains, choristerv1alpha1.DomainSpec{Name: domain(i)})
				s.Links = append(s.Links, link(i, "bank", domain(i)))
			}
			return s
		},
	} {
		for _, applied := range []bool{false, true} {
			title := name
			if applied {
				title += ", with the copy that kubectl apply keeps of it"
			}
			It("can close a way, isolate its domains and go, whoever does it: "+title, func() {
				// set makes n of them, and what kubectl apply writes with it.
				set := func(app *choristerv1alpha1.ChoApplication, s choristerv1alpha1.ChoApplicationSpec) {
					if len(s.Owners) == 0 {
						s.Owners = []string{"ann@example.com"}
					}
					s.Policy = choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}}
					app.Spec = s
					if applied {
						data, err := json.Marshal(map[string]any{"apiVersion": "chorister.dev/v1alpha1", "kind": "ChoApplication", "metadata": map[string]any{"name": app.Name, "namespace": app.Namespace}, "spec": s})
						Expect(err).NotTo(HaveOccurred())
						metav1.SetMetaDataAnnotation(&app.ObjectMeta, corev1.LastAppliedConfigAnnotation, string(data))
					}
				}
				application := func(n int) *choristerv1alpha1.ChoApplication {
					app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "big", Namespace: "default"}}
					set(app, spec(n))
					return app
				}
				ann := as("ann@example.com")
				most := sort.Search(6000, func(n int) bool { return ann.Create(ctx, application(n+1), client.DryRunAll) != nil }) // One of them takes more than 60 bytes.
				err := ann.Create(ctx, application(most+1), client.DryRunAll)
				Expect(err).To(MatchError(ContainSubstring("there is room for 192")), "somebody has to understand why %d of them are too many", most+1)
				app, mine := application(most), spec(most) // The API server writes defaults into app, and nobody has these in their file.
				Expect(ann.Create(ctx, app)).To(Succeed())
				GinkgoWriter.Printf("%s: %d fit\n", title, most)
				DeferCleanup(func() { // Nobody runs the controller here.
					Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
					app.Finalizers = nil
					Expect(k8sClient.Update(ctx, app)).To(Succeed())
					Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, app))).To(Succeed())
				})

				By("approving all of it, for the applications that are there")
				in := &choristerv1alpha1.InForce{Generation: app.Generation}
				others := map[string]string{}
				for _, l := range app.Spec.Links {
					if others[l.Target] == "" {
						others[l.Target] = string(app.UID)
						in.Others = append(in.Others, choristerv1alpha1.OtherApplication{Name: l.Target, UID: string(app.UID), Since: metav1.Now()})
					}
				}
				app.Status.InForce = in
				content := opening.Approved(app)
				Expect(content.Others).To(HaveLen(len(others)))
				in.Spec = content.Text()
				Expect(opening.Seal(app, in)).To(Succeed())
				Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
				Expect(opening.Missing(app)).To(BeEmpty())

				By("letting as many people change it as the webhook lets, while nothing gets into the log")
				list := edits.Of(app)
				for i := range 90 {
					list, err = edits.Add(list, 0, edits.Edit{User: person(i), What: edits.Spec, At: time.Now(), Generation: 1})
					Expect(err).NotTo(HaveOccurred())
				}
				app.Annotations[edits.Annotation] = edits.Encode(app, list)
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
				Eventually(func() error {
					n := len(edits.Of(app))
					mine.Owners = []string{fmt.Sprintf("a%d@example.com", n)}
					set(app, mine)
					return as(person(n)).Update(ctx, app)
				}).WithTimeout(5 * time.Minute).WithPolling(time.Millisecond).Should(MatchError(ContainSubstring("not in the audit log yet")))
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				Expect(len(edits.Of(app))).To(BeNumerically(">=", 91))

				By("closing one way after the other, each time somebody else")
				for i := range 10 {
					mine.Links = mine.Links[1:]
					set(app, mine)
					Expect(as(person(1000+i)).Update(ctx, app)).To(Succeed(), "%d of %d", i, most)
					Expect(app.Annotations[edits.Annotation]).To(ContainSubstring(person(1000 + i)))
				}
				Expect(opening.Missing(app)).To(BeEmpty(), "closing one way closed others too")

				By("isolating all domains at once")
				for _, d := range app.Spec.Domains {
					metav1.SetMetaDataAnnotation(&app.ObjectMeta, choristerv1alpha1.IsolateAnnotationPrefix+d.Name, "true")
				}
				Expect(as(person(2000)).Update(ctx, app)).To(Succeed())
				Expect(strings.Count(app.Annotations[edits.Annotation], edits.Isolated)).To(Equal(len(app.Spec.Domains)))

				By("taking out all domains but one at once")
				gone := len(app.Spec.Domains) - 1
				mine.Domains, mine.Links = mine.Domains[:1], nil
				set(app, mine)
				Expect(as(person(3000)).Update(ctx, app)).To(Succeed())
				Expect(strings.Count(app.Annotations[edits.Annotation], edits.RemovedDomain)).To(Equal(gone))

				By("deleting it")
				Expect(as(person(4000)).Delete(ctx, app)).To(Succeed())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				Expect(app.Annotations[edits.Annotation]).To(ContainSubstring(person(4000)))
			})
		}
	}
})

// These don't depend on how big the spec is.
func TestAnnotationsLeaveRoomForWhoClosesSomething(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	const network, membership, other = "ChoNetwork", "ChoDomainMembership", "example.com/a"
	names := make([]string, 5)
	for i := range names {
		names[i] = strings.Repeat(fmt.Sprint(i), 90)
	}
	notes := func(count, webhooks int) string {
		var list []edits.Edit
		for i := range count {
			var err error
			if list, err = edits.Add(list, 0, edits.Edit{User: fmt.Sprintf("person-%d", i), What: edits.Spec, Webhooks: names[:webhooks]}); err != nil {
				t.Fatal(err)
			}
		}
		return edits.Encode(edits.Typed{Object: &metav1.ObjectMeta{Name: "a", Namespace: "x"}, Kind: network}, list)
	}
	long := func(kib int) string { return strings.Repeat("x", kib<<10) }
	type m = map[string]string
	const wide, narrow, wider = `{"egress":["a","b"]}`, `{"egress":["a"]}`, `{"egress":["a","b","c"]}`
	for name, tt := range map[string]struct {
		kind          string
		before, after string
		was, is       m
		refused       string
	}{
		"an annotation of others that fits":                 {network, wide, wide, nil, m{other: long(190)}, ""},
		"one that doesn't":                                  {network, wide, wide, nil, m{other: long(193)}, "194 KiB are the annotation example.com/a. Take that out"},
		"one that comes with something that closes":         {network, wide, narrow, nil, m{other: long(193)}, "194 KiB are the annotation example.com/a"},
		"kubectl apply":                                     {membership, wide, wide, nil, m{corev1.LastAppliedConfigAnnotation: long(200)}, "kubectl annotate chodomainmembership a -n x kubectl.kubernetes.io/last-applied-configuration- takes it away"},
		"one that was too long before, and gets shorter":    {network, wide, wider, m{other: long(230)}, m{other: long(229)}, ""},
		"one that was too long before, and stays":           {network, wide, narrow, m{other: long(230)}, m{other: long(230)}, ""},
		"an application grows, and the annotation is there": {applicationKind, `{}`, `{"links":[{"name":"` + long(10) + `"}]}`, m{other: long(185)}, m{other: long(185)}, "Take that out, or make it shorter"},
		"an isolated domain that nobody has":                {applicationKind, `{}`, `{}`, m{other: long(191)}, m{other: long(191), isolationPrefix + "a": "true", isolationPrefix + "b": "true"}, "the notes about its 2 domains"},
		"an isolated domain":                                {applicationKind, `{"domains":[{"name":"a"}]}`, `{"domains":[{"name":"a"}]}`, m{other: long(192)}, m{other: long(192), isolationPrefix + "a": "true"}, ""},
		"giving up a database":                              {network, `{}`, `{}`, m{other: long(192)}, m{other: long(192), choristerv1alpha1.NewPasswordAnnotation: "a/b"}, ""},
		"a long list of databases":                          {network, `{}`, `{}`, nil, m{choristerv1alpha1.NewPasswordAnnotation: strings.Repeat(",", 200<<10)}, "there is room for 192"},
		"one more person, and there is room":                {network, wide, wider, m{edits.Annotation: notes(90, 1)}, nil, ""},
		"one more person, and there isn't":                  {network, wide, wider, m{other: long(191), edits.Annotation: notes(90, 1)}, m{other: long(191)}, ""},
		"many with long names of webhooks":                  {network, wide, wider, m{other: long(191), edits.Annotation: notes(99, 5)}, m{other: long(191)}, "not in the audit log yet"},
		"and one of them closes something":                  {network, wide, narrow, m{other: long(191), edits.Annotation: notes(99, 5)}, m{other: long(191)}, ""},
	} {
		object := func(spec string, annotations m) runtime.RawExtension {
			data, err := json.Marshal(map[string]any{"metadata": map[string]any{"name": "a", "namespace": "x", "generation": 1, "annotations": annotations}, "spec": json.RawMessage(spec)})
			if err != nil {
				t.Fatal(err)
			}
			return runtime.RawExtension{Raw: data}
		}
		req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Update, Name: "a", Namespace: "x", UserInfo: authenticationv1.UserInfo{Username: "dana"},
			Kind: metav1.GroupVersionKind{Group: "chorister.dev", Version: "v1alpha1", Kind: tt.kind}, OldObject: object(tt.before, tt.was), Object: object(tt.after, tt.is)}}
		got := (&editRecorder{client: fake.NewClientBuilder().Build(), reader: fake.NewClientBuilder().Build()}).Handle(t.Context(), req)
		if got.Allowed != (tt.refused == "") || !got.Allowed && !strings.Contains(got.Result.Message, tt.refused) {
			t.Errorf("%s: %v", name, got.Result)
		}
	}
}
