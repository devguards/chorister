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
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
)

// Each of these says several things, and name is something in it that people choose almost as they like. Whatever it is,
// the log and the conditions have to say all of the others.
func TestNoNameHidesOthers(t *testing.T) {
	const dana = "dana@example.com"
	now := metav1.NewTime(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	events := func(all []audit.Event) (details []string) {
		for _, e := range all {
			for _, key := range slices.Sorted(maps.Keys(e.Details)) {
				details = append(details, key+" = "+e.Details[key])
			}
		}
		return details
	}
	altered := func(name string) choristerv1alpha1.AlteredObject {
		got := declaredWeb()
		c := &got.Spec.Template.Spec.Containers[0]
		c.Image, got.Spec.Template.Spec.HostNetwork = othersImage, true
		c.Env = append(c.Env, corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "k", LocalObjectReference: corev1.LocalObjectReference{Name: "admin"}}}},
			corev1.EnvVar{Name: "ZZ", Value: "x"})
		changed, err := alteredValues(declaredWeb(), got)
		if err != nil {
			t.Fatal(err)
		}
		return choristerv1alpha1.AlteredObject{Kind: "Deployment", Name: "web", Fields: namesOf(changed), Values: valuesOf(changed), By: name, Since: now}
	}
	request := func(name string) *choristerv1alpha1.ChoPromotionRequest {
		pr := &choristerv1alpha1.ChoPromotionRequest{}
		for _, who := range []string{name, dana} {
			pr.Status.Approvals = append(pr.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: who, Role: "developer", ApprovedAt: now})
		}
		return pr
	}
	for place, says := range map[string]func(name string) []string{
		"the fields of an altered object": func(name string) []string {
			one := altered(name)
			return []string{redact.Join(one.Fields, ", "), valuesText([]changedField{{path: "env" + itemName(name) + ".valueFrom", was: "a", is: "b"}})}
		},
		"the condition of an altered object": func(name string) []string {
			return []string{joinMessages([]string{describeOne(altered(name), "in the audit log"), "ConfigMap web"})}
		},
		"a promotion": func(name string) []string {
			was, is := &choristerv1alpha1.ChoCompute{}, &choristerv1alpha1.ChoCompute{}
			was.Spec.Image, was.Spec.Replicas, is.Spec.Image, is.Spec.Replicas = "app:1", ptr.To[int32](1), "evil:2", ptr.To[int32](77)
			is.Spec.Env = []corev1.EnvVar{{Name: name, Value: "x"}, {Name: "ZZ", Value: "x"}}
			fields, err := diff.Fields(was.Spec, is.Spec)
			if err != nil {
				t.Fatal(err)
			}
			content := &choristerv1alpha1.PromotionContent{ReadAt: ptr.To(metav1.NewMicroTime(now.Time)), Changes: []choristerv1alpha1.ComponentChange{
				{Kind: "ChoCompute", Name: "api", Replaces: "x", Fields: fields},
				{Kind: "ChoNetwork", Name: "way-out", Replaces: "x", Fields: []choristerv1alpha1.FieldChange{{Path: "port", From: "443", To: "22"}, {Path: "internet", From: "false", To: "true"}}}},
				Editors:  []choristerv1alpha1.ContentEditor{{User: name}, {User: dana}},
				Warnings: []string{name, "the image has no digest"}, Ways: []string{name, "reaches billing"}}
			return events([]audit.Event{{Details: content.Details()}})
		},
		"rules that others changed": func(name string) []string {
			with := writtenWith(&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{ManagedFields: []metav1.ManagedFieldsEntry{{Manager: name, Time: &now}}}})
			k := &ruleKeeper{obj: &choristerv1alpha1.ChoApplication{}}
			return events(k.changeEvents([]ruleChange{{key: "RoleBinding/shop/" + name, What: "was made", Then: "chorister deleted it", Look: "1", Client: with},
				{key: "RoleBinding/shop/admins", What: "was changed", Then: "chorister put it back", Look: "1", Client: "kubectl at 2"}}))
		},
		"what others made": func(name string) []string {
			o := &unstructured.Unstructured{Object: map[string]any{"kind": "RoleBinding", "metadata": map[string]any{"name": name, "namespace": "shop"}}}
			pod := &unstructured.Unstructured{Object: map[string]any{"kind": kindPods, "metadata": map[string]any{"name": "miner", "namespace": "shop"},
				"spec": map[string]any{"image": name, "account": "root", "since": "2026", "why": "no owner"}}}
			return []string{joinMessages([]string{foundName(o), foundName(pod), "NetworkPolicy open"})}
		},
		"who wrote it": func(name string) []string {
			d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{ManagedFields: []metav1.ManagedFieldsEntry{{Manager: name, Time: &now,
				FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:replicas":{}}}`)}}}}}
			wrote := authorsOf(d, []changedField{{path: "spec.replicas"}})
			return []string{wrote.text("", false), wrote.text("nobody", false), writtenWith(d)}
		},
		"approvals that don't count": func(name string) []string {
			pr := request(name)
			return append(events(refuseUnsealed(pr, nil)), conditionsText(pr.Status.Conditions)...)
		},
		"links that somebody closed": func(name string) []string {
			return events([]audit.Event{{Details: editDetails(edits.Edit{User: dana, Closed: []string{edits.Access(name, "developer", "shop", "web"), "a link"}, Fields: []string{name, "spec.links"},
				Webhooks: []string{name, "istio"}})}})
		},
		"who changed another application": func(name string) []string {
			s := opening.Stranger{OtherApplication: choristerv1alpha1.OtherApplication{Name: "billing", WrittenBy: []string{name, dana}, Since: now}}
			return []string{s.Writers(), s.Reason()}
		},
		"a login": func(name string) []string {
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}
			app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: name, JWKSUri: "https://keys"}, {Issuer: "https://b", JWKSUri: name}}}}
			return []string{openingTexts(opening.Missing(app))}
		},
		"a decision": func(name string) []string {
			return []string{fmt.Sprint(approval.WhyUnsealed(request(name), request(name).Status.Approvals[0])), joinMessages([]string{stableText(errors.New(name)), "the next"})}
		},
	} {
		text := func(name string) string { // as the log has it, and as somebody might clean it once more
			said := says(name)
			all := make([]string, 0, len(said))
			for _, one := range said {
				all = append(all, audit.AsLogged(audit.Event{Details: map[string]string{"": one}}).Details[""])
			}
			return strings.Join(all, "\n")
		}
		plain := text("plain")
		for _, name := range []string{`token:"`, `token: `, `token=`, `password: "x`, `--token `, `authorization: `, `https://a?b=`, `https://a?token:"`, `-----BEGIN PRIVATE KEY-----`} {
			got := text(name)
			for word := range strings.FieldsSeq(plain) {
				if word = strings.Trim(word, `,;:."()[]{}\`); !strings.Contains(word, "plain") && !strings.Contains(got, word) {
					t.Errorf("%s: %q hides %s:\n%s\nwith another name:\n%s", place, name, word, got, plain)
					break
				}
			}
		}
	}
}

func conditionsText(all []metav1.Condition) (texts []string) {
	for _, one := range all {
		texts = append(texts, one.Message)
	}
	return texts
}
