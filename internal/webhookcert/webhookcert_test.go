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

package webhookcert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const home = "cho-system"

func newCluster() client.Client {
	webhook := admissionregistrationv1.ValidatingWebhook{Name: "a"}
	return fake.NewClientBuilder().WithObjects(
		&admissionregistrationv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: validatingWebhook},
			Webhooks: []admissionregistrationv1.ValidatingWebhook{webhook, {Name: "b"}}},
		&admissionregistrationv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: MutatingWebhook},
			Webhooks: []admissionregistrationv1.MutatingWebhook{{Name: "c"}}},
	).Build()
}

// call does what the API server does: it connects to the name of the service and trusts
// what the webhook configurations say. It returns the certificate it was shown.
func call(t *testing.T, c client.Client, k *Keeper, at time.Time) (*x509.Certificate, error) {
	t.Helper()
	validating := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	mutating := &admissionregistrationv1.MutatingWebhookConfiguration{}
	for name, configuration := range map[string]client.Object{validatingWebhook: validating, MutatingWebhook: mutating} {
		if err := c.Get(context.Background(), client.ObjectKey{Name: name}, configuration); err != nil {
			t.Fatal(err)
		}
	}
	var shown *x509.Certificate
	for _, bundle := range [][]byte{validating.Webhooks[0].ClientConfig.CABundle, validating.Webhooks[1].ClientConfig.CABundle, mutating.Webhooks[0].ClientConfig.CABundle} {
		trusted := x509.NewCertPool()
		trusted.AppendCertsFromPEM(bundle)
		config := &tls.Config{Time: func() time.Time { return at }}
		k.UseIn(config)
		ours, theirs := net.Pipe()
		go func() {
			server := tls.Server(ours, config)
			_ = server.Handshake()
			_ = server.Close()
		}()
		caller := tls.Client(theirs, &tls.Config{RootCAs: trusted, ServerName: "chorister-webhook-service.cho-system.svc", Time: func() time.Time { return at }})
		if err := caller.Handshake(); err != nil {
			return nil, err
		}
		shown = caller.ConnectionState().PeerCertificates[0]
		_ = theirs.Close()
	}
	return shown, nil
}

func TestTheAPIServerTrustsTheWebhooks(t *testing.T) {
	ctx, c := context.Background(), newCluster()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	keeper := func() *Keeper { return &Keeper{Client: c, Namespace: home, now: func() time.Time { return now }} }
	ensure := func(k *Keeper) {
		t.Helper()
		if err := k.Ensure(ctx); err != nil {
			t.Fatal(err)
		}
	}
	works := func(what string, k *Keeper) *x509.Certificate {
		t.Helper()
		shown, err := call(t, c, k, now)
		if err != nil {
			t.Fatalf("%s: the API server refuses the certificate: %v", what, err)
		}
		return shown
	}

	one, two := keeper(), keeper()
	if _, err := call(t, c, one, now); err == nil {
		t.Fatal("a call must fail before there is a certificate")
	}
	ensure(one)
	first := works("a new cluster", one)
	ensure(two)
	if !works("a second controller", two).Equal(first) {
		t.Error("the second controller must use the certificate of the first")
	}

	now = now.Add(validFor - renewBefore - time.Hour)
	ensure(one)
	if !works("before it is time", one).Equal(first) {
		t.Error("renewed too early")
	}

	// It is time. The API server may still have the old configuration when the new
	// certificate is written, and the second controller doesn't know of it yet.
	now = now.Add(2 * time.Hour)
	ensure(one)
	if !works("right after renewal", one).Equal(first) {
		t.Error("the new certificate must not be used before the API server had time to learn about it")
	}
	ensure(one)
	second := works("one round later", one)
	if second.Equal(first) {
		t.Fatal("the certificate wasn't renewed")
	}
	if !works("the second controller, not looked yet", two).Equal(first) {
		t.Error("the second controller has the old one until it looks")
	}
	ensure(two)
	if !works("the second controller", two).Equal(second) {
		t.Error("the second controller must take over the new one")
	}

	// Somebody writes something else into a configuration, for example by applying it anew.
	configuration := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	if err := c.Get(ctx, client.ObjectKey{Name: validatingWebhook}, configuration); err != nil {
		t.Fatal(err)
	}
	configuration.Webhooks[1].ClientConfig.CABundle = nil
	if err := c.Update(ctx, configuration); err != nil {
		t.Fatal(err)
	}
	ensure(one)
	works("after a repair", one)

	// The Secret is gone, or the controller was off until long after the end.
	if err := c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: SecretName}}); err != nil {
		t.Fatal(err)
	}
	ensure(one)
	works("without the Secret", one)
	ensure(one)
	works("without the Secret, one round later", one)
	now = now.Add(2 * validFor)
	fresh := keeper()
	ensure(fresh)
	works("after a year off", fresh)
}
