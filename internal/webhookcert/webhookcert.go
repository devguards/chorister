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

// Package webhookcert makes the certificate that chorister's webhooks answer with, and
// tells the API server to trust it.
package webhookcert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"sync/atomic"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	admissionregistrationv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// These are the names in config/default.
const (
	SecretName        = "chorister-webhook-cert"
	validatingWebhook = "chorister-validating-webhook-configuration"
	MutatingWebhook   = "chorister-mutating-webhook-configuration"
	// WebhookService is the name of the Service that leads to the webhooks.
	WebhookService = "chorister-webhook-service"
	metricsService = "chorister-controller-manager-metrics-service"

	// CAKey is where the Secret has the certificates to trust: the one in use, and the
	// one before it for as long as somebody may still answer with that.
	CAKey = "ca.crt"
)

const (
	validFor    = 90 * 24 * time.Hour
	renewBefore = 30 * 24 * time.Hour
	checkEvery  = time.Minute
)

// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;create;update
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingwebhookconfigurations,resourceNames=chorister-validating-webhook-configuration,verbs=get;update
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations,resourceNames=chorister-mutating-webhook-configuration,verbs=get;update

// Keeper keeps the certificate: in a Secret, so that all controllers use the same one, in
// the webhook configurations, so that the API server trusts it, and in memory. It signs
// itself; there is no authority whose key somebody could take to sign another one.
type Keeper struct {
	// Client must not read from a cache: the first certificate is made before the
	// manager starts.
	Client    client.Client
	Namespace string

	now     func() time.Time // for tests
	serving atomic.Pointer[tls.Certificate]
}

// UseIn makes a server answer with the certificate.
func (k *Keeper) UseIn(config *tls.Config) {
	config.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if certificate := k.serving.Load(); certificate != nil {
			return certificate, nil
		}
		return nil, fmt.Errorf("there is no certificate yet")
	}
}

// NeedLeaderElection says that every controller does this, because the webhooks of each
// of them answer.
func (k *Keeper) NeedLeaderElection() bool { return false }

// Start keeps the certificate valid and trusted until ctx ends.
func (k *Keeper) Start(ctx context.Context) error {
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := k.Ensure(ctx); err != nil {
				logf.FromContext(ctx).Error(err, "Failed to check the certificate of the webhooks")
			}
		}
	}
}

// Ensure makes the certificate if there is none that is good for long enough, and has the
// API server trust it. Run it once before the webhooks start.
func (k *Keeper) Ensure(ctx context.Context) error {
	secret, err := k.secret(ctx)
	if err != nil {
		return err
	}
	certificate, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return fmt.Errorf("read Secret %s/%s: %w", k.Namespace, SecretName, err)
	}
	changed, err := k.trust(ctx, secret.Data[CAKey])
	if err != nil {
		return err
	}
	// The API server needs a moment to notice a new one. Until the next round it gets
	// the one before, which it trusts either way.
	if changed && k.serving.Load() != nil {
		return nil
	}
	k.serving.Store(&certificate)
	return nil
}

// secret returns the Secret with a certificate that is good for a while.
func (k *Keeper) secret(ctx context.Context) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	err := k.Client.Get(ctx, client.ObjectKey{Namespace: k.Namespace, Name: SecretName}, secret)
	missing := errors.IsNotFound(err)
	if err != nil && !missing {
		return nil, fmt.Errorf("read the certificate of the webhooks: %w", err)
	}
	if !missing && k.good(secret) {
		return secret, nil
	}

	// Another controller may still answer with the old one.
	var old []byte
	if served := k.serving.Load(); served != nil {
		old = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: served.Certificate[0]})
	} else if block, _ := pem.Decode(secret.Data[corev1.TLSCertKey]); block != nil {
		if parsed, err := x509.ParseCertificate(block.Bytes); err == nil && k.time().Before(parsed.NotAfter) {
			old = pem.EncodeToMemory(block)
		}
	}
	certificate, key, err := k.generate()
	if err != nil {
		return nil, fmt.Errorf("make a certificate for the webhooks: %w", err)
	}
	secret.Name, secret.Namespace, secret.Type = SecretName, k.Namespace, corev1.SecretTypeTLS
	secret.Data = map[string][]byte{
		corev1.TLSCertKey:       certificate,
		corev1.TLSPrivateKeyKey: key,
		CAKey:                   append(bytes.Clone(certificate), old...),
	}
	if missing {
		err = k.Client.Create(ctx, secret)
	} else {
		err = k.Client.Update(ctx, secret)
	}
	if errors.IsAlreadyExists(err) || errors.IsConflict(err) {
		// Another controller was faster. Its certificate is as good.
		secret = &corev1.Secret{}
		if err := k.Client.Get(ctx, client.ObjectKey{Namespace: k.Namespace, Name: SecretName}, secret); err != nil {
			return nil, fmt.Errorf("read the certificate of the webhooks: %w", err)
		}
		return secret, nil
	}
	if err != nil {
		return nil, fmt.Errorf("save the certificate of the webhooks: %w", err)
	}
	logf.FromContext(ctx).Info("Made a certificate for the webhooks", "secret", SecretName, "namespace", k.Namespace)
	return secret, nil
}

// good tells whether what the Secret has can be used, is for the right names and doesn't
// end soon.
func (k *Keeper) good(secret *corev1.Secret) bool {
	certificate, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil || k.time().Add(renewBefore).After(certificate.Leaf.NotAfter) {
		return false
	}
	for _, host := range k.hosts() {
		if certificate.Leaf.VerifyHostname(host) != nil {
			return false
		}
	}
	return bytes.Contains(secret.Data[CAKey], secret.Data[corev1.TLSCertKey])
}

func (k *Keeper) hosts() []string {
	webhooks, metrics := WebhookService+"."+k.Namespace+".svc", metricsService+"."+k.Namespace+".svc"
	return []string{webhooks, webhooks + ".cluster.local", metrics, metrics + ".cluster.local"}
}

func (k *Keeper) time() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

func (k *Keeper) generate() (certificate, key []byte, err error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		// Differs each time: with two of the same name to trust, Go tries the wrong one.
		Subject:     pkix.Name{CommonName: "chorister webhooks " + serial.Text(16)},
		DNSNames:    k.hosts(),
		NotBefore:   k.time().Add(-5 * time.Minute), // clocks differ
		NotAfter:    k.time().Add(validFor),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signed, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		return nil, nil, err
	}
	secret, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signed}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: secret}), nil
}

// trust writes into the webhook configurations what the API server has to trust, and
// says whether that was news. Without a configuration nobody calls the webhooks.
func (k *Keeper) trust(ctx context.Context, bundle []byte) (changed bool, err error) {
	validating := &admissionregistrationv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: validatingWebhook}}
	mutating := &admissionregistrationv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: MutatingWebhook}}
	for _, configuration := range []client.Object{validating, mutating} {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			if err := k.Client.Get(ctx, client.ObjectKeyFromObject(configuration), configuration); err != nil {
				return client.IgnoreNotFound(err)
			}
			var clients []*admissionregistrationv1.WebhookClientConfig
			switch c := configuration.(type) {
			case *admissionregistrationv1.ValidatingWebhookConfiguration:
				for i := range c.Webhooks {
					clients = append(clients, &c.Webhooks[i].ClientConfig)
				}
			case *admissionregistrationv1.MutatingWebhookConfiguration:
				for i := range c.Webhooks {
					clients = append(clients, &c.Webhooks[i].ClientConfig)
				}
			}
			stale := false
			for _, c := range clients {
				if !bytes.Equal(c.CABundle, bundle) {
					c.CABundle, stale = bundle, true
				}
			}
			if !stale {
				return nil
			}
			changed = true
			return k.Client.Update(ctx, configuration)
		})
		if err != nil {
			return changed, fmt.Errorf("have the API server trust the certificate of the webhooks: %w", err)
		}
	}
	return changed, nil
}

// OfOthers names what others have in the cluster that can change such a resource when somebody
// writes it: MutatingWebhookConfigurations and MutatingAdmissionPolicies.
func OfOthers(ctx context.Context, c client.Client, resource schema.GroupResource) ([]string, error) {
	about := func(r admissionregistrationv1.RuleWithOperations) bool {
		return (slices.Contains(r.APIGroups, "*") || slices.Contains(r.APIGroups, resource.Group)) &&
			slices.ContainsFunc(r.Resources, func(name string) bool { return name == "*" || name == "*/*" || name == resource.Resource })
	}
	list := &admissionregistrationv1.MutatingWebhookConfigurationList{}
	if err := c.List(ctx, list); err != nil {
		return nil, err
	}
	var names []string
	for _, configuration := range list.Items {
		if configuration.Name == MutatingWebhook {
			continue
		}
		if slices.ContainsFunc(configuration.Webhooks, func(w admissionregistrationv1.MutatingWebhook) bool {
			return slices.ContainsFunc(w.Rules, about)
		}) {
			names = append(names, configuration.Name)
		}
	}
	var policies admissionregistrationv1beta1.MutatingAdmissionPolicyList
	if err := listIfKnown(ctx, c, "MutatingAdmissionPolicy", &policies); err != nil || len(policies.Items) == 0 {
		slices.Sort(names)
		return names, err
	}
	var bindings admissionregistrationv1beta1.MutatingAdmissionPolicyBindingList
	if err := listIfKnown(ctx, c, "MutatingAdmissionPolicyBinding", &bindings); err != nil {
		return nil, err
	}
	for _, policy := range policies.Items {
		bound := slices.ContainsFunc(bindings.Items, func(b admissionregistrationv1beta1.MutatingAdmissionPolicyBinding) bool {
			return b.Spec.PolicyName == policy.Name
		})
		if match := policy.Spec.MatchConstraints; bound && match != nil && slices.ContainsFunc(match.ResourceRules,
			func(r admissionregistrationv1beta1.NamedRuleWithOperations) bool { return about(r.RuleWithOperations) }) {
			names = append(names, "MutatingAdmissionPolicy "+policy.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// listIfKnown reads all objects of a kind of admissionregistration.k8s.io in the version that the
// cluster has, and none if it doesn't have the kind. The versions have the same fields.
func listIfKnown(ctx context.Context, c client.Client, kind string, into any) error {
	mapping, err := c.RESTMapper().RESTMapping(schema.GroupKind{Group: admissionregistrationv1.GroupName, Kind: kind})
	if meta.IsNoMatchError(err) {
		return nil
	} else if err != nil {
		return err
	}
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(mapping.GroupVersionKind)
	if err := c.List(ctx, list); err != nil {
		return client.IgnoreNotFound(err)
	}
	return runtime.DefaultUnstructuredConverter.FromUnstructured(list.UnstructuredContent(), into)
}
