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

// Package vouch lets chorister recognise what it wrote itself. Whoever may write the status
// of an object can put anything there while the admission webhooks are switched off. What
// chorister admitted has a seal that takes a key to make, and only chorister has the key.
//
// An administrator who reads the Secret with the key can make seals too, and so can one who
// has the webhook seal something by sending it a made-up question of the API server.
package vouch

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// SecretName is the Secret in chorister's own namespace that has the key.
	SecretName = "chorister-seal-key"
	secretKey  = "key"
	keyLength  = 32
)

// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;create

// key is that of the process, as the webhooks and all controllers in it share one. Without
// a key nothing is sealed and no seal is good.
var key atomic.Pointer[[]byte]

// Load takes the key from the Secret in namespace, and makes one if there is none. c must
// not read from a cache, because this comes before the manager starts.
func Load(ctx context.Context, c client.Client, namespace string) error {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: SecretName}}
	err := c.Get(ctx, client.ObjectKeyFromObject(secret), secret)
	if errors.IsNotFound(err) {
		made := make([]byte, keyLength)
		if _, err := rand.Read(made); err != nil {
			return err
		}
		secret.Data = map[string][]byte{secretKey: made}
		if err = c.Create(ctx, secret); errors.IsAlreadyExists(err) { // another controller was faster
			err = c.Get(ctx, client.ObjectKeyFromObject(secret), secret)
		}
	}
	if err != nil {
		return fmt.Errorf("get the key that approvals are sealed with: %w", err)
	}
	if len(secret.Data[secretKey]) < keyLength {
		return fmt.Errorf("secret %s/%s has no key of %d bytes in %q; delete it and chorister makes a new one", namespace, SecretName, keyLength, secretKey)
	}
	Use(secret.Data[secretKey])
	return nil
}

// Use sets the key.
func Use(k []byte) { key.Store(&k) }

// Seal returns the seal for parts, or "" without a key.
func Seal(parts ...string) string {
	k := key.Load()
	if k == nil || len(*k) == 0 {
		return ""
	}
	text, _ := json.Marshal(parts) // so that nothing can move from one part to the next
	mac := hmac.New(sha256.New, *k)
	mac.Write(text)
	return hex.EncodeToString(mac.Sum(nil))
}

// Good reports whether chorister made this seal for parts.
func Good(seal string, parts ...string) bool {
	want := Seal(parts...)
	return want != "" && hmac.Equal([]byte(seal), []byte(want))
}
