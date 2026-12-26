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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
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

// made is when the key was made, if that is known.
var made atomic.Pointer[time.Time]

// newFor is how long a key counts as new. Only a start of chorister makes a key, and at every
// start it looks at everything that has a seal, so what a lost key sealed shows at once.
const newFor = time.Hour

// Load takes the key from the Secret in namespace, and makes one if there is none. c must
// not read from a cache, because this comes before the manager starts.
func Load(ctx context.Context, c client.Client, namespace string) error {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: SecretName}}
	err := c.Get(ctx, client.ObjectKeyFromObject(secret), secret)
	if errors.IsNotFound(err) {
		random := make([]byte, keyLength)
		if _, err := rand.Read(random); err != nil {
			return err
		}
		secret.Data = map[string][]byte{secretKey: random}
		// Another key needs another Secret, so the age is that of the key.
		secret.Immutable = ptr.To(true)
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
	made.Store(&secret.CreationTimestamp.Time)
	return nil
}

// Watch ends a controller whose key isn't the one in the Secret any more. Two controllers run, and
// only a start makes a key: if the Secret is lost and one of them starts again, the other one would
// go on sealing with the old key, and each would refuse what the other one sealed.
type Watch struct {
	// Client must not read from a cache.
	Client    client.Client
	Namespace string
}

// NeedLeaderElection says that every controller does this, because the webhooks of each seal too.
func (w *Watch) NeedLeaderElection() bool { return false }

// Start looks every minute, until ctx ends or the key is another one.
func (w *Watch) Start(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := w.check(ctx); err != nil {
				return err
			}
		}
	}
}

// check returns an error if the Secret has another key. If it can't be read or is gone, the
// key in memory stays the right one.
func (w *Watch) check(ctx context.Context) error {
	secret := &corev1.Secret{}
	if err := w.Client.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: SecretName}, secret); err != nil {
		if !errors.IsNotFound(err) {
			logf.FromContext(ctx).Error(err, "Failed to look at the key that approvals are sealed with")
		}
		return nil
	}
	if k := key.Load(); k == nil || !hmac.Equal(*k, secret.Data[secretKey]) {
		return fmt.Errorf("secret %s/%s has another key than at the start, so chorister starts again with that one",
			w.Namespace, SecretName)
	}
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

// NoSeal says what it means that no seal fits. It isn't proof that somebody did something:
// what chorister sealed with a key that is lost looks the same.
func NoSeal(now time.Time) string {
	const seal = "chorister puts a seal on what it checked or wrote itself, and none fits here, so this did not come from chorister"
	since := made.Load()
	switch {
	case since == nil || since.IsZero():
		return seal + ". If the key for the seals was lost, it looks the same"
	case now.Sub(*since) < newFor:
		return fmt.Sprintf("%s, or the key for the seals was lost. The key was new then, made at %s, and what chorister sealed before that looks the same", seal, since.UTC().Format("2006-01-02 15:04:05 UTC"))
	default:
		return fmt.Sprintf("%s. A lost key for the seals would look the same, but chorister has had this one since %s", seal, since.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
}

// HasKey tells whether this program can tell a good seal from a bad one. The controller can, as it
// doesn't start without the key. The command line can't.
func HasKey() bool {
	k := key.Load()
	return k != nil && len(*k) > 0
}
