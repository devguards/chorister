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

package vouch

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestKey(t *testing.T) {
	ctx := context.Background()
	key.Store(nil)
	if Good("", "a") || Good(Seal("a"), "a") {
		t.Fatal("a seal is good without a key")
	}
	c := fake.NewClientBuilder().Build()
	if err := Load(ctx, c, "home"); err != nil {
		t.Fatal(err)
	}
	seal := Seal("a", "bc")
	if !Good(seal, "a", "bc") || Good(seal, "ab", "c") || Good("", "a", "bc") {
		t.Error("a seal is for its parts and nothing else")
	}
	key.Store(nil) // a restart
	if err := Load(ctx, c, "home"); err != nil || !Good(seal, "a", "bc") {
		t.Errorf("the key isn't the one from before: %v", err)
	}
	if err := Load(ctx, fake.NewClientBuilder().Build(), "home"); err != nil || Good(seal, "a", "bc") {
		t.Errorf("another cluster has the same key: %v", err)
	}
	short := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: SecretName}, Data: map[string][]byte{secretKey: []byte("short")}}
	if err := Load(ctx, fake.NewClientBuilder().WithObjects(short).Build(), "home"); err == nil {
		t.Error("took a key that can be guessed")
	}
}

// Only a start makes a key. When the Secret is lost and one of the two controllers starts again, the
// other one must not go on with the old key.
func TestWatch(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().Build()
	if err := Load(ctx, c, "home"); err != nil {
		t.Fatal(err)
	}
	w := &Watch{Client: c, Namespace: "home"}
	if err := w.check(ctx); err != nil {
		t.Errorf("the key is the same: %v", err)
	}
	mine := *key.Load()
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: SecretName}}
	if err := c.Delete(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := w.check(ctx); err != nil {
		t.Errorf("without the Secret, the key in memory is the only one: %v", err)
	}
	if err := Load(ctx, c, "home"); err != nil { // the other controller starts
		t.Fatal(err)
	}
	Use(mine)
	if err := w.check(ctx); err == nil {
		t.Error("goes on sealing with a key that the other controller doesn't have")
	}
}

func TestNoSeal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		made time.Time
		want string
	}{
		"a new key":  {now.Add(-time.Minute), "or the key for the seals was lost. The key was new then, made at 2026-03-02 11:59:00 UTC"},
		"an old key": {now.Add(-2 * time.Hour), "but chorister has had this one since 2026-03-02 10:00:00 UTC"},
		"no date":    {time.Time{}, "If the key for the seals was lost, it looks the same"},
	} {
		secret := &corev1.Secret{Data: map[string][]byte{secretKey: make([]byte, keyLength)},
			ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: SecretName, CreationTimestamp: metav1.NewTime(c.made)}}
		if err := Load(ctx, fake.NewClientBuilder().WithObjects(secret).Build(), "home"); err != nil {
			t.Fatal(err)
		}
		if got := NoSeal(now); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q doesn't say %q", name, got, c.want)
		}
	}
}
