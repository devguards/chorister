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
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestKey(t *testing.T) {
	ctx := context.Background()
	key.Store(nil)
	if Good("", Parts{{"a"}}) || Good(Seal(Parts{{"a"}}), Parts{{"a"}}) {
		t.Fatal("a seal is good without a key")
	}
	c := fake.NewClientBuilder().Build()
	if err := Load(ctx, c, "home"); err != nil {
		t.Fatal(err)
	}
	seal := Seal(Parts{{"a", "bc"}})
	if !Good(seal, Parts{{"a", "bc"}}) || Good(seal, Parts{{"ab", "c"}}) || Good("", Parts{{"a", "bc"}}) {
		t.Error("a seal is for its parts and nothing else")
	}
	key.Store(nil) // a restart
	if err := Load(ctx, c, "home"); err != nil || !Good(seal, Parts{{"a", "bc"}}) {
		t.Errorf("the key isn't the one from before: %v", err)
	}
	if err := Load(ctx, fake.NewClientBuilder().Build(), "home"); err != nil || Good(seal, Parts{{"a", "bc"}}) {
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

// A new key would make all that was approved count as forged.
func TestTheSameKeyIsPutBack(t *testing.T) {
	ctx := context.Background()
	secret := &corev1.Secret{Data: map[string][]byte{secretKey: []byte("made up for this test, 32 bytes long")}, Immutable: ptr.To(true),
		ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: SecretName, CreationTimestamp: metav1.NewTime(time.Now().Add(-48 * time.Hour))}}
	c := fake.NewClientBuilder().WithObjects(secret).Build()
	if err := Load(ctx, c, "home"); err != nil {
		t.Fatal(err)
	}
	seal, since := Seal(Parts{{"x"}}), NoSeal(time.Now(), "", nil)
	if err := c.Delete(ctx, secret); err != nil {
		t.Fatal(err)
	}
	w := &Watch{Client: c, Namespace: "home"}
	for range 3 {
		if err := w.check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	Use(nil)
	if err := Load(ctx, c, "home"); err != nil { // chorister starts again
		t.Fatal(err)
	}
	if !Good(seal, Parts{{"x"}}) {
		t.Error("what was sealed before counts as forged")
	}
	if got := NoSeal(time.Now(), "", nil); got != since {
		t.Errorf("the key isn't new: %q, before %q", got, since)
	}
	back := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(secret), back); err != nil || back.Immutable == nil || !*back.Immutable || !IsKey(back) {
		t.Errorf("got %v, %v", back.Annotations, err)
	}
	back.Annotations[madeAnnotation] = "2020-01-01T00:00:00Z v1:x"
	if err := c.Update(ctx, back); err != nil {
		t.Fatal(err)
	}
	if err := Load(ctx, c, "home"); err != nil {
		t.Fatal(err)
	}
	if got := NoSeal(time.Now(), "", nil); strings.Contains(got, "2020") {
		t.Errorf("believes a date that somebody wrote: %q", got)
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
		secret := &corev1.Secret{Data: map[string][]byte{secretKey: make([]byte, keyLength)}, Immutable: ptr.To(true),
			ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: SecretName, CreationTimestamp: metav1.NewTime(c.made)}}
		if err := Load(ctx, fake.NewClientBuilder().WithObjects(secret).Build(), "home"); err != nil {
			t.Fatal(err)
		}
		if got := NoSeal(now, "", nil); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q doesn't say %q", name, got, c.want)
		}
	}
}

// Only a number that this version doesn't have can be from a later one. It makes no seal good.
func TestLaterVersions(t *testing.T) {
	Use([]byte("the key of the tests"))
	t.Cleanup(func() { AsLater(0) })
	parts := Parts{{"in force", "shop"}, {""}}
	AsLater(1)
	later := Seal(parts)
	AsLater(0)
	now := Seal(parts)
	AsLater(1)
	if !Good(later, parts) || NamesLater(later, parts) {
		t.Errorf("the later version doesn't know its own seal %q", later)
	}
	AsLater(0)
	for seal, names := range map[string]bool{later: true, "v9:made up": true, "v9:": true, now: false, "v2:made up": false, "made up": false, "": false} {
		if NamesLater(seal, parts) != names || Good(seal, parts) != (seal == now) {
			t.Errorf("%q: names a later version: %v, good: %v", seal, NamesLater(seal, parts), Good(seal, parts))
		}
		if said := NoSeal(time.Now(), seal, parts); strings.Contains(said, "after 2. So a later version of chorister may have made it") != names {
			t.Errorf("%q: %s", seal, said)
		}
	}
	AsLater(1)
	if !Good(later, parts) || !Good(now, parts) {
		t.Error("back in the later version, a seal isn't good any more")
	}
}

// An update of chorister that adds something to a seal has to go on with what is sealed already. And
// nobody may use the older rule for something that it says nothing of.
func TestVersions(t *testing.T) {
	Use([]byte("the key of the tests"))
	before := Parts{{"in force", "shop"}}
	after := func(reviewed string) Parts { return append(Parts{}, before[0], []string{reviewed}) }
	old, now, empty := Seal(before), Seal(after("yes")), Seal(after(""))
	if Version(old) != 1 || Version(now) != 2 {
		t.Fatalf("the seals %q and %q don't say which rule they go by", old, now)
	}
	sum := func(seal string) string { return strings.SplitN(seal, ":", 2)[1] }
	for name, test := range map[string]struct {
		seal  string
		parts Parts
		good  bool
	}{
		"from before the update":                      {old, after(""), true},
		"from after the update":                       {now, after("yes"), true},
		"nothing there, and that is known":            {empty, after(""), true},
		"an old seal for something new":               {old, after("yes"), false},
		"something new taken away":                    {now, after(""), false},
		"something new taken away, by the old rule":   {"v1:" + sum(now), after(""), false},
		"something new kept, by the old rule":         {"v1:" + sum(now), after("yes"), false},
		"nothing new, by the old rule":                {"v1:" + sum(empty), after(""), false},
		"an old seal that says it knows the new part": {"v2:" + sum(old), after(""), false},
		"an old seal for something else":              {old, Parts{{"in force", "bank"}, {""}}, false},
		"of a later version":                          {now, before, false},
		"of no version":                               {sum(old), after(""), false},
		"of version 0":                                {"v0:" + sum(old), after(""), false},
		"of a version below":                          {"v-1:" + sum(old), after(""), false},
		"written otherwise":                           {"v01:" + sum(old), after(""), false},
	} {
		if Good(test.seal, test.parts) != test.good {
			t.Errorf("%s: good has to be %v", name, test.good)
		}
	}
	// A version can change what is in a part, and add none.
	if known := append(Parts{}, before[0], []string{}); !Good(old, known) || Seal(known) == old || Good("v2:"+sum(old), known) {
		t.Error("a new version without a new part can't be told from the old one")
	}
}

// In a Secret that isn't immutable, somebody can have changed the key long after it was made.
func TestAKeyThatCanBeChangedHasNoAge(t *testing.T) {
	secret := &corev1.Secret{Data: map[string][]byte{secretKey: []byte("made up for this test, 32 bytes long")},
		ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: SecretName, CreationTimestamp: metav1.NewTime(time.Now().Add(-48 * time.Hour))}}
	if err := Load(t.Context(), fake.NewClientBuilder().WithObjects(secret).Build(), "home"); err != nil || !Since().IsZero() {
		t.Errorf("chorister has the key since %s, %v", Since(), err)
	}
	if got := NoSeal(time.Now(), "", nil); strings.Contains(got, "chorister has had this one since") {
		t.Errorf("got %q", got)
	}
}

func TestMark(t *testing.T) {
	Use([]byte("made up for this test, 32 bytes long"))
	first := Mark()
	Use([]byte("another one, made up for this test"))
	if second := Mark(); first == "" || first == second || strings.Contains(first, "made up") {
		t.Errorf("got %q and %q", first, second)
	}
	Use(nil)
	if got := Mark(); got != "" {
		t.Errorf("without a key, got %q", got)
	}
}
