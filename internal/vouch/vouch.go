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
	"slices"
	"strconv"
	"strings"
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

	// madeAnnotation says since when chorister has the key, with a seal, on a Secret that was put back. Its own age is less.
	madeAnnotation = "chorister.dev/key-made"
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
	since := secret.CreationTimestamp.Time
	if !ptr.Deref(secret.Immutable, false) { // Somebody else made this Secret, and can have changed the key in it since.
		since = time.Time{}
	}
	if text, seal, _ := strings.Cut(secret.Annotations[madeAnnotation], " "); Good(seal, madeParts(text)) {
		if at, err := time.Parse(time.RFC3339, text); err == nil {
			since = at
		}
	}
	made.Store(&since)
	return nil
}

func madeParts(at string) Parts { return Parts{{"since when there is this key", at}} }

// PutBack makes the Secret again with the key that this process has. With a new key, all that was approved would count as forged.
// If there is a Secret meanwhile, it stays, and PutBack returns none.
func PutBack(ctx context.Context, c client.Client, namespace string) (*corev1.Secret, error) {
	k := key.Load()
	if k == nil || len(*k) == 0 {
		return nil, fmt.Errorf("there is no key for the Secret %s/%s in memory", namespace, SecretName)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: SecretName},
		Data: map[string][]byte{secretKey: slices.Clone(*k)}, Immutable: ptr.To(true)}
	if since := made.Load(); since != nil && !since.IsZero() {
		at := since.UTC().Format(time.RFC3339)
		secret.Annotations = map[string]string{madeAnnotation: at + " " + Seal(madeParts(at))}
	}
	if err := c.Create(ctx, secret); errors.IsAlreadyExists(err) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("put the key that approvals are sealed with back: %w", err)
	}
	return secret, nil
}

// IsKey tells whether secret has the key that this process seals with.
func IsKey(secret *corev1.Secret) bool {
	k := key.Load()
	return k != nil && hmac.Equal(*k, secret.Data[secretKey])
}

// Mark tells this key from another one, and gives nothing away about it. Nobody can make it without the key, so if it is on record,
// the key was the same one then. It is "" without a key.
func Mark() string { return Checksum("which key chorister seals with") }

// Since returns since when chorister has its key, or the zero time if nobody knows.
func Since() time.Time {
	if since := made.Load(); since != nil {
		return *since
	}
	return time.Time{}
}

// Watch ends a controller whose key isn't the one in the Secret any more. Two controllers run, and
// only a start makes a key: if the Secret is lost and one of them starts again, the other one would
// go on sealing with the old key, and each would refuse what the other one sealed.
//
// The controller of the ChoCluster puts a Secret that is gone back at once, and says so in the audit log. If there is no
// ChoCluster, or nobody leads for a while, this does it at the second look without the Secret.
type Watch struct {
	// Client must not read from a cache.
	Client    client.Client
	Namespace string
	gone      bool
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
//
// Whoever wants another key stops chorister first, then deletes the Secret.
func (w *Watch) check(ctx context.Context) error {
	secret := &corev1.Secret{}
	if err := w.Client.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: SecretName}, secret); err != nil {
		if !errors.IsNotFound(err) {
			logf.FromContext(ctx).Error(err, "Failed to look at the key that approvals are sealed with")
			return nil
		}
		if !w.gone {
			w.gone = true
			return nil
		}
		if _, err := PutBack(ctx, w.Client, w.Namespace); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to put the Secret with the key that approvals are sealed with back")
			return nil
		}
		logf.FromContext(ctx).Info("Put the Secret with the key that approvals are sealed with back", "namespace", w.Namespace, "name", SecretName)
		w.gone = false
		return nil
	}
	w.gone = false
	if !IsKey(secret) {
		return fmt.Errorf("secret %s/%s has another key than at the start, so chorister starts again with that one",
			w.Namespace, SecretName)
	}
	return nil
}

// Use sets the key.
func Use(k []byte) { key.Store(&k) }

// Parts are what a seal is for, with one list for each version of the rule that says so. The first
// list begins with a name for the kind of seal. Each later one has what its version added.
//
// What is in a list stays as it is, because seals from before go by it. Something new gets a list
// of its own at the end:
//   - A part has to be "" where an object has nothing for it. Only then does an older seal still count. An
//     empty list or map as JSON is "null" and not "", so it needs an if.
//   - A new field in something that is one part as JSON needs an empty list, and omitempty. The new
//     version is what tells "nothing" from "nobody knew this yet".
//   - If it comes from what people write, such as the spec, it can be there although the seal is older.
//     Then leave the lists that Version(seal) doesn't know out, and take it as not approved.
//
// If a seal doesn't know the new part, whoever reads it takes the strictest value for this part alone. Best
// is a part for which "nothing there" means just that, like the others in the note of opening.Note: then nobody has
// to ask. Otherwise ask Version whether the seal knows it. So does whoever seals an old object again: the new
// seal says that the part is right. A test with vouchtest.Keeps holds each kind of seal to this, but it
// can't notice a field that is in no list: that takes a test that changes it.
//
// An older version of chorister can be installed again. It drops what it doesn't know from a status, and so does
// its CRD. So put something new into a text that is there already, such as the spec of an InForce: then the
// seal still fits when the later version is back.
type Parts [][]string

// ahead is how many versions of each rule AsLater adds.
var ahead atomic.Int32

// AsLater is for tests only: it lets this program be a chorister whose rules all have so many versions more. What
// it seals then is like that of a later version for a program that isn't one.
func AsLater(versions int) { ahead.Store(int32(versions)) }

// all returns parts with those that AsLater adds.
func (p Parts) all() Parts { return append(slices.Clone(p), make(Parts, ahead.Load())...) }

// Seal returns the seal for parts by the newest rule, or "" without a key.
func Seal(parts Parts) string {
	parts = parts.all()
	return sealAs(len(parts), parts)
}

// sealAs begins the seal with the version, and has it under the seal too: otherwise somebody could make
// an old seal pass for a new one, and what nobody knew would pass for known.
func sealAs(version int, parts Parts) string {
	name := "v" + strconv.Itoa(version)
	sum := Checksum(append([]string{name}, slices.Concat(parts[:version]...)...)...)
	if sum == "" {
		return ""
	}
	return name + ":" + sum
}

// Good reports whether chorister made this seal for parts, by the rule of the version that the seal
// names. The seal of an older version doesn't count for something with a part that came later: it says
// nothing of that part, so anybody could have put it there.
func Good(seal string, parts Parts) bool {
	version := Version(seal)
	parts = parts.all()
	if version < 1 || version > len(parts) {
		return false
	}
	for _, part := range slices.Concat(parts[version:]...) {
		if part != "" {
			return false
		}
	}
	want := sealAs(version, parts)
	return want != "" && hmac.Equal([]byte(seal), []byte(want))
}

// Version returns by which version of its rule a seal is made, or 0. Ask Good first: anybody can
// write a number.
func Version(seal string) int {
	name, _, found := strings.Cut(seal, ":")
	version, err := strconv.Atoi(strings.TrimPrefix(name, "v"))
	if !found || err != nil {
		return 0
	}
	return version
}

// NamesLater tells whether seal says that it is by a later version of the rule than this chorister has. That
// opens nothing: the seal isn't good, and anybody can write a number. It is only a reason why it may not be good.
func NamesLater(seal string, parts Parts) bool { return Version(seal) > len(parts.all()) }

// Checksum returns a checksum of parts that only chorister can make, or "" without a key. It is no
// seal: nobody checks it, and it has no version. It says whether two things are the same.
func Checksum(parts ...string) string {
	k := key.Load()
	if k == nil || len(*k) == 0 {
		return ""
	}
	text, _ := json.Marshal(parts) // so that nothing can move from one part to the next
	mac := hmac.New(sha256.New, *k)
	mac.Write(text)
	return hex.EncodeToString(mac.Sum(nil))
}

// NoSeal says what it means that seal doesn't fit parts, or that there is none. It isn't proof that somebody did
// something: what chorister sealed with a key that is lost looks the same, and so does what a later version sealed.
func NoSeal(now time.Time, seal string, parts Parts) string {
	if NamesLater(seal, parts) {
		return fmt.Sprintf("the seal there names version %d of its rule, and this chorister knows none after %d. So a later version of chorister may have made it, "+
			"or somebody wrote that number: this chorister can't tell. If an older version of chorister was installed before this, install the later one again. "+
			"If not, take it as written by somebody else", Version(seal), len(parts.all()))
	}
	return noSeal(now)
}

func noSeal(now time.Time) string {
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
