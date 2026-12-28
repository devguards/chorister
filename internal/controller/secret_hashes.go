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
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/vouch"
)

// The status of a component has hashes of what the objects that chorister or StackGres made for it say. Somebody can write a password into one of these, for example into the
// environment of a container, and whoever may read the component, but not that object, could try what a short one is until the hash fits. So what the log
// wouldn't show gets a checksum that takes the key of chorister to make. After its name comes a dot. All else has a hash that anybody can make, so that
// chorister can go on comparing it if that key is ever lost.

// keyedHash is shortHash for what can be a secret. It says which key it was, or a new key would look like a change of everything.
func keyedHash(parts ...any) string { return withKey(shortHash(parts...)) }

// withKey makes a keyedHash of a shortHash.
func withKey(hash string) string {
	return fmt.Sprintf("%.8s.%.16s", vouch.Mark(), vouch.Checksum("what can be a secret", hash))
}

// isOtherKey says whether a hash was made with a key that chorister doesn't have any more.
func isOtherKey(hash string) bool {
	mark, _, isKeyed := strings.Cut(hash, ".")
	return isKeyed && !strings.HasPrefix(vouch.Mark(), mark)
}

// fieldHash is what the status keeps of a field of an object of this kind, see endsOf.
func fieldHash(kind, field string, value any) string {
	if isShown(kind, field, value) {
		return shortHash(value)
	}
	return keyedHash(value)
}

// isShown says whether the log may have all of a field. A script that isn't written like others can have a password where nothing shows it.
func isShown(kind, field string, value any) bool {
	shown, may := loggedValue(field, value)
	data, err := json.Marshal(value)
	return kind != sgScriptGVK.Kind && may && err == nil && (value == nil || shown == string(data))
}

// wholeHash is what the status keeps of all that an object says. more is whatever else counts.
func wholeHash(kind string, content map[string]any, more ...any) string {
	parts := append([]any{content}, more...)
	if isAllShown(kind, content) {
		return shortHash(parts...)
	}
	return keyedHash(parts...)
}

// isAllShown is isShown for all that an object says.
func isAllShown(kind string, content map[string]any) bool {
	for field, value := range endsOf("", content) {
		if !isShown(kind, field, value) {
			return false
		}
	}
	return true
}

// isHashOf says whether one of the hashes in noted (see orLeft) is of these. An earlier version of chorister made none with a key. If the key isn't there
// any more, nobody can tell, and nobody is accused.
func isHashOf(noted string, parts ...any) bool {
	return slices.ContainsFunc(strings.Split(noted, orLeft), func(hash string) bool {
		return hash == shortHash(parts...) || hash == keyedHash(parts...) || isOtherKey(hash)
	})
}

// isHashOfAll is isHashOf for wholeHash. Without the key it goes by the hashes of the fields, most of which don't need one.
func isHashOfAll(noted string, hashes map[string]string, content map[string]any, more ...any) bool {
	if slices.ContainsFunc(strings.Split(noted, orLeft), isOtherKey) {
		return len(changedSince(hashes, content)) == 0
	}
	return isHashOf(noted, append([]any{content}, more...)...)
}

// contentKey is what stands for the dot of a keyedHash in WrittenObject.Content and in ruleState, which have dots of their own.
const contentKey = "-"

// contentHashOf is wholeHash for WrittenObject.Content.
func contentHashOf(object client.Object, content map[string]any) string {
	return strings.ReplaceAll(wholeHash(reflect.TypeOf(object).Elem().Name(), content), ".", contentKey)
}

// stateHash is a hash for ruleState, of parts that have the spec of o in them.
func stateHash(o *unstructured.Unstructured, parts ...any) string {
	hash := shortHash(parts...)
	if isAllShown(o.GetKind(), map[string]any{"spec": o.Object["spec"]}) {
		return hash
	}
	return strings.ReplaceAll(withKey(hash), ".", contentKey)
}

// hasOtherKey is isOtherKey for WrittenObject.Content.
func hasOtherKey(content string) bool {
	hash, _, _ := strings.Cut(content, ".")
	return isOtherKey(strings.ReplaceAll(hash, contentKey, "."))
}

// isSameHash compares two of contentHashOf or stateHash. An earlier version of chorister made none with a key. If the key of noted isn't there any more, nobody can
// tell, and nobody is accused.
func isSameHash(noted, now string) bool {
	keyed := func(hash string) string { return strings.ReplaceAll(withKey(hash), ".", contentKey) }
	return noted == now || hasOtherKey(noted) || keyed(noted) == now || keyed(now) == noted
}
