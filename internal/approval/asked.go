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

package approval

import (
	"cmp"
	"encoding/json"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// AskedAnnotation says who made a ChoPromotionRequest. The webhook writes it once, with a seal, and keeps it as
// it is. spec.requestedBy alone says nothing: while the webhook is off, somebody can write another name there and
// then approve what they asked for themselves. The note in chorister.dev/edits has no place in this, because it goes
// once the audit log has it.
const AskedAnnotation = "chorister.dev/asked-by"

type asked struct {
	User string    `json:"user"`
	At   time.Time `json:"at"`
	Seal string    `json:"seal"`
}

// parts has all of the spec too: the note has no UID, because the API server gives the request one only afterwards.
func (a asked) parts(pr *choristerv1alpha1.ChoPromotionRequest) vouch.Parts {
	what, _ := json.Marshal(pr.Spec) // plain values can't fail
	return vouch.Parts{{"asked for a promotion", pr.Namespace, cmp.Or(pr.GenerateName, pr.Name), string(what), a.User, a.At.UTC().Format(time.RFC3339)}}
}

// AskedNote returns the annotation for pr, which user is about to make.
func AskedNote(pr *choristerv1alpha1.ChoPromotionRequest, user string) string {
	a := asked{User: user, At: time.Now().UTC().Truncate(time.Second)}
	a.Seal = vouch.Seal(a.parts(pr))
	data, _ := json.Marshal(a) // plain values can't fail
	return string(data)
}

// CheckRequester returns an error if chorister's webhook didn't see that spec.requestedBy asked for pr. Without
// the key, nobody can tell, and then it returns nil.
func CheckRequester(pr *choristerv1alpha1.ChoPromotionRequest) error {
	var a asked
	readable := json.Unmarshal([]byte(pr.Annotations[AskedAnnotation]), &a) == nil
	if !vouch.HasKey() || readable && a.User == pr.Spec.RequestedBy && opening.Created(pr, a.At) && vouch.Good(a.Seal, a.parts(pr)) {
		return nil
	}
	why := vouch.NoSeal(time.Now(), a.Seal, a.parts(pr))
	if _, noted := pr.Annotations[AskedAnnotation]; !noted {
		why = "it has no note of chorister's webhook about that. A request from before an update of chorister that brought these notes has none, nor has one that " +
			"was made while the webhook was off, or from which somebody took it"
	}
	return redact.Errorf("nobody knows who asked for this promotion, so nobody can approve it: whoever approves may be the one who asked. The request names %q, but %s",
		pr.Spec.RequestedBy, why)
}

// Requester returns who asked for pr, or "unknown" if chorister's webhook didn't see that.
func Requester(pr *choristerv1alpha1.ChoPromotionRequest) string {
	if CheckRequester(pr) != nil {
		return choristerv1alpha1.UnknownEditor
	}
	return pr.Spec.RequestedBy
}
