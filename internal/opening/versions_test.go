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

package opening

import (
	"testing"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
	"github.com/chorister-dev/chorister/internal/vouch/vouchtest"
)

// What earlier versions of chorister sealed stays good, see vouchtest.
func TestSealsFromBefore(t *testing.T) {
	vouchtest.Keeps(t, "in-force", v1.ChoApplication{Status: v1.ChoApplicationStatus{InForce: &v1.InForce{}}},
		func(app *v1.ChoApplication) string { _ = Seal(app, app.Status.InForce); return app.Status.InForce.Seal },
		func(app *v1.ChoApplication) bool {
			return vouch.Good(app.Status.InForce.Seal, parts(app, app.Status.InForce))
		})
	type noted struct {
		App  v1.ChoApplication `json:"app"`
		Note trail             `json:"note"`
	}
	vouchtest.Keeps(t, "since-approval", noted{},
		func(n *noted) string { n.Note.Seal = vouch.Seal(n.Note.parts(&n.App)); return n.Note.Seal },
		func(n *noted) bool { return vouch.Good(n.Note.Seal, n.Note.parts(&n.App)) },
		3) // Links had auth, rateLimit and circuitBreaker.
}
