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

package audit

import (
	"testing"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
	"github.com/chorister-dev/chorister/internal/vouch/vouchtest"
)

// What earlier versions of chorister sealed stays good, see vouchtest.
func TestSealsFromBefore(t *testing.T) {
	vouchtest.Keeps(t, "cluster-record", v1.ChoCluster{},
		func(c *v1.ChoCluster) string { c.Status.Seal = vouch.Seal(ClusterRecordParts(c)); return c.Status.Seal }, IsClusterRecord)
	vouchtest.Keeps(t, "end-of-log", Head{},
		func(h *Head) string { h.Seal = vouch.Seal(h.sealParts()); return h.Seal },
		func(h *Head) bool { return vouch.Good(h.Seal, h.sealParts()) })
}
