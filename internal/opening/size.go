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
	"encoding/json"
	"fmt"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// maxRequest is how big a request may be. etcd takes 1.5 MiB, and the approvals come into it later.
const maxRequest = 1 << 20

// RequestSize is how many bytes a request takes. Each of its lines names all programs that get the way, so it can
// be a hundred times as big as the application.
func RequestSize(req choristerv1alpha1.ChoOpeningRequestSpec) int {
	data, _ := json.Marshal(req) // plain values can't fail
	return len(data)
}

// TooBig says why nobody could store a request, and what helps.
func TooBig(req choristerv1alpha1.ChoOpeningRequestSpec) error {
	size := RequestSize(req)
	if size <= maxRequest {
		return nil
	}
	mebibytes := func(bytes int) string { return fmt.Sprintf("%.1f MiB", float64(bytes)/(1<<20)) }
	return fmt.Errorf("somebody has to approve what this opens, and the request for that would take %s. It can have %s: it has %d lines, and each names all programs that it is about. "+
		"Name fewer programs or services at once, and add the others when these are approved", mebibytes(size), mebibytes(maxRequest), len(req.Opens))
}
