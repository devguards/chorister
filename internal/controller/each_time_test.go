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

import "testing"

func TestWhyTheBucketDoesNotAnswerIsTheSameEachTime(t *testing.T) {
	for _, is := range [][2]string{
		{"read tcp 10.0.0.7:41822->10.0.0.9:9000: i/o timeout", "read tcp 10.0.0.7->10.0.0.9:9000: i/o timeout"},
		{"x509: certificate has expired or is not yet valid: current time 2026-12-28T04:43:23Z is after 2026-12-27T00:00:00Z", "x509: certificate has expired or is not yet valid: after 2026-12-27T00:00:00Z"},
	} {
		if got := eachTime.ReplaceAllString(is[0], "$1"); got != is[1] {
			t.Errorf("%q: got %q, want %q", is[0], got, is[1])
		}
	}
}
