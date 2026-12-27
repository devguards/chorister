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
	"math/rand/v2"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Somebody writes something new into a component each second, and chorister puts it right each time. The record of that has to fit into the object, and nothing
// that waits may be lost for it.
func TestWhatIsRememberedHasALimit(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "main", UID: "the-cluster"}}
	var repeated map[string]choristerv1alpha1.RepeatedChange
	inLog := 0
	write := func(value string) (out []audit.Event) {
		out = calm(cluster, &repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{{Action: "ProductionResourceAltered", Actor: "eve",
			Details: map[string]string{"namespace": "bank-pay", "values": value}}})
		inLog += len(out)
		return out
	}
	size := func() int {
		data, err := json.Marshal(repeated)
		if err != nil {
			t.Fatal(err)
		}
		return len(data)
	}
	for range 8 {
		write("the first") // The last ones wait.
	}
	if inLog != maxRepeats {
		t.Fatalf("%d events are in the log", inLog)
	}
	first := make([]audit.Event, 0, 1)
	for i := range 3000 {
		out := write(fmt.Sprintf("new %d", i))
		if last := out[len(out)-1]; last.Details["values"] != fmt.Sprintf("new %d", i) {
			t.Fatalf("something new waits: %v", out)
		}
		first = append(first, out[:len(out)-1]...)
	}
	if got := size(); got > maxRemembered*11/10 {
		t.Errorf("the record has %d bytes", got)
	}
	if len(first) != 1 || first[0].Details["values"] != "the first" || !strings.HasPrefix(first[0].Details[repeatedDetail], "3 times since ") {
		t.Errorf("what waited is %v", first)
	}
	if out := write("new 2999"); len(out) != 1 || repeated["ProductionResourceAltered/bank-pay/"+shortHash(out[0].Details)].Times != 1 {
		t.Errorf("the last one isn't remembered: %v", out)
	}
	// Those that wait take most of the room.
	inLog = 0
	const long, times = 200, 10
	random := rand.New(rand.NewPCG(1, 2)) // What waits is compressed.
	for range long {
		var value strings.Builder
		for range 200 {
			fmt.Fprintf(&value, "%x", random.Uint64())
		}
		for range times {
			write(value.String())
		}
	}
	waits := 0
	for _, r := range repeated {
		if r.Held != "" {
			waits++
		}
	}
	if got := size(); got > maxRemembered*11/10 || waits == 0 || waits == long || inLog != long*(maxRepeats+1)-waits {
		t.Errorf("%d bytes, %d wait, %d are in the log", got, waits, inLog)
	}
}
