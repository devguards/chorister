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
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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

// While somebody makes the same policy again and again, somebody else does it too. What waits stands for all of them, so it names both.
func TestNobodyIsLostInWhatIsHeldBack(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", UID: "the-app"}}
	var repeated map[string]choristerv1alpha1.RepeatedChange
	thing := foreignPolicies.found + "/x"
	again := func(client string) string {
		found := map[string]string{foreignPolicies.detail: "x", "found": "{}", "client": client + " at 2026-01-01T00:00:0" + strconv.Itoa(len(client)%10) + "Z"}
		for _, e := range []audit.Event{{Action: foreignPolicies.found, Details: found}, {Action: foreignPolicies.gone, Details: map[string]string{foreignPolicies.detail: "x"}}} {
			calm(app, &repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{e})
		}
		return eventIn(repeated[thing].Held).Details[repeatedClients]
	}
	for range maxRepeats + 1 {
		again("kubectl")
	}
	again("curl")
	if got, want := again("kubectl"), "curl at 2026-01-01T00:00:04Z; kubectl at 2026-01-01T00:00:07Z"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	var got string
	for i := range 3 * maxClients {
		got = again("made-up-" + strconv.Itoa(i))
	}
	if all := strings.Split(got, "; "); len(all) != maxClients+1 || !strings.HasPrefix(all[0], "curl ") || all[maxClients] != moreClients {
		t.Errorf("anybody can make up names, so there has to be an end, and it has to say so: %q", got)
	}
}

// Somebody takes away one rule after the other, again and again, and chorister writes each back. Whoever reads the events has to learn of each that was away.
func TestNoRuleIsLostInWhatIsHeldBack(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "main", UID: "the-cluster"}}
	var repeated map[string]choristerv1alpha1.RepeatedChange
	away := func(rule string) {
		problem := "ValidatingAdmissionPolicyBinding " + rule + " is missing"
		for _, e := range []audit.Event{{Action: "AdmissionRulesMissing", Details: map[string]string{"problems": problem}},
			{Action: "AdmissionRulesRestored", Details: map[string]string{"previous.problems": problem}}} {
			calm(cluster, &repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{e})
		}
	}
	rules := []string{"chorister-parts", "chorister-components", "chorister-volumes"}
	for range maxRepeats + 1 {
		for _, rule := range rules {
			away(rule)
		}
	}
	// As if ten minutes were over.
	r := repeated["AdmissionRules"]
	waits := eventIn(r.Held)
	r.Last = metav1.NewTime(time.Now().Add(-2 * repeatInterval))
	repeated["AdmissionRules"] = r
	out := calm(cluster, &repeated, func(e audit.Event) audit.Event { return e }, nil)
	if len(out) != 1 || out[0].Action != waits.Action {
		t.Fatalf("got %v", out)
	}
	if got := out[0].Details["previous.problems"] + "; " + out[0].Details[repeatedProblems]; strings.Count(got, " is missing") != len(rules) ||
		slices.ContainsFunc(rules, func(rule string) bool { return !strings.Contains(got, rule) }) {
		t.Errorf("the event that waited says %v", out[0].Details)
	}

	for range maxRepeats {
		away(rules[0])
	}
	r = repeated["AdmissionRules"]
	if e := eventIn(r.Held); r.Held == "" || e.Details[repeatedProblems] != "" {
		t.Errorf("only one was away since, and what waits says %v", e.Details)
	}
}
