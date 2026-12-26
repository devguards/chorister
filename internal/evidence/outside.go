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

package evidence

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
)

// A way to or from the world outside the cluster takes two approvals: one of the host or the public path in the
// application, and one of the promotion that brings the ChoNetwork. They can be of different people at different times.

const actionPathsChanged = "NetworkPathsChanged" // The rules of a ChoNetwork changed because something else did.

// needsApproval returns how a request says that an application asks for a way, or nothing if the way needs no approval.
func needsApproval(application, way string) string {
	network := &choristerv1alpha1.AppNetworkPolicy{}
	from, to, _ := strings.Cut(way, " to ")
	if from == "internet" {
		network.Ingress = &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true}
	} else if at := strings.LastIndex(to, ":"); at >= 0 && strings.HasPrefix(from, application+"/") {
		port, _ := strconv.Atoi(to[at+1:])
		network.Egress = &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: to[:at], Port: port}}}
	} else {
		return "" // It is in a sandbox.
	}
	app := &choristerv1alpha1.ChoApplication{}
	app.Name, app.Spec.Policy.Network = application, network
	_, missing := opening.Within(app, opening.Content{})
	return openingTexts(missing)
}

// waysApproved calls each with every event about a ChoNetwork, and with the approval that was the last one
// then of what a request says about a way. events are the oldest first.
func waysApproved(events []audit.Record, application string, each func(e *audit.Record, approval func(asked string) *audit.Record)) {
	var approvals, refused []*audit.Record
	where := homes{}
	for i := range events {
		e := &events[i]
		switch {
		case e.Seq == 0: // Anybody can write one.
		case strings.HasPrefix(e.Resource, "ChoNetwork/") && e.Application == application:
			each(e, func(asked string) *audit.Record {
				for _, a := range slices.Backward(approvals) {
					if strings.Contains(a.Details["opens"]+";", asked+";") {
						return a
					}
				}
				return nil
			})
		case !where.about(e, application):
		case e.Action == actionInForce:
			approvals = append(approvals, e)
		case e.Action == actionInForceRefused && approvals != nil:
			approvals, refused = nil, approvals
		case e.Action == actionInForceAgain:
			approvals = append(refused, approvals...)
		case isEnd(e.Action):
			approvals, refused = nil, nil
		}
	}
}

// approvalsOfWays returns the events in log.Earlier that approved in the application what a ChoNetwork opened in the period.
func approvalsOfWays(log *audit.Excerpt, application string) (needed []uint64) {
	before := log.EarlierRecords()
	waysApproved(append(slices.Clone(before), log.Records()...), application, func(e *audit.Record, approval func(string) *audit.Record) {
		for way := range strings.SplitSeq(e.Details["opened"], ", ") {
			if asked := needsApproval(application, way); asked != "" && !e.Timestamp.Before(log.From) {
				if a := approval(asked); a != nil {
					needed = append(needed, a.Seq)
				}
			}
		}
	})
	return needed
}

// whyOpen says who was behind an event about a ChoNetwork.
func whyOpen(e *audit.Record) string {
	when := fmt.Sprintf("at %s (event %d)", at(e.Timestamp), e.Seq)
	promotion := e.Details["promotion"]
	switch {
	case e.Actor != edits.Controller:
		return by(e)
	case promotion != "" && e.Details["approvedBy"] == "":
		return fmt.Sprintf("by promotion %s, which %s asked for, %s. The event names nobody who approved it", text(promotion), text(e.Details["requestedBy"]), when)
	case promotion != "":
		return fmt.Sprintf("by promotion %s, which %s asked for and %s approved, %s", text(promotion), text(e.Details["requestedBy"]), text(e.Details["approvedBy"]), when)
	case e.Action == actionPathsChanged:
		return when + ", because the application or the ChoNetwork changed. Who changed it is in an event next to this one"
	}
	return when + ". chorister did it, and the event names no promotion"
}

// outside lists the ways that opened or closed between the application and the world outside the cluster.
func (s *summary) outside(first uint64) {
	var items []string
	waysApproved(s.history(), s.m.Application, func(e *audit.Record, approval func(string) *audit.Record) {
		if e.Seq < first || s.before(e) {
			return
		}
		var did []string
		for _, key := range []string{"closed", "opened"} {
			if ways := e.Details[key]; ways != "" {
				did = append(did, key+" "+text(ways))
			}
		}
		if len(did) == 0 {
			return
		}
		said := []string{strings.Join(did, ", ") + ", " + whyOpen(e)}
		var order []*audit.Record
		approved := map[*audit.Record][]string{}
		for way := range strings.SplitSeq(e.Details["opened"], ", ") {
			asked := needsApproval(s.m.Application, way)
			if asked == "" {
				continue
			}
			a := approval(asked)
			if approved[a] == nil {
				order = append(order, a)
			}
			if !slices.Contains(approved[a], asked) {
				approved[a] = append(approved[a], asked)
			}
		}
		for _, a := range order {
			what := text(strings.Join(approved[a], "; "))
			if a != nil && notWhole(a) != "" {
				said = append(said, fmt.Sprintf("Nothing shows who approved this in the application: %s. %s", what, text(begin(arentWhole([]*audit.Record{a})))))
				continue
			}
			if a == nil {
				said = append(said, fmt.Sprintf("The events here don't say who approved this in the application: %s", what))
				continue
			}
			said = append(said, fmt.Sprintf("In the application, %s approved this with request %s at %s (event %d): %s",
				text(a.Details["approvedBy"]), text(a.Details[ofRequest]), at(a.Timestamp), a.Seq, what))
		}
		items = append(items, strings.Join(said, ". "))
	})
	if len(items) > 0 {
		s.line("Ways to and from the world outside the cluster:\n")
		s.list(items)
	}
}
