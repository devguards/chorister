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

package query

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// EventInfo summarises a Kubernetes event.
type EventInfo struct {
	Time           time.Time
	Type           string
	Reason         string
	Message        string
	InvolvedObject string // "Kind/Name"
}

// ListChoristerEvents returns events from the given namespace within the since duration, limited to limit results.
// It tries events.k8s.io/v1 first, then falls back to core/v1.
func (q *Querier) ListChoristerEvents(ctx context.Context, namespace string, since time.Duration, limit int) ([]EventInfo, error) {
	cutoff := time.Now().Add(-since)

	// Try events.k8s.io/v1 first
	var eventList eventsv1.EventList
	opts := []client.ListOption{}
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	if err := q.list(ctx, &eventList, opts...); err == nil && len(eventList.Items) > 0 {
		return eventsV1ToInfos(eventList.Items, cutoff, limit), nil
	}

	// Fallback to core/v1
	var coreEventList corev1.EventList
	coreOpts := []client.ListOption{}
	if namespace != "" {
		coreOpts = append(coreOpts, client.InNamespace(namespace))
	}
	if err := q.list(ctx, &coreEventList, coreOpts...); err != nil {
		return nil, wrapError("Event", "", namespace, err)
	}

	return coreEventsToInfos(coreEventList.Items, cutoff, limit), nil
}

func eventsV1ToInfos(events []eventsv1.Event, cutoff time.Time, limit int) []EventInfo {
	var result []EventInfo
	for _, e := range events {
		var eventTime time.Time
		if e.EventTime.Time.IsZero() {
			if e.DeprecatedFirstTimestamp.Time.IsZero() {
				continue
			}
			eventTime = e.DeprecatedFirstTimestamp.Time
		} else {
			eventTime = e.EventTime.Time
		}

		if eventTime.Before(cutoff) {
			continue
		}

		involved := ""
		if e.Regarding.Kind != "" {
			involved = e.Regarding.Kind + "/" + e.Regarding.Name
		}

		result = append(result, EventInfo{
			Time:           eventTime,
			Type:           e.Type,
			Reason:         e.Reason,
			Message:        e.Note,
			InvolvedObject: involved,
		})

		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return result
}

func coreEventsToInfos(events []corev1.Event, cutoff time.Time, limit int) []EventInfo {
	var result []EventInfo
	for _, e := range events {
		eventTime := e.LastTimestamp.Time
		if eventTime.IsZero() {
			eventTime = e.FirstTimestamp.Time
		}
		if eventTime.IsZero() {
			eventTime = e.CreationTimestamp.Time
		}

		if eventTime.Before(cutoff) {
			continue
		}

		involved := ""
		if e.InvolvedObject.Kind != "" {
			involved = e.InvolvedObject.Kind + "/" + e.InvolvedObject.Name
		}

		result = append(result, EventInfo{
			Time:           eventTime,
			Type:           e.Type,
			Reason:         e.Reason,
			Message:        e.Message,
			InvolvedObject: involved,
		})

		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return result
}
