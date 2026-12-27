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
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/util/retry"

	"github.com/chorister-dev/chorister/internal/vouch"
)

// An application can disappear without its deletion in the log: whoever takes its finalizer
// away while the webhooks are off needs no chorister for it. So the end of the chain also
// says which applications there are. It is saved with every event, so an application leaves
// this list in the same write that puts its deletion on record, and one that is on the list
// and not in the cluster was taken away past chorister.

const (
	// ActionApplicationDeleted says that an application ended the way it should.
	ActionApplicationDeleted = "ApplicationDeleted"
	// ActionApplicationGone says that one isn't there any more, and nobody knows why.
	ActionApplicationGone = "ApplicationGone"

	applicationKind = "ChoApplication/"
)

// Application is one that the log knows, and that has no end there yet.
type Application struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	UID       string `json:"uid"`
	// Seen is when it was last there.
	Seen time.Time `json:"seen"`
	// New says that chorister hasn't taken it on yet. Its deletion wouldn't get into the log,
	// so it doesn't get on the list.
	New bool `json:"-"`
}

// ApplicationRecord keeps the list of the applications with the end of the chain.
type ApplicationRecord interface {
	// CheckApplications compares the list with the applications that there returns, and
	// brings it up to date. gone makes the event about one that is missing, and refused the
	// one about a list that somebody else wrote.
	CheckApplications(ctx context.Context, there func(context.Context) ([]Application, error),
		gone func(Application) Event, refused func(claimed []Application, reason string) Event) error
}

func (l *ChainLogger) CheckApplications(ctx context.Context, there func(context.Context) ([]Application, error),
	gone func(Application) Event, refused func(claimed []Application, reason string) Event,
) error {
	if l.none {
		return nil // The list stays, so that the next log hears of those that went.
	}
	if err := l.hanging(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, head, err := l.loadKnown(ctx)
	if err != nil {
		return err
	}
	// After the list was read: what is made in between isn't on it, and what is deleted is
	// taken from it before it disappears, see remove.
	now := time.Now().UTC()
	live, err := there(ctx)
	if err != nil {
		return err
	}
	forged := head.forged
	if forged {
		event := refused(head.Applications, vouch.NoSeal(now, head.Seal, head.sealParts()))
		if err := l.logNow(ctx, event); err != nil {
			return err
		}
	} else {
		for _, app := range head.Applications {
			if slices.ContainsFunc(live, func(a Application) bool { return a.UID == app.UID }) {
				continue
			}
			event := gone(app)
			if err := l.logNow(ctx, event); err != nil {
				return err
			}
		}
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		cm, head, err := l.loadKnown(ctx)
		if err != nil {
			return err
		}
		if forged {
			head.Applications, head.forged = nil, false
		}
		if cm.ResourceVersion == "" {
			return nil // Only an event may start a chain.
		}
		for _, app := range live {
			app.Seen = now
			if i := slices.IndexFunc(head.Applications, func(a Application) bool { return a.UID == app.UID }); i >= 0 {
				head.Applications[i] = app
			} else if !app.New {
				head.Applications = append(head.Applications, app)
			}
		}
		return l.save(ctx, cm, head)
	})
}

// loadKnown is load for whoever saves the end of the log without adding an event. If somebody changed it, that gets into the log first:
// after the next save nothing shows it any more.
func (l *ChainLogger) loadKnown(ctx context.Context) (*corev1.ConfigMap, *Head, error) {
	cm, head, err := l.load(ctx)
	if err != nil || head.lost == nil {
		return cm, head, err
	}
	if err := l.run(ctx, nil); err != nil {
		return nil, nil, err
	}
	if cm, head, err = l.load(ctx); err == nil && head.lost != nil {
		err = apierrors.NewConflict(corev1.Resource("configmaps"), HeadName, errors.New("somebody keeps changing the end of the audit log"))
	}
	return cm, head, err
}

// endsWith says whether the event is the end of the application.
func (a *Application) endsWith(event *Event) bool {
	return event.Resource == applicationKind+a.Name && event.Namespace == a.Namespace &&
		(event.Action == ActionApplicationDeleted || event.Action == ActionApplicationGone && event.Details["uid"] == a.UID)
}

// has returns false if the event says that an application is gone that isn't on the list: its deletion came first.
func (h *Head) has(event *Event) bool {
	return event.Action != ActionApplicationGone || !strings.HasPrefix(event.Resource, applicationKind) ||
		slices.ContainsFunc(h.Applications, func(a Application) bool { return a.endsWith(event) })
}

// end takes the application from the list whose end the event is. The event has to be in the chain by then: without it,
// nobody would ever hear that the application is gone.
func (h *Head) end(event *Event) {
	h.Applications = slices.DeleteFunc(h.Applications, func(a Application) bool { return a.endsWith(event) })
}

// sealParts are of this end of the chain only, so that an older list can't be put back.
func (h *Head) sealParts() vouch.Parts {
	list := h.Applications
	if len(list) == 0 {
		list = nil // As it is when it is read again.
	}
	applications, _ := json.Marshal(list) // plain values can't fail
	return vouch.Parts{{"applications on record", h.Chain, strconv.FormatUint(h.Seq, 10), h.Hash, string(applications),
		strconv.FormatBool(h.Delivered), h.Without.UTC().Format(time.RFC3339Nano), h.Loki}, {h.rest()}}
}

// rest is what the first version of the seal doesn't have, such as the events that wait for Loki.
func (h *Head) rest() string {
	rest := *h
	rest.Applications, rest.Seal = nil, ""
	text, _ := json.Marshal(&rest)
	rest = Head{}
	_ = json.Unmarshal(text, &rest) // As it is when it is read again, also with text that isn't UTF-8.
	text, _ = json.Marshal(&rest)
	return string(text)
}

// isSealed says whether chorister wrote this. The first version of the seal says nothing about the rest, which was there all the same. The
// next save seals that too.
func (h *Head) isSealed() bool {
	parts := h.sealParts()
	if vouch.Version(h.Seal) == 1 {
		parts = parts[:1]
	}
	return vouch.Good(h.Seal, parts)
}
