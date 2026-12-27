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
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// Loki cuts every connection. The error then names a local port, another one on
// each try, and a message that changes wakes the controller again.
func TestAuditCondition_SameCauseSameMessage(t *testing.T) {
	ctx := context.Background()
	ports := map[string]bool{}
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(r.RemoteAddr)
		ports[port] = true
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.(*net.TCPConn).SetLinger(0) // a reset instead of an orderly end
		_ = conn.Close()
	}))
	defer loki.Close()
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(app).WithObjects(app,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(c, audit.NewLokiLogger(loki.URL))

	messages := map[string]bool{}
	for range 3 {
		messages[auditCondition(ctx, logger, 0).Message] = true
	}
	if len(ports) != 3 || len(messages) != 1 {
		t.Errorf("want one message for %d connections, got %v", len(ports), messages)
	}
	host := strings.TrimPrefix(loki.URL, "http://")
	for m := range messages {
		if !strings.Contains(m, "connection reset") || !strings.Contains(m, host) {
			t.Errorf("the message must still name Loki and what is wrong, got %q", m)
		}
	}

	if err := writeAudit(ctx, c, logger, app, audit.Event{Action: "a"}); err == nil {
		t.Fatal("want an error")
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(app), app); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(app.Status.Conditions, conditionAuditReady)
	if cond == nil || strings.Contains(cond.Message, "->") {
		t.Errorf("want a failure without the local port, got %+v", cond)
	}
}

// Once a ChoCluster allows it, what waited for the log goes on at the next check. Without
// that it could take 16 minutes.
func TestAuditMonitor_WakesWhatWaitsWhenNoLogIsAllowed(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	waits := metav1.Condition{Type: conditionAuditReady, Status: metav1.ConditionFalse, Reason: reasonAuditWriteFailed}
	sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "dana", Namespace: "cho-system"}}
	sandbox.Status.Conditions = []metav1.Condition{waits}
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	cluster.Status.AuditLogSince = &metav1.Time{Time: time.Now()}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(sandbox, cluster).WithObjects(sandbox, cluster,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger, err := audit.NewLogger("none", "", c, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []bool{false, true} {
		cluster.Spec.WithoutAuditLog = allowed
		if err := c.Update(t.Context(), cluster); err != nil {
			t.Fatal(err)
		}
		(&AuditMonitor{Client: c, AuditLogger: logger}).check(t.Context())
		if err := c.Get(t.Context(), client.ObjectKeyFromObject(sandbox), sandbox); err != nil {
			t.Fatal(err)
		}
		if waiting := len(sandbox.Status.Conditions) > 0; waiting == allowed {
			t.Errorf("allowed %v: got %+v", allowed, sandbox.Status.Conditions)
		}
	}
}

// A Loki that doesn't say whether it could write is no reason to stop, but people read it, also
// when that changes while Loki takes events.
func TestAuditMonitorSaysWhatLokiDoesNotSay(t *testing.T) {
	ctx, loki := context.Background(), lokitest.New(t)
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(app).WithObjects(app,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	m := &AuditMonitor{Client: c, APIReader: c, AuditLogger: audit.NewChainLogger(c, audit.NewLokiLogger(loki.URL))}
	setCondition(&app.Status.Conditions, auditCondition(ctx, m.AuditLogger, 0))
	if err := c.Status().Update(ctx, app); err != nil {
		t.Fatal(err)
	}
	loki.HideMetrics()
	m.check(ctx)
	if err := c.Get(ctx, client.ObjectKeyFromObject(app), app); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(app.Status.Conditions, conditionAuditReady)
	if cond.Status != metav1.ConditionTrue || !strings.Contains(cond.Message, "doesn't say whether it could write") {
		t.Errorf("got %s %q", cond.Status, cond.Message)
	}
}

// What people have to do depends on why nothing is written, and that can change while nothing is written.
func TestAuditMonitorSaysTheReasonOfNow(t *testing.T) {
	ctx, loki := context.Background(), lokitest.New(t)
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	cluster.Status.Conditions = []metav1.Condition{{Type: conditionAuditReady, Status: metav1.ConditionFalse, Reason: string(audit.StateUnavailable),
		Message: "Audit events can't be stored, so changes wait: the volume of the audit log has less than 512 MiB left"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(cluster).WithObjects(cluster,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(c, audit.NewLokiLogger(loki.URL))
	if err := logger.Log(ctx, audit.Event{Action: "Before"}); err != nil {
		t.Fatal(err)
	}
	loki.Fill(true)
	_ = logger.Log(ctx, audit.Event{Action: "Lost"}) // From now on it waits for a checkpoint of Loki.
	(&AuditMonitor{Client: c, APIReader: c, AuditLogger: logger}).check(ctx)
	if err := c.Get(ctx, client.ObjectKeyFromObject(cluster), cluster); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(cluster.Status.Conditions, conditionAuditReady); cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "the disk of Loki is full, or was") {
		t.Errorf("got %s %q", cond.Status, cond.Message)
	}
}

// From 80 percent on the ChoCluster says that the audit log fills up. Who looks after an application may not read that, and an
// "essential" one has no check for it. It said nothing until everything waited.
func TestAuditMonitorSaysThatTheLogFillsUp(t *testing.T) {
	ctx, loki := t.Context(), lokitest.New(t)
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(app, cluster).WithObjects(app, cluster,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	m := &AuditMonitor{Client: c, APIReader: c, AuditLogger: audit.NewChainLogger(c, audit.NewLokiLogger(loki.URL))}
	for _, step := range []struct {
		status        metav1.ConditionStatus
		message, want string
	}{
		{metav1.ConditionTrue, "79%", ""},
		{metav1.ConditionFalse, "80%", "80%"},
		{metav1.ConditionFalse, "81%", "81%"},
		{metav1.ConditionUnknown, "nobody knows", ""},
	} {
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{Type: choristerv1alpha1.AuditLogHasRoom, Status: step.status, Reason: "r", Message: step.message})
		if err := c.Status().Update(ctx, cluster); err != nil {
			t.Fatal(err)
		}
		m.check(ctx)
		if err := c.Get(ctx, client.ObjectKeyFromObject(app), app); err != nil {
			t.Fatal(err)
		}
		got := ""
		if said := meta.FindStatusCondition(app.Status.Conditions, choristerv1alpha1.AuditLogHasRoom); said != nil {
			got = said.Message
		}
		if got != step.want {
			t.Errorf("at %s the application says %q, want %q", step.message, got, step.want)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(cluster), cluster); err != nil {
			t.Fatal(err)
		}
	}
}

// An object can have several events, and everybody waits behind each time that some go into the log.
func TestEventsOfOneObjectGoTogether(t *testing.T) {
	ctx, loki := context.Background(), lokitest.New(t)
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "default"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(app).WithObjects(app,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	pushes := 0
	front := lokitest.Behind(t, loki, func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/push") {
			pushes++
		}
		return false
	})
	logger := audit.NewChainLogger(c, audit.NewLokiLogger(front))
	if err := writeAudit(ctx, c, logger, app, audit.Event{ID: "1", Action: "a"}, audit.Event{ID: "2", Action: "b"}, audit.Event{ID: "3", Action: "c"}); err != nil {
		t.Fatal(err)
	}
	said := ""
	for _, text := range loki.Texts() {
		said += eventIn(text).Action
	}
	if pushes != 1 || said != "abc" {
		t.Errorf("got %s in %d pushes, want abc in one", said, pushes)
	}
}
