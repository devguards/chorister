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

// Package web provides the chorister web UI HTTP server.
package web

import (
	"fmt"
	"net/http"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/web/pages"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const controlPlaneNamespace = "cho-system"

// Server is the chorister web UI HTTP server. It reuses internal/query for
// data retrieval and delegates mutations to the K8s API directly (same as CLI).
type Server struct {
	client      client.Client
	querier     *query.Querier
	mux         *http.ServeMux
	defaultUser string // identity used for web-initiated approvals
}

// NewServer creates a new Server using the provided Kubernetes client.
// defaultUser is recorded as the approver identity when no auth is configured.
func NewServer(c client.Client, defaultUser string) *Server {
	if defaultUser == "" {
		defaultUser = "web-user"
	}
	s := &Server{
		client:      c,
		querier:     query.NewQuerier(c),
		mux:         http.NewServeMux(),
		defaultUser: defaultUser,
	}
	s.routes()
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Index
	s.mux.HandleFunc("GET /{$}", s.handleIndex)

	// Applications
	s.mux.HandleFunc("GET /apps", s.handleApps)
	s.mux.HandleFunc("GET /apps/{name}", s.handleAppDetail)

	// Sandboxes
	s.mux.HandleFunc("GET /sandboxes", s.handleSandboxes)

	// Promotions
	s.mux.HandleFunc("GET /promotions", s.handlePromotions)
	s.mux.HandleFunc("POST /promotions/{name}/approve", s.handlePromotionApprove)
	s.mux.HandleFunc("POST /promotions/{name}/reject", s.handlePromotionReject)

	// Members
	s.mux.HandleFunc("GET /members", s.handleMembers)

	// Vulnerability reports
	s.mux.HandleFunc("GET /vulns", s.handleVulns)

	// Live events
	s.mux.HandleFunc("GET /events", s.handleEventsPage)

	// SSE stream (consumed by /events page)
	s.mux.HandleFunc("GET /api/events", s.handleSSE)
}

// ─── Page handlers ───────────────────────────────────────────────────────────

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/apps", http.StatusTemporaryRedirect)
}

func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) {
	apps, err := s.querier.ListApplications(r.Context())
	if err != nil {
		apps = nil
	}
	html(w)
	_ = pages.AppsPage(apps, err).Render(r.Context(), w)
}

func (s *Server) handleAppDetail(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	app, err := s.querier.GetApplication(r.Context(), name)
	if err != nil {
		failed(w, fmt.Sprintf("application %q", name), err)
		return
	}
	domains, _ := s.querier.ListDomainsByApp(r.Context(), name)
	html(w)
	_ = pages.AppDetailPage(app, domains).Render(r.Context(), w)
}

func (s *Server) handleSandboxes(w http.ResponseWriter, r *http.Request) {
	app := r.URL.Query().Get("app")
	sandboxes, err := s.querier.ListAllSandboxes(r.Context(), app)
	if err != nil {
		sandboxes = nil
	}
	html(w)
	_ = pages.SandboxesPage(sandboxes, app, err).Render(r.Context(), w)
}

func (s *Server) handlePromotions(w http.ResponseWriter, r *http.Request) {
	filters := query.PromotionFilter{
		App:    r.URL.Query().Get("app"),
		Domain: r.URL.Query().Get("domain"),
		Status: r.URL.Query().Get("status"),
	}
	promotions, err := s.querier.ListPromotionRequests(r.Context(), filters)
	if err != nil {
		promotions = nil
	}
	html(w)
	_ = pages.PromotionsPage(promotions, filters, err).Render(r.Context(), w)
}

// promotion returns the promotion request with a name. If it can't, it answers why and returns nil.
func (s *Server) promotion(w http.ResponseWriter, r *http.Request, name string) *choristerv1alpha1.ChoPromotionRequest {
	pr := &choristerv1alpha1.ChoPromotionRequest{}
	home, err := s.querier.HomeOfRequest(r.Context(), name)
	if err == nil {
		err = s.client.Get(r.Context(), types.NamespacedName{Name: name, Namespace: home}, pr)
	}
	switch {
	case apierrors.IsForbidden(err):
		http.Error(w, approval.NoRight(name, home, s.defaultUser).Error(), http.StatusForbidden)
	case err != nil:
		failed(w, "promotion request", err)
	default:
		return pr
	}
	return nil
}

func (s *Server) handlePromotionApprove(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")

	// Identity comes from the credential the server was started with —
	// never from the form, which any page visitor could set.
	approver := s.defaultUser

	pr := s.promotion(w, r, name)
	if pr == nil {
		return
	}
	approve := func() error {
		_, err := approval.Approve(r.Context(), s.client, pr, approver, time.Now())
		return err
	}
	if err := approve(); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := approval.Save(r.Context(), s.client, pr, approve); err != nil {
		failed(w, "update promotion request", err)
		return
	}
	http.Redirect(w, r, "/promotions", http.StatusSeeOther)
}

func (s *Server) handlePromotionReject(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")

	pr := s.promotion(w, r, name)
	if pr == nil {
		return
	}

	// Like an approver, a rejecter is the user the server was started as.
	reject := func() error {
		return approval.Reject(r.Context(), s.client, pr, s.defaultUser, "web UI", time.Now())
	}
	if err := reject(); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := approval.Save(r.Context(), s.client, pr, reject); err != nil {
		failed(w, "update promotion request", err)
		return
	}
	http.Redirect(w, r, "/promotions", http.StatusSeeOther)
}

func (s *Server) handleMembers(w http.ResponseWriter, r *http.Request) {
	filters := query.MemberFilter{
		App:            r.URL.Query().Get("app"),
		Domain:         r.URL.Query().Get("domain"),
		IncludeExpired: r.URL.Query().Get("include_expired") == "true",
	}
	members, err := s.querier.ListMemberships(r.Context(), filters)
	if err != nil {
		members = nil
	}
	html(w)
	_ = pages.MembersPage(members, err).Render(r.Context(), w)
}

func (s *Server) handleVulns(w http.ResponseWriter, r *http.Request) {
	filters := query.VulnFilter{
		App:    r.URL.Query().Get("app"),
		Domain: r.URL.Query().Get("domain"),
	}
	vulns, err := s.querier.ListVulnerabilityReports(r.Context(), filters)
	if err != nil {
		vulns = nil
	}
	html(w)
	_ = pages.VulnsPage(vulns, err).Render(r.Context(), w)
}

func (s *Server) handleEventsPage(w http.ResponseWriter, r *http.Request) {
	// Render with last 50 events for the initial load; live updates come via SSE.
	events, _ := s.querier.ListChoristerEvents(r.Context(), controlPlaneNamespace, time.Hour, 50)
	html(w)
	_ = pages.EventsPage(events).Render(r.Context(), w)
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

// failed answers with err, which came of what. Only what isn't there is "not found": who may not look, or got
// no answer, would search for the wrong thing.
func failed(w http.ResponseWriter, what string, err error) {
	code := http.StatusInternalServerError
	switch {
	case apierrors.IsNotFound(err):
		what, code = what+" not found", http.StatusNotFound
	case apierrors.IsForbidden(err): // also when the webhook refuses
		code = http.StatusForbidden
	}
	http.Error(w, fmt.Sprintf("%s: %v", what, err), code)
}

// html sets the Content-Type header for HTML responses.
func html(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
}
