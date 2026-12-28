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

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/chorister-dev/chorister/internal/web"
)

const defaultServeAddr = "127.0.0.1:8080"

// newServeCmd hosts the web dashboard with the caller's own cluster credentials.
func newServeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Show applications, requests and changes in your browser",
		Long: `Hosts the chorister web dashboard on a loopback address.

The dashboard acts with your kubeconfig credentials: anyone who can reach the port can approve promotions as you.
It therefore refuses to listen on anything but a loopback address.`,
		Example: `  chorister serve
  chorister serve --addr 127.0.0.1:9000`,
		RunE: func(cmd *cobra.Command, args []string) error {
			addr, _ := cmd.Flags().GetString("addr")
			if err := requireLoopback(addr); err != nil {
				return err
			}
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			user, err := currentUsername(cmd)
			if err != nil {
				return err
			}

			listener, err := net.Listen("tcp", addr)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", addr, err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Serving dashboard at http://%s as %s\n", listener.Addr(), user)
			return serveUntilDone(cmd.Context(), listener, dashboardHandler(web.NewServer(c, user)))
		},
	}
	cmd.Flags().String("addr", defaultServeAddr, "Loopback address to listen on")
	return cmd
}

// requireLoopback rejects listen addresses reachable from other machines.
func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--addr: %w", err)
	}
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("--addr %q is not a loopback address: the dashboard acts with your credentials and has no login of its own", addr)
}

// dashboardHandler guards the dashboard against other web pages open in the
// same browser: cross-origin form posts, and DNS names rebound to loopback.
func dashboardHandler(next http.Handler) http.Handler {
	sameOrigin := http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		if requireLoopback(net.JoinHostPort(host, "0")) != nil {
			http.Error(w, "dashboard is only served on a loopback host", http.StatusForbidden)
			return
		}
		sameOrigin.ServeHTTP(w, r)
	})
}

// serveUntilDone serves until ctx is cancelled, then shuts down.
func serveUntilDone(ctx context.Context, listener net.Listener, handler http.Handler) error {
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
