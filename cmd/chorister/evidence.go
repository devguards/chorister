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
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/evidence"
	"github.com/chorister-dev/chorister/internal/query"
)

func newAdminEvidenceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "evidence",
		Short: "Collect evidence for an auditor, and check it",
		Long:  `Collect what an auditor asks for in one file, and check such a file.`,
	}
	cmd.AddCommand(newAdminEvidenceCollectCmd(), newAdminEvidenceVerifyCmd())
	return cmd
}

func newAdminEvidenceCollectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "collect",
		Short: "Collect the evidence about an application in one dated bundle",
		Long: `Writes a bundle for somebody who has no access to the cluster: who can reach what, the network
policies, promotions with who approved them, memberships, image scans, compliance checks and the audit log of the
period. SUMMARY.html says in words what is in there. It starts with what is wrong and what could not be checked, and it
opens in any browser, without a network. SUMMARY.md is the same as plain text.
manifest.json has a checksum of every file. The command prints the checksum of the manifest: give it to the auditor in
another way than the bundle.

--since is about the audit log only. Everything else is as it is now.

What can't be read is named in the summary and in the manifest, with the reason. The bundle is written all the
same, and the command fails, unless --allow-partial says that this is fine. A finding is not a failure of this
command.

The bundle holds personal data: who asked, who approved, who has access. The audit log in it is that of the
whole cluster, also with the events of other applications, because its chain can't be checked otherwise. Secrets
are never read, and *** stands in the place of other values that may be secret, such as environment variables.

For an application that was deleted, the bundle is made from the audit log alone: who deleted it, what happened, who
approved changes and who had access. Nothing else can be shown any more, and the bundle says so. The period has to
begin before the deletion. If somebody took the application away past chorister, the bundle says between which times;
chorister notices that itself within a minute, as long as it runs. If there is a new application with the same name,
--deletion with the number of the event ApplicationDeleted or ApplicationGone collects the old one. The summary of the
new one has that number.

--sign-key signs the manifest with an Ed25519 key, so that an auditor who has the public key can tell who made
it.

This also works after "chorister uninstall", as long as nobody deletes the namespaces with the audit log and its
end. Nothing in the cluster says then where Loki is, so give --loki-url.

The audit log is read from Loki. See "chorister admin audit" for how to say where that is.`,
		Example: `  chorister admin evidence collect --app myproduct
  chorister admin evidence collect --app myproduct --since 1y --output audit-2026.tar.gz`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			name, _ := cmd.Flags().GetString("app")
			if name == "" {
				return fmt.Errorf("--app is required")
			}
			since, err := auditSince(cmd)
			if err != nil {
				return err
			}
			var key ed25519.PrivateKey // read first, so that a wrong path costs no time
			if path, _ := cmd.Flags().GetString("sign-key"); path != "" {
				if key, err = readKey(path, evidence.PrivateKey); err != nil {
					return fmt.Errorf("--sign-key: %w", err)
				}
			}
			c, err := getClient(cmd)
			if err != nil {
				return err
			}
			q := query.NewQuerier(c)
			q.Progress = progress(cmd)
			deletion, _ := cmd.Flags().GetUint64("deletion")
			app, err := q.GetApplication(cmd.Context(), name)
			deleted := deletion > 0 || notKnown(err)
			if err != nil && !notKnown(err) {
				return err
			}
			collector, err := currentUsername(cmd)
			if err != nil {
				return err
			}
			now := time.Now()
			output, _ := cmd.Flags().GetString("output")
			if output == "" {
				output = fmt.Sprintf("evidence-%s-%s.tar.gz", name, now.UTC().Format("20060102T150405Z"))
			}

			clientset, err := getKubeClientset(cmd)
			if err != nil {
				return err
			}
			request := evidence.Request{
				App: app, Collector: collector, Tool: version, Now: now, Since: since, AgentLogs: agentLogs(clientset),
				AuditLog: func(ctx context.Context) (*audit.Excerpt, error) {
					lokiURL, err := auditLokiURL(cmd, q)
					if err != nil {
						return nil, err
					}
					return q.ReadAuditLog(ctx, lokiURL, since, evidence.Beginnings()...)
				},
			}
			var bundle *evidence.Bundle
			if deleted {
				bundle, err = evidence.CollectDeleted(cmd.Context(), c, request, name, deletion)
			} else {
				bundle, err = evidence.Collect(cmd.Context(), c, request)
			}
			if err != nil {
				return err
			}
			if key != nil {
				bundle.Sign(key)
			}
			if err := bundle.Write(output); err != nil {
				return fmt.Errorf("write the bundle: %w", err)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Wrote %s\nDigest: %s\n", output, bundle.Digest())
			_, _ = fmt.Fprintln(out, "It holds personal data. "+
				"Give the digest to the auditor in another way than the bundle, so that they can compare.")
			if deleted {
				_, _ = fmt.Fprintf(out, "The application was deleted %s. The bundle has only what the audit log says about it.\n",
					safeText(bundle.Manifest.Deleted.String()))
				return nil // What is missing can't be collected any more.
			}
			if missing := bundle.Manifest.Missing; len(missing) > 0 {
				for _, m := range missing {
					cmd.PrintErrf("%s is missing: %s\n", m.File, safeText(m.Reason))
				}
				if partial, _ := cmd.Flags().GetBool("allow-partial"); !partial {
					return fmt.Errorf("the bundle is not complete, %d file(s) could not be collected. "+
						"Use --allow-partial if that is fine", len(missing))
				}
			}
			return nil
		},
	}
	cmd.Flags().String("app", "", "Application name (required)")
	cmd.Flags().String("since", "90d", "How far back the audit log goes (e.g. 90d, 1y)")
	cmd.Flags().Uint64("deletion", 0,
		"Number of the event ApplicationDeleted or ApplicationGone of an application with this name, "+
			"to collect what the audit log has about it")
	cmd.Flags().StringP("output", "o", "", "New file (.tar.gz) or directory (default evidence-APP-TIME.tar.gz)")
	cmd.Flags().String("sign-key", "", "File with an Ed25519 private key (PEM) to sign the bundle with")
	cmd.Flags().Bool("allow-partial", false, "Don't fail if something could not be collected")
	addLokiFlag(cmd)
	return cmd
}

func readKey[K any](path string, parse func([]byte) (K, error)) (key K, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return key, err
	}
	return parse(data)
}

func newAdminEvidenceVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify BUNDLE",
		Short: "Check a bundle without the cluster and without trusting who sent it",
		Long: `Checks a bundle that "chorister admin evidence collect" made, an archive or a directory. It asks
nobody: no cluster, no network. It fails if a file was changed, added, removed or swapped, if the summary says
something else than the other files, or if the audit log has a gap or a changed event.

Everybody who can write files can make a bundle that fits together. To know that this is the one that was collected,
ask whoever collected it for the digest that the command printed, or for their public key, in another way than
the one the bundle came, and give it here. Without either the result is "Unverified" and the command fails, unless
--allow-unknown-origin says that you only want to know whether the files fit together. The output says what was
shown and what was not.

It also fails if the bundle says that something could not be collected, unless --allow-partial accepts that.
A bundle about an application that was deleted has only the audit log. It passes if that log shows the deletion. If
the log also has a newer application with the same name, it fails without --allow-partial.
With --accept-expired it accepts that the oldest events are missing because of Loki's retention.`,
		Example: `  chorister admin evidence verify myproduct.tar.gz --digest sha256:5c4c...
  chorister admin evidence verify myproduct.tar.gz --public-key collector.pub`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			trust := evidence.Trust{}
			trust.Digest, _ = cmd.Flags().GetString("digest")
			if cmd.Flags().Changed("digest") && trust.Digest == "" {
				return fmt.Errorf("--digest is empty")
			}
			trust.AllowPartial, _ = cmd.Flags().GetBool("allow-partial")
			trust.AcceptExpired, _ = cmd.Flags().GetBool("accept-expired")
			if cmd.Flags().Changed("public-key") {
				path, _ := cmd.Flags().GetString("public-key")
				var err error
				if trust.Key, err = readKey(path, evidence.PublicKey); err != nil {
					return fmt.Errorf("--public-key: %w", err)
				}
			}
			files, err := evidence.Read(args[0])
			if err != nil {
				return err
			}
			result := evidence.Verify(files, trust)
			allowed, _ := cmd.Flags().GetBool("allow-unknown-origin")
			printVerified(cmd.OutOrStdout(), result, allowed)
			if n := len(result.Problems); n > 0 {
				return fmt.Errorf("the bundle did not pass: %d problem(s)", n)
			}
			if result.UnknownOrigin && !allowed {
				return fmt.Errorf("unverified: nobody knows who made this bundle. Give --digest or --public-key, " +
					"or --allow-unknown-origin if you only want to know whether the files fit together")
			}
			return nil
		},
	}
	cmd.Flags().String("digest", "", "The digest that collect printed")
	cmd.Flags().String("public-key", "", "File with the Ed25519 public key (PEM) of whoever signed the bundle")
	cmd.Flags().Bool("allow-unknown-origin", false,
		"Only check that the files fit together. Anybody may have made the bundle")
	cmd.Flags().Bool("allow-partial", false, "Accept that something could not be collected")
	cmd.Flags().Bool("accept-expired", false,
		"Accept that the oldest events are missing, because Loki's retention removed them")
	return cmd
}

func printVerified(w io.Writer, r *evidence.Result, unknownOriginAllowed bool) {
	if m := r.Manifest; m != nil {
		_, _ = fmt.Fprintf(w, "Evidence about %s, collected at %s by %s from cluster %s.\n", safeText(m.Application),
			m.CollectedAt.UTC().Format("2006-01-02 15:04:05 UTC"), safeText(m.CollectedBy), safeText(m.Cluster))
	}
	if r.Digest != "" {
		_, _ = fmt.Fprintf(w, "Digest: %s\n", r.Digest)
	}
	section := func(title string, lines []string) {
		_, _ = fmt.Fprintf(w, "\n%s\n", title)
		for _, line := range lines {
			_, _ = fmt.Fprintf(w, "  - %s\n", safeText(line))
		}
	}
	if len(r.Problems) > 0 {
		section("DID NOT PASS. Don't rely on this bundle:", r.Problems)
		return
	}
	switch {
	case !r.UnknownOrigin:
		section("Passed. This shows:", r.Shown)
	case unknownOriginAllowed:
		section("The files fit together. Nobody knows who made this bundle. This shows:", r.Shown)
	default:
		section("UNVERIFIED: nobody knows who made this bundle. The files fit together, which shows:", r.Shown)
	}
	section("It does not show:", r.NotShown)
	_, _ = fmt.Fprintln(w, "\nWhat is wrong in the cluster is at the top of SUMMARY.html: this only checks the bundle.")
}
