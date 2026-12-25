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
	"slices"
	"strings"

	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

func newUninstallCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Take chorister out of the cluster",
		Long: `Deletes what "chorister setup" installed, and the ChoCluster. Without --confirm it only shows what
that would be.

It refuses while there is an application, a sandbox or anything else declared, because that would go
with the kinds of chorister. It lists what is there; delete it first.

The namespaces of chorister and of its monitoring stay, because the audit log is there and somebody
may have to show it later. It prints how to delete them.`,
		Example: `  chorister uninstall
  chorister uninstall --confirm`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			i, err := newInstaller(cmd)
			if err != nil {
				return err
			}
			confirm, _ := cmd.Flags().GetBool("confirm")
			return i.uninstall(cmd.Context(), confirm)
		},
	}
	cmd.Flags().Bool("confirm", false, "Really delete it")
	return cmd
}

func (i *installer) uninstall(ctx context.Context, confirm bool) error {
	inUse, err := i.declared(ctx)
	if err != nil {
		return err
	}
	if len(inUse) > 0 {
		for _, object := range inUse {
			i.say("  %s", describe(object))
		}
		if allGoing(inUse) {
			return errors.New("the above is being deleted already, and chorister sees to it that it goes in the right order. " +
				"Nothing was changed. Wait until it is gone, then try again. That takes as long as its pods take to stop:\n" +
				"kubectl get namespaces -l chorister.dev/application")
		}
		return errors.New("chorister is in use: deleting it would delete the above too, and what runs for it. " +
			"Nothing was changed. What deletes them:\n" +
			"chorister admin app delete <app> --confirm\n" +
			"And what names no application that is there:\n" +
			"kubectl delete chosandboxes,chodomainmemberships,chopromotionrequests --all -n cho-system")
	}
	cluster, err := i.cluster(ctx)
	if err != nil {
		return err
	}
	old, err := i.leftOver(ctx)
	if err != nil {
		return err
	}
	var installed []client.Object
	for _, object := range append(append(madeByController(), old...), toObjects(i.objects)...) {
		if object.GetObjectKind().GroupVersionKind().Kind == "Namespace" {
			continue
		}
		there, err := i.exists(ctx, object)
		if err != nil {
			return err
		}
		if there {
			installed = append(installed, object)
		}
	}
	// The controller first, the kinds after everything that is about them.
	slices.Reverse(installed)

	if !confirm {
		i.say("This would be deleted:")
		if cluster != nil {
			i.say("  ChoCluster %s", cluster.Name)
		}
		for _, object := range installed {
			i.say("  %s", describe(object))
		}
		return errors.New("nothing was changed. To delete the above, run it again with --confirm")
	}

	if err := i.deleteCluster(ctx, cluster); err != nil {
		return err
	}
	for _, object := range installed {
		err := until(ctx, waitForUninstall, func(ctx context.Context) (string, error) {
			err := i.Delete(ctx, object)
			// The rule that protects the kinds is gone, but holds for a moment longer.
			if apierrors.IsForbidden(err) && object.GetObjectKind().GroupVersionKind() == admission.SchemaKind {
				return err.Error(), nil
			}
			return "", client.IgnoreNotFound(err)
		})
		if err != nil {
			return fmt.Errorf("delete %s: %w", describe(object), err)
		}
		i.say("deleted %s", describe(object))
	}
	err = until(ctx, waitForUninstall, func(ctx context.Context) (string, error) {
		for _, object := range installed {
			if there, err := i.exists(ctx, object); there || err != nil {
				return describe(object) + " is still there", err
			}
		}
		return "", nil
	})
	if err != nil {
		return fmt.Errorf("chorister isn't gone completely, %w", err)
	}

	if cluster == nil {
		cluster = &choristerv1alpha1.ChoCluster{}
	}
	kept := []string{controlPlaneNamespace, audit.MonitoringNamespace(cluster)}
	i.say("chorister is gone. The namespaces %s stay, with the audit log and the Loki that has it.",
		strings.Join(kept, " and "))
	i.say("If nobody needs the audit log any more: kubectl delete namespace %s", strings.Join(kept, " "))
	return nil
}

// allGoing says whether all of this is being deleted, itself or with its namespace.
func allGoing(objects []client.Object) bool {
	namespaces := map[string]bool{}
	for _, o := range objects {
		if o.GetNamespace() == "" && !o.GetDeletionTimestamp().IsZero() {
			namespaces[o.GetName()] = true // The only kind here without a namespace.
		}
	}
	return !slices.ContainsFunc(objects, func(o client.Object) bool {
		return o.GetDeletionTimestamp().IsZero() && !namespaces[o.GetNamespace()]
	})
}

// deleteCluster deletes the ChoCluster while the controller still runs, because that writes
// the end of it into the audit log.
func (i *installer) deleteCluster(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	if cluster == nil {
		return nil
	}
	anyway := "Repair chorister and try again: chorister admin cluster status, chorister setup. " +
		"Or delete it without a record:\n" +
		"kubectl delete validatingwebhookconfiguration chorister-validating-webhook-configuration\n" +
		"kubectl delete mutatingwebhookconfiguration chorister-mutating-webhook-configuration\n" +
		"kubectl delete chocluster " + cluster.Name + " --wait=false\n" +
		`kubectl patch chocluster ` + cluster.Name + ` --type merge --patch '{"metadata":{"finalizers":null}}'`
	if err := i.Delete(ctx, cluster); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("delete the ChoCluster %s: %w. %s", cluster.Name, err, anyway)
	}
	err := until(ctx, waitForUninstall, func(ctx context.Context) (string, error) {
		now, err := i.cluster(ctx)
		if err != nil || now == nil {
			return "", err
		}
		if ready := meta.FindStatusCondition(now.Status.Conditions, "AuditReady"); ready != nil {
			return ready.Message, nil
		}
		return "the controller doesn't answer", nil
	})
	if err != nil {
		return fmt.Errorf("the controller doesn't write the end of the ChoCluster %s into the audit log, %w. %s",
			cluster.Name, err, anyway)
	}
	i.say("deleted ChoCluster %s", cluster.Name)
	return nil
}

// declared returns every object of chorister's kinds but the ChoCluster, and the namespaces of
// applications.
func (i *installer) declared(ctx context.Context) ([]client.Object, error) {
	var found []client.Object
	namespaces := &corev1.NamespaceList{}
	if err := i.List(ctx, namespaces, client.HasLabels{"chorister.dev/application"}); err != nil {
		return nil, fmt.Errorf("look for namespaces of applications: %w", err)
	}
	for n := range namespaces.Items {
		namespaces.Items[n].SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Namespace"))
		found = append(found, &namespaces.Items[n])
	}
	// The kinds that the cluster has: they can be others than those of this version.
	kinds := &unstructured.UnstructuredList{}
	kinds.SetAPIVersion("apiextensions.k8s.io/v1")
	kinds.SetKind("CustomResourceDefinitionList")
	if err := i.List(ctx, kinds); err != nil {
		return nil, fmt.Errorf("read the kinds in the cluster: %w", err)
	}
	for _, definition := range kinds.Items {
		group, _, _ := unstructured.NestedString(definition.Object, "spec", "group")
		kind, _, _ := unstructured.NestedString(definition.Object, "spec", "names", "kind")
		versions, _, _ := unstructured.NestedSlice(definition.Object, "spec", "versions")
		if group != choristerv1alpha1.GroupVersion.Group || kind == "ChoCluster" {
			continue
		}
		at := slices.IndexFunc(versions, func(item any) bool {
			version, _ := item.(map[string]any)
			return version["storage"] == true
		})
		if at < 0 {
			continue
		}
		name, _ := versions[at].(map[string]any)["name"].(string)
		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(schema.GroupVersionKind{Group: group, Version: name, Kind: kind + "List"})
		if err := i.List(ctx, list); err != nil {
			return nil, fmt.Errorf("look for a %s: %w", kind, err)
		}
		for n := range list.Items {
			list.Items[n].SetGroupVersionKind(schema.GroupVersionKind{Group: group, Version: name, Kind: kind})
			found = append(found, &list.Items[n])
		}
	}
	return found, nil
}

func (i *installer) exists(ctx context.Context, object client.Object) (bool, error) {
	have := &metav1.PartialObjectMetadata{}
	have.SetGroupVersionKind(object.GetObjectKind().GroupVersionKind())
	err := i.Get(ctx, client.ObjectKeyFromObject(object), have)
	if client.IgnoreNotFound(err) != nil {
		return false, fmt.Errorf("look for %s: %w", describe(object), err)
	}
	return err == nil, nil
}

// madeByController returns what the controller made in its own namespace and nobody needs
// without it.
func madeByController() []client.Object {
	wanted := []struct{ version, kind, name string }{
		{"v1", "Secret", webhookcert.SecretName}, {"batch/v1", "CronJob", "kube-bench"},
	}
	objects := make([]client.Object, 0, len(wanted))
	for _, o := range wanted {
		object := &unstructured.Unstructured{}
		object.SetAPIVersion(o.version)
		object.SetKind(o.kind)
		object.SetNamespace(controlPlaneNamespace)
		object.SetName(o.name)
		objects = append(objects, object)
	}
	return objects
}

func toObjects(in []*unstructured.Unstructured) []client.Object {
	out := make([]client.Object, len(in))
	for n := range in {
		out[n] = in[n]
	}
	return out
}
