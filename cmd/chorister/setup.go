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
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/discovery"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/kubeversion"
	"github.com/chorister-dev/chorister/internal/requirements"
)

const (
	// setupManager is the name under which the API server notes which fields setup wrote.
	setupManager   = "chorister-setup"
	controllerName = "chorister-controller-manager"
)

// How long setup waits. Tests wait less.
var (
	setupPoll        = 2 * time.Second
	waitForKinds     = time.Minute
	waitForRollout   = 3 * time.Minute
	waitForWebhooks  = time.Minute
	waitForAuditLog  = 2 * time.Minute
	waitForUninstall = time.Minute
)

func newSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Install or update chorister in the cluster",
		Long: `Installs everything that belongs to chorister: its kinds, rights, admission rules, webhooks and
the controller in the namespace cho-system. All of it but the image of the controller is in this
program. Then it creates the ChoCluster "default" if there is none, with the DNS servers and the
domain that this cluster uses, and waits until the controller runs and the audit log takes events.

It first looks whether you have the rights and whether the cluster has what chorister needs, such as
Cilium and Kubernetes ` + kubeversion.Oldest + ` or later,
and changes nothing if not. It doesn't install those things itself, but prints how to.

Running it again changes nothing. A newer version updates what is there. It doesn't change what
people configured: a ChoCluster that exists, and of the controller's Deployment the image, the
number of replicas, and the arguments, environment and resources that somebody else set.`,
		Example: `  chorister setup --image registry.example.com/chorister:v0.1.0
  chorister setup --dry-run --image registry.example.com/chorister:v0.1.0
  chorister setup    # again, with the image that is there`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			i, err := newInstaller(cmd)
			if err != nil {
				return err
			}
			i.dryRun, _ = cmd.Flags().GetBool("dry-run")
			i.force, _ = cmd.Flags().GetBool("force")
			i.image, _ = cmd.Flags().GetString("image")
			return i.setup(cmd.Context())
		},
	}
	cmd.Flags().Bool("dry-run", false, "Do the same checks and print what would change")
	cmd.Flags().String("image", "", "Image of the controller. Default: the one that is in the cluster")
	cmd.Flags().Bool("force", false, "Put the controller's Deployment back to what chorister ships, except for the image")
	return cmd
}

type installer struct {
	client.Client
	version       discovery.ServerVersionInterface
	agentLogs     *access.AgentLogs
	nodeConfig    func(ctx context.Context, node string) ([]byte, error)
	out           io.Writer
	objects       []*unstructured.Unstructured // in the order in which they are made
	image         string
	dns           *choristerv1alpha1.DNSSpec // for a new ChoCluster, nil if it is as usual
	dryRun, force bool
}

func newInstaller(cmd *cobra.Command) (*installer, error) {
	c, err := getClient(cmd)
	if err != nil {
		return nil, err
	}
	user, err := currentUsername(cmd)
	if err != nil {
		return nil, err
	}
	kube, err := getKubeClientset(cmd)
	if err != nil {
		return nil, err
	}
	i := &installer{Client: c, version: kube.Discovery(), agentLogs: agentLogs(kube), nodeConfig: nodeConfig(kube),
		out: cmd.OutOrStdout()}
	if where, err := loadConfig(cmd); err == nil {
		i.say("Cluster %s, as %s", where.Host, user)
	}
	if err := i.checkRights(cmd.Context(), user); err != nil {
		return nil, err
	}
	if i.objects, err = config.Objects(); err != nil {
		return nil, err
	}
	// Everything else needs the namespace and the kinds. The controller needs its rights and
	// the webhook configurations, which it fills in when it starts.
	order := map[string]int{"Namespace": -2, "CustomResourceDefinition": -1, "Deployment": 1}
	slices.SortStableFunc(i.objects, func(a, b *unstructured.Unstructured) int {
		return cmp.Compare(order[a.GetKind()], order[b.GetKind()])
	})
	return i, nil
}

func (i *installer) say(format string, args ...any) {
	_, _ = fmt.Fprintln(i.out, safeText(fmt.Sprintf(format, args...)))
}

// checkRights asks for all rights: who gives a controller rights must have them, and
// chorister's controller gives people the roles "admin" and "edit".
func (i *installer) checkRights(ctx context.Context, user string) error {
	review := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{
		ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "*", Group: "*", Resource: "*"},
	}}
	if err := i.Create(ctx, review); err != nil {
		return fmt.Errorf("ask the cluster what you may do: %w", err)
	}
	if !review.Status.Allowed {
		return fmt.Errorf("%s isn't a cluster administrator, and this needs one, "+
			"because it gives the controller its rights. Nothing was changed. "+
			"Use a kubeconfig of somebody with the ClusterRole cluster-admin", user)
	}
	return nil
}

func (i *installer) setup(ctx context.Context) error {
	if err := kubeversion.Check(i.version); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	if err := i.checkRequirements(ctx); err != nil {
		return err
	}
	if err := i.checkDNS(ctx); err != nil {
		return err
	}
	if err := i.checkIPv6(ctx); err != nil {
		return err
	}
	if err := i.prepareController(ctx); err != nil {
		return err
	}
	if i.dryRun {
		i.say("Dry run, nothing is changed. Setup would:")
	}
	count := map[string]int{}
	for n, object := range i.objects {
		done, err := i.apply(ctx, object.DeepCopy())
		if err != nil {
			return fmt.Errorf("install %s: %w", describe(object), err)
		}
		count[done]++
		switch {
		case done == unchanged:
		case done == left:
			i.say("  %s: %s", left, describe(object))
		case i.dryRun:
			i.say("  %s %s", strings.TrimSuffix(done, "d"), describe(object))
		default:
			i.say("%s %s", done, describe(object))
		}
		const definition = "CustomResourceDefinition"
		if !i.dryRun && object.GetKind() == definition && i.objects[n+1].GetKind() != definition {
			if err := i.waitForKinds(ctx); err != nil {
				return err
			}
		}
	}
	old, err := i.leftOver(ctx)
	if err != nil {
		return err
	}
	for _, object := range old {
		i.say("Left over from another version, this one doesn't use it: %s", describe(object))
	}
	i.say("Objects: %d created, %d updated, %d unchanged", count[created], count[updated]+count[left], count[unchanged])
	if i.dryRun {
		cluster, err := i.cluster(ctx)
		if err == nil && cluster == nil {
			i.say(`Then it would create the ChoCluster "default", ` +
				"and the controller installs the monitoring stack with the audit log")
		}
		return err
	}
	if err := i.waitForController(ctx); err != nil {
		return err
	}
	if err := i.waitForRules(ctx); err != nil {
		return err
	}
	if err := i.ensureCluster(ctx); err != nil {
		return err
	}
	return i.waitForAuditLog(ctx)
}

func describe(object client.Object) string {
	name := object.GetName()
	if object.GetNamespace() != "" {
		name = object.GetNamespace() + "/" + name
	}
	return object.GetObjectKind().GroupVersionKind().Kind + " " + name
}

func (i *installer) checkRequirements(ctx context.Context) error {
	cluster, err := i.cluster(ctx)
	if err != nil {
		return err
	}
	gatewayClass := ""
	if cluster != nil {
		gatewayClass = cluster.Spec.GatewayClassName
	}
	found, err := requirements.Check(ctx, i.Client, i.agentLogs, gatewayClass)
	if err != nil {
		return fmt.Errorf("check what chorister needs: %w", err)
	}
	var stop bool
	for _, r := range found {
		if r.State == choristerv1alpha1.RequirementWorks {
			i.say("%s works", r.Name)
			continue
		}
		kind := "optional"
		if r.Required {
			kind, stop = "REQUIRED", true
		}
		i.say("%s (%s): %s", r.Name, kind, r.Message)
		for _, command := range r.Commands {
			i.say("    %s", command)
		}
	}
	if stop {
		return errors.New("the cluster doesn't have what chorister needs, see above. Nothing was changed")
	}
	return nil
}

// checkIPv6 says so if pods have IPv6 addresses, because chorister was only tried with IPv4.
// It looks at the pods that run, because the network rules are about them. Pods on the network of
// their node have its addresses, which say nothing about the others.
func (i *installer) checkIPv6(ctx context.Context) error {
	pods := &corev1.PodList{}
	if err := i.List(ctx, pods); err != nil {
		return fmt.Errorf("find out whether the cluster uses IPv6: %w", err)
	}
	var four, six bool
	for _, pod := range pods.Items {
		if pod.Spec.HostNetwork {
			continue
		}
		for _, address := range pod.Status.PodIPs {
			if ip, err := netip.ParseAddr(address.IP); err == nil {
				four, six = four || ip.Is4(), six || ip.Is6()
			}
		}
	}
	has := "only IPv6"
	switch {
	case !four && !six:
		i.say("IPv6: no pod has an address of its own yet, so setup can't tell whether pods get IPv6 addresses here. " +
			"Nobody has tried chorister with those")
		return nil
	case !six:
		return nil
	case four:
		has = "IPv4 and IPv6"
	}
	i.say("IPv6: pods have %s addresses here. Nobody has tried chorister with IPv6, so it isn't known whether only "+
		"declared links are reachable over it. The network rules name pods, namespaces and hosts, and no IPv4 addresses, "+
		"so they should hold for both. Of the monitoring stack, Alloy listens on IPv4 only. Before you rely on it, "+
		"try over IPv6 what should be closed", has)
	return nil
}

// cluster returns the ChoCluster, or nil if there is none.
func (i *installer) cluster(ctx context.Context) (*choristerv1alpha1.ChoCluster, error) {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := i.List(ctx, clusters); err != nil && !meta.IsNoMatchError(err) && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("read the ChoCluster: %w", err)
	}
	if len(clusters.Items) == 0 {
		return nil, nil
	}
	return &clusters.Items[0], nil
}

// prepareController writes into the Deployment what this cluster has already: the image, and
// what other people set. If they changed anything else, it returns an error, before setup
// changes anything.
func (i *installer) prepareController(ctx context.Context) error {
	deployment := i.objects[len(i.objects)-1]
	container := func(in *unstructured.Unstructured) map[string]any {
		containers, _, _ := unstructured.NestedSlice(in.Object, "spec", "template", "spec", "containers")
		for _, item := range containers {
			if c, ok := item.(map[string]any); ok && c["name"] == "manager" {
				return c
			}
		}
		return map[string]any{}
	}
	manager := container(deployment)
	write := func() error {
		return unstructured.SetNestedSlice(deployment.Object, []any{manager}, "spec", "template", "spec", "containers")
	}

	have := &unstructured.Unstructured{}
	have.SetGroupVersionKind(deployment.GroupVersionKind())
	err := i.Get(ctx, client.ObjectKeyFromObject(deployment), have)
	if client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("read %s: %w", describe(deployment), err)
	}
	exists := err == nil
	manager["image"] = i.image
	if i.image == "" {
		if manager["image"] = container(have)["image"]; manager["image"] == nil {
			return errors.New("there is no published image of chorister yet, so say which one to run: --image. " +
				"To build one from the repository: make docker-build IMG=<registry>/chorister:<tag>")
		}
	}
	if err := write(); err != nil || !exists || i.force {
		return err
	}

	try := func() ([]metav1.StatusCause, error) {
		err := i.Apply(ctx, client.ApplyConfigurationFromUnstructured(deployment.DeepCopy()),
			client.FieldOwner(setupManager), client.DryRunAll)
		var status apierrors.APIStatus
		if apierrors.IsConflict(err) && errors.As(err, &status) && status.Status().Details != nil {
			return status.Status().Details.Causes, nil
		}
		return nil, err
	}
	conflicts, err := try()
	if err != nil {
		return fmt.Errorf("check %s: %w", describe(deployment), err)
	}
	var foreign []string
	kept := map[string]bool{}
	for _, conflict := range conflicts {
		if conflict.Field == ".spec.replicas" {
			replicas, _, _ := unstructured.NestedInt64(have.Object, "spec", "replicas")
			if err := unstructured.SetNestedField(deployment.Object, replicas, "spec", "replicas"); err != nil {
				return err
			}
			kept["replicas"] = true
			continue
		}
		inside, ok := strings.CutPrefix(conflict.Field, `.spec.template.spec.containers[name="manager"].`)
		field, _, _ := strings.Cut(inside, ".")
		field, _, _ = strings.Cut(field, "[")
		switch {
		case ok && field == "image": // The one of --image: that is what somebody wants now.
		case ok && slices.Contains([]string{"args", "env", "resources"}, field):
			manager[field] = container(have)[field]
			kept[field] = true
		default:
			foreign = append(foreign, conflict.Field+" ("+conflict.Message+")")
		}
	}
	if len(foreign) > 0 {
		return fmt.Errorf("somebody changed %s: %s. Nothing was changed. "+
			"With --force setup puts it back, and also the arguments, environment, resources and replicas",
			describe(deployment), strings.Join(foreign, ", "))
	}
	for _, field := range []string{"replicas", "args", "env", "resources"} {
		if kept[field] {
			i.say("Somebody set the %s of %s. They stay as they are; --force puts back what chorister ships",
				field, describe(deployment))
		}
	}
	return write()
}

// What apply did, or would do.
const (
	created   = "created"
	updated   = "updated"
	unchanged = "unchanged"
	// left is for kinds and admission policies that differ from those of this version. The
	// controller puts them right, and a new one does when it starts. The API server lets nobody
	// else change the kinds (admission policy "schemas"). The policies setup could change, but
	// the controller of before would put its own back, and what somebody added to a list would stay.
	left = "left to the controller"
)

// apply has the API server put together what is there and what setup wants. Fields that setup
// doesn't mention stay, such as the certificate that the controller writes into the webhooks.
func (i *installer) apply(ctx context.Context, object *unstructured.Unstructured) (string, error) {
	have := &unstructured.Unstructured{}
	have.SetGroupVersionKind(object.GroupVersionKind())
	err := i.Get(ctx, client.ObjectKeyFromObject(object), have)
	if client.IgnoreNotFound(err) != nil {
		return "", err
	}
	exists := err == nil
	if exists && slices.Contains(admission.Kinds, object.GroupVersionKind()) {
		rules, err := admission.Look(ctx, i.Client, []*unstructured.Unstructured{object})
		if err != nil {
			return "", err
		}
		if rules[0].Problem != "" {
			return left, nil
		}
	}
	options := []client.ApplyOption{client.FieldOwner(setupManager), client.ForceOwnership}
	if i.dryRun {
		// The API server can't try to make something in a namespace that isn't there.
		if !exists {
			return created, nil
		}
		options = append(options, client.DryRunAll)
	}
	if err := i.Apply(ctx, client.ApplyConfigurationFromUnstructured(object), options...); err != nil {
		if exists && object.GroupVersionKind() == admission.SchemaKind && apierrors.IsForbidden(err) {
			return left, nil
		}
		return "", err
	}
	if !exists {
		return created, nil
	}
	for _, o := range []*unstructured.Unstructured{have, object} {
		o.SetManagedFields(nil)
		o.SetResourceVersion("")
		o.SetGeneration(0)
	}
	if equality.Semantic.DeepEqual(have.Object, object.Object) {
		return unchanged, nil
	}
	return updated, nil
}

// leftOver returns what an earlier setup made and this version doesn't have.
func (i *installer) leftOver(ctx context.Context) ([]client.Object, error) {
	mine := map[string]bool{}
	for _, object := range i.objects {
		mine[describe(object)] = true
	}
	var old []client.Object
	asked := map[string]bool{}
	for _, object := range i.objects {
		kind := object.GroupVersionKind()
		if asked[kind.String()] {
			continue
		}
		asked[kind.String()] = true
		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(kind.GroupVersion().WithKind(kind.Kind + "List"))
		if err := i.List(ctx, list, client.InNamespace(object.GetNamespace())); err != nil {
			return nil, fmt.Errorf("look for what is left over: %w", err)
		}
		for n := range list.Items {
			item := &list.Items[n]
			item.SetGroupVersionKind(kind)
			if !mine[describe(item)] && slices.ContainsFunc(item.ManagedFields, func(m metav1.ManagedFieldsEntry) bool {
				return m.Manager == setupManager
			}) {
				old = append(old, item)
			}
		}
	}
	return old, nil
}

// until asks again and again. An error of ask ends it, "" means that it is done, and any
// other answer says what is still wrong.
func until(ctx context.Context, limit time.Duration, ask func(context.Context) (string, error)) error {
	var problem string
	err := wait.PollUntilContextTimeout(ctx, setupPoll, limit, true, func(ctx context.Context) (bool, error) {
		now, err := ask(ctx)
		if err != nil && ctx.Err() == nil {
			return false, err
		}
		if err == nil {
			problem = now
		}
		return err == nil && now == "", nil
	})
	if wait.Interrupted(err) && ctx.Err() == nil {
		return fmt.Errorf("not after %s: %s", limit, problem)
	}
	return err
}

func (i *installer) waitForKinds(ctx context.Context) error {
	err := until(ctx, waitForKinds, func(ctx context.Context) (string, error) {
		for _, object := range i.objects {
			if object.GetKind() != "CustomResourceDefinition" {
				continue
			}
			have := object.DeepCopy()
			if err := i.Get(ctx, client.ObjectKeyFromObject(object), have); err != nil {
				return "", err
			}
			conditions, _, _ := unstructured.NestedSlice(have.Object, "status", "conditions")
			if !slices.ContainsFunc(conditions, func(item any) bool {
				condition, _ := item.(map[string]any)
				return condition["type"] == "Established" && condition["status"] == "True"
			}) {
				return "the API server doesn't serve " + object.GetName(), nil
			}
		}
		return "", nil
	})
	if err != nil {
		return fmt.Errorf("wait for the kinds of chorister: %w", err)
	}
	return nil
}

// waitForRules waits until the controller has made its kinds and the admission policies those
// of this version. The one of before may have changed even what setup has just made.
func (i *installer) waitForRules(ctx context.Context) error {
	kinds, err := admission.Schemas()
	if err != nil {
		return err
	}
	policies, err := admission.Objects(controlPlaneNamespace)
	if err != nil {
		return err
	}
	said := false
	err = until(ctx, waitForRollout, func(ctx context.Context) (string, error) {
		rules, err := admission.Look(ctx, i.Client, slices.Concat(kinds, policies))
		if err != nil {
			return "", err
		}
		for _, rule := range rules {
			if rule.Problem == "" {
				continue
			}
			if !said {
				i.say("Waiting until the controller has updated its kinds and the admission policies")
				said = true
			}
			return rule.Problem, nil
		}
		return "", nil
	})
	if err != nil {
		return fmt.Errorf("the controller didn't update its kinds and the admission policies: %w. "+
			"The image and this program have to be of the same version", err)
	}
	return nil
}

func (i *installer) waitForController(ctx context.Context) error {
	i.say("Waiting for the controller")
	said := ""
	err := until(ctx, waitForRollout, func(ctx context.Context) (string, error) {
		d := &appsv1.Deployment{}
		if err := i.Get(ctx, client.ObjectKey{Namespace: controlPlaneNamespace, Name: controllerName}, d); err != nil {
			return "", err
		}
		want := int32(1)
		if d.Spec.Replicas != nil {
			want = *d.Spec.Replicas
		}
		if want == 0 {
			return "", fmt.Errorf("the Deployment %s/%s is scaled to 0, so chorister doesn't run", d.Namespace, d.Name)
		}
		if d.Status.ObservedGeneration >= d.Generation && d.Status.UpdatedReplicas >= want &&
			d.Status.AvailableReplicas >= want && d.Status.Replicas == d.Status.UpdatedReplicas {
			return "", nil
		}
		problem, err := i.podProblem(ctx, d.Spec.Selector)
		if err != nil {
			return "", err
		}
		if problem == "" {
			return fmt.Sprintf("%d of %d pods are ready", d.Status.AvailableReplicas, want), nil
		}
		if problem != said {
			i.say("  %s", problem)
			said = problem
		}
		return problem, nil
	})
	if err != nil {
		return fmt.Errorf("the controller doesn't run: %w. When that is repaired, run setup again", err)
	}
	return nil
}

// controllerLeads says whether a pod of the controller that isn't about to stop does the work.
// Only one does at a time, and that one has the Lease.
func (i *installer) controllerLeads(ctx context.Context) (bool, error) {
	d := &appsv1.Deployment{}
	if err := i.Get(ctx, client.ObjectKey{Namespace: controlPlaneNamespace, Name: controllerName}, d); err != nil {
		return false, err
	}
	matching, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
	if err != nil {
		return false, err
	}
	pods, leases := &corev1.PodList{}, &coordinationv1.LeaseList{}
	if err := i.List(ctx, pods, client.InNamespace(controlPlaneNamespace),
		client.MatchingLabelsSelector{Selector: matching}); err != nil {
		return false, err
	}
	if err := i.List(ctx, leases, client.InNamespace(controlPlaneNamespace)); err != nil {
		return false, err
	}
	return slices.ContainsFunc(leases.Items, func(lease coordinationv1.Lease) bool {
		holder, _, _ := strings.Cut(ptr.Deref(lease.Spec.HolderIdentity, ""), "_")
		return slices.ContainsFunc(pods.Items, func(pod corev1.Pod) bool {
			return pod.Name == holder && pod.DeletionTimestamp.IsZero()
		})
	}), nil
}

// podProblem says why a pod of the controller can't start.
func (i *installer) podProblem(ctx context.Context, selector *metav1.LabelSelector) (string, error) {
	matching, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil {
		return "", err
	}
	pods := &corev1.PodList{}
	if err := i.List(ctx, pods, client.InNamespace(controlPlaneNamespace),
		client.MatchingLabelsSelector{Selector: matching}); err != nil {
		return "", err
	}
	for _, pod := range pods.Items {
		for _, c := range pod.Status.Conditions {
			if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse {
				return fmt.Sprintf("pod %s has no node: %s", pod.Name, c.Message), nil
			}
		}
		for _, c := range pod.Status.ContainerStatuses {
			if w := c.State.Waiting; w != nil && w.Reason != "ContainerCreating" && w.Reason != "PodInitializing" {
				if last := c.LastTerminationState.Terminated; last != nil {
					return fmt.Sprintf("pod %s stops again and again. See: kubectl -n %s logs %s --previous",
						pod.Name, pod.Namespace, pod.Name), nil
				}
				return fmt.Sprintf("pod %s: %s: %s", pod.Name, w.Reason, w.Message), nil
			}
		}
	}
	return "", nil
}

// ensureCluster creates the ChoCluster if there is none. One that exists stays as it is,
// because that is where people configure chorister. Either way the API server has to reach the
// webhooks for it: until it does, nobody can write anything of chorister.
func (i *installer) ensureCluster(ctx context.Context) error {
	err := until(ctx, waitForWebhooks, func(ctx context.Context) (string, error) {
		cluster, err := i.cluster(ctx)
		if err != nil {
			return "", err
		}
		if cluster != nil {
			err = i.Patch(ctx, cluster, client.RawPatch(types.MergePatchType, []byte("{}")), client.DryRunAll)
			if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) {
				err = nil // That is an answer: the rules got stricter since somebody wrote it.
			}
		} else {
			err = i.Create(ctx, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: choristerv1alpha1.ChoClusterSpec{DNS: i.dns}})
			if err == nil {
				i.say("created ChoCluster default")
			}
		}
		// It takes the API server a moment to notice the webhooks and their certificate.
		if apierrors.IsInternalError(err) {
			return "the webhooks don't answer: " + err.Error(), nil
		}
		return "", err
	})
	if err != nil {
		return fmt.Errorf("write the ChoCluster: %w", err)
	}
	return nil
}

func (i *installer) waitForAuditLog(ctx context.Context) error {
	i.say("Waiting for the audit log")
	var state *metav1.Condition
	leads := false
	trouble := "" // of the monitoring stack, where the log goes
	err := until(ctx, waitForAuditLog, func(ctx context.Context) (string, error) {
		// Until then the ChoCluster still says what the controller before this one found.
		if !leads {
			var err error
			if leads, err = i.controllerLeads(ctx); err != nil || !leads {
				return "its pod is ready, but hasn't taken over the work", err
			}
		}
		cluster, err := i.cluster(ctx)
		if err != nil {
			return "", err
		}
		if cluster == nil {
			return "", errors.New("somebody deleted the ChoCluster")
		}
		state = meta.FindStatusCondition(cluster.Status.Conditions, "AuditReady")
		switch {
		case state == nil:
			return "the controller hasn't looked at the ChoCluster", nil
		case state.Status == metav1.ConditionTrue:
			return "", nil
		}
		running := meta.FindStatusCondition(cluster.Status.Conditions, "MonitoringRunning")
		if running != nil && running.Status == metav1.ConditionFalse {
			// The first time a pod can't start, and not that one is still starting.
			if !strings.Contains(trouble, ": pod ") && strings.Contains(running.Message, ": pod ") {
				i.say("  %s", running.Message)
			}
			trouble = running.Message
		} else {
			trouble = ""
		}
		return state.Message, nil
	})
	if trouble != "" {
		trouble = " (" + trouble + ")"
	}
	const look = "To look again: chorister admin cluster status"
	if err != nil && !leads {
		return fmt.Errorf("the new version doesn't do its work, %w. "+
			"See: kubectl -n %s logs -l control-plane=controller-manager --prefix --tail=100",
			err, controlPlaneNamespace)
	}
	if err != nil {
		// Without a disk Loki never comes, and chorister works with less. Setup has said so.
		if state != nil && state.Reason == string(audit.StateStdout) && ctx.Err() == nil {
			i.say("chorister runs. The audit log isn't there yet: %s%s. %s", state.Message, trouble, look)
			return nil
		}
		return fmt.Errorf("chorister runs, but its audit log doesn't work, %w%s. %s", err, trouble, look)
	}
	i.say("chorister runs, and its audit log takes events")
	return nil
}
