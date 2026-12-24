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
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/registry"
)

// A tag is a name that the registry can give to another image at any time. So the
// tags of a sandbox are replaced by digests when a promotion is requested. The
// digests are what gets approved, recorded, scanned, copied and run.

// imageRetryInterval is how long a request waits until the registry is asked again.
const imageRetryInterval = time.Minute

// resolveImage is a variable for the tests, which have no registry.
var resolveImage = registry.Resolve

// unresolvedError says that a request has to wait, because it isn't certain what
// it would be approved for.
type unresolvedError struct{ message string }

func (e *unresolvedError) Error() string { return e.message }

// needsDigests tells whether the policy of the application rules out a promotion
// of whatever a tag stands for.
func needsDigests(app *choristerv1alpha1.ChoApplication) bool {
	return app.Spec.Policy.Compliance == "standard" || app.Spec.Policy.Compliance == "regulated"
}

// resolveImages gives the images in content the digests that their tags have now,
// and says in the condition ImagesResolved how that went. Without a digest, the
// request can't go on if the policy asks for one, and the error is an
// unresolvedError; else it goes on with the tag.
func (r *ChoPromotionRequestReconciler) resolveImages(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, sandboxNs string, content promotionContent) error {
	images := uniqueImagesFromComputes(content.computes())
	if len(images) == 0 {
		return nil
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); client.IgnoreNotFound(err) != nil {
		return err // Without the application, the request fails later.
	}

	credentials, problems, err := r.pullCredentials(ctx, sandboxNs)
	if err != nil {
		return err
	}
	resolved := map[string]string{}
	var failed []string
	for _, image := range images {
		withDigest, err := resolveImage(ctx, image, credentials)
		if err != nil {
			failed = append(failed, stableText(err))
			continue
		}
		resolved[image] = withDigest
	}
	for _, r := range content {
		if c, ok := r.object.(*choristerv1alpha1.ChoCompute); ok && resolved[c.Spec.Image] != "" {
			c.Spec.Image = resolved[c.Spec.Image]
		}
	}

	condition := metav1.Condition{
		Type:               approval.ConditionImagesResolved,
		Status:             metav1.ConditionTrue,
		Reason:             "DigestsFound",
		Message:            fmt.Sprintf("Images are requested by digest (%d), so a tag that moves later changes nothing", len(images)),
		ObservedGeneration: pr.Generation,
	}
	if len(failed) > 0 {
		condition.Status, condition.Reason = metav1.ConditionFalse, "NoDigest"
		condition.Message = joinMessages(append(failed, problems...))
		if needsDigests(app) {
			condition.Message = "This can't be approved until it is known which images the tags stand for: " + condition.Message
			setCondition(&pr.Status.Conditions, condition)
			return &unresolvedError{condition.Message}
		}
		condition.Message = "Production will run whatever these tags stand for at the time, because it isn't known now: " + condition.Message
	}
	setCondition(&pr.Status.Conditions, condition)
	return nil
}

// pullCredentials returns what a pod in namespace logs in to registries with: the
// pull secrets of the default service account. A secret that can't be used is no
// error, just as for a pod, but one of the problems.
func (r *ChoPromotionRequestReconciler) pullCredentials(ctx context.Context, namespace string) (credentials []registry.Credentials, problems []string, err error) {
	reader := client.Reader(r.Client)
	if r.APIReader != nil {
		reader = r.APIReader
	}
	account := &corev1.ServiceAccount{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "default"}, account); err != nil {
		return nil, nil, client.IgnoreNotFound(err)
	}
	for _, ref := range account.ImagePullSecrets {
		secret := &corev1.Secret{}
		err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.Name}, secret)
		if err != nil && !apierrors.IsNotFound(err) {
			return nil, nil, err
		}
		var found []registry.Credentials
		if err == nil {
			found, err = registry.ParsePullSecret(secret.Data)
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("pull secret %s: %v", ref.Name, err))
		}
		credentials = append(credentials, found...)
	}
	return credentials, problems, nil
}

// useDigests gives the images in content the digests that are on record, where the
// sandbox still names the same tag. Where it doesn't, the hash will differ.
func (content promotionContent) useDigests(recorded *choristerv1alpha1.PromotionContent) {
	images := map[string]string{}
	for _, r := range recorded.Resources {
		images[r.Kind+"/"+r.Name] = r.Image
	}
	for _, r := range content {
		if c, ok := r.object.(*choristerv1alpha1.ChoCompute); ok {
			if image := images[r.kind+"/"+c.Name]; strings.HasPrefix(image, c.Spec.Image+"@") {
				c.Spec.Image = image
			}
		}
	}
}

// withoutDigest lists the images of a request that are only known by their tag.
func withoutDigest(content *choristerv1alpha1.PromotionContent) []string {
	var images []string
	for _, r := range content.Resources {
		if r.Image != "" && !registry.HasDigest(r.Image) {
			images = append(images, r.Image)
		}
	}
	return images
}
