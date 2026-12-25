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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

const (
	grafanaLoginSecret = "grafana-login" // The admission rule "monitoring" knows this name.
	grafanaLoginDir    = "/etc/grafana-login"
)

// ensureGrafanaLogin makes the Secret with the login of Grafana's administrator, and returns the
// password. The image's own login is admin/admin.
//
// Grafana reads it only at its start, and has no volume. So an administrator gets a new password by
// deleting the Secret: chorister makes another one and starts Grafana again.
func (r *ChoClusterReconciler) ensureGrafanaLogin(ctx context.Context, namespace string) (string, error) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: grafanaLoginSecret, Namespace: namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		metav1.SetMetaDataLabel(&secret.ObjectMeta, clusterLabelManagedBy, "chocluster")
		metav1.SetMetaDataLabel(&secret.ObjectMeta, clusterLabelComponent, "grafana")
		if len(secret.Data["password"]) > 0 {
			return nil
		}
		password, err := generatePassword(24)
		if err != nil {
			return err
		}
		secret.Data = map[string][]byte{"username": []byte("admin"), "password": []byte(password)}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("make the login of Grafana: %w", err)
	}
	return string(secret.Data["password"]), nil
}

// grafanaPod returns the pod that shows the metrics. It gets no token for the Kubernetes API.
func grafanaPod(image string) corev1.PodSpec {
	pod := componentPod("grafana", image)
	pod.AutomountServiceAccountToken = ptr.To(false)
	pod.Containers[0].Env = []corev1.EnvVar{
		{Name: "GF_SECURITY_ADMIN_USER__FILE", Value: grafanaLoginDir + "/username"},
		{Name: "GF_SECURITY_ADMIN_PASSWORD__FILE", Value: grafanaLoginDir + "/password"},
		{Name: "GF_AUTH_ANONYMOUS_ENABLED", Value: "false"},
		{Name: "GF_USERS_ALLOW_SIGN_UP", Value: "false"},
	}
	pod.Volumes = []corev1.Volume{{Name: "login", VolumeSource: corev1.VolumeSource{
		Secret: &corev1.SecretVolumeSource{SecretName: grafanaLoginSecret}}}}
	pod.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "login", MountPath: grafanaLoginDir, ReadOnly: true}}
	return pod
}
