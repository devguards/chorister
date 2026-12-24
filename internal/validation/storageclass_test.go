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

package validation

import (
	"testing"

	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestStorageClassEncryption(t *testing.T) {
	for _, tt := range []struct {
		driver, parameter, annotation string
		want                          Encryption
	}{
		{"ebs.csi.aws.com", "true", "", EncryptionOn},
		{"rook-ceph.rbd.csi.ceph.com", "true", "", EncryptionOn},
		{"ebs.csi.aws.com", "false", "true", EncryptionOff},
		{"ebs.csi.aws.com", "", "", EncryptionUnknown},
		{"ebs.csi.aws.com", "maybe", "", EncryptionUnknown},
		{"rancher.io/local-path", "true", "", EncryptionUnknown},
		{"evil.ebs.csi.aws.com", "true", "", EncryptionUnknown},
		{"rancher.io/local-path", "true", "true", EncryptionOn},
		{"rancher.io/local-path", "true", "false", EncryptionOff},
		{"rancher.io/local-path", "false", "", EncryptionOff},
		{"pd.csi.storage.gke.io", "", "true", EncryptionOn},
	} {
		sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "x"}, Provisioner: tt.driver}
		if tt.parameter != "" {
			sc.Parameters = map[string]string{"encrypted": tt.parameter}
		}
		if tt.annotation != "" {
			sc.Annotations = map[string]string{EncryptedAnnotation: tt.annotation}
		}
		if got := StorageClassEncryption(sc); got != tt.want {
			t.Errorf("driver %s, parameter %q, annotation %q: got %s, want %s", tt.driver, tt.parameter, tt.annotation, got, tt.want)
		}
	}
}
