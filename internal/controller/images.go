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

import "strings"

// The images that chorister starts itself. Whoever publishes an image can move its tag, so each
// has a digest, too: what runs is what was tested. It is the one that the registry gave for the
// tag on 2026-12-25, for all platforms. To change an image, take the digest from
//
//	docker buildx imagetools inspect <name>:<version>
//
// and run the tests with the real images (observability_docker_test.go). The program that scans
// images, trivy, is in chorister's own image: see the Dockerfile.
const (
	dragonflyImage = "docker.dragonflydb.io/dragonflydb/dragonfly:v1.27.1@sha256:e1bdd6ff1ed32efdfb5a07ddf954689a3d69791ae905a1f2197d8aa381ef8e7c"
	natsImage      = "docker.io/library/nats:2.15.4-alpine@sha256:fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523"
	kubeBenchImage = "docker.io/aquasec/kube-bench:v0.17.0@sha256:6ec44f70a156bc2b622a421c6848b280bfd514fd28ae198d8e78ea1c943984ea"

	// observability_docker_test.go ran these with the settings they get here. Tempo has
	// renamed settings between versions and then doesn't start.
	alloyImage   = "grafana/alloy:v1.23.0@sha256:b209f37fad4426ba7ce4bc9911a5b4db3d369502543558845c7d3699fd48fb74"
	mimirImage   = "grafana/mimir:3.2.7@sha256:f040b3af6573f8f84403888ff121b45f0d981369622a5f93740d157367346fa6"
	lokiImage    = "grafana/loki:3.5.5@sha256:31628519045e7f28692a7ae73b4a3fd293dccb425585ed5d16ceea3b5c9592e6"
	tempoImage   = "grafana/tempo:3.0.0@sha256:78439f7f7cf3c97122846c13a832e060c6c7ef67dcc814dccf0a5f3f78393a93"
	grafanaImage = "grafana/grafana:13.4.1@sha256:5733544633c2af3000acf7cb689848aaa9a87f8562d15e3f27b3f0f1341263a7"
)

// inVersion returns one of the images above in the version that the ChoCluster asks for. Another
// version than the one above has no digest, unless it is written with it: 3.5.5@sha256:...
func inVersion(image, version string) string {
	tagged, _, _ := strings.Cut(image, "@")
	name, tested, _ := strings.Cut(tagged, ":")
	if version == "" || version == tested {
		return image
	}
	return name + ":" + version
}
