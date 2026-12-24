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

package scanning

// RequestAnnotation, followed by the name of a domain, asks on a ChoApplication for a
// scan of that domain now. Any new value is a new request; `chorister admin scan`
// writes the time. The vulnerability report carries the last value that was handled.
const RequestAnnotation = "chorister.dev/scan-request-"

// HandledAnnotation is where the report has that value.
const HandledAnnotation = "chorister.dev/scan-request"
