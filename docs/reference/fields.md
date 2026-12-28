<!-- Made by "make docs" from api/v1alpha1 and config/reference_test.go. Change those, not this page. -->

# All fields

Everything that you can write in a file for chorister, and what chorister writes back. Look here for one field. To learn how the parts fit together, begin with [What you write](../what-you-write.md).

**Not everything works yet.** Where a field does less than its description says, the last column has **Partly** or **Not built** and what is so today. A field without such a word works. If you set one that isn't built, chorister takes it and says so in the condition `SpecEnforced` of the object, and the check `spec-enforced` of the compliance report is `Unknown`. For a login of a ChoNetwork the condition is `JWTEnforced`, and for a ChoCluster there is no check.

**How to read the names.** `spec.domains[].name` is the `name` of each entry in the list `domains`. A star behind the name means that you have to give it. `spec.application` and `spec.domain` of what developers write are filled in by `chorister apply`. Under `status` chorister writes how things are. You never write that yourself. Here are only its main parts: `kubectl explain chocompute.status --recursive` shows the rest.

- [ChoApplication](#choapplication)
- [ChoDomainMembership](#chodomainmembership)
- [ChoSandbox](#chosandbox)
- [ChoCompute](#chocompute)
- [ChoDatabase](#chodatabase)
- [ChoQueue](#choqueue)
- [ChoCache](#chocache)
- [ChoStorage](#chostorage)
- [ChoNetwork](#chonetwork)
- [ChoPromotionRequest](#chopromotionrequest)
- [ChoOpeningRequest](#choopeningrequest)
- [ChoVulnerabilityReport](#chovulnerabilityreport)
- [ChoCluster](#chocluster)

## ChoApplication

An application: its domains, the links between them, and its rules. An administrator writes it, in `cho-system`.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.domains`\* | list of object | domains are the parts of this application, each with a wall around it. See docs/domains.md for where to draw the lines. |
| `spec.domains[].consumes` | list of object | consumes declares dependencies on other domains. |
| `spec.domains[].consumes[].computes` | list of string | computes are the names of the ChoComputes of this domain that need it. The way is closed for everything else in the domain. Without names, everything in the domain gets in. |
| `spec.domains[].consumes[].domain`\* | string | domain is the domain of this application that is used. It has to offer it in its supplies. |
| `spec.domains[].consumes[].port`\* | integer | port is the one that supplies names for a ChoCompute, 5432 for a database, 6379 for a cache and 4222 for a queue. |
| `spec.domains[].consumes[].services`\* | list of string | services are what is used there: names of a ChoCompute, ChoDatabase, ChoQueue or ChoCache. |
| `spec.domains[].name`\* | string | name is the domain name (e.g. "payments", "auth"). |
| `spec.domains[].owners` | list of string | owners is a list of email addresses for domain owners. **Partly.** Shown, gives nobody access. |
| `spec.domains[].sandbox` | object | sandbox defines domain-level sandbox policy overrides. **Not built.** The budget and the limit of the application apply. |
| `spec.domains[].sandbox.budget` | integer | budget is the monthly cost budget for this domain's sandboxes (e.g. 1000 = $1000/month). Not enforced yet: the budget of the application applies. |
| `spec.domains[].sandbox.maxIdleDays` | integer | maxIdleDays overrides the max idle days for this domain. Not enforced yet: the limit of the application applies. |
| `spec.domains[].sensitivity` | string | sensitivity is the data sensitivity level. Other domains can only speak HTTP to a restricted domain, with any method and path, and nothing comes in from the internet. chorister doesn't encrypt: with a confidential or restricted domain the application is Ready only while Cilium encrypts between all nodes, and gets volumes only from a StorageClass that is known to encrypt. Default: `"internal"`. One of `public`, `internal`, `confidential`, `restricted`. |
| `spec.domains[].supplies` | object | supplies declares what this domain exposes to others. |
| `spec.domains[].supplies.consumers` | list of object | consumers lists the domains of other applications that may use these services. Without an entry here, a link from another application stays closed. Domains of the same application don't need one. |
| `spec.domains[].supplies.consumers[].application`\* | string | application is the name of a ChoApplication in the same namespace. |
| `spec.domains[].supplies.consumers[].domain`\* | string | domain is the domain of that application the traffic comes from. |
| `spec.domains[].supplies.databases` | list of object | databases says what consumers may do in a ChoDatabase of services. In one that isn't here they can only read. |
| `spec.domains[].supplies.databases[].access` | string | access is read, or write: then consumers can also add, change and delete rows, but make, change or drop no table. Default: `"read"`. One of `read`, `write`. |
| `spec.domains[].supplies.databases[].name`\* | string | name is that of the ChoDatabase. It has to be in services too. |
| `spec.domains[].supplies.port`\* | integer | port is the port of the services that are a ChoCompute. The others always have their own, which a consumer names: 5432 for a ChoDatabase, 6379 for a ChoCache, 4222 for a ChoQueue. |
| `spec.domains[].supplies.services`\* | list of string | services are the names of what others may use: a ChoCompute, ChoDatabase, ChoCache or ChoQueue. |
| `spec.links` | list of object | links defines connections to other applications. A link opens only when the target application names this one in supplies.consumers. |
| `spec.links[].computes` | list of string | computes are the names of the ChoComputes of the consumer that need the link. It is closed for everything else in that domain. Without names, everything in the consumers gets in. A link with names has one consumer. |
| `spec.links[].consumers`\* | list of string | consumers are the domains of this application that use it. |
| `spec.links[].name`\* | string | name is what this link is called, for messages and the audit log. |
| `spec.links[].port`\* | integer | port is the one of what is used there: that of its supplies for a ChoCompute, 5432 for a database, 6379 for a cache and 4222 for a queue. |
| `spec.links[].target`\* | string | target is the other application. It has to name this one in supplies.consumers of its domain. |
| `spec.links[].targetDomain`\* | string | targetDomain is the domain of the other application that is used. |
| `spec.owners`\* | list of string | owners is a list of email addresses for application owners. **Partly.** Shown, gives nobody access. |
| `spec.policy`\* | object | policy defines the application-level policy boundary. |
| `spec.policy.archiveRetention` | string | archiveRetention is the minimum archive retention period for stateful resources. Must be >= 30d. Defaults to 30d. |
| `spec.policy.auditRetention` | string | auditRetention says how long to keep the audit log (e.g. "3y"). There is one log for all applications: the longest period counts, and it is never less than two years, also if this is shorter. |
| `spec.policy.compliance`\* | string | compliance is the compliance profile for this application. Default: `"essential"`. One of `essential`, `standard`, `regulated`. **Partly.** What each level changes is in [Security and compliance](../../SECURITY_COMPLIANCE.md). The rest is the same in all. |
| `spec.policy.ha` | object | ha defines the high-availability strategy. Not enforced yet: everything runs in one cluster, without failover. **Not built.** Everything runs in one cluster, without failover. |
| `spec.policy.ha.clusters` | object | clusters defines the primary and failover clusters (for multi-cluster). |
| `spec.policy.ha.clusters.failover` | string | failover is the cluster that would take over. |
| `spec.policy.ha.clusters.primary`\* | string | primary is the cluster where everything runs as long as it is there. |
| `spec.policy.ha.strategy`\* | string | strategy is the HA strategy. Default: `"single-cluster"`. One of `single-cluster`, `hot-cold`, `active-active`. |
| `spec.policy.network` | object | network defines application-level network policy (egress/ingress ceilings). |
| `spec.policy.network.egress` | object | egress defines the application-level egress allowlist. |
| `spec.policy.network.egress.allowlist` | list of object | allowlist is the set of approved external destinations. |
| `spec.policy.network.egress.allowlist[].alertOnErrorRate` | string | Not enforced yet: nobody measures the host. **Not built.** Nobody measures this host or raises an alert. |
| `spec.policy.network.egress.allowlist[].criticality` | string | Not enforced yet: nobody measures the host. **Not built.** Nobody measures this host. |
| `spec.policy.network.egress.allowlist[].expectedLatency` | string | Not enforced yet: nobody measures the host. **Not built.** Nobody measures this host. |
| `spec.policy.network.egress.allowlist[].host`\* | string | host is one full name, like "api.example.com". It can't be an address or have a wildcard. |
| `spec.policy.network.egress.allowlist[].port`\* | integer | port is the only TCP port that is opened. A host with several ports has several entries. At least 1. At most 65535. |
| `spec.policy.network.ingress` | object | ingress defines the application-level ingress policy. |
| `spec.policy.network.ingress.allowAnonymousRoutes` | boolean | allowAnonymousRoutes permits routes with auth "none", which need no login. Without it a ChoNetwork with such a route is refused, and one that is already there closes. |
| `spec.policy.network.ingress.allowedIdPs` | list of object | allowedIdPs lists approved identity providers. A ChoNetwork can name no other, so without any it can't ask for a login, and only paths with auth "none" are possible. Not enforced yet: nobody checks a login. **Partly.** A ChoNetwork can name no other. With an empty list it can name none. But nobody checks a login. |
| `spec.policy.network.ingress.allowedIdPs[].issuer`\* | string | issuer is the address of the identity provider, as its tokens name it. |
| `spec.policy.network.ingress.allowedIdPs[].jwksUri`\* | string | jwksUri is where the keys are that its tokens are signed with. |
| `spec.policy.promotion`\* | object | promotion defines the promotion approval policy. |
| `spec.policy.promotion.allowedRoles`\* | list of string | allowedRoles lists roles that can approve promotions. |
| `spec.policy.promotion.requireSecurityScan` | boolean | requireSecurityScan gates promotion on image scan results. |
| `spec.policy.promotion.requireTicketRef` | boolean | requireTicketRef requires an external ticket reference. Not enforced yet: promotions without one go through. **Not built.** Promotions without a ticket go through. |
| `spec.policy.promotion.requiredApprovers`\* | integer | requiredApprovers is the number of approvals needed. Default: `1`. At least 1. |
| `spec.policy.quotas` | object | quotas defines resource quota configuration. |
| `spec.policy.quotas.defaultPerDomain` | object | defaultPerDomain sets the default resource quotas for each domain namespace. |
| `spec.policy.quotas.defaultPerDomain.cpu` | quantity | cpu is how much CPU all pods of a domain may ask for together, for example 4 or 500m. |
| `spec.policy.quotas.defaultPerDomain.memory` | quantity | memory is how much memory all pods of a domain may ask for together, for example 8Gi. |
| `spec.policy.quotas.defaultPerDomain.storage` | quantity | storage is how much room on disks a domain may ask for, for example 100Gi. |
| `spec.policy.sandbox` | object | sandbox defines sandbox lifecycle policy. |
| `spec.policy.sandbox.budgetAlertThreshold` | integer | budgetAlertThreshold is the percentage of budget usage that triggers an alert (e.g. 80). Not enforced yet: nobody raises an alert. At least 1. At most 100. **Not built.** Nobody raises an alert. |
| `spec.policy.sandbox.defaultBudgetPerDomain` | integer | defaultBudgetPerDomain is the default monthly cost budget per domain (e.g. 500 = $500/month). **Partly.** Only with rates in the ChoCluster. Over budget no new sandbox is made. Those that are there keep running. |
| `spec.policy.sandbox.maxIdleDays` | integer | maxIdleDays is the maximum number of days a sandbox can be idle before auto-destroy. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.access` | object | access compares who can reach whom with what is declared. It is missing until chorister has compared them. |
| `status.audited` | object | audited is what the audit log already says about this object. |
| `status.completeAt` | time | completeAt is when chorister last looked whether all of that is still there. It saves the time about once an hour. |
| `status.conditions` | list of object | conditions represent the current state of the ChoApplication. |
| `status.databases` | map of object | databases says which instance of each database in production takes writes, by "domain/name", from when one first did. The audit log has an event about each time when none did, and about each other one. |
| `status.deletedNamespaces` | map of string | deletedNamespaces maps domain names to the UID of the namespace that chorister deleted, until that is gone. The network rules in there go with it. Another namespace with the same name never had them. |
| `status.deletions` | list of object | deletions are notes of a webhook about who deletes a component or a volume claim in production, until the event about that has the name. |
| `status.domainNamespaces` | map of string | domainNamespaces maps domain names to their namespace names. |
| `status.egressHealth` | map of object | egressHealth summarizes per-FQDN egress health. Nobody measures it yet, so all are Unknown. **Not built.** Always Unknown. |
| `status.goneDatabases` | list of object | goneDatabases are the archived databases that were deleted after their time, and whose backups are still there. What StackGres made for them doesn't stop at the same moment. |
| `status.inForce` | object | inForce is what of the spec somebody approved. The ways that chorister opens are those that are in here and that the spec still wants. |
| `status.inForceOfLater` | object | inForceOfLater is what was in inForce when this chorister refused it because its seal, or that of the note about the last changes, names a later version. It opens nothing. A chorister that finds the seals good takes it back. |
| `status.missing` | map of string | missing says what is wrong with components in promoted that aren't in production as the promotion left them, by "Kind/namespace/name". The audit log has an event about each. |
| `status.namespaceSeals` | map of string | namespaceSeals show that chorister itself noted these UIDs, at a look at which the namespace said whose it is. Only then chorister puts that back on it when somebody took it off. |
| `status.namespaceUIDs` | map of string | namespaceUIDs maps domain names to the UID of their namespace. Somebody who deletes a namespace can make another one with the same name, but not with the same UID. |
| `status.phase` | string | phase is the high-level phase of the application. **Partly.** Always `Active`. Look at the conditions instead. |
| `status.promoted` | map of object | promoted says for each domain what its promotions put into production and nobody took away with another one. It stays when somebody deletes the requests. |
| `status.rules` | object | rules is what chorister knows about the network rules it looks after here. |
| `status.sandboxSummary` | map of object | sandboxSummary contains domain-level sandbox budget aggregation. Nobody fills it in yet. **Not built.** Always empty. |
| `status.volumes` | map of object | volumes says which volumes the components in promoted have their data on, by "PersistentVolumeClaim/namespace/name". Kubernetes makes an empty one under the same name for a claim that somebody deletes. |

## ChoDomainMembership

Says who may work in a domain, with which role and until when. An administrator writes it, usually with `chorister admin member add`: see [Add and remove people](../people.md).

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. |
| `spec.domain`\* | string | domain is the domain to grant access to. |
| `spec.expiresAt` | time | expiresAt is when this membership expires. Required for restricted domains and regulated applications. |
| `spec.identity`\* | string | identity is the user identity (e.g. email address). |
| `spec.oidcGroup` | string | oidcGroup is the OIDC group name (when source=oidc-group). Not enforced yet: nobody looks whether the person is still in the group. **Not built.** Nobody looks whether the person is still in the group. |
| `spec.role`\* | string | role is the access level. One of `org-admin`, `domain-admin`, `developer`, `viewer`. |
| `spec.source` | string | source indicates how the membership was created. Default: `"manual"`. One of `manual`, `oidc-group`. **Partly.** Written down. It changes nothing. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.audited` | object | audited is what the audit log already says about this object. |
| `status.conditions` | list of object | conditions represent the current state of the membership. |
| `status.phase` | string | phase is the membership lifecycle state. Waiting says that somebody changed whom or what the membership is for, and that the audit log doesn't have that yet: the old access is gone, but for what the new one gives as well in production, and the new access isn't there. The condition Ready says why. One of `Active`, `Waiting`, `Expired`, `Deprovisioned`. |
| `status.roleBindingRef` | string | roleBindingRef is the name of the created RoleBinding. |

## ChoSandbox

A closed namespace for one person. An administrator writes it, usually with `chorister sandbox create`.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. The namespace of a sandbox is named after it and can't be renamed: create a new sandbox instead. |
| `spec.domain`\* | string | domain is the domain this sandbox belongs to. The namespace of a sandbox is named after it and can't be renamed: create a new sandbox instead. |
| `spec.name`\* | string | name is the sandbox name (e.g. developer name or feature name). The namespace of a sandbox is named after it and can't be renamed: create a new sandbox instead. |
| `spec.owner`\* | string | owner is the identity of the sandbox owner. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.audited` | object | audited is what the audit log already says about this object. |
| `status.cluster` | string | cluster is the name of the registered cluster where this sandbox was created. Empty means the sandbox runs on the home cluster (single-cluster mode). |
| `status.components` | map of object | components are those in the sandbox that the audit log tells of, by kind and name such as ChoCompute/web. chorister compares them with what is there. A ChoNetwork has its record in its own status, and here is up to where its editors are in editors. |
| `status.conditions` | list of object | conditions represent the current state of the sandbox. |
| `status.deletions` | list of object | deletions are the notes of chorister's webhook about who deletes components in the sandbox, until the audit log has them. The components themselves can't tell it. |
| `status.editors` | map of object | editors are those who changed or deleted something in the sandbox that the last promotion from it didn't bring into production, by user. They can't approve its next promotion. "unknown" stands for whoever did while chorister's webhook was off, or while nobody knows who did. |
| `status.editorsSeal` | string | editorsSeal shows that chorister wrote editors and components. Without it, chorister takes it that somebody it doesn't know changed the sandbox too. |
| `status.estimatedMonthlyCost` | string | estimatedMonthlyCost is the estimated monthly cost of sandbox resources. **Partly.** What the components ask for, with their volumes. 0.00 without rates, and empty if it can't be calculated. A ChoCompute without `resources` counts as nothing. |
| `status.lastApplyTime` | time | lastApplyTime is when somebody last made, changed or deleted a component in the sandbox, with whatever tool. chorister's webhook writes it, to the minute. |
| `status.namespace` | string | namespace is the created sandbox namespace name. |
| `status.namespaceUID` | string | namespaceUID is the UID of that namespace. Somebody who deletes it, and everything in it, can't hide that by making another one. |
| `status.phase` | string | phase is the sandbox lifecycle state. |
| `status.rules` | object | rules is what chorister knows about the network rules it looks after here. |

## ChoCompute

A program or a job. Developers write it.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. |
| `spec.args` | list of string | args overrides the container arguments. |
| `spec.autoscaling` | object | autoscaling lets Kubernetes choose how many pods run (HPA). replicas then only says how many it starts with. **Partly.** Makes an autoscaler. That one needs the metrics server and `resources`, which nobody checks. It wasn't tried on a real cluster. |
| `spec.autoscaling.maxReplicas`\* | integer | maxReplicas is the upper bound for autoscaling. |
| `spec.autoscaling.minReplicas`\* | integer | minReplicas is the lower bound for autoscaling. At least 1. |
| `spec.autoscaling.targetCPUPercent` | integer | targetCPUPercent is the target CPU utilization percentage. |
| `spec.autoscaling.targetMemoryPercent` | integer | targetMemoryPercent is the target memory utilization percentage. |
| `spec.command` | list of string | command overrides the container entrypoint. |
| `spec.domain`\* | string | domain is the domain this compute belongs to. |
| `spec.env` | list of object | env defines environment variables for the container. |
| `spec.env[].name`\* | string | Name of the environment variable. May consist of any printable ASCII characters except '='. |
| `spec.env[].value` | string | Variable references $(VAR_NAME) are expanded using the previously defined environment variables in the container and any service environment variables. If a variable cannot be resolved, the reference in the input string will be unchanged. Double $$ are reduced to a single $, which allows for escaping the $(VAR_NAME) syntax: i.e. "$$(VAR_NAME)" will produce the string literal "$(VAR_NAME)". Escaped references will never be expanded, regardless of whether the variable exists or not. Defaults to "". |
| `spec.env[].valueFrom` | object | Source for the environment variable's value. Cannot be used if value is not empty. |
| `spec.env[].valueFrom.configMapKeyRef` | object | Selects a key of a ConfigMap. |
| `spec.env[].valueFrom.configMapKeyRef.key`\* | string | The key to select. |
| `spec.env[].valueFrom.configMapKeyRef.name` | string | Name of the referent. This field is effectively required, but due to backwards compatibility is allowed to be empty. Instances of this type with an empty value here are almost certainly wrong. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/names/#names. Default: `""`. |
| `spec.env[].valueFrom.configMapKeyRef.optional` | boolean | Specify whether the ConfigMap or its key must be defined. |
| `spec.env[].valueFrom.fieldRef` | object | Selects a field of the pod: supports metadata.name, metadata.namespace, `metadata.labels['\<KEY>']`, `metadata.annotations['\<KEY>']`, spec.nodeName, spec.serviceAccountName, status.hostIP, status.podIP, status.podIPs. |
| `spec.env[].valueFrom.fieldRef.apiVersion` | string | Version of the schema the FieldPath is written in terms of, defaults to "v1". |
| `spec.env[].valueFrom.fieldRef.fieldPath`\* | string | Path of the field to select in the specified API version. |
| `spec.env[].valueFrom.fileKeyRef` | object | FileKeyRef selects a key of the env file. Requires the EnvFiles feature gate to be enabled. |
| `spec.env[].valueFrom.fileKeyRef.key`\* | string | The key within the env file. An invalid key will prevent the pod from starting. The keys defined within a source may consist of any printable ASCII characters except '='. During Alpha stage of the EnvFiles feature gate, the key size is limited to 128 characters. |
| `spec.env[].valueFrom.fileKeyRef.optional` | boolean | Specify whether the file or its key must be defined. If the file or key does not exist, then the env var is not published. If optional is set to true and the specified key does not exist, the environment variable will not be set in the Pod's containers. If optional is set to false and the specified key does not exist, an error will be returned during Pod creation. Default: `false`. |
| `spec.env[].valueFrom.fileKeyRef.path`\* | string | The path within the volume from which to select the file. Must be relative and may not contain the '..' path or start with '..'. |
| `spec.env[].valueFrom.fileKeyRef.volumeName`\* | string | The name of the volume mount containing the env file. |
| `spec.env[].valueFrom.resourceFieldRef` | object | Selects a resource of the container: only resources limits and requests (limits.cpu, limits.memory, limits.ephemeral-storage, requests.cpu, requests.memory and requests.ephemeral-storage) are currently supported. |
| `spec.env[].valueFrom.resourceFieldRef.containerName` | string | Container name: required for volumes, optional for env vars. |
| `spec.env[].valueFrom.resourceFieldRef.divisor` | quantity | Specifies the output format of the exposed resources, defaults to "1". |
| `spec.env[].valueFrom.resourceFieldRef.resource`\* | string | Required: resource to select. |
| `spec.env[].valueFrom.secretKeyRef` | object | Selects a key of a secret in the pod's namespace. |
| `spec.env[].valueFrom.secretKeyRef.key`\* | string | The key of the secret to select from. Must be a valid secret key. |
| `spec.env[].valueFrom.secretKeyRef.name` | string | Name of the referent. This field is effectively required, but due to backwards compatibility is allowed to be empty. Instances of this type with an empty value here are almost certainly wrong. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/names/#names. Default: `""`. |
| `spec.env[].valueFrom.secretKeyRef.optional` | boolean | Specify whether the Secret or its key must be defined. |
| `spec.gpu` | object | gpu defines GPU resource requirements (for gpu variant). **Partly.** Not for jobs. |
| `spec.gpu.count`\* | integer | count is the number of GPUs required. At least 1. |
| `spec.gpu.memory` | quantity | memory is the minimum GPU memory required. Not enforced yet: any GPU of the type will do. **Not built.** Any GPU of the type will do. |
| `spec.gpu.type` | string | type is the GPU resource name (e.g. "nvidia.com/gpu"). Default: `"nvidia.com/gpu"`. |
| `spec.image`\* | string | image is the container image reference. |
| `spec.metrics` | object | metrics says where the component answers with its metrics, in the format of Prometheus. In production, the collector of chorister's monitoring stack then may ask for that path on that port, and nobody else gets in through this. Without it, nothing opens. Sandboxes stay closed. Only for long-running and gpu. |
| `spec.metrics.path` | string | path is what the collector asks for. Default: `"/metrics"`. |
| `spec.metrics.port`\* | integer | port is the TCP port. It can be the one of the component itself: only requests for path get through to the collector. At least 1. At most 65535. |
| `spec.port` | integer | port is the primary container port. **Partly.** Not for jobs. |
| `spec.replicas` | integer | replicas is the desired replica count (for long-running variant). Default: `1`. **Partly.** Not for jobs. |
| `spec.resources` | object | resources defines explicit CPU/memory requests and limits. |
| `spec.resources.claims` | list of object | Claims lists the names of resources, defined in spec.resourceClaims, that are used by this container. This field depends on the DynamicResourceAllocation feature gate. This field is immutable. It can only be set for containers. |
| `spec.resources.claims[].name`\* | string | Name must match the name of one entry in pod.spec.resourceClaims of the Pod where this field is used. It makes that resource available inside a container. |
| `spec.resources.claims[].request` | string | Request is the name chosen for a request in the referenced claim. If empty, everything from the claim is made available, otherwise only the result of this request. |
| `spec.resources.limits` | map of quantity | Limits describes the maximum amount of compute resources allowed. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.resources.requests` | map of quantity | Requests describes the minimum amount of compute resources required. If Requests is omitted for a container, it defaults to Limits if that is explicitly specified, otherwise to an implementation-defined value. Requests cannot exceed Limits. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.runAsUser` | integer | runAsUser is the user ID the container runs as. Set it for an image that would start as root or that names its user: domains and sandboxes run neither. At least 1. |
| `spec.schedule` | string | schedule is the cron schedule (required when variant=cronjob). |
| `spec.size` | string | size has no meaning for a compute yet. Not enforced yet: only resources counts. **Not built.** Only `resources` counts. |
| `spec.variant` | string | variant is the workload type. Default: `"long-running"`. One of `long-running`, `job`, `cronjob`, `gpu`. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.altered` | list of object | altered is what chorister made for this and what doesn't say what it should. |
| `status.audited` | object | audited is what the spec was after its last edit. What differs from that without another edit can't be promoted. |
| `status.compiledWithRevision` | string | compiledWithRevision is the controller revision that compiled this resource. |
| `status.conditions` | list of object | conditions represent the current state of the ChoCompute resource. |
| `status.ready` | boolean | ready indicates whether the compute resource is fully available. |
| `status.readyReplicas` | integer | readyReplicas is the number of ready replicas. |
| `status.written` | list of object | written is what chorister made for this, as it was when chorister last wrote it. A difference is from somebody else. |

## ChoDatabase

A PostgreSQL database, run by StackGres. Developers write it.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. |
| `spec.domain`\* | string | domain is the domain this database belongs to. It becomes part of the name of the database, of its user and of the address. |
| `spec.engine`\* | string | engine is the database engine. Default: `"postgres"`. One of `postgres`. |
| `spec.ha` | boolean | ha runs a second instance, on another node. It takes over when the first one stops, and what was written in the last moment before a crash can be lost. **Partly.** Starts a second instance on another node. What was written in the last moment before a crash can be lost. |
| `spec.resources` | object | resources defines explicit CPU/memory/storage (instead of the size). Not enforced yet: the size decides. **Not built.** The size decides. |
| `spec.resources.claims` | list of object | Claims lists the names of resources, defined in spec.resourceClaims, that are used by this container. This field depends on the DynamicResourceAllocation feature gate. This field is immutable. It can only be set for containers. |
| `spec.resources.claims[].name`\* | string | Name must match the name of one entry in pod.spec.resourceClaims of the Pod where this field is used. It makes that resource available inside a container. |
| `spec.resources.claims[].request` | string | Request is the name chosen for a request in the referenced claim. If empty, everything from the claim is made available, otherwise only the result of this request. |
| `spec.resources.limits` | map of quantity | Limits describes the maximum amount of compute resources allowed. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.resources.requests` | map of quantity | Requests describes the minimum amount of compute resources required. If Requests is omitted for a container, it defaults to Limits if that is explicitly specified, otherwise to an implementation-defined value. Requests cannot exceed Limits. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.restoreFrom` | string | restoreFrom is a backup of this database, as status.lastBackup.path names it. Production begins with what is in it, up to the last change that reached the bucket. It counts only for a database that has no data there yet, or none that can come back because its machine or volume is gone for good: a promotion doesn't put it over other data. In a sandbox the database begins empty. |
| `spec.restoreTime` | time | restoreTime has the database in restoreFrom come back as it was at this time, and not at its last change, for example 2026-12-26T14:30:00Z or 2026-12-26T15:30:00+01:00. chorister takes the newest backup that was complete by then, and the changes after it. It takes no time that the files in the bucket can't lead to. |
| `spec.size` | string | size is small, medium or large. Any other is small. **Partly.** [What each is](sizes.md). Any other name gets the one of `small`. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.altered` | list of object | altered are the objects of StackGres and the Secrets for this database that somebody else changed. |
| `status.archivedAt` | time | archivedAt is when the resource was archived. |
| `status.audited` | object | audited is what the spec was after its last edit. What differs from that without another edit can't be promoted. |
| `status.changes` | object | changes says up to when the changes since the last backup are in the bucket too. What came later is lost with the volume. The condition ChangesSaved says whether that is as it should be. |
| `status.compiledWithRevision` | string | compiledWithRevision is the controller revision that compiled this resource. |
| `status.conditions` | list of object | conditions represent the current state of the ChoDatabase resource. |
| `status.consumers` | list of object | consumers are the other domains that have a login of their own, in production. One whose way is gone stays here until PostgreSQL doesn't know its user any more and the audit log has that. |
| `status.credentialsSecretRef` | string | credentialsSecretRef is the name of the Secret that opens the database, with the keys uri, host, port, database, username and password. A ChoCompute names it in env. Whoever may change the password in it changes the one of the database. |
| `status.deletableAfter` | time | deletableAfter is when the resource becomes eligible for explicit deletion. |
| `status.instances` | integer | instances is the number of instances StackGres was asked for. **Partly.** How many were asked for, not how many run. |
| `status.lastBackup` | object | lastBackup is the last one that chorister saw complete in the bucket. The condition BackedUp says whether it is recent enough. |
| `status.lifecycle` | string | lifecycle is the stateful resource lifecycle state. One of `Active`, `Archived`, `Deletable`. |
| `status.lostBackup` | object | lostBackup is a later one that StackGres made, and that isn't in the bucket any more, or not all of it, or whose SGBackup is gone. Then lastBackup is the one that a restored database would begin with, if there is one. A new backup that chorister could see there ends that. |
| `status.owners` | map of list of string | owners has, for each volume claim and other object that StackGres or Kubernetes gives an owner, the UIDs of the owners that chorister saw on it while they were there, with " controller" after the one that is its controller. An owner that is gone and isn't here is a forged one, and one that is there and that somebody replaced or took off is put back. The key is the kind, the name and the UID of the object. |
| `status.passwordNotes` | map of list of object | passwordNotes has, for each Secret with a login, what chorister last wrote there about its password, or this and what it was about to write. So chorister sees if somebody else changes that or takes it off. |
| `status.ready` | boolean | ready indicates whether the database is fully available. |
| `status.restored` | object | restored is set once the database runs with what was in the backup of spec.restoreFrom. That isn't done a second time. |
| `status.stackGres` | map of string | stackGres has, for each object of StackGres that the database runs from, a hash of what chorister wrote, or of what StackGres made at first and its version then. For a Secret it has the UID and a hash of the names of its entries, and nothing of what they say. If something in an object can be a secret, its hash takes the key of chorister to make, so nobody can find out by it what the secret is. |
| `status.stackGresFields` | map of map of string | stackGresFields has, for each of these that StackGres made, a hash of what each field said then. So chorister can name what somebody changes or takes away. It is missing if the fields need too much room. For each object that chorister made it also has a hash of each label that chorister wrote there. A field that chorister was about to write, without knowing yet whether it did, has the hash of before and the one of after. |
| `status.unseen` | object | unseen is there from when the ChoCluster names no bucket until there is one again and chorister could look into it. Until then nobody knows whether a backup is still there, so lastBackup is empty, and no deletion goes by one. |

## ChoQueue

A queue (NATS). It asks for no login. Developers write it.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. |
| `spec.domain`\* | string | domain is the domain this queue belongs to. |
| `spec.jetStream` | object | jetStream configures NATS JetStream stream settings. |
| `spec.jetStream.maxAge` | string | maxAge is the maximum age of messages (e.g. "24h", "7d"). Empty means no limit. Not enforced yet: whoever creates a stream decides. **Not built.** Whoever creates a stream decides. |
| `spec.jetStream.maxBytes` | string | maxBytes limits the streams in memory (e.g. "512Mi", "1Gi"), not yet those on disk. It can only be lower than what they get without it, 60% of the memory limit. **Partly.** Limits only streams in memory, not those on disk, and no higher than 60% of the memory limit. |
| `spec.jetStream.retention` | string | retention is the JetStream retention policy: limits, interest, or workqueue. Not enforced yet: whoever creates a stream decides. Default: `"limits"`. One of `limits`, `interest`, `workqueue`. **Partly.** Only `limits`. Otherwise whoever creates a stream decides. |
| `spec.resources` | object | resources defines explicit CPU/memory/storage (instead of the size). |
| `spec.resources.claims` | list of object | Claims lists the names of resources, defined in spec.resourceClaims, that are used by this container. This field depends on the DynamicResourceAllocation feature gate. This field is immutable. It can only be set for containers. |
| `spec.resources.claims[].name`\* | string | Name must match the name of one entry in pod.spec.resourceClaims of the Pod where this field is used. It makes that resource available inside a container. |
| `spec.resources.claims[].request` | string | Request is the name chosen for a request in the referenced claim. If empty, everything from the claim is made available, otherwise only the result of this request. |
| `spec.resources.limits` | map of quantity | Limits describes the maximum amount of compute resources allowed. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.resources.requests` | map of quantity | Requests describes the minimum amount of compute resources required. If Requests is omitted for a container, it defaults to Limits if that is explicitly specified, otherwise to an implementation-defined value. Requests cannot exceed Limits. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.size` | string | size is small, medium or large. Any other is small. **Partly.** [What each is](sizes.md). Any other name gets the one of `small`. |
| `spec.storageSize` | string | storageSize is the PVC size for NATS JetStream data durability (e.g. "5Gi"). Defaults to "1Gi" if not specified. |
| `spec.type`\* | string | type is the queue type. chorister can't run "streaming" yet. Default: `"nats"`. One of `nats`, `streaming`. **Partly.** `nats` works. A `streaming` queue doesn't exist yet, and `Ready` is False for it. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.altered` | list of object | altered is what chorister made for this and what doesn't say what it should. |
| `status.archivedAt` | time | archivedAt is when the resource was archived. |
| `status.audited` | object | audited is what the spec was after its last edit. What differs from that without another edit can't be promoted. |
| `status.compiledWithRevision` | string | compiledWithRevision is the controller revision that compiled this resource. |
| `status.conditions` | list of object | conditions represent the current state of the ChoQueue resource. |
| `status.credentialsSecretRef` | string | credentialsSecretRef is the name of the Secret containing connection credentials. |
| `status.deletableAfter` | time | deletableAfter is when the resource becomes eligible for explicit deletion. |
| `status.lifecycle` | string | lifecycle is the stateful resource lifecycle state. One of `Active`, `Archived`, `Deletable`. |
| `status.ready` | boolean | ready indicates whether the queue is fully available. |
| `status.written` | list of object | written is what chorister made for this, as it was when chorister last wrote it. A difference is from somebody else. |

## ChoCache

A cache (Dragonfly, which speaks the language of Redis). It asks for no login. Developers write it.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. |
| `spec.domain`\* | string | domain is the domain this cache belongs to. |
| `spec.ha` | boolean | ha enables high availability with multiple replicas. Not enforced yet: no instance is a copy of another. **Not built.** Each instance has its own data. None is a copy of another. |
| `spec.persistence` | object | persistence configures data persistence for the cache. |
| `spec.persistence.enabled`\* | boolean | enabled controls whether data is persisted to disk. |
| `spec.persistence.size` | string | size is the storage size for the persistent volume (e.g. "1Gi"). Default: `"1Gi"`. |
| `spec.persistence.storageClass` | string | storageClass is the StorageClass to use for the PVC. Confidential and restricted domains need one that is known to encrypt. |
| `spec.replicas` | integer | replicas is the number of cache instances. Defaults to 1, or 2 if ha=true. At least 1. **Partly.** More than one start, each with its own data. None is a copy of another. |
| `spec.resources` | object | resources defines explicit CPU/memory (instead of the size). |
| `spec.resources.claims` | list of object | Claims lists the names of resources, defined in spec.resourceClaims, that are used by this container. This field depends on the DynamicResourceAllocation feature gate. This field is immutable. It can only be set for containers. |
| `spec.resources.claims[].name`\* | string | Name must match the name of one entry in pod.spec.resourceClaims of the Pod where this field is used. It makes that resource available inside a container. |
| `spec.resources.claims[].request` | string | Request is the name chosen for a request in the referenced claim. If empty, everything from the claim is made available, otherwise only the result of this request. |
| `spec.resources.limits` | map of quantity | Limits describes the maximum amount of compute resources allowed. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.resources.requests` | map of quantity | Requests describes the minimum amount of compute resources required. If Requests is omitted for a container, it defaults to Limits if that is explicitly specified, otherwise to an implementation-defined value. Requests cannot exceed Limits. More info: https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/. |
| `spec.size` | string | size is small, medium or large. Any other is small. **Partly.** [What each is](sizes.md). Any other name gets the one of `small`. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.altered` | list of object | altered is what chorister made for this and what doesn't say what it should. |
| `status.archivedAt` | time | archivedAt is the time the resource was archived. |
| `status.audited` | object | audited is what the spec was after its last edit. What differs from that without another edit can't be promoted. |
| `status.compiledWithRevision` | string | compiledWithRevision is the controller revision that compiled this resource. |
| `status.conditions` | list of object | conditions represent the current state of the ChoCache resource. |
| `status.credentialsSecretRef` | string | credentialsSecretRef is the name of the Secret containing connection credentials. |
| `status.deletableAfter` | time | deletableAfter is the earliest time the resource may be permanently deleted. |
| `status.lifecycle` | string | lifecycle is the archive lifecycle state (Active, Archived, Deletable). |
| `status.ready` | boolean | ready indicates whether the cache is fully available. |
| `status.written` | list of object | written is what chorister made for this, as it was when chorister last wrote it. A difference is from somebody else. |

## ChoStorage

Room on a disk. No program can use it yet. Developers write it.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.accessMode` | string | accessMode is the PVC access mode (for block/file variants). One of `ReadWriteOnce`, `ReadWriteMany`, `ReadOnlyMany`. |
| `spec.application`\* | string | application is the parent application name. |
| `spec.domain`\* | string | domain is the domain this storage belongs to. |
| `spec.objectBackend` | string | objectBackend specifies the object storage backend (for object variant). One of `s3`, `gcs`, `azure`. **Not built.** chorister only writes down that a bucket is wanted. |
| `spec.size` | quantity | size is the storage capacity (e.g. "10Gi"). **Partly.** An edit of a volume that is there does nothing. |
| `spec.storageClass` | string | storageClass overrides the default StorageClass. Confidential and restricted domains need one that is known to encrypt. |
| `spec.variant`\* | string | variant is the storage type. chorister can't make a bucket for "object" yet. One of `object`, `block`, `file`. **Partly.** `block` works. `file` gets the same volume as `block`. For `object`, a bucket, nothing is made, and `Ready` is False. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.altered` | list of object | altered is what chorister made for this and what doesn't say what it should. |
| `status.archivedAt` | time | archivedAt is when the resource was archived. |
| `status.audited` | object | audited is what the spec was after its last edit. What differs from that without another edit can't be promoted. |
| `status.bucketName` | string | bucketName is the provisioned bucket name (for object variant). Nobody fills it in yet. **Not built.** Always empty. |
| `status.compiledWithRevision` | string | compiledWithRevision is the controller revision that compiled this resource. |
| `status.conditions` | list of object | conditions represent the current state of the ChoStorage resource. |
| `status.credentialsSecretRef` | string | credentialsSecretRef is the name of the Secret containing access credentials (for object variant). Nobody fills it in yet. **Not built.** Always empty. |
| `status.deletableAfter` | time | deletableAfter is when the resource becomes eligible for explicit deletion. |
| `status.endpoint` | string | endpoint is the object storage endpoint URL (for object variant). Nobody fills it in yet. **Not built.** Always empty. |
| `status.lifecycle` | string | lifecycle is the stateful resource lifecycle state. One of `Active`, `Archived`, `Deletable`. |
| `status.ready` | boolean | ready means that Kubernetes was asked for the volume. **Partly.** Kubernetes was asked for the volume. That doesn't say that it is there. |
| `status.written` | list of object | written is what chorister made for this, as it was when chorister last wrote it. A difference is from somebody else. |

## ChoNetwork

Ways out to hosts outside the cluster, and in from the internet. Developers write it: see [Let a program call an outside API](../call-an-outside-api.md).

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. |
| `spec.domain`\* | string | domain is the domain this network resource belongs to. |
| `spec.egress` | object | egress defines outbound traffic rules. |
| `spec.egress.allowlist` | list of string | allowlist names hosts of the application's egress allowlist, which has their ports too. |
| `spec.ingress` | object | ingress defines inbound traffic rules. |
| `spec.ingress.auth` | object | auth defines authentication requirements. It isn't needed if every route has auth "none". |
| `spec.ingress.auth.jwt` | object | jwt defines JWT-based authentication. **Not built.** Nobody checks a login. You have to name one unless every path has `auth: none`. A path that asks for it stays closed: see [Publish a path](../publish-to-the-internet.md). |
| `spec.ingress.auth.jwt.audience` | list of string | audience is for whom a token has to be made out. |
| `spec.ingress.auth.jwt.issuer`\* | string | issuer is the address of the identity provider. The application has to name it in allowedIdPs. |
| `spec.ingress.auth.jwt.jwksUri`\* | string | jwksUri is where the keys are that the tokens are signed with. |
| `spec.ingress.from`\* | string | from is the traffic source. Only "internet" is possible: other domains come in through supplies, other applications through links. |
| `spec.ingress.port`\* | integer | port is the listening port. At least 1. At most 65535. |
| `spec.ingress.routes` | list of object | routes defines per-path routing rules. |
| `spec.ingress.routes[].auth` | string | auth overrides per-route auth ("none" for anonymous). **Partly.** Only paths with `none` are published. |
| `spec.ingress.routes[].claims` | map of string | claims defines required JWT claims for this route. **Not built.** Such a path stays closed. |
| `spec.ingress.routes[].hmac` | boolean | hmac enables HMAC signature verification (e.g. for webhooks). **Not built.** Such a path stays closed. |
| `spec.ingress.routes[].path`\* | string | path is the URL path pattern. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.audited` | object | audited is what the audit log already says about this object. |
| `status.compiledWithRevision` | string | compiledWithRevision is the controller revision that compiled this resource. |
| `status.conditions` | list of object | conditions represent the current state of the ChoNetwork resource. |
| `status.ready` | boolean | ready indicates whether the network configuration is applied. |
| `status.rules` | object | rules is what chorister knows about the network rules it looks after here. |

## ChoPromotionRequest

Asks to bring a sandbox into production. `chorister promote` writes it: see [Bring a change into production](../promote-and-undo.md).

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the parent application name. |
| `spec.compiledWithRevision` | string | compiledWithRevision is the controller revision that compiled the sandbox contents. **Partly.** Kept as the requester wrote it, not checked. |
| `spec.diff` | string | diff is a human-readable summary of the changes. **Partly.** Kept as the requester wrote it, not checked. What approvers see is in the status. |
| `spec.domain`\* | string | domain is the domain to promote. |
| `spec.externalRef` | string | externalRef is an optional external ticket reference. **Partly.** Kept as the requester wrote it, not checked. |
| `spec.requestedBy`\* | string | requestedBy is the identity of the requester. It has to be the user who creates the request. |
| `spec.sandbox`\* | string | sandbox is the source sandbox name. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.approvals` | list of object | approvals lists the approvals received. |
| `status.audited` | object | audited is what the audit log already says about this object. |
| `status.compiledWithRevision` | string | compiledWithRevision is the controller revision used during execution. |
| `status.conditions` | list of object | conditions represent the current state of the promotion request. |
| `status.content` | object | content is what the sandbox held when the controller first saw the request. Approvals are for this, and nothing else gets copied. |
| `status.contentSeal` | string | contentSeal shows that chorister wrote the content, for this request. Without a good one nobody can approve, and the request fails. |
| `status.phase` | string | phase is the promotion lifecycle state. One of `Pending`, `Approved`, `Executing`, `Completed`, `Rejected`, `Failed`, `Replaced`. |
| `status.rejection` | object | rejection says who rejected the request. Empty when the controller did, because of the security scan. |
| `status.removals` | object | removals says what chorister itself deletes in production for this request. Without it, an earlier version of chorister began to copy, and nobody knows what that deleted. |
| `status.targetCluster` | string | targetCluster is the name of the registered cluster that production was in when the controller first saw the request. The approvals are for that cluster only. Empty means the home cluster. |

## ChoOpeningRequest

Says what an application wants to open, and who approved it. chorister writes it: see [Who approves a link](../approve-a-link.md).

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the name of the ChoApplication. |
| `spec.checksum`\* | string | checksum is the same as long as the application wants the same, also in what is hidden in wanted. chorister makes it with its key. |
| `spec.opens`\* | list of object | opens lists what opens, or makes approving easier, once this is approved. |
| `spec.opens[].domain` | string | domain is the domain whose approvers decide about it. Without one it is about the whole application, and those of any of its domains do. |
| `spec.opens[].text`\* | string | text says what opens. |
| `spec.wanted`\* | string | wanted is the part of the spec of the application that this is about, as JSON. What may be a secret is hidden, like a login in an address. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.approvals` | list of object | approvals are the approvals so far. chorister's webhook seals them, and no other counts. |
| `status.closed` | string | closed says what of opens was taken back after it was approved. |
| `status.phase` | string | phase is Pending, InForce, PartlyInForce, Closed, Rejected or Replaced. InForce says that all of opens is approved and still declared. A link to another application also takes the consent of that one. |
| `status.recorded` | integer | recorded is how many of the approvals are in the audit log. |
| `status.rejection` | object | rejection says who turned this down. |
| `status.remarks` | string | remarks says what else approvers should know, such as that a service account wrote it. |
| `status.waitsFor` | string | waitsFor says what is missing until it is in force. |
| `status.writtenBy` | list of string | writtenBy are those who changed the application since the last approval. Their own approvals don't count. Nor do those of whoever made another application that it has a link with: remarks names them. |

## ChoVulnerabilityReport

Known holes in the images of a domain. chorister writes it.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.application`\* | string | application is the one whose images were scanned. |
| `spec.domain` | string | domain is the one whose images were scanned. |
| `spec.images` | list of string | images are the ones that were scanned. |
| `spec.targetRef` | string | targetRef is what the scan was for: a promotion request, or the namespace of the domain. |
| `spec.trigger` | string | trigger says why they were scanned: promotion, or periodic for the scan of each day. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.conditions` | list of object |  |
| `status.criticalCount` | integer |  |
| `status.findings` | list of object |  |
| `status.phase` | string |  |
| `status.scannedAt` | time |  |
| `status.scanner` | string |  |

## ChoCluster

The settings for the whole cluster. There is one, called `default`, and `chorister setup` makes it.

**spec**

| Field | Type | What it is |
|---|---|---|
| `spec.cloudProvider` | object | cloudProvider says where the monitoring stack finds its buckets for logs and metrics. chorister doesn't make them. Without it the data is on disks of the cluster. **Partly.** Says where the buckets for logs and metrics are. chorister doesn't make them. |
| `spec.cloudProvider.provider`\* | string | provider is the cloud provider. One of `aws`, `gcp`, `azure`. |
| `spec.cloudProvider.region` | string | region is the one of the buckets. It becomes part of the address of the storage. |
| `spec.clusters` | list of object | clusters defines remote clusters for multi-cluster deployments. Each entry registers a cluster with a role and a kubeconfig Secret reference. When empty, the controller operates in single-cluster mode (all resources on the home cluster). **Partly.** Production in a second cluster doesn't work together with the rules that protect it. |
| `spec.clusters[].name`\* | string | name is the cluster identifier (e.g. "sandbox-pool", "prod-cell-1"). |
| `spec.clusters[].role`\* | string | role is the cluster's purpose. One of `sandbox`, `production`. |
| `spec.clusters[].secretRef`\* | string | secretRef is the name of a Secret in cho-system containing a 'kubeconfig' key with the kubeconfig for the remote cluster. |
| `spec.controllerRevision` | string | controllerRevision is the current stable controller revision name. **Partly.** Other controllers leave namespaces alone, but nobody starts one. |
| `spec.databaseBackups` | object | databaseBackups says where the databases in production are backed up to. Without it, they have no backups. A sandbox never has any: its members could read the key of the bucket there. |
| `spec.databaseBackups.bucket`\* | string | bucket is its name. |
| `spec.databaseBackups.credentialsSecret`\* | string | credentialsSecret is the name of a Secret in the namespace of chorister, with the keys accessKeyId and secretAccessKey. They have to be allowed to read, write, list and delete in the bucket. chorister copies them next to each database in production. |
| `spec.databaseBackups.endpoint`\* | string | endpoint is the address of the storage, such as https://s3.eu-central-1.amazonaws.com. Of the applications, only the databases in production may connect to it. chorister looks which files are there. For a Service in this cluster it is http://\<service>.\<namespace>.svc:\<port>. Outside, the backups travel only over https. |
| `spec.databaseBackups.region` | string | region of the bucket, if the storage has regions. |
| `spec.dns` | object | dns says who answers when a pod looks up a name, and what names of this cluster end in. The network policies let domains ask only these servers, and only for such names. It counts for the clusters under clusters too. Without it, the usual setup: port 53 of the pods k8s-app=kube-dns in kube-system, and cluster.local. |
| `spec.dns.clusterDomain` | string | clusterDomain is what the names of services end in. Every domain may look up all names that end in it, so it must belong to nobody outside. Without it, cluster.local. |
| `spec.dns.servers` | list of object | servers are the pods that answer. More than one entry is for a cache in front of the DNS servers. A cache on the network of the nodes can't be named here: for the network policies it is the node itself, with everything that runs there. |
| `spec.dns.servers[].namespace`\* | string | namespace is the one of the pods. |
| `spec.dns.servers[].podLabels`\* | map of string | podLabels are labels that these pods have, and no others in the namespace. |
| `spec.dns.servers[].port` | integer | port is the one that the pods listen on, for UDP and TCP. The port of their Service can be another one. Default: `53`. At least 1. At most 65535. |
| `spec.externalSecretBackend` | object | externalSecretBackend configures the external secret backend for production environments. Not enforced yet: passwords are kept in Kubernetes Secrets. **Not built.** Passwords are kept in Kubernetes Secrets. |
| `spec.externalSecretBackend.provider`\* | string | provider is the external secret backend provider. One of `gcp`, `aws`, `azure`. |
| `spec.externalSecretBackend.secretStoreRef`\* | string | secretStoreRef is the name of the ClusterSecretStore or SecretStore to use. |
| `spec.finops` | object | finops defines cost estimation configuration. |
| `spec.finops.rates` | object | rates defines per-unit cost rates. |
| `spec.finops.rates.cpuPerHour` | quantity | cpuPerHour is the cost per CPU core per hour. |
| `spec.finops.rates.memoryPerGBHour` | quantity | memoryPerGBHour is the cost per GB memory per hour. |
| `spec.finops.rates.postgresLarge` | quantity | postgresLarge is the flat monthly rate for a large PostgreSQL instance. Not enforced yet: a database costs what its cpu, memory and storage cost. **Not built.** As above. |
| `spec.finops.rates.postgresMedium` | quantity | postgresMedium is the flat monthly rate for a medium PostgreSQL instance. Not enforced yet: a database costs what its cpu, memory and storage cost. **Not built.** As above. |
| `spec.finops.rates.postgresSmall` | quantity | postgresSmall is the flat monthly rate for a small PostgreSQL instance. Not enforced yet: a database costs what its cpu, memory and storage cost. **Not built.** A database costs what its CPU, memory and storage cost. |
| `spec.finops.rates.storagePerGBMonth` | quantity | storagePerGBMonth is the cost per GB storage per month. |
| `spec.gatewayClassName` | string | gatewayClassName is the GatewayClass of the gateways that chorister makes for what a ChoNetwork publishes. Its controller has to be Cilium: the network policies let nobody else in. Without it, "cilium". |
| `spec.observability` | object | observability defines the observability stack configuration. |
| `spec.observability.enabled` | boolean | enabled controls whether the observability stack is deployed. Defaults to true. |
| `spec.observability.monitoringNamespace` | string | monitoringNamespace is the namespace where observability components are deployed. Default: `"cho-monitoring"`. |
| `spec.observability.retention` | object | retention defines data retention policies. |
| `spec.observability.retention.logs` | string | logs retention period (e.g. "14d"), at least a day. Defaults to 14d. |
| `spec.observability.retention.metrics` | string | metrics retention period (e.g. "30d"), at least a day. Defaults to 30d. |
| `spec.observability.versions` | object | versions specifies component versions for the observability stack. Without one, the version runs that chorister was tested with, held by its digest. Another version has none, unless it is written with it: "3.5.5@sha256:...". |
| `spec.observability.versions.alloy` | string | alloy is the version of Alloy, which collects logs and metrics. |
| `spec.observability.versions.grafana` | string | grafana is the version of Grafana, which shows them. |
| `spec.observability.versions.loki` | string | loki is the version of Loki, which keeps the logs and the audit log. |
| `spec.observability.versions.mimir` | string | mimir is the version of Mimir, which keeps the metrics. |
| `spec.revisions` | list of object | revisions defines the blue-green controller revisions for upgrades. Not enforced yet: nobody starts another controller. **Not built.** Nobody starts another controller. |
| `spec.revisions[].name`\* | string | name is the revision identifier (e.g. "1-4", "1-5"). |
| `spec.revisions[].tag`\* | string | tag is the revision tag (e.g. "stable", "canary"). |
| `spec.withoutAuditLog` | boolean | withoutAuditLog lets chorister go on without the audit log that it had. Otherwise a chorister that is started with --audit-sink=none, or with another Loki that doesn't have the events so far, goes on as if the log were down: it closes what has to be closed, and everything else waits. The time without a log gets on record as soon as there is one again. |

**status**

| Field | Type | What it is |
|---|---|---|
| `status.altered` | list of object | altered is what somebody else changed of the monitoring stack, through which the audit log is stored. |
| `status.auditLogSince` | time | auditLogSince is when chorister began to write into an audit log in this cluster. From then on it doesn't go on without one, unless withoutAuditLog says so. |
| `status.audited` | object | audited is what the audit log already says about this object. |
| `status.cilium` | object | cilium is what the agents of Cilium said about their settings when they started. They say so only at the beginning of their logs, and that is gone after a while. |
| `status.cisBenchmark` | string | cisBenchmark says when kube-bench runs. Nobody collects its results yet. **Not built.** kube-bench is scheduled, and nobody collects its results. |
| `status.clusterConnectivity` | map of string | clusterConnectivity tracks the status of each registered remote cluster. Key is the cluster name, value is "Registered" (nobody has called it) or "Unreachable" with the reason. **Partly.** Whether the kubeconfig can be read, not whether the cluster answers. |
| `status.conditions` | list of object | conditions represent the current state of the ChoCluster. |
| `status.monitoring` | object | monitoring is what chorister has to remember about the monitoring stack. |
| `status.observabilityReady` | boolean | observabilityReady indicates whether the monitoring stack is operational. |
| `status.phase` | string | phase is the cluster lifecycle state. **Partly.** chorister's objects are applied and what it needs is there. Whether the monitoring runs is in the message of `Ready`. |
| `status.requirements` | list of object | requirements is what chorister uses and doesn't install itself, and whether it is there and works. |
| `status.rules` | object | rules is what chorister knows about the network policies that close the monitoring stack. |
| `status.seal` | string | seal shows that chorister itself wrote audited, auditLogSince, written, altered and monitoring. Without it, chorister doesn't go by them. |
| `status.written` | list of object | written is what chorister wrote last of the monitoring stack. Whatever differs from that is from somebody else. |
