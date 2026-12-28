# What you write

Two kinds of files: one for the application, which an administrator writes, and one or more for what runs in it, which developers write. [What a domain is](domains.md) and [How it works](how-it-works.md) explain the words.

## The application

It names the domains, what one of them offers to others (`supplies`), and what one uses of another (`consumes`). An administrator applies it with `kubectl apply`:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata:
  name: shop
  namespace: cho-system
spec:
  owners: [platform@example.com]
  policy:
    compliance: standard              # essential, standard or regulated
    promotion:
      requiredApprovers: 1
      allowedRoles: [org-admin]
    network:
      egress:
        allowlist:                    # what the domains may ask for in the world outside
        - {host: api.stripe.com, port: 443}
  domains:
  - name: payments
    supplies:
      services: [api, ledger]         # a program and a database that others may use
      port: 8080                      # of the program. A database, cache or queue has its own
      databases:
      - {name: ledger, access: read}  # what the others may do in it: read, or write
  - name: reports
    consumes:
    - {domain: payments, services: [api], port: 8080}                         # for every program of reports
    - {domain: payments, services: [ledger], port: 5432, computes: [monthly]} # only for this one
```

A domain that uses the database of another one gets a login of its own, with these rights and no more. chorister puts it into a Secret and takes it away with the link. To
use something of another **application**, declare it under `links`; it opens when the other side names you in `supplies.consumers`.

In production all of this opens only after **somebody else has approved it**, and between two applications somebody on each side: [Who approves a link](approve-a-link.md).

## What runs in it

Those who develop write the **components**: `ChoCompute` (programs and jobs), `ChoDatabase` (PostgreSQL, run by StackGres),
`ChoQueue` (NATS), `ChoCache` (Dragonfly), `ChoStorage` and `ChoNetwork` (ways out to the hosts above, and in from the internet). For the domain `payments`:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata:
  name: ledger
spec:
  engine: postgres
  size: small
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
spec:
  image: registry.example.com/payments-api:1.4.0
  port: 8080
  metrics: {port: 9090}               # collected in production, and shown in Grafana
  env:
  - name: DATABASE_URL
    valueFrom:
      secretKeyRef: {name: payments--database--ledger-credentials, key: uri}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata:
  name: api
spec:
  egress:
    allowlist: [api.stripe.com]       # one of the hosts that the application allows
```

They first go into a **sandbox**, a closed and empty room for one person, and from there into production by a **promotion**:

```
chorister apply      puts a file into a sandbox, never into production
chorister diff       compares the sandbox with production
chorister promote    asks for the promotion
chorister approve    is for somebody else, who sees every change first
```

`chorister serve` shows applications, requests and what a promotion changes in a browser.

## How strict

`compliance` decides how strict chorister is: from `standard` on, every image is scanned before a promotion and each day after it, and `regulated` allows
only confidential and restricted domains. [SECURITY_COMPLIANCE.md](../SECURITY_COMPLIANCE.md) has the rest, and which controls of SOC 2, ISO 27001 and the
CIS benchmark each check of `chorister admin compliance report` supports. It makes nobody compliant.

[All fields](reference/fields.md) has every field with its default, and says which ones aren't built yet.

[config/samples](../config/samples/README.md) has one file for each kind, with comments, that you can apply.
