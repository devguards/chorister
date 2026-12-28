# Give another domain access to a database

**When you need it:** a domain has to read, or sometimes write, what is in a database of another domain. For example, the bookkeepers want a report each month about the orders.

Think twice first. If both domains need the same tables all the time, [they may be one domain](domains.md#questions-that-find-the-line). If one only asks for a few things, a link to a program is safer than a link to its tables: see [Connect two domains](connect-two-domains.md).

## Before you begin

- Your cluster has StackGres. Without it there are no databases. `chorister admin cluster requirements` says whether it is there.
- The database is in production. In a sandbox no other domain gets in.
- The domain that has the database isn't `sensitivity: restricted`. Into such a domain others can only send HTTP, so its databases, queues and caches stay closed for them.
- You are an administrator, and somebody else can approve: their membership has to be there before you write the link.
- There is room for the database twice while its sandbox is there: the one in the sandbox and the one in production run at the same time. A `small` one asks for about 1 CPU, see [Sizes](reference/sizes.md).

**The example** goes on with the shop from [Getting started](getting-started.md). It needs two more domains: `orders` with the ChoDatabase `orders`, and `reports` with the program `monthly`, which reads it. [Connect two domains](connect-two-domains.md#the-new-domain) shows how to add a domain with a sandbox. [How to type something as Dana or as Olga](example-shop.md#who-types-what) is on the page about the shop.

## Steps

**1. Declare both sides** in the ChoApplication. The administrator does that with `kubectl edit choapplication shop -n cho-system`:

```yaml
domains:
- name: orders
  supplies:
    services: [orders-api, orders]   # a program, and the database
    port: 8080                       # of the program only
    databases:
    - {name: orders, access: read}   # what others may do: read, or write
- name: reports
  consumes:
  - domain: orders
    services: [orders]
    port: 5432                       # a database always has this one
    computes: [monthly]              # only this program gets in
```

`read` is what you get if you leave `databases` out. `write` lets the others add, change and delete rows, but not tables. It holds for every domain that uses this database.

**2. Somebody else approves it**, as in [Connect two domains](connect-two-domains.md#steps).

**3. Take the login from the Secret.** chorister makes a user in PostgreSQL for each domain that comes in, here `shop.reports`, and puts its login into a Secret in the namespace of that domain. The name has four parts:

```
<your domain>--from--<namespace of the database>--<database>-credentials
```

The program names it like this:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: monthly
spec:
  image: registry.example.com/monthly:1.0.0
  variant: cronjob
  schedule: "0 5 1 * *"
  env:
  - name: DATABASE_URL
    valueFrom:
      secretKeyRef: {name: reports--from--shop-orders--orders-credentials, key: uri}
```

The Secret also has `host`, `port`, `database`, `username` and `password`.

**4. Bring the program into production** with a [promotion](promote-and-undo.md). In a sandbox the Secret isn't there, so the program doesn't start in it. You can promote it all the same.

## How you see that it worked

As the administrator:

```bash
kubectl describe choapplication shop -n cho-system
```

Look for the condition `DataLinks`. When all is ready, it names the Secret, the user and what the user may do: `only read`, or `read, and add, change and delete rows`. That takes about a minute after the approval, because PostgreSQL has to get the user first.

## If it doesn't work

| What you see | What to do |
|---|---|
| `The way is closed until its login is ready` in `DataLinks` | Wait a minute. If it stays, look at the ChoDatabase that the message names |
| `permission denied for table ...` | The table was made by somebody else than the owner's login. Let the programs of the domain that has the database make its tables |
| The program can't write | `access` is `read`. A change to `write` needs an approval |
| The password isn't taken any more | The program may have changed it itself. Ask for a new one: `kubectl annotate --overwrite choapplication shop -n cho-system chorister.dev/new-password=orders/orders/shop.reports` |

## Queues and caches

They work the same way, with port 4222 for a queue and 6379 for a cache, but **they ask for no login**. Every program that gets in can read and change everything in them. So name the programs in `computes`.

## To end it

Take it out of `consumes` or `supplies`. The way and the Secret go at once. Within about a minute the open connections end and the user is gone.
