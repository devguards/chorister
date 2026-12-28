# What a domain is, and where to draw the line

A domain is a part of your application that belongs together. chorister puts a wall around each domain, with a door only where you ask for one. So where you draw the lines matters more than any other setting. This page helps you to draw them.

## A shop

Picture an online shop. Ten programs run in it:

- `storefront` shows the pages, `catalog-api` knows the articles, and `search` finds them.
- `cart` keeps what a customer has chosen, `orders-api` turns it into an order, and `order-mails` sends the confirmation.
- `payments-api` charges the card, and `refunds` pays money back.
- `stock` knows what is on the shelves, and `labels` prints the stickers for the parcels.

Three questions about them:

**Who changes what?** The people who work on the pages change `storefront`, `catalog-api` and `search`, often all three at once. They never touch `refunds`. Those who look after payments do, and nobody else should.

**What has to talk to what?** `cart` asks `payments-api` to charge a card. `search` has no reason to ask `payments-api` for anything.

**What if one is broken into?** Say `search` has a hole and somebody gets in. In a plain Kubernetes cluster every pod can reach every other pod, so from there they can try `payments-api`, its database, and everything else. With a wall between them, they get no further than the catalog.

All three answers draw the same lines:

```mermaid
flowchart LR
  subgraph catalog
    storefront ~~~ catalog-api ~~~ search
  end
  subgraph orders
    cart ~~~ orders-api ~~~ order-mails
  end
  subgraph payments
    payments-api ~~~ refunds
  end
  subgraph warehouse
    stock ~~~ labels
  end
  catalog -- "orders-api" --> orders
  catalog -- "stock" --> warehouse
  orders -- "payments-api" --> payments
  orders -- "stock" --> warehouse
```

Four domains, and four links between them. An arrow is a link: it says who may ask whom, and for what. Where there is no arrow, nothing gets through. `catalog` can't reach `payments`, whatever happens in there.

## The rule

**Things that change together and are one team's business go into one domain. What two domains say to each other goes through one declared link.**

A domain is a part of the *business*: orders, payments, the warehouse. It is not

- **a layer or a technology.** "frontend", "backend", "database" and "workers" are no domains. A new field in an order would touch all four of them.
- **one program.** Ten programs aren't ten domains. `cart` and `orders-api` change together, so they stay together.
- **a stage.** You need no domain for testing. For that, chorister has [sandboxes](how-it-works.md#sandbox).

## How two domains agree on a link

Every arrow in the picture has two ends, and each end has its own word in chorister.

Take the arrow from `orders` to `payments`. When a customer buys something, `orders-api` asks `payments-api` to charge the card. So:

- `payments` **offers** something to others: its program `payments-api`. chorister's word for this is `supplies`.
- `orders` says that it **uses** it. chorister's word for this is `consumes`.

It is like a shop counter. Behind it stands the one that supplies. In front of it stands the one that comes and asks: that one consumes.

```mermaid
flowchart LR
  O["orders<br/><b>consumes</b>"] -- "1. request: charge this card" --> P["payments<br/><b>supplies</b> payments-api"]
  P -. "2. answer: done" .-> O
```

In the file of the application, each domain says its own side. The same number marks the words that have to fit together:

<table>
<tr><th>payments offers it</th><th>orders uses it</th></tr>
<tr><td>

```yaml
- name: payments               # ①
  supplies:
    services: [payments-api]   # ②
    port: 8080                 # ③
```

</td><td>

```yaml
- name: orders
  consumes:
  - domain: payments           # ①
    services: [payments-api]   # ②
    port: 8080                 # ③
```

</td></tr>
</table>

**Which side am I?** Look at who *begins*. Whoever calls the other one consumes, and whoever waits to be called supplies. It doesn't matter which way the data goes. `orders` sends the amount *to* `payments`, and still `orders` consumes, because it makes the call. The answer comes back over the same connection by itself, so you declare nothing for it. With a queue it is the same: the domain that has the queue supplies it. Whoever puts messages in or takes them out has to call the queue, and so consumes it.

**Who writes which side?** Those who look after `payments` decide what `payments` offers. Those who look after `orders` know what `orders` needs. Both sides are in one file here, because the two domains are in one application, and an administrator applies it.

**Why both?** So that nobody can open a way into `payments` just by saying that they need it, and nobody has to guess who uses what. If only one side says it, nothing opens:

| Only this side says it | What happens |
|---|---|
| `orders` consumes, but `payments` doesn't supply it | Kubernetes refuses the file, and you read why: `domain "orders" consumes "payments" but "payments" does not declare supplies` |
| `payments` supplies, but nobody consumes it | The file is fine, and the offer waits for an approval like a link. But no domain gets in, because none asked for it |

When both sides fit, the link still waits until [a second person approves it](approve-a-link.md). That holds for production.

**Between two applications** it works the same way, with one difference: each application has its own file, so neither side sees what the other wrote. Say `orders` in the application `shop` needs `ledger` in the application `bank`. `shop` asks with `links`, and `bank` has to name the guest in `supplies.consumers`:

```yaml
# in the file of shop: we use it
links:
- {name: ledger, target: bank, targetDomain: ledger, port: 8080, consumers: [orders]}
# in the file of bank, in its domain ledger: we offer it, and to whom
supplies: {services: [api], port: 8080, consumers: [{application: shop, domain: orders}]}
```

On each side somebody else approves. While `bank` doesn't name `shop`, the link stays closed. Once the side of `shop` is approved, `kubectl describe choapplication shop -n cho-system` says so in the condition `LinksReady`: `application "bank" has not agreed`, and what to add there.

## What a domain gives you, and what it costs

| | Inside one domain | Between two domains |
|---|---|---|
| Who reaches whom | Everything reaches everything | Only what one offers, the other asks for, and a second person approved |
| Programs and databases | Together in one Kubernetes namespace, such as `shop-payments` | Each domain has its own namespace |
| People | A membership is for one domain: developers work in sandboxes of it | It gives them nothing in the namespace of another domain. Only an `org-admin` can approve for all domains of the application |
| Passwords of databases | Any program can use them | The other domain gets a login of its own, which can only read unless you say otherwise |

More domains mean smaller damage when something goes wrong. They also cost something:

- **Each link is work.** Somebody declares it, and somebody else reads and approves it.
- **A sandbox reaches no other domain.** While you develop `cart` in a sandbox, it can't ask `payments-api`. You find out in production whether the two understand each other, or you put a stand-in for the other side into the sandbox and take it out before you promote. This hurts most when two domains really were one.
- **Links can't go round in a circle.** If `orders` asks `payments`, then `payments` can't ask `orders`. chorister refuses that, also over a third domain.

## Good and bad cuts

| Bad | Better | Why |
|---|---|---|
| `frontend`, `backend`, `database` | `catalog`, `orders`, `payments` | With layers every change touches all of them, and whoever gets into the backend has all the data |
| `cart`, `orders-api` and `order-mails` as three domains | One domain `orders` | The same people change them on the same day. Three walls protect nothing here |
| One domain `shop` with everything | At least `payments` apart | Whoever breaks into the search can try the payments |
| `common`, with the login, the mails and the exchange rates | `accounts` for the login. The mails stay with those who send them | Everybody uses `common`, so every change to it is a risk for everybody, and nobody feels responsible for it |
| `team-red`, `team-blue` | The name of what they look after | Teams get new names and new work. Payments stay payments |

## Questions that find the line

Take two programs and ask:

1. If I change one, do I usually have to change the other? **Yes: together.**
2. Do the same people look after both? **No: apart.**
3. Do they need the same database, with all its tables? **Yes: together.** If one only wants to know a few things from it, that is a link.
4. If somebody breaks into one, is it bad if they also reach the other? **Very bad: apart.**
5. Can I say in one sentence what one asks of the other ("charge this card")? **Yes: that can be a link.** If you need a page for it, they belong together.

If the answers disagree, 3 usually decides: two domains that share their tables aren't really two.

## When you aren't sure

**Begin with few.** Two or three domains are enough for a start. Take apart what is dangerous or belongs to other people, and leave the rest together. A line that is missing shows itself: two teams get in each other's way in one domain.

To split a domain later is possible, but chorister doesn't do it for you:

- **Programs** are easy. Declare the new domain, make a sandbox in it, put the program there and promote it. Then change the links: what the program needs and who needs it. At the end, promote the old domain from a sandbox that has everything but that program, and it goes away there. Its address changes, because the namespace is part of it: `labels.shop-warehouse` becomes `labels.shop-shipping`. So whoever calls it has to change, too.
- **Databases stay where they are.** chorister can't move one into another domain, and a backup can only be [restored](restore-a-database.md) into the same application, domain and database. A database in the new domain begins empty, and you copy the data yourself. The new domain can read the old database over a link while you do that.
- **A domain can't be renamed.** Another name is another domain: you make the new one and take out the old one. chorister then deletes the old namespace with everything in it. If there is a database, chorister makes a last backup first. If it can't, it refuses, until an administrator gives up the data by name. The backup can't be restored under the new name.

So the names and the databases are what to think about twice. Programs you can still move.

## Common wrong turns

**Everything asks everything.** If you draw the picture and it has nearly as many arrows as it could have, the lines are in the wrong place. Look for the two domains with the most between them, and make them one.

**A shared database.** Say `orders` and `warehouse` both write into the same tables. Then neither can change a table without asking the other, and a mistake in one breaks both. Give each its own database, and let one ask the other's program. It is possible to let another domain [into a database](#a-shop-in-yaml), for reports for example. Then let it only read.

**A circle.** `orders` tells `warehouse` what to pack, and `warehouse` wants to tell `orders` what was sent. That would be two arrows in both directions, which chorister refuses. Turn one round: `orders` asks `stock` from time to time what was sent, or `warehouse` puts it into a queue of its own that `orders` reads. Both go the way of the arrow that is there already. If that feels wrong all the time, they may be one domain.

**A domain "common".** What several domains need is often no program at all but a piece of code. Put that into a library which each of them builds in. If it is a program with a purpose, such as the login, give it a domain with the name of that purpose, and somebody who looks after it.

## When to make a second application

Domains are parts of one application. Some things hold for the whole application: how strict the rules are (`compliance`), who may approve (`allowedRoles`), and an `org-admin` counts in all of its domains. It is also deleted as a whole.

So make a second application if

- **other people decide.** Bookkeeping has its own bosses, and nobody from the shop should approve anything there.
- **other rules hold**, for example because only one of them is audited strictly.
- **one could go on without the other.**

Two applications can be linked too. Then both sides declare the link, and [somebody on each side approves it](approve-a-link.md#a-link-between-two-applications).

## A shop in YAML

This is the picture from above, as chorister reads it. The ten programs aren't listed, because a domain only says what it offers to others (`supplies`) and what it uses from them (`consumes`):

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata:
  name: shop
  namespace: cho-system
spec:
  owners: [platform@example.com]
  policy:
    compliance: essential
    promotion:
      requiredApprovers: 1
      allowedRoles: [org-admin]
  domains:
  - name: catalog
    consumes:                          # what this domain uses from others
    - {domain: orders, services: [orders-api], port: 8080, computes: [storefront]}
    - {domain: warehouse, services: [stock], port: 8080, computes: [storefront]}
  - name: orders
    supplies: {services: [orders-api], port: 8080}     # what others may use
    consumes:
    - {domain: payments, services: [payments-api], port: 8080, computes: [orders-api]}
    - {domain: warehouse, services: [stock], port: 8080, computes: [orders-api]}
  - name: payments
    supplies: {services: [payments-api], port: 8080}
  - name: warehouse
    supplies: {services: [stock], port: 8080}
```

`payments` offers `payments-api` and nothing else, so `refunds` stays out of reach for everybody. `computes` makes a link even narrower: only `orders-api` gets through, and not all of `orders`. In production each link opens only after [somebody else has approved it](approve-a-link.md).

Now say the bookkeepers want a report each month. The report reads the orders, and nothing in the shop waits for it. That is a fifth domain, and it may read one database of `orders`:

```yaml
domains:                             # only the two that this is about
- name: orders
  supplies:
    services: [orders-api, orders]   # a program, and a database called "orders"
    port: 8080                       # of the program. A database always has 5432
    databases: [{name: orders, access: read}]
- name: reports
  consumes:
  - {domain: orders, services: [orders], port: 5432, computes: [monthly]}
```

## If you know domain-driven design

What chorister calls a domain, people who know domain-driven design call a *bounded context*: a part of the business inside which words have one meaning and one team decides. An "order" in the warehouse is a parcel to pack, and for payments it is an amount that somebody owes. [Martin Fowler explains it](https://martinfowler.com/bliki/BoundedContext.html) in a few paragraphs.
