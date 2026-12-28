# Bring a change into production, and undo it

**When you need it:** something works in your sandbox and shall go into production. Or it is in production, and you wish it weren't.

Nobody changes production by hand, not even an administrator. The way in is a **promotion**: you ask, chorister shows every change, and somebody else approves.

## Before you begin

- **The example** is the shop from [Getting started](getting-started.md), with `payments-api` in production and in Dana's sandbox `dana`. If you don't have it, [make it](example-shop.md#make-the-shop). That page also says [how to type something as Dana or as Olga](example-shop.md#who-types-what).
- For your own application: you have a sandbox in the domain, and are at least `developer`.
- Somebody else can approve, and didn't change anything in the sandbox. Whoever asked or changed it can't approve.
- **The sandbox has everything that production shall have.** A promotion makes production the same as the sandbox. What the sandbox lacks goes: programs and ways out are deleted, databases, queues, caches and storage are put away in an archive for at least 30 days.

## Steps

Dana has a new version of `payments-api`, which answers "hello again".

**1. Put it into the sandbox, and look what would change.** As Dana:

```bash
cp payments.yaml payments-before.yaml    # to undo it later
cat > payments.yaml <<EOF
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: payments-api
spec:
  image: hashicorp/http-echo:1.0
  args: ["-listen=:8080", "-text=hello again"]
  port: 8080
EOF
chorister apply --app shop --domain payments --sandbox dana --file payments.yaml
chorister diff --app shop --domain payments --sandbox dana
```

Read the part about what is removed with care.

**2. Ask for the promotion.** As Dana:

```bash
chorister promote --app shop --domain payments --sandbox dana
```

It prints all changes and makes a request with a name like `shop-payments-5ndsp`. Leave the sandbox alone from now on. If it changes, the request ends within seconds, and you ask again.

**3. Somebody else looks and approves.** As Olga, with the name of your request:

```bash
chorister requests --app shop
chorister approve shop-payments-5ndsp
chorister approve shop-payments-5ndsp --confirm
```

The first `approve` only shows what would change, and ends with `nothing is approved yet`. The second one approves it.

If they don't want it: `chorister reject shop-payments-5ndsp`.

## How you see that it worked

As Dana:

```bash
chorister wait --for Completed --type promotion --name shop-payments-5ndsp --timeout 10m
```

It ends with `Condition "Completed" met on promotion/shop-payments-5ndsp`. In the shop, `kubectl logs -n shop-web deployment/page --tail 2` now shows `hello again`.

## If it doesn't work

`chorister get promotion shop-payments-5ndsp` says at its end how it is and why.

- **It waits.** It says for what: an approval, a scan of the images, or the audit log.
- **It failed.** What was copied before that stays in production. Correct the sandbox and ask again. If the new program doesn't start, the promotion fails after ten minutes. With the reason `WaysChanged`, a link of the domain was approved while the request waited. Nothing was copied then: ask again, so that the approvers see the link too.
- **You gave a program a new name.** To chorister that is a new program, and the old one goes. What goes, goes at once, unless everything that it opens, its public paths and outside hosts, goes over to another program: then the old one answers until the new one runs. If the new one doesn't, the promotion fails after ten minutes, and its message names what is still there. If somebody else takes the old one away while it waits, the audit log says so. Correct the sandbox and ask again. If you ask again without a change to the new program, the old one goes right away, even if the new one still doesn't run. The approvers read that then. If the quota of the domain has no room for both, the old one goes first, and the approvers read that too. If your other programs call it by its name, promote the new one next to the old one first, and take the old one out with the next promotion.
- **The domain is isolated.** Somebody [cut it off](isolate-a-domain.md). Until that is over, nobody can ask for a promotion or approve one, and chorister says why. A request from before stays, and can be approved afterwards.

## Undo it

There is no command that rolls a promotion back. You promote the earlier version instead, and that takes an approval like any other change:

**1.** Take the files as they were before, from where you keep them, such as Git. If you don't have the earlier image any more, the earlier request does: `chorister requests --app shop --status completed` lists them, and `chorister get promotion NAME --output yaml` shows the images with their exact version, `sha256:...`.

**2.** Apply them to the sandbox. As Dana:

```bash
chorister apply --app shop --domain payments --sandbox dana --file payments-before.yaml
```

What you added since and don't want any more isn't taken out by that. Delete it there: `kubectl delete chocompute NAME -n shop-payments-sandbox-dana`.

**3.** Look at the difference, ask, and let somebody approve, as above.

**What this doesn't undo:** what programs did to the data. A changed table stays changed, and deleted rows stay deleted. For that there is [Get a database back](restore-a-database.md). A database that a promotion took out is in the archive, and comes back with its data when a promotion has it again before its time there is over.

If it can't wait for an approval because damage is being done, [cut the domain off](isolate-a-domain.md) first.

So keep the files of every version, and change tables in steps with which the earlier version of the program still works.
