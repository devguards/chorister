# Bring a change into production, and undo it

**When you need it:** something works in your sandbox and shall go into production. Or it is in production, and you wish it weren't.

Nobody changes production by hand, not even an administrator. The way in is a **promotion**: you ask, chorister shows every change, and somebody else approves.

## Before you begin

- You have a sandbox in the domain, and are at least `developer`.
- Somebody else can approve, and didn't change anything in the sandbox. Whoever asked or changed it can't approve.
- **The sandbox has everything that production shall have.** A promotion makes production the same as the sandbox. What the sandbox lacks goes: programs and ways out are deleted, databases, queues, caches and storage are put away in an archive for at least 30 days.

## Steps

The example: Dana has a new version of `payments-api` in the sandbox `dana`.

**1. Put it into the sandbox, and look what would change:**

```bash
chorister apply --app shop --domain payments --sandbox dana --file payments.yaml
chorister diff --app shop --domain payments --sandbox dana
```

Read the part about what is removed with care.

**2. Ask for the promotion:**

```bash
chorister promote --app shop --domain payments --sandbox dana
```

It prints all changes and makes a request with a name like `shop-payments-5ndsp`. Leave the sandbox alone from now on. If it changes, the request is no longer good: it still takes an approval, and then it fails. So ask again after a change, and let somebody [reject](reference/commands.md#chorister-reject) the old request.

**3. Somebody else looks and approves:**

```bash
chorister requests --app shop
chorister approve shop-payments-5ndsp
chorister approve shop-payments-5ndsp --confirm
```

If they don't want it: `chorister reject shop-payments-5ndsp`.

## How you see that it worked

```bash
chorister wait --for Completed --type promotion --name shop-payments-5ndsp --timeout 10m
```

It ends with `Condition "Completed" met on promotion/shop-payments-5ndsp`.

## If it doesn't work

`chorister get promotion shop-payments-5ndsp` says at its end how it is and why.

- **It waits.** It says for what: an approval, a scan of the images, or the audit log.
- **It failed.** What was copied before that stays in production. Correct the sandbox and ask again. If the new program doesn't start, the promotion fails after ten minutes.
- **The domain is isolated.** Somebody [cut it off](isolate-a-domain.md). A request that is approved meanwhile fails, and changes nothing. Ask again when the isolation is over.

## Undo it

There is no command that rolls a promotion back. You promote the earlier version instead, and that takes an approval like any other change:

**1.** Take the files as they were before, from where you keep them, such as Git. If you don't have the earlier image any more, the earlier request does: `chorister requests --app shop --status completed` lists them, and `chorister get promotion NAME --output yaml` shows the images with their exact version, `sha256:...`.

**2.** Apply them to the sandbox. What you added since and don't want any more isn't taken out by that. Delete it there: `kubectl delete chocompute NAME -n shop-payments-sandbox-dana`.

**3.** Look at the difference, ask, and let somebody approve, as above.

**What this doesn't undo:** what programs did to the data. A changed table stays changed, and deleted rows stay deleted. For that there is [Get a database back](restore-a-database.md). A database that a promotion took out is in the archive, and comes back with its data when a promotion has it again before its time there is over.

If it can't wait for an approval because damage is being done, [cut the domain off](isolate-a-domain.md) first.

So keep the files of every version, and change tables in steps with which the earlier version of the program still works.
