# Begin with your own application

**When you need it:** you have seen the shop from [Getting started](getting-started.md), and now a program of your own shall run with chorister.

This page goes from an installed chorister to your first program in production. Take one small program first, one that needs no database. The rest can follow when you know the way.

## Before you begin

- **chorister runs in the cluster.** `kubectl get pods -n cho-system` shows it. If not: `chorister setup --image ...`, as in [step 2 of Getting started](getting-started.md#2-install-it). [What your cluster needs](requirements.md) says what has to be there.
- **Your people can log in to the cluster**, each with a name of their own. chorister makes no accounts. Each one sees their name with `kubectl auth whoami`. With one login for all, nobody can approve anything.
- **There are at least two of them**: one who develops, and one who approves.
- **The image of your program** is in a registry that the cluster can pull from without a login. A ChoCompute can't name a login for a registry.
- **The program doesn't need root.** chorister starts nothing as root. If the image doesn't name another user, `runAsUser` in the file does.

The page calls the application `library`, the domain `lending`, and the program `lending-api`. Dana develops and Olga approves: [who types what](example-shop.md#who-types-what). Put your own names in their place.

## 1. Decide on the domains

A domain is a part of your business that one team looks after. Read [What a domain is, and where to draw the line](domains.md). It has questions that help. Two things matter now:

- **Begin with few**, two or three. One is enough to try this page. A new domain can come at any time.
- **Choose the names with care.** An application and a domain can't be renamed.

## 2. Make the application

As the administrator:

```bash
chorister admin app create library --owners platform@example.com --domains lending
```

`--owners` says whom to ask about it. It gives nobody access. For more domains, write `--domains lending,catalog`. chorister makes a namespace for each, here `library-lending`. That is production, and it is empty.

This is an object of the kind ChoApplication. To keep it in Git, as you should later, write it to a file with `kubectl get choapplication library -n cho-system --output yaml`, and take out `status` and what `metadata` has besides `name` and `namespace`. [What you write](what-you-write.md#the-application) shows such a file.

## 3. Say who works in it

As the administrator:

```bash
chorister admin member add --app library --domain lending --identity dana@example.com --role developer
chorister admin member add --app library --domain lending --identity olga@example.com --role org-admin
chorister sandbox create --app library --domain lending --name dana-lending --owner dana@example.com
chorister wait --for Ready --type sandbox --name dana-lending
# until Dana may work in it, usually a few seconds
for i in {1..60}; do kubectl auth can-i create chocomputes.chorister.dev -n library-lending-sandbox-dana-lending --as dana@example.com > /dev/null 2>&1 && break; sleep 1; done
```

A `developer` works in their own sandboxes. An `org-admin` approves, for all domains of the application. A sandbox belongs to one person, so each one who develops gets one. [Add and remove people](people.md) has more.

**Do this before you declare any link.** Somebody who gets the right to approve only after you wrote a link can't approve that link.

## 4. Write the program

Dana writes a file, `lending.yaml`. This one runs. Put your image and your port into it:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: lending-api
spec:
  image: hashicorp/http-echo:1.0
  args: ["-listen=:8080", "-text=hello from the library"]
  port: 8080
```

If you come from a Deployment, this is where things go:

| In your Deployment and Service | In a ChoCompute |
|---|---|
| `image`, `command`, `args`, `replicas`, `resources` | The same names, directly under `spec` |
| the port of the container and the Service | `port`. chorister makes the Service, with the name of the program |
| `env` | `env`, written the same way |
| a password or a key from a Secret | [Give a program a key or a password](give-a-program-a-key.md) |
| `envFrom`, volumes, a ConfigMap as a file | Not possible. Put settings into `env`, or into the image |
| an Ingress | [Publish a path to the internet](publish-to-the-internet.md). Much is missing there |
| a CronJob | `variant: cronjob` and `schedule` |

[All fields](reference/fields.md#chocompute) has the rest.

## 5. Try it in the sandbox

As Dana:

```bash
chorister apply --app library --domain lending --sandbox dana-lending --file lending.yaml
chorister wait --for Ready --type compute --name lending-api --namespace library-lending-sandbox-dana-lending
kubectl logs -n library-lending-sandbox-dana-lending deployment/lending-api
```

If it doesn't get `Ready`, `kubectl describe pod -n library-lending-sandbox-dana-lending` says why. Usually it is one of these:

- **`ImagePullBackOff`**: the cluster can't get the image.
- **`runAsNonRoot`**: the image would start as root. Set `runAsUser: 1000`.
- **The program can't reach something.** Everything outside the domain is closed. [An outside API](call-an-outside-api.md) has to be allowed. A program in another domain can't be reached from a sandbox at all.

## 6. Bring it into production

As Dana:

```bash
chorister promote --app library --domain lending --sandbox dana-lending
```

It prints what would change, and the name of the request. Olga looks at it, and approves. As Olga, with the name of your request:

```bash
chorister requests --app library
chorister approve library-lending-5ndsp --confirm
```

## How you see that it worked

As Dana:

```bash
chorister wait --for Completed --type promotion --name library-lending-5ndsp --timeout 10m
kubectl get pods -n library-lending
```

One pod runs in `library-lending`. [Bring a change into production, and undo it](promote-and-undo.md) goes on from here.

## 7. Then the next parts

Take them one at a time, and look each time that it works:

1. **More programs of the same domain.** Inside a domain everything reaches everything, so they need no link. Put them into the same sandbox. A promotion makes production the same as the sandbox, so what isn't in there goes.
2. **A database**: [What you write](what-you-write.md#what-runs-in-it) has an example. Your cluster needs StackGres for that. [Set up backups](restore-a-database.md) before there is anything to lose. chorister doesn't take a database over that runs somewhere else. You make a new one and copy the data.
3. **The second domain**, as in step 2 of [Connect two domains](connect-two-domains.md#the-new-domain), and the link between them.
4. **How strict it shall be**: `policy.compliance` is `essential` at first. [Security and compliance](../SECURITY_COMPLIANCE.md) says what the other levels ask for.

If you want to begin again: `chorister admin app delete library --confirm` deletes the application with everything in it.
