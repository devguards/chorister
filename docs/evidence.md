# Evidence for an audit

**When you need it:** somebody asks you to show who could reach what, who changed production and who allowed it. If the audit is still months away, begin with [Prepare for an audit](prepare-for-an-audit.md).

**Who does it:** an administrator of the cluster collects it. The auditor checks it, and needs no cluster for that: see [Checking a bundle](#checking-a-bundle).

This opens a way to the audit log, collects everything about one application, and writes it into one file:

```bash
kubectl port-forward -n cho-monitoring svc/loki 3100:3100 > /dev/null &
sleep 3    # until the way is open
export CHORISTER_LOKI_URL=http://localhost:3100
chorister admin evidence collect --app myproduct --since 90d --output myproduct.tar.gz
```

The bundle is for somebody who has no access to the cluster. `SUMMARY.html` says in words what is in it. It is one file without scripts that opens in any browser, also without a network, and can be printed; `SUMMARY.md` is the same as plain text. Its first line says whether anything was found wrong. Part 1 lists that, the worst first, one line for each cause with when it began and where to look; then what was wrong and is over; then what the rules allow and somebody should look at all the same; then what could not be checked, first what could hide an open path. What happened several times, such as a rule that somebody took away again and again, is one line too: how often, how long in all, the first and the last time, and what to look at. One more part then lists every single time with its events. Part 2 has the paths: first any that isn't as declared, each in its own line, then the ways between domains and to the world outside, then in one line for each reason what every program needs, such as looking up names. It explains the words in its tables. The other files hold what it is made from, as JSON: who can reach what, the network policies, promotions with who approved them, memberships, image scans, compliance checks and the audit log. `manifest.json` has the SHA-256 of every file, and says when, by whom and from which cluster the bundle was made. All times are UTC.

- **It holds personal data**: who asked, who approved, who has access. The files can only be read by the user who made them. The audit log in the bundle is that of the whole cluster, also with the events of other applications, because its chain can't be checked otherwise.
- `--since` is about the audit log. Everything else is as it is at that moment, not over the period.
- Part 1 of the summary has everything that is wrong at the time of collection, however long ago it began, and everything that was wrong for a while in the period. For that, the bundle also has the events from before the period that say how something still wrong at its start began. If the log doesn't reach back that far, the line has no beginning ("Until ...").
- Part 1 says what is known, not who is guilty. chorister puts a seal on what it checked or wrote itself, such as approvals. Something without one is not counted, and part 1 says when the key for the seals was made, because what was sealed with a lost key looks the same.
- Access that chorister gave is compared with its end and with the last event about it. Part 1 names access that goes on after its end, and access that the log doesn't know or has otherwise.
- Rights without a membership and components without a promotion are known from the controller. If it gave no sign of life for two hours, part 1 says so.
- If the log lacks the event that something is over, the bundle goes by what the cluster said when it was collected. For what stands next to the audit log, for what somebody changed of the monitoring stack and for the ChoCluster that is `cluster` in `application.json`; a bundle of an older version doesn't have it, and calls such a thing wrong now.
- What chorister has noted and the log doesn't have yet, for example because Loki is down, is under `notLogged` in `application.json`, with all that these events say. Part 1 names them under what could not be checked, without people: nothing in the bundle shows that chorister wrote them.
- Beside each approval of a link stands what chorister remarked about the approver. For the approval at the other end, in another application, only the event stands there: the remark names a membership of that application, and is in its own evidence.
- For each promotion, part 3 has who asked, who changed the sandbox since the last one, and who approved, with what chorister remarked about the approver. Nobody can approve what they asked for or are on record as having changed. The first answer says for how many approvals the events show that chorister checked this, and for how many they don't, for example because they are older than the check.
- What can't be read is named in the summary and the manifest, with the reason. The bundle is written all the same, but the command fails unless you add `--allow-partial`. A finding, such as an open path, is no failure of this command.
- **No passwords.** Secrets are never read. Values that may be secret are replaced by `***`, in the bundle and already in the audit log: environment variables, commands and arguments, HTTP headers, annotations and labels that people made up, logins and parameters in addresses, and the description of a change. Names stay. One exception: when somebody changes a Deployment or the like of chorister, or starts a pod past it, the log and part 1 show the command and the arguments, before and after, because they are what ran, but without what may be a secret in them (below). From other texts chorister takes out what looks like a password or a token, but it can't recognise every one: don't use one as a name or in a path. The checksum of a promoted change also covers the values that are left out, so whoever guesses a weak password could check the guess.
  - In commands and arguments, also in a text for a shell, `***` stands for the value of a `NAME=value`, an option or a JSON field whose name sounds like a secret (`DB_PASS`, `--token`, `SESSION_COOKIE`), for what comes after `-p` or right behind it, the password in `-u name:password`, logins in addresses, the values of headers after `-H`, passwords in SQL, and what `echo` or `cat` passes to a program that reads a password (`passwd`, `sudo -S`, `--password-stdin`), also out of `( )` and through `tee`. What a shell gets there, or runs from a file that the script writes, is shown without the secrets in it. For `htpasswd -b`, `rabbitmqctl add_user`, `vault login`, `mc alias set` and the users of `redis-cli` chorister knows which word is the password. It ends with the word: what runs next is always shown. Sometimes a harmless word is hidden too, such as a port after `-p` of a program that chorister doesn't know.
  - In all other fields that somebody changed past chorister, `***` stands for the value of a field whose name sounds like a secret (`password`, `accountKey` or `accountkey`, also in the options of a volume or the settings of StackGres) or is in an object with such a name (`passwords: {ada: ***}`), for such a name with its value in the middle of a text (`AccountName=shop;AccountKey=***`), for logins before a host, a registry or a share, for all behind the ? in the path of a probe, the values of its headers, and passwords in SQL, however they are quoted. A setting of PostgreSQL such as `archive_command` is read like a command. In a ConfigMap, the rest of the line after such a name goes, and the lines that belong to it: up to the quotation mark that ends it, those further in, or those after a `\`. So does the text of an XML element, the last part of a line of `.pgpass`, the hash of a password and the path of a webhook of Slack, Discord, Teams or Telegram. A file that is itself called `password`, `tls.key` or `tokens.csv` goes as a whole; in one called `secrets.yaml` or `credentials.json` the names stay. A script (`.sh`, or with a shell in its first line) is read like a command, and `.sql` like SQL: what runs behind a secret stays. SQL is read piece by piece, also behind `psql -c` or `mysql -e`: what stands in a comment or in quotation marks hides nothing outside of them, whatever it looks like. In other texts a password in no quotation marks goes up to the next blank, unless what follows a sign such as `;`, `'` or `)` can only be something else: a call, a comment, or the next setting. For `token=decrypt(x)` the name of the function stays (`token=decrypt(***)`). A few unquoted passwords with such signs in them show their end for that. If two entries of a list differ only in what is hidden, or two fields have the same name without it, the second gets a number, as in `[v:"***"] (2)`.
  - Some of this is no secret, and is hidden all the same: what else stands in an object called `tokens` or `credentials` if its name doesn't say what it is (`host`, `port`, `username`, the name of a Secret and its key stay), `primaryKey`, the rest of a line behind a secret, and lines in the quotation marks behind such a name. There is a `***` for each of these lines.
  - How somebody is let in stays, because auditors look for it: `--authorization-mode=Node,RBAC`, a route with `auth: none`, `POSTGRES_HOST_AUTH_METHOD=trust`. That is so only if the name says nothing but that (`auth`, or `auth` or `authorization` with `mode`, `type`, `method`, `scheme`, `mechanism` or `strategy`) and the whole value is made of words that chorister knows for it (`ways` in internal/redact/settings.go). One other word, and all of it is `***`; the same word behind `password` is `***`, too. In XML it is always hidden.
  - In a sentence, such as an error or a note, `***` stands for the word behind `password`, `token` and the like if it has a digit or a sign in it that no word of a language has (`log in with password hunter2`, `password (hunter2)`, `the password should be hunter2`), and behind `password:`, `password =`, `password ->`, `the password is` or `changed the password to` also for any other word with which the sentence ends. Whose password it is can stand between them (`password for grafana: x`), and `pass`, `pw`, `pwd` and `PIN` count too if a sign or `is` follows. So do `sshpass -p x`, `curl -u ada:x`, `mysql -px`, `redis-cli -a x`, `docker login -p x` and `IDENTIFIED BY 'x'`. What says how it is with a password stays: `password: not set`, `password: 32 characters`, `the password was changed by dana`, `password: dana1 wrote it`. So do the names of Secrets, also with a random ending (`secret: main-login-x7k2p`), but not behind `password:`. A word about it that chorister doesn't know (`isState` in internal/redact/prose.go) is hidden behind `password:` like any other: `password: rotation`.
  - In a sentence these can't be told from others, and stay: a password that is a word of a language where a word about it could stand as well (`the password sunshine is weak`, `password (sunshine)`, `the password should be sunshine`, `credentials ada:sunshine`, or alone in the line below `password:`), one with blanks in it, one behind a comma, a semicolon or a dash if it looks like a name (`password - hunter2`), one in front of the word (`use hunter2 as the password`), in a table, and in other languages than English and German.
  - Not recognised is a secret with nothing around it that says so: as the name of something, as a working directory, in the path of an address, or in a setting with a harmless name.
  - Approvers see variables, but not what looks like a secret in them: `JAVA_OPTS=-Xmx1g -Dpass=***`. If the whole value is one and the name of the variable doesn't say so, they see it. The log and the bundle never have any variable.
  - What chorister logs for itself (`kubectl logs`) is cleaned the same way, also warnings and errors that the API server sends.
  - It can't recognise a secret that looks like any other word: `login ada hunter2`, `X=hunter2`, `connect("ada", "hunter2")` in Python, one in base64, or one that is put together from pieces. **So give secrets to a container as a variable from a Secret, never in a command.**
- Every request and approval in it is compared with the audit log: person, role, time, checksum, images and changed fields. One that the log doesn't know, or a request that is gone without an event, is under "What is wrong". What is older than the log is under "not checked". `verify` compares them again and fails on a difference.
- The command prints the digest of the manifest, which stands for the whole bundle. Give it to the auditor in another way than the bundle.

## An application that was deleted

The same command makes a bundle about an application that is gone, from the audit log alone. The summary says at the top who deleted it and when. It has what happened, what was wrong as far as chorister recorded it, who asked for and approved changes to production, and who had access from when to when. Who could reach what, the scans and the checks can't be shown any more, and the summary says that in each of these parts instead of calling them fine.

- Only the event `ApplicationDeleted` or `ApplicationGone` shows a deletion, and only if chorister wrote it for sure: the end of the log that the cluster knows has to lead to it, without a gap after it. A name that nobody had is an error and gives no bundle, also if somebody wrote into Loki that such an application was deleted. The error says then what is wrong with the log and which line it is.
- A line that somebody added, or a gap before the deletion, doesn't stop the bundle. The summary names it at the top of part 1, and `verify` fails because of it. What stands before the gap is marked as `not proven`. If only such an event says that somebody approved a change to production, part 1 names it under what nobody knows, and if only such an event says that there was another application with this name before, the bundle has what was before that too.
- `ApplicationGone` means that somebody took the application away past chorister, for example by removing its finalizer while the webhooks were off. chorister notices that within a minute, or when it runs again. The summary says between which times it went and that nobody knows who did it. What was wrong then isn't called over, because the namespaces may still be there.
- `--since` has to reach back to before the deletion. The error says how many days that takes. The summary says so if the application is older than the period.
- It also works after `chorister uninstall`, while nobody deletes the namespaces `cho-system` and `cho-monitoring`. Nothing in the cluster says then where the log is, so say it: `--loki-url http://localhost:3100` with the port-forward above. `uninstall` prints the commands, also without `--confirm`. `admin audit` and `admin audit verify` have the same flag.
- `verify` looks for the deletion in the log of the bundle: the application, the person, the time and the number of the event. Exactly the files that need the live application may be missing.
- If a new application has the name, you get the bundle of the new one, and its summary names the old one with its namespace, when it was deleted, and the number of the event. The new one can be in another namespace. A name is there once at a time, so nobody has to say in which. `--deletion NUMBER` collects the old one. `verify` fails on that bundle without `--allow-partial`, so that nobody takes it for evidence about the application that is there now.

You need the rights that `admin access` needs, and must be able to read chorister's own resources and ConfigMap `chorister-audit-head` in `cho-system`.

### Cleaning up after an application that is gone

After `ApplicationGone` the namespaces of the application are still there, with everything in them, and chorister looks after them no more. What ran goes on running. Nothing new starts there and no component changes anything, also not one that somebody writes by hand: its `Ready` says `NotPromoted`. The network rules stay, but if somebody changes them, nobody repairs them or writes that down. To clean up, make the ChoApplication again under the same name, with all the domains it had. chorister takes the namespaces back. Then delete it in the ordinary way:

```bash
kubectl get namespace -o custom-columns='NAME:.metadata.name,OWNER:.metadata.annotations.chorister\.dev/owner' | grep 'ChoApplication/cho-system/shop$'
kubectl apply -f shop.yaml
kubectl wait --for=jsonpath='{.status.domainNamespaces.pay}' choapplication/shop -n cho-system --timeout=2m
chorister admin app delete shop --confirm
```

The first command lists what is left: `shop-pay` is the domain `pay`. A domain that the new application doesn't have keeps its namespace; then do it again with that domain. Don't delete the namespaces by hand: this way chorister makes a last backup of a database first, if there is a bucket, and the audit log says who deleted what.

## Checking a bundle

```bash
chorister admin evidence verify myproduct.tar.gz --digest sha256:5c4c...
```

This asks no cluster and no network. It fails if a file was changed, added, removed or swapped, if the summary says something else than the other files, or if the audit log has a gap or a changed event. The last part of the summary tells the reader how to do this. It also fails if the bundle says that something is missing, unless you add `--allow-partial`.

Without `--digest` or `--public-key` (below) the result is `Unverified` and the command fails: everybody can make a bundle that fits together. If you only want to know whether the files fit together, for example after copying them, add `--allow-unknown-origin`.

| It shows | It doesn't show |
|---|---|
| With `--digest`: this is the bundle whose digest you were given | With `--allow-unknown-origin`: who made it |
| With `--public-key`: whoever has the private key signed it | That whoever collected it is honest, or that the cluster told the truth |
| The audit log has no gap from its first event in the period to the last one the cluster knew of | What happened before the first event, and whether somebody removed an older log. The output names the time |
| The summary says what the files say | That everything is fine: findings are at the top of the summary |

To sign, make an Ed25519 key once, and give the public key to the auditor before the audit:

```bash
openssl genpkey -algorithm ed25519 -out collector.key
openssl pkey -in collector.key -pubout -out collector.pub
chorister admin evidence collect --app myproduct --sign-key collector.key --output myproduct.tar.gz
chorister admin evidence verify myproduct.tar.gz --public-key collector.pub
```

An auditor who doesn't trust chorister either can unpack the bundle and use `openssl pkeyutl -verify -pubin -inkey collector.pub -rawin -in manifest.json -sigfile manifest.json.sig`, and `sha256sum` for the files in the manifest. A bundle can only be checked by a version of chorister that writes the same format; the error names the version that made it.
