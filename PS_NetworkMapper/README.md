# PS_NetworkMapper

A fast-access dashboard for a Juniper (Junos) switch fleet. Point it at one switch, and a few minutes
later you have the whole fleet in a browser tab: the topology graph, every chassis drawn port-by-port,
every learned client, every device's running config — and, once you have more than one crawl on disk,
what changed between them.

It is a PowerShell script and a static HTML page. Nothing to install, no database, no SNMP, no agent
on anything, no licence to buy — the only long-running process is a localhost web server that lives as
long as the window you started it in. You run it from your own laptop, with your own switch login, and
Ctrl+C it when you're done.

![Fleet topology rendered from a single crawl](docs/screenshots/topology-overview.png)

---

## What this is (and what it isn't)

This is a **convenience layer over the terminal**, not a replacement for one, and not a monitoring
platform. The job it does is shortening the distance between a question and its answer:

> *Which switch is this MAC on? Which port? Is that port even up? What changed on this box since
> Tuesday? Where is it physically? — now open a shell on it.*

Answering those from a terminal means logging into a switch, remembering whether it's
`show ethernet-switching table` or `show lldp neighbors detail`, reading it, and then doing it again
on the next box. Answering them from a monitoring platform means having a monitoring platform: a VM,
a database, SNMP communities on every device, and a project to keep it alive.

PS_NetworkMapper sits in between. It borrows the terminal's model — your credentials, your session, no
service left running — and puts a queryable snapshot of the fleet in front of it. The **Launch SSH
Session** button on every device is the point: the dashboard is where you decide *which* box to open,
and then it gets out of the way.

**It does not** monitor, poll continuously, page anyone, store anything centrally, or replace
your terminal, your config-backup system, or your NMS. A crawl is a point-in-time snapshot you
deliberately took. The one step towards automation is opt-in: a [scheduled crawl](#unattended-and-scheduled-crawls)
can e-mail or post a change report when something notable changed since the last one.

---

## Project Goals

The work in progress is a **derived-analysis layer** over snapshots you have already taken: given two
endpoints, say what the Layer 2 path between them is and what is wrong with it — *why can't switch A
reach switch B, or client C reach the network?* It stays inside the limits above. Nothing polls,
nothing alerts, nothing probes the network actively, and the collected running config stays out of the
analysis entirely (it is kept for backup and manual review, not parsed into rules). Every output is
evidence with a stated confidence, the same way the Local Accounts tab is a review aid rather than a
verdict.

Four pieces, none of them speculative about the data — they read what a crawl already captures:

- **Endpoint resolution from whatever identifier you have.** Management IP, hostname, serial, client
  IP, client MAC, 802.1X username, port description, switch-and-port, or an LLDP-MED endpoint. Every
  ambiguity is an explicit outcome rather than a guess: the same MAC seen on two access ports, a
  hostname that isn't unique, an IP with no MAC sighting, a device whose scan failed.
- **L2 path computation between two endpoints.** Physical adjacency pruned per-VLAN by the spanning
  tree state each port actually reports for that VLAN's scope, with a confidence level per hop —
  down to "this VLAN has no spanning-tree instance here, so the hop is unpruned". Paths are
  enumerated, not tie-broken: more than one surviving path is reported as `AMBIGUOUS`, and none is
  `NO_PATH` with the last verified hop and a specific reason.
- **A mostly table-driven rule engine** over the per-port data now retained. Most rules are a one- or
  two-field comparison expressed as a table row; only genuinely multi-hop rules get a function. The
  guarantee that matters is the negative one: each rule declares what it needs, and when that data
  was never captured — a truncated scan, a device that didn't answer — the result is `NOT_EVALUATED`,
  never a pass. Of roughly 117 catalogued rules, about 44 are answerable from today's data.
- **An analysis view in the viewer**, with the computed path highlighted on the topology graph and
  per-hop links into the device drawer.

Built so far: the data retention work (the spec's Phase 1 items R1–R15) and the Phase 2 correctness
fixes, so the per-port detail the rules need is in the snapshot; a test bed with a real spanning tree
in the fixture generator, fault injection with a manifest per snapshot, and twelve hand-built
micro-topologies; the port-level topology graph, which keeps LAG bundles and virtual chassis as single
hops and marks where the fleet ends instead of inventing links past it; and endpoint resolution over
all nine identifier types, with every ambiguity reported rather than resolved.

Not built yet: path computation, the rule engine, the Phase 3 crawl command changes the Layer 2/3
rules depend on, and the UI. The design, the evidence behind it, and the
mistakes already caught in review are in [docs/diagnostics-spec.md](docs/diagnostics-spec.md).

---

## Quick start

```powershell
cd PS_NetworkMapper

# First run: open the viewer, then set your switch login and allowed scopes in Settings
.\Start-NetworkMapper.ps1

# After that: crawl the fleet starting at a switch, then open the viewer
.\Start-NetworkMapper.ps1 -SwitchIP 192.0.2.1
```

The viewer has **named accounts**. On the very first start the console asks you to create the first
admin (a username and a password of at least 12 characters); after that it asks which account the
console is signed in as, and opens the viewer through a one-time launch link
(`http://localhost:8787/?psnm_launch=...`, also printed in the console; it changes every start) that
signs this computer's browser in as that account. Any other browser gets a **sign-in page** - username
and password (see [Signing in to the viewer](#signing-in-to-the-viewer)). To let colleagues use it
from their own computers, see [Remote access over HTTPS](#remote-access-over-https). Two things go
in the **Settings** tab before your first crawl, and both are then saved to `Configuration.json` for next time:

1. **Your Juniper login.** Yours, not a shared one; see [accountability](#you-supply-your-own-credentials--there-is-no-shared-account).
2. **Allowed scopes** — the IPv4 prefixes the crawl may follow, one per line (`10.4.`, `192.0.2.`).
   This is the fence that stops a crawl walking LLDP neighbors off your network, and it also gates
   Rescan and Launch SSH Session. There is **no default**: until you set it, nothing can be crawled or
   connected to, and the crawl refuses to start rather than run unbounded. No network prefix is baked
   into this repository.

Requirements: Windows PowerShell 5.1 or PowerShell 7+, and OpenSSH's
`ssh.exe` on `PATH`. Nothing else.

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `-SwitchIP` | *(none)* | Seed IP to start crawling from. Omit to launch the viewer only, against existing snapshots. |
| `-MaxConcurrent` | `50` | Max concurrent SSH sessions during a crawl (1–64). |
| `-ColdStart` | off | Crawl from `-SwitchIP` over LLDP only, ignoring the previous snapshot: no device is queued from it and every configuration is fetched. See [Faster recrawls](#faster-recrawls). |
| `-FullCrawl` | off | Fetch everything from every device this crawl (no configuration reuse), still starting from the previous snapshot's devices. One crawl a day is full automatically. |
| `-Log` | off | Save raw device payloads to `.\RawDumps\` for debugging (configs are redacted from these). |
| `-WebPort` | `8787` (`8443` with `-Remote`) | Port for the viewer/API server: `http://localhost` only, or HTTPS on the network with `-Remote`. |
| `-Remote` | off | Serve the viewer to other computers over HTTPS (Windows only; run `Enable-MapperRemoteAccess.ps1` once as administrator first). See [Remote access over HTTPS](#remote-access-over-https). |
| `-BindAddress` | every interface | With `-Remote`: the one local address to serve on. |
| `-AllowedClients` | anyone | With `-Remote`: addresses / CIDR ranges that may connect (`10.20.0.0/16,192.0.2.7`); every other connection is dropped unanswered. This computer always may. |
| `-HostName` | *(none)* | With `-Remote`: extra DNS names browsers use for this computer; added to the generated certificate and to the names the server answers to. |
| `-CertificatePath` | *(generated)* | With `-Remote`: a `.pfx` to serve (its password is asked once, or read DPAPI-protected from `<file>.pass`). |
| `-CertificateThumbprint` | *(generated)* | With `-Remote`: a certificate already in `LocalMachine\My` or `CurrentUser\My`. Neither: a self-signed one is made (see below). |
| `-AddAdmin <name>` | *(none)* | Create an admin account (asks for its password), then exit - for a computer where the startup prompt cannot run, or when every admin is locked out. |
| `-NoBrowser` | off | Don't open a browser tab at startup; the URL is still printed. |
| `-PlainConsole` | off | Print plain coloured lines in the server window instead of the [console UI](#the-server-console) (status panel, event log, progress bar, summary box). |
| `-AgentContext` | off | After each successful crawl (CLI or web-triggered), also write `AgentContext.md` for an AI assistant (see below). |
| `-AgentContextPath` | `.\AgentContext.md` | Where `-AgentContext` writes the file; implies `-AgentContext`. The console's `context` command writes here too. |
| `-EnableChanges` | off | Let the server console stage and apply switch configuration changes (`change`, `plan`, `apply`) — see [Applying changes suggested by an AI assistant](#applying-changes-suggested-by-an-ai-assistant). Without it the tool never changes a switch. |
| `-Unattended` | off | With `-SwitchIP`: crawl without prompts or the web server, write the snapshot, a change report and a run summary, and exit with 0 / 1 / 2 — see [Unattended and scheduled crawls](#unattended-and-scheduled-crawls). |
| `-QuickCheck` | off | With `-Unattended` (no `-SwitchIP` needed): a [quick check](#quick-checks-between-crawls) instead of a crawl - status only, one SSH login per switch already in the newest snapshot. |
| `-SaveUnattendedSecret` | off | Prompt once and store the secrets `-Unattended` needs, protected with Windows DPAPI for the current account, then exit. Windows only. |
| `-FieldCheck <ip>` | *(none)* | Check the parsers against one real switch (read-only), write a report and an anonymized copy, and exit with 0 / 1 / 2 - see [Checking a real switch](#checking-a-real-switch). |

While the server runs, its console also accepts the diagnostics commands below (`diag`, `context`,
`snapshots`, `help`), `compare` ([the change report](#the-change-report)), `anonymize` ([Sharing logs safely](#sharing-logs-safely)) and `fieldcheck`
([Checking a real switch](#checking-a-real-switch)) — no extra parameter is needed. The switch-change commands (`change`, `plan`,
`discard`, `apply`, `changes`) need `-EnableChanges`.

### The server console

The PowerShell window that runs `Start-NetworkMapper.ps1` shows state, not chatter:

- **Status panel** at startup: the viewer URL (and, with `-Remote`, the other addresses), the
  scheduled crawl and quick check with their next run, the newest snapshot and its result, who is
  signed in, and whether switch changes are on. Type `status` to show it again with current values.
  The launch link and, with `-Remote`, the certificate fingerprint are printed below the panel, each
  on a line of its own with no border, so they copy cleanly. With `-EnableChanges`, a red box under
  the panel says that switch changes are on.
- **Event log**: one timestamped line per thing worth knowing, with a badge (`INFO`, `OK`, `WARN`,
  `FAIL`) and its source: crawl started and finished, scheduled crawls started or skipped, quick
  checks that found something, logs anonymized for the viewer, server errors.
- **Crawl progress**: one line redrawn in place while a crawl runs. It shows a bar of devices
  scanned out of devices known, the active, queued and failed counts, elapsed time and who started
  it. When the crawl ends, the end-of-crawl summary appears in a box with an Ok / need-attention bar.
- **`mapper>` prompt** for the console commands. An event that arrives while you type is printed
  above your half-typed line, which is then typed back. The `-SwitchIP` crawl draws the same
  progress line and summary box before the viewer starts.

Routine detail stays in `Mapper_Debug.log`. The window falls back to plain coloured lines by itself
when it cannot draw the panels: the console has no virtual terminal support, output is redirected,
the host is the PowerShell ISE, the run is `-Unattended`, console commands are unavailable, `NO_COLOR`
is set, or the window is narrower than 80 columns. Start with `-PlainConsole` to always get the plain
lines. Where the console's code page cannot show box-drawing characters, ASCII ones are used.

### Debugging with an AI assistant

A two-step loop where the assistant never touches the network itself. Everything happens in the
PowerShell window that runs `Start-NetworkMapper.ps1`: the server prints
`Commands can be typed here while the viewer runs: diag, context, snapshots, anonymize. Type 'help' for the list.`
and keeps serving the viewer while you type.

1. Start the server with `-AgentContext` (`.\Start-NetworkMapper.ps1 -AgentContext`) so
   `AgentContext.md` is rewritten after every crawl, or type `context` in the console to write it from
   the newest existing snapshot. It lists every switch (name, IP, model, location, health), the VLANs,
   known problems, and the `diag` reference. Give it to the assistant with your question, e.g.
   *"why are printers on uw-mor-acc01 not working?"*
2. The assistant answers with **one** line to type into that console, such as
   `diag -Device uw-mor-acc01 -Find printer -Gateway`. Type it and press Enter; it prints `Working...`,
   then the findings count and the path of a JSON dump in `.\AgentDumps\`. Hand the dump back and the
   assistant diagnoses from it: findings, per-port detail, paths with per-hop VLAN carriage, history
   across recent snapshots, and the relevant (redacted) config.

```text
context                                            # (re)write AgentContext.md from the newest snapshot
diag -Device uw-mor-acc01 -Find printer -Gateway   # printers on one switch
diag -From uw-lan-acc01 -To uw-mor-acc01 -Vlan 400 # can A reach B on a VLAN
diag -Mac aa:bb:cc:00:11:22 -Snapshots 5           # where is this host, over time
diag -IP 10.4.20.31 -Gateway                       # host to its gateway
diag -Find 'HP LaserJet',zebra                     # quoted text with spaces, comma lists
diag                                               # fleet overview of problems
snapshots                                          # list the newest snapshots
help                                               # one-screen overview of the commands
help diag                                          # every diag option, with examples (also: help change, help all)
```

`diag` parameters: `-Device`, `-Port`, `-Mac`, `-IP`, `-Vlan` (each takes a comma list), `-From`,
`-To`, `-Gateway`, `-Find`, `-Snapshots <1-50>`, `-Snapshot <file>`, `-Detail Auto|Summary|Full`,
`-Config None|Relevant|Full`, `-OutFile`, `-Context [-ContextPath]`, `-SnapshotDir`, `-ConfigFile`.
Names can be shortened while unambiguous (`-Dev`). Values are literal: the line is parsed, never
executed, so variables, `$(...)`, `{...}`, `;`, `|` and redirections are refused with a message.
An unknown parameter lists the valid ones. A failing command prints an error; the server keeps
running.

The commands use what the server already holds: its `Network_Maps` folder and the device locations from the loaded configuration. A dump takes a few seconds on a large fleet
and runs in the console thread, so viewer requests wait until it finishes. If the console has no
keyboard to poll (input redirected, PowerShell ISE, run as a service), the server warns once and runs
without the prompt.

Credentials from `Configuration.json` are never written, and secrets in config text (`secret`,
`encrypted-password`, `authentication-key`, `community`, `pre-shared-key`, SNMPv3
`authentication-password`/`privacy-password`, NTP key `value`, `chap-secret`, `hmac-key`, SSH public
keys, `$9$`/`$1$`/`$5$`/`$6$` hashes, ...) are redacted. `-OutFile` must name a `.json` file and
`-ContextPath` a `.md` file; a path outside the project folder is written but warned about.
With `-Device`, a name or IP that several switches share exactly is reported as ambiguous in the
dump's warnings (all of them are included), and an IP never matches by substring. The context file and dumps are still **plaintext internal topology** —
treat them like `Network_Maps/` (both are git-ignored), and only share them with an assistant you are
allowed to share that data with. A failure to write the context file is logged and never fails the
crawl.

### Applying changes suggested by an AI assistant

**Off by default.** Only when the server is started with `-EnableChanges`
(`.\Start-NetworkMapper.ps1 -EnableChanges`) can its console change switch configuration. Without it,
`change` and `apply` only print how to enable them, and the tool stays read-only. There is no HTTP
endpoint for changes, so the web viewer, and any page in your browser, cannot trigger one. Only lines
typed or pasted into this console can.

`AgentContext.md` tells the assistant how to propose a fix. Before it gives you any console line, it
must list every change in plain words: the switch, the exact Junos commands and the purpose. It must
also give a rollback note for anything that is not automatically reversible. The lines it gives you
only **stage** a plan:

```text
change -Device uw-mor-acc01,uw-lan-dist01 -Purpose "Carry VLAN 400 on the trunk" -Command 'set interfaces xe-0/1/0 unit 0 family ethernet-switching vlan members PRINTERS'
change -Device uw-mor-acc01 -Purpose "Re-authenticate the printer" -Command 'clear dot1x interface ge-0/0/12' -Rollback "Nothing to undo: it re-authenticates"
change -Device uw-mor-acc01 -Purpose "Label the port" -Command 'set interfaces ge-0/0/12 description "Printer room 101"'
plan                 # show the staged plan; nothing is sent
discard              # drop it
apply                # review, then type the one-time code it shows (yes-xxxx) yourself
changes -Count 20    # the newest change-log entries
```

`change` parameters:

- `-Device`: one switch, or a comma list. Unlike `diag`, each value must match **exactly** one switch
  in the newest snapshot by its full hostname, short name, serial or IP. Partial names (`sw1` for
  `sw10`), a partial IP (`10.0.0.1` never matches `10.0.0.11`), a name two switches share, wildcards
  and switches outside the allowed scopes are refused, and nothing is staged.
- `-Purpose`: required.
- `-Command`: one or more Junos lines. Wrap each line in single quotes; inside single quotes, `$`, `"`,
  `;` and `|` are literal. Double any embedded single quote (`''`).
- `-Rollback`: free text that explains how to undo an operational command.
- `-ConfirmMinutes`: 0 or 3–60, default 5. 1 and 2 are refused: the fresh login and the checks around
  the confirm need more time than that, and the tool will not confirm with less than a minute left.

The tool owns the session flow. It refuses `configure`, `commit`, `rollback`, `exit`/`quit`/`top`/`up`,
`edit`, `load`, `run`, `start`, `save` and `status` lines, and `plain-text-password` (it prompts). It
also refuses multi-line input.

**Every keyword must be spelled out in full.** Junos expands any unique prefix (`del` is `delete`, `comm`
is `commit`, `req sys reb` is `request system reboot`), so an abbreviation could slip past the checks
above. The tool therefore accepts only full keywords: the first word must be one of the verbs below,
a configuration statement's second word must be a full top-level hierarchy (`interfaces`, `vlans`,
`protocols`, ...), and `request` must be followed by a full area (`request system ...`, with
`reboot`/`halt`/`power-off`/`zeroize`/`software`/... spelled out). An abbreviated or unknown word is
refused with a message naming the full word. Accepted lines:

- **Configuration statements** are lines that start with `set`, `delete`, `deactivate`, `activate`,
  `insert`, `rename`, `annotate`, `copy`, `replace pattern`, `protect`, `unprotect` or
  `wildcard delete`. Such a statement must print **nothing**: any output (a warning, a syntax error, a
  "statement ignored") fails the switch before the commit. The tool runs them as follows:
  1. After the login, the prompt's hostname must be the planned switch's (`admin@uw-mor-acc01>`);
     otherwise nothing is sent and the switch fails (stale snapshot, re-addressed or replaced switch).
     It enters `configure exclusive`. If someone else holds the lock, that switch is aborted and the
     lock holder is reported.
  2. It sends the lines, captures `show | compare`, and runs `commit check`.
  3. It commits with `commit confirmed <N> comment "psnm <change id>: <purpose>"`, then exits. Only a
     `commit complete` line counts as success (an error printed next to it, say by a VC member, is
     kept as a warning). Without it the tool never assumes the outcome: it logs in again and reads
     `show system commit`. A commit listed there is reported as committed (and left to roll back),
     one that is not listed is "nothing committed", and anything unclear is `unknown-check-switch`.
  4. It opens a fresh SSH login, which proves the switch is still reachable. In that session it checks
     that entry 0 of `show system commit` is this change and still pending (`rollback in N mins`, at
     least a minute left), then confirms it with `commit comment "psnm <id> confirmed"`. Then it
     reads `show system commit` again and checks that entry 0 is the confirm and entry 1 the change.
  5. If that fresh login fails, nothing confirms the commit, and **Junos rolls it back by itself** after
     N minutes.

  An error before the commit sends `rollback 0` + `exit`, so nothing is committed.
  `-ConfirmMinutes 0` makes a plain commit with no automatic rollback. It is allowed, but the review
  warns about it.
- **Operational commands** (`show`, `clear`, `request`, `restart`, `ping`, `traceroute`, `test`) run in operational mode
  in the given order, after the configuration part. These commands are **not reversible**. The review
  shows them that way, with the `-Rollback` note. If a command asks for an interactive `[yes,no]`
  confirmation (for example `request system reboot`), the tool answers **no** and marks the switch
  failed. Run such commands yourself.

`apply` prints a review grouped by switch. For each switch it shows:

- the name, IP and location;
- every purpose;
- the exact lines in execution order, including the lines the tool adds;
- the rollback behaviour.

The review also contains these warnings:

- a **WARNING block when more than one switch will be changed**;
- **high-risk** warnings, which do not block the change:
  - `request system reboot|halt|power-off|power-cycle|zeroize|software|snapshot` and `restart`;
  - changes to `system`, `snmp`, `routing-options`, or `protocols lldp|rstp|stp|vstp|mstp`;
  - anything touching `me0`/`vme`/`em0`/`fxp0`/`irb`/`lo0`;
  - `delete interfaces`/`delete vlans`;
  - ports the newest snapshot shows as LLDP uplinks to other switches, LAG bundles, or LAG members.

While a crawl or rescan is running, `apply` is **blocked**. The crawl's orphan cleanup could kill the
change session, and the snapshot would capture half-changed state.

After the review, the console discards every key that is already buffered and waits a moment. Then it
asks `Type yes-7f3a to apply these changes to N device(s), or no to cancel:`. The code (`yes-` and the
last four characters of the change id) is new for every `apply`, so only a code typed after reading
this review approves it: a canned or pasted `yes` cannot, and a `yes` pasted together with `apply` is
discarded anyway. A plain `yes`, any other answer, or no answer within 5 minutes cancels the apply and
keeps the plan. A console line longer than the input limit is refused as a whole, never run cut short.
The web viewer keeps serving while the prompt waits. It does not serve while the changes run.

The switches are changed one at a time, with the credentials the crawl uses. **The first failure stops
the rest**, and the remaining switches are reported as not attempted. Each switch ends in one of
these states:

| Status | Meaning |
|---|---|
| `applied-confirmed` | The configuration was committed and then confirmed from a fresh login. |
| `applied` | A plain commit and/or operational commands ran without error. |
| `applied-pending-auto-rollback` | The configuration was committed but **not** confirmed, so Junos reverts it at the time shown. Do not commit on that switch until then, because any commit confirms it. |
| `unknown-check-switch` | The tool could not tell what the switch did (a commit that timed out, a confirm it could not verify, a crash). Check `show system commit` on the switch for `psnm <id>`. |
| `failed` | Something went wrong. Nothing was committed unless the note says otherwise. |
| `not-attempted` | An earlier switch failed, so this one was not tried. |
| `cancelled` | You answered something other than the `yes-xxxx` code, or the prompt timed out. |

Every switch's result is appended to `ChangeLog\changes.jsonl`, which is append-only and git-ignored.
A `started` record is written before anything is sent to a switch and its result right after it, so a
crash or a closed window still leaves every touched switch in the log (the dump is written even then).
An entry records:

- the time, the change id and your Windows username;
- the switch;
- the purposes;
- the commands and how each was classified;
- the `show | compare` output;
- every line sent, with its result and output;
- the final status.

The full result is also written to `AgentDumps\change_<id>.json` for the assistant, and the console
prints that path. Then rescan the changed switches and run the `diag -Device ...` line the console
suggests to verify the change.

Passwords are never printed or logged. Commands and device output in the review, the log and the dump
go through the same secret redaction as `diag`. Every commit carries the `psnm <id>` comment, so
`show system commit` on the switch ties it back to the log.

**The risks, plainly:**

- These are arbitrary Junos commands, and some come from an AI. `commit confirmed` protects you
  against losing management access, but not against a change that is valid and still wrong, for
  example a VLAN removed from an access port that stays reachable. **Read the review.**
- Operational commands cannot be rolled back.
- The changes use your own login. They are attributed to you in the switch's logs and on your
  RADIUS/TACACS+ server. A login class that limits what that account may do is the switch-side guard.
- The commit-confirmed window is fleet-visible: another admin's commit on that switch confirms your
  change early.
- The exact Junos behaviour of `configure exclusive` combined with `commit confirmed`, the confirming
  commit from a second session, and prompt detection without a pty has been tested against a simulated
  CLI only. Try a harmless change, such as a port description, on a lab or low-impact switch first.

### Signing in to the viewer

Everyone signs in with their **own mapper account**: a username and a password (12+ characters).
Accounts live in `Accounts.json` next to the script (readable by your Windows account only, never
committed). There is no shared password and no anonymous access - this computer's browser too needs an
account; the launch link just signs it in as the account the console chose.

- **The first admin** is created at the console on the first start (or with `-AddAdmin <name>`).
- **More accounts**: Settings > **Users & sign-in** (admins), or at the console:
  `users`, `user add <name> [-Admin]`, `user disable|enable|reset|unlock <name>`. A new or reset account
  gets a **temporary password**, shown once; its owner must choose their own at first sign-in.
- **Settings > My account**: change your web password (your other sessions are signed out), and save
  your **ISE login** (see below).
- **Roles**: one role, *admin*, which only gates account management and the sign-in settings. Every
  signed-in user can view, crawl and change mapper settings; switch configuration changes stay
  console-only (`-EnableChanges`).
- **Sessions** end after 30 minutes without use and after 12 hours at most (admins can change both in
  Users & sign-in), when you sign out, when an admin signs you out or turns the account off, and when
  the mapper stops. Background polls do not count as use. A tab whose session ended shows a banner
  with **Sign in again**.

#### The ISE login (for the in-browser terminal)

My account stores your own TACACS+/RADIUS switch username and password, so the in-browser terminal
logs in to switches **as you**: ISE authorizes each command and its accounting names you. The
password is encrypted (AES-256-CBC + HMAC-SHA256, encrypt-then-MAC) with a key derived from your
**web password** (PBKDF2-SHA256, its own salt). The key exists only in the memory of your signed-in
session and is wiped at sign-out or expiry, so nobody - an admin, a copy of `Accounts.json`, or the
mapper itself between your sessions - can read it. Consequences: changing your web password
re-encrypts it; an admin **reset clears it** (it cannot be recovered without your old password); and a
session opened from the console launch link cannot unlock it (sign in with your password). **Test
login** signs in once to a switch inside the Allowed Scopes over the terminal's own SSH path (SSH.NET,
password then keyboard-interactive; nothing is run, and an unknown host key is not stored).

#### Audit log

`Audit.log` (next to the script, listed in Settings > Logs) gets one line per sign-in, failed sign-in,
sign-out, account change, settings save (and refused stale save), security-settings change, crawl or
quick check started, schedule change, scheduled-task action, map hide/unhide (`map.hide`, `map.unhide`,
`map.hide-edit`, naming the device or rule) and terminal session - with the time,
the account and the client address. Passwords, ISE credentials, keys and session tokens never reach
it (or any other log).

### Remote access over HTTPS

By default the viewer answers only `http://localhost` on this computer. To let colleagues open it from
their own computers (Windows only):

1. **Once, as administrator**, reserve the port and bind the certificate (http.sys) and open the
   firewall - preview with `-WhatIf` first:

   ```powershell
   .\Enable-MapperRemoteAccess.ps1 -Port 8443 -AllowedClients 10.20.0.0/16 -WhatIf
   .\Enable-MapperRemoteAccess.ps1 -Port 8443 -AllowedClients 10.20.0.0/16
   ```

   It makes a self-signed certificate if you give none (`-CertificatePath x.pfx` or
   `-CertificateThumbprint ...` to use your own), imports it into `LocalMachine\My`, adds
   `netsh http add urlacl url=https://+:8443/ user=<you>`, `netsh http add sslcert` for `0.0.0.0:8443`
   and `[::]:8443` (or the one `-BindAddress`), and an inbound firewall rule limited to
   `-AllowedClients`. It prints each `Changed:` / `Unchanged:` item, is safe to run again, and
   `-Remove` takes it all away. `-NoFirewall` leaves the firewall alone.
2. **Start the mapper** as yourself (no admin): `.\Start-NetworkMapper.ps1 -Remote -AllowedClients 10.20.0.0/16`.
   It prints the URLs and the certificate's **SHA-256 fingerprint** - give that to your colleagues so
   they can check it when the browser warns about the self-signed certificate (or deploy your own
   certificate from your PKI and pass its thumbprint).

When something is missing (no urlacl, no sslcert binding, a different certificate bound to the port)
the mapper refuses to start and prints the exact command that fixes it. It never serves plain HTTP to
another computer, and `-Remote` without a usable certificate does not start.

**The generated certificate**: RSA 3072, SHA-256, server authentication only, valid about two years,
with this computer's name, its FQDN, `-HostName` names, `localhost` and every served address as SANs.
It is saved as `Certificates\NetworkMapper_https.pfx` (owner-only ACL); its random PFX password is
kept DPAPI-protected (current user) in `NetworkMapper_https.pfx.pass`. Making it needs .NET Framework
4.7.2+ (any Windows 10/11) or PowerShell 7. The mapper warns at startup when it expires within
30 days; delete the `.pfx` (a new one is made at the next start) and run `Enable-MapperRemoteAccess.ps1`
again to bind it.

**What changes with `-Remote`**: cookies are `__Host-` prefixed, `Secure; HttpOnly; SameSite=Strict`;
HSTS is sent; the launch link works only from this computer; the Host header must be one of this
computer's names or addresses (DNS-rebinding guard); every API call must come from the viewer's own
origin; and connections from outside `-AllowedClients` are dropped. Linux/macOS (pwsh) cannot serve
HTTPS this way, so `-Remote` there stops with an explanation; use it on Windows.

### Many users at once

The server answers requests on 12 threads in parallel. One user's slow request (a 190 MB snapshot
download, a log page) does not hold up anyone else; each session may have 6 requests in flight
(more are told to retry in a moment, which the viewer does by itself), with caps on sessions per user
and overall, request-body and response sizes, and a 30-second deadline per read or write so a stalled
client cannot pin a thread.

- **One crawl at a time, for everyone.** If someone (or the schedule) is already crawling, Scan
  Network says *"A crawl from 10.1.1.5 started by bob from 10.20.1.7 at 14:05 is already running"*
  and shows that crawl's progress instead; every open viewer follows it and loads its result. Quick
  checks share the same slot.
- **Settings saves never overwrite each other.** Each viewer remembers which version of
  `Configuration.json` it loaded; a save made from an older version is refused with *"Settings were
  changed by bob at 14:05 - reload"* and a **Reload settings** button. A viewer with nothing edited
  picks up someone else's save by itself within 15 seconds.
- **Snapshots stream** from disk (gzip when the browser accepts it) with an ETag, so ten people
  opening the same 190 MB snapshot do not multiply the server's memory, and a reload of an unchanged
  one is a `304`.

`tools\Invoke-WebLoadTest.ps1 -Users 50` runs a real server on loopback with that many simulated
users hitting every endpoint and checks for errors, corrupt JSON, lost settings saves and memory
growth; `Run-Tests.ps1` runs a short version of it.

### Terminal

The device panel's **Open terminal** button (and the **SSH** button on each search result) opens an
SSH session to that switch inside the viewer: a dock over the bottom of the Diagram/Map with tabs,
split panes, search and a read-only command palette. There is no right-click menu on the Diagram or
Map, so those two are the entry points. **Launch SSH Session** (a separate `ssh.exe` window) is
unchanged.

You sign in with **your own switch account**. The pane asks for the username and password; they go
to the mapper once, in the session's first frame, are used for that SSH login and are never stored or
logged. The tab keeps them in memory (only) so that Reconnect, a split and a second tab to the same
switch do not ask again; a refused login drops them. Every session shows a notice: own account,
audited, commands can change the switch.

- **Tabs and panes:** a tab per switch, split side by side or stacked (up to 4 panes, each its own
  session); a green dot marks a background tab with new output. Drag the top edge to resize the dock;
  Minimize, Full screen, and Pop out (the session moves to its own window without asking again).
- **Keys:** Ctrl+Shift+F search (highlighted, with a match count, case and regex options),
  Ctrl+Shift+P command palette, Ctrl+Shift+C / Ctrl+Shift+V copy and paste, right-click pastes,
  copy on select (Settings), Ctrl+= / Ctrl+- / Ctrl+0 font size.
- **Paste guard:** a paste with a line break is shown first (each line would run as a command), with
  *Paste and run*, *Paste as one line* and *Cancel*.
- **Command palette:** read-only `show` commands (`show interfaces terse`, `show lldp neighbors`,
  `show log messages | last 50`, ...). A pick is typed at the prompt **without Enter**.
- **Configuration mode:** detected from the prompt (`#` and `[edit]` versus `>`); the status bar and
  the pane turn amber and say *Configuration mode*.
- **Status bar:** switch name and IP, state, signed-in user, round-trip latency, session timer.
- **Downloads:** the scrollback as text, and (with *Record new sessions* in the terminal's Settings)
  an asciicast v2 recording of the **switch's output only**, never your keystrokes. The recording
  stays in the browser until you download it (capped at 32 MB per session); the server stores no
  session content at all.
- **Settings** (per browser): font, size, cursor style and blink, scrollback (1,000-200,000 lines,
  default 10,000), copy on select, screen-reader mode, recording, WebGL rendering.
- Clickable links, Unicode 11 widths, WebGL rendering with a DOM fallback (a split tab uses the DOM
  renderer), keyboard-reachable tabs (arrow keys, Delete closes) and a polite live region for state
  changes.

**How it works.** The browser opens a WebSocket to `/api/terminal/ws?device=<ip>`
(`lib/WebTerminal.ps1`). The upgrade passes the same gate as every API call (loopback, session
cookie, Host header) plus a required same-origin `Origin` header; the switch must be inside Allowed
Scopes and in the newest snapshot (or listed in `AllowedDevices`, below). Binary frames carry the
terminal bytes both ways; JSON text frames carry `hello`, `start`, `status`, `hostkey`, `connected`,
`notice`, `error`, `closed`, and from the browser `resize`, `ping` and `close`. Each session runs in
its own runspace, never on the accept loop, with a bounded send queue (backpressure toward the switch
when the browser falls behind).

The SSH client is [SSH.NET](https://github.com/sshnet/SSH.NET) **2024.1.0** (MIT), vendored in
`lib/vendor/sshnet/` with its licenses: a real PTY (`xterm-256color`) and window-change on resize, on
Windows PowerShell 5.1 (the `net462` build plus three Microsoft support DLLs) and PowerShell 7 (the
`netstandard2.0` build). Every DLL's SHA-256 is pinned in `lib/WebTerminal.ps1` and checked before it
is loaded; a mismatch refuses the terminal (`library-error`), nothing else. Server WebSockets need
Windows 8 / Server 2012 or later; on older Windows the terminal says so and Launch SSH Session still
works.

**Host keys** are trust on first use, per switch IP, in `Terminal_known_hosts` beside
`Configuration.json` (`<ip> <algorithm> <base64 key>`). A different key **blocks** the connection and
the pane shows the stored and presented SHA256 fingerprints; only ticking *I checked...* and
*Accept new key and connect* replaces it, and only for exactly the fingerprint shown.

**Audit:** `TerminalLog/terminal-audit.jsonl`, one JSON line per event: `start` and `end` (web user
and session id, client IP, switch IP and name, switch user, start/end time, duration, bytes each way,
end reason), `hostkey-new` / `-replaced` / `-changed`, and `refused` upgrades. Never keystrokes,
output or passwords. The debug log gets one `TERMINAL START` / `TERMINAL END` line per session.

**Limits** live in an optional `TerminalSettings.json` beside `Configuration.json` (the Settings page
rewrites `Configuration.json` from its own form, so they are kept apart). Bad values keep the default
and are reported by `/api/terminal/check`:

```json
{ "IdleTimeoutMinutes": 30, "MaxSessionHours": 8, "MaxSessionsPerUser": 4, "MaxSessions": 12,
  "SshPort": 22, "ConnectTimeoutSeconds": 20, "AllowedDevices": ["192.0.2.10"] }
```

A warning frame comes 60 s before the idle timeout and 5 minutes before the maximum length.

**Whose login it uses.** The terminal runs as the signed-in account. If you saved your ISE login
under *Settings > My account* (and signed in with your password, so this session can unlock it),
the terminal connects with it and never asks; otherwise it asks once per switch and tab, and
*Save as my ISE login* (shown when your session can store one) keeps the login you typed - saved
only after the switch accepted it, encrypted under your web password like the My account form. If
the switch refuses the saved login, the pane asks instead, and a typed login is used for that
session. The per-user cap (`MaxSessionsPerUser`) counts each account's sessions, and every audit
line names the account (`webUser`); `terminal.opened` is also written to `Audit.log`. Both logs are
in the Logs panel.

**Credential seam.** Three functions are the only place that knows where a switch login comes
from; `lib/WebTerminal.ps1` has placeholders and their contract, `lib/WebTerminalAccounts.ps1` the
accounts version: `Get-MapperTerminalWebSession` (the account: `User`, `UserKey`, `WebSessionId`,
`ClientIP`, and for the WebSocket the account's ISE login with its password as a `SecureString` -
never the key that decrypts it), `Get-MapperTerminalCredentialMode` (`account` when that login is
unlocked, else `prompt`) and `Get-MapperTerminalCredential` (in the session runspace: the typed login
if the start frame has one, else the account's). *Test my ISE login* on My account uses the same
SSH.NET path (password, then keyboard-interactive).

Not yet verified: a real Junos switch (the tests use a Junos-like shell behind OpenSSH) and a real
Windows browser session; Windows PowerShell 5.1 loading and the http.sys WebSocket path are covered
by CI's unit tests only.

### Sharing logs safely

When you need help from an AI assistant, a forum or a vendor, share an **anonymized** copy of the logs,
never the originals. For any log file, run `Anonymize-Log.ps1`:

```powershell
.\Anonymize-Log.ps1 Mapper_Debug.log           # -> Mapper_Debug.anon.log + Mapper_Debug.anon-map.json
.\Anonymize-Log.ps1 .\RawDumps\*.txt, Mapper_Debug.log -OutDir C:\Temp\share   # one consistent set of pseudonyms
Get-ChildItem .\logs -Filter *.log | .\Anonymize-Log.ps1 -Snapshot .\Network_Maps -Seed 'Acme Corp','Jane Doe'
.\Anonymize-Log.ps1 today.log -Map .\Mapper_Debug.anon-map.json   # continue the numbering of an earlier run
```

It is **one self-contained file**: copy it alone to any machine (Windows PowerShell 5.1 or PowerShell 7)
and run it; it needs nothing from `lib\`. Each input gets `<name>.anon<ext>` next to it (or in `-OutDir`;
`-OutFile` for a single input), and a real value in a file name is anonymized too
(`Raw_10.40.1.10.txt` -> `Raw_198.18.0.10.anon.txt`). Pseudonyms are consistent across all files of one
run, and with `-Map <earlier map>` across runs. The map is written as `<first-name>.anon-map.json` next to
the first input (or `-MapFile`), never into `-OutDir`. Options: `-Snapshot <NetworkMap_*.json|folder>`
seeds every name the snapshot knows (without it only the patterns apply), `-Seed <text>,...` always replaces
extra literal strings such as a company or person names (`SEED-0001`), `-DropOui`, `-AnonymizeVlanNames`,
`-Force`. At the end it prints, per file, the replacement counts by category, the output path and the
leak-check result; a file with leak-check findings is not written (exit code 1) unless `-Force`.
`Get-Help .\Anonymize-Log.ps1 -Full` has the details.

`Anonymize-Log.ps1` is generated: its engine is `lib\LogAnonymizer.ps1` (and the helpers it uses), copied
in by `tools\Build-AnonymizeLog.ps1`. Edit `lib\` or `tools\Anonymize-Log.template.ps1`, never the
generated file, then run `.\tools\Build-AnonymizeLog.ps1` and commit both; `Run-Tests.ps1` fails while
the committed file differs from a fresh build.

**From the viewer:** **Settings > Logs & privacy** has a **Logs** list (when the page is served by the running
mapper). It lists the logs the mapper wrote - `Mapper_Debug.log`, `Network_Maps\ScanNetwork_Debug.log`
(the fleet crawl's debug log), `Network_Maps\QuickCheck_Debug.log`, `RawDumps\Raw_<ip>.txt` (with `-Log`),
the `ChangeLog\` audit log, `AgentDumps\` diag dumps, and the `ChangeReport_<time>.md` and
`FieldCheck_<host>_<time>.md` reports in `Network_Maps` - with two buttons on each:

- **View** opens the log in the viewer (below), as it was written.
- **Anonymized copy** downloads the whole log as `<name>_anonymized.<ext>`, made by the same engine
  (seeded from the newest snapshot, leak-checked; a copy that fails the leak check is refused, not
  sent). The pseudonym map stays on this computer in `AnonymizedLogs\`; logs over 64 MB are left to
  the console.

Logs are always saved as they happen, with the real names in them; nothing in the mapper rewrites them.
Anonymizing is something you do when you share one.

**The log viewer** is a dark, monospace pane over the page. It opens on the last 2000 lines (**Load
earlier** pages back), with a **Filter** box that highlights what it matches (and, with *Only matching*,
hides the other lines), **Wrap**, **Line numbers** and **Follow**, which checks for new lines every 3 s
while the log grows. **Anonymize** switches the pane to the anonymized copy - a green banner reads
*Showing anonymized copy - safe to share* - and back to the real log (an amber banner says it holds
real names). Each log keeps one mapping while you page, follow and switch back and forth, so
`sw-0003` is the same switch on every page. **Copy** and **Download what I'm viewing** export exactly
the lines shown - the filter applied, anonymized or not. When the leak check flags something in the
anonymized copy, the banner turns red and Copy and Download are off. Log text is shown as text only:
escape sequences are removed and control characters shown as symbols, so a log line cannot inject
markup, recolour the pane or reorder text.

On the server (`lib\WebLogs.ps1`), a page is read straight from the file (shared, so the mapper goes on
writing) and is at most 1 MB. The anonymized copy of a log is made once and kept, keyed on the log's size
and time: lines appended since are anonymized on their own with the same mapping, so Follow stays cheap.
If a new line reveals a name the earlier lines also hold (a user after `user:`), the earlier part is
anonymized again and the viewer reloads. Only the newest 4 MB of a larger log is anonymized in the
viewer, and the banner says so; use **Anonymized copy** or the console for all of it. The first
anonymized view seeds its map from the newest snapshot, which takes a few seconds on a large fleet.

Only files in the list can be fetched (by their listed name; no paths). The API is `GET /api/logs`,
`GET /api/logs/view?name=<listed name>&tail=N` (or `&before=<offset>` / `&after=<offset>`) and
`GET /api/logs/anonymized?name=<listed name>` (the download; with `tail`, `before` or `after`, the same
pages anonymized), all behind the session token and the same-origin check, never cached.

**From the console:** `anonymize <log name>` converts one existing log, named as the Logs panel lists it
(`anonymize ScanNetwork_Debug.log`, `anonymize Raw_10.40.1.10.txt`, `anonymize ChangeLog/changes.jsonl`).

To zip the standard logs in one go, type `anonymize` in the server console (or, with the server stopped,
run `lib\Export-AnonymizedLogs.ps1`); it collects them and seeds from the newest snapshot by itself:

```text
anonymize                                   # the standard logs -> AnonymizedLogs\anon_<time>.zip
anonymize -Since 24h                        # only what was written in the last 24 hours (or 7d, 90m, a date)
anonymize ScanNetwork_Debug.log             # just this one existing log (a name from the Logs panel)
anonymize -Path RawDumps -Last 5            # the 5 newest raw dumps
anonymize -Path Mapper_Debug.log,ChangeLog -OutFile C:\Temp\share.zip
anonymize -DropOui -AnonymizeVlanNames      # also hide MAC vendors and VLAN names
```

```powershell
cd PS_NetworkMapper\lib
.\Export-AnonymizedLogs.ps1 -Since 24h      # same parameters
```

Parameters: `-Path <file|folder>[,...]` (default: `Mapper_Debug.log`, `Network_Maps\ScanNetwork_Debug.log`,
`RawDumps\`, `Network_Maps\RawDumps\`, `ChangeLog\` and the newest `AgentDumps\` file), `-Since`, `-Last
<N files per folder>`, `-OutFile <zip|folder>`, `-KeepOui` (default; `-DropOui` or `-KeepOui:false`
replaces the vendor prefix too), `-AnonymizeVlanNames`, `-NoSeed`, `-Force`, `-MapFile`.

**What is replaced.** Every value gets a consistent pseudonym, the same in every file of one export,
so the logs still line up for debugging:

| Real value | Becomes |
|---|---|
| IPv4 address | `198.18.x.y` (RFC 2544 range, never routed). Each real /24 gets its own fake /24 and the last octet is kept, so "same subnet" and ".1 is the gateway" survive. 0.0.0.0, 127.x, 169.254.x, multicast, 255.255.255.255 and netmasks are kept. Also caught: `a.b.c.d.port` (netstat, tcpdump), an address at the end of an SNMP OID, and dashed/underscore forms (`host10-40-1-10`, `ip_10_40_1_10`). |
| IPv6 address | `2001:db8:<n>::<m>` (one fake /64 per real /64); link-local `fe80::<m>` |
| MAC address | same notation (`aa:bb:..`, `AA-BB-..`, `aabb.ccdd.eeff`, and a MAC the snapshot knows also as bare `aabbccddeeff`, `0xaabb..` or after `Calling-Station-Id`/`ChassisMac`); the vendor prefix (OUI) is kept unless `-DropOui`, the rest is a counter |
| Switch / host name, FQDN | `sw-0001` (a switch in the snapshot), `host-0001` (anything else), domain suffix `dom1.example`; e-mail `USER-0001@dom1.example` |
| User name | `USER-0001`: dot1x users, `LastConfiguredBy`, commit "by", `login user`, `user@host` and `ssh -l`, the change log's operator (`NTDOM-01\USER-0001`), Windows profile paths (`C:\Users\USER-0001\...`). `root`/`admin` are kept. |
| Serial number | `SERIAL-0001` (Juniper serial patterns, anything after "Serial", JSON serial fields) |
| Description | `DESC-0001`: port/interface descriptions (config, `show interfaces descriptions`, JSON `Desc`), LLDP system/port descriptions. Hardware and model descriptions (`EX4100-48P`, `Juniper Networks, Inc. ex4650-48y`) are kept. |
| Location | `LOC-0001`: SNMP location/contact, building, room, notes; lat/lng become 0 |
| Secret | `<REDACTED>`, never mapped: `$9$`/`$1$`/`$5$`/`$6$`/`$8$` hashes, secret/community/key/password values, the session's passwords wherever they appear, cipher/salt/IV/HMAC JSON fields, `Authorization` headers, askpass and credential temp files |

Interface names (`ge-0/0/1`, `ae0`, `irb.100`), VLAN IDs, VLAN names (unless `-AnonymizeVlanNames`),
Junos keywords and versions (`21.4R3-S5.4`), models, timestamps, error messages and stack traces stay
readable. Before anything is replaced, the newest snapshot (and the configuration's locations) is read
and every hostname, IP, MAC, serial, user and description it knows is registered, so a bare switch name
in an error message is caught even where no pattern would recognize it.

**The map file.** The pseudonym-to-real mapping is written to `AnonymizedLogs\map_<time>.json`, never into
the zip. Keep it to translate the answer you get back (`sw-0003 ge-0/0/12`) into the real switch.
**Never upload the map.** Its path is announced with a red `!!!` banner; an explicit `-MapFile` inside a folder `-OutFile` is refused; earlier maps
(`map_*.json`, `*.anon-map.json`) in an input folder are skipped. A large export prints its progress
per file (`pass 1/2`, `pass 2/2`).

**The leak check.** After anonymizing, the output is scanned for every real value that was registered,
for IP/MAC-shaped strings that are neither pseudonyms nor in the kept set, for the session's passwords
and for secret patterns. With any finding nothing is written: the file and line of each finding are
printed (the value itself is masked) so you can check it, and `-Force` exports anyway. The README.txt in
the zip lists what was replaced and the leak-check result.

**Anonymized is not public.** The topology's shape, device counts, models, versions, timings and error
text remain, and a value that no pattern, field or snapshot entry identifies (say, a person's name typed
into a free-text note in a log line) can still get through. Skim the export before you share it, and
share it where you would share internal technical data, not more widely. `AnonymizedLogs/` is
git-ignored.

Independently of the export, the session's passwords, the switch login in its `user@host` form and the
askpass/credential temp-file paths are scrubbed from `Mapper_Debug.log` and the crawl log as they are
written, and a browser error report is logged without the page URL's query string and fragment.

### Checking a real switch

Some parsers were written from Juniper's documentation rather than from a switch this project has seen:
the `show system commit` line on older EX releases, the `(Bpdu-Incon)` marker in
`show spanning-tree interface`, the column layout of `show lldp neighbors` and how it shortens long
names, `show virtual-chassis` on a standalone switch (`NotPrsnt` rows), the per-member versions in the
`fpcN:` blocks of `show version`, the `show dot1x interface detail` stanzas, the second half of the batch
typed after the commit check, the early LLDP hand-off behind `{master:N}` prompts, the ways a switch
echoes `show poe interface`, and the `show chassis environment` table (rows read against the status
lines printed, temperatures against the "degrees C" readings, and a row for every present VC member). The field check tells you, for one switch of yours, whether they read it
correctly:

```powershell
# In the running Start-NetworkMapper window:
fieldcheck 10.20.0.5

# Or on its own (exits when done):
.\Start-NetworkMapper.ps1 -FieldCheck 10.20.0.5
```

It is **read-only**. It logs in twice with your saved login (Settings tab) and the same Allowed Scopes
fence as a crawl: once with the crawl's full batch and once with the quick check's batch, through the
same worker code a crawl uses. Only `show` commands are sent, plus `set cli screen-length 0` /
`set cli screen-width 0` (which change that SSH session's terminal only) and `quit`; nothing enters
configuration mode, and the tests check both batches for that.

For every section of both batches it reports one of:

| Verdict | Meaning |
|---|---|
| **pass** | Parsed, with plausible counts (ports, members, neighbours, entries). |
| **empty** | The section came back (or the command was refused) but the parser read nothing from it. |
| **mismatch** | Two readings disagree: the quick and the full parse (port states, STP states, virtual-chassis members, alarms, LLDP brief against detail), or the parser against the text (the switch says 2 alarms, 1 was read). |
| **missing** | The section never came back: the session ended before the command, or its echo was not recognised. |

It also reports the switch's model and Junos version, how long each section took in each batch,
whether the commit record was read (and so whether later crawls can reuse an unchanged configuration),
how soon the LLDP section was handed over to the crawl, whether the second phase was echoed, and how
the PoE command was echoed. A command refused because the switch lacks the feature (no PoE, no 802.1X,
no virtual chassis) counts as an answer, not a failure.

It writes two files to `Network_Maps`:

- `FieldCheck_<host>_<time>.md` - the full report, with real names. Keep it.
- `FieldCheck_sw-0001_<time>_anonymized.md` - the same report through the [log anonymizer](#sharing-logs-safely),
  with the raw text of **only** the sections that did not pass, so an AI assistant can fix the parser.
  **Upload this one.** It is only written when its leak check is clean.

The configuration is never included in either file, and secrets (your password, SNMP communities,
keys, hashes) are redacted in both. The console prints a short summary and the path of the file to
upload. `-FieldCheck` exits with **0** when everything passed, **1** when there are findings, and **2**
for a login or configuration error (no saved login, no Allowed Scopes, an address outside them, or a
login the switch refused) - nothing is written then.

### The Settings page

**Settings** opens a full-window page with a section list on the left (a strip across the top in a
narrow window), a search box that filters the settings by name, help text and keywords, and one bar at
the bottom:

| Section | What is in it |
|---|---|
| Switch login & scope | Username, password, Allowed Scopes. Crawl speed and modes are start-up options (`-MaxConcurrent`, `-ColdStart`, `-FullCrawl`), not settings. |
| Health thresholds | RE CPU / memory warn and critical, crawl-age cutoffs, "recently rebooted", the port "in use" floor, and the [chassis temperature](#chassis-environment) warn and critical levels. |
| Compliance | Firmware targets and the config baseline checks. |
| Scheduled crawls & quick checks | The in-process schedule and quick checks, then the Windows scheduled tasks list. |
| Logs & privacy | The Logs list: **View** (the log viewer, with its **Anonymize** button) and **Anonymized copy** for each log. |
| Diagram layout | Grouping and spacing; the diagram previews them as you type. |
| Diagram & map display | Map animations, and the [hidden devices](#hiding-devices-from-the-map) list (applies at once, for everyone). |
| About | Where settings are stored, what Save covers, keyboard keys. |

The bar shows *No unsaved changes*, or which sections have unsaved changes (they are also marked in the
section list, and on the Settings tab once you close the page). **Save** writes every section at once
(Ctrl+S); **Cancel** puts back what was last saved; **Reset to defaults** refills thresholds, layout
and compliance and still needs Save. A refused save lists every problem in the bar and beside its
field, and opens the section of the first one. Some blocks act on their own and are marked *Applies
immediately*: the Windows scheduled tasks list, the Logs list and the hidden devices list. Arrow keys move between sections,
Esc closes the page (unsaved changes are kept until you save or cancel them).

### Settings > Scheduled crawls

The viewer's **Settings > Scheduled crawls & quick checks** section has two parts.

**While the mapper is running** (any platform). Turn on *Recrawl automatically*, enter the switch to
start from, choose *every N minutes or hours* (5-1440 minutes, 1-24 hours) or *once a day at HH:mm*,
and the type of crawl: **Normal** (the usual warm crawl, with the automatic full crawl once a day) or
**Full** (fetch everything every time, like `-FullCrawl`). Click **Save**; it is stored in
`Configuration.json` as `settings.schedule` and applied at once, without a restart (no key means off).

- The server starts each run through the same code as the **Scan Network** button, so the Allowed
  Scopes and the saved switch login apply exactly as they do there.
- A run never starts while a crawl or a rescan is running: that turn is skipped, written to
  `Mapper_Debug.log` as `SCHEDULE SKIPPED`, and shown in the panel.
- The panel shows the next run, and the last run's time, result, crawl mode and duration (from the
  snapshot's `CrawlInfo`). An open viewer follows a scheduled crawl and loads the new snapshot when it
  finishes, the same way it does after a manual scan.
- It only runs while `Start-NetworkMapper.ps1` keeps running. To crawl with the mapper closed, use a
  Windows scheduled task.
- *Quick check between crawls* (off by default) runs a [quick check](#quick-checks-between-crawls)
  every N minutes (2-60, default 5), stored as `quickCheck` and `quickEveryMinutes` in
  `settings.schedule`. It never overlaps a crawl, a rescan or another quick check: a turn that finds
  one running is skipped and logged as `SCHEDULE QUICK SKIPPED`, and when a scheduled crawl is due at
  the same time the crawl goes first. The panel shows the next quick check and the last one's time,
  result, duration and number of switches; an open viewer loads each quick check when it finishes.

**Windows scheduled tasks** (Windows only; elsewhere the panel says they are unavailable). The panel
lists the mapper's own tasks (names starting `PS_NetworkMapper `) with their state, next run, last run
and last result in plain words, and each can be turned on or off, run now or deleted. *Add a task*
takes the switch to start from (an IPv4 address or host name), once a day at HH:mm or every 1-23 hours
from HH:mm, and Normal or Full. Tasks added here:

- run **only while you are logged on**, as the Windows account running the mapper (Task Scheduler's
  *Interactive* logon). For *"Run whether user is logged on or not"* run `Register-MapperSchedule.ps1`
  in a PowerShell window (below): it needs your Windows password, and the web page never asks for it;
- need the switch login saved once with `.\Start-NetworkMapper.ps1 -SaveUnattendedSecret`. Until it is,
  the panel shows a warning with that command, and every run stops with exit code 2;
- get their command line from the same builder as `Register-MapperSchedule.ps1`
  (`Get-MapperScheduleTaskSpec`), with the browser's fields validated first. The page cannot choose
  the program, its arguments, the folder, the task name or the account, and it can only change tasks
  whose name carries the mapper prefix.

Security: every route (`GET /api/schedule`, `GET`/`POST /api/schedule/tasks`,
`POST /api/schedule/tasks/action`) needs the session token or sign-in and the same-origin check like
the rest of the API; changes are POST with a JSON body (`Content-Type: application/json`) under the
normal 1 MB cap, and bad input gets a 4xx answer that says what to fix. Each change is written to
`Mapper_Debug.log` (`SCHEDULE SET`, `SCHEDULE RUN STARTED/FINISHED`, `SCHEDULE TASK CREATED`, ...),
with no secrets.

### Unattended and scheduled crawls

A crawl can also run on a schedule, with nobody at the keyboard: it writes the snapshot, compares it
with the previous one, writes a change report and a run summary, and sets an exit code that Task
Scheduler shows as the task's *Last Run Result*. No prompt, no web server, no browser.

**Setup, once, on the Windows computer that will run it, as the Windows account that will run it:**

```powershell
# 1. As usual: save your switch login and Allowed Scopes in the viewer's Settings tab.
.\Start-NetworkMapper.ps1

# 2. Store the secrets the scheduled run needs (prompts once, see "Secrets" below).
.\Start-NetworkMapper.ps1 -SaveUnattendedSecret

# 3. Try a run by hand; the exit code is in $LASTEXITCODE.
.\Start-NetworkMapper.ps1 -SwitchIP 192.0.2.1 -Unattended

# 4. Register the scheduled task (daily at 02:30 here; -EveryHours 4 for every four hours).
.\Register-MapperSchedule.ps1 -SwitchIP 192.0.2.1 -DailyAt 02:30
.\Register-MapperSchedule.ps1 -SwitchIP 192.0.2.1 -EveryHours 4 -WhatIf   # show, change nothing
.\Register-MapperSchedule.ps1 -SwitchIP 192.0.2.1 -DailyAt 03:00 -FullCrawl # fetch everything each run
.\Register-MapperSchedule.ps1 -Unregister                                 # remove it
```

**What a run writes:**

| File | What |
|---|---|
| `Network_Maps\NetworkMap_<time>.json` | The snapshot, exactly as an interactive crawl writes it. |
| `Network_Maps\ChangeReport_<time>.md` / `.json` | The change report against the previous snapshot (same `<time>` as the snapshot). |
| `UnattendedLogs\Run_<time>.log` | The run summary: what was read, the crawl summary, the report headline, the exit code. The newest 90 are kept. |
| `Mapper_Debug.log` | The crawl's debug log as usual, plus the run summary as `UNATTENDED:` lines. |

**Exit codes** (the scheduled task's *Last Run Result*):

| Code | Meaning |
|---|---|
| `0` | Crawl complete, every device scanned `Ok`, the snapshot and the change report written. |
| `1` | The crawl had problems (it stopped early, a device was not scanned `Ok`, the snapshot was not written). Whatever could be written still is; the run summary says what went wrong. |
| `2` | Configuration or credential error: no `-SwitchIP`, no or unreadable secrets file, no switch login, no Allowed Scopes, seed outside them. Nothing was crawled. |

#### The change report

The same report is printed by the server console's `compare` command (`changes-since` is a synonym; the
existing `changes` command is the switch-change log): `compare` alone compares the newest snapshot with
the one before it, `compare <snapshot>` the newest with an older one, `-To <snapshot>` picks the newer
side, `-Json` prints the JSON form.

It lists, between the two snapshots:

- devices **added**, **removed**, and **no longer scanned** (`Ok` before, `Timeout`/`AuthFailed`/... now),
  plus every other scan-status change;
- LLDP **links added, removed, and changed state** (`up`, `down`, `err-disabled`, `stp-blocking`,
  `admin-down`). A link is only called removed when every switch that reported it was scanned `Ok`
  again, so an unreachable switch does not produce a wall of "link removed";
- **interfaces newly down** that were up (uplinks - ports with an LLDP neighbor, `ae` bundles and their
  members - first), and **interfaces back up** that were down, so a port that bounces shows both halves;
- **new problems**, each `error`, `warning` or `info`:

  | Problem | Severity |
  |---|---|
  | A device scanned `Ok` before is not now | error |
  | An uplink went down | error |
  | A port became error-disabled (BPDU / loop-detect / ethernet-switching error) | error |
  | A virtual-chassis member that was present is missing or not present | error |
  | A new chassis alarm | error (Major) / warning (other) |
  | The crawl stopped early | error |
  | STP now blocks a port that was not blocked | warning |
  | The STP root of an instance changed (reported once for the whole tree) | warning |
  | A device in the previous snapshot was not found at all; a new device could not be scanned | warning |
  | An LLDP link disappeared (and its port is not already reported as down) | warning |
  | An uplink was disabled by configuration | warning |
  | An access port went down or was disabled (an endpoint switched off) | info |
  | A port or uplink that was down is up again | info |

- **Junos version changes** per device;
- **configuration changes** per device: a 12-hex-digit hash of the old and new configuration text
  (lines starting with `#` ignored), the number of lines added and removed, and the top-level
  hierarchies that changed (`interfaces +2/-1, snmp +1/-1`). **Configuration lines are never quoted**,
  so no secret, hash or community string can reach the report.

Devices are compared only when they were scanned `Ok` both times; a first run (no previous snapshot)
is reported as the baseline, with nothing to compare.

#### Secrets

`-SaveUnattendedSecret` stores the **switch login** a scheduled run uses (by default the one saved in the
configuration; you can type another) in `UnattendedSecrets.json` next to the configuration.

Each value is protected with **Windows DPAPI in CurrentUser scope** (`ConvertFrom-SecureString` without
`-Key`). Only the **same Windows account on the same computer** can decrypt it, so the scheduled task
must run as the account that ran `-SaveUnattendedSecret` - which is what `Register-MapperSchedule.ps1`
registers. A run as anyone else fails with exit code 2 and a message naming the account that saved the
file. Changing the switch password means running `-SaveUnattendedSecret` again. The configuration's
login is used only if the secrets file holds none.

There is **no plaintext fallback**: on Linux or macOS, `ConvertFrom-SecureString` without `-Key` merely
hex-encodes the text, so `-SaveUnattendedSecret` and `-Unattended` refuse to run there.

The trade-off, stated plainly: DPAPI protects the file against **other accounts**, a copied disk and a
backup of the file. It does **not** protect against code running **as that account**: malware or
another script in that account's session can decrypt the store, exactly as it could capture a password
you type. Use an account that does nothing else (a dedicated, non-admin service user that you log on
as once to run `-SaveUnattendedSecret`), keep the folder's permissions tight (the file is written
readable by the current user only), and remember that this account can now crawl your switches without
you.

**Run whether user is logged on or not.** `Register-MapperSchedule.ps1` asks for that account's Windows
password once (`Get-Credential`) and hands it to Task Scheduler, which stores it in the Windows LSA
secret store (PS_NetworkMapper does not keep it). Task Scheduler's "Do not store password" (S4U) mode is
not used on purpose: an S4U task cannot use the account's DPAPI keys or network credentials, so it could
not read the secrets file. With `-OnlyWhenLoggedOn` no password is asked for, and the task runs only
while the account is logged on. A changed Windows password means registering the task again.

The change reports and the run summaries name devices, IPs, ports and Junos versions (never configuration lines or secrets).
They are written readable by the current user only, and git-ignored with the rest of the run output;
treat them like internal network documentation.

---

## The tour

### Chassis faceplates, not port tables

Every stack member is drawn as its real front panel, with each jack coloured by link state and by how
recently anything was seen on it. A 5-member virtual chassis with 240 ports is one glance instead of
five `show interfaces terse` outputs.

![Per-member chassis art with live port state](docs/screenshots/chassis-interfaces.png)

Below the art, the interface table pairs each port with its LLDP neighbor or its learned clients,
and exports to CSV.

### Find a MAC anywhere in the fleet, in any snapshot

Search covers IP, hostname, MAC, config username and serial number, across **every loaded snapshot at
once** — so a device that moved shows up on each date it was seen.

![Searching a client MAC across three crawls](docs/screenshots/search-mac.png)

### Fleet health at a glance

Counts that matter, plus the outliers ranked: hottest REs, fullest memory, boxes that rebooted in the
last hour, dot1x violations, daisy-chained ports. Thresholds are yours to set in Settings.

![Fleet health dashboard](docs/screenshots/fleet-health.png)

### What changed since the last crawl

Two snapshots, diffed. Devices and links added and removed, and devices whose IP moved but whose
serial says they're the same box.

![Topology diff between two crawls](docs/screenshots/topology-diff.png)

Per device, the same idea applied to the running config — a real line-by-line diff against an earlier
capture of that same switch (matched by serial, so a renumbered device still lines up), or against any
other device in the fleet if you want to know why two boxes behave differently.

![Config diff against an earlier snapshot](docs/screenshots/config-diff.png)

### Change history (Analysis → Change history)

Every change report the crawls and the quick checks wrote, as a timeline grouped by day: the time, a
*Crawl* or *Quick check* badge, the number of errors, warnings and notes, and the headline. Click an
entry to read what changed in plain words, with what to check next; click a switch or a port to open
it in the device panel, the same way the Diagnostics tab does. Filter by severity, by crawls or quick
checks, or by a device name, IP or port. Entries with errors are highlighted.

It stays current without reloading: the viewer asks the server every 15 s whether a newer report
exists (`GET /api/changes/latest-stamp`, a directory listing), and fetches only the new ones. With
30-minute crawls and a quick check every few minutes, a port that goes down shows up within minutes.
A count on the *Analysis Dashboard* button and the *Change history* tab says how many reports arrived
since you last looked; it turns red when one of them has an error.

Above the timeline, **Ports going up and down** counts each port's down and up transitions across the
loaded reports and lists the ports that bounced most, with a hint (check the cabling, or the device or
switch at the other end). Each check sees a port at one moment, so a bounce between two checks is not
counted.

In the device panel, **Recent changes** lists the switch's last changes across the reports, a bounce
on one line: *Port ge-0/0/12 went down 14:05, came back 14:20.*

The viewer's crawls (Scan Network and the in-process schedule) write a change report when something
changed, as unattended crawls and quick checks do; the tab is hidden on a viewer opened from disk.
The routes are read-only, behind the session token and the same-origin check like every other route,
and `/api/changes/<name>` accepts only a `ChangeReport_<date>_<time>[_quick].json` name.

### History replay (Map → Replay)

*Replay* (bottom left of the Map) plays the network back over the change reports, so you can see how
an outage started and spread. A timeline bar opens at the bottom:

- a range of the last **6 h**, **24 h**, **7 d** or a custom one;
- play/pause, **step** to the previous or next event (also `←` / `→` on the bar, `Space` to play), and
  a speed from 1x (one replay minute per second) to 60x (one hour per second);
- a scrubber you can drag, with a tick per event coloured by severity and a density sparkline above it;
  stretches the reports cannot speak for are hatched;
- the replay time in large type, and a **REPLAY · 14:05 yesterday** badge in place of **LIVE**.

At the replay time the map shows the links that were down in red (dashed when degraded or blocking), a
glow on racks that had an active error (amber for a warning, greyed when the state is unknown), and a
ripple on the rack of each event as playback passes it: red when something broke, green when it came
back. A caption feed in the corner lists the events (*14:05 ge-0/0/12 on sw-b2-3 went down*); clicking
one pauses and opens that switch in the device panel. The Diagram, if you switch to it, colours its
links the same way. Reports that arrive while you replay are added to the timeline without moving the
replay time. *Back to live* (or `Esc`) puts the map back exactly as it was.

How the past is worked out: each report says what changed since the snapshot before it, and every
snapshot you have is a full picture at its own time. The viewer turns these into observations per port,
alarm, VC member and device, and gives an entity a state at a time only when the observations on both
sides agree; where they disagree (a change no report recorded) the state is **unknown** and drawn as
such. Older snapshots from the snapshot list are used as anchors. Limits:

- A report records only the *onset* of an err-disabled port, an alarm, a missing VC member, STP blocking
  and a failed quick check; their recovery is seen only at the next snapshot, so until then the state is
  unknown.
- A switch that did not answer makes its ports, alarms and members unknown for that time.
- Only the newest 100 quick-check reports are kept and the viewer loads at most 200 reports; before the
  oldest one (or an unreadable one) the timeline is hatched and nothing is assumed.
- Only links that are in the current topology can be drawn; a link that has since gone is listed in the
  feed but not on the map. Links inside one rack are not drawn, so their switches show it by their glow.
- The device panel always shows the live state; Diagram devices get no glow or ripple, only link colours.
- With *reduced motion* set in the operating system, there are no ripples or pulsing glows.

Scrubbing works from a sorted event index built once per load (about 0.1 s for 200 reports and 5,000
events); moving the scrubber restyles the existing lines and racks rather than redrawing them.

### Alarms and reboots over time

A heatmap of every device that recorded an alarm or a reboot across the crawls you have. Quiet devices
are hidden by default; click a cell to open that device's alarms.

![Alarm and reboot heatmap](docs/screenshots/reliability.png)

### Where the box physically is

Pin devices to a map with building and room. Coordinates are stored against the **serial number**, so
re-addressing a switch doesn't lose its location. Devices with no location set are listed for you to
work through.

![Geographic view with LLDP links drawn between pinned devices](docs/screenshots/geographic-map.png)

#### An offline basemap

The Map is drawn by [MapLibre GL](https://maplibre.org/) on the GPU, over one of three basemaps, the
first that works:

1. **The offline extract** the mapper serves (below): dark vector streets, buildings and names, with
   no internet needed.
2. **OpenStreetMap's online tiles**, darkened, when no extract has been made yet.
3. **A plain dark chart** with a latitude/longitude grid and an amber **BASEMAP OFFLINE** badge, when
   neither can be reached. Devices, links and every overlay work the same on it. Hover the badge for
   why and what to run.

To have the first, run this once after install, while the internet is still reachable, and again when
you want fresher map data or have placed devices further afield:

```powershell
.\Update-Basemap.ps1                     # the area around every placed device, plus 2 km
.\Update-Basemap.ps1 -MarginKm 5 -WhatIf # show the area and the source; download nothing
.\Update-Basemap.ps1 -West -122.20 -South 37.38 -East -122.05 -North 37.45
.\Update-Basemap.ps1 -Source D:\Maps\region.pmtiles   # a computer that never reaches the internet
.\Update-Basemap.ps1 -AssetsOnly                # just the label fonts and icons (see below)
```

It downloads only the tiles inside that area, at zoom 0-15 (individual buildings), from the newest
daily OpenStreetMap build that [Protomaps](https://docs.protomaps.com/basemaps/downloads) publishes as
one [PMTiles](https://github.com/protomaps/PMTiles) archive. It reads that archive with HTTP range
requests, so a campus costs a few megabytes, not the whole planet. The result is
`Basemap\campus.pmtiles`, with `campus.json` noting where it came from. It is git-ignored, and it
replaces the previous file only once complete, so a failed run changes nothing. `-MaxMegabytes`
(default 1024) refuses an area too large to be what you meant. Map data (c) OpenStreetMap
contributors, under the ODbL.

It also copies the fonts and icons the street and place names are drawn with (about 2 MB, from
[protomaps/basemaps-assets](https://github.com/protomaps/basemaps-assets)) into `Basemap\assets\`. If
that part fails, the basemap is still drawn, without names or icons, and `-AssetsOnly` fetches just
them later. `-AssetsSource` takes another URL or a folder copy of that repository instead.

The mapper serves the file to the viewer at `/api/basemap` with HTTP Range support, its state at
`/api/basemap/status`, and the fonts and icons at `/api/basemap/glyphs/...` and
`/api/basemap/sprite...`. Wall displays may read all of them.

#### Hiding devices from the map

Lab gear, spares on a shelf or a test stack can be hidden from the **Map** only. A hidden device is still
crawled, quick-checked, diagnosed, searchable and shown in the tables, and in the Diagram unless its
entry says *Also hide in Diagram* (off by default).

- **Hide from map** in the device side panel, in a rack's popup, in the Map's right-click menu and on a Search result. **Shift-click**
  racks to pick several, then **Hide selected** (shift-drag stays the map's zoom box, so there is no box
  select). A stack is always hidden whole, never one member.
- Every hide or unhide shows a toast with **Undo**, saves at once for everyone (the normal save, guarded
  against a stale page: on a conflict the viewer reloads the list, re-applies the change and tries once
  more) and is written to `Audit.log` naming the device.
- Hidden devices and their links are not drawn, and clusters, halos, heatmaps, label decluttering and
  replay leave them out. The **N hidden** chip (bottom left) toggles *Show hidden*: hidden racks are drawn
  dim with a dashed outline, and their popup has **Unhide**.
- Search results and the side panel show a *Hidden from map* tag with **Unhide**.
- **Settings > Diagram & map display > Hidden devices** lists every entry (name, IP, rule, note, who hid
  it and when) with **Unhide**, **Edit note** and *Also hide in Diagram*, and adds rules: a hostname glob
  (`uw-oak-*`), a model glob (`EX2300*`, any stack member) or an IP range (`10.1.2.0/24` or
  `10.1.2.10-10.1.2.40`), with a live count of what the rule would hide. A device hidden by a rule is
  unhidden by removing the rule.

Entries are kept in `settings.hiddenDevices` in `Configuration.json`. A single device is keyed by its
**chassis serial** (the stack master's; any member's serial matches the stack), like map locations, so
re-addressing, renaming or a VC master switchover keeps it hidden; the IP is used only for a device with
no serial. The server checks every entry (kind, value, note length, at most 500 entries) and stamps who
hid it and when.

For map modules: `window.MapHidden.isHidden(device)` (a device record, `{ip}` or an IP string) and
`window.MapHidden.filterDevices(list)` are the one test for "is this drawn on the map"; `hiddenBy(device)`
names the entry, `hiddenIps()` and `diagramHiddenIps()` give sets. Code that reads `mapShown` already
gets only visible devices.

#### Live status on the map

The map doubles as a status wall. Everything below is in the map's **Layers** panel; the heatmaps are
off by default, and your choices are remembered per browser.

- **Health halos** – each rack or group bubble glows in its worst member's status: OK, warnings, errors,
  unreachable (a quick check that got no answer), or *status not current* (a check that reached the switch
  but could not read it, or a status older than the stale limit). Errors that just happened pulse: a new
  chassis alarm, an uplink down, an err-disabled port, a missing VC member. A rack a quick check or crawl
  has just updated gets a short shimmer, and anything that recovered since the previous snapshot glows
  green for a few seconds.
- **Link utilization** – links are coloured by load, with flowing dashes whose speed follows the load and
  whose direction follows the busier way. Thickness is still the link speed. **This is an average between
  crawls, not a live reading**: the byte counters of the two newest crawls that both read the port,
  divided by the time between the two captures (each switch's own capture time). Hover a link for
  "avg 34% in / 12% out over the last 31 min" and the two crawl times. A bundle is the sum of its up
  members. A pair is skipped when the counters restarted in between (the member's uptime went down, a
  reboot inside the interval, or *clear statistics*); a counter that went down with a steady uptime is
  read as a 32- or 64-bit wrap, unless that would be more than the port can carry. Quick checks have no
  counters and are not used. No data: grey, no movement. Down links stay red and still, STP-blocked links
  keep their still dashes.
- **Flap ripples** – a rack with a port that keeps going down and up (counted from the loaded change
  reports, as Change history counts them) carries a thin ring, and sends out a ripple on each new flap.
- **Heatmaps** – *Wired clients* (distinct MACs learned on access ports, uplinks and trunks left out),
  *PoE power* (a gauge per closet of watts drawn against what the enabled ports may draw - the switch's own
  PoE budget is not collected; group bubbles show building or site totals), *Free ports* (front-panel
  access ports with no link, out of all access ports) and *Error growth* (CRC, input-error and FCS growth
  per closet between the two newest crawls with counters, same wrap and reset rules; hover for the worst
  ports). Each has a legend in the panel.
- **Hover cards** – hover a rack or a building for its status, flapping and erroring ports, and sparklines
  over the loaded snapshots: wired clients, error growth, PoE drawn and its busiest uplink. Snapshots
  without that data are marked as gaps.
- **Animations** – one switch in the Layers panel and in Settings > Diagram & map display. Off, or with
  the system's *reduce motion* setting, the same states are drawn still (a stronger halo for a fresh
  error, no flowing dashes). Nothing animates while the tab is hidden or the map is not on screen.
- **During a history replay** the halos show each rack's state at the replay time (unknown reads as
  *not known from the reports*), links take the replay's styles with no utilization colour or flow (there
  is no honest figure for a past moment), and only the replay's own ripples play. Back to live puts the
  live picture back as it was.

### Compliance (Analysis → Compliance)

Checks the fleet against your own policy, set in Settings:

- **Firmware targets** – rows of model pattern (`ex2300-*`, `ex4300-48p`; `*` and `?` wildcards, most specific match wins), target Junos release (`23.4R2-S3`) and an optional minimum. Each switch shows On target / Newer / Older (above minimum) / Below minimum / No target set / Version unknown / Different release train. A build left out of the target matches any build. Virtual chassis whose members report different versions are flagged.
- **Config baseline** – best-practice checks run on each switch's captured configuration: root authentication, no clear-text management (telnet/ftp/http…), no default SNMP community, NTP servers, remote syslog, LLDP, BPDU protection and storm control on access ports (ELS and non-ELS syntax), DHCP snooping/ARP inspection on user VLANs, and (off by default) unused ports disabled. Each check can be switched off, and NTP/syslog/community/service/VLAN lists can be set.

The tab has a sortable firmware table and a switch × check matrix; click a cell to see the configuration lines behind it (secrets are always redacted). Both export to CSV. Findings also appear in Diagnostics as "Firmware" and "Config baseline" items. Settings are stored in Configuration.json as `settings.firmwareTargets` and `settings.configBaseline`.

### What if this fails? (blast radius)

Right-click a switch, a stack member, a link or a LAG on the Diagram or the Map (or use **What if this
fails?** in the device panel, the link popup, or **What if?** on a search result; the menu works from the
keyboard too). The viewer works out what would lose its path to the core and shows it on both views:
cut-off switches glow red, switches that keep working over a backup path glow amber, everything else is
dimmed, and the failed element gets an X. A summary card lists the affected switches (click one to go to
it), closets and buildings, wired clients, PoE phones / APs / cameras that would lose power, and VLANs
cut off completely or in part, with **Copy summary** and **Zoom to affected**.

How it decides:

- It walks the L2 topology (LLDP links grouped into LAGs, virtual-chassis members, VLANs carried per link).
- **The core** is the spanning-tree root bridge if the snapshot has one, else the crawl's seed switch, else
  the most central switch; the card says which.
- A LAG survives while one member is up, so losing one member is not an outage. A link that STP blocks
  today counts as a backup that would unblock (it is drawn as the take-over path).
- A virtual chassis loses only the failed member's ports; a LAG spread over two members survives.
- A VLAN is cut off for a switch when no surviving path to the core carries it.
- PoE devices are counted from LLDP-MED, PoE draw and the vendor of the MAC on the port.

**Analysis → Single points of failure** runs every failure in the fleet (each switch, VC member and
switch-to-switch link; 350 switches take well under a second, in slices so the page stays responsive),
ranked by wired clients lost, then switches cut off, then PoE devices. Beside it, **Closet redundancy**
says, for each closet, whether it is dual-homed (two upstream switches), link-redundant (two links to
one upstream switch) or single-homed, and what single failure would cut it off. The Map's Layers panel
has a **Redundancy badges** layer (off by default) that marks each rack the same way.

### NOC wall mode

**Wall mode** (top right, or open the viewer with `?wall=1`; `&cycle=60` tours the buildings every 60 s)
turns the viewer into a full-screen status board for a NOC screen: the map with KPI tiles across the top
(switches up / total, open alarms, err-disabled ports, links down, wired clients, PoE in use, environment, changes in
the last hour, time since the last update), each with an arrow against the previous snapshot, and a
ticker of the newest changes along the bottom. The environment tile counts failed fans, failed or
removed power supplies and sensors over their warning threshold (the same thresholds as the rules and
the drawer's Environment tab); its second line says which, or "all OK" with the hottest reading, and its
tooltip names the hottest sensor and switch. Text is large and high-contrast and scales with the
screen (1080p to 4K). It keeps the screen awake (Screen Wake Lock, with a fallback), hides the cursor
when the mouse is idle, and honours *reduce motion* (no ticker scrolling or fly-to animations).

A red **DATA STALE** banner covers the map when no new data has arrived within twice the expected
interval (the quick-check or crawl schedule), or when the mapper server stops answering. Esc, or the
button in the hidden top-right corner panel, leaves wall mode.

**Wall displays** keep a NOC screen signed in for weeks without anyone's password on it. An admin
adds one in **Settings → Users & sign-in → Wall displays** (name and how many days it is valid: default
90, at most 365) and gets a one-time pairing link, good for 15 minutes. Opening that link in the wall
screen's browser swaps it for a display cookie (`HttpOnly; SameSite=Strict`, plus `Secure` and `__Host-`
under `-Remote`) and opens wall mode. Only a SHA-256 of the cookie is kept, in `Accounts.json`, so the
screen survives a server restart. A display session is **read-only**: it can load the viewer and the few
routes wall mode reads (snapshots, schedule status, change reports, settings without the saved switch
login), and nothing else - no crawl, ping, terminal, settings, logs or admin pages (403
`display-read-only`). It has no idle limit, only its expiry; **Remove** or **New link** ends it at once.
Pairing, connecting and revoking are written to `Audit.log`. A user who signs in on that browser is
themselves, not the display.

### Exporting the diagram and the map

Both views have an **Export** button in the bottom-right corner. Files are made in the browser (nothing is uploaded) and named `NetworkMap_<capture time>_<what>.<ext>`.

- **Diagram:** PNG of the current view or the whole diagram (2x, with a title strip); SVG of the whole diagram; an editable draw.io file (open at app.diagrams.net or the draw.io desktop app; Visio users can export VSDX from there); CSV of every link.
- **Map:** PNG of the current view including the basemap as drawn (saved without it, and saying so, if it can't be copied); GeoJSON of placed devices and links for QGIS, ArcGIS and other GIS tools.

### Hiding the side panel

The small arrow on the side panel's edge (or the `[` key, when you are not typing) hides the panel so the Diagram or Map gets the whole window; press it again to bring it back. The choice is remembered per browser. Opening Search or Settings brings the panel back on its own.

---

## How the crawl works

One seed IP, LLDP for discovery, and a bounded work queue. Each device is one SSH session running one
batch of `show` commands; its LLDP neighbors become new queue entries if — and only if — they fall
inside the allowed scopes you configured.

```mermaid
flowchart TD
    A[Seed IP] --> B{In an allowed scope?}
    B -- "no, or none configured" --> X[Refuse to start]
    B -- yes --> C[Queue]

    C --> D{Free slot in the<br/>runspace pool?}
    D -- no --> W[Wait 250 ms] --> D
    D -- yes --> E[Dispatch worker<br/>Get-JunosNodeData.ps1]

    E --> F[One ssh.exe session<br/>~20 show commands<br/>credentials via SSH_ASKPASS]
    F --> G[Parse into a node record:<br/>chassis, interfaces, VLANs,<br/>clients, ARP, alarms, config]

    G --> H{ScanStatus}
    H -- "Timeout / Partial / Error /<br/>Refused / NoRoute / DnsFailed" --> R{Attempt 1 of 2?}
    R -- yes --> C
    R -- no --> P2[Record the stashed partial,<br/>or a placeholder carrying<br/>the status and error]
    P2 --> K
    H -- AuthFailed --> Z[Record node, then count it —<br/>never retry: a retry<br/>locks the account]
    H -- Ok --> I[Record node]

    Z --> Y{3 auth failures?}
    Y -- yes --> ABORT[Abort crawl<br/>before a fleet-wide lockout]
    Y -- no --> K

    I --> J[For each LLDP neighbor:<br/>enqueue its management IP<br/>if in scope and unvisited]
    J --> C
    I --> K[Snapshot due?]
    B2[/"Allowed scopes<br/>from Configuration.json"/] -.-> B
    B2 -.-> J
    K -- "yes, >= 5 s since last" --> L[Correlate client MACs to<br/>fleet-wide ARP, serialize,<br/>ACL-harden, atomic rename]
    L --> C
    K -- no --> C

    C -- "queue empty and<br/>no jobs in flight" --> M[Final write] --> N[("NetworkMap_TIMESTAMP.json")]
    ABORT --> M
```

Details worth knowing:

- **The snapshot is written continuously**, not at the end. A crawl interrupted at any point leaves a
  valid file holding everything gathered so far. The write interval backs off as the fleet grows
  (5 s → up to 120 s) so serialization doesn't starve the dispatch loop.
- **Failures are recorded, not dropped.** A device that timed out appears in the output with
  `ScanStatus` and an error string, so "unreachable" is distinguishable from "isolated leaf switch".
  A retry that produces nothing keeps the partial data from the first attempt.
- **Hung sessions are reaped.** A worker is abandoned after 145 s, and its orphaned `ssh.exe` — an
  OS-level grandchild PowerShell can't see — is matched by command line and creation time, then killed.
- **`AuthFailed` is never retried**, and three auth failures abort the whole crawl. One mistyped
  password should not lock the account out on 350 switches.
- **Snapshots are keyed by serial**, not IP, so history and diffing survive renumbering.

During a crawl the console shows one progress line and a line for each switch that fails or comes back
`Partial`; successful switches, retries and other routine detail go only to `Mapper_Debug.log`
(`SCANNED OK:`, `RETRY:`, `CRAWL START:`). A quick check prints a line only when it finds something.
When the crawl ends, the console prints a summary: the counts per status, each device that needs
attention (IP, hostname, status, one-line reason), what to do for each status, where the snapshot and
`Mapper_Debug.log` went, and how to open the viewer. The same lines go into the debug log as
`CRAWL SUMMARY:` entries; a crawl started from the viewer prints them in the server console. The
statuses (stored as `ScanStatus` in the snapshot):

| Status | Meaning | What to do |
|---|---|---|
| `Ok` | Every command ran. | Nothing. |
| `Partial` | Logged in, but the session ended before every command finished; some data is missing. | Rescan it. If it repeats, check the account's CLI idle timeout and login class, and whether the routing engine is busy; `RawDumps\Raw_<ip>.txt` shows where the output stopped. |
| `AuthFailed` | The switch answered SSH but rejected the username/password. | Check the Juniper login in Settings and that the account exists on that switch (local user or RADIUS/TACACS+). |
| `Refused` | The switch, or a firewall in front of it, refused SSH on port 22. | Check `set system services ssh` and that no firewall filter blocks this computer. |
| `NoRoute` | This computer has no route to that address. | The switch may be fine: check this computer's routing or VPN (`ping`/`tracert` from here). |
| `DnsFailed` | The name could not be resolved; nothing was contacted. | Use the management IP, or fix DNS on this computer. |
| `Timeout` | No answer in time; the switch may be down, filtered or very slow. | Ping it. If it answers, look for an ACL or firewall dropping port 22, or a busy routing engine. |
| `Error` | No usable output, or an internal error. | Look up the IP in `Mapper_Debug.log`; `RawDumps\Raw_<ip>.txt` / `RawErr_<ip>.txt` hold what the switch and ssh sent. |
| `Aborted` | Not scanned: the crawl stopped first (for example after repeated login failures). | Fix the reason the crawl stopped, then crawl again. |

Per device, the batch runs `show version`, `lldp neighbors detail`, `system commit`, `virtual-chassis`,
`chassis hardware`, `route 0/0 exact`, `interfaces terse`, `interfaces descriptions`,
`spanning-tree interface`, `spanning-tree bridge`, `poe interface`, `dot1x interface detail`,
`vlans extensive`, `ethernet-switching table`, `arp no-resolve`, `system uptime`, `chassis alarms`,
`chassis environment`, `chassis routing-engine`, `configuration | display set` (unless reused, see below), and
`interfaces extensive` — read-only, in one session, capped at 120 s.

### Faster recrawls

When a previous snapshot exists, a crawl starts on every switch it lists (inside the Allowed Scopes)
straight away, alongside `-SwitchIP`, instead of rediscovering the network one LLDP layer at a time.
LLDP discovery still runs and adds new switches, and a known switch that no longer answers is
reported like any unreachable switch. Each switch is asked for its LLDP neighbours first, and they are
queued while the rest of its scan runs. A switch whose newest commit (`show system commit`: time,
user, client) matches the previous snapshot keeps its saved configuration and is not asked for it
again (`ConfigSource` is `previous`). `show interfaces extensive` is still run every time, because no
lighter command reports the error counters and statistics the diagnostics read. Crawls are **warm**
by default, **full** (everything fetched, still started from the previous snapshot) with `-FullCrawl`
or automatically when the last full crawl is more than 24 hours old, and **cold** (LLDP from
`-SwitchIP` only, everything fetched) with `-ColdStart` or when there is no previous snapshot.
Web-triggered and `-Unattended` crawls follow the same rules. The snapshot's `CrawlInfo` records the
mode, total time and the five slowest switches, which the end-of-crawl summary writes to the debug log
(`CRAWL SUMMARY: Slowest devices:`). Every
switch records per-section timings (`SectionSeconds`). `-MaxConcurrent` now defaults to 50.

### Chassis environment

Every crawl and every quick check also sends `show chassis environment`: one read-only command that
works on EX2300/3400/4300/4600 and QFX, standalone or virtual chassis (the members are in the item
names). The switch answers from values it already holds, so it adds well under a second. It is
optional: a switch that refuses it, or a session that ends before it, is never called *Partial*.
Each device gets `Environment`, one row per temperature sensor, fan and power supply (class, item,
member, status, reading).

- **Device panel > Environment:** temperatures with a bar against the thresholds, fans and power supplies
  with status pills, the hottest sensor and the problems named at the top.
- **Diagnostics:** a failed fan (error; *Check* or *Absent* is a warning); a failed power supply, or one
  that was present in the previous scan and is now absent on a model with two slots (a second slot that
  was never filled is not a problem); a temperature over its warning or critical level; and a present VC
  member that reports no readings while the others do. When the command was refused or not captured,
  they say *could not check* and why.
- **Change reports** (crawl and quick check): a fan or power supply turning Failed/Check/Absent or coming
  back, and a temperature crossing a threshold either way.
- **Map > Layers > Temperature & fan/PSU alerts** (off by default): each rack, or group of racks, is
  ringed in the colour of its hottest sensor, the reading is shown when it is over a threshold, and a
  mark flags failed fans and power supplies.

The thresholds are in **Settings > Health thresholds**. The defaults are **approximate**, from
Juniper's published operating ranges rather than measured on your switches; adjust them to your fleet.
The switch's own *Check* or *Failed* status always counts, whatever the thresholds say.

| Sensor kind | Matched by name | Warn | Critical |
|---|---|---|---|
| CPU / ASIC | CPU, ASIC, PFE, PHY, ... | 75 C | 85 C |
| Inlet / ambient | Intake, Inlet, Ambient, Front | 40 C | 50 C |
| Other | everything else | 65 C | 75 C |

The parser was written from Juniper's documentation, not from your switches; run
[`fieldcheck`](#checking-a-real-switch) once to confirm it reads yours.

### Quick checks between crawls

A crawl takes minutes; a quick check takes seconds and keeps the viewer's *status* current between
crawls without SNMP or syslog. It checks only the switches the newest snapshot scanned `Ok` (inside
the Allowed Scopes; no discovery), `-MaxConcurrent` at a time, with one SSH session per switch and six
commands: `show interfaces terse`, `show chassis alarms`, `show chassis environment`, `show virtual-chassis`,
`show spanning-tree interface` and `show lldp neighbors`. Expect 20-40 seconds for 350 switches at the
default 50 at a time (each switch answers in 3-5 s); one switch is given up on after 40 s.

- **It updates, it does not replace.** The result, `NetworkMap_<time>_quick.json`, is the newest
  snapshot with each answering switch's port up/down and admin state, err-disabled ports, chassis
  alarms, [temperatures, fans and power supplies](#chassis-environment), virtual-chassis member presence, STP port state and role, and which LLDP neighbours are
  still there laid over it. Everything else (configuration, version, clients, MAC/ARP, counters,
  `ScanStatus`) is carried over. A switch that does not answer keeps its previous data; its
  `QuickCheckStatus` says why, and every checked switch gets `QuickCheckedAt`.
- **The viewer says so.** The header reads *Status updated 12:05 (quick check) - full details from
  11:30*, and the snapshot list marks it *(quick check)*.
- **It is not a crawl.** `CrawlInfo.Mode` is `quick`, with `BaseSnapshot` (the snapshot it started
  from) and the base's `LastFullAt`, so a quick check never counts toward the daily full crawl. The next
  warm crawl starts from it like from any snapshot (the configuration and commit record it reuses are
  carried over together, so nothing is skipped by mistake).
- **Changes:** links that went down, ports that became err-disabled, new alarms, missing VC members,
  newly blocking STP ports, a fan or power supply that failed or went missing (and came back), and a
  temperature crossing its threshold are written to `ChangeReport_<time>_quick.md` / `.json`, only when there is
  something to report, and ports that came back up. Configuration, version and "device removed" are
  left to the crawls. The viewer's [Change history](#change-history-analysis--change-history) shows them live.
- **Retention:** quick snapshots older than the newest crawl are deleted, and of the newer ones only
  the newest 3 stay, so the viewer's snapshot list is not flooded (it also keeps at most 3 loaded).
  The newest 100 quick change reports are kept, and the newest 48 `UnattendedLogs\QuickRun_<time>.log`
  summaries. The quick checks' own log is `Network_Maps\QuickCheck_Debug.log` (in the Logs panel).
- **Running it:** *Settings > Scheduled crawls* while the mapper runs, or with the mapper closed:

  ```powershell
  .\Start-NetworkMapper.ps1 -Unattended -QuickCheck              # one check; exit 0 / 1 / 2
  .\Register-MapperSchedule.ps1 -QuickCheck -EveryMinutes 5      # a scheduled task every 5 minutes
  ```

  Exit code 0 means every switch answered, 1 that some did not (or no snapshot could be written), 2
  that there is no finished snapshot to start from or no login / Allowed Scopes.

**AAA login volume.** Every quick check is one SSH login per switch. Every 5 minutes on 300 switches
is 86,400 logins a day in the RADIUS/TACACS+ accounting and the switches' own logs. Choose the
interval with that in mind, or tell whoever runs the AAA servers first.

### At runtime

```mermaid
flowchart LR
    subgraph Laptop["Your workstation"]
        BR["Browser<br/>localhost:8787"]
        WS["Start-NetworkMapper.ps1<br/>HttpListener, localhost only"]
        RP["Runspace pool<br/>N x ssh.exe"]
        FS[("Network_Maps/<br/>*.json")]
        CFG[("Configuration.json")]
    end
    SW["Junos switches"]
    OSM["tile.openstreetmap.org<br/>(Map tab, only without<br/>an offline basemap)"]

    BR <-->|"JSON over HTTP<br/>Origin-checked"| WS
    WS --> RP
    RP <-->|"SSH, read-only<br/>show commands"| SW
    RP --> FS
    WS <--> CFG
    FS -->|"served via<br/>/api/snapshot"| BR
    BR -.->|"map tiles"| OSM
    BR -.->|"Launch SSH Session"| TERM["Interactive ssh.exe<br/>in its own console"]
    TERM <--> SW
```

The web server binds `localhost` and refuses cross-origin requests. The one outbound connection that
isn't SSH to a switch you named is the Map tab's tile fetch from `tile.openstreetmap.org`, and only
until an [offline basemap](#an-offline-basemap) is made — see [Limits](#limits-stated-plainly).

---

## Security and accountability

**Threat model.** A small team of operators, the mapper running on one workstation, a fleet they are
already authorized on. The tool's job is to make sure that each person signs in as themselves, that
*their* switch credential is the one used for their terminal sessions, that the files holding
credentials are readable by the mapper's Windows account only, and that the crawl cannot wander
outside the network they intended.

### You supply your own credentials — there is no shared account

There is no default, bundled, or embedded credential anywhere in this repository — and no default
network prefix either. On first run the Juniper login and the allowed scopes are both blank; you type
yours into the **Settings** tab, and they are written to `Configuration.json`, readable by your Windows
account only.

<img src="docs/screenshots/settings-credentials.png" width="560" alt="Settings tab — the operator enters their own switch login and crawl scopes">


The consequence is the point: **every command the crawler runs arrives at the switch as whoever is
sitting at the keyboard.** The tool never substitutes, pools, or provisions a credential — it uses the
one you typed and nothing else. So the audit trail is exactly as personal as that login: enter a named
account and Junos accounting, `syslog interactive-commands`, and your RADIUS/TACACS+ server attribute
the session to a named human, exactly as if you had typed it. Enter a shared `admin` and you get a
shared `admin` in the logs — the tool can't fix that, but it also can't be what caused it. Nothing here
creates a service account, a shared vault, or a credential that outlives the person using it.

A crawl is also deliberately conspicuous: one SSH login per device, all read-only `show` commands, all
timestamped by the devices themselves. It is designed to be legible in the switch's own audit log, not
invisible in it.

The crawl, rescans and every diagnostics command are read-only. The one exception is opt-in:
a server started with `-EnableChanges` can apply configuration and operational commands from its
console after a review and a typed one-time `yes-xxxx` code. See
[Applying changes suggested by an AI assistant](#applying-changes-suggested-by-an-ai-assistant).
Those sessions are just as legible. They use your login, every commit carries a `psnm <id>` comment,
and every change is recorded in the local `ChangeLog\changes.jsonl`.

### How the credentials and snapshots are stored

`Configuration.json` (your Juniper login, the allowed scopes, device locations) and every snapshot in
`Network_Maps/` are plain JSON files. A snapshot holds every device's complete
`show configuration | display set` output - unredacted, `$9$` secrets included, for the whole fleet in
one file - so both are treated like a password file:

- **Readable by your account only.** Each file is created empty, its ACL replaced with a single
  full-control entry for the current user (inherited access dropped), and only then written. A
  snapshot's atomic rename creates a fresh file, so the hardening runs again after every rename.
- **Hardening is Windows-specific and best-effort.** It warns rather than throws. It keeps other local
  accounts out; it does not protect against code running as your account, a backup of the folder, or a
  copied disk. Keep the folder on an encrypted volume (BitLocker) if that matters to you, and treat
  `Network_Maps/` and `Configuration.json` like internal network documentation that contains secrets.
- **The switch password does cross loopback, deliberately.** `GET /api/config` returns
  `Configuration.json` verbatim so the Settings tab can show the saved login; it is
  `Cache-Control: no-store` and same-origin gated like every API call. Saving settings goes the other
  way: the browser posts the configuration *to the local server*, which writes it. Neither the switch
  password nor any web account password is ever written to a log.

### Credential handling in flight

`ssh.exe` has no way to accept a password on stdin, so it is handed over through `SSH_ASKPASS`. Those
temp files are the one moment a password exists on disk, and they are treated accordingly: created
empty, ACL-stripped to a single full-control ACE for the current user, written, and removed in a
`finally` block. The crawl and the connect path each also sweep `%TEMP%` on entry for files a
previously killed run left behind, age-gated at 4 hours so a concurrent session's files survive.

### Blast-radius controls

| Control | Where |
|---|---|
| Allowed-scopes fence — the crawl won't follow a neighbor outside it. Configured in Settings, no default, **fail-closed when unset**: an empty list matches nothing, so every path below is refused until you set one | CLI seed IP, every discovered neighbor, `/api/connect`, `/api/rescan`, browser-initiated scans |
| Scope entries validated as dotted IPv4 prefixes with in-range octets | On save, in the browser and again server-side — a typo'd prefix would otherwise silently fence nothing |
| Username validated against `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$` | At save time *and* again at the single `ssh.exe` argument builder every caller funnels through |
| Target IP validated as four 0–255 octets | Same choke point — closes command injection even for values that bypassed the save-time check |
| Web server answers loopback peers only, with a `localhost` Host header - unless `-Remote` | With `-Remote`: HTTPS only, `-AllowedClients` (others dropped), Host must be one of this computer's names |
| Named accounts, every request needs a signed-in session | Passwords as PBKDF2-SHA256 (310,000 iterations, per-user salt); session cookie `HttpOnly; SameSite=Strict` (+`Secure`, `__Host-` remotely); only a SHA-256 of each token is kept; a new session at every sign-in |
| Sign-in lockout | Per account (5 misses) and per address (10), 30 s doubling to 15 min, plus a fleet-wide cap on failed sign-ins per minute; one account being paused never blocks another; a browser that signed in before keeps signing in during an attack on its account |
| Every state-changing request is attributed | `Audit.log` names the account and address; no secret is ever logged |
| Request bodies capped (1 MB; 8 MB for save-config) | Refused with 413 before they are read |
| Same-origin check on every API call, failing closed when `Origin` and `Referer` are both absent | Guards against DNS rebinding and drive-by requests from other pages |
| Static file serving scoped to the visualizer path alone | `lib/*.ps1` and the debug logs are never served; snapshots come only from the path-confined `/api/snapshot` |
| Snapshot names matched against an anchored pattern *and* path-confined to `Network_Maps/` | Blocks traversal via the snapshot API |
| Auth-failure circuit breaker (3 strikes, no retry on `AuthFailed`) | Prevents a typo from locking the account fleet-wide |
| Configs redacted from `-Log` raw dumps | Raw dumps are for debugging parse failures, not for holding secrets |

### An audit surface of its own

The **Local Accounts** tab reads every `set system login user` line out of the captured configs and
lists them fleet-wide, alongside the one objective check it can make: whether that device has
centralized RADIUS/TACACS+ authentication configured at all. Usernames are never auto-flagged as
suspicious — this is a review aid, not a verdict.

![Local accounts across the fleet](docs/screenshots/local-accounts.png)

Combined with config diffing, this answers "did someone add a local account to a switch last week"
without a config-management system.

### Limits, stated plainly

- **Without an offline basemap, the Map tab fetches tiles from `tile.openstreetmap.org`.** It is the
  only outbound connection that isn't SSH to a switch you named, and the tile requests disclose roughly
  where your fleet is to a third party. Everything else — MapLibre, vis-network, the OUI database — is
  bundled into the page. Run `.\Update-Basemap.ps1` once (it then stops), or stay off the Map tab.
  `Update-Basemap.ps1` itself reads from `build.protomaps.com` and `raw.githubusercontent.com`.
- **The mapper's Windows account is trusted.** Anything running as that account can read
  `Configuration.json`, the snapshots and `Accounts.json`, and the server process holds the shared
  crawl login (and, while someone is signed in, their ISE key) in memory. Run it under an account only
  its operators use.
- **No TLS on localhost.** Without `-Remote`, traffic between the browser and the server is plaintext
  loopback. With `-Remote` it is HTTPS; a self-signed certificate is only as good as your colleagues'
  check of its fingerprint.
- **One role.** Every signed-in user sees every snapshot (configurations included) and can change the
  mapper's settings, including the shared crawl login; *admin* only gates accounts and sign-in settings.
- **Not tested at scale on real Windows yet**: the HTTPS path (http.sys, netsh bindings, certificates)
  is exercised by the tests against fakes and, on Windows CI, a short loopback HTTPS load test - try it
  on your network before relying on it.
- **The switch password lives in browser memory** once the Settings tab has loaded the configuration,
  and in the PowerShell process for the life of the session.
- **`StrictHostKeyChecking=no`, and host keys are not stored.** This suits frequently-reimaged internal
  switches; it does not defend against an on-path attacker inside your management network.
- **Password authentication only** (`PubkeyAuthentication=no`), because the askpass path requires it.
  If your fleet is key-only, this tool does not currently fit.
- **ACL hardening is Windows-specific and best-effort.** It warns rather than throws, so treat it as
  defense in depth, not a guarantee. The snapshots and `Configuration.json` are not encrypted.
- **Unattended secrets are only as safe as the Windows account that owns them.** DPAPI stops other
  accounts and a copied disk, not code running as that account; see [Secrets](#secrets).
- **There is no per-snapshot access control.** Anyone with a mapper account sees every snapshot.

---

## Compared to the rest of the landscape

For completeness, since "why not just use X" is a fair question:

| | What it gives you | What it costs you |
|---|---|---|
| **LibreNMS / Observium / Netdisco** | Continuous monitoring, auto-generated topology from LLDP/CDP, historical graphs, alerting | A dedicated always-on server, MySQL or PostgreSQL, RRD storage, SNMP credentials on every device, and ongoing care |
| **SolarWinds NTM** | On-demand Layer 2/3 discovery and Visio export from a Windows desktop | Commercial, quote-only; SNMP/WMI across the fleet |
| **NetBrain / Auvik / Juniper Mist** | Enterprise mapping and automation platforms | Enterprise pricing, a collector or appliance in your network, a procurement conversation |
| **Oxidized / RANCID / Unimus** | Proper versioned config backup — git-native history, scheduled, fleet-wide | A daemon to run, and stored device credentials centralized on that host |
| **Junos PyEZ / JSNAPy / Ansible** | Agentless, laptop-friendly, scriptable, vendor-native | A Python toolchain and code you write; text and JSON output, no visual map, no fleet-wide LLDP stitching |
| **PuTTY / MobaXterm / Termius / mRemoteNG / Royal TS** | Organizing and opening *sessions* | Nothing about the fleet's state — one device, one tab, at a time |

Every one of these is better than this tool at the thing it was built for. If you need alerting when a
switch goes down, you need a monitoring platform, and this is not one. If you need a defensible,
scheduled, versioned config archive, you need Oxidized or its equivalents, and this is not one — a
crawl is something you chose to run, not a cron job.

What none of them is, is *already installed, with nothing to stand up, answering a question you have
right now.* That gap — between a terminal that shows you one box and a platform that needs a project
plan — is the entire reason this exists.

---

## Layout

- `Start-NetworkMapper.ps1` — entry point.
- `Register-MapperSchedule.ps1` — creates, updates or removes the Windows Scheduled Task for
  [unattended crawls](#unattended-and-scheduled-crawls) (the task definition itself is built by
  `lib/MapperSchedule.ps1`).
- `lib/Unattended.ps1`, `lib/ChangeReport.ps1` — `-Unattended` / `-SaveUnattendedSecret` (the DPAPI
  secrets store) and the change report (also the console's `compare`).
- `UnattendedSecrets.json`, `UnattendedLogs/` — the DPAPI-protected secrets and the per-run summaries of
  unattended crawls (both git-ignored).
- `Update-Basemap.ps1`, `lib/Basemap.ps1` — the [offline basemap](#an-offline-basemap): a PMTiles v3
  reader, region extractor and writer, the label fonts and icons, and the `/api/basemap` (HTTP Range),
  `/api/basemap/status`, `/api/basemap/glyphs` and `/api/basemap/sprite` routes.
- `Anonymize-Log.ps1` — anonymizes any log file for sharing; a single self-contained file, generated
  from `lib/LogAnonymizer.ps1` by `tools/Build-AnonymizeLog.ps1` (never edit it by hand).
- `lib/ConsoleUi.ps1` — the [server console](#the-server-console)'s status panel, event lines,
  progress bar and summary box (pure renderers, plus the plain-text fallback).
- `lib/AgentExport.ps1` — AI-assistant context/dump export and the server console's `diag`/`context`
  commands (keys are read in `lib/WebServer.ps1`'s accept loop).
- `lib/JunosChange.ps1`, `lib/JunosCliSession.ps1` — the console's opt-in `change`/`plan`/`apply`
  commands (`-EnableChanges`) and the prompt-driven SSH session they use.
- `lib/WebChanges.ps1` — the Change history routes (`/api/changes`, `/api/changes/latest-stamp`,
  `/api/changes/<name>`); the viewer side is `web-src/changes.js`. The Map's history replay reuses
  those reports: `web-src/replay-index.js` (the event index and the state at a time),
  `web-src/replay-timeline.js` (the scrubber and playback) and `web-src/replay.js` / `replay.css` (the
  bar, feed, badge and map styling).
- `lib/QuickCheck.ps1` — the [quick check](#quick-checks-between-crawls): merges a light status
  refresh into the newest snapshot (`Invoke-FleetQuickCheck`), and its retention.
- `lib/PoeHints.ps1` — per-device PoE hints read from the previous snapshot, so `show poe interface`
  is not sent to a switch whose model has no PoE hardware (the model table is
  `Get-JunosPoeCapability` in `lib/JunosParsers.ps1`).
- `lib/FieldCheck.ps1` — the console's `fieldcheck` and `-FieldCheck`: the parsers against one real
  switch, read-only, with a report to share ([Checking a real switch](#checking-a-real-switch)).
- `ChangeLog/` — `changes.jsonl`, the append-only audit log of applied, failed and cancelled changes.
- `lib/LogAnonymizer.ps1`, `lib/Export-AnonymizedLogs.ps1` — the console's `anonymize` command and its
  standalone twin: anonymized log exports for sharing, written to `AnonymizedLogs/`.
- `lib/WebTerminal.ps1`, `lib/WebTerminalBridge.ps1`, `lib/vendor/sshnet/` — the in-browser
  [terminal](#terminal): the WebSocket route, the SSH bridge (C#, compiled at first use) and the pinned
  SSH.NET build; the viewer side is `web-src/terminal.js` and `web-src/terminal-state.js`.
  `Terminal_known_hosts`, `TerminalLog/` and `TerminalSettings.json` are its runtime files (git-ignored).
- `lib/WebLogs.ps1` — the log viewer's pages (`/api/logs/view`, the paged `/api/logs/anonymized`) and
  its per-log anonymized cache.
- `lib/` — crawl engine, SSH/Junos helpers, web server, and the built single-file
  visualizer (`Network_Visualizer.html`). This is everything a release needs; `web-src/` is not shipped.
- `web-src/geo-map.js`, `web-src/map-vendor.mjs` — the Map's engine: a small Leaflet-shaped API
  (`GeoMap.map`, `marker`, `polyline`, `layerGroup`...) over MapLibre GL, which the rest of the map code
  uses, and the [basemap fallback chain](#an-offline-basemap). MapLibre, its worker, the PMTiles reader
  and the Protomaps style are bundled into the page by `build-inline.mjs`, unevaluated until the Map is
  first opened.
- `web-src/map-hidden.js` — [hiding devices from the map](#hiding-devices-from-the-map): rules, the
  `MapHidden` helper, the chip, ghosts, toast, and the Settings list.
- `web-src/map-effects.js`, `web-src/map-fx-model.js`, `web-src/link-util.js` — the map's
  [live status](#live-status-on-the-map): the canvas overlay, its reading of the snapshots (halos,
  heatmaps, flaps, sparklines) and the utilization and error-growth math.
- `web-src/` — dev source for the visualizer. Run `node web-src/tools/build-inline.mjs` to rebuild
  `lib/Network_Visualizer.html` after changing anything here.
- `Network_Maps/` — crawl output: one timestamped snapshot per run, used for history and diffing, and
  the `ChangeReport_<time>.md` / `.json` beside it (every unattended crawl, and a viewer crawl or quick
  check that found a change), and the field check's `FieldCheck_<host>_<time>.md` reports.
- `Configuration.json` — Juniper login, allowed scopes, device locations (building, room, notes,
  map pins) and dashboard thresholds. Editable from the viewer's Settings tab.

### Working on the visualizer

Snapshots are gitignored — they hold real topology and real configs. To get a demo fleet:

```bash
cd web-src
node tools/generate-fixture.mjs --devices 350 --snapshots 3   # writes ../Network_Maps/
node --test test/*.test.mjs                                   # the JS test suite (1004 tests)
```

`--out <dir>` writes the fixture somewhere else. For the map's live status, `--interval-minutes 31`
spaces the crawls 31 minutes apart with byte and error counters that move between them (the default is
one crawl a day), and `--quick 3` adds three quick checks after the newest crawl in which an uplink goes
down and comes back, a port is err-disabled and recovers, an alarm is raised, a VC member goes missing
and a switch stops answering:

```bash
node tools/generate-fixture.mjs --out /tmp/live --snapshots 2 --interval-minutes 31 --quick 3 --now
```

Then `.\Start-NetworkMapper.ps1` to view it. Every screenshot in this README is that
fixture — the hostnames, serials and locations in them are synthetic.

`.\Run-Tests.ps1` covers the PowerShell side (1335 tests).
`node tools/generate-fixture.mjs --env-faults 5 --out <dir>` adds failed fans, a removed power supply
and hot sensors to the newest snapshot.
