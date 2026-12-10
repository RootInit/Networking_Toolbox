# Design: change / reset verbs for the PS_NetworkMapper console

> **Decision update (implemented).** The owner overrode this document's central recommendation
> (typed verbs only, no raw `set` lines). The console now takes **arbitrary Junos commands**. The
> safeguards are a staged plan, a full review, and a typed `yes`:
>
> - `change -Device ... -Purpose ... -Command '<junos line>',... [-Rollback ...] [-ConfirmMinutes N]`
>   stages lines. `plan` shows them, `discard` drops them, and `changes` lists the audit log.
> - `apply` prints the exact lines per switch, including the tool's own lines. It warns on more than
>   one switch and on high-risk patterns, and it is blocked while a crawl or rescan runs. It then needs
>   a freshly typed `yes`; buffered or pasted keys are discarded. This replaces the token scheme in §2.2.
> - Configuration lines run in `configure exclusive`, followed by `show | compare`, `commit check` and
>   `commit confirmed N`. A fresh login then checks `show system commit` for the pending commit and
>   confirms it. Exclusive replaces the `configure private` of §2.3: it was chosen for reliable
>   `commit confirmed` support, and the exclusive lock refuses when someone else is editing.
> - Operational lines run as given and are marked not reversible.
>
> The rest of this document still applies: the SSH plumbing analysis (§0, §3.2), the session-layer
> design, the crawl orphan-reaper hazard, the audit log, the README posture change and the fake-ssh
> testing approach. Some parts do **not** apply to arbitrary commands: the catalog, the eligibility
> refusals, the inverse computation and the plan tokens (§1, §2.1, §2.2, §2.4, §2.6). Uplinks, LAGs and
> management interfaces are now warnings, not refusals.
>
> - Code: `lib/JunosChange.ps1`, `lib/JunosCliSession.ps1`, and the approval state machine in
>   `lib/WebServer.ps1`.
> - User documentation: README, "Applying changes suggested by an AI assistant".
> - The lab checklist in §5 is still open, especially items 1–3 (for exclusive instead of private).

Status: original proposal (research only), superseded in part by the decision update above.
Scope: let a line the AI suggests, typed at the `mapper>` console, perform a reset or a configuration
change on one Junos EX/QFX switch, without dropping the project's posture: fail-closed,
legible in the switch's own audit trail, and no execution of typed text.

---------------------------------------------------------------------------------------------------
## 0. What the code does today (findings that constrain the design)

* **One SSH path, stdin-piped.** `Invoke-InteractiveBatch` (lib/Get-JunosNodeData.ps1:113-197) starts
  `ssh.exe` directly with stdin, stdout and stderr redirected. It writes about 22 CLI lines to stdin, then
  `quit`, closes stdin, and reads all output at the end (`ReadToEndAsync`, 120 s cap). There is no pty:
  the benign "Pseudo-terminal will not be allocated" line is filtered out. The Junos CLI still prints
  prompts (the redaction regex keys on `user@host>`), so an expect-style reader is feasible on the same
  process plumbing. **Nothing today reads output incrementally or reacts to it.** That is the main
  piece of new plumbing. A config change must not be blind-piped: if `configure private` fails, the
  following `set` lines land in operational mode.
* **Credentials** come from Configuration.json(.enc) (`credentials.username/password`). They are held
  in `$script:JunosUsername/$script:JunosPassword` in WebServer.ps1, where save-config updates them live.
  They reach ssh via `New-JunosAskPass`, which writes plaintext askpass temp files with hardened ACLs
  and removes them in a `finally`. `Get-JunosSshArgs` is the one choke point that validates the
  username and IP. Connect-Switch.ps1 is a separate interactive window and is not reusable here.
* **Fences:** `Test-IpInAllowedScopes`, fail-closed when unset. There is an auth-failure breaker in
  FleetCrawl (3 strikes, and `AuthFailed` is never retried).
* **Hazard: `Stop-JunosOrphanProcessesLocal`** (FleetCrawl.ps1:27) kills *any* `ssh.exe` whose command
  line has `@<ip>` and whose start time is after the abandoned job's start. A change session to a
  device that a running crawl abandons gets killed mid-change. **Changes must be refused while a crawl
  (`$script:PendingScanNetwork`) or a rescan of the same IP (`$script:PendingScan`) is running.**
* **The console** (`Invoke-MapperConsolePoll` -> `Invoke-AgentConsoleCommand`, AgentExport.ps1:2751)
  runs synchronously on the accept-loop thread, so the web viewer stalls while a command runs. It
  parses with the PowerShell AST, accepts literal values only, and checks parameter types from
  `Get-AgentConsoleCommandSpecs`. `Get-MapperConsoleSession` currently carries no Junos credentials and
  no allowed scopes.
* **Posture:** README states "all read-only `show` commands" and "designed to be legible in the
  switch's own audit log". Changes are a deliberate departure, so they must be opt-in and the README
  must say so. The crawl itself stays read-only.
* **Evidence already captured that the AI needs:** `BpduError` (from interfaces extensive), STP
  `DIS`, PoE, dot1x detail, LLDP detail, VLAN membership, and full `display set` config (encrypted
  snapshot). **Missing:** `show ethernet-switching interface` (ELS), which shows MAC-limit, storm and
  MAC-move blocking. Without it the AI cannot tell an errdisable port from a down one.
* `docs/port-last-used-spec.md` §P2: `Statistics last cleared` is **not parsed**, so a
  `clear interfaces statistics` makes a port look "never used" and corrupts the idle verdicts. This is
  why clearing statistics is excluded below.

---------------------------------------------------------------------------------------------------
## 1. Action catalog (ranked: usefulness for the AI-debug workflow, then risk)

Legend: Op = operational mode (no commit). Cfg = needs configure + commit. [verify] = syntax from docs
or memory and not yet proven on this fleet; check it on a lab switch before shipping.

| # | Verb (console) | Junos, ELS (EX2300/3400/4300/4400/4100, QFX) | Pre-ELS (EX2200/3200/3300/4200/4500/8200) | Kind | Risk | Phase |
|---|---|---|---|---|---|---|
| 1 | `reset dot1x -Device d -Port p [-Mac m]` | `clear dot1x interface ge-0/0/12` (`clear dot1x mac-address 00:11:22:33:44:55` [verify on ELS]) | same | Op | Low. Re-auths one port. Older releases also wipe the port's static MAC-bypass list. | 1 |
| 2 | `reset errdisable -Device d -Port p [-Cause Auto\|Bpdu\|MacLimit]` | BPDU: `clear error bpdu interface ge-0/0/12`. MAC-limit, MAC-move and storm: `clear ethernet-switching recovery-timeout interface ge-0/0/12` [verify per-interface form; the bare form clears ALL ports, so never emit it] | BPDU: `clear ethernet-switching bpdu-error interface ge-0/0/12`. Others: `clear ethernet-switching port-error interface ge-0/0/12` | Op | Low-Med. Restores a port that protection shut, so the loop or flood can come back. | 1 |
| 3 | `reset mac -Device d -Port p` | `clear ethernet-switching table interface ge-0/0/12` | same | Op | Low. Brief flooding. | 1 |
| 4 | `reset arp -Device d -IP a` | `clear arp hostname 10.1.2.3` | same | Op | Low. Only meaningful on the L3 (irb/vlan) owner. | 1 |
| 5 | `bounce -Device d -Port p [-Hold s]` | Preferred where supported: `request interface bounce ge-0/0/12` [verify; Feature Explorer lists EX4000/4100/4400 from 24.2R1 onward, with an optional interval of 0-60 s; the exact syntax was not reachable from here]. Otherwise a Cfg cycle: `set interfaces ge-0/0/12 disable` -> `commit confirmed 2` -> hold -> `delete interfaces ge-0/0/12 disable` -> `commit` | Cfg cycle only | Op or Cfg | Med. Edge ports only. | 1 for the Op variant, 2 for the cycle |
| 6 | `reset poe -Device d -Port p [-Hold s]` | No general operational PoE reset exists on EX. On 24.2+ EX4000/4100/4400, `request interface bounce` documents PoE port reboot [verify]. Otherwise a Cfg cycle: `set poe interface ge-0/0/12 disable` -> `commit confirmed 2` -> hold -> inverse -> `commit` (inverse depends on live state, see §2.6) | same cycle (`poe interface` stanza identical) | Cfg | Med. Edge ports only. | 2 (1 where bounce exists) |
| 7 | `set-vlan -Device d -Port p -Vlan v` (access) | `delete interfaces ge-0/0/12 unit 0 family ethernet-switching vlan members` + `set interfaces ge-0/0/12 unit 0 family ethernet-switching vlan members v`. Precondition: `interface-mode access`, or the mode is absent | same path; precondition `port-mode access`/absent | Cfg | Med-High | 2 |
| 8 | `add-trunk-vlan -Device d -Port p -Vlan v` | `set interfaces ge-0/0/12 unit 0 family ethernet-switching vlan members v`. Precondition: `interface-mode trunk`, and VLAN `v` exists (`vlans v vlan-id`) | `port-mode trunk`; same set | Cfg | Med. This is the fix for the diag `-Gateway` "VLAN not carried on hop" finding, which is the workflow's most common actionable result. | 2 |
| 9 | `describe -Device d -Port p -Text t` | `set interfaces ge-0/0/12 description "t"` | same | Cfg | Very low | 2 |
| 10 | `clear-stats` | `clear interfaces statistics ge-0/0/12` | same | Op | Low on the switch, **high for this tool**: it breaks port-last-used analysis until P2 (StatisticsLastCleared) is parsed | Not supported. Revisit after P2 |
| 11 | raw `set`/`delete` | anything | anything | Cfg | Unbounded | Phase 3 at most, behind an allow-list of hierarchies; recommended never |

Notes:
* `rollback <n>` is never used for an "undo". It would also revert other admins' later commits. Every
  persistent change records an explicit inverse delta.
* ELS vs pre-ELS detection is per device, from the snapshot config and the model, and both must agree:
  - ELS markers: `family ethernet-switching interface-mode`, `switch-options`, `l3-interface irb.`.
  - Pre-ELS markers: `port-mode`, `ethernet-switching-options`, `l3-interface vlan.`.
  - Model list: EX2300/3400/4100/4300/4400/4600/4650/QFX5k are ELS. EX2200/3200/3300/4200/4500/6200/8200 are pre-ELS.
  - On disagreement, config verbs are refused and Op verbs use both forms only where harmless.
* QFX: the same as ELS for every row above. There is no PoE.

---------------------------------------------------------------------------------------------------
## 2. Safety model (recommendation)

### 2.1 Typed verbs only; no raw set lines (phases 1-2)
* Each verb is a small template with typed, regex-validated parameters. The AI cannot express anything
  outside the catalog. That is the point: a hallucinated `delete vlans` is not representable.
* All values that reach the Junos CLI stdin pass through **one choke point**,
  `Assert-JunosCliValue -Kind Port|Vlan|Ipv4|Mac|Description`. It mirrors `Get-JunosSshArgs`:
  - Port: `^(ge|xe|et|mge|ae)-\d{1,2}/\d{1,2}/\d{1,3}$`. No unit. `ae` and `irb/vlan/me0/vme/em0` are refused later by eligibility.
  - VLAN name: `^[A-Za-z][A-Za-z0-9_.-]{0,63}$`. The name must exist on the device. A numeric tag is resolved to its name.
  - Description: printable ASCII only, 1-128 characters. Refuse `"`, `\`, `|`, `;`, `#`, any control character and newline. The tool adds the quotes.
  - MAC: canonicalized with the existing `ConvertTo-AgentMac`. IP: the octet regex.
  - Rationale: the Junos CLI has its own pipe (`| save /var/tmp/...`), so `|` and newline are the
    injection vectors. Every Junos line is a fixed template with these slots.

### 2.2 Preview first, then an `apply <token>` the AI cannot know
* Typing the AI's line (`bounce -Device sw1 -Port ge-0/0/12`) **never changes anything**. It prints:
  - the resolved device;
  - the eligibility verdict and why;
  - for Cfg verbs, the exact Junos lines plus the **switch's own `show | compare` and `commit check` output**,
    captured live with nothing committed;
  - the inverse lines;
  - the commit-confirmed timer;
  - `To apply, type:  apply K7QM   (expires in 10 min)`.
* The token is 4 characters from an unambiguous alphabet, drawn from `RandomNumberGenerator` and held
  only in server memory. It is bound to a SHA-256 hash of the plan (device serial, verb, params, Junos
  lines, compare text). The AI cannot pre-supply it, so pasting the AI's text alone can never change a
  switch. A human must read the preview and type a second line.
  - This beats a separate y/N prompt. Nothing reads keys outside `Update-MapperConsoleLine`, so it
    needs no nested key reader, and it is testable without a console.
* **Signed or hashed plan files from the AI: not recommended.** The AI holds no key the operator trusts,
  so its signature proves nothing. The AI also usually cannot put a file on the operator's disk. The
  server-generated plan hash plus the token gives the "review exactly what will run" property.
  Recommendation: drop the idea.
* `apply` re-runs the preflight in a fresh session. It aborts if the live `show | compare` hash differs
  from the preview, because the config moved underneath.

### 2.3 Commit discipline (Cfg verbs)
* Sequence in session A:
  1. `configure private`. If the shared candidate is dirty or locked, it errors; abort without touching anything.
  2. Template lines.
  3. `show | compare`, and check its hash.
  4. `commit check`.
  5. `commit confirmed <N> comment "psnm <changeId> <verb> <winuser>"`. Defaults: N=5 for persistent changes, N=2 for cycles.
* Why private and not exclusive:
  - Private commits only our delta and never sweeps up another admin's uncommitted edits.
  - `exit` from exclusive discards the shared candidate, which would destroy someone else's work.
  - The CLI docs say `commit confirmed` is allowed in `[edit private]` since 11.4. The XML/NETCONF docs
    say confirmed commit is unavailable for a private copy. That is [verify] item #1. If the CLI
    rejects it, **refuse the change**. Never silently fall back to an unconfirmed commit.
* **Confirm only from a fresh login (session B).** Reaching the device again proves the management
  path survived. Session B:
  1. Runs the post-change verification commands.
  2. Runs `configure private` -> `commit comment "psnm <id> confirm"` -> `exit`.
  3. Confirm semantics: an empty private commit confirms a pending confirmed commit [verify item #2].
     The alternative is `commit check`, which confirms on newer releases.
* **If verification fails or session B cannot log in, do nothing.** Junos auto-reverts at N minutes.
  - The console prints the revert time and "do not commit on <device> until then". Any commit by anyone
    confirms the change.
  - If session A is still alive and the failure is not connectivity, send the inverse delta + `commit`
    in A. This reverts early and also satisfies the confirm.
* **Cycles** (bounce or PoE without the op command) use the same machinery:
  `set ... disable` -> `commit confirmed 2` -> hold (default 5 s, max 30) -> inverse -> `commit`.
  - The second commit both restores and confirms.
  - If the session dies in between, the auto-rollback re-enables the port within 2 minutes.
  - This is the strongest guarantee available without NETCONF.

### 2.4 Eligibility: what the tool refuses
Refusal happens before preview. The live preflight re-checks the snapshot-derived checks.
* **Hard refuse (no override):**
  - **Management:** the interface that owns the device's management IP (irb.N/vlan.N/me0/vme/em0), and its VLAN:
    - no access-port moves into or out of the management VLAN;
    - no trunk removals of it;
    - no `disable` on any port that carries it as a trunk member.
  - **Infrastructure links:**
    - ports whose LLDP neighbour is a fleet switch or advertises the Bridge/Router capability without LLDP-MED;
    - `ae` bundles and their members;
    - the STP root port;
    - ports on the computed path to the default gateway (`Find-AgentPath` / `Resolve-AgentGatewayTarget`
      already exist);
    - the port that leads toward the mapper host, if known from ARP/MAC.
  - **Already in the target state.** Example: `disable` is already configured, so the "bounce" inverse would re-enable a port someone shut on purpose.
  - **Config inherited** from `interface-range` or `apply-groups` (live
    `show configuration interfaces X | display inheritance | display set`). Editing the member would
    fight the group.
  - **Removals of a VLAN from a trunk.** Not in the catalog at all.
* **Refuse unless `-Force`:**
  - a non-switch LLDP neighbour (APs and phones are exactly the PoE-reset targets, so Force is expected there; the preview shows the neighbour name);
  - `add-trunk-vlan` on an uplink trunk, which is the "VLAN not carried" fix (both ends must be done, as two plans);
  - `reset errdisable -Cause Bpdu` while `BpduError` is still detected.
* **One device per plan.** The device must resolve exactly (name, IP or serial; no wildcard or substring).
  It must be inside AllowedScopes and have `ScanStatus` Ok/Partial in the newest snapshot. Changes are
  refused when the snapshot is older than a threshold (default 24 h) unless `-Force`.

### 2.5 Global gates
* `Start-NetworkMapper.ps1 -EnableChanges Resets|Config`, default off (Config implies Resets).
  - When off, change verbs are not in the parser spec at all. `help` and AgentContext.md do not mention
    them, so the AI does not propose them.
* Console only. **No HTTP endpoint ever.** A change endpoint would be a CSRF/DNS-rebinding target, and
  the same-origin check is the only thing between it and the browser.
* Concurrency:
  - Refuse while `$script:PendingScanNetwork` is running. The orphan reaper can kill the change
    session, and the crawl would snapshot half-changed state.
  - Refuse while `$script:PendingScan` targets the same IP.
  - Only one change at a time; the console is single-threaded, so this holds naturally.
  - Hold a named mutex `Global\PSNM_Change_<ip-hash>` so that two mapper instances cannot change the same switch.
* Credentials and lockout:
  - Reuse the server's configured credentials, which per the README are the operator's own login, so
    the switch logs attribute the change to a named human.
  - A change costs at most 3 logins: preview, apply, confirm.
  - `AuthFailed` or "permission denied" / "unknown command" (a read-only login class) stops the plan
    immediately with no retry. It is classified `NotAuthorized` and does not count as a crawl auth strike.
  - README recommendation: a Junos login class for the change account, with `allow-commands` and
    `allow-configuration-regexps` limited to the catalog paths (`interfaces .* (description|disable|unit 0 family ethernet-switching vlan members .*)`, `poe interface .*`), plus `clear (dot1x|error|ethernet-switching|arp)`. The switch then enforces the catalog too.
* Audit:
  - `ChangeLog\changes.jsonl` gets one JSON line per state transition: planned, applied, confirmed,
    reverted, auto-revert-pending or failed. Writes are append-only and mutex-guarded, like Write-LogMsg.
  - Each line records: change id, plan hash, Windows user, Junos user, device (name, IP, serial),
    verb, params, exact lines, inverse lines, compare text, the commit output, the verification result
    and timings. It never holds a password.
  - `Write-MapperDebugLog "CHANGE [...]"` is used too.
  - This deliberately differs from the console rule "never log the typed line": the *validated params*
    are logged, never the raw line.
  - On the switch: the `commit comment` tag (visible in `show system commit`), plus
    `syslog interactive-commands` for Op clears.
* Verification:
  - After apply, session B runs a fixed, port-scoped show set:
    - `show interfaces <p> extensive`
    - `show poe interface <p>`
    - `show dot1x interface <p> detail`
    - `show ethernet-switching table interface <p>`
    - `show lldp neighbors interface <p>`
    - `show ethernet-switching interface <p>` (ELS)
    - `show vlans <v>` when relevant
  - It writes `AgentDumps\change_<id>.json`, which holds the plan, the outputs, the raw text and the
    sections that the existing parsers can read.
  - The console prints "give this file to the AI". This keeps the existing diag loop.
  - A full rescan is suggested in the output but not run automatically. A rescan result is not
    persisted to a snapshot today, and a 50 s stall is costly on the synchronous console.

### 2.6 Inverse computation (exactness)
Inverse lines are computed from **live** `show configuration ... | display set` in the preflight, not
from the snapshot.
* bounce: `disable` absent before (else refused) -> inverse `delete interfaces p disable`.
* PoE:
  - If a `poe interface p` stanza existed -> inverse `delete poe interface p disable`.
  - If no stanza existed, which is the common case under `poe interface all` -> inverse `delete poe interface p`.
    Deleting only `disable` would leave an empty per-port stanza that silently overrides `all`'s priority and maximum power.
* set-vlan: the inverse re-adds the exact previous member list.
* add-trunk-vlan: `delete ... vlan members v`. This is only valid because the precondition requires `v` was absent.
* describe: the previous description, or `delete interfaces p description`.

---------------------------------------------------------------------------------------------------
## 3. Integration

### 3.1 Console grammar (same AST parser, new specs)
```
reset dot1x|errdisable|mac|arp  -Device <d> [-Port <p>] [-Mac <m>] [-IP <a>] [-Cause Auto|Bpdu|MacLimit] [-Force]
bounce          -Device <d> -Port <p> [-Hold <1-30>] [-Force]
reset poe       -> spelled `poe-reset -Device <d> -Port <p> [-Hold <1-30>] [-Force]` (the parser wants a single bare
                    verb; `reset <what>` needs a positional sub-verb - simplest is hyphenated verbs:
                    reset-dot1x, reset-errdisable, reset-mac, reset-arp, bounce, poe-reset)
set-vlan        -Device <d> -Port <p> -Vlan <name|tag> [-Minutes 2-10] [-Force]
add-trunk-vlan  -Device <d> -Port <p> -Vlan <name|tag> [-Minutes 2-10] [-Force]
describe        -Device <d> -Port <p> -Text '<text>'
apply <TOKEN>                    (positional single value; add a 'token' spec type or -Token)
discard [<TOKEN>]                drop a pending plan
undo -Change <changeId>          builds a NEW plan from the recorded inverse (preview + apply as usual)
changes [-Count N]               list recent changes and any pending auto-revert (from changes.jsonl)
```
* Hyphenated single verbs fit `ConvertFrom-AgentConsoleLineCore` unchanged. It requires a BareWord
  command name, and `reset-dot1x` is a valid bareword.
* New spec types `port`, `vlan`, `mac`, `ipv4`, `text`, `token` validate in the parser by calling the
  same `Assert-JunosCliValue`. The planner validates again (defence in depth).
* `Get-AgentConsoleCommandSpecs` gains `param([string]$ChangeLevel)` and adds the verbs only when the
  level is enabled. `Invoke-AgentConsoleCommand` routes them to `Invoke-JunosChangeCommand` in the new
  lib/JunosChange.ps1, which keeps AgentExport.ps1 (already 2.8k lines) from growing further.
* `Get-MapperConsoleSession` adds:
  - `JunosUsername`, `JunosPassword`, `AllowedScopes`, `ChangeLevel` and `DebugLogPath`;
  - `ChangePlans`, a `$script:` hashtable of pending plans with expiry;
  - `CrawlBusy`, a scriptblock or bool computed from `$script:PendingScanNetwork` and `$script:PendingScan`.

  Read them from `$script:` at call time, so a Settings save is picked up.
* Start-NetworkMapper.ps1: add `-EnableChanges` (a ValidateSet) and pass it through `$WebServerExtraArgs`
  to `Start-MapperWebServer -ChangeLevel`. It also needs `-ChangeLogDir`, defaulting to `$ScriptDir\ChangeLog`.

### 3.2 SSH path: new lib/JunosCliSession.ps1 (an expect-style session on the existing plumbing)
* Reused as-is: `Get-JunosSshArgs`, `New-JunosAskPass`/`Remove-JunosAskPass`, `Clear-StaleJunosTempFiles`,
  and the ssh.exe resolution and ProcessStartInfo settings from `Invoke-InteractiveBatch` (UTF-8
  encodings, direct ssh.exe with no cmd wrapper, Kill in the finally).
* New:
  - `Open-JunosCliSession -TargetIP -Username -Password [-SshExe] [-SshPrefixArgs]` returns a session object.
  - `Invoke-JunosCliStep -Session -Line -TimeoutSec` writes one line and reads until the prompt regex
    matches the buffer tail. Prompt regex, anchored at end of buffer:
    `(?:^|\n)(?:\{[^}\n]+\}\n)?(?:\[edit[^\]\n]*\]\n)?[^\s@]+@[^\s>#]+[>#] ?$`.
  - It returns `@{ Output; Mode = 'op'|'config'; Errors = @(lines matching '^\s*error:|syntax error|unknown command|permission denied'); TimedOut }`.
  - `Close-JunosCliSession` sends `exit`/`quit`, closes stdin, and runs WaitForExit(5 s), then Kill.
    The askpass is removed in the finally.
  - First steps: wait for the first prompt (that is login success; on stderr, classify with
    `Get-JunosScanFailureClass`), then `set cli screen-length 0`, `set cli screen-width 0`,
    `set cli complete-on-space off` (important: no pty does not stop space completion from rewriting words).
* Incremental read, which works on 5.1 and 7:
  - `$Stream = $Process.StandardOutput.BaseStream`.
  - Loop `$Task = $Stream.ReadAsync($Buf, 0, $Buf.Length)`, then `$Task.Wait(200)`, then append to a
    StringBuilder through a UTF8 `Decoder` (stateful, so split multi-byte characters survive), then re-check the prompt.
  - Keep ONE outstanding ReadAsync across steps; do not start a new one while the previous is pending.
  - No .NET events with scriptblock handlers: they run on thread-pool threads with no runspace and crash on 5.1.
  - stderr stays `ReadToEndAsync`.
* Interactive yes/no prompts Junos might raise (for example `Exit with uncommitted changes? [yes,no]`)
  are avoided by construction. Always `rollback 0` before `exit` in config mode. A step that times out
  with a `[yes,no]` tail is answered `no` and the plan fails closed.
* Keep the ServerAlive budget invariant. Steps are short (commit up to about 90 s on an EX2300, so
  allow 120 s for commit steps).
* Not NETCONF (`ssh -s netconf`). NETCONF would give structured `<rpc-error>`, `<lock>` and
  `<commit-configuration><confirmed/>`, but it needs `set system services netconf ssh` on every switch
  and some releases forbid confirmed commits on a private copy there. Possible later transport if the
  fleet has it; the session abstraction keeps that open.

### 3.3 5.1 vs 7
* Same constraints as the existing worker:
  - no `ProcessStartInfo.ArgumentList`;
  - no `??`, `?:` or `&&`/`||` in scripts;
  - `[System.IO.File]::WriteAllText` for UTF-8 without BOM;
  - `Get-Content -Encoding UTF8` explicitly;
  - `RandomNumberGenerator.Create()` (not `RandomNumberGenerator.GetInt32`, which is Core only);
  - SHA-256 via `[System.Security.Cryptography.SHA256]::Create()`, which is FIPS-safe;
  - `0xFFFFFFFFL` masks if hashing.
* Test on both through Run-AllTests.ps1, which already does a per-commit 5.1 ledger.
* Console blocking: an Op reset takes a few seconds, but a Cfg apply plus confirm takes 20-90 s.
  - Phase 1/2 keep it synchronous, with progress lines ("committing... confirmed at 12:03:10"), the
    same as `diag`, which already prints "the web viewer waits".
  - A later improvement: run the apply in `$script:RescanPool` and poll from the accept loop.

### 3.4 What the AI needs (context and dump additions)
* AgentContext.md (`New-AgentContextMarkdown`, `Get-AgentCliReference`):
  - When ChangeLevel is set, add a "Changes" section. It contains the verb grammar, the rule "you
    propose ONE verb line; the operator previews and types apply; never invent a token", the
    eligibility rules in prose, and the fact that raw set/delete is impossible.
  - When ChangeLevel is unset, it states: "changes are disabled; recommend Connect for manual work".
* Device summary rows gain:
  - `Platform` (ELS|PreELS|Unknown);
  - `JunosVersion` (exists);
  - `SupportsInterfaceBounce` (bool);
  - `ManagementInterface`/`ManagementVlan`.
* Per port in dumps (`Get-AgentPortSummary` / detail):
  - `ChangeEligibility = @{ Level = 'Allowed'|'ForceRequired'|'Refused'; Reasons = @(...) }`. This is
    computed by the **same** function the planner uses (`Get-JunosPortEligibility` in JunosChange.ps1,
    which AgentExport dot-sources or reaches behind a guard), so the AI cannot propose what the tool will refuse.
  - `ConfiguredMode` (access|trunk);
  - `AdminDisabledInConfig`;
  - `PoeStanza` (all|port|none);
  - `Dot1xEnabled`;
  - `ConfigInherited` (from interface-range or apply-groups);
  - `ErrDisable` (BpduError plus, once collected, ELS blocking state).
* Crawl batch: add `show ethernet-switching interface` on ELS. It is harmless on pre-ELS, where the
  per-section error path already handles unknown commands.
  - It takes a new section key in JunosParsers.
  - It must respect the 120 s cap and the prefix-collision rule documented in the batch comments:
    "ethernet-switching interface" vs the existing "ethernet-switching table".
  - This is Get-JunosNodeData.ps1 + JunosParsers.ps1 work. It is not in the files the other agent is editing.
* `change_<id>.json` dumps: the plan, preflight outputs, commit output, verification outputs, and
  `next` hints such as "run diag -Device X -Port p after the next scan".

---------------------------------------------------------------------------------------------------
## 4. Phased plan

### Phase 1: operational resets, no commits
**Verbs:** `reset-dot1x`, `reset-errdisable`, `reset-mac`, `reset-arp`, `bounce` (only where
`request interface bounce` exists), `apply`, `discard`, `changes`. `-EnableChanges Resets`.

**Flow:**
* Preview from the snapshot only, with no login. It shows:
  - the eligibility verdict;
  - the exact command;
  - the ELS/pre-ELS form chosen;
  - the token.
* `apply` runs one session:
  1. Login.
  2. Live re-check: `show interfaces p terse`, `show lldp neighbors interface p`, and, for errdisable,
     the state show, to confirm the port really is error-disabled. Abort if the neighbour is now a
     switch or the port is gone.
  3. The clear command.
  4. Post-check shows.
  5. Close.
  6. Write the audit line and `change_<id>.json`.

**Files:**
* new `lib/JunosCliSession.ps1`: Open/Invoke-Step/Close, the prompt regex, error classification and transport injection.
* new `lib/JunosChange.ps1`:
  - `Get-JunosChangeCatalog` (verb -> templates per platform);
  - `Get-JunosDevicePlatform`;
  - `Get-JunosManagementContext`;
  - `Get-JunosPortEligibility`;
  - `Assert-JunosCliValue`;
  - `New-JunosChangePlan`, which returns plan + hash + token;
  - `Invoke-JunosChangePlan`;
  - `Write-JunosChangeAudit`;
  - `Invoke-JunosChangeCommand`, the console entry that returns the same shape as `Invoke-AgentConsoleCommand`.
* `lib/AgentExport.ps1`: specs and types; routing in `Invoke-AgentConsoleCommand`; help text; the
  context "Changes" section; per-port `ChangeEligibility`; device `Platform`.
* `lib/WebServer.ps1`:
  - `Start-MapperWebServer -ChangeLevel -ChangeLogDir`;
  - `$script:ChangePlans`;
  - the session hashtable additions;
  - the crawl-busy guard;
  - dot-source JunosChange.ps1 behind a try, as AgentExport is.
* `Start-NetworkMapper.ps1`: `-EnableChanges`.
* `README.md`: a new "Making changes" section; the posture statement amended; the login-class recommendation.

**Tests** (Run-Tests.ps1 new sections; no switch needed):
1. **Parser:**
   - every verb parses;
   - bad port, VLAN, description (with `|`, `"`, newline, `$x`, `$(...)`) is refused;
   - `apply` with no token is refused;
   - change verbs are absent from the specs when ChangeLevel is off ("Unknown command").
2. **Eligibility**, on synthetic snapshot nodes (use the `New-JunosNodeData` fixtures used by section 21):
   - an uplink with an LLDP switch neighbour is refused;
   - AP neighbour -> ForceRequired;
   - mgmt irb VLAN -> refused;
   - ae member -> refused;
   - port on the gateway path -> refused;
   - out-of-scope IP -> refused.
3. **Platform detection:** ELS config, pre-ELS config, and the disagreement case. The templates emit
   the right `clear error bpdu` vs `clear ethernet-switching bpdu-error`.
4. **Token:**
   - unknown token, expired token and plan-hash mismatch are refused;
   - a token is single-use;
   - the plan for device A cannot be applied after its live re-check changes.
5. **Transport via a fake Junos**, in two layers:
   - (a) An in-process fake transport: a PowerShell class or hashtable of scriptblocks implementing
     Write/Read/Close and simulating a prompt-driven Junos. Mode tracking, `configure private`,
     `show | compare`, `commit check`, `commit confirmed`, `error:` injection and auth failure
     (stderr "Permission denied"). It is cross-platform and fast, and covers every branch.
   - (b) One end-to-end test with a fake ssh executable, as the crawl tests use a FakeWorker.ps1.
     - `Open-JunosCliSession -SshExe (pwsh|powershell path) -SshPrefixArgs '-NoProfile','-File',FakeSsh.ps1`.
     - FakeSsh.ps1 reads stdin line by line and writes prompts without newlines, so the real incremental
       ReadAsync/Decoder/prompt-tail code is exercised on 5.1 and 7.
     - `Get-JunosSshArgs` output is passed through as ignored args.
6. **Audit:**
   - the jsonl line has the required keys and no `Password`;
   - concurrent appends with the mutex don't interleave.
7. **Source-shape assertions,** like section 1:
   - no `Invoke-Expression` or `AddScript($Line)` in JunosChange/JunosCliSession;
   - every template slot goes through `Assert-JunosCliValue`;
   - there is no HTTP route containing "change" or "apply" in WebServer.ps1's router.
8. **Concurrency:** plan refused when `$script:PendingScanNetwork` is set (fake object with
   `Handle.IsCompleted = $false`).

**Open risks:**
* The exact syntax [verify] items:
  - per-interface `clear ethernet-switching recovery-timeout interface`;
  - `request interface bounce` syntax and platforms;
  - `clear dot1x mac-address` on ELS.
* Prompt detection without a pty on real Junos, including banners/MOTD and `---(more)---` if
  screen-length did not take.
* `reset-dot1x` dropping static MAC-bypass entries on older releases.
* An Op clear needs `clear` permission in the login class. A read-only class has to fail cleanly as `NotAuthorized`.

### Phase 2: config changes via commit confirmed
**Verbs:** `bounce` (cycle fallback), `poe-reset`, `set-vlan`, `add-trunk-vlan`, `describe`, `undo`.
`-EnableChanges Config`.

**Flow:**
* Preview logs in (session P):
  1. Live `show configuration interfaces p | display inheritance | display set`, `... poe interface p`,
     `... vlans`, and mgmt context.
  2. `configure private`, the template lines, `show | compare`, `commit check`.
  3. `rollback 0`, `exit`.

  The compare and check output are shown, then hashed into the plan.
* `apply`:
  1. Session A: the same steps up to the compare-hash check, then `commit confirmed N comment ...`.
  2. Cycles: hold, inverse, `commit`. This is done and needs no session B, but still verify (step 3).
  3. Persistent: session B logs in fresh, verifies, and confirms. On failure, revert early in A if
     possible, otherwise leave the auto-revert running.
  4. Audit and `change_<id>.json`.
* `undo -Change id`: a new plan built from the recorded inverse, which is preview-gated like any other.
  It refuses if the live config no longer contains the change's lines.

**Files:**
* JunosCliSession.ps1: config-mode prompt handling (`[edit]`, `{master:0}` VC prefixes), `[yes,no]`
  guard, and longer commit timeouts.
* JunosChange.ps1:
  - Cfg templates and inverse computation (§2.6);
  - inheritance check;
  - two-session apply/confirm;
  - an auto-revert tracker, `changes` showing "pending auto-revert at 12:05";
  - the `undo` planner.
* AgentExport.ps1: per-port `ConfiguredMode`, `PoeStanza`, `ConfigInherited` and
  `AdminDisabledInConfig` (derived from the snapshot's `Configuration`, which is already decrypted for
  `-Config Relevant`); the context grammar.
* Get-JunosNodeData.ps1 + JunosParsers.ps1: `show ethernet-switching interface` section (it can land
  in phase 1 if there is room in the 120 s cap).

**Tests:**
* Fake-Junos scenarios:
  - happy path, with the confirm seen in the transcript;
  - `configure private` refused (dirty shared DB) -> no `set` is ever written;
  - `commit check` error -> `rollback 0` and nothing committed;
  - compare-hash drift between preview and apply -> abort before commit;
  - session B login fails -> no confirm, audit `auto-revert-pending`;
  - the session dies between the cycle's two commits -> audit records the reliance on auto-revert;
  - `commit confirmed` rejected in private -> refused, with no fallback to a plain commit.
* Inverse-delta tests for each verb: the PoE stanza present/absent case, and set-vlan restoring a multi-member list.
* Source-shape assertions:
  - `commit` never appears in a template without `confirmed`, except the confirm and cycle-inverse steps;
  - `rollback 1` and `configure exclusive` never appear.

**Open risks:**
* [verify] commit confirmed inside `configure private` on this fleet's releases, and how an empty
  private commit / `commit check` confirms. This blocks phase 2: lab-verify first.
* The commit-confirmed window is fleet-visible: any other admin's commit confirms our change early.
* A VC with a backup RE: commit sync time. `commit synchronize` may be configured, which is fine because
  it is inherited from `system commit synchronize`.
* A 20-90 s console stall blocks the web viewer.
* An AI proposing `add-trunk-vlan` on one end only. The context must say "both ends, two plans", and
  the dump's `Test-AgentVlanCarried` result should list both.
* Dot1x dynamic VLAN assignment can make `set-vlan` look ineffective. The preview warns when dot1x is on the port.

### Phase 3 (optional, recommended against): restricted raw config
`config -Device d -Line 'set ...'` would be limited to an allow-list of hierarchies (`interfaces <eligible
port> ...`, `poe interface <eligible port> ...`, `protocols dot1x authenticator interface <eligible
port> ...`, `protocols (rstp|mstp) interface <eligible port> edge`). It would never allow `delete`
above port level, `system`, `snmp`, `routing-options`, `firewall` or `chassis`, and would use the same
preview, token and commit-confirmed path. Only do this if real incidents show the typed catalog is insufficient.

---------------------------------------------------------------------------------------------------
## 5. Lab verification checklist (before shipping each phase)
1. Without a pty, do the prompts and the command echo appear as the regex expects, with a VC prefix
   `{master:0}` and in `[edit]`?
2. Is `commit confirmed N` accepted in `configure private`? Which confirms it from a new session:
   an empty private `commit`, or `commit check`?
3. Does `configure private` give the exact error when the shared DB is dirty or someone holds exclusive?
4. Do the per-interface forms exist: `clear ethernet-switching recovery-timeout interface X`,
   `clear error bpdu interface X`, `clear dot1x mac-address`?
5. `request interface bounce` syntax and output on an EX4100/4400 at 24.2+.
6. Behaviour of `delete poe interface X` when `poe interface all` exists.
7. Commit time on the slowest model (EX2300-C), to set the step timeouts.
