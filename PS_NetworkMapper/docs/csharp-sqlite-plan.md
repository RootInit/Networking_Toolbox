# Plan: PS_NetworkMapper as a C# program with SQLite

Status: proposal (December 2026). Nothing here is built yet.

## Goals
- One program for Windows and Linux: a single `.exe` or Linux executable, no install, no admin rights.
- Reliable crawls: no leftover `ssh.exe` processes, real timeouts, connections handled in parallel.
- History in SQLite: fast replay, change reports and search across the whole fleet.
- Never broken in between: every phase ships, and the PowerShell (1335) and viewer (1004) tests keep
  passing.

## Phase 0: Groundwork (about 1 week)
- Measure crawl time per device (connecting vs parsing) and how long web requests take.
- Set up the C# solution:
  - `Mapper.Core`, a DLL that targets `netstandard2.0` so it loads in Windows PowerShell 5.1 and
    PowerShell 7.
  - `Mapper.Tests`, using xUnit.
- Add C# build and test jobs to CI on Windows and Linux.
- Add a Linux PowerShell 7 job to CI so that gaps on Linux show up early.

## Phase 1: Parsers (2–3 weeks)
- Port `lib/JunosParsers.ps1` (62 functions) to C#, with typed classes for each device's data.
- Turn the existing parser tests into xUnit tests, and add a check that the C# and PowerShell output
  are identical on real captured output.
- PowerShell calls the DLL, and snapshot JSON is written with `System.Text.Json` (replacing
  `ConvertTo-Json -Depth 100`).
- **Done when** the C# output is identical on every captured switch and a crawl is measurably faster.

## Phase 2: SSH connections in the crawl (2–3 weeks)
- Replace `ssh.exe` with SSH.NET inside the program: one host-key check shared with the in-browser
  terminal, real cancellation, and many connections handled together.
- Remove the separate password helper, the hunt for leftover processes, and the Windows-only process
  lookup.
- **Done when** a fleet crawl leaves no processes behind, timeouts are respected, and the crawl runs
  on Linux.

## Phase 3: SQLite storage (3–4 weeks)
- Set up the schema with numbered migrations:
  - who and where: `device`, `device_key`, `location`, `hidden_rule`, `setting`
  - crawls: `crawl`, `device_scan` (each device's full output kept as compressed JSON)
  - facts recorded only when they change (`valid_from` / `valid_to` crawl ids): `interface`, `link`,
    `vlan`, `mac_entry`, `arp_entry`, `alarm`
  - `counter_sample` (bytes, errors, flaps per crawl) and `change_event`
  - `account`, `audit_log` (append-only), `ssh_known_host`, `schedule`
- Use write-ahead logging (WAL): the crawl writes while the viewer and wall displays read.
- Write an importer for the existing `Network_Maps/*.json`, `Configuration.json` and `Accounts.json`.
- The API still returns the same snapshot JSON, built from the database, so the viewer doesn't change.
- Change reports come straight from the crawl's own writes (a row closing or opening is a change),
  replacing the comparison of whole snapshots.
- Secrets (switch credentials, unattended secrets) stay out of the database, in the secrets store.
- **Done when** importing then exporting reproduces existing snapshots and change reports, and replay
  and change endpoints are faster.

## Phase 4: Web server (3–4 weeks)
- Replace the HttpListener server and its pool of PowerShell workers with ASP.NET Core in .NET 8:
  - Every route runs on its own; nothing waits behind the main thread.
  - WebSockets come natively, and so do byte-range responses for the basemap.
  - HTTPS on Windows and Linux replaces most of `lib/WebRemote.ps1`.
- Port the routes, the session and login checks, and the audit log. Keep the existing API paths and
  responses so the viewer keeps working.
- Add new query endpoints, such as where a MAC was seen, the network as of a given time, and an
  interface's history.
- **Done when** the UI tests pass against the C# server and nothing slows down when many wall displays
  poll it.

## Phase 5: The standalone program (2 weeks)
- Build `PSNetworkMapper.exe` and a Linux executable as single self-contained files.
- Move the console screen, `-Unattended`, the scheduler and `Update-Basemap` into commands of that
  program.
- Platform services:
  - **Windows:** a Windows service or Scheduled Task, with DPAPI for secrets.
  - **Linux:** a systemd unit and timer, with a key file readable only by the mapper's account for
    secrets.
- Sign the releases and update the README.
- Keep the PowerShell scripts as thin wrappers for one release, then remove them.

## Phase 6: Viewer clean-up (ongoing, alongside the other phases)
- Add TypeScript type checking file by file, starting with `geo-map.js`, the map code, and the
  snapshot and API types.
- Move the slow views (replay, changes, search) from loading whole snapshots to the new query
  endpoints.

## Risks and how to handle them
- **A large migration:** every phase ships on its own, and the PowerShell can be dropped back to at
  any point until Phase 5.
- **Output that differs from today's:** compare C# and PowerShell output on real captured switch
  output in every phase.
- **Database growth:** facts are stored only when they change, old compressed device output is
  deleted after N days, and counters can be thinned to hourly or daily figures.
- **Users who prefer scripts:** sign the releases, and keep the configuration readable and exportable
  as JSON.

## Rough total
About 3–4 months part-time. The most useful order if you stop early: Phases 0–2 bring reliability
and Linux, Phase 3 brings history and search, Phase 4 brings performance under load.
