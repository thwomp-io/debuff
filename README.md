# <img src="docs/assets/icon.svg" alt="" width="36" align="top"> Debuff

A morning check of your own Mac's vulnerability exposure, opened in a browser tab like a mailbox. Each app
gets a row, ranked by what could actually hurt you, including the bundled runtimes that stock scanners
can't see.

![A walk through the console on sample data](docs/assets/tour.gif)

Most Mac vulnerability tools watch a fleet. Debuff watches one machine, yours, and answers three questions:

- **What's open?** Known CVEs in the apps, Homebrew formulae and AI-agent tools installed here.
- **What matters first?** Known-exploited findings lead, then how much untrusted content the app handles,
  then EPSS and severity.
- **What can I do about it?** Whether a newer version exists, and a button that gets you to it.

One binary, one process, one data directory, Go standard library only. It listens on loopback only, sends no
notifications, and changes nothing on your machine until you press an update button.

## Quick start

Requires macOS and Go 1.27.3 or newer. Homebrew is optional but most of the update features use it.

```sh
go install github.com/thwomp-io/debuff/cmd/debuff@latest

debuff serve &     # the console, on http://127.0.0.1:8737
debuff scan        # the first scan takes a couple of minutes; later ones take seconds
debuff open        # opens the console in your browser, signed in
```

To look before scanning anything, `debuff serve --demo` shows made-up sample findings under a banner.

To keep it running and scan every morning at 06:00, install it as a pair of launchd agents from a clone:

```sh
git clone https://github.com/thwomp-io/debuff && cd debuff
brew install just
just deploy        # build, install to ~/.local/bin, start, require a healthy answer
just status        # is it up, and is what's running what's installed?
```

[RUNBOOK.md](RUNBOOK.md) covers running, upgrading, rolling back and removing it.

## What you see

| Today | An app's page, with a finding opened |
|---|---|
| ![Today](docs/assets/inbox-light.png) | ![An opened finding](docs/assets/finding-light.png) |

| Updates | On a phone-sized window |
|---|---|
| ![Updates page](docs/assets/updates-light.png) | <img src="docs/assets/phone-light.png" alt="Phone layout" width="300"> |

| Known exploited, by CVE | Changes |
|---|---|
| ![One CVE and the apps that carry it](docs/assets/exploited-light.png) | ![What changed at each scan](docs/assets/changes-light.png) |

| Machine |
|---|
| ![Protections, listening ports and launchd jobs](docs/assets/machine-light.png) |

All seven are the bundled sample data (`debuff serve --demo`). There is a dark theme too; the page follows your
system setting.

Each page is titled with what it lists, and each section is labeled with its count. Facts sit in columns.

- **Today**: two tables. **Time-sensitive updates** lists each app you can act on with its installed and
  available versions, its exploited, critical and high counts, and the same button it has on Updates.
  **Waiting on vendor** lists apps already on their newest version, with a bar for how far each one's browser
  engine trails (longer is further behind) and a red mark for each known-exploited fix it lacks. Everything
  else on the machine folds under **Other apps**. A severity control hides Medium and Low by default; a
  known-exploited finding always counts.
- **Updates**: only what has a newer version, most urgent first: how it updates, the versions, the counts and
  one action. Apps whose newest version can't be checked are listed under **Not checked for updates**.
- **Exploited**: by CVE. Each known-exploited CVE once, with every app here that carries it.
- **Confirmed**: findings an advisory lists for the exact version, by app.
- **Machine**: how the machine is set up. A grid of protections (FileVault, System Integrity Protection,
  Gatekeeper, the firewall, automatic updates, XProtect, Remote Login), a table of listening ports with who can
  reach each, and a table of the launchd jobs that didn't come with macOS, with failing and new ones first.
  Read-only.
- **Changes**: what differed at each scan, newest first: versions that moved, apps added and removed, findings
  closed and new. About a month of history.
- **An app's page**: its facts in a grid (available version, support, engine, status, exposure), then every
  finding as a table row that opens to its detail, with a search box for a CVE or a word.
- Beside each title: what changed since the last scan that found something different.

## What it checks

| What | How it's found | Checked against |
|---|---|---|
| Electron apps | The Electron framework inside each app bundle | Chrome Releases, Electron's release notes and branch history, OSV |
| Agent browsers | The Playwright browser cache | Chrome Releases |
| Homebrew formulae | `brew vulns` | OSV |
| Common Mac apps | A shipped registry of bundle IDs ([`apps.json`](internal/registry/apps.json)) | NVD |
| AI-agent tools | Agent CLIs, MCP servers named in agent configs, plugins | OSV |
| Updates | `brew outdated`, Software Update's last result, Homebrew's cask catalog | n/a |

Every finding is also marked if it is on CISA's Known Exploited Vulnerabilities list, and scored with EPSS.

Each finding carries a label that says how sure the match is:

- **Confirmed**: an advisory names this exact version.
- **Inferred**: the bundled runtime is older than the fix and no backport was found. An upper bound: the bug
  may not exist in code that old.
- **Doubtful**: the match looks like it belongs to another project. Hidden unless you ask for All.

An app nothing could check is listed as having no CVE source. That is never shown as clean.

## What leaves your machine

A scan makes read-only requests to public sources: Chrome Releases, chromium.googlesource.com,
releases.electronjs.org, osv.dev, nvd.nist.gov, cisa.gov, first.org and formulae.brew.sh. The requests name
a product and a version (for example "Electron 30.1.0" or "mozilla:firefox 140.0"), never a list of what is
installed, and carry the User-Agent `debuff/<version>`. Version checks read Homebrew's shared catalog, one
file every Homebrew user downloads, so no vendor sees a request about your machine.

Findings, the app inventory, icons and the sign-in token live in `~/.local/state/debuff/`, readable only by
you. Keep that directory out of git and out of shared backups: a list of what is installed and unpatched is
exactly what an attacker would want.

More in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) and [SECURITY.md](SECURITY.md).

## Commands

| Command | What it does |
|---|---|
| `debuff serve [--addr 127.0.0.1:8737] [--demo]` | Runs the console. Refuses any address that isn't loopback |
| `debuff scan [--timing]` | Scans once and writes a snapshot. Prints counts only, so its output is safe to paste |
| `debuff open [--print]` | Opens the console signed in, or prints the URL |
| `debuff health` | Asks a running server whether it's OK |
| `debuff registry check` | Confirms each registry entry's CVE source really answers |
| `debuff version [--json]` | The version, commit and Go toolchain |

Every command takes `--state-dir DIR` (or `$DEBUFF_STATE_DIR`), so you can try anything against a throwaway
directory. Tuning what Debuff knows about your apps is in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Apps in two layers

Some Electron apps update their own code and never their bundle. The bundle under `/Applications` (the vendor's
"installer") carries Electron, and so the embedded browser; the app's code is an archive it downloads into its
support folder. After an in-app update the app reports the new version while the bundle, and its Electron, stay
at the old one. Debuff reads both and keeps them apart:

| Question | Answered by | Fixed by |
|---|---|---|
| Is the app up to date? | The code it runs (the newest `<name>-<version>.asar` in its support folder, when ahead of the bundle) | The app's own updater |
| Is its embedded browser carrying known vulnerabilities? | The bundle's Electron, which is what findings are checked against | A new bundle: the vendor's installer, or its Homebrew cask |

- An app's row shows the version the app runs, and tags the older installer when there is one.
- An app whose code is current and whose installer is behind is listed under Updates with the reason. Its own
  updater can't help, so the row never offers to open it.
- When Homebrew installed the app and its cask is only the app, the row's button replaces the bundle
  (`brew upgrade --cask --greedy`, since Homebrew otherwise skips a cask that updates itself). Quit the app first.
- A new installer only helps as far as the vendor has moved Electron. Findings that remain are the vendor's to fix.

## Limits

- macOS only.
- Coverage is partial and the page says where: App Store apps, and apps with no registry entry, have no CVE
  source yet.
- Inferred findings are upper bounds, often large ones for an app on an old Electron line.
- Most Homebrew casks are not upgraded from the page. A cask's removal step runs before its install, so one that
  then needs `sudo`, or that quits a running app, can leave things worse. The button opens the app instead. The
  exception is narrow: a cask Homebrew installed that carries nothing but the app, into a bundle you own, with
  the app closed.
- It reports. What you do about a finding is your call.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) for people, [AGENTS.md](AGENTS.md) for coding agents. `just check` runs
every check.

## License

Apache-2.0. See [LICENSE](LICENSE).
