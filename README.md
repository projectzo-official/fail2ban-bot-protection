<p align="center">
  <img src="assets/banner.svg" width="100%" alt="fail2ban-bot-protection: stop bots with fail2ban and nginx without banning real visitors">
</p>

<p align="center">
  <a href="https://github.com/projectzo-official/fail2ban-bot-protection/actions/workflows/tests.yml"><img src="https://github.com/projectzo-official/fail2ban-bot-protection/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <a href="https://github.com/projectzo-official/fail2ban-bot-protection/releases/latest"><img src="https://img.shields.io/github/v/release/projectzo-official/fail2ban-bot-protection?sort=semver" alt="latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0 license"></a>
  <img src="https://img.shields.io/badge/fail2ban-0.11%2B-2ea44f" alt="fail2ban 0.11+">
  <img src="https://img.shields.io/badge/nginx-supported-009639" alt="nginx">
  <img src="https://img.shields.io/badge/Agent%20Skill-SKILL.md-8250df" alt="Agent Skill">
  <a href="https://github.com/agile6v/awesome-nginx#tools"><img src="https://awesome.re/mentioned-badge.svg" alt="Mentioned in Awesome nginx"></a>
</p>

# fail2ban bot protection without banning real users

**fail2ban-bot-protection** is a rule standard, a false-positive report and ready-made fail2ban and nginx configuration for bot protection that does not lock out legitimate visitors. It is also packaged as an **Agent Skill** (`SKILL.md`), so Claude and other AI coding agents apply the same standard whenever they write, review or debug ban rules.

Most anti-bot setups fail quietly. A fail2ban jail or nginx deny rule that is slightly wrong raises no error. It turns real visitors away: people arriving from paid campaigns, opening a document link, behind a shared mobile network or using an in-app browser. This project makes those mistakes hard to make and easy to detect.

- **Ban only what no human can do.** Six rule classes decide which rules may ban and which may only refuse a request.
- **Time-limited, incremental bans.** Repeat offenders escalate; a one-off false positive expires on its own.
- **Human signals protect visitors.** Requests with ad-click parameters or a signed-in session are refused when needed, but never banned.
- **Daily false-positive report.** A read-only script lists banned IPs that look like real people.

## Contents

- [How it works](#how-it-works)
- [Rule classes](#rule-classes-which-rules-may-ban)
- [Quick start](#quick-start)
- [False-positive report](#false-positive-report)
- [Use as a Claude skill or Agent Skill](#use-as-a-claude-skill-or-agent-skill)
- [FAQ: fail2ban unban, whitelist, permanent bans](#faq)
- [Testing](#testing)

## How it works

```mermaid
flowchart LR
    R([Request matches a rule]) --> C{Rule class?}
    C -->|"D fingerprint · E volume"| N["Refuse or answer 429<br/>never ban"]
    C -->|"A probe · B tool · C crawler · F login"| H{"Human signal?<br/>ad click · signed in"}
    H -->|yes| S["Refuse this request<br/>no ban"]
    H -->|no| B["Time-limited ban<br/>escalates on repeat"]
    B --> FP[["Daily false-positive report"]]
    classDef safe fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef ban fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    classDef check fill:#e0e7ff,stroke:#4f46e5,color:#1e1b4b
    class N,S safe
    class B ban
    class FP check
```

The core rule: **refuse a single request freely; ban an IP only on behaviour no human can produce, and never permanently on a first offence.** Refusing one request costs a legitimate user one failed request. A ban costs them the whole site, and on shared mobile or corporate networks it also blocks everyone behind the same address.

## Rule classes: which rules may ban

<p align="center">
  <img src="assets/rule-classes.svg" width="100%" alt="Six fail2ban rule classes: impossible paths, declared tools, named crawlers and server login may ban; fingerprint guesses and rate limits must never ban">
</p>

| Class | Example triggers | May it ban? | Ban length |
|---|---|---|---|
| **A. Impossible for humans** | `/.env`, `/.git/config`, `/wp-login.php` on a non-WordPress site, exploit probes | Yes | 1 day, escalating; never permanent |
| **B. Declared tools** | `curl`, `python-requests`, `Go-http-client`, empty user agent on page URLs | Yes | 1 hour, escalating |
| **C. Named crawlers** | Crawlers you exclude, verified by user agent, reverse DNS or ASN | Yes | Long bans are acceptable |
| **D. Fingerprint guesses** | HTTP/1.x over HTTPS, missing `Sec-Fetch-*`, header order, old browser versions | **Never** | Refuse the request at most |
| **E. Volume** | Rate limits, request bursts | **Never** | Answer 429 |
| **F. Server login** | SSH or control-panel password guessing | Yes | Long bans are acceptable |

The full standard, with principles, safeguards, a troubleshooting playbook and a re-enable checklist, is in [`fail2ban-bot-protection/SKILL.md`](fail2ban-bot-protection/SKILL.md).

## Quick start

**1. fail2ban: time-limited, incremental bans** ([`jail.local.example`](fail2ban-bot-protection/examples/jail.local.example))

```ini
[DEFAULT]
bantime            = 1h
bantime.increment  = true
bantime.factor     = 2
bantime.maxtime    = 1w
dbpurgeage         = 30d
```

**2. nginx: block the request, ban only without human signals** ([`nginx-human-signal.conf`](fail2ban-bot-protection/examples/nginx-human-signal.conf))

```nginx
map "$arg_utm_source$arg_fbclid$arg_gclid$arg_gbraid$arg_wbraid$arg_msclkid$cookie_session_auth" $human_signal {
    ""      0;
    default 1;
}
map "$impossible_path$human_signal" $jail_impossible { default 0; "10" 1; }

access_log /var/log/nginx/jail-impossible-paths.log jail_line if=$jail_impossible;
if ($impossible_path) { return 404; }
```

**3. fail2ban filter for the jail logs** ([`filter.d/web-jail-line.conf`](fail2ban-bot-protection/examples/filter.d/web-jail-line.conf)), then schedule the [false-positive report](#false-positive-report).

## False-positive report

<p align="center">
  <img src="assets/report-demo.svg" width="100%" alt="ban-fp-report.sh output listing fail2ban banned IPs that clicked an ad, signed in or browsed normally">
</p>

[`ban-fp-report.sh`](fail2ban-bot-protection/scripts/ban-fp-report.sh) reads the fail2ban log and the web server access logs, and lists every IP banned since a given time that also:

- arrived with ad-click parameters (`utm_*`, `fbclid`, `gclid`, `gbraid`, `wbraid`, `msclkid`), or
- requested a page that only signed-in users reach, or
- loaded several pages normally.

It is read-only and never unbans anything. Requirements: bash 3.2+, any POSIX awk (BSD awk, gawk, mawk), gzip. Runs on Linux and macOS.

```bash
sudo ./fail2ban-bot-protection/scripts/ban-fp-report.sh \
  --since "$(date -d '-1 day' '+%F %R')" \
  --human-paths '^/(account|dashboard|checkout)' \
  /var/log/nginx/access.log*
```

| Option | Default | Meaning |
|---|---|---|
| `--since "YYYY-MM-DD HH:MM"` | 24 hours ago | Only bans at or after this time |
| `--f2b-log FILE` | `/var/log/fail2ban.log` | fail2ban log; rotated `.1` and `.gz` files are read too |
| `--human-paths REGEX` | `^/(account\|dashboard\|checkout\|thank-you)` | Paths only signed-in users reach |
| `--min-pages N` | `3` | Successful page loads that count as normal browsing |

Exit status: `0` no banned IP looks human, `1` at least one does, `2` usage or input error. Run it daily from cron and alert on exit status `1`.

## Use as a Claude skill or Agent Skill

The `fail2ban-bot-protection/` folder follows the open [Agent Skills](https://agentskills.io) format. Agents that support it load the skill automatically when a task involves fail2ban jails, ban rules, bot blocking or "users can't reach the site" reports.

```bash
git clone https://github.com/projectzo-official/fail2ban-bot-protection.git

# Claude Code, all projects
cp -r fail2ban-bot-protection/fail2ban-bot-protection ~/.claude/skills/

# Claude Code, one project (shared with the team through the repository)
cp -r fail2ban-bot-protection/fail2ban-bot-protection <your-project>/.claude/skills/
```

- **Claude apps:** download [`fail2ban-bot-protection.zip`](https://github.com/projectzo-official/fail2ban-bot-protection/releases/latest/download/fail2ban-bot-protection.zip) from the latest release and upload it as a custom skill.
- **Other agents:** copy the folder into the skills directory your agent reads (see its documentation).
- **Without an AI agent:** `SKILL.md` is plain Markdown and works as a review checklist; the script and configuration examples run on their own.

Example prompts: *"Add a fail2ban jail for WordPress login probes"*, *"Review our nginx bot rules"*, *"Users say the site is down, check the bans"*.

## FAQ

<details>
<summary><b>How do I unban an IP in fail2ban?</b></summary>

```bash
sudo fail2ban-client set <jail> unbanip 203.0.113.7   # from one jail
sudo fail2ban-client unban 203.0.113.7                # from every jail
sudo fail2ban-client status <jail>                    # check the jail afterwards
```

Fix the rule first. Unbanning without fixing the rule lets it fire again on the next visitor. Run `ban-fp-report.sh` to see which jail is catching real people.
</details>

<details>
<summary><b>How do I whitelist an IP in fail2ban?</b></summary>

Add it to `ignoreip` in the `[DEFAULT]` section of `jail.local` (addresses and CIDR ranges, separated by spaces), or at runtime with `sudo fail2ban-client set <jail> addignoreip <ip>`. Keep the list short: whitelisting your own office or monitoring addresses hides false positives from you, so always test new rules from an outside network.
</details>

<details>
<summary><b>Should fail2ban bans be permanent?</b></summary>

Not for web jails. A permanent first-offence ban turns every false positive into a permanent outage for that visitor, and mobile carriers share one IPv4 address among many users (CGNAT). Use `bantime.increment = true` with `bantime.maxtime`: repeat offenders escalate automatically, while a one-off mistake expires. Long bans suit SSH login jails and named crawler lists.
</details>

<details>
<summary><b>Do I need the recidive jail?</b></summary>

With fail2ban 0.11 or later, `bantime.increment` already escalates repeat offenders inside each jail, so a separate recidive jail is optional. If you keep one, give it a finite `bantime`.
</details>

<details>
<summary><b>Why does fail2ban ban legitimate users?</b></summary>

The usual causes are rules that judge a single request by how it was sent (HTTP version, missing headers), rate limits that feed a jail, permanent bans, and shared addresses. Link-preview fetchers, download managers, privacy proxies and in-app browsers change their behaviour with updates, so a fingerprint rule that is safe today can ban a whole class of clients tomorrow. The [rule classes](#rule-classes-which-rules-may-ban) keep those rules from banning.
</details>

<details>
<summary><b>Does this replace fail2ban or CrowdSec?</b></summary>

No. It is a standard and tooling that sit on top of fail2ban and nginx. The principles (classify rules, time-limit bans, respect human signals, report false positives) apply equally to CrowdSec scenarios, WAF rules and ipset blocklists.
</details>

<details>
<summary><b>Is the report safe to run on a production server?</b></summary>

Yes. It only reads logs, creates one temporary file that it removes on exit, and never changes bans or firewall rules.
</details>

## Testing

```bash
tests/run-tests.sh              # default awk
AWK=mawk tests/run-tests.sh     # any other awk implementation
```

The suite checks the report against synthetic logs: ad-click, signed-in, browsing and scanner visitors; IPv4 and IPv6; rotated and compressed logs; "Restore Ban" lines; bans outside the time window; and every error path. It also runs `shellcheck` on the scripts, `nginx -t` on the nginx example and `fail2ban-regex` on the filter when those tools are installed. CI runs the suite on Ubuntu with mawk, gawk and the original awk (the awk that macOS ships).

All addresses in tests and examples come from the documentation ranges (RFC 5737, RFC 3849).

## Repository layout

```
fail2ban-bot-protection/
├── SKILL.md                          # the standard (Agent Skill entry point)
├── scripts/ban-fp-report.sh          # read-only false-positive report
└── examples/
    ├── jail.local.example            # fail2ban: incremental, time-limited bans per rule class
    ├── nginx-human-signal.conf       # nginx: refuse always, ban only without human signals
    └── filter.d/web-jail-line.conf   # fail2ban filter for the nginx jail logs
tests/run-tests.sh                    # test suite (run in CI on every push)
assets/                               # README graphics
```

## Contributing

Issues and pull requests are welcome. Please run `tests/run-tests.sh` before opening a pull request and add a test for any change to the report script.

If this project saved you time or a wrongly banned visitor, a ⭐ helps other administrators find it.

## License

[Apache License 2.0](LICENSE). Copyright 2026 Projectzo.

You may use, modify and redistribute this project, including commercially. Redistributions must keep the [NOTICE](NOTICE) file and mark changed files. The license grants no right to use the Projectzo name or logo.
