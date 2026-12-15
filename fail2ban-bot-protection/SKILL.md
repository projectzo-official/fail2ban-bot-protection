---
name: fail2ban-bot-protection
description: Bot protection for fail2ban, nginx, Apache, WAF and ipset setups that blocks bots without banning real users. Use when adding, reviewing or debugging a fail2ban jail, ban rule, filter or blocklist; when choosing bantime, recidive, incremental bans or ignoreip whitelists; when users report "site can't be reached", timeouts or visits that last a few seconds; when ad traffic shows unusually short sessions; when deciding whether to unban an IP; or before re-enabling a paused banning system.
license: Apache-2.0
---

# fail2ban bot protection without false bans

Bot blocking fails quietly. A wrong ban rule raises no error: it turns real visitors away, and the first sign is often a drop in conversions or a support message days later. This skill sets the standard for ban rules so that they stop automated abuse while legitimate users, including paying customers, keep access.

## Core rule

**Refuse a single request freely. Ban an IP only on behaviour no human can produce, and never permanently on a first offence.**

Refusing one request costs a legitimate user one failed request. A ban costs them the whole site, and on shared mobile or corporate networks it also locks out everyone behind the same address.

## Principles

1. **Permanent first-offence bans turn every false positive into an outage.** A wrongly banned visitor cannot recover, and cannot reach a page that explains the problem.
2. **Addresses are shared and reused.** Mobile carriers place many subscribers behind one IPv4 address (CGNAT). IPv6 addresses rotate, so a long ban mostly affects the next holder of the address.
3. **Client fingerprints change without notice.** HTTP version, header presence and TLS fingerprints change when browsers, in-app browsers, link-preview fetchers, download managers or privacy proxies are updated. A rule such as "real browsers always use HTTP/2" can be correct for months and then start banning a whole class of legitimate clients overnight.
4. **Weigh the evidence that a visitor is human.** Arriving from your own paid campaign (`utm_*`, `fbclid`, `gclid`, `msclkid`), loading page assets normally, holding a signed-in session or having made a purchase are strong signals. A ban that ignores them judges one request out of context.
5. **A rule that keeps needing exceptions is the wrong rule.** If a rule already exempts PDF downloads, link previews, payment callbacks and preload checkers, the next unknown legitimate client is already being banned. Review or remove the rule instead of adding another exception.
6. **False positives need their own alarm.** They do not appear in error logs. Without a dedicated report they surface only as short sessions, lower conversion rates and support complaints.
7. **Diagnose from more than one vantage point.** "The site is down from here" can mean a local network fault, a ban on that address or a real outage. Test from a second network, read the ban log and compare traffic from all visitors before drawing a conclusion.

## Classify every rule before it may ban

| Class | Example triggers | May it ban? | Ban length |
|---|---|---|---|
| **A. Impossible for humans** | Requests for `/.env`, `/.git/config`, `/wp-login.php` on a non-WordPress site, `?rest_route=` probes, known exploit paths | Yes | 1 day first, growing for repeats; never permanent |
| **B. Declared tools** | `curl`, `python-requests`, `Go-http-client`, empty user agent on page URLs | Yes, short | 1 hour, growing for repeats |
| **C. Named crawlers you choose to exclude** | Specific crawlers identified by verified user agent, reverse DNS or ASN | Yes | Long bans are acceptable: no human uses them |
| **D. Fingerprint guesses** | HTTP/1.0 or HTTP/1.1 over HTTPS, missing `Sec-Fetch-*` headers, unusual header order, old browser versions | **No.** Refuse the request at most | — |
| **E. Volume** | Rate limits, request bursts | **No.** Answer 429 and let the client continue | — |
| **F. Server login** | SSH or control-panel password guessing | Yes | Long bans are acceptable: no website visitor is affected |

Class D and E rules are where legitimate users get banned. They may shape traffic, but they must never feed a ban jail.

## Required safeguards

1. **Time-limited, incremental bans.** Never use `bantime = -1` for web jails. Incremental bans let repeat offenders escalate while a one-off false positive expires. See `examples/jail.local.example`.
2. **Human signals skip the ban log, not the block.** Keep refusing the bad request, but do not write it to the jail's log when it carries a human signal (ad-click parameters, an authenticated session cookie). A bot that adds a fake `?utm_source=` is still refused; it is only not banned. See `examples/nginx-human-signal.conf`.
3. **Shadow mode before enforcement.** Run every new rule in log-only mode for 7 days. Compare its matches with human signals (ad parameters, sign-ins, payments, asset loads). Enforce only when there is no overlap, and record the evidence in a comment next to the rule.
4. **Daily false-positive report.** List every IP banned in the last 24 hours that also showed a human signal, so a legitimate user caught by a rule is found the same day. Use `scripts/ban-fp-report.sh`.
5. **Document every rule.** Record the purpose, the date and the supporting evidence above each rule. A rule that nobody can explain is a candidate for removal.
6. **Limit exemptions.** When a rule reaches its third exemption, review the whole rule (principle 5).
7. **Back up before pausing or restoring.** Export each jail's banned list, the jail configuration, the ban database and the firewall tables before stopping a ban system, so it can be restored exactly.

## Playbook: "users can't reach the site" or "visits last a few seconds"

Work through these steps in order. Every step is read-only.

1. **Read the ban log first.** Count today's bans per jail and compare with previous days. A jail whose ban count rises suddenly is the prime suspect.
2. **Match bans against human signals.** Run `scripts/ban-fp-report.sh`. Any banned IP that arrived with ad parameters or reached a signed-in area is a likely false positive.
3. **Read the banned visitor's requests in order.** Look for the pattern *one refused request, then normal page loading, then nothing*: a ban on a client that behaved unusually once. Note the exact user agent, protocol and URL that triggered it.
4. **Confirm that packets arrive** before suspecting the server. Capture traffic on the public interface (`tcpdump`) while reproducing. No packets means the block is upstream (network, ISP, cloud firewall). Packets with no reply mean a local rule is dropping them.
5. **Test from a second network**, such as mobile data with Wi-Fi off, before reporting an outage.
6. **Fix the rule, then unban, then verify.** Unbanning without fixing the rule only lets it fire again on the next visitor.
7. **Record the change** (trigger, affected clients, fix, date) beside the rule, so later reviewers know why the exemption or removal exists.

## Before re-enabling a paused ban system

- Restore from the backup taken when the system was paused.
- Re-classify every jail using the table above. Remove or downgrade class D and E jails.
- Convert permanent bans in web jails to time-limited bans. Keep long bans only for server login (class F) and named crawlers (class C).
- Replay the pause period's access logs through each rule in shadow mode and check the matches against human signals.
- Schedule the daily false-positive report before the first ban fires.

## Anti-patterns

- Banning on a single request whose only fault is how it was sent (protocol, header order, a missing optional header).
- Adding an exemption without asking whether the rule should exist at all.
- Permanent bans for web jails "because bots come back". Incremental bans already handle repeat offenders.
- Treating a quiet hour in the access log as proof of an outage, or one failing connection as proof that the site is down.
- Validating a rule only with your own office, server or monitoring traffic, which is usually exempt from the rule being tested.
