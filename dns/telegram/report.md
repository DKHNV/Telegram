# Telegram DNS Maintenance Report

Generated: `2026-12-26T19:26:25Z`

## DNS lifecycle

| State | Hosts |
|---|---:|
| Active | 34 |
| Pending | 0 |
| Suspect | 1 |
| Quarantine | 0 |
| Excluded | 0 |
| Expired | 10 |

## HTTPS/TLS observation

| State | Hosts |
|---|---:|
| Alive | 31 |
| Unknown | 0 |
| Suspect | 0 |
| Dead | 3 |

## Stability window

The score is based on measured HTTPS/TLS checks within the configured calendar-day window. SKIPPED observations are excluded.

Measured hosts: **34**
Average stability: **91.1%**

## Current HTTPS/TLS failures

| Type | Hosts |
|---|---:|
| TIMEOUT | 3 |
| TLS_CERT_ERROR | 1 |

### Failure details

| Hostname | State | Since | Observations | Last error | IPv4 | Stability | Samples |
|---|---|---|---:|---|---|---:|---:|
| `mail.telegram.org` | dead | `2026-08-20T09:36:06Z` | 385 | TIMEOUT | 95.161.64.16 | 0.0 | 34 |
| `mx101.telegram.org` | dead | `2026-08-20T09:36:06Z` | 385 | TIMEOUT | 95.161.64.16 | 0.0 | 34 |
| `mx110.telegram.org` | dead | `2026-08-20T09:36:06Z` | 385 | TLS_CERT_ERROR | 149.154.162.247 | 0.0 | 34 |
| `osx.telegram.org` | alive | `2026-12-26T19:26:25Z` | 1 | TIMEOUT | 149.154.167.220 | 97.1 | 34 |

## Discovery

Discovery state updated: `2026-12-26T19:26:25Z`

## Notes

- Public active DNS file: `Telegram_DNS`.
- DNS lifecycle is time-based and does not depend on how many times per day the workflow runs.
- Hostname policy exclusions are semantic decisions and are tracked separately from DNS quarantine.
- HTTPS/TLS health is observational and never removes a hostname from the public DNS file.
