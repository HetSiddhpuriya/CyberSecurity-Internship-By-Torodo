# Post-Exit Activity Escalation Memo

To: Security Lead, Ghatpath Coach Lines Pvt Ltd
From: Het Siddhpuriya
Date: 30 November 2026
Subject: Post-exit logins found during Q3 2026-27 User Access Review

During the 30 November 2026 access review, two former employees showed logins or VPN sessions after 23:59:59 IST on their exit_date. All times below are converted to IST (UTC + 5h 30m).

## 1. Aarti Deshpande (GCL-0181, Fleet Engineer)

- Exit date: 14 November 2026 (access ended 14 Nov 2026 23:59:59 IST)
- Accounts still enabled: `vpn` (`aarti.deshpande`, enabled = `yes`) and `directory` (`aarti.deshpande`, enabled = `TRUE`)

Post-exit activity in logs:
- VPN session `VS100227`: started `15 Nov 2026 00:35:33 IST` (`2026-11-14T19:05:33Z`), ended `03:18:02 IST`, client IP `192.0.2.201`, `bytes_in = 2,118,004`, `bytes_out = 389,551,210` (~389.55 MB).
- VPN session `VS100247`: started `21 Nov 2026 22:10:12 IST` (`2026-11-21T16:40:12Z`), ended `23:32:40 IST`, client IP `192.0.2.201`, `bytes_in = 1,004,877`, `bytes_out = 612,904,335` (~612.90 MB).
- Directory logon (`aarti.deshpande`): `last_logon_utc` was `21 Nov 2026 22:11:07 IST` (`2026-11-21T16:41:07Z`), 55 seconds after `VS100247` started.

Before leaving (sessions `VS100109`, `VS100167`, `VS100207`), her sessions ran during daytime hours (09:25 to 17:31 IST) from IP `198.51.100.23` with ~41.22 MB `bytes_in` and ~2.33 MB `bytes_out`. Both post-exit sessions came from IP `192.0.2.201` at night and transferred 1,002,455,545 bytes (~1.00 GB) in `bytes_out`.

## 2. Ashwini Ghorpade (GCL-0138, Counter Clerk, Panaji depot)

- Exit date: 31 October 2026 (access ended 31 Oct 2026 23:59:59 IST)
- Account still enabled: `booking_console` (`ashwini.ghorpade@ghatpath.example`, status = `Active`, role = `agent`). Her directory account is disabled (`FALSE`).

Post-exit activity in logs:
- Booking Console `last_login_ist`: `02/11/2026 10:12` (`2 Nov 2026 10:12:00 IST`), two days after her last working day. The export does not include action history, so we cannot see from this file what bookings or refunds she viewed or made.

## Note on Madhuri Gavade (GCL-0037)

Madhuri Gavade left on 30 September 2026. VPN session `VS100090` started at `2026-09-30 23:40:04 IST` (`2026-09-30T18:10:04Z`) and ended at `2026-10-01 00:35:30 IST`. Because section 2 counts a VPN session at its start time, this session started before 23:59:59 IST on her exit date and is not flagged as AR-2. Her VPN account (`admin` group) is still enabled and is flagged under AR-1 (`F-012`).

## Immediate Steps Recommended (Section 8)

1. Escalate both cases to the security lead today as possible incidents.
2. Disable all remaining accounts for Aarti Deshpande (`directory` and `vpn`) and Ashwini Ghorpade (`booking_console`) immediately, and drop any active sessions.
3. Preserve all VPN gateway, firewall, directory authentication, file-access, and Booking Console audit logs covering these accounts and IP `192.0.2.201`.
4. Do not contact either former employee.
