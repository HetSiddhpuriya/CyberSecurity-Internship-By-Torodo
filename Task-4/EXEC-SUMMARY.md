# Vulnerability status — one page for the managing director

**Where we stand on 1 December 2026:** Across all six company applications (`315` software parts), we found `103` security issues needing repair (`7` P1 urgent, `30` P2, `49` P3, `17` P4), including `7` overdue from last quarter; `2` parts lacked version numbers and could not be checked, and `4` old tickets can close.

**Most urgent:** Seven P1 issues are actively abused by attackers today and must be fixed by **8 December 2026** (two are overdue):
- **Public booking website:** three flaws (`kav-parse` overdue since 9 November, `bha-crypt`, and `pex-auth`) expose passenger data and sessions directly to the internet.
- **Payments adapter:** three flaws (`nargzip` overdue since 28 August, `fen-pay`, and `rav-mime` which has no vendor fix yet) risk payment partner disruption or tampering.
- **Ticket-kiosk software:** one flaw (`libpolsql`) leaves station kiosks open to attack.

**Overdue:** Seven items from last quarter missed their deadlines, one earlier kiosk fix (`fenlib-c`) returned unnoticed in a newer image, and one temporary exception (`vash-crypt`) expired on 15 November.

**Decisions needed from you:**
1. Approve emergency update windows this week for the seven P1 fixes, including a major upgrade on the booking website (`bha-crypt`) and temporary gateway rules protecting `rav-mime` until a safe release exists.
2. Instruct our development partner to add the two missing version numbers, stop shipping test builds to live systems, and back up their rejected `pex-auth` claim with evidence.
3. Decide whether to renew or close the expired `vash-crypt` exception.

**Next review:** Tuesday 5 January 2027 (with a mid-month check on 9 December 2026).
