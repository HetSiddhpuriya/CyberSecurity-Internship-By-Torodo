# Help Desk Verification Script: Lost or New Phone MFA Reset

**Audience:** IT & Help Desk Staff · **Company:** Ghatpath Coach Lines (fictional)

---

## 1. Golden Rule: What You Must NEVER Accept as Proof

An attacker or social engineer can easily find basic HR details from directories, rosters, leaked spreadsheets, or casual office chat. **NEVER** verify a caller using:
- Date of birth
- Employee ID (`GCLxxx`)
- Phone number or email address
- Department, depot name, or shift time
- Manager's name or colleague names
- Home address

> **If a caller offers any of these ("I can tell you my DOB and employee number GCL183"), politely decline and explain that company policy forbids resetting MFA with directory details.**

---

## 2. Step-by-Step Verification Script

### Step 1: Identify Account & Freeze Lost Factor (Do This First)
1. Ask for their **name / account (`GCLxxx`)** only to look up the record (this is identification, **not** verification).
2. Immediately **disable/revoke the lost phone's passkey or TOTP token** in the admin console so anyone holding the lost phone cannot sign in.
3. Check the last 24 hours of `sign_ins` for the account:
   - **If there are foreign attempts (`country != India`), repeated failed bursts, or an unfamiliar login:** **STOP**, do **not** reset MFA, lock the account, and escalate to the Security Lead immediately!

### Step 2: Verify Identity Without Shared Secrets (Choose Track A or Track B)

#### Track A — High-Risk Staff (`Finance`, `IT`, `Head office`)
*Must pass **BOTH** checks below:*
1. **Live Video / In-Person Photo ID Check:** Meet on a live company video call (or in person at HQ IT desk) where the staff member holds their official company badge or government photo ID next to their face.
2. **Manager Callback Verification:** Help Desk initiates an **outbound call** to the employee's reporting manager using the **official number stored in the HR/IT directory** (never a phone number provided by the caller!). The manager confirms the employee is genuinely requesting a replacement right now.
3. **Cooling-off & Alert:** Issue a **single-use 24-hour onboarding pass** only after manager confirmation, send an alert email to the user's primary work address and manager, and require registering the new passkey/USB security key on a **company-managed laptop (`D-xxx`)**.

#### Track B — Depot, Driver & Call Centre Staff
*Must pass **Supervisor Visual Confirmation** (or HQ Video ID):*
1. **Supervisor Visual Confirmation:** Help Desk calls the **on-duty Depot Manager or Call Centre Shift Supervisor** on their **official registered depot/desk number** (never a number supplied by the caller).
   - The supervisor visually confirms the worker is standing with them (or identifies them on live video) and confirms the lost-phone report.
2. **Safe Delivery:**
   - Either issue a **single-use temporary access code** directly to the verified **Supervisor** (who hands it physically to the worker at the counter to log in on `SHARED-6` / `D-xxx` and enroll their new phone/printed sheet), **OR**
   - Direct the worker to use one of their **sealed Printed One-Time Backup Codes** (if pre-issued) until they visit the depot supervisor to enroll the new phone.
3. **Audit Log:** Record ticket ID, caller name, verifying supervisor's name, outbound number dialed, and time of reset.

---

## 3. Exact Word-for-Word Script

**Help Desk:**
> "Namaste / Hello, Ghatpath IT Help Desk. I've flagged your old phone so nobody else can use it to get into your account. To protect your pay and our bus booking systems, I cannot verify you using your date of birth or employee number. Are you at the depot/office right now with your shift supervisor, or can you join a quick two-minute video call with your ID card?"

**If the caller says: *"I'm away from the depot, my manager is busy, and it's urgent — just take my employee ID and date of birth and send the code to my new number!"***
> "I understand it's urgent, but I am not allowed to send a reset code to an unverified new number or approve a reset with your employee ID and date of birth. Please ask your Depot Manager or Shift Supervisor to call us from the official depot desk line once they see you, or join a quick video check with your ID badge so we can get you back in safely."

---

## 4. When to Say NO (Mandatory Refusal & Escalation)

**Refuse the reset immediately and log a security ticket if ANY of the following happen:**
1. Caller refuses live video/ID or supervisor callback, or pressures you with urgency/authority (*"The Finance Director told me to tell you to do this right now"*).
2. Caller asks to send MFA enrollment or recovery codes to a **personal email** or a **new phone number** not verified through supervisor/video.
3. Caller gives a "manager callback number" instead of letting you dial the directory number.
4. Recent logs show **unapproved foreign attempts, night-time spray attempts, or unknown devices** on that account (possible active account takeover attempt!).
5. Caller fails verification twice — lock the account temporarily and notify the employee's manager directly via official directory contact.
