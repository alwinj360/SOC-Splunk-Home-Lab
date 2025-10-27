# Detection Rule: Excessive Failed Login Attempts

**Threat:** Detects more than five failed login attempts in five minutes.
**MITRE ATT&CK:** T1110
**Severity:** Medium (High if no. of failed attempts is 50+)
**Logic:** Look for event code 4625 in the last 10 minutes. Count events by account name and filter by count greater than 5. The search is run every 5 minutes.
**SPL Query:** index=main sourcetype=WinEventLog:Security EventCode=4625 earliest=-10m | stats count by Account_Name | where count > 5
**Threshold:** A threshold less than five would increase the chances of false positives if any user forgets/mistypes their password a few times. A threshold more than five would give attackers more attempts to crack the password without triggering the alert.
**Testing:** Attempted (6+ times) to login to my system with the wrong password.
**False Positive Analysis:**
	1. Expected FP Rate: Low
	2. Common FP Scenarios: User forgets/mistypes their password.
	3. Tuning Recommendation: none.
**Response Playbook:**
	1. First Steps:
		a. Immediately check if any successful login (Event 4624) followed the failed attempts from the same source.
		b. If successful login found: lock the account immediately and escalate.
		c. If no success: contact the account owner to verify if it was them attempting to log in.
		d. Document findings in incident tracker.
	2. Investigate:
		a. Timeline of failed vs. successful logins from the source
		b. Other accounts targeted by the same source IP/workstation.
		c. If compromised: what actions the attacker took after successful login (process creation, privilege escalations, etc.)
		d. Source IP reputation and geographic location.
	3. Escalation Criteria:
		a. Immediate escalation: Successful login after multiple failures, especially if admin/privileged account.
		b. High priority: 20+ attempts even if failed, external source IP, or off-hours activity.
		c. Low priority: User confirms legitimate failed attempts, internal source during business hours.

# Detection Rule: Unusual Privilege Escalation

**Threat:** Detects if there are more than three privilege escalations (eg: PowerShell run as admin) in fifteen minutes.
**MITRE ATT&CK:** TA0004
**Severity:** High 
**Logic:** Look for event code 4672 in the last 30 minutes. Use "stats" to count by account name and filter only results with count more than 3. Run the search every 15 minutes.
**SPL Query:** index=main EventCode=4672 earliest=-30m | stats count by Account_Name | where count > 3
**Threshold:** I assume that a real administrator would only use powershell as admin 3 or fewer times in 15 minutes.
**Testing:** I opened a PowerShell window as administrator, locked my system, and unlocked it before repeating 4+ times.
**False Positive Analysis:**
	1. Expected FP Rate: Low
	2. Common FP Scenarios: Real admin encounters a situation where they need to use powershell as admin more than 3 times in 15 minutes.
	3. Tuning Recommendation: Exclude admin's account from the search.
**Response Playbook:**
	1. First Steps:
		a. Check if the user is supposed to have admin rights.
			- If yes: contact user to verify it was a legitimate process.
			- If no: lock down the account.
		b. Check timing: during or outside business hours?
	2. Investigate:
		a. What is the username/workstation/source IP?
		b. What processes were run with the gained admin rights?
			- Search Event ID 4688 for process creation.
			- Look for: PowerShell, cmd.exe, user creation, scheduled tasks, etc.
		c. Check for persistence or lateral movement:
			- New accounts created? (Event 4720)
			- Scheduled tasks? (Event 4698)
			- Other systems accessed?
	3. Escalation Criteria:
		a. Immediate:
			- Low-level account gains access to admin rights.
			- Admin account runs suspicious procedures (PowerShell with encoded commands, creates backdoor accounts, off-hours activity with persistence mechanisms).
		b. Medium:
			- Authorized admin, unusual frequency (10+ escalations in 1 hour).
			- Admin account active during off-hours without documented maintenance.
		c. Low:
			- Admin-level account runs benign procedures during business hours.
			- Expected maintenance windows.

# Detection Rule: New User Account Created

**Threat:** Detects if there are new user accounts created in the last ten minutes.
**MITRE ATT&CK:** T1136
**Severity:** Critical
**Logic:** Look for event code 4720 in the last 20 minutes. Use a "table" to create a table with time, account name, and creator account name fields. Run the search every 10 minutes.
**SPL Query:** index=main EventCode=4720 earliest=-20m| table _time, Account_Name, Creator_Account_Name
**Threshold:** Threshold is set to zero because new user accounts are not created very often.
**Testing:** I created a new local user via PowerShell.
**False Positive Analysis:**
	1. Expected FP Rate: Low
	2. Common FP Scenarios: A company hires a new employee and the IT department creates a new account for that employee.
	3. Tuning Recommendation: none.
**Response Playbook:**
	1. First Steps:
		a. Check which account created the new user.
		b. Check the new account's properties:
			- Is it in Admin group?
			- Has it been used yet (any login activity)?
		c. Contact the creator account to verify if the new user creation was authorized.
		d. If suspicious: Disable the new account immediately and preserve for forensics.
	2. Ivestigate:
		a. Creator account name, source IP, workstation.
		b. Time of creation: business or non-business hours.
		c. New account properties:
			- Account name.
			- Group memberships.
			- Account description/purpose.
		d. Has the new account been used?
			- Event ID 4624: Any successful logins?
			- If yes, What did they do? (Event 4688 - process creation).
		e. Check for other suspicious activity from creator account:
			- Other accounts created?
			- Scheduled tasks created?
			- Lateral movement attempts?
	3. Escaltion Criteria:
		a. Immediate:
			- New user account created by an unauthorized/compromised user.
			- New account is in Admin or privileged groups.
			- New user account runs suspicious processes (PowerShell with encoded commands, backdoors, scheduled tasks, etc.)
			- Foreign or known malicious source IP.
			- Created during off-hours without change ticket
		b. Medium:
			- Authorized admin creates account during business hours BUT:
				- No corresponding HR ticket for new hire.
				- Unusual account naming convention.
				- Created with admin rights (requires justification).
			- Account created but not yet used (monitoring needed)
		c. Low:
			- New user account for documented new employee.
			- Standard naming convention followed.
			- Appropriate group membership (non-admin).
			- Created during business hours by authorized IT admin.
			- Matches change management ticket.

# Detection Rule: Suspicious PowerShell Activity

**Threat:** Detects if any encoded commands or unusual executions are run via PowerShell.
**MITRE ATT&CK:**
	1. T1059.001 - Command and Scripting Interpreter: PowerShell (primary)
	2. T1027 - Obfuscated Files or Information (for encoded commands)
	3. T1105 - Ingress Tool Transfer (for downloadstring)
	4. T1562.001 - Impair Defenses: Disable or Modify Tools (for bypass)
**Severity:** High
**Logic:** Look for event code 4104 (powershell script block logging) in the last 10 minutes, as well as suspicious keywords (encoded, downloadstring, invoke-expression, bypass). Use "table" to create a table with time, user, and scriptblocktext columns. Run the search every 5 minutes.
**SPL Query:** index=main sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 earliest=-10m | search "encoded" OR "downloadstring" OR "invoke-expression" OR "bypass" | table _time, User, ScriptBlockText
**Threshold:** No threshold because even one malicious powershell script can cause significant damage.
**Testing:** I ran a suspicious-looking command (Start-Process powershell -ArgumentList "-encodedcommand", "test") in a PowerShell window.
**False Positive Analysis:**
	1. Expected FP Rate: Low
	2. Common FP Scenarios: A legitimate user uses one of the suspicious keywords in their powershell scripts for an authorized purpose.
	3. Tuning Recommendation: none.
**Response Playbook:**
	1. First Steps:
		a. Identify which keyword triggered the alert:
			- "encoded" -> Decode the command to see what it does.
			- "downloadstring" -> What URL? What did it download?
			- "invoke-expression" -> What code did it execute?
			- "bypass" -> What script did it run?
		b. Analyze the actual command:
			- View the full ScirptBlockText or Process_Command_Line
			- If encoded: Decode it (Base64 decode).
			- Determine: Malicious, suspicious, or legitimate?
		c. Check immediate impact:
			- Did it download anything? Where?
			- Did it spawn other process? (Event 4688)
			- Network connections established? (to C2 Server?)
		d. If confirmed malicious:
			- Kill the process if still running
			- Isolate the machine from network.
			- Preserve memory/evidence.
	2. Ivestigate:
		a. Decode and analyze the command:
			- If Base64 encoded: Decode it.
			- What is the command trying to do?
			- URLs contacted (if downloadstring).
			- Files created/modified.
		b. Check for payload delivery:
			- Event 11 (Sysmon): Files created after PowerShell execution.
			- Network connections: Did it connect to external IP?
			- Was malware downloaded to disk or run in memory?
		c. Check for persistence:
			- Event 4698: Scheduled tasks created?
			- Event 4720: New accounts created?
			- Registry modifications?
			- Startup folder additions?
		d. Timeline reconstruction:
			- What happened RIGHT BEFORE this PowerShell execution? (Email opened? Link clicked? Exploit?)
			- What happened AFTER? (Lateral movement? Data access? Exfiltration?)
		e. Context:
			- Account name, source IP, workstation.
			- Timing: business or non-business hours.
	3. Escalation:
		a. Immediate:
			- Encoded command that downloads/executes malware.
			- DownloadString from known malicious domain.
			- Successful payload execution (malware running).
			- Combination of multiple techniques (encoded + downloadstring + bypass).
			- Persistence mechanisms created after PowerShell execution.
			- Lateral movement detected (PSRemoting to other systems)
			- Data exfiltration in progress.
		b. High:
			- Encoded commands with unclear purpose (needs analysis).
			- DownloadString from unknown/suspicious domain.
			- Execution policy bypass with script execution.
			- Off-hours PowerShell activity with suspicious keywords.
			- Failed execution attempts (attacker still trying).
		c. Medium:
			- Single suspicious keyword BUT:
				- During business hours.
				- By authorized admin.
				- Appears to be legitimate automation/testing.
			- Needs verification but not emergency.
		d. Low:
			- Known legitimate tool/script (verified).
			- IT security team testing detections.
			- Documented change management activity.
			- Whitelisted process/script.

# Detection Rule: Scheduled Task Creation

**Threat:** Detects if any scheduled tasks have been created in the last 15 minutes.
**MITRE ATT&CK:** T1053
**Severity:** Medium
**Logic:** Look for event code 4698 in the last 10 minutes. Create a table with time, account name, task name, and task content  columns. Run the search every 15 minutes.
**SPL Query:** index=main EventCode=4698 earliest=-10m | table _time, Account_Name, Task_Name, Task_Content
**Threshold:** No threshold because I don't usually create scheduled tasks in my system. In a professional setting, the threshold would depend on the frequency of legitimate scheduled task creation in a given company.
**Testing:** I created a scheduled task to open the notepad app in 2 minutes.
**False Positive Analysis:**
	1. Expected FP Rate: depends on the scheduled task creation behavior of the company.
	2. Common FP Scenarios: Authorized creation of scheduled tasks.
	3. Tuning Recommendation: use the "where" function in SPL to only trigger the alert when sensitive/critical operations are found in the task content column.
**Response Playbook:**
	1. First Steps:
		a. Quick assessment:
			- Task name + creator account.
			- Is task currently running/scheduled to run soon?
			- Is this creator account authorized to create tasks?
		b. Immediate threat check:
			- Glance at Task_Content: Obviously malicious keywords? (encoded, malware, known bad domains).
		c. Decision point:
			- If CLEARLY malicious -> Disable task, escalate, THEN investigate.
			- If unclear/benign -> Proceed to normal investigation.
	2. Ivestigate:
		a. Task analysis:
			- Full Task_Content examination.
			- What program/script does it execute?
			- Run frequency, triggers, permissions.
		b. Execution history:
			- Event 4700: Did it already run? How many times?
			- Event 4688: What processes did it spawn?
			- Timeline of related activity.
		c. Context and patterns:
			- Creator account history.
			- Other tasks by same user?
			- Compromise indicators.
			- Initial access vector.
		d. Impact assessment:
			- If task ran: What damage occurred?
			- Files modified, connections made.
			- Data accessed or exfiltrated.
	3. Escalation:
		a. Immediate:
			- Suspicious commands, not verified by user to be legitimate.
		b. High:
			- Suspicious commands, not yet verified to be illegitimate.
		c. Medium:
			- Seemingly benign tasks, created outside business hours.
		d. Low:
			- Seemingly benign tasks, created during business hours.