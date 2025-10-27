# SOC Analyst Home Lab - Splunk SIEM Dashboard Project

![Splunk Dashboard](screenshots/dashboard-1.png)

## Project Objective

Built a functional Security Operations Center (SOC) monitoring environment with Splunk SIEM to develop hands-on security monitoring and detection skills, culminating in a professional security operations dashboard.

**Focus Areas:**
- SIEM configuration and log collection
- Windows security event analysis
- Detection rules engineering
- Real-time security dashboard development
- SPL (Search Processing Language) proficiency

---

## Technologies Used

| Component | Technology | Purpose |
|-----------|------------|---------|
| **SIEM Platform** | Splunk Enterprise 9.x | Log aggregation and analysis |
| **Containerization** | Docker Desktop | Lightweight deployment |
| **Operating System** | Windows 10 | Event generation and monitoring |
| **Log Forwarder** | Splunk Universal Forwarder | Event collection and forwarding |
| **Query Language** | SPL | Data analysis and visualization |

**System Requirements:** 8GB RAM, i5-7200U (proved sufficient for functional lab)

---

## What I Built

### 1. **Complete SIEM Infrastructure**
- Deployed Splunk Enterprise in Docker container
- Configured Splunk Universal Forwarder on Windows
- Established automated log collection pipeline
- Monitored: Security, System, Application, and PowerShell event logs

### 2. **Detection Rules (5 Rules)**
Created and tested security detection rules for:
- **Brute Force Detection** - Failed login monitoring (Event ID 4625)
- **Privilege Escalation Monitoring** - Admin privilege tracking (Event ID 4672)
- **Account Creation Alerts** - New user detection (Event ID 4720)
- **Suspicious PowerShell** - Malicious command detection
- **Scheduled Task Creation** - Monitoring scheduled task creation (Event ID 4698)

All rules tested with simulated attacks and tuned to reduce false positives.

### 3. **Security Monitoring Dashboard**
Built a 9-panel dashboard providing real-time visibility into:
- Number of triggered alerts
- Privilege escalation events
- Failed login attempts
- Top targeted accounts
- PowerShell execution timeline
- Security event distribution
- Event volume by source (Security, System, etc.)
- Successful logins by accounts
- Top processes created

**Dashboard Features:**
- Real-time updates
- 24-hour visibility window
- Color-coded severity indicators

---

## Key Skills Demonstrated

### Technical Skills
- SIEM configuration and administration
- Log collection architecture design
- SPL query development and optimization
- Detection rule engineering and tuning
- Security event analysis and correlation
- Dashboard design and data visualization
- Container technology (Docker)
- Windows Event Log analysis

### Analytical Skills
- Threat modeling and risk assessment
- Pattern recognition in security data
- False positive reduction
- Baseline vs anomaly identification

### Professional Skills
- Technical documentation
- Project planning and execution
- Self-directed learning
- Problem-solving and troubleshooting

---

## Project Highlights

### Achievement: Detection Rule for Suspicious PowerShell Execution
Successfully created a detection rule to monitor PowerShell activity for potential intrusions.
Searched PowerShell logs for these terms:
- "encoded" : encoded commands trying to avoid detection
- "downloadstring" : potential downloading of malware
- "invoke-expression" : execution of fileless malware
- "bypass" : circumventing security features

### Achievement: Simulated Attack Detection
Successfully detected and analyzed simulated brute force attack:
- Generated 15 failed login attempts against Administrator account
- Alert triggered within 5 minutes
- Correlated with Event ID 4624 to check for successful compromise
- Built timeline of attack activity

---

## What I Learned

### 1. **SIEM Operations Reality**
- Baseline normal activity before alerting on anomalies
- Context is everything - same event can be benign or malicious
- Query optimization significantly impacts analyst productivity
- False positives are inevitable but manageable through tuning

### 2. **Detection Engineering Principles**
- Perfect detection doesn't exist - balance sensitivity vs noise
- Threshold selection requires understanding environment baseline
- Every detection needs documented response procedures
- Test with realistic scenarios, not just theory

### 3. **Dashboard Design**
- Dashboards answer questions, not just display data
- Panel placement reflects priority (critical metrics at top)
- Different visualization types serve different analytical purposes
- Performance matters - slow dashboards are ineffective

### 4. **Windows Security Monitoring**
- Event ID 4625 (failed logins) indicates brute force attempts
- Event ID 4672 (special privileges) reveals privilege escalation
- Event ID 4688 (process creation) exposes malicious execution
- Correlation across event types tells the complete story

**Detailed lessons:** [learning-journal.md](learning-journal.md)

---

## Documentation

| Document | Description |
|----------|-------------|
| [Detection Rules](docs/detection-rules.md) | Complete detection rule documentation with response playbooks |
| [SPL Queries](docs/spl-queries.txt) | All queries developed during project |

---

## Skills Ready for SOC Analyst Role

This project directly addresses common SOC Analyst job requirements:

| Job Requirement | How This Project Demonstrates It |
|-----------------|----------------------------------|
| "Experience with SIEM platforms (Splunk)" | Built and configured complete Splunk environment from scratch |
| "Ability to write and tune detection rules" | Created 5 custom detection rules with documented tuning process |
| "Strong SPL query skills" | Developed queries for detection, analysis, and visualization |
| "Understanding of common attack techniques" | Researched and simulated brute force, privilege escalation attacks |
| "Dashboard creation and data visualization" | Built professional 9-panel SOC monitoring dashboard |
| "Knowledge of Windows security events" | Deep understanding of Event IDs 4624, 4625, 4672, 4688, 4720 |
| "Analytical and problem-solving skills" | Troubleshot technical issues, optimized performance independently |

---

## Future Enhancements

If I expand this project, next steps would include:

**Short-term:**
- Add incident investigation scenarios
- Implement automated response actions
- Integrate threat intelligence feeds

**Long-term:**
- Add Linux system monitoring (multi-OS environment)
- Implement SOAR platform integration
- Develop machine learning anomaly detection

---

## Project Resources

- **Splunk Documentation:** https://docs.splunk.com
- **Windows Event IDs:** https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor
- **MITRE ATT&CK Framework:** https://attack.mitre.org
- **Docker Documentation:** https://docs.docker.com

---

## Screenshots

### Dashboard Overview
![Dashboard Part 1](screenshots/dashboard-1.png)
![Dashboard Part 2](screenshots/dashboard-2.png)
![Dashboard Part 3](screenshots/dashboard-3.png)

### Detection Rule Configuration
![Alert Configuration](screenshots/alert-config-example.png)

### SPL Query Example
**Show a table of: time, Eventcode, Account_Name for all security events (limit to 50)**
![SPL Query](screenshots/spl-query-example.png)

*Additional screenshots in [screenshots/](screenshots/) directory*

---

## Project Status

**Status:** Complete

**Focus:** SIEM operations, detection engineering, and security dashboards

**Last Updated:** 10/27/2025

---

## Contact

**Alwin Kowattu**
Email: alwinj360@gmail.com

LinkedIn: https://www.linkedin.com/in/alwin-kowattu-98269424a/

GitHub: https://github.com/alwinj360

---

## License

This project is for educational and portfolio purposes.

---