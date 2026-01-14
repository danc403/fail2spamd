\# Fail2Spamd

\*\*The Advanced Firewall \& Bayesian Intelligence Bridge\*\*



Fail2Spamd is a high-performance bridge between \*\*Fail2Ban\*\* (log-based banning) and \*\*Rspamd\*\* (heuristic/Bayesian analysis). It allows you to synchronize firewall status to a database for UI visualization, perform deep "spot-checks" on logs using Rspamd’s brain, and export/import learned security tokens across servers.



\## Features

\* \*\*Dynamic Whitelisting:\*\* Automatically discovers and protects all local/private network interfaces.

\* \*\*Database Mirroring:\*\* Syncs active bans to MariaDB for easy web-dashboard integration.

\* \*\*Bayesian Spot-Check:\*\* Scans jail logs and cross-references IPs with Rspamd to catch stealthy attackers.

\* \*\*Intelligence Portability:\*\* Dump and load learned Bayesian tokens without sharing sensitive logs.

\* \*\*Automation Ready:\*\* Includes Systemd timers for periodic background enforcement.



\## Installation



1\. \*\*Clone the repository:\*\*

&nbsp;  ```bash

&nbsp;  git clone \[https://github.com/YOUR\_USERNAME/Fail2Spamd.git](https://github.com/YOUR\_USERNAME/Fail2Spamd.git)

&nbsp;  cd Fail2Spamd



