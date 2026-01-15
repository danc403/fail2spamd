\# iDragonfly: Heuristic Firewall \& Bayesian Defense

A proactive synchronization bridge between Web Intelligence (Rspamd) and System Security (Fail2Ban).

&nbsp;

\## Project Philosophy

Most server security is reactive. Fail2Ban typically waits for a set number of failed login attempts before acting. iDragonfly shifts this to a predictive model.

By using Rspamd's Bayesian engine to analyze web traffic patterns, the system identifies malicious "intent" before an attack even hits a sensitive service. If an IP is flagged by the heuristic engine, it is instantly synchronized to the system firewall, blocking the threat across all ports.

&nbsp;

\## Key Features

• 

Cross-Pollinating Defense: Web-layer reconnaissance (HTTP/S) informs the system-layer firewall (IP Tables/NFTables).

• 

Bayesian Token Portability: Dump and load learned "Brains" (security tokens) to jumpstart new deployments without sharing sensitive logs.

• 

Dynamic Whitelisting: Automatic discovery and protection of local and private network interfaces to prevent self-lockout.

• 

Heuristic Spot-Check: Scans jail logs and cross-references active offenders with Rspamd to catch "Low and Slow" stealthy attackers.

• 

Atomic Sync Logic: A Python-based bridge that mirrors live Fail2Ban memory to a MariaDB mirror for high-performance visualization.

• 

Zero-Trust Bridge: PHP-based dashboard communicates with the kernel via strict, scoped Sudoers policy—no root-level web execution.

&nbsp;

\## Tech Stack

• 

Backend: Python 3 (Subprocess orchestration, Redis-to-Fail2Ban bridge).

• 

Frontend: PHP 8 (Object-Oriented mysqli implementation).

• 

Intelligence: Rspamd (Bayesian \& Neural learning engine).

• 

Storage: MariaDB (Audit mirror) \& Redis (Real-time token storage).

&nbsp;

\## Deployment Summary

1\. 

Setup: Clone this repository, Drop the fail2spamd.php in a secured location on your server and point it to the location of the fail2spam.py. Give the server sudo exec on it and visit in your browser.

2\. 

Train: Use the "Brain Import" tool to load a pre-trained intelligence file or begin manual training via the UI.

3\. 

Automate: The 5-minute heartbeat synchronizes Rspamd's findings to the Fail2Ban jails.

4\. 

Audit: Monitor and filter the live ban list via the iDragonfly Dashboard.

&nbsp;

\## Author's Note

This project was built for speed and transparency. It avoids heavy abstractions (no PDO, no ORMs) to ensure that the code is easy to audit for security-conscious administrators who want to see exactly how their data is being handled and escaped. All database access uses the mysqli O.O. extension with standard string concatenation and strict manual escaping.





