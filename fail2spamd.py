#!/vhosts/provision_venv/bin/python3

import os
import sys
import json
import pymysql
import subprocess
import re
import argparse
import socket
from collections import Counter

"""
Module: fail2spamd.py
Author: DanC403
Description: Advanced Firewall bridge. Handles Fail2Ban sync, real-time jail 
discovery, Rspamd Bayesian training, and cross-jail log spot-checking.
Includes dynamic internal whitelisting and Bayesian token portability.
"""

# Base directory for configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
DEFAULT_APACHE_LOG = "/var/log/apache2/access.log"

def check_root():
    """Internal check to ensure the function is running as root for admin actions."""
    return os.getuid() == 0

def load_db_config():
    """Loads database credentials from the mariadb block in config.json."""
    try:
        with open(CONFIG_PATH, "r") as f:
            config = json.load(f)
        return config["mariadb"]
    except Exception as e:
        sys.exit("!!! Critical Error: Could not load config.json: " + str(e))

def get_internal_identities():
    """
    Discovers all local and private IP addresses on the machine 
    to prevent self-banning. Returns a set of unique IPs.
    """
    trusted_ips = {"127.0.0.1", "::1"}
    
    # Method 1: Get IPs from all network interfaces
    try:
        # Get hostname and all associated IPs
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            trusted_ips.add(info[4][0])
    except:
        pass

    # Method 2: UDP Probe for primary outbound IP (no packet sent)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.254.254.254", 1))
        trusted_ips.add(s.getsockname()[0])
        s.close()
    except:
        pass
        
    return trusted_ips

def ensure_fail2ban_whitelist():
    """Ensures all discovered local IPs are in the Fail2Ban ignore list."""
    if not check_root():
        return
    
    trusted = get_internal_identities()
    jails = get_active_jails()
    
    for jail in jails:
        try:
            # Check current ignore list
            output = subprocess.check_output(["fail2ban-client", "get", jail, "ignoreip"], text=True)
            for ip in trusted:
                if ip not in output:
                    subprocess.run(["fail2ban-client", "set", jail, "addignoreip", ip], capture_output=True)
        except:
            continue

def get_active_jails():
    """Returns a list of all currently enabled Fail2Ban jails."""
    try:
        output = subprocess.check_output(["fail2ban-client", "status"], text=True)
        match = re.search(r"Jail list:\s+(.*)", output)
        if match:
            return [j.strip() for j in match.group(1).split(",")]
        return []
    except Exception as e:
        return []

def get_jail_log_paths(jail_name):
    """Queries fail2ban-client to find which log files a specific jail is watching."""
    try:
        output = subprocess.check_output(["fail2ban-client", "get", jail_name, "logpath"], text=True)
        paths = [p.strip() for p in output.replace('\\n', '\n').split() if p.strip()]
        return paths
    except:
        return []

def get_banned_ips(jail_name):
    """Returns a list of IPs currently banned in a specific jail."""
    try:
        output = subprocess.check_output(["fail2ban-client", "status", jail_name], text=True)
        match = re.search(r"Banned IP list:\s+(.*)", output)
        if match:
            return [ip for ip in match.group(1).split() if ip.strip()]
        return []
    except Exception as e:
        print("ERROR: Could not get banned IPs for " + jail_name + ": " + str(e))
        return []

def sync_firewall_status():
    """Updates the MariaDB mirror table with current Fail2Ban status."""
    db_conf = load_db_config()
    connection = None
    try:
        connection = pymysql.connect(
            unix_socket="/var/run/mysqld/mysqld.sock",
            user=db_conf["user"],
            password=db_conf["password"],
            database=db_conf["database"]
        )
        cursor = connection.cursor()
        cursor.execute("TRUNCATE TABLE firewall_bans")

        jails = get_active_jails()
        for jail in jails:
            ips = get_banned_ips(jail)
            for ip in ips:
                clean_ip = connection.escape_string(ip)
                clean_jail = connection.escape_string(jail)
                query = "INSERT INTO firewall_bans (ip_address, jail_name) VALUES ('" + clean_ip + "', '" + clean_jail + "')"
                cursor.execute(query)

        connection.commit()
        print("SUCCESS: Database mirror synchronized.")
    except Exception as e:
        print("FAILURE: Sync error: " + str(e))
    finally:
        if connection:
            connection.close()

def ban_ip_manually(jail_name, ip_address):
    """Bans an IP in a specific jail. Requires root."""
    if not check_root():
        sys.exit("ERROR: Root privileges required for banning.")
        
    # Safety Check: Never ban a trusted internal IP
    if ip_address in get_internal_identities():
        print("SKIP: Attempted to ban whitelisted internal IP: " + ip_address)
        return

    try:
        subprocess.run(["fail2ban-client", "set", jail_name, "banip", ip_address], check=True, capture_output=True, text=True)
        print("SUCCESS: Banned " + ip_address + " in " + jail_name)
        sync_firewall_status()
    except subprocess.CalledProcessError as e:
        print("FAILURE: " + e.stderr.strip())

def unban_ip_manually(ip_address):
    """Unbans an IP from all jails. Requires root."""
    if not check_root():
        sys.exit("ERROR: Root privileges required for unbanning.")
    try:
        subprocess.run(["fail2ban-client", "unban", ip_address], check=True, capture_output=True, text=True)
        print("SUCCESS: Unbanned " + ip_address)
        sync_firewall_status()
    except subprocess.CalledProcessError as e:
        print("FAILURE: " + e.stderr.strip())

def reset_all_jails():
    """Clears all bans across all jails. Requires root."""
    if not check_root():
        sys.exit("ERROR: Root privileges required for reset.")
    try:
        subprocess.run(["fail2ban-client", "unban", "--all"], check=True, capture_output=True, text=True)
        print("SUCCESS: All jails cleared.")
        sync_firewall_status()
    except subprocess.CalledProcessError as e:
        print("FAILURE: " + e.stderr.strip())

def stream_jail_list():
    """Outputs the list of enabled jails as a JSON string for PHP consumption."""
    jails = get_active_jails()
    print(json.dumps(jails))

def analyze_logs():
    """Parses Apache logs for top IPs with 403/404 errors for manual review."""
    if not os.path.exists(DEFAULT_APACHE_LOG):
        print(json.dumps({"error": "Log file not found."}))
        return
    log_pattern = re.compile(r'^(\d+\.\d+\.\d+\.\d+).*?"\w+ (.*?) HTTP/.*?" (403|404)')
    attackers = Counter()
    try:
        with open(DEFAULT_APACHE_LOG, 'r') as f:
            lines = f.readlines()[-5000:]
            for line in lines:
                match = log_pattern.search(line)
                if match:
                    attackers[match.group(1)] += 1
        results = [{"ip": ip, "hits": count} for ip, count in attackers.most_common(10)]
        print(json.dumps(results))
    except Exception as e:
        print(json.dumps({"error": str(e)}))

def dump_tokens(file_path):
    """Exports Rspamd Bayesian tokens to a portable file."""
    if not check_root():
        sys.exit("ERROR: Root privileges required for token dump.")
    try:
        # rspamadm uses its own logic to find the database and dump weights
        with open(file_path, "w") as f:
            subprocess.run(["rspamadm", "bayes_dump"], stdout=f, check=True)
        return "SUCCESS: Tokens dumped to " + file_path
    except Exception as e:
        return "ERROR: Token dump failed: " + str(e)

def load_tokens(file_path):
    """Imports Rspamd Bayesian tokens from a file into the local engine."""
    if not check_root():
        sys.exit("ERROR: Root privileges required for token load.")
    if not os.path.exists(file_path):
        return "ERROR: Token file not found: " + file_path
    try:
        with open(file_path, "r") as f:
            subprocess.run(["rspamadm", "bayes_load"], stdin=f, check=True)
        return "SUCCESS: Tokens loaded from " + file_path
    except Exception as e:
        return "ERROR: Token load failed: " + str(e)

def train_rspamd(data_block, is_spam=True):
    """Manual training: Feeds log blocks to Rspamd's Bayesian engine."""
    action = "learn_spam" if is_spam else "learn_ham"
    trusted = get_internal_identities()
    
    # Identify IP in data block to pass as source context
    ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', data_block)
    cmd = ['rspamc', action]
    
    if ip_match:
        source_ip = ip_match.group(1)
        # Gatekeeper: If the training data is about a trusted IP, we skip learning it as spam
        if source_ip in trusted and is_spam:
            return "SKIP: Refusing to train internal IP " + source_ip + " as spam."
        cmd.extend(['--ip', source_ip])

    try:
        process = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = process.communicate(input=data_block)
        return "SUCCESS: Trained Rspamd."
    except Exception as e:
        return "ERROR: Training failed: " + str(e)

def spot_check_jails():
    """
    Core Logic: Scans last 20 lines of ALL jail-related logs and checks them
    against Rspamd's heuristic engine. Bans if score exceeds threshold.
    """
    ensure_fail2ban_whitelist()
    trusted = get_internal_identities()
    
    jails = get_active_jails()
    log_files = set()
    for jail in jails:
        paths = get_jail_log_paths(jail)
        for p in paths: log_files.add(p)

    results = []
    ip_pattern = re.compile(r'(\d+\.\d+\.\d+\.\d+)')

    for log_path in log_files:
        if not os.path.exists(log_path): continue
        try:
            with open(log_path, 'r') as f:
                lines = f.readlines()[-20:]
                for line in lines:
                    ip_match = ip_pattern.search(line)
                    if ip_match:
                        ip = ip_match.group(1)
                        # Gatekeeper: Skip Rspamd check if the IP is internal/whitelisted
                        if ip in trusted:
                            continue

                        # Check against Rspamd, passing the source IP for context
                        proc = subprocess.Popen(['rspamc', '--ip', ip, 'check'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                        stdout, _ = proc.communicate(input=line)
                        
                        # Parse Rspamd result
                        if "action: reject" in stdout or "action: add header" in stdout:
                            # Default to recidive for spot-check bans
                            ban_ip_manually("recidive", ip)
                            results.append("Banned " + ip + " via Rspamd Heuristics")
        except:
            continue
    print(json.dumps(results))

def main():
    parser = argparse.ArgumentParser(description="Fail2Ban & Rspamd Intelligence Bridge")
    parser.add_argument("--action", choices=["sync", "ban", "unban", "reset", "list-jails", "analyze-logs", "train", "spot-check", "dump-tokens", "load-tokens"], default="sync")
    parser.add_argument("--ip", help="IP address")
    parser.add_argument("--jail", help="Jail name", default="recidive")
    parser.add_argument("--data", help="Data block or file path for training/tokens")

    args = parser.parse_args()

    if args.action == "sync":
        sync_firewall_status()
    elif args.action == "ban":
        if not args.ip: sys.exit("Error: --ip required")
        ban_ip_manually(args.jail, args.ip)
    elif args.action == "unban":
        if not args.ip: sys.exit("Error: --ip required")
        unban_ip_manually(args.ip)
    elif args.action == "reset":
        reset_all_jails()
    elif args.action == "list-jails":
        stream_jail_list()
    elif args.action == "analyze-logs":
        analyze_logs()
    elif args.action == "train":
        if not args.data: sys.exit("Error: --data required for training")
        print(train_rspamd(args.data))
    elif args.action == "spot-check":
        spot_check_jails()
    elif args.action == "dump-tokens":
        target = args.data if args.data else os.path.join(BASE_DIR, "rspamd_tokens.dump")
        print(dump_tokens(target))
    elif args.action == "load-tokens":
        if not args.data: sys.exit("Error: --data (path to dump file) required for loading")
        print(load_tokens(args.data))

if __name__ == "__main__":
    main()
