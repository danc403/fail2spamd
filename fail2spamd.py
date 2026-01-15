#!/usr/bin/env python3

import os
import sys
import json
import pymysql
import subprocess
import re
import argparse
import socket
from collections import Counter
from datetime import datetime

"""
Module: fail2spamd.py
Author: DanC403
Description: Advanced Firewall bridge. Handles Fail2Ban sync, real-time jail 
discovery, Rspamd Bayesian training, and cross-jail log spot-checking.
Includes dynamic internal whitelisting and Bayesian token portability.
Refined: Implements dictionary-driven jail aggregation and stateless Ham analysis.
Updated: Integrated systemd-journald extraction for SSH/Dovecot forensics.
"""

# Base directory for configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")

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
    
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            trusted_ips.add(info[4][0])
    except:
        pass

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
    """
    Dynamic Forensic Aggregation (Spam Mode):
    Filters for 4xx errors or Auth failures.
    Includes Journald ingestion for SSH and Dovecot.
    """
    jails = get_active_jails()
    master_banned_set = set()
    master_log_paths = set()
    log_to_jail_map = {}
    trusted = get_internal_identities()
    
    today_stamp = datetime.now().strftime("%d/%b/%Y")
    syslog_date = datetime.now().strftime("%b %d")

    for jail in jails:
        bans = get_banned_ips(jail)
        for b in bans: master_banned_set.add(b)
        
        paths = get_jail_log_paths(jail)
        for p in paths:
            master_log_paths.add(p)
            log_to_jail_map[p] = jail
            if "error.log" in p:
                access_p = p.replace("error.log", "access.log")
                master_log_paths.add(access_p)
                log_to_jail_map[access_p] = jail
            elif "access.log" in p:
                error_p = p.replace("access.log", "error.log")
                master_log_paths.add(error_p)
                log_to_jail_map[error_p] = jail

    attackers = Counter()
    forensics_ui = {}
    forensics_raw = {}
    forensics_jail = {}
    
    access_pattern = re.compile(r'^(\d+\.\d+\.\d+\.\d+).*?\[(.*?)\].*?"(?:GET|POST|HEAD|DEBUG)\s+(.*?)\s+HTTP/.*?"\s+(40[0-5])')
    ssh_pattern = re.compile(r'Failed password for.*?from (\d+\.\d+\.\d+\.\d+)|Invalid user.*?from (\d+\.\d+\.\d+\.\d+)')
    auth_pattern = re.compile(r'(?:Authentication failed|password mismatch|auth failed).*?(\d+\.\d+\.\d+\.\d+)')

    # Step 1: Process Flat-File Logs (Nginx, Apache, Pure-FTPd)
    for log_path in master_log_paths:
        if not os.path.exists(log_path):
            continue
        try:
            with open(log_path, 'r') as f:
                lines = f.readlines()[-400:] 
                for line in lines:
                    ip = None
                    ui_context = ""
                    raw_line = line.strip()
                    
                    if "access.log" in log_path or "error.log" in log_path or "pure-ftpd" in log_path:
                        match = access_pattern.search(line)
                        if match and today_stamp in match.group(2):
                            ip = match.group(1)
                            ui_context = "4xx: " + match.group(3)
                        elif "pure-ftpd" in log_path:
                            # Direct check for FTP failures if the generic 4xx pattern missed it
                            auth_match = auth_pattern.search(line)
                            if auth_match:
                                ip = auth_match.group(1)
                                ui_context = "FTP Fail"
                    
                    if ip:
                        if ip not in master_banned_set and ip not in trusted:
                            attackers[ip] += 1
                            forensics_ui[ip] = ui_context
                            forensics_raw[ip] = raw_line
                            forensics_jail[ip] = log_to_jail_map.get(log_path, "recidive")
        except:
            continue

    # Step 2: Process Journald Logs (SSH, Dovecot)
    journal_units = {"sshd.service": "sshd", "dovecot.service": "dovecot"}
    for unit, jail_ref in journal_units.items():
        try:
            cmd = ["journalctl", "_SYSTEMD_UNIT=" + unit, "-n", "200", "--no-pager"]
            journal_out = subprocess.check_output(cmd, text=True)
            for line in journal_out.splitlines():
                ip = None
                ui_context = ""
                
                ssh_match = ssh_pattern.search(line)
                if ssh_match:
                    ip = ssh_match.group(1) if ssh_match.group(1) else ssh_match.group(2)
                    ui_context = "SSH Auth Fail"
                else:
                    auth_match = auth_pattern.search(line)
                    if auth_match:
                        ip = auth_match.group(1)
                        ui_context = unit.split('.')[0].capitalize() + " Auth Fail"

                if ip and ip not in master_banned_set and ip not in trusted:
                    attackers[ip] += 1
                    forensics_ui[ip] = ui_context
                    forensics_raw[ip] = line.strip()
                    forensics_jail[ip] = jail_ref
        except:
            continue

    results = []
    for ip, count in attackers.most_common(20):
        results.append({
            "ip": ip, 
            "hits": count, 
            "request": forensics_ui.get(ip, "N/A"),
            "jail": forensics_jail.get(ip, "recidive"),
            "raw": forensics_raw.get(ip, "")
        })
    print(json.dumps(results))

def analyze_ham():
    """
    Stateless Inverse Discovery:
    Filters for Status 200, 301, 304 (Verified Success) and valid SSH/Mail logins.
    Does not use the database; returns real-time truth as JSON.
    """
    jails = get_active_jails()
    master_log_paths = set()
    trusted = get_internal_identities()
    today_stamp = datetime.now().strftime("%d/%b/%Y")

    for jail in jails:
        paths = get_jail_log_paths(jail)
        for p in paths:
            if "access.log" in p:
                master_log_paths.add(p)

    ham_counter = Counter()
    ham_ui = {}
    ham_raw = {}
    
    # Pattern for Web Success
    ham_pattern = re.compile(r'^(\d+\.\d+\.\d+\.\d+).*?\[(.*?)\].*?"(?:GET|POST|HEAD)\s+(.*?)\s+HTTP/.*?"\s+(200|301|304)')
    # Patterns for Auth Success
    ssh_success = re.compile(r'Accepted password for.*?from (\d+\.\d+\.\d+\.\d+)')
    mail_success = re.compile(r'Login: user=.*?rip=(\d+\.\d+\.\d+\.\d+)')

    # Step 1: Flat File Ham (Web)
    for log_path in master_log_paths:
        if not os.path.exists(log_path):
            continue
        try:
            with open(log_path, 'r') as f:
                lines = f.readlines()[-600:]
                for line in lines:
                    match = ham_pattern.search(line)
                    if match and today_stamp in match.group(2):
                        ip = match.group(1)
                        path = match.group(3)
                        status = match.group(4)
                        raw_line = line.strip()
                        key = ip + "|" + path
                        ham_counter[key] += 1
                        ham_ui[key] = "Status " + status + ": " + path
                        ham_raw[key] = raw_line
        except:
            continue

    # Step 2: Journald Ham (SSH/Mail)
    journal_units = ["sshd.service", "dovecot.service"]
    for unit in journal_units:
        try:
            cmd = ["journalctl", "_SYSTEMD_UNIT=" + unit, "-n", "200", "--no-pager"]
            journal_out = subprocess.check_output(cmd, text=True)
            for line in journal_out.splitlines():
                ip = None
                
                s_match = ssh_success.search(line)
                m_match = mail_success.search(line)
                
                if s_match:
                    ip = s_match.group(1)
                    context = "SSH Login"
                elif m_match:
                    ip = m_match.group(1)
                    context = "Mail Login"
                else:
                    continue

                key = ip + "|" + context
                ham_counter[key] += 1
                ham_ui[key] = context
                ham_raw[key] = line.strip()
        except:
            continue

    results = []
    for key, count in ham_counter.most_common(20):
        ip = key.split("|")[0]
        results.append({
            "ip": ip,
            "hits": count,
            "request": ham_ui.get(key, "N/A"),
            "jail": "verified-safe",
            "raw": ham_raw.get(key, "")
        })
    print(json.dumps(results))

def dump_tokens(file_path):
    """Exports Rspamd Bayesian tokens to a portable file."""
    if not check_root():
        sys.exit("ERROR: Root privileges required for token dump.")
    try:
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
    
    ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', data_block)
    cmd = ['rspamc', action]
    
    if ip_match:
        source_ip = ip_match.group(1)
        if source_ip in trusted and is_spam:
            return "SKIP: Refusing to train internal IP " + source_ip + " as spam."
        cmd.extend(['--ip', source_ip])

    try:
        process = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = process.communicate(input=data_block)
        return "SUCCESS: Trained Rspamd (" + action + ")."
    except Exception as e:
        return "ERROR: Training failed: " + str(e)

def spot_check_jails():
    """Scans jail logs and checks against Rspamd. Bans if score exceeds threshold."""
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
                        if ip in trusted:
                            continue

                        proc = subprocess.Popen(['rspamc', '--ip', ip, 'check'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                        stdout, _ = proc.communicate(input=line)
                        
                        if "action: reject" in stdout or "action: add header" in stdout:
                            ban_ip_manually("recidive", ip)
                            results.append("Banned " + ip + " via Rspamd Heuristics")
        except:
            continue
    print(json.dumps(results))

def main():
    parser = argparse.ArgumentParser(description="Fail2Ban & Rspamd Intelligence Bridge")
    parser.add_argument("--action", choices=["sync", "ban", "unban", "reset", "list-jails", "analyze-logs", "analyze-ham", "train", "spot-check", "dump-tokens", "load-tokens"], default="sync")
    parser.add_argument("--ip", help="IP address")
    parser.add_argument("--jail", help="Jail name", default="recidive")
    parser.add_argument("--data", help="Data block or file path for training/tokens")
    parser.add_argument("--mode", choices=["spam", "ham"], default="spam", help="Training mode")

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
    elif args.action == "analyze-ham":
        analyze_ham()
    elif args.action == "train":
        if not args.data: sys.exit("Error: --data required for training")
        is_spam_bool = (args.mode == "spam")
        print(train_rspamd(args.data, is_spam=is_spam_bool))
    elif args.action == "spot-check":
        spot_check_jails()
# Add these actions to your existing action switch in gupb.py

    elif args.action == "dump-tokens":
        # Dumps the entire Redis Bayesian database to stdout for PHP to capture
        try:
            # We use statistics_dump as it is the 2026 standard for Redis-based Bayes
            result = subprocess.run(['rspamadm', 'statistics_dump', '--symbol', 'BAYES_SPAM'], capture_output=True, text=True)
            ham_result = subprocess.run(['rspamadm', 'statistics_dump', '--symbol', 'BAYES_HAM'], capture_output=True, text=True)
            print(result.stdout)
            print("---HAM_BOUNDARY---")
            print(ham_result.stdout)
        except Exception as e:
            print(f"Error: {str(e)}")

    elif args.action == "load-tokens":
        # Loads tokens from a file provided by PHP
        if args.data:
            try:
                # We assume the data is split into two files or handled by the loader
                # This triggers the internal Rspamd re-indexing for Redis
                subprocess.run(['rspamadm', 'statistics_load', '--symbol', 'BAYES_SPAM', '-f', args.data], check=True)
                print("Successfully loaded intelligence tokens into Redis.")
            except Exception as e:
                print(f"Load Error: {str(e)}")

if __name__ == "__main__":
    main()
