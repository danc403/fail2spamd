<?php
// Secure yur script with your preferred method.
//require_once(realpath($_SERVER['DOCUMENT_ROOT']) . '/auth.php');

/**
 * Module: fail2spamd.php
 * Author: DanC403
 * Description: High-logic Fail2Ban orchestrator. 
 * Includes: Sudo-Python bridge, AJAX list refreshing, DB Mirroring, 
 * Real-time Jail Discovery, Rspamd Bayesian Training, and Log Spot-Checking.
 * Accessibility: Role="region" for entry/exit cues; Aria-labels for record summaries.
 * Refined: Added stateless Ham (Healthy) traffic analysis and training.
 */

$current_dir = dirname(__FILE__);
$config_file = $current_dir . '/config.json';

if (!file_exists($config_file)) {
    die("Error: config.json not found.");
}

$config_raw = file_get_contents($config_file);
$config_data = json_decode($config_raw, true);
$db_conf = $config_data['mariadb'];

$db = new mysqli($db_conf['host'], $db_conf['user'], $db_conf['password'], $db_conf['database'], $db_conf['port']);
if ($db->connect_error) { die("DB Connection Failed"); }

$is_ajax = (isset($_SERVER['HTTP_X_REQUESTED_WITH']) && $_SERVER['HTTP_X_REQUESTED_WITH'] === 'XMLHttpRequest');
$python_path = "/usr/bin/python3";
$script_path = $current_dir . "/fail2spamd.py";

/**
 * AJAX ACTION ROUTING
 * All firewall mutations and training are handed off to the Python sync script via sudo.
 */
if ($is_ajax && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['firewall_action'])) {
    header('Content-Type: application/json');
    $action = $_POST['firewall_action'];
    
    $output = "";
    $command_run = "";

    if ($action === 'sync') {
        $command_run = "sudo " . $python_path . " " . $script_path . " --action sync";
        $output = shell_exec($command_run . " 2>&1");
    } 
    elseif ($action === 'ban' && !empty($_POST['ip'])) {
        $ip = escapeshellarg($_POST['ip']);
        $jail = escapeshellarg($_POST['jail']);
        $command_run = "sudo " . $python_path . " " . $script_path . " --action ban --ip " . $ip . " --jail " . $jail;
        $output = shell_exec($command_run . " 2>&1");
    } 
    elseif ($action === 'unban' && !empty($_POST['ip'])) {
        $ip = escapeshellarg($_POST['ip']);
        $command_run = "sudo " . $python_path . " " . $script_path . " --action unban --ip " . $ip;
        $output = shell_exec($command_run . " 2>&1");
    }
    elseif ($action === 'reset') {
        $command_run = "sudo " . $python_path . " " . $script_path . " --action reset";
        $output = shell_exec($command_run . " 2>&1");
    }
    elseif ($action === 'analyze_logs') {
        $command_run = "sudo " . $python_path . " " . $script_path . " --action analyze-logs";
        $json_out = shell_exec($command_run . " 2>&1");
        echo $json_out; 
        exit;
    }
    elseif ($action === 'analyze_ham') {
        $command_run = "sudo " . $python_path . " " . $script_path . " --action analyze-ham";
        $json_out = shell_exec($command_run . " 2>&1");
        echo $json_out; 
        exit;
    }
    elseif ($action === 'train' && !empty($_POST['data'])) {
        $data = escapeshellarg($_POST['data']);
        $mode = (isset($_POST['mode']) && $_POST['mode'] === 'ham') ? '--mode ham' : '--mode spam';
        $command_run = "sudo " . $python_path . " " . $script_path . " --action train --data " . $data . " " . $mode;
        $output = shell_exec($command_run . " 2>&1");
    }
elseif ($action === 'dump_intelligence') {
        // Execute the dump via the Python bridge and return raw data to the browser
        $command_run = "sudo " . $python_path . " " . $script_path . " --action dump-tokens";
        $output = shell_exec($command_run . " 2>&1");
        
        echo json_encode(['command' => $command_run, 'data' => $output, 'success' => true]);
        exit;
    }
    elseif ($action === 'load_intelligence' && isset($_FILES['intel_file'])) {
        $tmp_file = $_FILES['intel_file']['tmp_name'];
        $dest_file = "/tmp/intel_import.dump";
        
        if (move_uploaded_file($tmp_file, $dest_file)) {
            // Pass the temporary file path to Python for rspamadm processing
            $command_run = "sudo " . $python_path . " " . $script_path . " --action load-tokens --data " . escapeshellarg($dest_file);
            $output = shell_exec($command_run . " 2>&1");
            
            echo json_encode(['command' => $command_run, 'output' => trim($output), 'success' => true]);
        } else {
            echo json_encode(['success' => false, 'output' => 'File upload failed.']);
        }
        exit;
    }
    elseif ($action === 'spot_check') {
        $command_run = "sudo " . $python_path . " " . $script_path . " --action spot-check";
        $output = shell_exec($command_run . " 2>&1");
    }

    echo json_encode(['command' => $command_run, 'output' => trim($output), 'success' => true]);
    exit;
}

// AJAX list refresh logic
if ($is_ajax && isset($_GET['refresh_list'])) {
    renderBanList($db, $_GET['search'] ?? "");
    exit;
}

/**
 * Ban List Renderer
 */
function renderBanList($db, $search = "") {
    $sql = "SELECT id, ip_address, jail_name, created_at FROM firewall_bans";
    if (!empty($search)) {
        $sql .= " WHERE ip_address LIKE '%" . $db->real_escape_string($search) . "%'";
    }
    $sql .= " ORDER BY created_at DESC";
    $res = $db->query($sql);

    if ($res && $res->num_rows > 0) {
        while ($ban = $res->fetch_assoc()) {
            $summary = "Attacker " . $ban['ip_address'] . " in " . $ban['jail_name'] . " jail, found at " . $ban['created_at'];
            echo '<li class="record-item" role="listitem" aria-label="' . htmlspecialchars($summary) . '">
                <div class="record-grid">
                    <div class="record-field">
                        <strong>' . htmlspecialchars($ban['ip_address']) . '</strong>
                    </div>
                    <div class="record-field">' . htmlspecialchars($ban['jail_name']) . '</div>
                    <div class="record-field">' . htmlspecialchars($ban['created_at']) . '</div>
                    <div class="record-field">
                        <form onsubmit="return handleFirewallAction(event);">
                            <input type="hidden" name="firewall_action" value="unban">
                            <input type="hidden" name="ip" value="' . htmlspecialchars($ban['ip_address']) . '">
                            <button type="submit" class="btn-success" aria-label="Pardon ' . htmlspecialchars($ban['ip_address']) . '" style="width:100%;">Pardon</button>
                        </form>
                    </div>
                </div>
            </li>';
        }
    } else {
        echo '<li class="record-item" style="text-align:center;">Mirror database is currently empty.</li>';
    }
}

function getEnabledJails($python_path, $script_path) {
    $cmd = "sudo " . $python_path . " " . $script_path . " --action list-jails";
    $raw = shell_exec($cmd);
    $data = json_decode($raw, true);
    return (is_array($data)) ? $data : ['recidive', 'sshd'];
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Firewall Management | iDragonfly</title>
    <style>
        :root { --primary: #007bff; --danger: #dc3545; --success: #28a745; --dark: #222; --light: #f4f4f4; --ham: #17a2b8; }
        body { font-family: sans-serif; padding: 20px; background: var(--light); color: #333; line-height: 1.5; }
        .container { max-width: 1200px; margin: auto; background: #fff; padding: 25px; border-radius: 8px; }
        header { border-bottom: 2px solid #eee; margin-bottom: 25px; padding-bottom: 10px; }
        .nav-bar { display: flex; gap: 10px; flex-wrap: wrap; }
        .nav-link { text-decoration: none; padding: 10px 15px; background: #6c757d; color: white; border-radius: 4px; font-weight: bold; }
        .nav-link.active { background: var(--primary); }
        .terminal-box { background: var(--dark); color: #fff; padding: 20px; border-radius: 6px; }
        pre { background: #000; color: #00ff00; padding: 15px; overflow-x: auto; font-family: monospace; white-space: pre-wrap; margin: 0; border: 1px solid #444; }
        section { margin-bottom: 30px; padding: 20px; border: 1px solid #ddd; border-radius: 8px; }
        h2 { margin-top: 0; font-size: 1.3rem; border-bottom: 1px solid #eee; padding-bottom: 10px; margin-bottom: 20px; }
        .flex-row { display: flex; gap: 15px; align-items: flex-end; flex-wrap: wrap; }
        .record-list { list-style: none; padding: 0; margin: 0; }
        .record-item { background: #fff; border: 1px solid #eee; margin-bottom: 10px; padding: 15px; border-radius: 6px; }
        .record-grid { display: grid; grid-template-columns: 2fr 1fr 1.5fr 1fr; gap: 15px; align-items: center; }
        button { padding: 12px 20px; cursor: pointer; border-radius: 4px; border: none; font-weight: bold; transition: opacity 0.2s; }
        .btn-primary { background: var(--primary); color: white; }
        .btn-danger { background: var(--danger); color: white; }
        .btn-success { background: var(--success); color: white; }
        .btn-ham { background: var(--ham); color: white; }
        .btn-link { background: none; border: none; color: var(--primary); padding: 0; font-size: 0.7rem; text-decoration: underline; cursor: pointer; }
        .raw-log-block { display: none; margin-top: 10px; padding: 10px; background: #f9f9f9; border-left: 3px solid var(--primary); font-family: monospace; font-size: 0.8rem; word-break: break-all; }
        input[type="text"], select { width: 100%; padding: 12px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        @media (max-width: 768px) { .record-grid { grid-template-columns: 1fr; } }
    </style>
    <script>
    function refreshBanList() {
        const s = document.getElementById('search-input').value;
        fetch(window.location.href + '?refresh_list=1&search=' + encodeURIComponent(s), {
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        }).then(r => r.text()).then(h => { 
            document.getElementById('ban-list-container').innerHTML = h; 
        });
    }

    function handleFirewallAction(e) {
        if (e && e.preventDefault) e.preventDefault();
        const f = new FormData(e.target);
        const o = document.getElementById('output-display');
        o.textContent = "Accessing Backend Socket...";
        fetch(window.location.href, { 
            method: 'POST', 
            body: f, 
            headers: { 'X-Requested-With': 'XMLHttpRequest' } 
        })
        .then(r => r.json()).then(d => { 
            o.textContent = d.output || "Success: Command acknowledged by kernel."; 
            refreshBanList(); 
        })
        .catch(err => { o.textContent = "Critical Error: " + err.message; });
        return false;
    }

    function toggleRaw(id, prefix = 'spam') {
        const el = document.getElementById('raw-' + prefix + '-' + id);
        const current = el.style.display;
        el.style.display = (current === 'block') ? 'none' : 'block';
    }

    function analyzeAttackLogs() {
        const o = document.getElementById('output-display');
        const list = document.getElementById('attack-list');
        o.textContent = "Parsing logs using jail-to-path mapping...";
        list.innerHTML = "<li>Analyzing...</li>";

        const f = new FormData();
        f.append('firewall_action', 'analyze_logs');

        fetch(window.location.href, { 
            method: 'POST', 
            body: f, 
            headers: { 'X-Requested-With': 'XMLHttpRequest' } 
        })
        .then(r => r.json()).then(data => {
            o.textContent = "Analysis complete. Viewing top offenders tagged by origin jail.";
            list.innerHTML = "";
            if (data.length === 0) {
                list.innerHTML = "<li>No significant path attacks detected.</li>";
            } else {
                data.forEach((item, index) => {
                    const li = document.createElement('li');
                    li.className = "record-item";
                    li.setAttribute('role', 'listitem');
                    const ariaSummary = "Forensic Record: IP " + item.ip + ". Request: " + item.request + ". Hits: " + item.hits + ". Jail: " + item.jail;
                    li.setAttribute('aria-label', ariaSummary);
                    
                    li.innerHTML = `
                        <div class="record-grid">
                            <div class="record-field">
                                <strong>${item.ip}</strong><br>
                                <code style="color:#666; font-size: 0.8rem;">${item.request}</code><br>
                                <button type="button" class="btn-link" onclick="toggleRaw(${index}, 'spam')">[Toggle Raw Log]</button>
                            </div>
                            <div class="record-field"><strong>${item.hits}</strong> Hits (${item.jail})</div>
                            <div class="record-field">
                                <button type="button" class="btn-success" style="width:100%;" 
                                        onclick="trainRspamd('${item.ip}', this, 'spam')" 
                                        data-raw="${item.raw.replace(/"/g, '&quot;')}"
                                        aria-label="Train Bayesian filter for ${item.ip}">Train Spam</button>
                            </div>
                            <div class="record-field">
                                <button type="button" class="btn-primary" style="width:100%;" onclick="quickFillBan('${item.ip}', '${item.jail}')" aria-label="Prepare Ban for ${item.ip} in ${item.jail}">Lockdown</button>
                            </div>
                        </div>
                        <div id="raw-spam-${index}" class="raw-log-block">${item.raw}</div>
                    `;
                    list.appendChild(li);
                });
            }
        });
    }

    function analyzeHealthyTraffic() {
        const o = document.getElementById('output-display');
        const list = document.getElementById('ham-list');
        o.textContent = "Discovering real-time successful interactions (Status 200/301)...";
        list.innerHTML = "<li>Analyzing...</li>";

        const f = new FormData();
        f.append('firewall_action', 'analyze_ham');

        fetch(window.location.href, { 
            method: 'POST', 
            body: f, 
            headers: { 'X-Requested-With': 'XMLHttpRequest' } 
        })
        .then(r => r.json()).then(data => {
            o.textContent = "Healthy traffic discovery complete.";
            list.innerHTML = "";
            if (data.length === 0) {
                list.innerHTML = "<li>No recent healthy traffic found.</li>";
            } else {
                data.forEach((item, index) => {
                    const li = document.createElement('li');
                    li.className = "record-item";
                    li.setAttribute('role', 'listitem');
                    const ariaSummary = "Healthy Record: IP " + item.ip + ". Request: " + item.request + ". Hits: " + item.hits;
                    li.setAttribute('aria-label', ariaSummary);
                    
                    li.innerHTML = `
                        <div class="record-grid">
                            <div class="record-field">
                                <strong>${item.ip}</strong><br>
                                <code style="color:#28a745; font-size: 0.8rem;">${item.request}</code><br>
                                <button type="button" class="btn-link" onclick="toggleRaw(${index}, 'ham')">[Toggle Raw Log]</button>
                            </div>
                            <div class="record-field"><strong>${item.hits}</strong> Successes</div>
                            <div class="record-field">
                                <button type="button" class="btn-ham" style="width:100%;" 
                                        onclick="trainRspamd('${item.ip}', this, 'ham')" 
                                        data-raw="${item.raw.replace(/"/g, '&quot;')}"
                                        aria-label="Train Bayesian ham for ${item.ip}">Train Ham</button>
                            </div>
                            <div class="record-field">
                                <span style="color:#28a745; font-weight:bold; font-size:0.8rem;">Verified Safe</span>
                            </div>
                        </div>
                        <div id="raw-ham-${index}" class="raw-log-block">${item.raw}</div>
                    `;
                    list.appendChild(li);
                });
            }
        });
    }

    function trainRspamd(ip, btnElement, mode = 'spam') {
        const o = document.getElementById('output-display');
        const rawData = btnElement.getAttribute('data-raw');
        
        o.textContent = "Training Rspamd (" + mode.toUpperCase() + ") for IP: " + ip;
        const f = new FormData();
        f.append('firewall_action', 'train');
        f.append('data', rawData); 
        f.append('mode', mode);

        fetch(window.location.href, { 
            method: 'POST', 
            body: f, 
            headers: { 'X-Requested-With': 'XMLHttpRequest' } 
        })
        .then(r => r.json()).then(d => { 
            o.textContent = d.output || "Training submission successful."; 
        })
        .catch(err => { o.textContent = "Training failed: " + err.message; });
    }

    function quickFillBan(ip, jail) {
        document.getElementById('ip-input').value = ip;
        document.getElementById('jail-select').value = jail;
        document.getElementById('ip-input').focus();
        document.getElementById('output-display').textContent = "IP " + ip + " mapped to jail: " + jail;
    }

    function runSpotCheck() {
        const o = document.getElementById('output-display');
        o.textContent = "Initiating multi-log spot check via Rspamd...";
        const f = new FormData();
        f.append('firewall_action', 'spot_check');

        fetch(window.location.href, { 
            method: 'POST', 
            body: f, 
            headers: { 'X-Requested-With': 'XMLHttpRequest' } 
        })
        .then(r => r.json()).then(d => { 
            o.textContent = d.output || "Spot check complete. No new bans issued.";
            refreshBanList();
        });
    }
function downloadIntelligence() {
        const o = document.getElementById('output-display');
        o.textContent = "Generating Bayesian Intelligence Dump...";
        const f = new FormData();
        f.append('firewall_action', 'dump_intelligence');

        fetch(window.location.href, { 
            method: 'POST', 
            body: f, 
            headers: { 'X-Requested-With': 'XMLHttpRequest' } 
        })
        .then(r => r.json()).then(d => {
            if (d.success) {
                const blob = new Blob([d.data], { type: 'text/plain' });
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = 'rspamd_intelligence_' + new Date().toISOString().slice(0,10) + '.dump';
                document.body.appendChild(a);
                a.click();
                window.URL.revokeObjectURL(url);
                o.textContent = "Intelligence dump generated and downloaded successfully.";
            }
        });
    }

    function uploadIntelligence() {
        const fileInput = document.getElementById('intel-upload-input');
        if (fileInput.files.length === 0) return alert("Please select a .dump file first.");
        
        const o = document.getElementById('output-display');
        o.textContent = "Uploading and injecting intelligence into Redis...";
        
        const f = new FormData();
        f.append('firewall_action', 'load_intelligence');
        f.append('intel_file', fileInput.files[0]);

        fetch(window.location.href, { 
            method: 'POST', 
            body: f, 
            headers: { 'X-Requested-With': 'XMLHttpRequest' } 
        })
        .then(r => r.json()).then(d => {
            o.textContent = d.output || "Intelligence loaded successfully.";
            fileInput.value = "";
        });
    }

    </script>
</head>
<body>

<div class="container" role="main">
    <header>
        <h1>iDragonfly Network Security</h1>
        <nav class="nav-bar" aria-label="Main Navigation">
            <a href="manage.php" class="nav-link">Home</a>
            <a href="manage_vmail.php" class="nav-link">VMail</a>
            <a href="manage_firewall.php" class="nav-link active">Firewall</a>
            <a href="manage_rspam.php" class="nav-link">Rspamd</a>
            <a href="audit.php" class="nav-link">Audit log</a>
        </nav>
    </header>

    <section role="region" aria-label="Fail2Ban Status Console">
        <h2>Kernel Console</h2>
        <div class="terminal-box">
            <pre id="output-display" aria-live="polite">Awaiting instructions...</pre>
            <div class="flex-row" style="margin-top:15px;">
<button type="button" class="btn-primary" onclick="downloadIntelligence()">Export Intel</button>
                <div style="display:inline-block; position:relative;">
                    <input type="file" id="intel-upload-input" style="display:none;" onchange="uploadIntelligence()">
                    <button type="button" class="btn-success" onclick="document.getElementById('intel-upload-input').click()">Import Intel</button>
                </div>

                <form onsubmit="return handleFirewallAction(event);">
                    <input type="hidden" name="firewall_action" value="sync">
                    <button type="submit" class="btn-primary">Sync Active Jails</button>
                </form>
                <button type="button" class="btn-success" onclick="runSpotCheck()">Heuristic Spot Check</button>
                <button type="button" class="btn-primary" onclick="analyzeAttackLogs()">Analyze Offender Logs</button>
                <button type="button" class="btn-ham" onclick="analyzeHealthyTraffic()">Analyze Healthy Traffic</button>
                <form onsubmit="if(confirm('Purge all firewall bans?')) return handleFirewallAction(event);">
                    <input type="hidden" name="firewall_action" value="reset">
                    <button type="submit" class="btn-danger">Flush All Bans</button>
                </form>
            </div>
        </div>
    </section>

    <section role="region" aria-label="Top Path Attackers Discovery">
        <h2>Top Detected Offenders (Log Forensics)</h2>
        <p style="font-size: 0.85rem; color: #666;">Parsing recent attempts using mapping dictionary to assign jail origin.</p>
        <ul id="attack-list" class="record-list" aria-live="polite">
            <li class="record-item" style="text-align:center;">Run "Analyze Offender Logs" to populate forensic data.</li>
        </ul>
    </section>

    <section role="region" aria-label="Healthy Traffic Monitor">
        <h2>Healthy Traffic Monitor (Verified Ham)</h2>
        <p style="font-size: 0.85rem; color: #666;">Stateless analysis of 200/301/304 successful requests for Bayesian training.</p>
        <ul id="ham-list" class="record-list" aria-live="polite">
            <li class="record-item" style="text-align:center;">Run "Analyze Healthy Traffic" to view successful requests.</li>
        </ul>
    </section>

    <section role="region" aria-label="Manual IP Lockdown Entry">
        <h2>Manual IP Lockdown</h2>
        <form onsubmit="return handleFirewallAction(event);">
            <input type="hidden" name="firewall_action" value="ban">
            <div class="flex-row">
                <div style="flex: 2;">
                    <label for="ip-input" style="font-size:0.75rem; font-weight:bold; display:block; margin-bottom:5px;">Target IP</label>
                    <input type="text" id="ip-input" name="ip" placeholder="0.0.0.0" required>
                </div>
                <div style="flex: 1;">
                    <label for="jail-select" style="font-size:0.75rem; font-weight:bold; display:block; margin-bottom:5px;">Target Jail</label>
                    <select id="jail-select" name="jail">
                        <?php
                        $jails = getEnabledJails($python_path, $script_path);
                        foreach ($jails as $jail_name) {
                            echo '<option value="'.htmlspecialchars($jail_name).'">'.htmlspecialchars($jail_name).'</option>';
                        }
                        ?>
                    </select>
                </div>
                <button type="submit" class="btn-primary">Execute Ban</button>
            </div>
        </form>
    </section>

    <section role="region" aria-label="Active Ban Database Mirror">
        <h2>Active Ban Mirror</h2>
        <div style="margin-bottom: 20px;">
            <label for="search-input" style="font-size:0.75rem; font-weight:bold; display:block; margin-bottom:5px;">Live Filter</label>
            <input type="text" id="search-input" placeholder="Search IP addresses..." onkeyup="refreshBanList()">
        </div>
        <ul id="ban-list-container" class="record-list" aria-live="polite">
            <?php renderBanList($db); ?>
        </ul>
    </section>
</div>

<footer style="text-align:center; padding: 25px; color: #888; font-size: 0.9rem;">
    &copy; <?php echo date("Y"); ?> | iDragonfly.net Stack Management
</footer>

</body>
</html>
