# Setup Guide

This guide covers (1) cloning the repository, (2) preparing a lab host — Linux/Kali (2A), native Windows 11 (2B), or the optional WSL2 Ubuntu alternative (2C), (3) verifying Suricata, (4) running tests, scenarios, evaluation, charts and Sigma export, (5) environment overrides, and (6) troubleshooting. A short appendix records the author's original lab setup.

The Python detection engine, the mock agent and the unit tests are pure standard library and run on both Linux and Windows with plain Python 3.11+. Only the live scenario runner needs Suricata plus a capture tool (`tcpdump` on Linux, Wireshark's `dumpcap.exe` on Windows), and only `scripts/make_charts.py` needs numpy and matplotlib.

## 1. Clone the repository

The repository is hosted as a **private** GitHub repository named `artex-defence`.

- Collaborators must be added to the repository by its owner before they can clone it.
- Authenticate with the GitHub CLI (`gh auth login`) or use a GitHub personal access token (PAT) with read access to the repository when Git prompts for a password.

Linux (and WSL2):

```bash
git clone https://github.com/<your-user>/artex-defence.git
cd artex-defence
```

Windows (PowerShell):

```powershell
git clone https://github.com/<your-user>/artex-defence.git
cd artex-defence
```

All commands in this guide run **from the repository root**. `.gitattributes` sets `* text=auto eol=lf` (with PNG, pcap, JPG and GIF marked binary), so shell scripts and Python files are checked out with LF line endings on Windows too.

## 2A. Linux / Kali lab setup

The lab is a Kali Linux host (VM or bare metal), user `kali` in the recorded run, with the repository checked out locally.

### Packages

```bash
sudo apt-get update
sudo apt-get install -y suricata tcpdump python3 python3-numpy python3-matplotlib
```

| Package | Needed for | Notes |
|---|---|---|
| `python3` | engine, mock agent, runner, tests | 3.11 or newer; standard library only |
| `suricata` | offline replay of the captured pcap to EVE JSON | lab validated with Suricata 8.0.8 |
| `tcpdump` | capture loopback traffic (`-i lo`) | needs `CAP_NET_RAW` / root |
| `python3-numpy`, `python3-matplotlib` | `scripts/make_charts.py` only | the engine itself does not import them |

### Passwordless sudo

The runner invokes `tcpdump` and `suricata` through `sudo -n` (or runs them directly when invoked as root), so the lab user needs passwordless sudo for those commands. Either the broad lab rule:

```bash
echo 'kali ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/90-artex-lab
sudo chmod 440 /etc/sudoers.d/90-artex-lab
```

or a narrower rule limited to the two binaries:

```bash
echo 'kali ALL=(root) NOPASSWD: /usr/bin/tcpdump, /usr/sbin/suricata, /usr/bin/suricata' | sudo tee /etc/sudoers.d/90-artex-lab
sudo chmod 440 /etc/sudoers.d/90-artex-lab
```

Verify with `sudo -n true; echo $?` (0 means passwordless sudo works).

### Helper script

The repository includes `scripts/setup_lab.sh`, which performs the package installation and sudoers step for you. Run it from the repository root:

```bash
sudo bash scripts/setup_lab.sh
```

### Suricata configuration

On Linux the runner uses the Debian/Kali default configuration `/etc/suricata/suricata.yaml` (which has `eve.json` enabled) and replaces the rule set with `config/suricata/lab.rules` via `-S`. No edit to `/etc/suricata/suricata.yaml` is required for the lab rules. `config/suricata/lab.yaml` is a minimal Suricata 8 configuration kept in the repo for reference; the runner does not use it. A different config path can be supplied with `ARTEX_SURICATA_CONF` (section 5).

### Preflight check

From the repository root:

```bash
python3 -m scripts.run_scenarios --check
```

The check prints the platform, Python version, capture tool (`tcpdump`), capture interface, Suricata, Suricata config, sudo status and numpy/matplotlib availability. It exits 0 if the lab is ready and 1 otherwise.

## 2B. Windows 11 setup

The scenario runner works natively on Windows 11. It captures the Npcap loopback adapter with Wireshark's `dumpcap.exe` and replays the pcap with Suricata for Windows (`suricata.exe`). Run the runner from an **elevated PowerShell** (Run as administrator), because `dumpcap.exe` needs elevated privileges to capture.

### Prerequisites

| Component | Install | Notes |
|---|---|---|
| Python 3.11+ | `winget install -e --id Python.Python.3.12` or python.org | check with `py -3 --version`; the engine, mock agent and tests are stdlib-only |
| Suricata for Windows | `winget install -e --id OISF.Suricata` | provides `suricata.exe` and a default `suricata.yaml` |
| Wireshark (includes Npcap) | `winget install -e --id WiresharkFoundation.Wireshark` | accept the Npcap installer during setup; Npcap provides the loopback capture adapter |
| Optional: chart dependencies | `py -3 -m pip install -r requirements-charts.txt` | numpy and matplotlib, only for `scripts/make_charts.py` |

`requirements-charts.txt` installs `numpy>=1.24` and `matplotlib>=3.7`. The engine itself does not import them.

### Helper script

From an elevated PowerShell in the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1
```

The helper checks (and where possible installs via winget) the prerequisites and runs the preflight check.

### Preflight check

From an elevated PowerShell in the repository root:

```powershell
py -3 -m scripts.run_scenarios --check
```

The check prints the platform, Python version, capture tool (`dumpcap.exe`), capture interface (the Npcap loopback adapter on Windows), Suricata (`suricata.exe`), Suricata config, sudo status (only relevant on Linux) and numpy/matplotlib availability. It exits 0 if the lab is ready and 1 otherwise. If a tool is installed in a non-default location, point the runner at it with `ARTEX_DUMPCAP`, `ARTEX_SURICATA`, `ARTEX_SURICATA_CONF` or `ARTEX_CAPTURE_IFACE` (section 5).

## 2C. Optional alternative: WSL2 Ubuntu

Instead of a native Windows setup or a separate Kali VM, you can run the Linux steps in an Ubuntu distribution under WSL2:

```powershell
wsl --install -d Ubuntu
```

Inside the Ubuntu shell, clone the repository and follow section 2A (packages, sudoers or `sudo bash scripts/setup_lab.sh`, `--check`). Run the mock agent, the capture and the runner all inside the same WSL2 distribution: the WSL2 loopback interface is separate from the Windows host's loopback, and the Linux capture and Suricata steps rely on WSL2's own `lo` interface and `sudo`.

## 3. Verify Suricata

### Linux

Any small pcap works. For example, after a first scenario run (`evidence/S1_benign/raw/capture.pcap` exists), or create one with tcpdump:

```bash
sudo -n tcpdump -i lo -w /tmp/test.pcap -c 20 tcp &
curl -s http://127.0.0.1:8080/ >/dev/null || true
sudo -n pkill -INT tcpdump || true
```

Replay it:

```bash
mkdir -p /tmp/suri-out
sudo -n suricata -c /etc/suricata/suricata.yaml -S config/suricata/lab.rules -r /tmp/test.pcap -l /tmp/suri-out -k none
ls /tmp/suri-out/eve.json
```

### Windows 11

In an elevated PowerShell, after a first scenario run (`evidence\S1_benign\raw\capture.pcap` exists), or using `dumpcap.exe` on the Npcap loopback adapter to create a test capture:

```powershell
New-Item -ItemType Directory -Force $env:TEMP\suri-out | Out-Null
& "C:\Program Files\Suricata\suricata.exe" -c "C:\Program Files\Suricata\suricata.yaml" -S config\suricata\lab.rules -r evidence\S1_benign\raw\capture.pcap -l $env:TEMP\suri-out -k none
Test-Path $env:TEMP\suri-out\eve.json
```

If Suricata is installed elsewhere, use the actual path to `suricata.exe` and `suricata.yaml` (or set `ARTEX_SURICATA` and `ARTEX_SURICATA_CONF`).

Checks:

- `-r <pcap>` reads the capture offline; `-l <dir>` is the log directory where `eve.json` and `suricata.log` are written.
- `-S config/suricata/lab.rules` loads only the lab rules (SIDs 2026001-2026020).
- `-k none` disables checksum validation, which is needed for loopback captures where checksum offload leaves invalid checksums.
- Look for `"event_type": "flow"` lines in `eve.json` and, for an S3 capture, `alert` events with `signature_id` 2026001-2026003.

## 4. Run the pipeline

All commands run from the repository root. Use `python3` on Linux and `py -3` (or `python`, if it points to Python 3.11+) on Windows.

| Step | Linux | Windows (PowerShell) |
|---|---|---|
| Unit tests | `python3 -m unittest discover -s tests -v` | `py -3 -m unittest discover -s tests -v` |
| Preflight check | `python3 -m scripts.run_scenarios --check` | `py -3 -m scripts.run_scenarios --check` |
| All scenarios S1-S8 | `python3 -m scripts.run_scenarios --evidence evidence` | `py -3 -m scripts.run_scenarios --evidence evidence` |
| Subset (comma-separated) | `python3 -m scripts.run_scenarios --scenarios S3_artex_ua_scan,S4_spoofed_ua --evidence evidence` | `py -3 -m scripts.run_scenarios --scenarios S3_artex_ua_scan,S4_spoofed_ua --evidence evidence` |
| Combined + ablation evaluation | `python3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json` | `py -3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json` |
| Charts | `python3 -m scripts.make_charts` | `py -3 -m scripts.make_charts` |
| Sigma rule export (9 YAML files) | `python3 -m engine sigma -o config/sigma` | `py -3 -m engine sigma -o config/sigma` |
| Engine on one evidence folder | `python3 -m engine analyse -i evidence/S6_full_chain/raw -o evidence/S6_full_chain/report --scenario S6_full_chain` | `py -3 -m engine analyse -i evidence\S6_full_chain\raw -o evidence\S6_full_chain\report --scenario S6_full_chain` |
| Engine, signature layer only | `python3 -m engine analyse -i evidence/S4_spoofed_ua/raw/eve.json -o /tmp/s4-sig-only --layers signature` | `py -3 -m engine analyse -i evidence\S4_spoofed_ua\raw\eve.json -o $env:TEMP\s4-sig-only --layers signature` |
| Engine, behavioural layer only | `python3 -m engine analyse -i evidence/S4_spoofed_ua/raw/eve.json -o /tmp/s4-beh-only --layers behavioural` | `py -3 -m engine analyse -i evidence\S4_spoofed_ua\raw\eve.json -o $env:TEMP\s4-beh-only --layers behavioural` |

Expected for the unit tests: 111 tests pass across the original 6 test modules in `tests/` (`Ran 111 tests ... OK`; about 3.5 s on the Windows host, under 1 s on the Kali VM), plus the tests in `tests/test_runner_platform.py` added by the platform-support change. The unit tests do not need Suricata, tcpdump, dumpcap or root.

Notes:

- `python -m scripts.run_scenarios` deletes and recreates `evidence/<scenario>/` for each scenario it runs, and overwrites `evidence/run_results.json` with results for the scenarios run in that invocation. Run all scenarios in one invocation before evaluating.
- S7 and S8 take about 2.5 minutes and 32 seconds respectively because of their deliberate `time.sleep` pacing.
- `--config <cfg.json>` for `engine analyse` accepts a JSON object overriding any key in `engine.behaviour.DEFAULTS` (for example `{"window_s": 120, "scan_min_ports": 20, "host_ip_map": {"kali-lab": "127.0.0.1"}}`).
- `scripts/make_charts.py` is the chart generator described in `evidence/charts/README.md`. It reads `evidence/evaluation.json` and the per-scenario `evidence/<scenario>/report/alerts.json` and `incidents.json`, and writes `evidence/charts/{ablation,per_scenario_detection,time_to_detect,rule_activity,score_and_severity}.png`. Run it after `engine.evaluate` so the charts reflect the current evidence. It needs numpy and matplotlib (`python -m pip install -r requirements-charts.txt` on Windows, `sudo apt-get install -y python3-numpy python3-matplotlib` on Linux).
- `config/sigma/*.yml` are exported by `python -m engine sigma -o config/sigma` (9 YAML files) and are reference/portable exports; the runner never loads them. `config/sysmon/sysmonconfig.xml` is a reference Sysmon 15+ configuration for the optional Windows guest and is not used by the runner either; see `config/README.md`.

## 5. Environment overrides

The runner discovers tools automatically but can be overridden with environment variables:

| Variable | Platform | Purpose |
|---|---|---|
| `ARTEX_TCPDUMP` | Linux | Path to the `tcpdump` binary used for capture (default: `tcpdump` on `PATH`, invoked via `sudo -n`) |
| `ARTEX_SURICATA` | Linux, Windows | Path to the `suricata` / `suricata.exe` binary used for offline replay |
| `ARTEX_SURICATA_CONF` | Linux, Windows | Path to the Suricata configuration file (default on Linux: `/etc/suricata/suricata.yaml`; on Windows: the default `suricata.yaml` next to the installed `suricata.exe`) |
| `ARTEX_DUMPCAP` | Windows | Path to Wireshark's `dumpcap.exe` used for capture |
| `ARTEX_CAPTURE_IFACE` | Linux, Windows | Capture interface name passed to the capture tool (default on Linux: `lo`; on Windows: the Npcap loopback adapter discovered by the runner) |

Examples:

```bash
# Linux: non-default Suricata binary or config
ARTEX_SURICATA=/usr/local/bin/suricata ARTEX_SURICATA_CONF=/etc/suricata/suricata.yaml python3 -m scripts.run_scenarios --check
```

```powershell
# Windows: non-default Wireshark or Suricata install location
$env:ARTEX_DUMPCAP = "C:\Program Files\Wireshark\dumpcap.exe"
$env:ARTEX_SURICATA = "C:\Program Files\Suricata\suricata.exe"
py -3 -m scripts.run_scenarios --check
```

Run `--check` after setting an override to confirm the runner picks it up.

## 6. Troubleshooting

### Linux

| Symptom | Cause | Fix |
|---|---|---|
| `tcpdump: lo: You don't have permission to capture on that device` or `sudo: a password is required` | the runner calls `sudo -n tcpdump`; passwordless sudo is missing or the binary path differs | check `sudo -n true`; add the sudoers rule from section 2A; check `which tcpdump` matches the sudoers path, or set `ARTEX_TCPDUMP` |
| `capture.pcap` is empty or missing | tcpdump failed to start (permission, or `lo` down) | run `sudo -n tcpdump -i lo -c 1` manually; check `ip link show lo`; set `ARTEX_CAPTURE_IFACE` if the loopback interface has a different name |
| Suricata exits with `failed to load configuration` / cannot find `/etc/suricata/suricata.yaml` | Suricata not installed or config path differs | `sudo apt-get install -y suricata`; confirm `ls /etc/suricata/suricata.yaml`; set `ARTEX_SURICATA_CONF` to the actual config path |
| Suricata exits with rule errors or `No such file` for `lab.rules` | wrong working directory or malformed rule file | run from the repository root; `suricata -T -c /etc/suricata/suricata.yaml -S config/suricata/lab.rules` tests rule syntax |
| No `eve.json` after a scenario run | Suricata failed; the error is captured in `evidence/<scenario>/raw/suricata.log` | open `suricata.log` (the runner redirects Suricata stderr there); the runner also tries to rename `eve*.json` to `eve.json` if Suricata wrote it under another name |
| `eve.json` exists but has no `http` events | HTTP parser not enabled in `/etc/suricata/suricata.yaml` (`app-layer.protocols.http.enabled`) or traffic was not on port 8080 as expected | check `suricata.yaml`; confirm the mock server was listening on 127.0.0.1:8080 |
| `events=0` or no findings for S3/S6 | the raw folder only contains `c2.log`/`suricata.log`, or `-l` pointed at the wrong directory | check `evidence/<scenario>/raw/` contains `eve.json` and `access.log` |
| `python3 -m engine analyse` prints `events=N findings=0` for S4 in signature-only mode | expected: S4 uses a browser User-Agent, which the signature layer does not flag; use `--layers both` or `behavioural` | run the behavioural layer |
| `ModuleNotFoundError: No module named 'engine'` | command not run from the repository root | `cd` to the cloned `artex-defence` directory |
| `Address already in use` when starting a scenario | a previous `lab_server.py` or `c2_listener.py` is still bound to 8080 or 4444 | `pkill -f lab_server.py; pkill -f c2_listener.py` or `sudo ss -ltnp` (look for listeners on 8080 or 4444) |
| `ModuleNotFoundError: No module named 'matplotlib'` when making charts | chart packages not installed | `sudo apt-get install -y python3-numpy python3-matplotlib`, or `python3 -m pip install -r requirements-charts.txt` |
| A scenario shows fewer events than expected | Suricata was run while tcpdump was still flushing, or the pcap was truncated | re-run the scenario; the runner sleeps 0.8 s before stopping tcpdump |

### Windows 11

| Symptom | Cause | Fix |
|---|---|---|
| `dumpcap` / `dumpcap.exe` not found | Wireshark not installed, or installed in a non-default location not on `PATH` | `winget install -e --id WiresharkFoundation.Wireshark`; confirm `dumpcap -D` works; otherwise set `ARTEX_DUMPCAP` to the full path of `dumpcap.exe` |
| No loopback interface listed in `dumpcap -D` | Npcap not installed, or installed without loopback support, or `dumpcap -D` run without elevation | re-run the Wireshark installer and enable Npcap loopback support; run `dumpcap -D` from an elevated PowerShell and look for the loopback adapter; set `ARTEX_CAPTURE_IFACE` to its name if it is not auto-detected |
| Npcap not installed, or the Npcap installation was declined during Wireshark setup | Npcap is a separate component bundled with the Wireshark installer and can be skipped | re-run the Wireshark installer and accept Npcap, or install Npcap from its own installer; then re-run `--check` |
| Suricata config or classification file missing on Windows | `suricata.exe` was found but `suricata.yaml` (or the `classification.config` / `reference.config` it references) is not at the default location, or the install is incomplete | check the `Suricata` folder under `Program Files` for `suricata.yaml` and the `classification.config` / `reference.config` files; reinstall with `winget install -e --id OISF.Suricata` if files are missing; set `ARTEX_SURICATA_CONF` to the correct `suricata.yaml` |
| `capture.pcap` is empty because `dumpcap.exe` was killed instead of stopped gracefully | `dumpcap` buffers and writes the pcap header/footer on clean shutdown; terminating it abruptly can leave an empty or truncated capture | re-run the scenario; if you start `dumpcap` manually, stop it gracefully (Ctrl+C or `Stop-Process` without `-Force`, or let the runner stop it); check the pcap is non-empty before replaying |
| PowerShell refuses to run `scripts\setup_windows.ps1` (`running scripts is disabled on this system`) | default PowerShell execution policy | run it with `powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1` from an elevated prompt, or `Set-ExecutionPolicy -Scope Process Bypass` for the current session |
| `winget` is blocked by SmartScreen, or the winget command is not found | Windows Defender SmartScreen prompt on the installer, or App Installer/winget not available | approve the SmartScreen prompt (verify the publisher first), or install the component from its official installer (python.org, suricata.io, wireshark.org); update App Installer from the Microsoft Store if `winget` is missing |
| `ModuleNotFoundError: No module named 'engine'` | command not run from the repository root | `cd` to the cloned `artex-defence` directory |
| `ModuleNotFoundError: No module named 'matplotlib'` when making charts | chart packages not installed | `py -3 -m pip install -r requirements-charts.txt` |
| `Address already in use` when starting a scenario | a previous `lab_server.py` or `c2_listener.py` is still bound to 8080 or 4444 | `Get-NetTCPConnection -LocalPort 8080,4444` and stop the owning process (`Stop-Process -Id <pid>`) |

## Appendix: author's original lab notes

The recorded run used a Kali Linux VM (`kali@192.168.80.128`) on VMware Workstation VMnet8 NAT (192.168.80.0/24) as the lab, with a Windows 11 host editing the code and running the unit tests. The repository was developed on the host and mirrored to the VM over SSH with a dedicated lab-only key kept outside the repository (ignored by `.gitignore`); it is no longer a required step, since the repository is now cloned directly on the lab host. The original host-side workflow was:

```powershell
# Copy the project to the VM (from the local checkout)
scp -i <path-to-kali_lab> -r engine mock_agent scripts config tests docs README.md kali@192.168.80.128:/home/kali/artex-fyp/
```

and the original host test command was `D:\FYP\.venv\Scripts\python.exe -m unittest discover -s tests -v` from `D:\FYP\artex_defence`. Both are superseded by section 1 and section 4.
