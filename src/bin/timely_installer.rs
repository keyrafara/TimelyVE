use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Terminal;
use serde::{Deserialize, Serialize};
use serde_json::json;

// TimelyVE installer palette
const DEEP_NAVY: Color = Color::Rgb(9, 13, 22);     // #090D16
const SURFACE: Color = Color::Rgb(16, 22, 36);      // #101624
const INDIGO: Color = Color::Rgb(91, 110, 245);     // #5B6EF5
const TEAL: Color = Color::Rgb(23, 232, 196);       // #17E8C4
const PAPER: Color = Color::Rgb(245, 247, 250);     // #F5F7FA
const SLATE: Color = Color::Rgb(139, 150, 175);     // #8B96AF
const DANGER: Color = Color::Rgb(248, 113, 113);    // #F87171

const FIXED_HOSTNAME: &str = "timelyve";
const SQUASHFS_PATH: &str = "/run/live/medium/timelyve/base.squashfs";

const INSTALLER_HTML: &str = include_str!("../assets/installer.html");
const LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");

const TIMELY_LOGO: &[&str] = &[
    "  ████████╗██╗███╗   ███╗███████╗██╗  ██╗   ██╗",
    "  ╚══██╔══╝██║████╗ ████║██╔════╝██║  ╚██╗ ██╔╝",
    "     ██║   ██║██╔████╔██║█████╗  ██║   ╚████╔╝ ",
    "     ██║   ██║██║╚██╔╝██║██╔══╝  ██║    ╚██╔╝  ",
    "     ██║   ██║██║ ╚═╝ ██║███████╗███████╗██║   ",
    "     ╚═╝   ╚═╝╚═╝     ╚═╝╚══════╝╚══════╝╚═╝   ",
    "             H Y P E R V I S O R",
];

#[derive(Debug, Clone, Serialize)]
struct DiskInfo {
    device: String,
    size: String,
    model: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NetMode {
    Dhcp,
    Static,
}

#[derive(Debug, Clone)]
struct InstallParams {
    disk: String,
    hostname: String,
    nic: String,
    password: String,
    static_mode: bool,
    static_ip: String,
    gateway: String,
    dns: String,
}

#[derive(Debug, Clone, Serialize)]
struct ProgressState {
    status: String,
    pct: u16,
    msg: String,
    logs: Vec<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WebInstallRequest {
    disk: String,
    password: String,
    net_mode: String,
    static_ip: Option<String>,
    gateway: Option<String>,
    dns: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Welcome,
    SelectDisk,
    ConfigureSystem,
    Confirm,
    Installing,
    Done,
    Failed(String),
}

struct InstallerApp {
    step: Step,
    disks: Vec<DiskInfo>,
    disk_state: ListState,
    nic_name: String,
    hostname: String,
    password: String,
    confirm_password: String,
    net_mode: NetMode,
    static_ip: String,
    gateway: String,
    dns: String,
    active_field: usize,
    validation_error: Option<String>,
    progress_pct: u16,
    progress_msg: String,
    logs: Vec<String>,
}

impl InstallerApp {
    fn new() -> Self {
        let disks = detect_disks();
        let mut disk_state = ListState::default();
        if !disks.is_empty() {
            disk_state.select(Some(0));
        }
        Self {
            step: Step::Welcome,
            disks,
            disk_state,
            nic_name: detect_primary_nic(),
            hostname: FIXED_HOSTNAME.to_string(),
            password: String::new(),
            confirm_password: String::new(),
            net_mode: NetMode::Dhcp,
            static_ip: "192.168.1.50/24".to_string(),
            gateway: "192.168.1.1".to_string(),
            dns: "1.1.1.1".to_string(),
            active_field: 0,
            validation_error: None,
            progress_pct: 0,
            progress_msg: String::new(),
            logs: Vec::new(),
        }
    }

    fn selected_disk(&self) -> Option<&DiskInfo> {
        self.disk_state.selected().and_then(|i| self.disks.get(i))
    }

    fn field_count(&self) -> usize {
        if self.net_mode == NetMode::Dhcp { 3 } else { 6 }
    }

    fn validate_config(&mut self) -> bool {
        if self.password.len() < 8 || self.password.chars().any(|c| c.is_ascii_control()) {
            self.validation_error = Some("Root password must be at least 8 characters.".into());
            return false;
        }
        if self.password != self.confirm_password {
            self.validation_error = Some("Password confirmation does not match.".into());
            return false;
        }
        if self.net_mode == NetMode::Static && !self.static_ip.contains('/') {
            self.validation_error = Some("Static IP must include CIDR prefix (e.g. 192.168.1.50/24).".into());
            return false;
        }
        self.validation_error = None;
        true
    }
}

fn detect_disks() -> Vec<DiskInfo> {
    let Ok(output) = Command::new("lsblk")
        .args(["-dnbpo", "NAME,SIZE,MODEL,TYPE"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut disks = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts.last() == Some(&"disk") {
            let dev = parts[0].to_string();
            // Never offer floppies/loop/ram/optical or tiny devices as
            // install targets (QEMU exposes /dev/fd0 4K first).
            let base = dev.rsplit('/').next().unwrap_or("");
            if base.starts_with("fd")
                || base.starts_with("loop")
                || base.starts_with("ram")
                || base.starts_with("sr")
            {
                continue;
            }
            let bytes: u64 = parts[1].parse().unwrap_or(0);
            if bytes < 8 * 1024 * 1024 * 1024 {
                continue;
            }
            let size = format!("{:.0}G", bytes as f64 / 1_073_741_824.0);
            let model = if parts.len() > 3 {
                parts[2..parts.len() - 1].join(" ")
            } else {
                "Local Disk".to_string()
            };
            disks.push(DiskInfo { device: dev, size, model });
        }
    }
    disks
}

#[derive(Clone, Debug)]
struct NicCandidate {
    name: String,
    has_device: bool,
    is_bridge: bool,
    is_wireless: bool,
    is_eth: bool,
    is_up: bool,
}

fn is_virtual_nic_name(name: &str) -> bool {
    name == "lo"
        || [
            "vmbr", "lxcbr", "virbr", "docker", "br-", "veth", "tap", "tun", "wg", "sit", "gre",
            "dummy", "bond",
        ]
        .iter()
        .any(|p| name.starts_with(p))
}

fn pick_primary_nic(candidates: &[NicCandidate]) -> String {
    let mut phys: Vec<&NicCandidate> = candidates
        .iter()
        .filter(|c| c.has_device && !c.is_bridge && c.is_eth && !is_virtual_nic_name(&c.name))
        .collect();
    phys.sort_by(|a, b| a.name.cmp(&b.name));
    phys.iter()
        .find(|c| !c.is_wireless && c.is_up)
        .or_else(|| phys.iter().find(|c| !c.is_wireless))
        .or_else(|| phys.iter().find(|c| c.is_up))
        .or_else(|| phys.first())
        .map(|c| c.name.clone())
        .unwrap_or_else(|| "enp0s3".to_string())
}

fn detect_primary_nic() -> String {
    let mut candidates = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let base = format!("/sys/class/net/{name}");
            let has_device = Path::new(&format!("{base}/device")).exists();
            let is_bridge = Path::new(&format!("{base}/bridge")).is_dir();
            let is_wireless =
                Path::new(&format!("{base}/wireless")).exists() || name.starts_with("wl");
            let is_eth = fs::read_to_string(format!("{base}/type"))
                .map(|s| s.trim() == "1")
                .unwrap_or(true);
            let is_up = fs::read_to_string(format!("{base}/operstate"))
                .map(|s| s.trim() == "up")
                .unwrap_or(false)
                || fs::read_to_string(format!("{base}/carrier"))
                    .map(|s| s.trim() == "1")
                    .unwrap_or(false);
            candidates.push(NicCandidate {
                name,
                has_device,
                is_bridge,
                is_wireless,
                is_eth,
                is_up,
            });
        }
    }
    pick_primary_nic(&candidates)
}

fn nic_mac_address(nic: &str) -> String {
    fs::read_to_string(format!("/sys/class/net/{nic}/address"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
        && mac != "00:00:00:00:00:00"
}

pub fn render_interfaces_config(
    nic: &str,
    nic_mac: &str,
    mode_static: bool,
    ip_cidr: &str,
    gateway: &str,
) -> String {
    let mut out = format!(
        "auto lo\niface lo inet loopback\n\nauto {nic}\nallow-hotplug {nic}\niface {nic} inet manual\n\nauto vmbr0\nallow-hotplug vmbr0\n"
    );
    // Pin the bridge MAC to the physical NIC MAC. A Linux bridge
    // otherwise picks a random locally-administered MAC, and Hyper-V
    // (MAC spoofing off, e.g. Default Switch) silently drops frames
    // from any MAC other than the one assigned to the VM NIC — DHCP
    // DISCOVER goes out and no OFFER ever comes back.
    let hw = if valid_mac(nic_mac) {
        format!("    hwaddress {nic_mac}\n")
    } else {
        String::new()
    };
    if mode_static {
        out.push_str(&format!(
            "iface vmbr0 inet static\n    address {ip_cidr}\n    gateway {gateway}\n    bridge-ports {nic}\n    bridge-stp off\n    bridge-fd 0\n    bridge-waitport 30 {nic}\n{hw}"
        ));
    } else {
        out.push_str(&format!(
            "iface vmbr0 inet dhcp\n    bridge-ports {nic}\n    bridge-stp off\n    bridge-fd 0\n    bridge-waitport 30 {nic}\n{hw}"
        ));
    }
    // Isolated guest network: guests default to vmbr1 (wizard/CLI prefer
    // it when present) so they get DHCP + NAT from the host itself and
    // never depend on the upstream LAN/Hyper-V switch accepting their
    // MACs. The daemon sees the marker and runs DHCP/NAT for vmbr1.
    out.push_str(
        "\n# Timely guest NAT (vmbr1)\nauto vmbr1\nallow-hotplug vmbr1\niface vmbr1 inet static\n    address 10.10.10.1/24\n    bridge-ports none\n    bridge-stp off\n    bridge-fd 0\n",
    );
    out
}

fn partition_suffix(dev: &str, num: u8) -> String {
    if dev.chars().last().is_some_and(|c| c.is_ascii_digit()) {
        format!("{dev}p{num}")
    } else {
        format!("{dev}{num}")
    }
}

fn run_cmd(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("Failed to run {program}: {e}"))?;

    if !status.status.success() {
        let err = String::from_utf8_lossy(&status.stderr);
        return Err(format!("{program} failed: {}", err.trim()));
    }
    Ok(())
}

/// Private SSH host keys present under `root`.
fn ssh_host_private_keys(root: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(root.join("etc/ssh"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    name.starts_with("ssh_host_") && name.ends_with("_key")
                })
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default()
}

/// Drop every host key an (older) image may carry, private and public.
fn remove_ssh_host_keys(root: &Path) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(root.join("etc/ssh")) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with("ssh_host_") {
            fs::remove_file(entry.path())
                .map_err(|e| format!("Failed removing {}: {e}", entry.path().display()))?;
        }
    }
    Ok(())
}

/// Create this machine's own SSH host keys. Needs /dev mounted in `root`.
fn generate_ssh_host_keys(root: &Path) -> Result<(), String> {
    remove_ssh_host_keys(root)?;
    run_cmd("chroot", &[&root.to_string_lossy(), "/usr/bin/ssh-keygen", "-A"])
        .map_err(|e| format!("SSH host key generation failed: {e}"))?;
    let keys = ssh_host_private_keys(root);
    if keys.is_empty() || keys.iter().any(|k| fs::metadata(k).map(|m| m.len() == 0).unwrap_or(true)) {
        return Err("SSH host key generation failed: no usable key was written".into());
    }
    Ok(())
}

/// Images with a first-boot service create the TLS certificate there (with
/// the real IP). The legacy image has none, so create it at install time.
fn ensure_tls_certificate(root: &Path, hostname: &str) -> Result<(), String> {
    let tls = root.join("etc/timely/tls");
    if root.join("usr/local/sbin/timely-firstboot").exists() || tls.join("cert.pem").exists() {
        return Ok(());
    }
    fs::create_dir_all(&tls).map_err(|e| e.to_string())?;
    let root_s = root.to_string_lossy().to_string();
    let san = format!("subjectAltName=DNS:{hostname},DNS:localhost,IP:127.0.0.1");
    run_cmd(
        "chroot",
        &[
            &root_s, "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "/etc/timely/tls/key.pem", "-out", "/etc/timely/tls/cert.pem",
            "-days", "3650", "-subj", &format!("/CN={hostname}/O=TimelyVE"),
            "-addext", &san,
        ],
    )?;
    run_cmd("chroot", &[&root_s, "/bin/chmod", "0600", "/etc/timely/tls/key.pem"])?;
    run_cmd("chroot", &[&root_s, "/bin/chown", "-R", "timely-proxy:timely-proxy", "/etc/timely/tls"])
}

fn get_uuid(part: &str) -> Result<String, String> {
    let out = Command::new("blkid")
        .args(["-s", "UUID", "-o", "value", part])
        .output()
        .map_err(|e| format!("blkid failed: {e}"))?;
    let uuid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if uuid.is_empty() {
        return Err(format!("UUID not found for {part}"));
    }
    Ok(uuid)
}

fn execute_install<F: FnMut(u16, &str)>(p: &InstallParams, mut on_progress: F) -> Result<(), String> {
    if !Path::new(SQUASHFS_PATH).exists() {
        return Err(format!("Offline image not found at {SQUASHFS_PATH}"));
    }

    let efi_part = partition_suffix(&p.disk, 2);
    let root_part = partition_suffix(&p.disk, 3);

    on_progress(10, &format!("Partitioning GPT disk {}...", p.disk));
    run_cmd("wipefs", &["-af", &p.disk])?;
    run_cmd("parted", &["-s", &p.disk, "mklabel", "gpt"])?;
    run_cmd("parted", &["-s", &p.disk, "mkpart", "bios", "1MiB", "3MiB"])?;
    run_cmd("parted", &["-s", &p.disk, "set", "1", "bios_grub", "on"])?;
    run_cmd("parted", &["-s", &p.disk, "mkpart", "EFI", "fat32", "3MiB", "515MiB"])?;
    run_cmd("parted", &["-s", &p.disk, "set", "2", "esp", "on"])?;
    run_cmd("parted", &["-s", &p.disk, "mkpart", "root", "ext4", "515MiB", "100%"])?;
    let _ = run_cmd("partprobe", &[&p.disk]);
    std::thread::sleep(Duration::from_secs(2));

    on_progress(25, "Formatting EFI (FAT32) and Root (ext4)...");
    run_cmd("mkfs.vfat", &["-F32", &efi_part])?;
    run_cmd("mkfs.ext4", &["-F", "-L", "timelyve-root", &root_part])?;

    on_progress(35, "Mounting target partitions...");
    fs::create_dir_all("/target").map_err(|e| e.to_string())?;
    run_cmd("mount", &[&root_part, "/target"])?;
    fs::create_dir_all("/target/boot/efi").map_err(|e| e.to_string())?;
    run_cmd("mount", &[&efi_part, "/target/boot/efi"])?;

    on_progress(45, "Extracting TimelyVE offline image...");
    run_cmd("unsquashfs", &["-f", "-d", "/target", SQUASHFS_PATH])?;

    on_progress(75, "Configuring hostname timelyve, vmbr0 network, fstab & root...");
    fs::write("/target/etc/hostname", format!("{}\n", p.hostname)).map_err(|e| e.to_string())?;

    let ip_for_hosts = if p.static_mode {
        p.static_ip.split('/').next().unwrap_or("127.0.1.1")
    } else {
        "127.0.1.1"
    };
    let hosts = format!(
        "127.0.0.1 localhost\n{ip_for_hosts} {0}.local {0}\n\n::1 localhost ip6-localhost ip6-loopback\n",
        p.hostname
    );
    fs::write("/target/etc/hosts", hosts).map_err(|e| e.to_string())?;

    let iface_cfg = render_interfaces_config(&p.nic, &nic_mac_address(&p.nic), p.static_mode, &p.static_ip, &p.gateway);
    fs::write("/target/etc/network/interfaces", iface_cfg).map_err(|e| e.to_string())?;
    let _ = fs::create_dir_all("/target/etc/default");
    let _ = fs::write("/target/etc/default/lxc-net", "USE_LXC_BRIDGE=\"false\"\n");
    let _ = fs::remove_file("/target/etc/systemd/system/multi-user.target.wants/lxc-net.service");

    if p.static_mode && !p.dns.is_empty() {
        let _ = fs::write("/target/etc/resolv.conf", format!("nameserver {}\n", p.dns));
    }

    let root_uuid = get_uuid(&root_part)?;
    let efi_uuid = get_uuid(&efi_part)?;
    let fstab = format!(
        "UUID={root_uuid} / ext4 errors=remount-ro 0 1\nUUID={efi_uuid} /boot/efi vfat umask=0077 0 1\n"
    );
    fs::write("/target/etc/fstab", fstab).map_err(|e| e.to_string())?;

    let mut chpass = Command::new("chroot")
        .args(["/target", "chpasswd"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("chpasswd failed: {e}"))?;
    if let Some(mut stdin) = chpass.stdin.take() {
        writeln!(stdin, "root:{}", p.password).map_err(|e| e.to_string())?;
    }
    let chpass_status = chpass.wait().map_err(|e| e.to_string())?;
    if !chpass_status.success() {
        return Err("Failed to set root password".into());
    }

    fs::create_dir_all("/target/etc/timely").map_err(|e| e.to_string())?;
    let admin_hash = timely_core::auth::hash_password(&p.password)?;
    timely_core::auth::write_secret_file(
        Path::new("/target/etc/timely/admin.conf"),
        &format!("user=root\npass={admin_hash}\n"),
    )?;

    let _ = fs::create_dir_all("/target/etc/sysctl.d");
    let _ = fs::write("/target/etc/sysctl.d/99-timely-console.conf", "kernel.printk = 3 4 1 3\n");
    if let Ok(grub) = fs::read_to_string("/target/etc/default/grub") {
        let mut updated = Vec::new();
        let mut touched = false;
        for line in grub.lines() {
            if line.trim_start().starts_with("GRUB_CMDLINE_LINUX_DEFAULT=") && !line.contains("loglevel=") {
                if let Some(last_q) = line.rfind('"') {
                    updated.push(format!("{} quiet loglevel=3\"", &line[..last_q]));
                    touched = true;
                    continue;
                }
            }
            updated.push(line.to_string());
        }
        if touched {
            let _ = fs::write("/target/etc/default/grub", format!("{}\n", updated.join("\n")));
        }
    }

    on_progress(88, "Installing GRUB bootloader (BIOS + UEFI)...");
    for bind in ["dev", "proc", "sys", "run"] {
        let _ = run_cmd("mount", &["--bind", &format!("/{bind}"), &format!("/target/{bind}")]);
    }
    // The image ships without host keys; two machines must never share them.
    generate_ssh_host_keys(Path::new("/target"))?;
    ensure_tls_certificate(Path::new("/target"), &p.hostname)?;
    if Path::new("/sys/firmware/efi").exists() {
        run_cmd(
            "chroot",
            &[
                "/target",
                "/usr/sbin/grub-install",
                "--target=x86_64-efi",
                "--efi-directory=/boot/efi",
                "--bootloader-id=timelyve",
                "--recheck",
                "--removable",
            ],
        )?;
    } else {
        run_cmd(
            "chroot",
            &["/target", "/usr/sbin/grub-install", "--target=i386-pc", "--recheck", &p.disk],
        )?;
    }
    run_cmd("chroot", &["/target", "/usr/sbin/update-grub"])?;

    on_progress(98, "Unmounting target and syncing disk...");
    for bind in ["run", "sys", "proc", "dev"] {
        let _ = run_cmd("umount", &["-lf", &format!("/target/{bind}")]);
    }
    let _ = run_cmd("umount", &["-lf", "/target/boot/efi"]);
    let _ = run_cmd("umount", &["-lf", "/target"]);
    // The live system runs from the ISO or the USB stick, which may be taken out
    // from now on. Whatever the installer still does has to be in memory.
    #[cfg(unix)]
    unsafe {
        libc::sync();
        libc::mlockall(libc::MCL_CURRENT);
    }

    on_progress(100, "Installation complete!");
    Ok(())
}

// --- Web GUI Mode (--web) ---
#[derive(Clone)]
struct WebInstallerState {
    progress: Arc<Mutex<ProgressState>>,
}

async fn run_web_installer() {
    let state = WebInstallerState {
        progress: Arc::new(Mutex::new(ProgressState {
            status: "idle".into(),
            pct: 0,
            msg: "Ready".into(),
            logs: Vec::new(),
            error: None,
        })),
    };

    let app = Router::new()
        .route("/", get(|| async { Html(INSTALLER_HTML) }))
        .route(
            "/logo.png",
            get(|| async { ([(header::CONTENT_TYPE, "image/png")], LOGO_PNG) }),
        )
        .route("/api/info", get(web_api_info))
        .route("/api/install", post(web_api_install))
        .route("/api/progress", get(web_api_progress))
        .route("/api/reboot", post(web_api_reboot))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8090")
        .await
        .expect("failed to bind installer web GUI on 127.0.0.1:8090");
    println!("TimelyVE GUI Installer backend ready on http://127.0.0.1:8090");
    axum::serve(listener, app).await.expect("installer server error");
}

async fn web_api_info() -> impl IntoResponse {
    Json(json!({
        "hostname": FIXED_HOSTNAME,
        "nic": detect_primary_nic(),
        "uefi": Path::new("/sys/firmware/efi").exists(),
        "disks": detect_disks()
    }))
}

async fn web_api_progress(State(state): State<WebInstallerState>) -> impl IntoResponse {
    let snap = state.progress.lock().unwrap().clone();
    Json(snap)
}

async fn web_api_install(
    State(state): State<WebInstallerState>,
    Json(req): Json<WebInstallRequest>,
) -> impl IntoResponse {
    // Reject control characters everywhere: these values are written into
    // /etc/network/interfaces, resolv.conf and chpasswd input, where a
    // newline means root command execution / extra accounts.
    let fields = [
        req.password.as_str(),
        req.static_ip.as_deref().unwrap_or(""),
        req.gateway.as_deref().unwrap_or(""),
        req.dns.as_deref().unwrap_or(""),
        req.disk.as_str(),
    ];
    if fields.iter().any(|f| f.chars().any(|c| c.is_ascii_control())) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Fields must not contain control characters." })),
        );
    }
    if req.password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Root password must be at least 8 characters." })),
        );
    }
    let static_mode = req.net_mode == "static";
    let static_ip = req.static_ip.unwrap_or_default();
    if static_mode && !static_ip.contains('/') {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Static IP must include CIDR prefix (e.g. 192.168.1.50/24)." })),
        );
    }

    let params = InstallParams {
        disk: req.disk,
        hostname: FIXED_HOSTNAME.to_string(),
        nic: detect_primary_nic(),
        password: req.password,
        static_mode,
        static_ip,
        gateway: req.gateway.unwrap_or_default(),
        dns: req.dns.unwrap_or_else(|| "1.1.1.1".into()),
    };

    {
        let mut p = state.progress.lock().unwrap();
        if matches!(p.status.as_str(), "running" | "rebooting") {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "An installation is already running." })),
            );
        }
        p.status = "running".into();
        p.pct = 2;
        p.msg = "Initializing installer...".into();
        p.logs.clear();
        p.error = None;
    }

    let prog_arc = state.progress.clone();
    std::thread::spawn(move || {
        let res = execute_install(&params, |pct, msg| {
            let mut p = prog_arc.lock().unwrap();
            p.pct = pct;
            p.msg = msg.to_string();
            p.logs.push(format!("[{pct}%] {msg}"));
        });
        let mut p = prog_arc.lock().unwrap();
        match res {
            Ok(()) => {
                p.status = "done".into();
                p.pct = 100;
            }
            Err(e) => {
                p.status = "error".into();
                p.error = Some(e.clone());
                p.logs.push(format!("ERROR: {e}"));
            }
        }
    });

    (StatusCode::ACCEPTED, Json(json!({ "ok": true })))
}

/// Asks the drive. The size in /sys is still that of the ISO after it was taken
/// out, because the live system keeps the drive open.
#[cfg(unix)]
fn is_iso_media_present() -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    const CDROM_DRIVE_STATUS: u32 = 0x5326;
    const CDSL_CURRENT: i32 = i32::MAX;
    const CDS_DISC_OK: i32 = 4;
    let Ok(drive) = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open("/dev/sr0") else { return false };
    unsafe { libc::ioctl(drive.as_raw_fd(), CDROM_DRIVE_STATUS as _, CDSL_CURRENT) == CDS_DISC_OK }
}

#[cfg(not(unix))]
fn is_iso_media_present() -> bool {
    false
}

/// Restart after the installation. By the kernel, because no program can start
/// any more when the ISO or the USB stick is out, not even `systemctl`.
fn reboot_now() {
    // Does nothing but wait if all is on the disk, as after `execute_install`.
    #[cfg(unix)]
    unsafe {
        libc::sync();
    }
    if fs::write("/proc/sysrq-trigger", "b").is_err() {
        let _ = Command::new("systemctl").arg("reboot").status();
    }
}

/// What keeps the web installer from restarting now, if anything does.
fn web_reboot_refusal(status: &str, force: bool, iso_in_drive: bool) -> Option<serde_json::Value> {
    if status != "done" {
        return Some(json!({ "ok": false, "message": "The installation is not finished." }));
    }
    (iso_in_drive && !force).then(|| json!({
        "ok": false,
        "media_present": true,
        "message": "Installation ISO is still attached (/dev/sr0). Remove it first (VirtualBox: Devices -> Optical Drives -> Remove disk from virtual drive), then click Reboot again."
    }))
}

async fn web_api_reboot(
    State(state): State<WebInstallerState>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let force = q.get("force").map(|v| v == "1").unwrap_or(false);
    {
        let mut p = state.progress.lock().unwrap();
        if let Some(refusal) = web_reboot_refusal(&p.status, force, is_iso_media_present()) {
            return Json(refusal);
        }
        // No other installation can begin now.
        p.status = "rebooting".into();
    }
    // After the answer has been sent.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        reboot_now();
    });
    Json(json!({ "ok": true, "media_present": false }))
}

// --- Terminal TUI Mode (Default / Fallback) ---
fn draw_ui(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, app: &mut InstallerApp) {
    let _ = terminal.draw(|f| {
        let area = f.area();
        f.render_widget(Block::default().style(Style::default().bg(DEEP_NAVY)), area);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .margin(1)
            .constraints([Constraint::Length(9), Constraint::Min(10), Constraint::Length(3)])
            .split(area);

        let mut header_lines: Vec<Line> = TIMELY_LOGO
            .iter()
            .map(|l| Line::from(Span::styled(*l, Style::default().fg(TEAL).add_modifier(Modifier::BOLD))))
            .collect();
        header_lines.push(Line::from(vec![
            Span::styled("  TIMELYVE ", Style::default().fg(INDIGO).add_modifier(Modifier::BOLD)),
            Span::styled("• TimelyVE Rust Installer (Debian 13 Trixie) • Hostname: ", Style::default().fg(SLATE)),
            Span::styled(&app.hostname, Style::default().fg(PAPER).add_modifier(Modifier::BOLD)),
        ]));
        let header = Paragraph::new(header_lines).alignment(Alignment::Center).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(INDIGO))
                .style(Style::default().bg(SURFACE)),
        );
        f.render_widget(header, chunks[0]);
        render_step_panel(f, chunks[1], app);

        let footer_text = match &app.step {
            Step::Welcome => " [Enter] Start Installation    [q] Drop to Shell ",
            Step::SelectDisk => " [Up/Down] Select Disk    [Enter] Next    [Esc] Back ",
            Step::ConfigureSystem => " [Tab/Up/Down] Switch Field    [Space] Toggle DHCP/Static    [Enter] Next    [Esc] Back ",
            Step::Confirm => " [Enter] INSTALL (Erase Target Disk)    [Esc] Back ",
            Step::Installing => " Installing TimelyVE offline... Please wait. ",
            Step::Done => " [Enter] Reboot into TimelyVE now ",
            Step::Failed(_) => " [Enter] Back to Start    [q] Drop to Shell ",
        };
        let footer = Paragraph::new(footer_text)
            .alignment(Alignment::Center)
            .style(Style::default().fg(PAPER).bg(SURFACE))
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(INDIGO)));
        f.render_widget(footer, chunks[2]);
    });
}

fn render_step_panel(f: &mut ratatui::Frame, area: Rect, app: &mut InstallerApp) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(INDIGO))
        .style(Style::default().bg(SURFACE).fg(PAPER));

    match &app.step {
        Step::Welcome => {
            let text = vec![
                Line::from(""),
                Line::from(Span::styled("Welcome to TimelyVE Installer", Style::default().fg(TEAL).add_modifier(Modifier::BOLD))),
                Line::from(""),
                Line::from("• Engine     : TimelyVE (100% Rust KVM/QEMU + LXC)"),
                Line::from("• Web UI     : TimelyVE panel on https://<IP>:8006"),
                Line::from(format!("• Hostname   : {} (fixed)", app.hostname)),
                Line::from(format!("• Network    : Automatic vmbr0 bridge via {}", app.nic_name)),
                Line::from("• Mode       : 100% Offline SquashFS (~2 minutes)"),
            ];
            f.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }).block(block.title(" 1 / 4  Welcome ")), area);
        }
        Step::SelectDisk => {
            if app.disks.is_empty() {
                f.render_widget(Paragraph::new("No target harddisks detected.").style(Style::default().fg(DANGER)).block(block.title(" 2 / 4  Target Harddisk ")), area);
            } else {
                let items: Vec<ListItem> = app
                    .disks
                    .iter()
                    .map(|d| ListItem::new(format!("  {}   ({})   {}", d.device, d.size, d.model)))
                    .collect();
                let list = List::new(items)
                    .style(Style::default().fg(Color::White))
                    .block(block.title(" 2 / 4  Target Harddisk (All existing data will be erased) "))
                    .highlight_style(Style::default().bg(INDIGO).fg(Color::White).add_modifier(Modifier::BOLD))
                    .highlight_symbol(" > ");
                f.render_stateful_widget(list, area, &mut app.disk_state);
            }
        }
        Step::ConfigureSystem => {
            let mode_str = if app.net_mode == NetMode::Dhcp { "DHCP (Automatic)" } else { "Static IP" };
            let mut fields = vec![
                ("Root Password       ", "*".repeat(app.password.len())),
                ("Confirm Password    ", "*".repeat(app.confirm_password.len())),
                ("vmbr0 Network Mode  ", mode_str.to_string()),
            ];
            if app.net_mode == NetMode::Static {
                fields.push(("IP Address (CIDR)   ", app.static_ip.clone()));
                fields.push(("Gateway             ", app.gateway.clone()));
                fields.push(("DNS Server          ", app.dns.clone()));
            }
            let mut lines = vec![
                Line::from(vec![
                    Span::styled("  Fixed Hostname      : ", Style::default().fg(SLATE)),
                    Span::styled(&app.hostname, Style::default().fg(TEAL).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(""),
            ];
            for (idx, (label, val)) in fields.iter().enumerate() {
                let active = idx == app.active_field;
                let style = if active { Style::default().bg(INDIGO).fg(Color::White).add_modifier(Modifier::BOLD) } else { Style::default().fg(PAPER) };
                lines.push(Line::from(Span::styled(format!("  {} {}: {}", if active { ">" } else { " " }, label, val), style)));
            }
            if let Some(err) = &app.validation_error {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(format!("  ! {err}"), Style::default().fg(DANGER).add_modifier(Modifier::BOLD))));
            }
            f.render_widget(Paragraph::new(lines).block(block.title(" 3 / 4  Administration & Network ")), area);
        }
        Step::Confirm => {
            let disk_label = app.selected_disk().map(|d| format!("{} ({})", d.device, d.size)).unwrap_or_else(|| "-".into());
            let net_label = if app.net_mode == NetMode::Dhcp {
                format!("DHCP via vmbr0 ({})", app.nic_name)
            } else {
                format!("Static {} GW {} via vmbr0", app.static_ip, app.gateway)
            };
            let lines = vec![
                Line::from(""),
                Line::from(format!("  • Hostname    : {}", app.hostname)),
                Line::from(format!("  • Target Disk : {disk_label}")),
                Line::from(format!("  • Network     : {net_label}")),
                Line::from(""),
                Line::from(Span::styled("WARNING: All data on the target disk will be erased!", Style::default().fg(DANGER).add_modifier(Modifier::BOLD))),
            ];
            f.render_widget(Paragraph::new(lines).block(block.title(" 4 / 4  Summary ")), area);
        }
        Step::Installing => {
            let inner = Layout::default().direction(Direction::Vertical).margin(1).constraints([Constraint::Length(3), Constraint::Min(5)]).split(area);
            f.render_widget(block.title(" Installing TimelyVE "), area);
            let gauge = Gauge::default()
                .block(Block::default().borders(Borders::ALL).title(app.progress_msg.as_str()))
                .gauge_style(Style::default().fg(TEAL).bg(DEEP_NAVY))
                .percent(app.progress_pct);
            f.render_widget(gauge, inner[0]);
            let log_lines: Vec<Line> = app.logs.iter().rev().take(10).rev().map(|l| Line::from(Span::styled(format!("  {l}"), Style::default().fg(SLATE)))).collect();
            f.render_widget(Paragraph::new(log_lines), inner[1]);
        }
        Step::Done => {
            let mut lines = vec![
                Line::from(""),
                Line::from(Span::styled("TimelyVE Installation Successful!", Style::default().fg(TEAL).add_modifier(Modifier::BOLD))),
                Line::from("• Open https://<SERVER-IP>:8006 after reboot."),
                Line::from("• Remove the ISO or the USB stick, then press [Enter] to reboot."),
            ];
            if let Some(note) = &app.validation_error {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(note.as_str(), Style::default().fg(DANGER))));
            }
            f.render_widget(Paragraph::new(lines).block(block.title(" Complete ")), area);
        }
        Step::Failed(msg) => {
            let lines = vec![Line::from(""), Line::from(Span::styled(msg.as_str(), Style::default().fg(DANGER)))];
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }).block(block.title(" Error ")), area);
        }
    }
}

fn run_tui_installer() -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let mut app = InstallerApp::new();
    let started = std::time::Instant::now();
    let mut drawn = None;

    loop {
        // The graphics driver changes the size of the console shortly after
        // the start, mostly with UEFI, and leaves parts of the old screen. The
        // first half minute is drawn anew now and then in case the size stays.
        let now = (std::mem::discriminant(&app.step), terminal.size().ok(), started.elapsed().as_secs().min(30) / 5);
        if drawn != Some(now) {
            terminal.clear()?;
            drawn = Some(now);
        }
        draw_ui(&mut terminal, &mut app);
        if app.step == Step::Installing {
            let params = InstallParams {
                disk: app.selected_disk().map(|d| d.device.clone()).unwrap_or_default(),
                hostname: app.hostname.clone(),
                nic: app.nic_name.clone(),
                password: app.password.clone(),
                static_mode: app.net_mode == NetMode::Static,
                static_ip: app.static_ip.clone(),
                gateway: app.gateway.clone(),
                dns: app.dns.clone(),
            };
            let res = execute_install(&params, |pct, msg| {
                app.progress_pct = pct;
                app.progress_msg = msg.to_string();
                app.logs.push(format!("[{pct}%] {msg}"));
                draw_ui(&mut terminal, &mut app);
            });
            // Keys that were pressed meanwhile are not meant for the next screen.
            while event::poll(Duration::ZERO)? {
                let _ = event::read()?;
            }
            app.step = match res {
                Ok(()) => Step::Done,
                Err(e) => Step::Failed(e),
            };
            continue;
        }

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press { continue; }
                match &app.step {
                    Step::Welcome => match key.code {
                        KeyCode::Enter => app.step = Step::SelectDisk,
                        KeyCode::Char('q') => break,
                        _ => {}
                    },
                    Step::SelectDisk => match key.code {
                        KeyCode::Esc => app.step = Step::Welcome,
                        KeyCode::Up => {
                            if let Some(i) = app.disk_state.selected() { if i > 0 { app.disk_state.select(Some(i - 1)); } }
                        }
                        KeyCode::Down => {
                            if let Some(i) = app.disk_state.selected() { if i + 1 < app.disks.len() { app.disk_state.select(Some(i + 1)); } }
                        }
                        KeyCode::Enter => { if app.selected_disk().is_some() { app.step = Step::ConfigureSystem; } }
                        _ => {}
                    },
                    Step::ConfigureSystem => match key.code {
                        KeyCode::Esc => app.step = Step::SelectDisk,
                        KeyCode::Tab | KeyCode::Down => { app.active_field = (app.active_field + 1) % app.field_count(); }
                        KeyCode::BackTab | KeyCode::Up => { let c = app.field_count(); app.active_field = (app.active_field + c - 1) % c; }
                        KeyCode::Char(' ') if app.active_field == 2 => {
                            app.net_mode = if app.net_mode == NetMode::Dhcp { NetMode::Static } else { NetMode::Dhcp };
                        }
                        KeyCode::Backspace => match app.active_field {
                            0 => { app.password.pop(); }
                            1 => { app.confirm_password.pop(); }
                            3 => { app.static_ip.pop(); }
                            4 => { app.gateway.pop(); }
                            5 => { app.dns.pop(); }
                            _ => {}
                        },
                        KeyCode::Char(c) => match app.active_field {
                            0 => app.password.push(c),
                            1 => app.confirm_password.push(c),
                            3 => app.static_ip.push(c),
                            4 => app.gateway.push(c),
                            5 => app.dns.push(c),
                            _ => {}
                        },
                        KeyCode::Enter => { if app.validate_config() { app.step = Step::Confirm; } }
                        _ => {}
                    },
                    Step::Confirm => match key.code {
                        KeyCode::Esc => app.step = Step::ConfigureSystem,
                        KeyCode::Enter => app.step = Step::Installing,
                        _ => {}
                    },
                    Step::Done => {
                        if key.code == KeyCode::Enter {
                            if is_iso_media_present() && app.validation_error.is_none() {
                                app.validation_error = Some(
                                    "The ISO is still in the drive (/dev/sr0). Remove it, then press [Enter] again to reboot.".into(),
                                );
                            } else {
                                reboot_now();
                                break;
                            }
                        }
                    }
                    Step::Failed(_) => match key.code {
                        KeyCode::Enter => app.step = Step::Welcome,
                        KeyCode::Char('q') => break,
                        _ => {}
                    },
                    Step::Installing => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn main() -> io::Result<()> {
    if env::args().any(|a| a == "--web") {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(run_web_installer());
        return Ok(());
    }
    run_tui_installer()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_web_installer_restarts_only_after_an_installation() {
        for status in ["idle", "running", "error", "rebooting"] {
            assert!(web_reboot_refusal(status, true, false).is_some(), "{status}");
        }
        assert_eq!(web_reboot_refusal("done", false, true).unwrap()["media_present"], true);
        assert!(web_reboot_refusal("done", true, true).is_none());
        // Taken out before the first click, or an installation from a USB stick.
        assert!(web_reboot_refusal("done", false, false).is_none());
    }

    #[test]
    fn stale_image_host_keys_are_removed() {
        let root = env::temp_dir().join(format!("timely-inst-ssh-{}", std::process::id()));
        let ssh = root.join("etc/ssh");
        fs::create_dir_all(&ssh).unwrap();
        for f in ["ssh_host_ed25519_key", "ssh_host_ed25519_key.pub", "ssh_host_rsa_key", "sshd_config"] {
            fs::write(ssh.join(f), "x").unwrap();
        }
        assert_eq!(ssh_host_private_keys(&root).len(), 2);
        remove_ssh_host_keys(&root).unwrap();
        assert!(ssh_host_private_keys(&root).is_empty());
        assert!(!ssh.join("ssh_host_ed25519_key.pub").exists());
        assert!(ssh.join("sshd_config").exists());
        // Without a usable ssh-keygen in the target the install must fail.
        assert!(generate_ssh_host_keys(&root).is_err());
        let _ = fs::remove_dir_all(&root);
        assert!(remove_ssh_host_keys(&root).is_ok());
    }

    #[test]
    fn dhcp_bridge_config_uses_vmbr0() {
        let cfg = render_interfaces_config("enp0s3", "00:15:5d:12:08:04", false, "", "");
        assert!(cfg.contains("iface vmbr0 inet dhcp"));
        assert!(cfg.contains("allow-hotplug vmbr0"));
        assert!(cfg.contains("bridge-waitport 30 enp0s3"));
        // Bridge MAC pinned to the NIC MAC (Hyper-V port security).
        assert!(cfg.contains("hwaddress 00:15:5d:12:08:04"));
        assert!(cfg.contains("# Timely guest NAT (vmbr1)"));
        assert!(cfg.contains("iface vmbr1 inet static"));
        assert!(cfg.contains("address 10.10.10.1/24"));
    }

    #[test]
    fn static_bridge_config_includes_cidr_and_gateway() {
        let cfg = render_interfaces_config("ens18", "", true, "10.0.0.10/24", "10.0.0.1");
        assert!(cfg.contains("auto ens18\nallow-hotplug ens18\niface ens18 inet manual"));
        assert!(cfg.contains("address 10.0.0.10/24"));
        assert!(cfg.contains("gateway 10.0.0.1"));
    }

    #[test]
    fn primary_nic_skips_lxcbr0_and_virtual_bridges() {
        let candidates = vec![
            NicCandidate {
                name: "lxcbr0".into(),
                has_device: false,
                is_bridge: true,
                is_wireless: false,
                is_eth: true,
                is_up: true,
            },
            NicCandidate {
                name: "vmbr0".into(),
                has_device: false,
                is_bridge: true,
                is_wireless: false,
                is_eth: true,
                is_up: true,
            },
            NicCandidate {
                name: "docker0".into(),
                has_device: false,
                is_bridge: true,
                is_wireless: false,
                is_eth: true,
                is_up: true,
            },
            NicCandidate {
                name: "wlp2s0".into(),
                has_device: true,
                is_bridge: false,
                is_wireless: true,
                is_eth: true,
                is_up: true,
            },
            NicCandidate {
                name: "ens3".into(),
                has_device: true,
                is_bridge: false,
                is_wireless: false,
                is_eth: true,
                is_up: false,
            },
        ];
        assert_eq!(pick_primary_nic(&candidates), "ens3");
    }
}
