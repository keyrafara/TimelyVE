//! Extra container volumes (`mpN`) at start time.
//!
//! The stored config names the volume image itself:
//! `lxc.mount.entry = /…/ct-web-mp0.raw mnt/data ext4 loop,create=dir 0 0`.
//! LXC hands that line to the kernel as is, which cannot mount an image file,
//! and an unprivileged container may not mount a block device either. So the
//! container is started from a runtime copy of its config: hooks mount the
//! images on the host before the start and release them after the stop (also
//! around a reboot or a shutdown from inside), and the entries become bind
//! mounts. The stored config, which everything else parses, is not touched.

use std::fs;
use std::path::{Path, PathBuf};

use crate::kvm::RUN_ROOT;

fn runtime_dir(name: &str) -> PathBuf {
    Path::new(RUN_ROOT).join("ct").join(name)
}

#[derive(Debug, PartialEq, Eq)]
struct Volume {
    image: String,
    fstype: String,
    read_only: bool,
}

/// Runtime config and its volumes, or `None` without volume images.
fn runtime_config(cfg: &str, dir: &Path) -> Option<(String, Vec<Volume>)> {
    let mut volumes: Vec<Volume> = Vec::new();
    let mut out = String::new();
    for line in cfg.lines() {
        let entry = line
            .split_once('=')
            .filter(|(k, _)| k.trim() == "lxc.mount.entry")
            .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>())
            .filter(|c| c.len() >= 4 && c[0].starts_with('/') && c[0].ends_with(".raw"));
        match entry {
            Some(cols) => {
                let read_only = cols[3].split(',').any(|o| o == "ro");
                out.push_str(&format!(
                    "lxc.mount.entry = {}/mp{} {} none bind,create=dir{} 0 0\n",
                    dir.display(),
                    volumes.len(),
                    cols[1],
                    if read_only { ",ro" } else { "" }
                ));
                volumes.push(Volume { image: cols[0].into(), fstype: cols[2].into(), read_only });
            }
            None => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if volumes.is_empty() {
        return None;
    }
    // Through sh, because /run is usually mounted noexec.
    let script = dir.join("volumes");
    for (hook, verb) in [("pre-start", "attach"), ("post-stop", "release")] {
        out.push_str(&format!("lxc.hook.{hook} = /bin/sh {} {verb}\n", script.display()));
    }
    Some((out, volumes))
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn hook_script(volumes: &[Volume], dir: &Path) -> String {
    let mut attach = String::new();
    let mut release = String::new();
    for (i, v) in volumes.iter().enumerate() {
        let target = sh_quote(&dir.join(format!("mp{i}")).to_string_lossy());
        let opts = if v.read_only { "loop,ro" } else { "loop" };
        attach.push_str(&format!(
            "  mkdir -p {target} && mount -t {} -o {opts} {} {target} || fail\n",
            sh_quote(&v.fstype),
            sh_quote(&v.image)
        ));
        release.push_str(&format!("  drop {target} || rc=1\n"));
    }
    let ns_file = sh_quote(&dir.join("namespace").to_string_lossy());
    format!(
        "# Generated at every start; do not edit.\n\
         # LXC runs post-stop of an unprivileged container in a mount namespace of\n\
         # its own, where umount does not reach the host. Remember the namespace\n\
         # the volumes were attached in and release them there.\n\
         saved={ns_file}\n\
         here=$(readlink /proc/self/ns/mnt)\n\
         enter=\n\
         if [ \"$1\" = attach ]; then\n  echo \"$here\" > \"$saved\"\n\
         elif [ -s \"$saved\" ] && [ \"$(cat \"$saved\")\" != \"$here\" ]; then\n  \
         for p in /proc/1 /proc/[0-9]*; do\n    \
         if [ \"$(readlink \"$p/ns/mnt\" 2>/dev/null)\" = \"$(cat \"$saved\")\" ]; then\n      \
         enter=\"nsenter -t ${{p#/proc/}} -m --\"\n      break\n    fi\n  done\nfi\n\
         drop_in() {{\n  $1 mountpoint -q \"$2\" || return 0\n  \
         for _ in 1 2 3 4 5 6 7 8 9 10; do $1 umount \"$2\" 2>/dev/null && return 0; sleep 0.3; done\n  \
         echo \"volume $2 is still in use\" >&2\n  return 1\n}}\n\
         drop() {{\n  [ -z \"$enter\" ] || drop_in \"$enter\" \"$1\" || return 1\n  drop_in '' \"$1\"\n}}\n\
         release() {{\n  rc=0\n{release}  return $rc\n}}\n\
         fail() {{ release; exit 1; }}\n\
         case \"$1\" in\n\
         attach)\n  release || exit 1\n{attach}  ;;\n\
         release)\n  release\n  ;;\nesac\n"
    )
}

/// Prepare the start of a container. Returns the config to start it from, or
/// `None` when the stored config works as it is.
pub(crate) fn prepare_start(name: &str) -> Result<Option<PathBuf>, String> {
    let cfg = fs::read_to_string(format!("/var/lib/lxc/{name}/config"))
        .map_err(|e| format!("Container '{name}' config: {e}"))?;
    let dir = runtime_dir(name);
    let Some((runtime, volumes)) = runtime_config(&cfg, &dir) else {
        return Ok(None);
    };
    if let Some(v) = volumes.iter().find(|v| !Path::new(&v.image).is_file()) {
        return Err(format!("Volume {} of container '{name}' not found", v.image));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("create {} failed: {e}", dir.display()))?;
    fs::write(dir.join("volumes"), hook_script(&volumes, &dir)).map_err(|e| e.to_string())?;
    let path = dir.join("config");
    fs::write(&path, runtime).map_err(|e| e.to_string())?;
    Ok(Some(path))
}

/// Remove the runtime files of a destroyed container. Directories only go
/// with rmdir, so a volume that is still mounted keeps its data.
pub(crate) fn forget(name: &str) {
    let dir = runtime_dir(name);
    let Ok(entries) = fs::read_dir(&dir) else { return };
    for e in entries.flatten() {
        let _ = if e.path().is_dir() { fs::remove_dir(e.path()) } else { fs::remove_file(e.path()) };
    }
    let _ = fs::remove_dir(&dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = "lxc.rootfs.path = loop:/i/ct-web.raw\n\
        lxc.mount.entry = /i/ct-web-mp0.raw mnt/data ext4 loop,create=dir 0 0\n\
        lxc.mount.entry = /srv/share srv none bind,create=dir 0 0\n\
        lxc.mount.entry = /i/ct-web-mp1.raw opt/x ext4 loop,ro,create=dir 0 0\n";

    #[test]
    fn image_entries_become_bind_mounts_with_hooks() {
        let (cfg, vols) = runtime_config(CFG, Path::new("/run/c/web")).unwrap();
        assert_eq!(vols.len(), 2);
        assert!(!vols[0].read_only && vols[1].read_only);
        assert!(cfg.contains("lxc.rootfs.path = loop:/i/ct-web.raw\n"));
        assert!(cfg.contains("lxc.mount.entry = /run/c/web/mp0 mnt/data none bind,create=dir 0 0\n"));
        assert!(cfg.contains("lxc.mount.entry = /srv/share srv none bind,create=dir 0 0\n"));
        assert!(cfg.contains("lxc.mount.entry = /run/c/web/mp1 opt/x none bind,create=dir,ro 0 0\n"));
        assert!(cfg.contains("lxc.hook.pre-start = /bin/sh /run/c/web/volumes attach\n"));
        assert!(cfg.contains("lxc.hook.post-stop = /bin/sh /run/c/web/volumes release\n"));
    }

    #[test]
    fn containers_without_images_start_from_their_own_config() {
        assert!(runtime_config("lxc.mount.entry = /dev/fuse dev/fuse none bind 0 0\n", Path::new("/x")).is_none());
    }

    #[test]
    fn hook_script_is_valid_shell_and_quotes_paths() {
        let vols = [Volume { image: "/i/a'b;c.raw".into(), fstype: "ext4".into(), read_only: true }];
        let script = hook_script(&vols, Path::new("/run/c/web"));
        assert!(script.contains(r"-o loop,ro '/i/a'\''b;c.raw' '/run/c/web/mp0'"));
        let ok = std::process::Command::new("sh").args(["-n", "-c", &script]).status().unwrap().success();
        assert!(ok, "{script}");
    }
}
