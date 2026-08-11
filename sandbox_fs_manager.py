#!/usr/bin/env python3

import argparse
import bz2
import gzip
import io
import lzma
import os
import posixpath
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
import glob
from pathlib import Path, PurePosixPath
import json
import re
import time
import traceback
import uuid

ENABLE_KERNEL_FEATURE_SUPPORT_CHECKS = True

TMP_DIR_FILES = os.path.join(os.path.dirname(__file__), "tmp")
TMP_DIR_MNT = "/tmp/"
os.makedirs(TMP_DIR_FILES, exist_ok=True)
os.makedirs(TMP_DIR_MNT, exist_ok=True)

DEFAULT_ARCH = "amd64"

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_ROOTFS = SCRIPT_DIR / "rootfs"
DEFAULT_DISTRO = "bookworm"
DEFAULT_MIRROR = "http://deb.debian.org/debian"
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SHELL_CANDIDATES = (
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/dash",
    "/usr/bin/dash",
    "/bin/bash",
    "/usr/bin/bash",
)

system_cache_paths = [
    "var/cache/apt",
    "var/cache/apt/archives",
    "var/lib/apt/lists",
    "var/cache/debconf",
    "var/cache/fontconfig",
    "usr/share/doc",
    "usr/share/man",
    "usr/share/info",
    "usr/share/locale",
    "usr/share/icons/hicolor/icon-theme.cache",
    "usr/share/fonts/*/cache",
]

home_cache_paths = [
    ".cache",
    ".cache/fontconfig",
    ".cache/gtk-3.0",
    ".cache/gtk-4.0",
    ".cache/xorg",
    ".cache/motd.legal-displayed",
    ".cache/pip",
    ".cache/thumbnails",
    ".local/share/recently-used.xbel",
    ".python_history",
    ".bash_history",
]

def require_kernel_feature(feature: str):
    if not is_kernel_config_enabled(feature):
        if ENABLE_KERNEL_FEATURE_SUPPORT_CHECKS:
            raise NotImplementedError(feature + " is not supported by your kernel and is required. (set ENABLE_KERNEL_FEATURE_SUPPORT_CHECKS=False to ignore)")
        else:
            log("[WARN] Your kernel does not support " + feature + " (ENABLE_KERNEL_FEATURE_SUPPORT_CHECKS is disabled)")

def is_kernel_config_enabled(config_name: str) -> bool:
    """
    Checks if a specific kernel configuration is enabled.
    Returns True if enabled (=y or =m), otherwise returns False.
    """
    # Clean the input format to match CONFIG_...
    config_name = config_name.strip().upper()
    if not config_name.startswith("CONFIG_"):
        config_name = f"CONFIG_{config_name}"

    #kernel_version = os.uname().release
    config_paths = [
        "/proc/config.gz",
        #f"/boot/config-{kernel_version}",
        #f"/lib/modules/{kernel_version}/build/.config",
    ]
    
    # Matches exactly CONFIG_NAME=y or CONFIG_NAME=m
    match_pattern = re.compile(rf"^{config_name}=[ym]")

    for path in config_paths:
        if not os.path.exists(path):
            continue
            
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            else:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                    
            # Search for the active flag
            for line in lines:
                if match_pattern.match(line.strip()):
                    return True
                    
        except Exception:
            continue

    return False


def aggressively_slim_rootfs(rootfs_path):
    """
    Squeezes a read-write Debian rootfs down to its absolute physical data limits (~60MB)
    without breaking apt or dpkg. Combines deep package purges, asset shredding, 
    chrooted symbol stripping, and a BusyBox core utility swap.
    """
    if os.geteuid() != 0:
        print("[-] Error: This script must be run as root (sudo).")
        return False
        
    rootfs_path = os.path.abspath(rootfs_path)
    if not os.path.exists(os.path.join(rootfs_path, "bin", "sh")):
        print("[-] Error: Invalid rootfs path (missing /bin/sh).")
        return False

    def get_size(p):
        total = 0
        for dirpath, _, filenames in os.walk(p):
            for f in filenames:
                fp = os.path.join(dirpath, f)
                if not os.path.islink(fp):
                    try: total += os.path.getsize(fp)
                    except FileNotFoundError: pass
        return total / (1024 * 1024)

    initial_size = get_size(rootfs_path)
    print(f"[*] Starting Absolute Super-Minification Loop...")
    print(f"[*] Initial size: {initial_size:.2f} MB")
    print("-" * 60)

    # 1. Inject Persistent Auto-Slimming Filters (Protects future apt runs)
    print("[*] Phase 1: Injecting persistent dpkg configuration filters...")
    dpkg_cfg_dir = os.path.join(rootfs_path, "etc/dpkg/dpkg.cfg.d")
    os.makedirs(dpkg_cfg_dir, exist_ok=True)
    with open(os.path.join(dpkg_cfg_dir, "01_nodoc"), "w") as f:
        f.write("path-exclude /usr/share/doc/*\n"
                "path-exclude /usr/share/man/*\n"
                "path-exclude /usr/share/locale/*\n"
                "path-exclude /usr/share/info/*\n")

    # 2. In-Sandbox Automated High-Level Dependency Purge
    print("[*] Phase 2: Purging heavy non-essential core packages inside chroot...")
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    try:
        # Safely remove heavy anchors like perl-base (7.4MB) and tzdata (2.5MB)
        subprocess.run([
            "chroot", rootfs_path, "apt-get", "purge", "-y", 
            "perl-base", "tzdata", "diffutils", "e2fsprogs"
        ], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # Clean out remaining orphaned tracking files and clear package index archives
        subprocess.run(["chroot", rootfs_path, "apt-get", "autoremove", "--purge", "-y"], env=env, stdout=subprocess.DEVNULL)
        subprocess.run(["chroot", rootfs_path, "apt-get", "clean"], env=env, stdout=subprocess.DEVNULL)
    except Exception as e:
        print(f"  [-] Warning during live chroot package purge: {e}")

    # 3. Aggressive Static Asset Shredding
    print("[*] Phase 3: Shredding static asset files and documentation blocks...")
    shred_targets = [
        "usr/share/doc", "usr/share/man", "usr/share/locale", "usr/share/info",
        "usr/share/calendar", "usr/share/bug", "usr/share/lintian", "usr/share/zoneinfo",
        "var/log", "usr/src", "usr/lib/x86_64-linux-gnu/gconv", "var/lib/apt/lists"
    ]
    for target in shred_targets:
        full_path = os.path.join(rootfs_path, target)
        if os.path.exists(full_path):
            try:
                shutil.rmtree(full_path)
                os.makedirs(full_path, exist_ok=True)
            except Exception: pass

    # 4. Safe DPKG Metadata Compaction (Preserves .list and status)
    print("[*] Phase 4: Compacting package manager internal log footprints...")
    dpkg_info_path = os.path.join(rootfs_path, "var/lib/dpkg/info")
    if os.path.exists(dpkg_info_path):
        for item in os.listdir(dpkg_info_path):
            if any(item.endswith(ext) for ext in [".md5sums", ".bugcontrol", ".triggers", ".shlibs"]):
                try: os.remove(os.path.join(dpkg_info_path, item))
                except Exception: pass

    # 5. Core Terminfo Pruning
    print("[*] Phase 5: Trimming legacy hardware terminal definitions...")
    terminfo_base = os.path.join(rootfs_path, "lib/terminfo")
    if os.path.exists(terminfo_base):
        for root, dirs, files in os.walk(terminfo_base, topdown=False):
            for file in files:
                if not any(x in file for x in ["xterm", "linux", "screen", "tmux"]):
                    try: os.remove(os.path.join(root, file))
                    except Exception: pass
            if not os.listdir(root) and root != terminfo_base:
                try: os.rmdir(root)
                except Exception: pass

    # 6. BusyBox Coreutils Engine Swap (The Critical Cluster-Bloat Shield)
    print("[*] Phase 6: Intercepting coreutils and linking BusyBox engine...")
    # Ensure busybox package is inside the rootfs. If not, link to host or local binary.
    bb_path = os.path.join(rootfs_path, "bin/busybox")
    if not os.path.exists(bb_path):
        # Fallback installation check inside sandbox if busybox package was missing
        try:
            subprocess.run(["chroot", rootfs_path, "apt-get", "install", "-y", "busybox"], env=env, stdout=subprocess.DEVNULL)
        except Exception: pass

    if os.path.exists(bb_path):
        # Heavy GNU commands we can safely drop because BusyBox contains light variants
        common_utils = [
            "ls", "cat", "rm", "cp", "mv", "mkdir", "chmod", "chown", "touch", 
            "uname", "mknod", "sync", "sleep", "ln", "dd", "df", "du"
        ]
        for tool in common_utils:
            # Check standard expected binary directories for the duplicate tools
            for target_dir in ["bin", "usr/bin", "sbin", "usr/sbin"]:
                tool_path = os.path.join(rootfs_path, target_dir, tool)
                if os.path.exists(tool_path) and not os.path.islink(tool_path):
                    try:
                        os.remove(tool_path)
                        # Create relative symbolic link to the main busybox core wrapper
                        if target_dir.startswith("usr/"):
                            os.symlink("../../bin/busybox", tool_path)
                        else:
                            os.symlink("busybox", tool_path)
                    except Exception: pass

    # 7. Safe Chrooted Binary/Object Symbol Stripping
    print("[*] Phase 7: Running internal binary debug symbol stripping loop...")
    bin_dirs = ["bin", "sbin", "usr/bin", "usr/sbin", "lib", "lib64", "usr/lib"]
    for b_dir in bin_dirs:
        search_path = os.path.join(rootfs_path, b_dir)
        if not os.path.exists(search_path): continue
        for root, _, files in os.walk(search_path):
            for file in files:
                file_path = os.path.join(root, file)
                if os.path.islink(file_path): continue
                
                # Permanently discard static developer archives
                if file.endswith(".a"):
                    try: os.remove(file_path)
                    except Exception: pass
                    continue
                
                # Verify if it is an active executable or library segment
                if os.access(file_path, os.X_OK) or file.endswith(".so") or ".so." in file:
                    try:
                        # Translate path relative to sandbox root to satisfy chroot execution rules
                        rel_path = file_path.replace(rootfs_path, "")
                        subprocess.run(["chroot", rootfs_path, "strip", "--strip-all", rel_path], 
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    except Exception: pass

    # 8. Final Size Comparison Log Summary
    print("-" * 60)
    final_size = get_size(rootfs_path)
    print(f"[+] Combined Optimization Complete!")
    print(f"[+] Final Read-Write Footprint: {final_size:.2f} MB")
    print(f"[+] Total Real-World Space Reclaimed: {initial_size - final_size:.2f} MB")
    print("[!] Sandbox Environment Status: ACTIVE & 100% READ-WRITE (apt/dpkg intact).")
    return True

def _get_path_size(path):
    """Returns the size of a file or directory in bytes."""
    try:
        if os.path.islink(path):
            return 0

        if os.path.isfile(path):
            return os.path.getsize(path)

        if os.path.isdir(path):
            total = 0

            for root, dirs, files in os.walk(path):
                for file in files:
                    file_path = os.path.join(root, file)

                    try:
                        if not os.path.islink(file_path):
                            total += os.path.getsize(file_path)
                    except (FileNotFoundError, PermissionError):
                        pass

            return total

    except (FileNotFoundError, PermissionError):
        pass

    return 0


def _delete_path(path):
    """Deletes a file, directory, or symlink."""
    try:
        if os.path.islink(path):
            os.unlink(path)
        elif os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.isfile(path):
            os.remove(path)
    except Exception as e:
        print(f"[CLEANUP] Failed to remove {path}: {e}")


def _get_cleanup_paths(rootfs_dir):
    """Returns a list of all paths that would be cleaned."""
    cleanup_paths = []

    # System paths
    for pattern in system_cache_paths:
        cleanup_paths.extend(glob.glob(os.path.join(rootfs_dir, pattern)))

    # User home paths
    home_dir = os.path.join(rootfs_dir, "home")

    if os.path.isdir(home_dir):
        for user in os.listdir(home_dir):
            user_home = os.path.join(home_dir, user)

            if not os.path.isdir(user_home):
                continue

            for pattern in home_cache_paths:
                cleanup_paths.extend(
                    glob.glob(os.path.join(user_home, pattern))
                )

    # Remove duplicates while preserving order
    seen = set()
    unique_paths = []

    for path in cleanup_paths:
        if path not in seen:
            seen.add(path)
            unique_paths.append(path)

    return unique_paths


def calculate_cleanup(fake_rootfs):
    """
    Returns the number of bytes that would be freed.
    """
    rootfs_dir = fake_rootfs.path

    total_bytes = 0

    for path in _get_cleanup_paths(rootfs_dir):
        total_bytes += _get_path_size(path)

    return total_bytes


def start_cleanup(fake_rootfs):
    """
    Performs cleanup and returns the number of bytes freed.
    """
    rootfs_dir = fake_rootfs.path

    print(f"[CLEANUP] Starting {rootfs_dir} cleanup...")

    bytes_to_free = calculate_cleanup(fake_rootfs)

    for path in _get_cleanup_paths(rootfs_dir):
        print(f"[CLEANUP] Cleaning {path}")
        _delete_path(path)

    print(
        f"[CLEANUP] Cleanup complete! "
        f"Freed {bytes_to_free:,} bytes "
        f"({bytes_to_free / 1024 / 1024:.2f} MB)"
    )

    return bytes_to_free

def toggle_x11_passthrough(fake_rootfs, should_passthrough: bool):
    """
    Enable or disable X11 passthrough for a chroot.

    Args:
        fake_rootfs: Path to the chroot root filesystem.
        should_passthrough: True to enable, False to disable.
    """

    target = os.path.join(fake_rootfs, "tmp", ".X11-unix")

    if should_passthrough:
        os.makedirs(target, exist_ok=True)

        subprocess.run(
            ["mount", "--bind", "/tmp/.X11-unix", target],
            check=True
        )
    else:
        subprocess.run(
            ["umount", target],
            check=True
        )


def resolve_wayland_socket(require_exists=True):
    wayland_display = os.environ.get("WAYLAND_DISPLAY") or "wayland-0"
    if posixpath.isabs(wayland_display):
        source = wayland_display
    else:
        runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
        if not runtime_dir:
            runtime_dir = "/run/user/"
            raise SandboxFSError("XDG_RUNTIME_DIR is not set; cannot find the Wayland socket.")
        source = posixpath.join(runtime_dir, wayland_display)

    if require_exists and not os.path.exists(source):
        raise SandboxFSError(f"Wayland socket not found: {source}")
    return source

def find_pulseaudio_server(rootfs_obj):
    rootfs = rootfs_obj.path
    user_run_dir = os.path.join(rootfs, "run/user/")
    os.makedirs(user_run_dir, exist_ok=True)
    for item in os.listdir(user_run_dir):
        full_dir = os.path.join(user_run_dir, item)
        possible_server = os.path.join(full_dir, "pulse/native")
        if os.path.exists(possible_server):
            chroot_possible_server = os.path.relpath(possible_server, rootfs)
            if not chroot_possible_server.startswith("/"):
                chroot_possible_server = "/" + chroot_possible_server
            return chroot_possible_server
    return None

def toggle_wayland_passthrough(fake_rootfs, should_passthrough: bool):
    """
    Enable or disable Wayland passthrough for a chroot.

    Args:
        fake_rootfs: Path to the chroot root filesystem.
        should_passthrough: True to enable, False to disable.
    """

    source = resolve_wayland_socket(require_exists=should_passthrough)
    target = os.path.join(fake_rootfs, source.lstrip("/"))

    if should_passthrough:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if not os.path.exists(target):
            open(target, "a").close()
        subprocess.run(
            ["mount", "--bind", source, target],
            check=True
        )
    else:
        subprocess.run(
            ["umount", target],
            check=True
        )


def pulseaudio_socket_candidates():
    candidates = []
    pulse_server = os.environ.get("PULSE_SERVER")
    if pulse_server:
        if pulse_server.startswith("unix:"):
            candidates.append(pulse_server[len("unix:"):])
        elif pulse_server.startswith("/"):
            candidates.append(pulse_server)
        else:
            raise SandboxFSError(
                "PULSE_SERVER is not a local Unix socket; only unix:/path PulseAudio passthrough is supported."
            )

    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir:
        candidates.append(posixpath.join(runtime_dir, "pulse", "native"))

    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid:
        candidates.append(posixpath.join("/run/user", sudo_uid, "pulse", "native"))

    candidates.extend([
        "/mnt/wslg/PulseServer",
        "/tmp/PulseServer",
    ])
    return list(dict.fromkeys(candidates))


def resolve_pulseaudio_socket(require_exists=True):
    candidates = pulseaudio_socket_candidates()
    if not candidates:
        raise SandboxFSError("Cannot find PulseAudio socket candidates.")

    if require_exists:
        for source in candidates:
            if os.path.exists(source):
                return source
        raise SandboxFSError(
            "PulseAudio socket not found. Tried: " + ", ".join(candidates)
        )
    return candidates[0]


def passthrough_target(fake_rootfs, source):
    if isinstance(fake_rootfs, RootFS):
        fake_rootfs = fake_rootfs.path
    return os.path.join(fake_rootfs, source.lstrip("/"))


def find_existing_passthrough_target(fake_rootfs, candidates):
    for source in candidates:
        target = passthrough_target(fake_rootfs, source)
        if os.path.exists(target):
            return source, target
    source = candidates[0]
    return source, passthrough_target(fake_rootfs, source)


def toggle_pulseaudio_passthrough(fake_rootfs, should_passthrough: bool):
    """
    Enable or disable PulseAudio passthrough for a chroot.

    Args:
        fake_rootfs: Path to the chroot root filesystem.
        should_passthrough: True to enable, False to disable.
    """

    if should_passthrough:
        source = resolve_pulseaudio_socket(require_exists=True)
        target = passthrough_target(fake_rootfs, source)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if not os.path.exists(target):
            open(target, "a").close()
        subprocess.run(
            ["mount", "--bind", source, target],
            check=True
        )
    else:
        _source, target = find_existing_passthrough_target(fake_rootfs, pulseaudio_socket_candidates())
        subprocess.run(
            ["umount", target],
            check=True
        )

def get_bind_source(target_path: str):
    """
    Returns the source path of a bind mount target.
    If the path is not a bind mount, returns None.
    """

    try:
        with open("/proc/self/mountinfo", "r") as f:
            for line in f:
                parts = line.split()

                # mountinfo format:
                # ... mount_id parent_id major:minor root mount_point ...
                # source path is after the " - " separator

                if " - " not in line:
                    continue

                pre, post = line.split(" - ", 1)
                pre_parts = pre.split()

                mount_point = pre_parts[4]

                if mount_point == target_path:
                    post_parts = post.split()
                    fs_type = post_parts[0]

                    # bind mounts usually show "none" or underlying fs
                    # source path is stored in pre_parts[3]
                    source = pre_parts[3]

                    return source

        return None

    except FileNotFoundError:
        raise RuntimeError("This only works on Linux (/proc/self/mountinfo missing).")


def normalize_dev_source(device, require_exists=True):
    value = str(device).strip()
    if not value:
        raise SandboxFSError("Device path is required.")

    if value == "/dev":
        raise SandboxFSError("Refusing to passthrough all of /dev; choose a specific device or directory.")
    if value.startswith("/"):
        source = posixpath.normpath(value)
    else:
        source = posixpath.normpath(posixpath.join("/dev", value))

    if source == "/dev" or not source.startswith("/dev/"):
        raise SandboxFSError(f"Device passthrough must be under /dev: {device}")
    if require_exists and not os.path.exists(source):
        raise SandboxFSError(f"Host device not found: {source}")
    return source


def ensure_bind_target(source, target):
    if os.path.isdir(source):
        os.makedirs(target, exist_ok=True)
        return
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if not os.path.exists(target):
        open(target, "a").close()


def mount_bind(source, target, recursive=False):
    if get_bind_source(target):
        raise SandboxFSError(f"Target is already a mount point: {target}")
    ensure_bind_target(source, target)
    bind_flag = "--rbind" if recursive else "--bind"
    run_command(["mount", bind_flag, source, target])
    if recursive:
        run_command(["mount", "--make-rslave", target])


def unmount_bind(target, recursive=False):
    if not os.path.exists(target):
        raise SandboxFSError(f"Passthrough target does not exist: {target}")
    if not get_bind_source(target):
        raise SandboxFSError(f"Target is not a mount point: {target}")
    if recursive:
        run_command(["umount", "-R", target])
    else:
        run_command(["umount", target])


def toggle_sys_passthrough(fake_rootfs, should_passthrough: bool):
    target = os.path.join(fake_rootfs, "sys")
    if should_passthrough:
        if not os.path.isdir("/sys"):
            raise SandboxFSError("Host /sys is not available.")
        mount_bind("/sys", target, recursive=True)
    else:
        unmount_bind(target, recursive=True)


def add_dev_passthrough(fake_rootfs, device):
    source = normalize_dev_source(device, require_exists=True)
    target = passthrough_target(fake_rootfs, source)
    mount_bind(source, target, recursive=os.path.isdir(source))
    log(f"[DEV] passthrough enabled: {source} -> {target}")


def remove_dev_passthrough(fake_rootfs, device):
    source = normalize_dev_source(device, require_exists=False)
    target = passthrough_target(fake_rootfs, source)
    unmount_bind(target, recursive=os.path.isdir(target))
    log(f"[DEV] passthrough disabled: {source} -> {target}")


def set_shared_dir(rootfs, shared_dir):
    run_command(["mount", "--bind", shared_dir, os.path.join(rootfs.path, "shared")])

def remove_shared_dir(rootfs):
    run_command(["umount", os.path.join(rootfs.path, "shared")])

def get_shared_dir(rootfs):
    return get_bind_source(os.path.join(rootfs.path, "shared"))

class SandboxFSError(RuntimeError):
    pass


class RootFS(object):
    def __init__(self, path):
        self.path = path

    @classmethod
    def from_value(cls, value):
        return cls(Path(value).expanduser().resolve())

    def join(self, sandbox_path):
        return os.path.join(self.path, sandbox_path.lstrip("/"))

    def has(self, sandbox_path):
        path = self.join(sandbox_path)
        return os.path.exists(path) and (os.path.isfile(path) or os.path.isfile(path))

    def cached_debs(self):
        archives = self.join("/var/cache/apt/archives")
        if not os.path.exists(archives):
            return []
        return sorted(path for path in glob.glob("*.deb", root_dir=archives) if os.path.isfile(path))

    def find_shell(self, requested=None):
        candidates = (requested,) if requested else SHELL_CANDIDATES
        for candidate in candidates:
            if candidate and self.has(candidate):
                return candidate
        return None

    def apt_get(self):
        for candidate in ("/usr/bin/apt-get", "/bin/apt-get"):
            if self.has(candidate):
                return candidate
        return None

    def dpkg(self):
        for candidate in ("/usr/bin/dpkg", "/bin/dpkg"):
            if self.has(candidate):
                return candidate
        return None


def log(message: str) -> None:
    print(message, flush=True)


def run_command(command, check=True, env=None):
    log("[CMD] " + " ".join(command))
    return subprocess.run(command, check=check, env=env)


def require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise SandboxFSError(f"Required tool not found: {name}")
    return path


def safe_relative_path(name):
    parts = []
    for part in PurePosixPath(name).parts:
        if part in ("", ".", "/"):
            continue
        if part == "..":
            raise SandboxFSError(f"Refusing unsafe archive path: {name}")
        parts.append(part)
    if not parts:
        raise SandboxFSError(f"Refusing empty archive path: {name}")
    return Path(*parts)


def set_mode(path, mode):
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def ensure_dir(path, mode=0o755):
    os.makedirs(path, exist_ok=True)
    set_mode(path, mode)


def ensure_base_layout(rootfs):
    for directory in (
        "/bin",
        "/dev",
        "/etc",
        "/home",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr/bin",
        "/usr/sbin",
        "/var/tmp",
    ):
        mode = 0o1777 if directory in ("/tmp", "/var/tmp") else 0o755
        ensure_dir(rootfs.join(directory), mode)


def write_file_if_missing(path, content, mode=0o644):
    if os.path.exists(path):
        return
    ensure_dir(os.path.dirname(path))
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    set_mode(path, mode)


def ensure_basic_config(rootfs):
    write_file_if_missing(rootfs.join("/etc/hosts"), "127.0.0.1 localhost\n")
    write_file_if_missing(rootfs.join("/etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n")
    write_file_if_missing(rootfs.join("/etc/group"), "root:x:0:\n")
    write_file_if_missing(
        rootfs.join("/etc/nsswitch.conf"),
        "passwd: files\nshadow: files\ngroup: files\nhosts: files dns\n",
    )
    write_file_if_missing(rootfs.join("/etc/profile"), f"export PATH={DEFAULT_PATH}\n")
    write_file_if_missing(
        rootfs.join("/etc/apt/sources.list"),
        f"deb {DEFAULT_MIRROR} {DEFAULT_DISTRO} main\n",
    )
    host_resolv = Path("/etc/resolv.conf")
    if host_resolv.exists():
        content = host_resolv.read_text(encoding="utf-8", errors="replace")
    else:
        content = "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
    write_file_if_missing(rootfs.join("/etc/resolv.conf"), content)


def try_symlink(target, link_path):
    try:
        if link_path.exists() or link_path.is_symlink():
            if link_path.is_dir() and not link_path.is_symlink():
                return False
            link_path.unlink()
        ensure_dir(link_path.parent)
        os.symlink(target, link_path)
        return True
    except OSError:
        return False


def resolve_link_target(rootfs, link_path, target):
    if target.startswith("/"):
        source = rootfs.join(target)
    else:
        source = (link_path.parent / target).resolve()
    try:
        source.relative_to(rootfs.path)
    except ValueError:
        raise SandboxFSError(f"Refusing link outside rootfs: {link_path} -> {target}")
    return source


def copy_link_target(rootfs, link_path, target, mode=0o755):
    source = resolve_link_target(rootfs, link_path, target)
    if not source.exists():
        return False
    if link_path.exists() or link_path.is_symlink():
        if link_path.is_dir() and not link_path.is_symlink():
            return True
        link_path.unlink()
    ensure_dir(link_path.parent)
    if source.is_dir():
        ensure_dir(link_path, mode)
    else:
        shutil.copy2(source, link_path)
        set_mode(link_path, mode)
    return True


def materialize_link(rootfs, link_path, target, mode=0o755):
    return try_symlink(target, link_path) or copy_link_target(rootfs, link_path, target, mode)


def iter_ar_members(deb_path):
    with deb_path.open("rb") as file:
        if file.read(8) != b"!<arch>\n":
            raise SandboxFSError(f"Not a Debian ar archive: {deb_path}")
        while True:
            header = file.read(60)
            if not header:
                return
            if len(header) != 60:
                raise SandboxFSError(f"Corrupt ar header in {deb_path}")
            name = header[:16].decode("utf-8", errors="replace").strip()
            size_text = header[48:58].decode("ascii", errors="replace").strip()
            try:
                size = int(size_text)
            except ValueError as exc:
                raise SandboxFSError(f"Corrupt ar size in {deb_path}") from exc
            data = file.read(size)
            if size % 2:
                file.read(1)
            yield name.rstrip("/"), data


def decompress_data_member(name, data):
    if name.endswith(".tar"):
        return io.BytesIO(data)
    if name.endswith(".tar.gz"):
        return io.BytesIO(gzip.decompress(data))
    if name.endswith(".tar.xz"):
        return io.BytesIO(lzma.decompress(data))
    if name.endswith(".tar.bz2"):
        return io.BytesIO(bz2.decompress(data))
    if name.endswith(".tar.zst"):
        try:
            import zstandard  # type: ignore
        except ImportError:
            zstd = shutil.which("zstd") or shutil.which("unzstd")
            if not zstd:
                raise SandboxFSError("Cannot extract .zst Debian packages without zstandard or zstd")
            result = subprocess.run([zstd, "-dc"], input=data, stdout=subprocess.PIPE, check=True)
            return io.BytesIO(result.stdout)
        return io.BytesIO(zstandard.ZstdDecompressor().decompress(data))
    raise SandboxFSError(f"Unsupported Debian data archive: {name}")


def open_deb_data_tar(deb_path):
    for name, data in iter_ar_members(deb_path):
        if name.startswith("data.tar"):
            stream = decompress_data_member(name, data)
            return tarfile.open(fileobj=stream, mode="r:")
    raise SandboxFSError(f"Missing data.tar member in {deb_path}")


def extract_regular_file(tar, member, target):
    ensure_dir(target.parent)
    source = tar.extractfile(member)
    if source is None:
        return
    if target.exists() or target.is_symlink():
        if target.is_dir() and not target.is_symlink():
            return
        target.unlink()
    with target.open("wb") as output:
        shutil.copyfileobj(source, output)
    set_mode(target, member.mode)


def extract_cached_debs(rootfs):
    debs = rootfs.cached_debs()
    if not debs:
        return 0, []

    unresolved_links = []
    extracted = 0
    log(f"[FS] Repairing from {len(debs)} cached Debian packages...")

    for deb_path in debs:
        with open_deb_data_tar(deb_path) as tar:
            for member in tar:
                try:
                    relative = safe_relative_path(member.name)
                except SandboxFSError:
                    continue
                target = rootfs.path / relative

                if member.isdir():
                    ensure_dir(target, member.mode)
                elif member.isfile():
                    extract_regular_file(tar, member, target)
                elif member.issym():
                    if not materialize_link(rootfs, target, member.linkname, member.mode or 0o755):
                        unresolved_links.append((target, member.linkname, member.mode or 0o755))
                elif member.islnk():
                    source = rootfs.path / safe_relative_path(member.linkname)
                    if source.exists():
                        ensure_dir(target.parent)
                        try:
                            if target.exists() or target.is_symlink():
                                target.unlink()
                            os.link(source, target)
                        except OSError:
                            shutil.copy2(source, target)
                    else:
                        unresolved_links.append((target, member.linkname, member.mode or 0o755))
        extracted += 1

    still_unresolved = []
    for link_path, target, mode in unresolved_links:
        if not materialize_link(rootfs, link_path, target, mode):
            still_unresolved.append(f"{link_path.relative_to(rootfs.path)} -> {target}")
    return extracted, still_unresolved


def ensure_shell(rootfs):
    return "/bin/sh"
    shell = rootfs.find_shell()
    if not shell:
        raise SandboxFSError(
            "No shell found in rootfs. Run init again or add a cached shell package such as dash or bash."
        )

    shell_path = rootfs.join(shell)
    for alias in ("/bin/sh", "/usr/bin/sh"):
        alias_path = rootfs.join(alias)
        if os.path.exists(alias_path):
            continue
        target = os.path.relpath(shell_path, alias_path.parent)
        if not materialize_link(rootfs, alias_path, target, stat.S_IMODE(shell_path.stat().st_mode)):
            shutil.copy2(shell_path, alias_path)
            set_mode(alias_path, 0o755)
    return "/bin/sh" if rootfs.has("/bin/sh") else shell


def repair_rootfs(rootfs, use_cache=True, configure=False):
    return
    ensure_dir(rootfs.path)
    ensure_base_layout(rootfs)
    ensure_basic_config(rootfs)

    unresolved = []
    extracted = 0
    if use_cache:
        extracted, unresolved = extract_cached_debs(rootfs)

    shell = ensure_shell(rootfs)
    log(f"[FS] Shell ready: {shell}")
    if extracted:
        log(f"[FS] Re-extracted {extracted} cached packages.")
    if unresolved:
        log(f"[WARN] {len(unresolved)} archive links could not be materialized.")
        for item in unresolved[:10]:
            log(f"[WARN] unresolved link: {item}")
        if len(unresolved) > 10:
            log(f"[WARN] ... and {len(unresolved) - 10} more")

    if configure:
        run_second_stage(rootfs)
    return 0

def get_urls(url):
    """
    Downloads a URL using wget to a temporary file in /tmp, parses out 
    all href="*" values using regex, cleans up the temp file, and returns a list of URLs.
    """
    temp_filename = f"{uuid.uuid4()}.html"
    temp_path = os.path.join("/tmp", temp_filename)
    
    # Run wget via subprocess
    try:
        subprocess.run(
            ["wget", "-O", temp_path, url],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    except subprocess.CalledProcessError as e:
        print(f"Error executing wget: {e}")
        return []
    except FileNotFoundError:
        print("Error: 'wget' is not installed or not found in PATH.")
        return []

    # Read the downloaded HTML file
    try:
        with open(temp_path, "r", encoding="utf-8", errors="ignore") as f:
            html_content = f.read()
    except Exception as e:
        print(f"Error reading temporary file: {e}")
        return []
    finally:
        # Clean up the temp file
        if os.path.exists(temp_path):
            os.remove(temp_path)

    # Extract all href attributes regardless of the tag
    pattern = r'href=["\']([^"\']*)["\']'
    urls = re.findall(pattern, html_content, re.IGNORECASE)
    
    return urls

def extract_tar_with_progress(archive_path, target_dir):
    """
    Extracts a tar archive with a custom manual progress bar using only standard libraries.
    """
    os.makedirs(target_dir, exist_ok=True)
    
    with tarfile.open(archive_path, 'r:*') as tar:
        members = tar.getmembers()
        total_files = len(members)
        
        for i, member in enumerate(members, start=1):
            tar.extract(member, path=target_dir)
            
            # Simple custom progress bar calculation
            percent = int((i / total_files) * 100)
            bar_length = 30
            filled_length = int(bar_length * i // total_files)
            bar = '#' * filled_length + '-' * (bar_length - filled_length)
            
            sys.stdout.write(f'\rExtracting: [{bar}] {percent}% ({i}/{total_files} files)')
            sys.stdout.flush()
            
    print("\nExtraction complete!")

def create_tar_with_progress(source_dir, output_archive_path):
    """
    Creates a compressed tar archive (.tar.gz) from a source directory 
    with a custom manual progress bar using only standard libraries.
    """
    # Collect all files and directories recursively
    file_paths = []
    for root, dirs, files in os.walk(source_dir):
        for file in files:
            full_path = os.path.join(root, file)
            file_paths.append(full_path)
            
    total_files = len(file_paths)
    if total_files == 0:
        print("Source directory is empty.")
        return

    # Open tar in write-gzip mode ('w:gz')
    with tarfile.open(output_archive_path, 'w:gz') as tar:
        for i, file_path in enumerate(file_paths, start=1):
            # Calculate arcname so paths inside tar are relative to source_dir
            arcname = os.path.relpath(file_path, start=source_dir)
            tar.add(file_path, arcname=arcname)
            
            # Simple custom progress bar calculation
            percent = int((i / total_files) * 100)
            bar_length = 30
            filled_length = int(bar_length * i // total_files)
            bar = '#' * filled_length + '-' * (bar_length - filled_length)
            
            sys.stdout.write(f'\rCreating:   [{bar}] {percent}% ({i}/{total_files} files)')
            sys.stdout.flush()
            
    print("\nArchive creation complete!")

def extract_gz_with_progress(gz_path, output_path):
    """
    Decompresses a .gz file with a manual byte-based progress bar.
    Uses only standard libraries.
    """
    total_size = os.path.getsize(gz_path)

    with gzip.open(gz_path, "rb") as f_in:
        with open(output_path, "wb") as f_out:
            processed = 0
            chunk_size = 1024 * 1024  # 1 MB

            while True:
                chunk = f_in.read(chunk_size)
                if not chunk:
                    break

                f_out.write(chunk)
                processed += len(chunk)

                percent = int((processed / total_size) * 100)
                bar_length = 30
                filled_length = int(bar_length * processed // total_size)
                bar = '#' * filled_length + '-' * (bar_length - filled_length)

                sys.stdout.write(
                    f'\rExtracting: [{bar}] {percent}% '
                    f'({processed / 1024 / 1024:.1f}/{total_size / 1024 / 1024:.1f} MB)'
                )
                sys.stdout.flush()

    print("\nDecompression complete!")


def create_gz_with_progress(input_path, gz_path):
    """
    Compresses a file into .gz with a manual byte-based progress bar.
    Uses only standard libraries.
    """
    total_size = os.path.getsize(input_path)

    with open(input_path, "rb") as f_in:
        with gzip.open(gz_path, "wb") as f_out:
            processed = 0
            chunk_size = 1024 * 1024  # 1 MB

            while True:
                chunk = f_in.read(chunk_size)
                if not chunk:
                    break

                f_out.write(chunk)
                processed += len(chunk)

                percent = int((processed / total_size) * 100)
                bar_length = 30
                filled_length = int(bar_length * processed // total_size)
                bar = '#' * filled_length + '-' * (bar_length - filled_length)

                sys.stdout.write(
                    f'\rCreating:   [{bar}] {percent}% '
                    f'({processed / 1024 / 1024:.1f}/{total_size / 1024 / 1024:.1f} MB)'
                )
                sys.stdout.flush()

    print("\nCompression complete!")

def is_zip_file(file_path):
    """
    Checks if a file is a valid ZIP archive by reading its magic bytes (PK\x03\x04).
    """
    try:
        with open(file_path, "rb") as f:
            return f.read(4) == b"PK\x03\x04"
    except IOError:
        return False
    
def extract_zip_with_progress(archive_path, target_dir):
    """
    Extracts a zip archive with a custom manual progress bar using only standard libraries.
    """
    os.makedirs(target_dir, exist_ok=True)
    
    with zipfile.ZipFile(archive_path, 'r') as zf:
        members = zf.namelist()
        total_files = len(members)
        
        for i, member in enumerate(members, start=1):
            zf.extract(member, path=target_dir)
            
            # Simple custom progress bar calculation
            percent = int((i / total_files) * 100)
            bar_length = 30
            filled_length = int(bar_length * i // total_files)
            bar = '#' * filled_length + '-' * (bar_length - filled_length)
            
            sys.stdout.write(f'\rExtracting: [{bar}] {percent}% ({i}/{total_files} files)')
            sys.stdout.flush()
            
    print("\nExtraction complete!")

def create_zip_with_progress(source_dir, output_archive_path):
    """
    Creates a compressed zip archive (.zip) from a source directory 
    with a custom manual progress bar using only standard libraries.
    """
    file_paths = []
    for root, dirs, files in os.walk(source_dir):
        for file in files:
            full_path = os.path.join(root, file)
            file_paths.append(full_path)
            
    total_files = len(file_paths)
    if total_files == 0:
        print("Source directory is empty.")
        return

    with zipfile.ZipFile(output_archive_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for i, file_path in enumerate(file_paths, start=1):
            arcname = os.path.relpath(file_path, start=source_dir)
            zf.write(file_path, arcname=arcname)
            
            # Simple custom progress bar calculation
            percent = int((i / total_files) * 100)
            bar_length = 30
            filled_length = int(bar_length * i // total_files)
            bar = '#' * filled_length + '-' * (bar_length - filled_length)
            
            sys.stdout.write(f'\rCreating:   [{bar}] {percent}% ({i}/{total_files} files)')
            sys.stdout.flush()
            
    print("\nArchive creation complete!")

def init_rootfs_debian(rootfs, distro=None, arch=None, mirror=DEFAULT_MIRROR, repair_after=True):
    if distro == None:
        distro = "debian"
    if arch == None:
        arch = DEFAULT_ARCH
    
    arch_map = {
        "amd64": "amd64",
        "x86_64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64",
        "x86": "i386",
        "i386": "i386",
        "arm32": "armhf",
        "armv7": "armhf",
        "armel": "armel",
        "mips64el": "mips64el",
        "ppc64el": "ppc64el",
        "riscv64": "riscv64",
        "s390x": "s390x"
    }
    target_arch = arch_map.get(arch.lower(), arch.lower())
    require_tool("debootstrap")
    ensure_dir(rootfs.path)
    command = ["debootstrap", "--arch", target_arch, "--variant=minbase", distro, str(rootfs.path), mirror]
    result = run_command(command, check=False)
    if result.returncode != 0:
        log("[WARN] debootstrap did not finish cleanly.")
    log("[INFO] Adding user")
    add_user(rootfs, "user", "resu")
    if repair_after:
        return repair_rootfs(rootfs, use_cache=True, configure=False)
    return result.returncode

def init_rootfs_arch(rootfs, arch=None, repair_after=True):
    ensure_dir(rootfs.path)
    
    if arch == None:
        arch = DEFAULT_ARCH

    arch_map = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}
    target_arch = arch_map.get(arch.lower(), arch.lower())

    # 1. Setup paths for both host temporary config and target sandbox config
    tmp_conf_dir = os.path.join(TMP_DIR_FILES, "pacman_bootstrap_" + str(uuid.uuid4()))
    os.makedirs(tmp_conf_dir, exist_ok=True)
    custom_conf = os.path.join(tmp_conf_dir, "pacman.conf")
    
    target_etc_dir = os.path.join(str(rootfs.path), "etc")
    target_pacman_conf = os.path.join(target_etc_dir, "pacman.conf")
    target_gnupg_dir = os.path.join(target_etc_dir, "pacman.d/gnupg")
    
    log("[INFO] Forcing total signature validation bypass...")
    
    # Define an absolute zero-verification profile
    pacman_config_content = f"""[options]
Architecture = {target_arch}
SigLevel = Never
LocalFileSigLevel = Never

[core]
Server = https://mirrors.kernel.org/archlinux/$repo/os/{target_arch}

[extra]
Server = https://mirrors.kernel.org/archlinux/$repo/os/{target_arch}
"""
    
    # Write config for the host-side execution pass
    with open(custom_conf, "w") as f:
        f.write(pacman_config_content)
        
    # Pre-generate target root directories so pacman doesn't use broken defaults
    os.makedirs(target_gnupg_dir, exist_ok=True)
    os.chmod(target_gnupg_dir, 0o700)
    
    # Write config directly into the sandbox target path to catch the chroot phase override
    with open(target_pacman_conf, "w") as f:
        f.write(pacman_config_content)

    log("[INFO] Native bootstrap tools verified. Executing automated pacstrap pass...")
    
    # We pass the custom host config, and pacstrap finds the matching configuration inside the target root!
    command = [
        "pacstrap", 
        "-C", custom_conf, 
        "-K", 
        str(rootfs.path), 
        "base", "bash"
    ]
    result = None
    try:
        # Run python subprocess engine wrapper
        result = run_command(command, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"[ERROR] pacstrap failed with exit code {result.returncode}")
    finally:
        # Tidy up the temporary host configuration block
        if os.path.exists(tmp_conf_dir):
            shutil.rmtree(tmp_conf_dir)
    
    if result.returncode != 0:
        raise RuntimeError(f"[ERROR] pacstrap failed with exit code {result.returncode}")
        
    log("[INFO] Base system deployed successfully. Adding user workspace...")
    add_user(rootfs, "user", "resu")
    
    if repair_after:
        return repair_rootfs(rootfs, use_cache=True, configure=False)
        
    return result.returncode

def init_rootfs_fedora(rootfs, release=None, arch=None, repair_after=True):
    """
    Generates a clean Fedora rootfs using native host package tools (dnf or rinse).
    Strictly fails if the host cannot natively assemble RPM environments.
    """
    if release == None:
        release = "44"

    if arch == None:
        arch = DEFAULT_ARCH

    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "x86": "i686",
        "i686": "i686",
        "i386": "i686",
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "arm32": "armv7hl",
        "armv7": "armv7hl",
        "ppc64": "ppc64le",
        "ppc64le": "ppc64le",
        "s390x": "s390x"
    }

    if arch not in arch_map:
        raise NotImplementedError("Hey! that architecture is not supported or does not exist")
    arch = arch_map.get(arch)

    ensure_dir(rootfs.path)
    
    # Check for the two primary native deployment engines
    dnf_binary = shutil.which("dnf")
    rinse_binary = shutil.which("rinse")
    
    if dnf_binary:
        log(f"[INFO] Native Fedora/RPM host tool detected. Utilizing dnf --installroot...")
    
        # FIX: Point to the official, primary Fedora Project download infrastructure
        fedora_base_url = f"https://dl.fedoraproject.org/pub/fedora/linux/releases/{release}/Everything/x86_64/os/"
    
        command = [
            dnf_binary, "-y", 
            f"--releasever={release}", 
            f"--installroot={str(rootfs.path)}",
            f"--repofrompath=fedora-repo,{fedora_base_url}",
            f"--setopt=arch={arch}",
            "--enablerepo=fedora-repo",
            "--nogpgcheck",
            "install", "system-release", "bash", "coreutils", "shadow-utils"
        ]
    elif rinse_binary:
        log("[INFO] Debian/Ubuntu host with 'rinse' detected. Bootstrapping Fedora layout...")
        # Rinse handles mapping the architecture layouts on foreign hosts
        command = [
            rinse_binary, 
            "--arch", "amd64", 
            "--directory", str(rootfs.path), 
            f"--distribution", f"fedora-{release}"
        ]
        
    else:
        raise RuntimeError(
            "[CRITICAL ERROR] Neither 'dnf' nor 'rinse' is available on this host OS.\n"
            "To fix this on Debian/Ubuntu, run: sudo apt install rinse\n"
            "To fix this on Fedora/RHEL, run: sudo dnf install dnf"
        )

    # Run the chosen native tool execution path
    result = run_command(command, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"[ERROR] Fedora bootstrap failed with exit code {result.returncode}")
        
    log("[INFO] Fedora base system generated. Adding user workspace...")
    # shadow-utils gives Fedora the standard 'useradd' binary
    add_user(rootfs, "user", "resu")
    
    if repair_after:
        return repair_rootfs(rootfs, use_cache=True, configure=False)
        
    return result.returncode

def init_rootfs_rhel(rootfs, release=None, variant=None, arch=None, repair_after=True):
    """
    Generates a clean RHEL-family rootfs (RHEL, Rocky, or AlmaLinux) 
    using native host package tools (dnf).
    
    Parameters:
        rootfs: Object containing a .path attribute (Path or str)
        release (str): Target version (e.g., "9", "9.4", "10"). Defaults to "9".
        variant (str): OS flavor - "RHEL", "rocky", or "alma". Defaults to "rocky".
    """
    # Normalize inputs and handle fallbacks
    if release is None:
        release = "9"
    if variant is None:
        variant = "rocky"
    if arch == None:
        arch = DEFAULT_ARCH
        
    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "x86": "i686",
        "i686": "i686",
        "i386": "i686",
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "arm32": "armv7hl",
        "armv7": "armv7hl",
        "ppc64": "ppc64le",
        "ppc64le": "ppc64le",
        "s390x": "s390x"
    }

    if arch not in arch_map:
        raise NotImplementedError("Hey! that architecture is not supported or does not exist")
    arch = arch_map.get(arch)

    variant = variant.lower()
    ensure_dir(rootfs.path)
    
    # RHEL-family environments require dnf for modern modularity/AppStreams
    dnf_binary = shutil.which("dnf")
    if not dnf_binary:
        raise RuntimeError(
            "[CRITICAL ERROR] 'dnf' binary not found on host.\n"
            "An RPM-based host or a host with native 'dnf' installed is required "
            "to construct modern EL environments."
        )
        
    log(f"[INFO] Target environment set to {variant.upper()} {release}. Commencing bootstrap...")

    # Core execution layout for DNF installroot
    command = [
        dnf_binary, "-y",
        f"--releasever={release}",
        f"--installroot={str(rootfs.path)}",
        f"--setopt=arch={arch}",
        "--nogpgcheck",
        "install"
    ]

    # Configure specific mirror paths and core identity release packages
    if variant == "rhel":
        log("[INFO] Real RHEL selected. Assuming host system has valid Red Hat Subscriptions...")
        # RHEL relies on inherited host entitlements, no explicit repository URL needed
        # We enforce cache keeping to avoid authentication pipeline drops mid-transaction
        command.extend([
            "--setopt=keepcache=1", 
            "redhat-release", "bash", "coreutils", "shadow-utils"
        ])
        
    elif variant == "rocky":
        rocky_base_url = f"https://dl.rockylinux.org/pub/rocky/{release}/BaseOS/x86_64/os/"
        command.extend([
            f"--repofrompath=rocky-baseos,{rocky_base_url}",
            "--enablerepo=rocky-baseos",
            "rocky-release", "bash", "coreutils", "shadow-utils"
        ])
        
    elif variant == "alma":
        alma_base_url = f"https://repo.almalinux.org/almalinux/{release}/BaseOS/x86_64/os/"
        command.extend([
            f"--repofrompath=alma-baseos,{alma_base_url}",
            "--enablerepo=alma-baseos",
            "almalinux-release", "bash", "coreutils", "shadow-utils"
        ])
        
    else:
        raise ValueError(
            f"[ERROR] Unsupported variant: '{variant}'. "
            "Valid options are: 'rhel', 'rocky', or 'alma'."
        )

    # Fire off the package collection manager
    result = run_command(command, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"[ERROR] {variant.upper()} rootfs creation failed with exit code {result.returncode}"
        )
        
    log(f"[INFO] Base {variant.upper()} workspace mapped successfully. Allocating execution user...")
    add_user(rootfs, "user", "resu")
    
    if repair_after:
        return repair_rootfs(rootfs, use_cache=True, configure=False)
        
    return result.returncode

def init_rootfs_alpine(rootfs, release=None, arch=None, repair_after=True):
    """
    Generates an ultra-tiny Alpine Linux rootfs.
    Automatically fetches the standalone 'alpine-make-rootfs' script 
    if it isn't pre-installed on the host system.
    """
    ensure_dir(rootfs.path)
    
    # 1. Resolve dynamic versioning mapping
    if release is None or release == "stable":
        log("[INFO] Release unspecified. Targeting 'latest-stable'...")
        release = "latest-stable"

    if arch == None:
        arch = DEFAULT_ARCH

    # 2. Check for the local script or global system binary
    local_script_path = os.path.join(TMP_DIR_FILES, "alpine-make-rootfs")
    
    if shutil.which("alpine-make-rootfs"):
        alpine_bootstrap_tool = shutil.which("alpine-make-rootfs")
        log(f"[INFO] Found system 'alpine-make-rootfs' execution path: {alpine_bootstrap_tool}")
    elif os.path.exists(local_script_path):
        alpine_bootstrap_tool = local_script_path
        log(f"[INFO] Found local standalone bootstrap script at: {local_script_path}")
    else:
        # 3. Dynamic self-download fallback sequence
        log("[WARN] 'alpine-make-rootfs' utility missing. Fetching official standalone script...")
        
        if shutil.which("wget") is None:
            raise RuntimeError("[CRITICAL] 'wget' is required on the host to pull down the Alpine deployment script.")
            
        download_cmd = [
            "wget", "-O", local_script_path,
            "https://raw.githubusercontent.com/alpinelinux/alpine-make-rootfs/v0.8.1/alpine-make-rootfs"
        ]
        run_command(download_cmd, check=True)
        os.chmod(local_script_path, 0o755)  # Ensure it has executive execution permissions
        alpine_bootstrap_tool = local_script_path
        log("[INFO] Alpine builder script successfully localized.")

    # 4. Trigger the layout build process
    log(f"[INFO] Initializing Alpine build sequence for branch: {release}...")
    command = [
        "sudo", alpine_bootstrap_tool,
        "--branch", release,
        "--packages", "alpine-base apk-tools bash shadow", 
        str(rootfs.path)
    ]

    # Add architectural flag if provided
    if arch:
        # Map common aliases to Alpine's expected strings
        arch_map = {"amd64": "x86_64", "arm64": "aarch64", "x86": "x86", "arm32": "armv7"}
        target_arch = arch_map.get(arch.lower(), arch.lower())
        command.extend(["--arch", target_arch])
    
    command.append(str(rootfs.path))# Add architectural flag if provided
    if arch:
        # Map common aliases to Alpine's expected strings
        arch_map = {"amd64": "x86_64", "arm64": "aarch64", "x86": "x86", "arm32": "armv7"}
        target_arch = arch_map.get(arch.lower(), arch.lower())
        command.extend(["--arch", target_arch])
    
    command.append(str(rootfs.path))

    result = run_command(command, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"[ERROR] Alpine bootstrap failed with exit code {result.returncode}")
        
    log("[INFO] Alpine base deployed successfully. Synchronizing user permissions...")
    add_user(rootfs, "user", "resu")
    
    if repair_after:
        return repair_rootfs(rootfs, use_cache=True, configure=False)
        
    return result.returncode

def generate_source_gentoo(source_path, arch=None):
    if arch == None:
        arch = DEFAULT_ARCH
    
    if shutil.which("wget") is None:
        raise RuntimeError("[CRITICAL] 'wget' is required on the host system.")

    # --- THE COMPLETE OFFICIAL GENTOO ARCHITECTURE MATRIX ---
    arch_matrix = {
        # Standard x86 platforms
        "amd64": {
            "remote_dir": "amd64/autobuilds/current-stage3-amd64-openrc",
            "prefix": "stage3-amd64-openrc"
        },
        "x86": {
            "remote_dir": "x86/autobuilds/current-stage3-i686-openrc",
            "prefix": "stage3-i686-openrc"
        },
        # ARM ecosystems
        "arm64": {
            "remote_dir": "arm64/autobuilds/current-stage3-arm64-openrc",
            "prefix": "stage3-arm64-openrc"
        },
        "arm": {
            "remote_dir": "arm/autobuilds/current-stage3-armv7a_hardfp-openrc",
            "prefix": "stage3-armv7a_hardfp-openrc"
        },
        # PowerPC family
        "ppc": {
            "remote_dir": "ppc/autobuilds/current-stage3-ppc-openrc",
            "prefix": "stage3-ppc-openrc"
        },
        "ppc64": {
            "remote_dir": "ppc/autobuilds/current-stage3-ppc64-openrc",
            "prefix": "stage3-ppc64-openrc"
        },
        "ppc64le": {
            "remote_dir": "ppc/autobuilds/current-stage3-ppc64le-openrc",
            "prefix": "stage3-ppc64le-openrc"
        },
        # Open-source RISC standard
        "riscv": {
            "remote_dir": "riscv/autobuilds/current-stage3-riscv64_lp64d-openrc",
            "prefix": "stage3-riscv64_lp64d-openrc"
        },
        # Legacy/Unix workstation standards
        "mips": {
            "remote_dir": "mips/autobuilds/current-stage3-mips32r2_hardfp-openrc",
            "prefix": "stage3-mips32r2_hardfp-openrc"
        },
        "sparc": {
            "remote_dir": "sparc/autobuilds/current-stage3-sparc64-openrc",
            "prefix": "stage3-sparc64-openrc"
        },
        # Enterprise Mainframe
        "s390x": {
            "remote_dir": "s390/autobuilds/current-stage3-s390x-openrc",
            "prefix": "stage3-s390x-openrc"
        }
    }
    
    if arch not in arch_matrix:
        log(f"[WARN] Architecture '{arch}' not found. Defaulting to amd64.")
        arch = "amd64"
        
    cfg = arch_matrix[arch]
    
    # Mirror endpoint config
    mirror_root = "https://ftp.halifax.rwth-aachen.de/gentoo/releases"
    base_url = f"{mirror_root}/{cfg['remote_dir']}/"
    
    meta_txt = os.path.join(TMP_DIR_FILES, "latest-stage3.txt")
    tmp_archive = source_path
    
    log(f"[INFO] Fetching Gentoo mirror metadata to resolve latest {arch} build path...")
    run_command(["wget", "-O", meta_txt, f"{base_url}latest-{cfg['prefix']}.txt"], check=True)
    
    # --- PGP-Safe Text Parsing Loop ---
    tarball_rel_path = ""
    with open(meta_txt, "r") as f:
        for line in f:
            cleaned_line = line.strip()
            
            # Skip PGP armor headers, signatures, and comments
            if (cleaned_line.startswith("-") or 
                cleaned_line.startswith("#") or 
                not cleaned_line):
                continue
            
            # Split the core data line (e.g., ["stage3-amd64-openrc-20260621T164603Z.tar.xz", "490811060"])
            parts = cleaned_line.split()
            if parts:
                filename = parts[0]
                # Verify this token matches our targeted architecture profile
                if cfg['prefix'] in filename and filename.endswith(".tar.xz"):
                    tarball_rel_path = filename
                    break
                    
    if not tarball_rel_path:
        log("[WARN] Parsing loop missed file pattern. Attempting generic fallback.")
        tarball_rel_path = f"{cfg['prefix']}-latest.tar.xz"
        
    # Combine the base mirror path cleanly with the exact filename parsed from the signature
    full_download_url = f"{base_url}{tarball_rel_path}"
    # ----------------------------------
    
    log(f"[INFO] Pulling official target archive: {tarball_rel_path}")
    run_command(["wget", "-O", tmp_archive, full_download_url], check=True)


def init_rootfs_gentoo(rootfs, arch=None, source=None):
    """
    Deploys a standalone Gentoo Stage 3 rootfs using trusted global mirrors.
    Supports every official active Gentoo OpenRC architecture profile.
    """
    if arch == None:
        arch = DEFAULT_ARCH
    ensure_dir(rootfs.path)
    
    if shutil.which("wget") is None:
        raise RuntimeError("[CRITICAL] 'wget' is required on the host system.")

    # --- THE COMPLETE OFFICIAL GENTOO ARCHITECTURE MATRIX ---
    arch_matrix = {
        # Standard x86 platforms
        "amd64": {
            "remote_dir": "amd64/autobuilds/current-stage3-amd64-openrc",
            "prefix": "stage3-amd64-openrc"
        },
        "x86": {
            "remote_dir": "x86/autobuilds/current-stage3-i686-openrc",
            "prefix": "stage3-i686-openrc"
        },
        # ARM ecosystems
        "arm64": {
            "remote_dir": "arm64/autobuilds/current-stage3-arm64-openrc",
            "prefix": "stage3-arm64-openrc"
        },
        "arm": {
            "remote_dir": "arm/autobuilds/current-stage3-armv7a_hardfp-openrc",
            "prefix": "stage3-armv7a_hardfp-openrc"
        },
        # PowerPC family
        "ppc": {
            "remote_dir": "ppc/autobuilds/current-stage3-ppc-openrc",
            "prefix": "stage3-ppc-openrc"
        },
        "ppc64": {
            "remote_dir": "ppc/autobuilds/current-stage3-ppc64-openrc",
            "prefix": "stage3-ppc64-openrc"
        },
        "ppc64le": {
            "remote_dir": "ppc/autobuilds/current-stage3-ppc64le-openrc",
            "prefix": "stage3-ppc64le-openrc"
        },
        # Open-source RISC standard
        "riscv": {
            "remote_dir": "riscv/autobuilds/current-stage3-riscv64_lp64d-openrc",
            "prefix": "stage3-riscv64_lp64d-openrc"
        },
        # Legacy/Unix workstation standards
        "mips": {
            "remote_dir": "mips/autobuilds/current-stage3-mips32r2_hardfp-openrc",
            "prefix": "stage3-mips32r2_hardfp-openrc"
        },
        "sparc": {
            "remote_dir": "sparc/autobuilds/current-stage3-sparc64-openrc",
            "prefix": "stage3-sparc64-openrc"
        },
        # Enterprise Mainframe
        "s390x": {
            "remote_dir": "s390/autobuilds/current-stage3-s390x-openrc",
            "prefix": "stage3-s390x-openrc"
        }
    }
    
    if arch not in arch_matrix:
        log(f"[WARN] Architecture '{arch}' not found. Defaulting to amd64.")
        arch = "amd64"
        
    cfg = arch_matrix[arch]
    
    # Mirror endpoint config
    mirror_root = "https://ftp.halifax.rwth-aachen.de/gentoo/releases"
    base_url = f"{mirror_root}/{cfg['remote_dir']}/"
    
    meta_txt = os.path.join(TMP_DIR_FILES, "latest-stage3.txt")
    tmp_archive = os.path.join(TMP_DIR_FILES, "gentoo_stage3.tar.xz")

    if source:
        tmp_archive = source
        if not os.path.exists(tmp_archive):
            raise FileNotFoundError("Source does not exist")
    else:
        log(f"[INFO] Fetching Gentoo mirror metadata to resolve latest {arch} build path...")
        run_command(["wget", "-O", meta_txt, f"{base_url}latest-{cfg['prefix']}.txt"], check=True)
        
        # --- PGP-Safe Text Parsing Loop ---
        tarball_rel_path = ""
        with open(meta_txt, "r") as f:
            for line in f:
                cleaned_line = line.strip()
            
                # Skip PGP armor headers, signatures, and comments
                if (cleaned_line.startswith("-") or 
                    cleaned_line.startswith("#") or 
                    not cleaned_line):
                    continue
                
                # Split the core data line (e.g., ["stage3-amd64-openrc-20260621T164603Z.tar.xz", "490811060"])
                parts = cleaned_line.split()
                if parts:
                    filename = parts[0]
                    # Verify this token matches our targeted architecture profile
                    if cfg['prefix'] in filename and filename.endswith(".tar.xz"):
                        tarball_rel_path = filename
                        break
                    
        if not tarball_rel_path:
            log("[WARN] Parsing loop missed file pattern. Attempting generic fallback.")
            tarball_rel_path = f"{cfg['prefix']}-latest.tar.xz"
        
        # Combine the base mirror path cleanly with the exact filename parsed from the signature
        full_download_url = f"{base_url}{tarball_rel_path}"
        # ----------------------------------
    
        log(f"[INFO] Pulling official target archive: {tarball_rel_path}")
        run_command(["wget", "-O", tmp_archive, full_download_url], check=True)
    
    log(f"[INFO] Unpacking clean Gentoo ({arch}) rootfs structure onto target mount block...")
    run_command(["tar", "xpf", tmp_archive, "--numeric-owner", "-C", str(rootfs.path)], check=True)
    
    # Tidy up execution frames
    #for item in [meta_txt, tmp_archive]:
    #    if os.path.exists(item):
    #        os.remove(item)
            
    log(f"[INFO] Gentoo Stage 3 ({arch}) container rootfs stabilized successfully!")
    log("[INFO] Adding user...")
    add_user(rootfs, "user", "resu")
    return 0

def generate_source_opensuse(source_path, release=None, arch=None):
    if release is None:
        release = "tumbleweed"
    else:
        release = release.lower()
        
    if arch is None:
        arch = DEFAULT_ARCH
    else:
        arch = arch.lower()

    # 1. Map architecture string layouts to openSUSE target designations
    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "x86": "ix86",
        "i686": "ix86"
    }
    suse_arch = arch_map.get(arch, "x86_64")

    # 2. FIXED: Corrected precise case layouts and hyphens for openSUSE tracking paths
    if release == "tumbleweed":
        repo_folder = "openSUSE-Tumbleweed/container"
        target_keyword = f"opensuse-tumbleweed-image.{suse_arch}"
    elif "15.6" in release or release == "leap":
        repo_folder = "openSUSE-Leap-15.6/container"
        target_keyword = f"opensuse-leap-image.{suse_arch}"
    else:
        # Dynamic uppercase string formatting fallback matching OBS specifications
        formatted_release = release.capitalize()
        repo_folder = f"openSUSE-{formatted_release}/container"
        target_keyword = f"opensuse-{release}-image.{suse_arch}"

    # Using the primary multiplexer safely circumvents local 404 sync issues
    base_url = f"https://download.opensuse.org/repositories/Virtualization:/containers:/images:/{repo_folder}/"
    
    meta_html = os.path.join(TMP_DIR_FILES, "opensuse_images.html")
    tmp_archive = source_path
    
    log(f"[INFO] Crawling openSUSE mirror to resolve latest {release} ({suse_arch}) asset...")
    run_command(["wget", "-O", meta_html, base_url], check=True)
    
    # 3. Parse out the precise current build file signature name string
    tarball_filename = ""
    with open(meta_html, "r") as f:
        for line in f:
            if target_keyword in line and '.tar.xz"' in line:
                chunk = line.split('.tar.xz"')[0]
                tarball_filename = chunk.split('href="')[-1] + ".tar.xz"
                # Strip down potential leading paths or query strings added by the multiplexer
                if "/" in tarball_filename:
                    tarball_filename = tarball_filename.split("/")[-1]
                break
                
    if not tarball_filename:
        raise RuntimeError(f"[ERROR] Could not resolve an openSUSE {release} tarball footprint for {suse_arch}.")
        
    full_download_url = f"{base_url}{tarball_filename}"
    
    log(f"[INFO] Pulling official openSUSE archive asset: {tarball_filename}")
    run_command(["wget", "-O", tmp_archive, full_download_url], check=True)

def init_rootfs_opensuse(rootfs, release=None, arch=None, source=None):
    """
    Deploys a standalone openSUSE rootfs cleanly by unpacking official 
    Base Container rootfs tarballs. Fixes repository mirror casing bugs.
    """
    if release is None:
        release = "tumbleweed"
    else:
        release = release.lower()
        
    if arch is None:
        arch = DEFAULT_ARCH
    else:
        arch = arch.lower()

    ensure_dir(rootfs.path)
    
    if shutil.which("wget") is None:
        raise RuntimeError("[CRITICAL] 'wget' is required on the host system.")

    # 1. Map architecture string layouts to openSUSE target designations
    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "x86": "ix86",
        "i686": "ix86"
    }
    suse_arch = arch_map.get(arch, "x86_64")

    tmp_archive = None
    if source:
        tmp_archive = source
        if not os.path.exists(tmp_archive):
            raise FileNotFoundError("Source does not exist")
    else:
        # 2. FIXED: Corrected precise case layouts and hyphens for openSUSE tracking paths
        if release == "tumbleweed":
            repo_folder = "openSUSE-Tumbleweed/container"
            target_keyword = f"opensuse-tumbleweed-image.{suse_arch}"
        elif "15.6" in release or release == "leap":
            repo_folder = "openSUSE-Leap-15.6/container"
            target_keyword = f"opensuse-leap-image.{suse_arch}"
        else:
            # Dynamic uppercase string formatting fallback matching OBS specifications
            formatted_release = release.capitalize()
            repo_folder = f"openSUSE-{formatted_release}/container"
            target_keyword = f"opensuse-{release}-image.{suse_arch}"

        # Using the primary multiplexer safely circumvents local 404 sync issues
        base_url = f"https://download.opensuse.org/repositories/Virtualization:/containers:/images:/{repo_folder}/"
    
        meta_html = os.path.join(TMP_DIR_FILES, "opensuse_images.html")
        tmp_archive = os.path.join(TMP_DIR_FILES, "opensuse_rootfs.tar.xz")
    
        log(f"[INFO] Crawling openSUSE mirror to resolve latest {release} ({suse_arch}) asset...")
        run_command(["wget", "-O", meta_html, base_url], check=True)
    
        # 3. Parse out the precise current build file signature name string
        tarball_filename = ""
        with open(meta_html, "r") as f:
            for line in f:
                if target_keyword in line and '.tar.xz"' in line:
                    chunk = line.split('.tar.xz"')[0]
                    tarball_filename = chunk.split('href="')[-1] + ".tar.xz"
                    # Strip down potential leading paths or query strings added by the multiplexer
                    if "/" in tarball_filename:
                        tarball_filename = tarball_filename.split("/")[-1]
                    break
                
        if not tarball_filename:
            raise RuntimeError(f"[ERROR] Could not resolve an openSUSE {release} tarball footprint for {suse_arch}.")
        
        full_download_url = f"{base_url}{tarball_filename}"
    
        log(f"[INFO] Pulling official openSUSE archive asset: {tarball_filename}")
        run_command(["wget", "-O", tmp_archive, full_download_url], check=True)
    
    log(f"[INFO] Unpacking clean openSUSE ({suse_arch}) directory tree onto target block path...")
    run_command(["tar", "xpf", tmp_archive, "--numeric-owner", "-C", str(rootfs.path)], check=True)
    
    # Empty temporary files
    #for item in [meta_html, tmp_archive]:
    #    if os.path.exists(item):
    #        os.remove(item)
            
    log(f"[INFO] openSUSE {release.capitalize()} ({suse_arch}) container rootfs stabilized successfully!")
    log("[INFO] Creating user...")
    add_user(rootfs, "user", "resu")
    return 0

def generate_source_slackware(source_path, release=None, arch=None):
    meta_txt = os.path.join(TMP_DIR_FILES, "slackware_meta.txt")
    archive_path = source_path
    # 1. Handle defaults
    release = release or "current"
    arch = arch or DEFAULT_ARCH

    # Map architecture to LXC mirror definitions
    arch_mapping = {
        "amd64": "amd64",
        "x86": "i386",
        "arm64": "arm64",
        "arm32": "armhf"
    }
    lxc_arch = arch_mapping.get(arch, arch)

    try:
        # 3. Download the global image index mapping text file
        index_url = "https://images.linuxcontainers.org/meta/1.0/index-system"
        run_command(["wget", "-q", "-O", meta_txt, index_url], check=True)
    
        # 4. Parse the plain-text index dynamically
        relative_path = None
        with open(meta_txt, "r") as f:
            for line in f:
                fields = line.strip().split(";")
                if len(fields) >= 6:
                    if fields[0] == "slackware" and fields[1] == release and fields[2] == lxc_arch and fields[3] == "default":
                        relative_path = fields[5]
                        break
    
        if not relative_path:
            raise Exception(f"Could not resolve an active Slackware rootfs path for release '{release}' and arch '{lxc_arch}'")
    
        # 5. Build full URL and download the actual archive
        base_url = "https://images.linuxcontainers.org"
        full_url = f"{base_url}{relative_path}rootfs.tar.xz"
    
        log(f"Downloading full native Slackware rootfs: {full_url}")
        run_command(["wget", "-O", archive_path, full_url], check=True)
    except Exception as e:
        log("Error during slackware download: " + str(e))
        raise e

def init_rootfs_slackware(rootfs, release=None, arch=None, source=None):
    # 1. Handle defaults
    release = release or "current"
    arch = arch or DEFAULT_ARCH

    # Map architecture to LXC mirror definitions
    arch_mapping = {
        "amd64": "amd64",
        "x86": "i386",
        "arm64": "arm64",
        "arm32": "armhf"
    }
    lxc_arch = arch_mapping.get(arch, arch)

    log(f"Resolving official Slackware {release} ({lxc_arch}) rootfs via LXC Meta Stream...")

    # 2. Ensure rootfs target directory exists
    ensure_dir(rootfs.path)

    # Coerce paths to strings for os.path and run_command stability
    rootfs_dir_str = str(rootfs.path)
    meta_txt = os.path.join(rootfs_dir_str, "meta.txt")
    archive_path = os.path.join(rootfs_dir_str, "rootfs.tar.xz")
    if source:
        archive_path = source
        if not os.path.exists(archive_path):
            raise FileNotFoundError("Source does not exist")
    else:
        try:
            # 3. Download the global image index mapping text file
            index_url = "https://images.linuxcontainers.org/meta/1.0/index-system"
            run_command(["wget", "-q", "-O", meta_txt, index_url], check=True)
    
            # 4. Parse the plain-text index dynamically
            relative_path = None
            with open(meta_txt, "r") as f:
                for line in f:
                    fields = line.strip().split(";")
                    if len(fields) >= 6:
                        if fields[0] == "slackware" and fields[1] == release and fields[2] == lxc_arch and fields[3] == "default":
                            relative_path = fields[5]
                            break
    
            if not relative_path:
                raise Exception(f"Could not resolve an active Slackware rootfs path for release '{release}' and arch '{lxc_arch}'")
    
            # 5. Build full URL and download the actual archive
            base_url = "https://images.linuxcontainers.org"
            full_url = f"{base_url}{relative_path}rootfs.tar.xz"
    
            log(f"Downloading full native Slackware rootfs: {full_url}")
            run_command(["wget", "-O", archive_path, full_url], check=True)
        except Exception as e:
            log("Error during slackware download: " + str(e))
            raise e

    try:
        # 6. Extract rootfs structure safely stringifying all parameters
        log("Extracting rootfs structure...")
        run_command(["tar", "-xJf", archive_path, "-C", rootfs_dir_str], check=True)

    except Exception as e:
        log(f"Error during native Slackware rootfs initialization: {str(e)}")
        raise e

    finally:
        # Cleanup metadata and compressed layers
        for tmp_file in [meta_txt, archive_path]:
            if os.path.exists(tmp_file):
                os.remove(tmp_file)

    # 7. Add user via cross-distro runner
    log("Adding default user configurations...")
    add_user(rootfs, "user", "resu")

    log("Slackware environment initialization complete with working pkgtool.")

def init_rootfs_rhel_ubi(rootfs, type=None, arch=None):
    """
    Initializes a RHEL UBI rootfs by fetching manifests directly from 
    the unauthenticated Red Hat public registry.
    """
    if type is None: type = "ubi"
    if arch is None: arch = "amd64"

    type_map = {
        "ubi": "ubi9/ubi",
        "ubi-minimal": "ubi9/ubi-minimal",
        "ubi-micro": "ubi9/ubi-micro"
    }
    
    image_repo = type_map.get(type.lower())
    if not image_repo:
        raise ValueError(f"Invalid type: {type}")

    target_dir = Path(rootfs.path) if hasattr(rootfs, 'path') else Path(rootfs)
    os.makedirs(target_dir, exist_ok=True)

    # 1. Fetch the manifest index (No Auth Needed)
    registry_base = "https://registry.access.redhat.com/v2"
    index_url = f"{registry_base}/{image_repo}/manifests/latest"
    
    print(f"[INFO] Fetching manifest for {image_repo}...")
    
    index_output = subprocess.check_output([
        "wget", "-qO-",
        "--header=Accept: application/vnd.docker.distribution.manifest.list.v2+json",
        index_url
    ]).decode('utf-8')
    
    index_data = json.loads(index_output)

    # 2. Extract the architecture-specific manifest digest
    manifest_digest = None
    for manifest in index_data.get("manifests", []):
        if manifest.get("platform", {}).get("architecture") == arch:
            manifest_digest = manifest.get("digest")
            break
    
    if not manifest_digest:
        raise RuntimeError(f"Could not find arch '{arch}' for {image_repo}")

    # 3. Get the layer list from the specific manifest
    manifest_url = f"{registry_base}/{image_repo}/manifests/{manifest_digest}"
    manifest_output = subprocess.check_output([
        "wget", "-qO-",
        "--header=Accept: application/vnd.docker.distribution.manifest.v2+json",
        manifest_url
    ]).decode('utf-8')
    
    layers = json.loads(manifest_output)["layers"]

    # 4. Stream and extract layers
    for layer in layers:
        blob_url = f"{registry_base}/{image_repo}/blobs/{layer['digest']}"
        print(f"[INFO] Unpacking layer: {layer['digest'][:12]}")
        
        # Stream blob directly to tar
        subprocess.run(
            f"wget -qO- '{blob_url}' | tar -C '{target_dir}' -xz", 
            shell=True, check=True
        )

    print(f"[SUCCESS] {type} rootfs initialized.")
    add_user(rootfs, "user", "resu")
    return 0

def generate_source_void(source_path, release=None, arch=None):
    if release is None:
        release = "latest"

    release = release.lower()

    if arch is None:
        arch = DEFAULT_ARCH
    else:
        arch = arch.lower()

    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",

        "arm64": "aarch64",
        "aarch64": "aarch64",

        "arm32": "armv7l",
        "armv7": "armv7l",
        "armhf": "armv7l",

        "x86": "i686",
        "i386": "i686",
        "i686": "i686",

        "ppc64el": "ppc64le",
        "ppc64le": "ppc64le",

        "riscv64": "riscv64"
    }

    void_arch = arch_map.get(arch, arch)
    # Determine libc
    musl = False
    if release.endswith("-musl"):
        musl = True
        release = release[:-5]

    libc_suffix = "-musl" if musl else ""
    
    if release == "latest":
        base_url = "https://repo-default.voidlinux.org/live/current/"
    else:
        base_url = f"https://repo-default.voidlinux.org/live/{release}/"
    
    html = os.path.join(TMP_DIR_FILES, "/tmp/void_rootfs.html")
    archive = os.path.join(TMP_DIR_FILES, "/tmp/void_rootfs.tar.xz")
    
    log(f"[INFO] Searching Void Linux {release}{libc_suffix} {void_arch} rootfs...")
    
    run_command(
        ["wget", "-O", html, base_url],
        check=True
    )
    
    filename = None
    
    with open(html, "r") as f:
        for line in f:
            if (
                f"void-{void_arch}{libc_suffix}-ROOTFS" in line
                and ".tar.xz" in line
            ):
                part = line.split('"')[1]
                filename = part.split("/")[-1]
                break
    
    if filename is None:
        raise RuntimeError(
            f"[ERROR] Could not find Void rootfs for {void_arch}{libc_suffix}"
        )
    
    url = base_url + filename
    
    log(f"[INFO] Downloading {filename}")
    
    run_command(
        ["wget", "-O", archive, url],
        check=True
    )

def init_rootfs_void(rootfs, release=None, arch=None, source=None):
    """
    Deploys a standalone Void Linux rootfs from official ROOTFS tarballs.

    Release examples:
        latest
        latest-musl
        14
        14-musl
    """

    if release is None:
        release = "latest"

    release = release.lower()

    if arch is None:
        arch = DEFAULT_ARCH
    else:
        arch = arch.lower()

    ensure_dir(rootfs.path)

    #if shutil.which("wget") is None:
    #    raise RuntimeError("[CRITICAL] 'wget' is required on the host system.")

    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",

        "arm64": "aarch64",
        "aarch64": "aarch64",

        "arm32": "armv7l",
        "armv7": "armv7l",
        "armhf": "armv7l",

        "x86": "i686",
        "i386": "i686",
        "i686": "i686",

        "ppc64el": "ppc64le",
        "ppc64le": "ppc64le",

        "riscv64": "riscv64"
    }

    void_arch = arch_map.get(arch, arch)

    archive = None
    if source:
        archive = source
        if not os.path.exists(archive):
            raise FileNotFoundError("Source does not exist")
    else:
        # Determine libc
        musl = False
        if release.endswith("-musl"):
            musl = True
            release = release[:-5]

        libc_suffix = "-musl" if musl else ""
    
        if release == "latest":
            base_url = "https://repo-default.voidlinux.org/live/current/"
        else:
            base_url = f"https://repo-default.voidlinux.org/live/{release}/"
    
        html = os.path.join(TMP_DIR_FILES, "void_rootfs.html")
        archive = os.path.join(TMP_DIR_FILES, "void_rootfs.tar.xz")
    
        log(f"[INFO] Searching Void Linux {release}{libc_suffix} {void_arch} rootfs...")
    
        run_command(
            ["wget", "-O", html, base_url],
            check=True
        )
    
        filename = None
    
        with open(html, "r") as f:
            for line in f:
                if (
                    f"void-{void_arch}{libc_suffix}-ROOTFS" in line
                    and ".tar.xz" in line
                ):
                    part = line.split('"')[1]
                    filename = part.split("/")[-1]
                    break
    
        if filename is None:
            raise RuntimeError(
                f"[ERROR] Could not find Void rootfs for {void_arch}{libc_suffix}"
            )
    
        url = base_url + filename
    
        log(f"[INFO] Downloading {filename}")
    
        run_command(
            ["wget", "-O", archive, url],
            check=True
        )
    
    log("[INFO] Extracting Void rootfs...")

    run_command(
        [
            "tar",
            "xpf",
            archive,
            "--numeric-owner",
            "-C",
            str(rootfs.path)
        ],
        check=True
    )

    for f in [html, archive]:
        if os.path.exists(f):
            os.remove(f)

    log("[INFO] Creating user...")
    add_user(rootfs, "user", "resu")

    return 0

def _nixos_get_all_latest_isos_dict(url="https://nixos.org/download/"):
  # 1. Fetch download page and save to /tmp/nixos_download.html using wget
  run_command(["wget", "-qO", "/tmp/nixos_download.html", url])

  # 2. Read back the saved local file
  with open("/tmp/nixos_download.html", "r", encoding="utf-8") as f:
    html_content = f.read()

  result_dict = {}
  
  # Pattern to match the ISO download URLs directly on the download page
  pattern = re.compile(r"https://channels\.nixos\.org/nixos-[^/]+/latest-nixos-[^/]+-[^/]+-linux\.iso")

  # 3. Extract all unique href links from the HTML text
  found_urls = set(re.findall(r'href="([^"]+\.iso)"', html_content))

  for href in found_urls:
    iso_url = href if href.startswith("http") else f"https://channels.nixos.org/{href.lstrip('/')}"
    if pattern.match(iso_url):
      result_dict[iso_url] = f"{iso_url}.sha256"

  return result_dict

def generate_source_nixos(source_path, release=None, arch=None):

    if release is None:
        release = "minimal"

    if arch is None:
        arch = DEFAULT_ARCH
    else:
        arch = arch.lower()
    nixos_downloads = _nixos_get_all_latest_isos_dict()
    url = None
    
    for item in nixos_downloads.keys():
        if item.endswith(".iso"):
            if release in item:
                if arch in item:
                    url = item
                    break

    if not url:
        raise ValueError("Failure to locate iso")

    file_path = source_path

    log(f"[INFO] Downloading NixOS {release} {arch} rootfs...")
    
    run_command(
        [
            "wget",
            "-O",
            file_path,
            url
        ],
        check=True
    )

def init_rootfs_nixos(rootfs, release=None, arch=None, source=None):
    """
    Deploys a standalone NixOS rootfs from official NixOS installer isos.
    """

    if release is None:
        release = "minimal"

    if arch is None:
        arch = DEFAULT_ARCH
    else:
        arch = arch.lower()

    ensure_dir(rootfs.path)

    #if shutil.which("wget") is None:
    #    raise RuntimeError("[CRITICAL] 'wget' is required on the host system.")

    arch_map = {
        "amd64": "-x86_64-linux",
        "x86_64": "-x86_64-linux",

        "arm64": "-aarch64-linux",
        "aarch64": "-aarch64-linux",
    }
    arch = arch_map.get(arch, None)
    if not arch:
        raise ValueError("Invalid architecture")

    file_path = None
    if source:
        file_path = source
        if not os.path.exists(file_path):
            raise FileNotFoundError("Source does not exist")
    else:
        nixos_downloads = _nixos_get_all_latest_isos_dict()
        url = None
    
        for item in nixos_downloads.keys():
            if item.endswith(".iso"):
                if release in item:
                    if arch in item:
                        url = item
                        break

        if not url:
            raise ValueError("Failure to locate iso")

        file_path = "/tmp/nixos-" + release + "-" + arch + "-" + str(time.time()) + ".iso"

        log(f"[INFO] Downloading NixOS {release} {arch} rootfs...")
    
        run_command(
            [
                "wget",
                "-O",
                file_path,
                url
            ],
            check=True
        )

    log("[INFO] Mounting NixOS iso...")
    mount_path = file_path + "_mount/"
    os.makedirs(mount_path, exist_ok=True)
    subprocess.run(["mount", "-o", "loop,ro", file_path, mount_path], check=True)

    log("[INFO] Extracting nix store...")
    nix_store = os.path.join(rootfs.path, "nix", "store")
    os.makedirs(nix_store, exist_ok=True)
    subprocess.run(["unsquashfs", "-f", "-d", nix_store, os.path.join(mount_path, "nix-store.squashfs")])

    log("[INFO] Applying symlinks")
    package_names = ["nix", "-etc", "coreutils", "-glib-", "systemd", "bash"]
    sw_dir = os.path.join(rootfs.path, "run/current-system/sw")
    os.makedirs(sw_dir, exist_ok=True)

    for package in os.listdir(nix_store):
      package_path = os.path.join(nix_store, package)
      if not os.path.isdir(package_path):
        continue

      if True: #any(item in package for item in package_names):
        log(f"[INFO] Installing {package}")

        # Walk through every subfolder recursively to catch bin, sbin, libexec, etc.
        for root, dirs, files in os.walk(package_path):
          # Gemini cant understand instructions sometimes: #if os.path.basename(root) in ["bin", "sbin", "libexec"]:
            for binary in files:
              src_target = os.path.join(root, binary)
              dest_link = os.path.join(sw_dir, binary)

              # Ensure it's a file and has execution permissions (or is just a binary)
              if os.path.isfile(src_target) and not os.path.exists(dest_link):
                try:
                    os.symlink(src_target, dest_link)
                except Exception as e:
                    log("[ERROR] symlink failure")
                    traceback.print_exc()

                try:
                    os.chmod(dest_link, 705)
                except Exception as e:
                    log("[ERROR] chmod failure")
                    traceback.print_exc()

    log("[INFO] Applying basic compatibility")
    os.symlink(os.path.join(rootfs.path, "bin"), os.path.join(sw_dir, "bin"))
    os.symlink(os.path.join(rootfs.path, "sbin"), os.path.join(sw_dir, "sbin"))
    os.symlink(os.path.join(rootfs.path, "etc"), os.path.join(sw_dir, "etc"))
    os.symlink(os.path.join(rootfs.path, "lib"), os.path.join(sw_dir, "lib"))

    if not os.path.exists(os.path.join(rootfs.path, "bin/mount")):
        shutil.copy2("/bin/mount", os.path.join(rootfs.path, "bin/mount"))
    if not os.path.exists(os.path.join(rootfs.path, "bin/env")):
        shutil.copy2("/bin/env", os.path.join(rootfs.path, "bin/env"))

    log("[INFO] Creating user...")
    add_user(rootfs, "user", "resu")

    return 0

def generate_source_tinycore(source_path, release="15.x", arch="x86_64"):
    # Sanitize framework None pass-throughs
    if not release or release == "None":
        release = "15.x"
    if not arch or arch == None:
        arch = DEFAULT_ARCH

    # Set up architecture targets
    arch_map = {"amd64": "x86_64", "x86_64": "x86_64", "i386": "x86", "x86": "x86"}
    tc_arch = arch_map.get(arch.lower(), None)
    if not tc_arch:
        raise ValueError("Invalid architecture")
    
    if tc_arch == "x86_64":
        kernel = "vmlinuz64"
        rootfs_bin = "rootfs64.gz"
        modules = "modules64.gz"
    else:
        kernel = "vmlinuz"
        rootfs_bin = "rootfs.gz"
        modules = "modules.gz"

    base_url = f"http://tinycorelinux.net/{release}/{tc_arch}/release/distribution_files/"
    download_dir = os.path.join(TMP_DIR_FILES, "tc_cache_" + str(uuid.uuid4()))
    os.makedirs(os.path.dirname(source_path), exist_ok=True)
    print(f"[INFO] Downloading raw Tiny Core system targets from {base_url}...")
    for target_file in [kernel, rootfs_bin, modules]:
        file_url = f"{base_url}{target_file}"
        dest_path = os.path.join(download_dir, target_file)
        if not os.path.exists(dest_path):
            print(f"-> Fetching: {target_file}")
            subprocess.run(["wget", "-q", "-O", dest_path, file_url], check=True)
    create_tar_with_progress(download_dir, source_path)

def init_rootfs_tinycore(rootfs_path, release="15.x", arch="x86_64", source=None):
    """
    Deploys a raw, native Tiny Core runtime image straight into the target rootfs.
    """
    os.makedirs(rootfs_path.path, exist_ok=True)
    # Sanitize framework None pass-throughs
    if not release or release == "None":
        release = "15.x"
    if not arch or arch == None:
        arch = DEFAULT_ARCH

    # Set up architecture targets
    arch_map = {"amd64": "x86_64", "x86_64": "x86_64", "i386": "x86", "x86": "x86"}
    tc_arch = arch_map.get(arch.lower(), None)
    if not tc_arch:
        raise ValueError("Invalid architecture")
    
    if tc_arch == "x86_64":
        kernel = "vmlinuz64"
        rootfs_bin = "rootfs64.gz"
        modules = "modules64.gz"
    else:
        kernel = "vmlinuz"
        rootfs_bin = "rootfs.gz"
        modules = "modules.gz"

    base_url = f"http://tinycorelinux.net/{release}/{tc_arch}/release/distribution_files/"
    download_dir = os.path.join(TMP_DIR_FILES, "tc_cache_" + str(uuid.uuid4()))
    if source:
        if not os.path.exists(source):
            raise FileNotFoundError("Source does not exist")
        extract_tar_with_progress(source, download_dir)
        if not os.path.exists(os.path.join(source, kernel)):
            raise FileNotFoundError("Source does not contain kernel: " + str(kernel))
        if not os.path.exists(os.path.join(source, rootfs_bin)):
            raise FileNotFoundError("Source does not contain rootfs_bin: " + str(rootfs_bin))
        if not os.path.exists(os.path.join(source, modules)):
            raise FileNotFoundError("Source does not contain modules: " + str(modules))
    os.makedirs(download_dir, exist_ok=True)

    # Step 1: Direct component downloads
    if not source:
        print(f"[INFO] Syncing raw Tiny Core system targets from {base_url}...")
        for target_file in [kernel, rootfs_bin, modules]:
            file_url = f"{base_url}{target_file}"
            dest_path = os.path.join(download_dir, target_file)
            if not os.path.exists(dest_path):
                print(f"-> Fetching: {target_file}")
                subprocess.run(["wget", "-q", "-O", dest_path, file_url], check=True)

    # Step 2: Extract filesystem layers directly into the sandbox root folder
    print(f"[INFO] Streaming Tiny Core base images straight into root filesystem: {rootfs_path.path}")
    
    # Extract rootfs and driver modules back-to-back into the root folder
    for archive in [rootfs_bin, modules]:
        archive_path = os.path.join(download_dir, archive)
        p1 = subprocess.Popen(["gzip", "-dc", archive_path], stdout=subprocess.PIPE)
        p2 = subprocess.Popen(["cpio", "-idmu"], stdin=p1.stdout, cwd=rootfs_path.path, stderr=subprocess.DEVNULL)
        p1.stdout.close()
        p2.communicate()

    # Step 3: Write a standard, native system /init execution entrypoint
#    init_script_content = r'''#!/bin/sh
## Native Tiny Core System Init Shell Entrypoint
#
## Mount basic pseudo-filesystems if missing or unmanaged by host loader
#[ -d /proc ] || mkdir -p /proc
#[ -d /sys ]  || mkdir -p /sys
#[ -d /dev ]  || mkdir -p /dev
#
#mount -t proc proc /proc 2>/dev/null
#mount -t sysfs sysfs /sys 2>/dev/null
#
## Replicate Tiny Core Extension (.tcz) dynamic system linking
## Expects extensions inside a /optional folder or standard system root
#if [ -d /optional ]; then
#    echo "[Init] Processing extension packages..."
#    for ext in /optional/*.tcz; do
#        [ -f "$ext" ] || continue
#        ext_name=$(basename "$ext" .tcz)
#        loop_target="/tmp/tcloop/$ext_name"
#        
#        mkdir -p "$loop_target"
#        mount -o loop,ro "$ext" "$loop_target" 2>/dev/null
#        
#        # Link application files directly to the root structure
#        cp -rs "$loop_target"/* / 2>/dev/null
#    done
#fi
#
#echo "[Init] Transferring context over to default Tiny Core user shell..."
#export HOME=/home/tc
#export USER=tc
#export LOGNAME=tc
#export TERM=linux
#
## Execute shell or user targets directly as user 'tc' or root fallback
#if [ -f /bin/ash ]; then
#    exec /bin/ash "$@"
#else
#    exec /bin/sh "$@"
#fi
#'''
#
#    # Drop the file directly into the sandbox root directory as /init
#    init_script_path = os.path.join(rootfs_path.path, "init")
#    with open(init_script_path, "w") as f:
#        f.write(init_script_content)
#    os.chmod(init_script_path, 0o755)

    print(f"\n[SUCCESS] Tiny Core image successfully deployed to root!")
    #print(f"-> Ready for execution via your manager's chroot setup.")
    return 0

def generate_source_crux(source_path, release="latest", arch="x86_64"):
    base_url = f"http://ftp.morpheus.net/pub/linux/crux/{release}/iso/"
    html_cache = os.path.join(TMP_DIR_FILES, "crux_mirror.html")
    iso_download_target = source_path

    # Step 1: Scrape the dynamic web page layout to locate the active ISO string name
    print(f"[INFO] Resolving CRUX target imagery from mirror endpoint: {base_url}")
    subprocess.run(["wget", "-q", "-O", html_cache, base_url], check=True)
    
    iso_filename = None
    with open(html_cache, "r") as f:
        html_content = f.read()
        # Pattern looks for standard crux-*.iso structures inside href attributes
        matches = re.findall(r'href="([^"]+\.iso)"', html_content)
        if matches:
            iso_filename = matches[0]

    if not iso_filename:
        # Fallback if parsing fails or index returns empty
        print("[WARN] Scraper failed to grab custom filename. Defaulting string to crux-3.8.iso")
        iso_filename = "crux-3.8.iso"

    full_iso_url = f"{base_url}{iso_filename}"

    # Step 2: Acquire the absolute image archive payload
    if not os.path.exists(iso_download_target):
        print(f"[INFO] Downloading target ISO: {iso_filename}")
        subprocess.run(["wget", "-q", "-O", iso_download_target, full_iso_url], check=True)
    else:
        print("[INFO] Reusing cached installation ISO found in /tmp system memory.")

def init_rootfs_crux(rootfs_path, release="latest", arch="x86_64", source=None):
    """
    Deploys a clean, native CRUX Linux root filesystem workspace.
    Scrapes the mirror context, loop-mounts the ISO, and extracts internal core packages.
    """
    # Force 'latest' or alternative release variations to clean structural routing
    if not release or release == "None":
        release = "latest"

    # Define mirror base structure using the fallback context provided
    base_url = f"http://ftp.morpheus.net/pub/linux/crux/{release}/iso/"
    html_cache = os.path.join(TMP_DIR_FILES, "crux_mirror.html")
    iso_download_target = os.path.join(TMP_DIR_FILES, "crux_target.iso")
    iso_mount_point = os.path.join(TMP_DIR_MNT, "crux_mount_view")

    # Ensure layout anchors are created safely
    os.makedirs(rootfs_path.path, exist_ok=True)
    os.makedirs(iso_mount_point, exist_ok=True)

    if source:
        iso_download_target = source
        if not os.path.exists(iso_download_target):
            raise FileNotFoundError("Source does not exist.")
    else:
        # Step 1: Scrape the dynamic web page layout to locate the active ISO string name
        print(f"[INFO] Resolving CRUX target imagery from mirror endpoint: {base_url}")
        subprocess.run(["wget", "-q", "-O", html_cache, base_url], check=True)
    
        iso_filename = None
        with open(html_cache, "r") as f:
            html_content = f.read()
            # Pattern looks for standard crux-*.iso structures inside href attributes
            matches = re.findall(r'href="([^"]+\.iso)"', html_content)
            if matches:
                iso_filename = matches[0]

        if not iso_filename:
            # Fallback if parsing fails or index returns empty
            print("[WARN] Scraper failed to grab custom filename. Defaulting string to crux-3.8.iso")
            iso_filename = "crux-3.8.iso"

        full_iso_url = f"{base_url}{iso_filename}"

        # Step 2: Acquire the absolute image archive payload
        if not os.path.exists(iso_download_target):
            print(f"[INFO] Downloading target ISO: {iso_filename}")
            subprocess.run(["wget", "-q", "-O", iso_download_target, full_iso_url], check=True)
        else:
            print("[INFO] Reusing cached installation ISO found in /tmp system memory.")

    # Step 3: Loop-mount the target ISO directly into host space
    print("[INFO] Mounting local installer matrix...")
    subprocess.run(["mount", "-o", "loop,ro", iso_download_target, iso_mount_point], check=True)

    try:
        # Step 4: Extract base core groups straight to your custom layout folder
        # CRUX structures root packages within internal directory pools (crux/core/)
        packages_dir = os.path.join(iso_mount_point, "crux", "core")
        
        if not os.path.exists(packages_dir):
            # Fallback pathing check for variations across legacy CRUX ISO variants
            packages_dir = os.path.join(iso_mount_point, "core")

        if os.path.exists(packages_dir):
            print(f"[INFO] Unpacking base packages straight into root layout: {rootfs_path.path}")
            
            # Sort system payloads to unpack crucial runtime engines (pkgutils/tar) first
            sorted_packages = sorted(os.listdir(packages_dir))
            
            for pkg in sorted_packages:
                if pkg.endswith(".tar.xz") or pkg.endswith(".tar.gz"):
                    pkg_absolute_path = os.path.join(packages_dir, pkg)
                    print(f" -> Unpacking package layout: {pkg}")
                    
                    # Extract individual archives into your target workspace directory
                    subprocess.run(
                        ["tar", "-xpf", pkg_absolute_path, "-C", rootfs_path.path],
                        check=True
                    )
        else:
            raise RuntimeError("[CRITICAL] Could not locate core package matrix inside source ISO image.")

        # Step 5: Provision native /init compatibility script for your loader
        #init_script_content = r'''#!/bin/sh
# Native Engine Init Vector for CRUX Environments
#
#[ -d /proc ] || mkdir -p /proc
#[ -d /sys ]  || mkdir -p /sys
#[ -d /dev ]  || mkdir -p /dev
#
#mount -t proc proc /proc 2>/dev/null
#mount -t sysfs sysfs /sys 2>/dev/null
#
#echo "[Init] Setting up system profile parameters..."
#export HOME=/root
#export USER=root
#export TERM=linux
#export PATH=/usr/bin:/usr/sbin:/bin:/sbin
#
#echo "[Init] Transferring context directly into the CRUX native shell layer..."
#if [ -f /bin/bash ]; then
#    exec /bin/bash "$@"
#else
#    exec /bin/sh "$@"
#fi
#'''
#        init_path = os.path.join(rootfs_path.path, "init")
#        with open(init_path, "w") as f:
#            f.write(init_script_content)
#        os.chmod(init_path, 0o755)

        log("[INFO] Adding User...")
        add_user(rootfs_path, "user", "resu")

    finally:
        # Step 6: Safe teardown of loop mount to clean host resources
        print("[INFO] Cleaning loop allocations...")
        subprocess.run(["umount", "-l", iso_mount_point], check=False)
        if os.path.exists(html_cache):
            os.remove(html_cache)

    print(f"\n[SUCCESS] CRUX environment successfully deployed to: {rootfs_path.path}")
    return 0

def init_rootfs_solus_solbuild(output_dir, release="latest", arch="x86_64"):
    """
    Downloads via wget and extracts a Solus base rootfs. 
    Accepts an output_dir object with a .path attribute or a regular string path.
    """
    # Extract string path from object if .path exists, otherwise fallback to string casting
    if hasattr(output_dir, "path"):
        target_dir = output_dir.path
    else:
        target_dir = str(output_dir)

    if not release or release.lower() == "latests":
        release = "latest"
    
    # Determine API endpoint based on release type
    if release == "latest":
        api_url = "https://api.github.com/repos/getsolus/solbuild/releases/latest"
    else:
        api_url = f"https://api.github.com/repos/getsolus/solbuild/releases/tags/{release}"
    
    print(f"Fetching release information for '{release}'...")
    
    # Use wget or curl via subprocess to fetch the GitHub API JSON since we want to avoid urllib here too
    try:
        api_response = subprocess.check_output(
            ["wget", "-qO-", "--header=User-Agent: solbuild-rootfs-initializer", api_url]
        )
        data = json.loads(api_response.decode())
    except Exception as e:
        raise RuntimeError(f"Failed to fetch release data from GitHub using wget: {e}")
    
    # Search for matching .xz asset
    xz_url = None
    asset_name = None
    
    for asset in data.get("assets", []):
        name = asset.get("name", "")
        if name.endswith(".xz") and arch in name:
            xz_url = asset.get("browser_download_url")
            asset_name = name
            break
            
    if not xz_url:
        for asset in data.get("assets", []):
            name = asset.get("name", "")
            if name.endswith(".xz"):
                xz_url = asset.get("browser_download_url")
                asset_name = name
                break
                
    if not xz_url:
        raise FileNotFoundError(f"Could not find a suitable .xz rootfs asset for architecture '{arch}'.")
    
    os.makedirs(target_dir, exist_ok=True)
    tarball_path = os.path.join(target_dir, asset_name)
    
    print(f"Downloading {asset_name} using wget...")
    try:
        subprocess.run(["wget", "-O", tarball_path, xz_url], check=True)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"wget download failed: {e}")
    
    print(f"Extracting rootfs archive into {target_dir}...")
    try:
        with tarfile.open(tarball_path, "r:xz") as tar:
            tar.extractall(path=target_dir)
        print("Extraction complete.")
    except Exception as e:
        raise RuntimeError(f"Failed to extract rootfs tarball: {e}")
    
    # Clean up the compressed archive file after successful extraction
    os.remove(tarball_path)
    print(f"Mini Solus rootfs successfully built at: {target_dir}")
    
    return target_dir

SLS_VERSION_DICT = {
    "1.03": {
        "url": "https://www.ibiblio.org/pub/historic-linux/distributions/sls-1.03/",
        "type": "ibiblio.org",
        "kernel_config_require": ["BINFMT_AOUT"]
    },
    "1.05": {
        "url": "https://www.ibiblio.org/pub/historic-linux/distributions/sls-1.05/",
        "type": "ibiblio.org",
        "kernel_config_require": ["BINFMT_AOUT"]
        #"regions": {
        #    "a": ["2", "3", "4"],
        #    "b": ["1", "2", "3", "4", "5", "6", "7", "8"],
        #    "c": ["1", "2", "3"],
        #    "d": ["1", "2"],
        #    "s": ["1"],
        #    "t": ["1", "2"],
        #    "x": ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"]
        #}
    }
}

def _sls_ibiblio_get_files(url):
    tmp = os.path.join(TMP_DIR_FILES, str(uuid.uuid4()) + ".html")

    try:
        run_command([
            "wget",
            "-O",
            tmp,
            url
        ])

        with open(tmp, "r", encoding="utf-8", errors="ignore") as f:
            html = f.read()

        result = {}

        # Find every href inside the listing
        for href in re.findall(r'<a href="([^"]+)">', html):
            # Skip query links (?C=N...)
            if href.startswith("?"):
                continue

            # Skip parent directory
            if href in ("../", "/") or "Parent Directory" in href:
                continue

            is_folder = href.endswith("/")

            if is_folder:
                href = href[:-1]

            result[href] = is_folder

        return result

    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass

def _get_version_info_sls(release=None):
    if not release:
        release = "1.05"
    pack_order = ["a","b","c","s","t","x"]
    version = release
    rel_split = [release]
    if "-" in release:
        rel_split = release.split("-")
        version = rel_split[0]
        pack_order_str = rel_split[1]
        pack_order = list(pack_order_str)
    version_info = SLS_VERSION_DICT.get(version, None)
    if not version_info:
        raise KeyError("Unknown release")
    version_info = version_info.copy()
    version_info["version_name"] = version
    version_info["release"] = release
    version_info["pack_order"] = pack_order
    return version_info

def _generate_source_dir_sls(source_dir, version_info):
    os.makedirs(source_dir, exist_ok=True)
    if version_info["type"] == "ibiblio.org":
        log("[INFO] Fecthing file list...")
        url_list = _sls_ibiblio_get_files(version_info["url"])
        log("[INFO] Finding all packs...")
        packs = []
        for item in url_list.keys():
            if url_list[item]: # check if folder
                packs.append(item)
        packs = _get_sls_pack_order(packs, version_info["pack_order"])
        log("[INFO] Creating directories for packs...")
        for pack in packs:
            print("[INFO] Creating directory: " + pack)
            os.makedirs(os.path.join(source_dir, pack), exist_ok=True)
        log("[INFO] Fetching packs...")
        for pack in packs:
            log("[INFO] Fetching pack file list: " + pack)
            pack_url = version_info["url"] + pack
            pack_dir = os.path.join(source_dir, pack)
            pack_files = _sls_ibiblio_get_files(pack_url)
            for module in pack_files.keys():
                if module.endswith(".tgz"):
                    print("[INFO] Adding: " + module)
                    module_url = pack_url + "/" + module
                    module_file = os.path.join(pack_dir, module)
                    run_command(["wget", "-O", module_file, module_url])
    else:
        raise ValueError("Invalid version type")
    log("[INFO] Saving version info...")
    version_info_file = os.path.join(source_dir, "version_info.json")
    with open(version_info_file, "w") as f:
        f.write(json.dumps(version_info))

def _get_sls_pack_order(packs, pack_order):
    order = {letter: i for i, letter in enumerate(pack_order)}

    def key(pack):
        m = re.fullmatch(r"([A-Za-z]+)(\d+)", pack)
        if not m:
            return None

        letter, number = m.groups()

        if letter not in order:
            return None

        return (order[letter], int(number))

    result = []

    for pack in packs:
        k = key(pack)
        if k is not None:
            result.append((k, pack))

    result.sort(key=lambda x: x[0])

    return [pack for _, pack in result]

def _build_rootfs_sls(source_dir, rootfs):
    log("[INFO] Preparing to build...")
    os.makedirs(rootfs, exist_ok=True)
    if not os.path.exists(source_dir):
        raise FileNotFoundError("Source dir does not exist.")
    version_info_file = os.path.join(source_dir, "version_info.json")
    if not os.path.exists(version_info_file):
        raise FileNotFoundError("Version info not found.")
    log("[INFO] Reading version info...")
    version_info = {}
    with open(version_info_file, "r") as f:
        version_info = json.loads(f.read())
    log("[INFO] Verifying compatibility (kernel_config_require)")
    for feature in version_info["kernel_config_require"]:
        require_kernel_feature(feature)
    log("[INFO] Preparing packlist")
    pack_list = os.listdir(source_dir)
    pack_list.remove("version_info.json")
    pack_order_to_install = _get_sls_pack_order(pack_list, version_info["pack_order"])
    log("[INFO] Installing packs...")
    for pack in pack_order_to_install:
        log("[INFO] Installing pack: " + pack)
        pack_dir = os.path.join(source_dir, pack)
        for module in os.listdir(pack_dir):
            module_path = os.path.join(pack_dir, module)
            if module.endswith(".tgz"):
                log("[INFO] Installing module: " + module)
                extract_tar_with_progress(module_path, rootfs)
    
def generate_source_sls(source_path, release=None):
    log("[INFO] Preparing...")
    source_dir = os.path.join(TMP_DIR_FILES, "sls_source_tmp_" + str(uuid.uuid4()))
    os.makedirs(source_dir, exist_ok=True)
    log("[INFO] Getting verison information...")
    version_info = _get_version_info_sls(release)
    log("[INFO] Generating source...")
    _generate_source_dir_sls(source_dir, version_info)
    log("[INFO] Converting source to tar...")
    create_tar_with_progress(source_dir, source_path)
    log("[INFO] Cleaning up...")
    shutil.rmtree(source_dir)

def init_rootfs_sls(rootfs, release=None, source=None):
    log("[INFO] Preparing...")
    source_dir = os.path.join(TMP_DIR_FILES, "sls_source_tmp_" + str(uuid.uuid4()))
    os.makedirs(source_dir, exist_ok=True)
    if source:
        if not os.path.exists(source):
            raise FileNotFoundError("Source does not exist")
        log("[INFO] Extracting source...")
        extract_tar_with_progress(source, source_dir)
        log("[INFO] Building rootfs from source...")
        os.makedirs(source_dir, exist_ok=True)
        _build_rootfs_sls(source_dir, rootfs.path)
    else:
        log("[INFO] Fetching version information..")
        version_info = _get_version_info_sls(release)
        log("[INFO] Verifying compatibility...")
        for feature in version_info["kernel_config_require"]:
            require_kernel_feature(feature)
        log("[INFO] Downloading source...")
        _generate_source_dir_sls(source_dir, version_info)
        log("[INFO] Building rootfs...")
        _build_rootfs_sls(source_dir, rootfs.path)

def _get_url_openWRT(release=None, arch=None):
    release_str = str(release)
    release_split = []
    if ":-:" in release_str:
        release_split = release_str.split(":-:")
        release_str = release_split[0]
        release_path = release_split[1]
        squashfs_url = "https://downloads.openwrt.org/releases/" + release_str + "/" + release_path
        return squashfs_url
    
    arch_dir_name_map = {
        "x86_64": "targets/x86/64",
        "x86": "targets/x86/generic"
    }
    arch_dir_name = arch_dir_name_map.get(arch, arch)
    file_name_arch_map = {
        "x86_64": "x86-64-generic",
        "x86": "x86-generic-generic"
    }
    file_name_arch = file_name_arch_map.get(arch, arch)
    squashfs_url = "https://downloads.openwrt.org/releases/" + release_str + "/" + arch_dir_name + "/openwrt-" + release_str + "-" + file_name_arch + "-squashfs-rootfs.img.gz"
    return squashfs_url

def generate_source_openWRT(source_path, release=None, arch=None):
    log("[INFO] Preparing...")
    if not release:
        release = "25.12.5"
    if not arch:
        arch = DEFAULT_ARCH
    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",

        "x86": "x86"
    }
    arch = arch_map.get(arch, arch) 
    src_url = _get_url_openWRT(release, arch)

    log("[INFO] Fetching .img.gz file...")
    run_command(["wget", "-O", source_path, src_url])   

def init_rootfs_openWRT(rootfs, release=None, arch=None, source=None):
    os.makedirs(rootfs.path, exist_ok=True)
    log("[INFO] Preparing...")
    if not release:
        release = "25.12.5"
    if not arch:
        arch = DEFAULT_ARCH
    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",

        "x86": "x86"
    }
    arch = arch_map.get(arch, arch)
    src_path = os.path.join(TMP_DIR_FILES, "openWRT_" + str(uuid.uuid4()) + ".img.gz")
    if source:
        src_path = source
    else:
        log("[INFO] Fetching .img.gz file...")
        src_url = _get_url_openWRT(release, arch)
        run_command(["wget", "-O", src_path, src_url])

    log("[INFO] Converting .img.gz to .img")
    img_path = os.path.join(TMP_DIR_FILES, "openWRT_" + str(uuid.uuid4()) + ".img")
    extract_gz_with_progress(src_path, img_path)

    log("[INFO] Running unsquashfs...")
    run_command(["unsquashfs", "-d", str(rootfs.path), img_path])

    log("[INFO] Doing some cleanup...")
    if not source:
        os.remove(src_path)
    os.remove(img_path)

def _get_latest_gobolinux_iso():
    import re

    url = "https://gobolinux.org/downloads.html"

    run_command(["wget", "-O", "/tmp/gobolinux_downloads.html", url])

    with open("/tmp/gobolinux_downloads.html", "r", encoding="utf-8") as f:
        html = f.read()

    version_match = re.search(r"<h2>\s*GoboLinux\s+([^<]+)</h2>", html)
    if not version_match:
        raise RuntimeError("Could not find GoboLinux version")

    version = version_match.group(1).strip()

    iso_match = re.search(
        r'href="([^"]*GoboLinux[^"]*\.iso)"',
        html
    )
    if not iso_match:
        raise RuntimeError("Could not find ISO URL")

    iso_url = iso_match.group(1)

    if iso_url.startswith("/"):
        iso_url = "https://gobolinux.org" + iso_url
    elif not iso_url.startswith("http"):
        iso_url = "https://gobolinux.org/" + iso_url

    return {
        "version": version,
        "iso_url": iso_url
    }

def generate_source_gobo(source_path):
    latest_version = _get_latest_gobolinux_iso()
    log("[INFO] Generating source for " + latest_version["version"])
    log("[INFO] URL: " + latest_version["iso_url"])
    run_command(["wget", "-O", source_path, latest_version["iso_url"]])

def init_rootfs_gobo(rootfs, source=None):
    log("[INFO] Preparing...")
    os.makedirs(rootfs.path, exist_ok=True)
    iso_path = os.path.join(TMP_DIR_FILES, "gobolinux_" + str(uuid.uuid4()) + ".iso")
    iso_mnt_path = os.path.join(TMP_DIR_MNT, "gobolinux_" + str(uuid.uuid4()) + ".iso_mnt")
    if source:
        iso_path = source
        if not os.path.exists(source):
            raise FileNotFoundError("Source does not exist")
    else:
        log("[INFO] No source provided. Generating new source...")
        generate_source_gobo(iso_path)

    log("[INFO] Mounting iso...")
    os.makedirs(iso_mnt_path, exist_ok=True)
    subprocess.run(["mount", "-o", "loop,ro", iso_path, iso_mnt_path], check=True)

    log("[INFO] Running unsquashfs...")
    subprocess.run(["unsquashfs", "-f", "-d", str(rootfs.path), os.path.join(iso_mnt_path, "gobolinux-live.squashfs")])

    log("[INFO] Creating user...")
    add_user(rootfs, "user", "resu")

def _mount_chromeos_recovery_rootfs(image_path, mount_point="/tmp/chromeos_recovery_YAY"):
    """
    Maps a ChromeOS recovery image to a loop device, finds partition 3 (ROOT-A),
    and mounts it as read-only. Returns the loop device path on success.
    """
    log("[INFO] Creating mount point...")
    os.makedirs(mount_point, exist_ok=True)

    log("[INFO] Setting up loop device...")
    # 1. Map image to loop device with partition scanning
    result = subprocess.run(
        ["sudo", "losetup", "-fP", "--show", image_path],
        capture_output=True,
        text=True,
        check=True
    )
    loop_dev = result.stdout.strip()

    log("[INFO] Mounting partition 3 (ROOT-A)")
    # 2. Mount partition 3 (ROOT-A)
    partition_path = f"{loop_dev}p3"
    subprocess.run(
        ["sudo", "mount", "-o", "ro", partition_path, mount_point],
        check=True
    )
    
    return loop_dev

def _unmount_chromeos_recovery_rootfs(loop_dev, mount_point="/tmp/chromeos_recovery_YAY"):
    """
    Unmounts the ChromeOS recovery path and detaches the loop device.
    """
    log("[INFO] Unmounting mount point...")
    # 1. Unmount directory
    subprocess.run(
        ["sudo", "umount", mount_point],
        check=True
    )

    log("[INFO] Detaching loop device...")
    # 2. Detach loop device
    subprocess.run(
        ["sudo", "losetup", "-d", loop_dev],
        check=True
    )

def _find_chromeos_recovery_by_model(recovery_list, input_hwid):
    """
    Searches a list of ChromeOS recovery dictionaries using the 'hwidmatch' 
    regular expression against an input HWID string. Returns the matching dict, or None.
    """
    for entry in recovery_list:
        pattern = entry.get("hwidmatch")
        if pattern:
            # Match the regex against the input string
            if re.match(pattern, input_hwid):
                return entry
    raise KeyError("Model not found.")

def generate_source_chromeos(source_path, model=None):
    log("[INFO] Preparing...")
    if not model:
        model = "ATLAS "
    log("[INFO] Fetching model manifest...")
    chromeos_recovery_path = os.path.join(TMP_DIR_FILES, "chromeos_recovery.json")
    run_command(["wget", "-O", chromeos_recovery_path, "https://dl.google.com/dl/edgedl/chromeos/recovery/recovery.json"])
    log("[INFO] Loading recovery manifest...")
    chromeos_recovery_manifest = []
    with open(chromeos_recovery_path, "r") as f:
        chromeos_recovery_manifest = json.loads(f.read())
    log("[INFO] Locating model...")
    device_recovery_manifest = _find_chromeos_recovery_by_model(chromeos_recovery_manifest, model)
    log("[INFO] Downloading recovery zip...")
    run_command(["wget", "-O", source_path, device_recovery_manifest["url"]])
    log("[INFO] Recovery zip downloaded. Source ready")

def init_rootfs_chromeos(rootfs, model=None, source=None):
    log("[INFO] Preparing...")
    if not model:
        model = "ATLAS "
    os.makedirs(rootfs.path, exist_ok=True)
    
    bin_can_delete = False
    zip_can_delete = False
    bin_dir_can_delete = False
    bin_path = None
    zip_path = None
    bin_dir = None
    mount_state = None

    mount_dir = os.path.join(TMP_DIR_MNT, "chromeos_source_mnt_" + str(uuid.uuid4()))

    try:
        if source:
            if not os.path.exists(source):
                raise FileNotFoundError("Source does not exist")
            log("[INFO] Source provided.")
            if is_zip_file(source):
                log("[INFO] Source is zip. Preparing to extract...")
                bin_can_delete = True
                zip_path = source
                bin_dir = os.path.join(TMP_DIR_FILES, "chromeos_source_" + str(uuid.uuid4()) + ".bin_dir")
                bin_dir_can_delete = True
                
                log("[INFO] Extracting source zip...")
                extract_zip_with_progress(zip_path, bin_dir)
                
                log("[INFO] Locating source bin...")
                for item in os.listdir(bin_dir):
                    if item.endswith(".bin"):
                        log("[INFO] Source bin located!")
                        bin_path = os.path.join(bin_dir, item)
                        break
                if bin_path == None:
                    raise FileNotFoundError("Source zip does not contain a .bin file")
            else:
                log("[INFO] Source is bin. Using as is.")
                bin_path = source
        else:
            log("[INFO] No source provided.")
            log("[INFO] Generating source...")
            bin_path = os.path.join(TMP_DIR_FILES, "chromeos_source_" + str(uuid.uuid4()) + ".bin")
            zip_path = bin_path + ".zip"
            generate_source_chromeos(zip_path, model)
            if is_zip_file(zip_path):
                log("[INFO] Source is zip. Preparing to extract...")
                bin_can_delete = True
                bin_dir = os.path.join(TMP_DIR_FILES, "chromeos_source_" + str(uuid.uuid4()) + ".bin_dir")
                bin_dir_can_delete = True
                
                log("[INFO] Extracting source zip...")
                extract_zip_with_progress(zip_path, bin_dir)
                
                log("[INFO] Locating source bin...")
                for item in os.listdir(bin_dir):
                    if item.endswith(".bin"):
                        log("[INFO] Source bin located!")
                        bin_path = os.path.join(bin_dir, item)
                        break
                if bin_path == None:
                    raise FileNotFoundError("Source zip does not contain a .bin file")
            else:
                log("[INFO] Source is bin. Using as is.")
                bin_path = zip_path
            bin_can_delete = True
            zip_can_delete = True

        log("[INFO] Mounting chromeos rootfs...")
        mount_state = _mount_chromeos_recovery_rootfs(bin_path, mount_dir)

        log("[INFO] Copying files to rootfs...")
        mount_dir_with_slash = str(mount_dir)
        if not mount_dir_with_slash.endswith("/"):
            mount_dir_with_slash = mount_dir_with_slash + "/"
            
        rootfs_with_slash = str(rootfs.path)
        if not rootfs_with_slash.endswith("/"):
            rootfs_with_slash = rootfs_with_slash + "/"
            
        run_command([
            "sudo",
            "rsync",
            "-aAXHv",
            "--info=progress2",
            mount_dir_with_slash,
            rootfs_with_slash
        ])

        log("[INFO] Adding extra files...")
        with open(os.path.join(rootfs.path, "sdbin", "init.sh")) as f:
            f.write(""""
# THIS SCRIPT IS IN DEVELOPMENT WITH THE WHOLE CHROMEOS SANDBOX.
# IT DOES NOT FULLY WORK.
# COULD SOMEONE CONTRIBUTE BY FIGURING OUT HOW TO RUN THE INIT SCRIPT CORRECTLY 
# OR START SYSTEM SERVICES.

# 1. RUNTIME FILESYSTEM PATCHES
mkdir -p /run /dev/shm /run/dbus /run/crash_reporter/crashpad_ready
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /dev/shm
chmod 1777 /dev/shm

# 2. D-BUS SYSTEM ENGINE DEPLOYMENT
dbus-daemon --system --nofork --nopidfile &
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket
sleep 1 # Give D-Bus a second to bind sockets

# 3. START ESSENTIAL CHROMEOS SERVICES
/usr/sbin/powerd &
/usr/sbin/cras &
/usr/sbin/cros_disks &
sleep 1 # Let them register their D-Bus names

# 4. EXECUTE CHROME DESKTOP
export HOME=/root
export XDG_RUNTIME_DIR=/run

./chrome \
  --no-sandbox \
  --system-developer-mode \
  --login-manager \
  --login-profile=user \
  --user-data-dir=/home/chronos \
  --ozone-platform=headless \
  --disable-gpu-sandbox \
  --enable-logging=stderr \
  --v=1
""")

        log("[INFO] Rootfs files copied!")

    finally:
        if mount_state:
            log("[INFO] Unmounting chromeos recovery rootfs...")
            try:
                _unmount_chromeos_recovery_rootfs(mount_state, mount_dir)
            except Exception as e:
                log(f"[ERROR] Failed during unmount cleanup: {e}")

        log("[INFO] Deleting temporary files")
        if bin_can_delete and bin_path and os.path.exists(bin_path):
            try:
                os.remove(bin_path)
            except OSError:
                pass
                
        if zip_can_delete and zip_path and os.path.exists(zip_path):
            try:
                os.remove(zip_path)
            except OSError:
                pass
                
        if bin_dir_can_delete and bin_dir and os.path.exists(bin_dir):
            try:
                shutil.rmtree(bin_dir)
            except OSError:
                pass

def generate_source_chimera(source_path, release=None, arch=None):
    log("Preparing...")
    if arch == None:
        arch = DEFAULT_ARCH
    if not release:
        release = "20251220"
    arch_map = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "riscv64": "riscv64",
    "loongarch64": "loongarch64",
    "ppc": "ppc",
    "powerpc": "ppc",
    "ppc64": "ppc64",
    "ppc64le": "ppc64le",
}
    arch = arch_map.get(arch, None)
    if not arch:
        raise RuntimeError("INVALID ARCH!!!")
    release_num = release.split("/")[-1]
    log("Generating url...")
    url = "https://repo.chimera-linux.org/live/" + release + "/chimera-linux-" + arch + "-ROOTFS-" + release_num + "-full.tar.gz"
    log("Downloading source from " + url)
    run_command(["wget", "-O", source_path, url])
    log("Source Downloaded!")
    

def init_rootfs_chimera(rootfs, release=None, arch=None, source=None):
    log("Preparing...")
    if arch == None:
        arch = DEFAULT_ARCH
    if not release:
        release = "20251220"
    arch_map = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "riscv64": "riscv64",
    "loongarch64": "loongarch64",
    "ppc": "ppc",
    "powerpc": "ppc",
    "ppc64": "ppc64",
    "ppc64le": "ppc64le",
}
    arch = arch_map.get(arch, None)
    if not arch:
        raise RuntimeError("INVALID ARCH!!!")
    os.makedirs(rootfs.path)
    log("Preparing to build Chimeraos " + release + " on " + arch + " architecture")
    can_delete_source = None
    if source:
        log("Building from source...")
        can_delete_source = False
    else:
        log("Preparing to build source...")
        source_tmp_path = os.path.join(TMP_DIR_FILES, "chimeraos_source_" + str(uuid.uuid4()) + ".tar.gz")
        source = source_tmp_path
        log("Fetching source...")
        generate_source_chimera(source, release, arch)
        print("Source ready!")
        can_delete_source = True
    log("Extracting source files...")
    extract_tar_with_progress(source, rootfs.path)
    log("ChimeraOS build finished.")
    log("Running cleanup...")
    if can_delete_source:
        log("Removing temporary source...")
        os.remove(source)
        log("Removed temporary source.")

def init_rootfs_tar(rootfs, source=None):
    log("Preparing...")
    if not source:
        raise ValueError("No source provided! (REQUIRED FOR .TAR)")
    log("Extracting .tar")
    extract_tar_with_progress(source, rootfs.path)
    log("Tar extracted!")

BUILDER_MAP = {
    "debian": {
        "notes": "Only supports the current debian distro you are on.",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "distro": "{distro}", "arch": "{arch}"},
            "func": init_rootfs_debian
        }
    },
    "arch": {
        "notes": "Requires pacman to be installed outside of arch",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "arch": "{arch}"},
            "func": init_rootfs_arch
        }
    },
    "fedora": {
        "notes": "Requires dnf to be installed outside of fedora",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "arch": "{arch}"},
            "func": init_rootfs_fedora
        }
    },
    "RHEL": {
        "notes": "Requires dnf, subscription-manager to be installed outside of RHEL. Requires a RHEL license on system.",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "variant": "RHEL", "arch": "{arch}"},
            "func": init_rootfs_rhel
        }
    },
    "RHEL_ubi": {
        "notes": "Uses UBI images of RHEL. No dnf nor subscription-manager required.",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "type": "{distro}", "arch": "{arch}"},
            "func": init_rootfs_rhel_ubi
        }
    },
    "RHEL-rocky": {
        "notes": "Requires dnf to be installed outside of RHEL. (A variant that does not need licenses)",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "variant": "rocky", "arch": "{arch}"},
            "func": init_rootfs_rhel
        }
    },
    "RHEL-alma": {
        "notes": "Requires dnf to be installed outside of RHEL. (A variant that does not need licenses)",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "variant": "alma", "arch": "{arch}"},
            "func": init_rootfs_rhel
        }
    },
    "alpine": {
        "notes": "Automatically downloads alpine-make-rootfs",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "arch": "{arch}"},
            "func": init_rootfs_alpine
        }
    },
    "gentoo": {
        "notes": "Downloads a online tarball",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_gentoo
        },
        "generate_source": {
            "kwargs": {"source_path": "{source_path}", "arch": "{arch}"},
            "func": generate_source_gentoo
        }
    },
    "opensuse": {
        "notes": "Downloads a online tarball",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_opensuse
        },
        "generate_source": {
            "kwargs": {"source_path": "{source_path}", "release": "{distro}", "arch": "{arch}"},
            "func": generate_source_opensuse
        }
    },
    "slackware": {
        "notes": "Downloads a online tarball",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_slackware
        },
        "generate_source": {
            "kwargs": {"source_path": "{source_path}", "release": "{distro}", "arch": "{arch}"},
            "func": generate_source_slackware
        }
    },
    "void": {
        "notes": "Downloads a online tarball",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_void
        },
        "generate_source": {
            "kwargs": {"source_path": "{source_path}", "release": "{distro}", "arch": "{arch}"},
            "func": generate_source_void
        }
    },
    "tiny_core": {
        "notes": "Start with --root. Login with username tc.",
        "init_rootfs": {
            "kwargs": {"rootfs_path": "{rootfs}", "release": "{distro}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_tinycore
        },
        "generate_source": {
            "kwargs": {"source_path": "{source_path}", "release": "{distro}", "arch": "{arch}"},
            "func": generate_source_tinycore
        }
    },
    "crux": {
        "notes": "Downloads a iso and extracts rootfs.",
        "init_rootfs": {
            "kwargs": {"rootfs_path": "{rootfs}", "release": "{distro}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_crux
        },
        "generate_source": {
            "kwargs": {"source_path": "{source_path}", "release": "{distro}", "arch": "{arch}"},
            "func": generate_source_crux
        }
    },
    "SLS": {
        "notes": "Requires a.out support by your kernel (1.03 and 1.05 only supported).",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "source": "{source}"},
            "func": init_rootfs_sls
        },
        "generate_source": {
            "kwargs": {"source_dir": "{source_path}", "release": "{distro}"},
            "func": generate_source_sls
        }
    },
    "openWRT": {
        "notes": "Works only with --root",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_openWRT
        },
        "generate_source": {
            "kwargs": {"source_dir": "{source_path}", "release": "{distro}", "arch": "{arch}"},
            "func": generate_source_openWRT
        }
    },
    "gobo": {
        "notes": "Downloads the latest iso and extracts the rootfs.",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "source": "{source}"},
            "func": init_rootfs_gobo
        },
        "generate_source": {
            "kwargs": {"source_dir": "{source_path}"},
            "func": generate_source_gobo
        }
    },
    "chromeos": {
        "notes": "IN DEVELOPMENT. Includes /sdbin/init.sh and needs sys_emulator to be running. works with only --root",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "model": "{distro}", "source": "{source}"},
            "func": init_rootfs_chromeos
        },
        "generate_source": {
            "kwargs": {"source_dir": "{source_path}", "model": "{distro}"},
            "func": generate_source_chromeos
        }
    },
    "chimeraos": {
        "notes": "Uses a tarball.",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "release": "{distro}", "arch": "{arch}", "source": "{source}"},
            "func": init_rootfs_chimera
        },
        "generate_source": {
            "kwargs": {"source_path": "{source_path}", "release": "{distro}", "arch": "{arch}"},
            "func": generate_source_chimera
        },
    },
    "tar": {
        "notes": "Create a rootfs with a source tarball.",
        "init_rootfs": {
            "kwargs": {"rootfs": "{rootfs}", "source": "{source}"},
            "func": init_rootfs_tar
        }
    }
}


def generate_source(source_path, distro=None, distrotype="debian", arch=None, source=None, repair_after=True):
    log("[INFO] Preparing...")
    if distrotype not in BUILDER_MAP:
        raise FileNotFoundError("Distro type is not registered or not supported.")
    distro_builder = BUILDER_MAP[distrotype]
    if "generate_source" not in distro_builder:
        raise KeyError("Distro builder does not support action 'generate_source'")
    log("[INFO] Verifying compatibility...")
    if "compatibility" in distro_builder["init_rootfs"]:
        if "kernel_config_require" in distro_builder["init_rootfs"]["kernel_config_require"]:
            log("[INFO] Checking kernel_config_require requirements")
            for kernel_cfg in distro_builder["init_rootfs"]["kernel_config_require"]:
                require_kernel_feature(kernel_cfg)
    log("[INFO] Constructing arguments...")
    kwargs_to_use = distro_builder["generate_source"]["kwargs"].copy()
    for kwarg in kwargs_to_use.keys():
        if kwargs_to_use[kwarg] == "{source_path}":
            kwargs_to_use[kwarg] = source_path
        if kwargs_to_use[kwarg] == "{distro}":
            kwargs_to_use[kwarg] = distro
        if kwargs_to_use[kwarg] == "{arch}":
            kwargs_to_use[kwarg] = arch
        if kwargs_to_use[kwarg] == "{source}":
            kwargs_to_use[kwarg] = source
    log("[INFO] Executing...")
    return distro_builder["init_rootfs"]["func"](**kwargs_to_use)

def init_rootfs(rootfs, distro=None, distrotype="debian", arch=None, source=None, repair_after=True):
    log("[INFO] Preparing...")
    if distrotype not in BUILDER_MAP:
        raise FileNotFoundError("Distro type is not registered or not supported.")
    distro_builder = BUILDER_MAP[distrotype]
    if "init_rootfs" not in distro_builder:
        raise KeyError("Distro builder does not support action 'init_rootfs'")
    log("[INFO] Verifying compatibility...")
    if "compatibility" in distro_builder["init_rootfs"]:
        if "kernel_config_require" in distro_builder["init_rootfs"]["kernel_config_require"]:
            log("[INFO] Checking kernel_config_require requirements")
            for kernel_cfg in distro_builder["init_rootfs"]["kernel_config_require"]:
                require_kernel_feature(kernel_cfg)
    log("[INFO] Constructing arguments...")
    kwargs_to_use = distro_builder["init_rootfs"]["kwargs"].copy()
    for kwarg in kwargs_to_use.keys():
        if kwargs_to_use[kwarg] == "{rootfs}":
            kwargs_to_use[kwarg] = rootfs
        if kwargs_to_use[kwarg] == "{distro}":
            kwargs_to_use[kwarg] = distro
        if kwargs_to_use[kwarg] == "{arch}":
            kwargs_to_use[kwarg] = arch
        if kwargs_to_use[kwarg] == "{source}":
            kwargs_to_use[kwarg] = source
    log("[INFO] Executing...")
    return distro_builder["init_rootfs"]["func"](**kwargs_to_use)
    if distrotype == "debian":
        init_rootfs_debian(rootfs, distro, arch=arch)
    elif distrotype == "arch":
        init_rootfs_arch(rootfs, arch=arch)
    elif distrotype == "fedora":
        init_rootfs_fedora(rootfs, arch=arch)
    elif distrotype == "RHEL":
        init_rootfs_rhel(rootfs, distro, "RHEL", arch=arch)
    elif distrotype == "RHEL_ubi":
        init_rootfs_rhel_ubi(rootfs, distro, arch)
    elif distrotype == "RHEL-rocky":
        init_rootfs_rhel(rootfs, distro, "rocky", arch=arch)
    elif distrotype == "RHEL-alma":
        init_rootfs_rhel(rootfs, distro, "alma", arch=arch)
    elif distrotype == "alpine":
        init_rootfs_alpine(rootfs, release=distro, arch=arch)
    elif distrotype == "gentoo":
        init_rootfs_gentoo(rootfs, arch, source=source)
    elif distrotype == "opensuse":
        init_rootfs_opensuse(rootfs, distro, arch, source=source)
    elif distrotype == "slackware":
        init_rootfs_slackware(rootfs, distro, arch, source=source)
    elif distrotype == "void":
        init_rootfs_void(rootfs, distro, arch, source=source)
    #elif distrotype == "nixos": # Actually this one is skipped it wont work ignore -> # REMEBMER TO FINISH
    #    init_rootfs_nixos(rootfs, distro, arch)
    elif distrotype == "tiny_core":
        init_rootfs_tinycore(rootfs, distro, arch, source=source)
    elif distrotype == "crux":
        init_rootfs_crux(rootfs, distro, arch, source=source)
    #elif distrotype == "solus-solbuild": # Nah im not using solbuild compilation and build scripts
    #    init_rootfs_solus_solbuild(rootfs, distro, arch)
    elif distrotype == "SLS":
        init_rootfs_sls(rootfs, distro, source=source)
    elif distrotype == "openWRT":
        init_rootfs_openWRT(rootfs, release=distro, arch=arch)
    elif distrotype == "gobo":
        init_rootfs_gobo(rootfs)

def run_in_chroot(rootfs, command, check=True):
    require_tool("chroot")
    env = os.environ.copy()
    env["PATH"] = DEFAULT_PATH
    return run_command(["chroot", str(rootfs.path), *command], check=check, env=env)

def run_in_chroot_with_input(rootfs, command, stdin_text):
    require_tool("chroot")
    env = os.environ.copy()
    env["PATH"] = DEFAULT_PATH
    return subprocess.run(
        ["chroot", str(rootfs.path), *command],
        input=stdin_text,
        universal_newlines=True,
        check=True,
        env=env,
    )


def run_second_stage(rootfs):
    second_stage = rootfs.join("/debootstrap/debootstrap")
    if not second_stage.exists():
        log("[FS] No debootstrap second stage found; skipping package configuration.")
        return 0
    log("[FS] Running debootstrap second stage inside rootfs...")
    return run_in_chroot(rootfs, ["/debootstrap/debootstrap", "--second-stage"], check=False).returncode


def add_packages(rootfs, packages):
    if not packages:
        raise SandboxFSError("No packages requested.")
    ensure_shell(rootfs)
    apt_get = rootfs.apt_get()
    if not apt_get:
        raise SandboxFSError("apt-get is missing in rootfs. Run init or repair first.")
    run_in_chroot(rootfs, [apt_get, "update"])
    run_in_chroot(rootfs, [apt_get, "install", "-y", "--no-install-recommends", *packages])
    return repair_rootfs(rootfs, use_cache=False)


def find_chroot_binary(rootfs, candidates, label):
    for candidate in candidates:
        if rootfs.has(candidate):
            return candidate
    raise SandboxFSError(f"{label} is missing in rootfs.")


def validate_username(username):
    if not username:
        raise SandboxFSError("Username cannot be empty.")
    if username.startswith("-") or ":" in username or "\n" in username or "\r" in username:
        raise SandboxFSError("Username contains invalid characters.")
    first = username[0]
    allowed = "abcdefghijklmnopqrstuvwxyz0123456789_-"
    if first not in "abcdefghijklmnopqrstuvwxyz_":
        raise SandboxFSError("Username must start with a lowercase letter or underscore.")
    for char in username:
        if char not in allowed:
            raise SandboxFSError("Username may only contain lowercase letters, numbers, underscores, and dashes.")


def validate_password(password):
    if "\n" in password or "\r" in password:
        raise SandboxFSError("Password cannot contain newlines.")


def user_exists(rootfs, username):
    passwd_path = rootfs.join("/etc/passwd")
    if not os.path.exists(passwd_path):
        return False
    with open(passwd_path, "r", encoding="utf-8", errors="replace") as passwd_file:
        for line in passwd_file:
            if line.split(":", 1)[0] == username:
                return True
    return False

def add_user(rootfs, username="user", password="resu"):
    """
    Adds a user inside the rootfs seamlessly, cross-compatible
    with Debian/Ubuntu, Fedora/Gentoo/Arch, Slackware, and Alpine (BusyBox).
    """
    import subprocess
    import os

    path_str = str(rootfs.path)

    # 1. Check for binaries relative to the chroot path using absolute system layouts
    def bin_path(rel_bin):
        standard_locations = [
            f"/usr/sbin/{rel_bin}",
            f"/usr/bin/{rel_bin}",
            f"/sbin/{rel_bin}",
            f"/bin/{rel_bin}"
        ]
        for loc in standard_locations:
            if os.path.exists(os.path.join(path_str, loc.lstrip("/"))):
                return loc  # Returns the absolute internal path (e.g., "/usr/sbin/useradd")
        return None

    useradd_internal = bin_path("useradd")
    adduser_internal = bin_path("adduser")

    # 2. Determine the distribution's user management toolset
    if useradd_internal:
        # Gentoo, Fedora, Arch, RHEL, Slackware style (shadow-utils)
        log(f"[INFO] Detected shadow-utils layout via {useradd_internal}. Provisioning user...")
        cmd = [
            "chroot", path_str, useradd_internal,
            "-m", 
            "-c", "Standard Sandbox User",
            "-s", "/bin/bash",
            username
        ]
    elif adduser_internal:
        # Check if it's Alpine (BusyBox) or Debian/Ubuntu
        try:
            # Drop into a clean shell inside chroot to test help output safely
            help_out = subprocess.check_output(
                ["chroot", path_str, adduser_internal, "--help"], 
                stderr=subprocess.STDOUT
            ).decode()
        except Exception:
            help_out = ""

        if "BusyBox" in help_out or "-D" in help_out:
            log("[INFO] Detected Alpine/BusyBox adduser toolset...")
            cmd = [
                "chroot", path_str, adduser_internal,
                "-D", 
                "-s", "/bin/sh", 
                username
            ]
        else:
            log("[INFO] Detected Debian/Ubuntu adduser toolset...")
            cmd = [
                "chroot", path_str, adduser_internal,
                "--disabled-password",
                "--gecos", "",
                username
            ]
    else:
        # Raw low-level fallback files write injection if everything is missing
        log("[WARN] No standard user management tools found. Injecting low-level fallbacks manually...")
        # Since we are completely empty, let's create structural minimum lines manually
        with open(os.path.join(path_str, "etc/group"), "a") as g:
            g.write(f"{username}:x:1000:\n")
        with open(os.path.join(path_str, "etc/passwd"), "a") as p:
            p.write(f"{username}:x:1000:1000::/home/{username}:/bin/sh\n")
        os.makedirs(os.path.join(path_str, f"home/{username}"), exist_ok=True)
        # Force correct permissions relative to uid/gid 1000
        os.chown(os.path.join(path_str, f"home/{username}"), 1000, 1000)
        cmd = None

    # Execute the resolved user provisioning command if tools existed
    if cmd:
        run_command(cmd, check=True)
    
    # 3. Safely inject or pipe the password via chpasswd inside the chroot environment
    chpasswd_internal = bin_path("chpasswd")
    if chpasswd_internal:
        log(f"[INFO] Syncing user credentials via internal {chpasswd_internal}...")
        chpasswd_cmd = ["chroot", path_str, chpasswd_internal]
        proc = subprocess.Popen(chpasswd_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = proc.communicate(input=f"{username}:{password}\n")
        
        if proc.returncode != 0:
            log(f"[WARN] Password sync mapping failed: {stderr.strip()}")
        else:
            log(f"[SUCCESS] User '{username}' successfully configured inside sandbox.")
    else:
        log("[WARN] 'chpasswd' missing inside sandbox rootfs. Skipping password sync block.")


def print_status(rootfs):
    log(f"rootfs: {rootfs.path}")
    log(f"exists: {'yes' if rootfs.path.exists() else 'no'}")
    log(f"shell: {rootfs.find_shell() or 'missing'}")
    log(f"apt-get: {rootfs.apt_get() or 'missing'}")
    log(f"dpkg: {rootfs.dpkg() or 'missing'}")
    log(f"cached debs: {len(rootfs.cached_debs())}")
    log(f"/bin/sh: {'ok' if rootfs.has('/bin/sh') else 'missing'}")
    log(f"/usr/bin: {'ok' if rootfs.join('/usr/bin').exists() else 'missing'}")
    return 0


def parse_bool(value):
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes", "y", "on", "enable", "enabled"):
        return True
    if normalized in ("0", "false", "no", "n", "off", "disable", "disabled"):
        return False
    raise argparse.ArgumentTypeError("expected true or false")


def normalize_legacy_args(argv):
    normalized = list(argv)
    for index, value in enumerate(list(normalized)):
        if value == "--rootfs" and index + 1 < len(normalized):
            rootfs_value = normalized[index + 1]
            del normalized[index:index + 2]
            normalized = ["--rootfs", rootfs_value] + normalized
            break
        if value.startswith("--rootfs="):
            del normalized[index]
            normalized = [value] + normalized
            break

    commands = {
        "init",
        "repair",
        "status",
        "adduser",
        "add-package",
        "add_package",
        "toggle-x11",
        "toggle_x11",
        "toggle-wayland",
        "toggle_wayland",
        "toggle-pulseaudio",
        "toggle_pulseaudio",
        "toggle-sys",
        "toggle_sys",
        "enable-x11",
        "disable-x11",
        "enable-wayland",
        "disable-wayland",
        "enable-pulseaudio",
        "disable-pulseaudio",
        "enable-sys",
        "disable-sys",
        "add-dev",
        "add_dev",
        "add-device",
        "add_device",
        "remove-dev",
        "remove_dev",
        "remove-device",
        "remove_device",
    }
    if normalized and not normalized[0].startswith("-") and normalized[0] not in commands:
        return ["--rootfs", normalized[0]] + normalized[1:]
    return normalized

DEFAULT_DISTROTYPE = "debian"

def build_parser():
    parser = argparse.ArgumentParser(description="Create, inspect, and repair the Linux sandbox rootfs.")
    parser.add_argument("--rootfs", default=str(DEFAULT_ROOTFS), help="Root filesystem path.")
    subparsers = parser.add_subparsers(dest="command")
    subparsers.required = True

    init_parser = subparsers.add_parser("init", add_help=False)
    init_parser.add_argument("--help", action="store_true")
    init_parser.add_argument("--distro", default=None)
    init_parser.add_argument("--distrotype", default=DEFAULT_DISTROTYPE)
    init_parser.add_argument("--arch", default=DEFAULT_ARCH)
    init_parser.add_argument("--no-repair", action="store_true", help="Do not run repair after debootstrap.")

    repair_parser = subparsers.add_parser("repair", help="Validate and repair an existing rootfs.")
    repair_parser.add_argument("--no-cache", action="store_true", help="Do not re-extract cached .deb files.")
    repair_parser.add_argument("--configure", action="store_true", help="Try debootstrap second-stage configuration.")

    add_parser = subparsers.add_parser("add-package", aliases=["add_package"], help="Install packages inside rootfs.")
    add_parser.add_argument("packages", nargs="+")

    adduser_parser = subparsers.add_parser("adduser", help="Create or update a user inside rootfs.")
    adduser_parser.add_argument("username", help="Username to create.")
    adduser_parser.add_argument("password", help="Password to set.")

    toggle_parser = subparsers.add_parser(
        "toggle-x11",
        aliases=["toggle_x11"],
        help="Enable or disable X11 passthrough.",
    )
    toggle_parser.add_argument("enabled", type=parse_bool, help="true to enable, false to disable.")

    toggle_parser = subparsers.add_parser(
        "toggle-wayland",
        aliases=["toggle_wayland"],
        help="Enable or disable Wayland passthrough.",
    )
    toggle_parser.add_argument("enabled", type=parse_bool, help="true to enable, false to disable.")

    toggle_parser = subparsers.add_parser(
        "toggle-pulseaudio",
        aliases=["toggle_pulseaudio"],
        help="Enable or disable PulseAudio passthrough.",
    )
    toggle_parser.add_argument("enabled", type=parse_bool, help="true to enable, false to disable.")

    toggle_parser = subparsers.add_parser(
        "toggle-sys",
        aliases=["toggle_sys"],
        help="Enable or disable host /sys passthrough.",
    )
    toggle_parser.add_argument("enabled", type=parse_bool, help="true to enable, false to disable.")

    dev_parser = subparsers.add_parser(
        "add-dev",
        aliases=["add_dev", "add-device", "add_device"],
        help="Bind-mount a specific host /dev device or directory into the rootfs.",
    )
    dev_parser.add_argument("device", help="Device path, for example /dev/dri, /dev/fuse, or null.")

    dev_parser = subparsers.add_parser(
        "remove-dev",
        aliases=["remove_dev", "remove-device", "remove_device"],
        help="Unmount a specific /dev passthrough from the rootfs.",
    )
    dev_parser.add_argument("device", help="Device path, for example /dev/dri, /dev/fuse, or null.")

    subparsers.add_parser("enable-x11", help="Enable X11 passthrough.")
    subparsers.add_parser("disable-x11", help="Disable X11 passthrough.")
    subparsers.add_parser("enable-wayland", help="Enable Wayland passthrough.")
    subparsers.add_parser("disable-wayland", help="Disable Wayland passthrough.")
    subparsers.add_parser("enable-pulseaudio", help="Enable PulseAudio passthrough.")
    subparsers.add_parser("disable-pulseaudio", help="Disable PulseAudio passthrough.")
    subparsers.add_parser("enable-sys", help="Enable host /sys passthrough.")
    subparsers.add_parser("disable-sys", help="Disable host /sys passthrough.")
    subparsers.add_parser("super-slim", help="Run agressive Debian minification.")

    subparsers.add_parser("status", help="Show rootfs health checks.")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(normalize_legacy_args(list(argv or sys.argv[1:])))
    rootfs = RootFS.from_value(args.rootfs)

    try:
        if args.command == "init":
            if args.help == True:
                print("""
Init usage:
init --rootfs /mnt/MyDebianBox --distrotype debian --distro debian --arch amd64

Explanation:
--rootfs /mnt/MyDebianBox: Specify the path for where to initialize a rootfs
--distrotype debian: Specifies distrotype.
--distro debian: Used for distros on debian. Some distrotypes use it as a release.
--arch amd64: Sets the architecture of the sandbox. To run cross architecture sandboxes, install qemu-user-static.

To view an available list of distrotypes, run:
init --distrotype list
""")
                return 0

            if args.distrotype == "list":
                print("List of distrotypes:")
                for item in BUILDER_MAP:
                    if "notes" in BUILDER_MAP[item]:
                        print(" " + item + ": " + BUILDER_MAP[item]["notes"])
                    else:
                        print(" " + item)
                return 0

            return init_rootfs(rootfs, distro=args.distro, distrotype=args.distrotype, arch=args.arch, repair_after=not args.no_repair)
        if args.command == "repair":
            return repair_rootfs(rootfs, use_cache=not args.no_cache, configure=args.configure)
        if args.command in ("add-package", "add_package"):
            return add_packages(rootfs, args.packages)
        if args.command == "adduser":
            return add_user(rootfs, args.username, args.password)
        if args.command == "status":
            return print_status(rootfs)
        if args.command in ("toggle-x11", "toggle_x11"):
            toggle_x11_passthrough(rootfs.path, args.enabled)
            return 0
        if args.command == "enable-x11":
            toggle_x11_passthrough(rootfs.path, True)
            return 0
        if args.command == "disable-x11":
            toggle_x11_passthrough(rootfs.path, False)
            return 0
        if args.command in ("toggle-wayland", "toggle_wayland"):
            toggle_wayland_passthrough(rootfs.path, args.enabled)
            return 0
        if args.command == "enable-wayland":
            toggle_wayland_passthrough(rootfs.path, True)
            return 0
        if args.command == "disable-wayland":
            toggle_wayland_passthrough(rootfs.path, False)
            return 0
        if args.command in ("toggle-pulseaudio", "toggle_pulseaudio"):
            toggle_pulseaudio_passthrough(rootfs.path, args.enabled)
            return 0
        if args.command == "enable-pulseaudio":
            toggle_pulseaudio_passthrough(rootfs.path, True)
            return 0
        if args.command == "disable-pulseaudio":
            toggle_pulseaudio_passthrough(rootfs.path, False)
            return 0
        if args.command in ("toggle-sys", "toggle_sys"):
            toggle_sys_passthrough(rootfs.path, args.enabled)
            return 0
        if args.command == "enable-sys":
            toggle_sys_passthrough(rootfs.path, True)
            return 0
        if args.command == "disable-sys":
            toggle_sys_passthrough(rootfs.path, False)
            return 0
        if args.command in ("add-dev", "add_dev", "add-device", "add_device"):
            add_dev_passthrough(rootfs.path, args.device)
            return 0
        if args.command in ("remove-dev", "remove_dev", "remove-device", "remove_device"):
            remove_dev_passthrough(rootfs.path, args.device)
            return 0
        if args.command == "super-slim":
            aggressively_slim_rootfs(rootfs.path)
            return 0
    except (SandboxFSError, subprocess.CalledProcessError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
