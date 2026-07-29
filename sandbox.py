#!/usr/bin/env python3

import argparse
import ctypes
import ctypes.util
import errno
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

from sandbox_fs_manager import DEFAULT_PATH, DEFAULT_ROOTFS, RootFS, SandboxFSError, repair_rootfs, find_pulseaudio_server


CGROUP_ROOT = "/sys/fs/cgroup"
CGROUP_CPU_PERIOD_US = 100000
PR_SET_NO_NEW_PRIVS = 38
SECCOMP_CHILD_ARG = "__seccomp-child"
SECCOMP_ACT_KILL_THREAD = 0x00000000
SECCOMP_ACT_TRAP = 0x00030000
SECCOMP_ACT_ERRNO = 0x00050000
SECCOMP_ACT_TRACE = 0x7ff00000
SECCOMP_ACT_LOG = 0x7ffc0000
SECCOMP_ACT_ALLOW = 0x7fff0000
SECCOMP_ACT_KILL_PROCESS = 0x80000000
SECCOMP_ACTION_ALIASES = {
    "allow": "allow",
    "errno": "errno",
    "deny": "errno",
    "eperm": "errno",
    "kill": "kill_process",
    "kill_process": "kill_process",
    "kill-process": "kill_process",
    "kill_thread": "kill_thread",
    "kill-thread": "kill_thread",
    "trap": "trap",
    "trace": "trace",
    "log": "log",
}
CGROUP_LIMIT_KEYS = (
    "max_cpu",
    "max_mem",
    "min_mem",
    "max_swap",
    "max_proc",
    "max_io_read",
    "max_io_write",
)
CGROUP_SETTING_ALIASES = {
    "max_cpu": "max_cpu",
    "max-cpu": "max_cpu",
    "max_mem": "max_mem",
    "max-mem": "max_mem",
    "min_mem": "min_mem",
    "min-mem": "min_mem",
    "max_swap": "max_swap",
    "max-swap": "max_swap",
    "max_proc": "max_proc",
    "max-proc": "max_proc",
    "max_io_read": "max_io_read",
    "max-io-read": "max_io_read",
    "max_io_write": "max_io_write",
    "max-io-write": "max_io_write",
    "disable_cgroups": "disable_cgroups",
    "disable-cgroups": "disable_cgroups",
}


def require_linux():
    if os.name == "nt":
        raise SandboxFSError("Run this from Linux or WSL; chroot/unshare are not available in Windows PowerShell.")


def require_tool(name):
    if not shutil.which(name):
        raise SandboxFSError(f"Required tool not found: {name}")


def command_to_shell(command):
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise SandboxFSError("Missing command to run inside the sandbox.")
    if len(command) == 1:
        return command[0]
    return shlex.join(command)


def parse_size(value):
    text = value.strip()
    match = re.match(r"^(\d+(?:\.\d+)?)([kmgt]?i?b?|b)?$", text, re.IGNORECASE)
    if not match:
        raise SandboxFSError(f"Invalid size: {value}")
    number = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    multipliers = {
        "": 1,
        "b": 1,
        "k": 1024,
        "kb": 1024,
        "kib": 1024,
        "m": 1024 ** 2,
        "mb": 1024 ** 2,
        "mib": 1024 ** 2,
        "g": 1024 ** 3,
        "gb": 1024 ** 3,
        "gib": 1024 ** 3,
        "t": 1024 ** 4,
        "tb": 1024 ** 4,
        "tib": 1024 ** 4,
    }
    if unit not in multipliers:
        raise SandboxFSError(f"Invalid size unit: {value}")
    return int(number * multipliers[unit])


def parse_cpu_percent(value):
    text = value.strip()
    if not text.endswith("%"):
        raise SandboxFSError("--max-cpu must be a percentage like 50%")
    try:
        percent = float(text[:-1])
    except ValueError:
        raise SandboxFSError(f"Invalid CPU percentage: {value}")
    if percent <= 0:
        raise SandboxFSError("--max-cpu must be greater than 0%")
    quota = int(CGROUP_CPU_PERIOD_US * percent / 100.0)
    return max(1, quota)

def parse_positive_int(value, label):
    try:
        parsed = int(value)
    except ValueError:
        raise SandboxFSError(f"{label} must be an integer")
    if parsed <= 0:
        raise SandboxFSError(f"{label} must be greater than 0")
    return parsed


def parse_json_bool(value, label):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off"):
            return False
    raise SandboxFSError(f"{label} must be true or false")


def normalize_cgroup_value(value, label):
    if value is None:
        return None
    if isinstance(value, bool):
        raise SandboxFSError(f"{label} must not be true or false")
    return str(value)


def load_cgroup_settings(path):
    if not path:
        return {}

    settings_path = Path(path).expanduser()
    try:
        with open(settings_path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except ValueError as exc:
        raise SandboxFSError(f"Invalid cgroups JSON file {settings_path}: {exc}")
    except OSError as exc:
        raise SandboxFSError(f"Could not read cgroups file {settings_path}: {exc}")

    if isinstance(loaded, dict) and "cgroups" in loaded:
        loaded = loaded["cgroups"]
    if not isinstance(loaded, dict):
        raise SandboxFSError("--cgroups-file must contain a JSON object")

    normalized = {}
    unknown = []
    for key, value in loaded.items():
        setting_key = CGROUP_SETTING_ALIASES.get(str(key))
        if setting_key is None:
            unknown.append(str(key))
            continue
        if setting_key == "disable_cgroups":
            normalized[setting_key] = parse_json_bool(value, key)
        else:
            normalized[setting_key] = normalize_cgroup_value(value, key)

    if unknown:
        allowed = ", ".join(sorted(CGROUP_SETTING_ALIASES))
        raise SandboxFSError(
            "Unknown cgroups setting(s): "
            + ", ".join(sorted(unknown))
            + ". Allowed settings: "
            + allowed
        )
    return normalized


def parse_errno_value(value, label):
    if value is None:
        return errno.EPERM
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            parsed = int(text)
        else:
            name = text.upper()
            if not name.startswith("E"):
                name = "E" + name
            parsed = getattr(errno, name, None)
            if parsed is None:
                raise SandboxFSError(f"{label} has unknown errno: {value}")
    else:
        raise SandboxFSError(f"{label} must be an errno name or number")
    if parsed <= 0 or parsed > 4095:
        raise SandboxFSError(f"{label} errno must be between 1 and 4095")
    return parsed


def parse_seccomp_action(value, default_errno=None):
    if value is None:
        value = "errno"
    if not isinstance(value, str):
        raise SandboxFSError("seccomp action must be a string")

    text = value.strip().lower()
    action_errno = default_errno
    if ":" in text:
        text, errno_text = text.split(":", 1)
        action_errno = parse_errno_value(errno_text, "seccomp action")

    action_name = SECCOMP_ACTION_ALIASES.get(text)
    if action_name is None:
        raise SandboxFSError(f"Unknown seccomp action: {value}")

    if action_name == "allow":
        return SECCOMP_ACT_ALLOW
    if action_name == "errno":
        return SECCOMP_ACT_ERRNO | parse_errno_value(action_errno, "seccomp errno")
    if action_name == "kill_process":
        return SECCOMP_ACT_KILL_PROCESS
    if action_name == "kill_thread":
        return SECCOMP_ACT_KILL_THREAD
    if action_name == "trap":
        return SECCOMP_ACT_TRAP
    if action_name == "trace":
        return SECCOMP_ACT_TRACE
    if action_name == "log":
        return SECCOMP_ACT_LOG
    raise SandboxFSError(f"Unknown seccomp action: {value}")


def normalize_syscall_list(value, label):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise SandboxFSError(f"{label} must be a syscall name or list")
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise SandboxFSError(f"{label} contains an invalid syscall name")
        result.append(item.strip())
    return result


def load_seccomp_settings(path):
    if not path:
        return None

    settings_path = Path(path).expanduser()
    try:
        with open(settings_path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except ValueError as exc:
        raise SandboxFSError(f"Invalid seccomp JSON file {settings_path}: {exc}")
    except OSError as exc:
        raise SandboxFSError(f"Could not read seccomp file {settings_path}: {exc}")

    if isinstance(loaded, dict) and "seccomp" in loaded:
        loaded = loaded["seccomp"]
    if not isinstance(loaded, dict):
        raise SandboxFSError("--seccomp-file must contain a JSON object")
    return loaded


def bool_setting(settings, key, default):
    if key not in settings:
        return default
    return parse_json_bool(settings[key], key)


class SeccompPolicy(object):
    def __init__(self, enabled=True, default_action=SECCOMP_ACT_ALLOW, no_new_privs=True, rules=None):
        self.enabled = enabled
        self.default_action = default_action
        self.no_new_privs = no_new_privs
        self.rules = rules or []
        self.libseccomp = None

    @classmethod
    def from_settings(cls, settings):
        if settings is None:
            return None
        allowed_keys = set((
            "enabled",
            "default_action",
            "default-action",
            "default_errno",
            "default-errno",
            "no_new_privs",
            "no-new-privs",
            "allow",
            "deny",
            "rules",
        ))
        unknown = sorted(str(key) for key in settings if str(key) not in allowed_keys)
        if unknown:
            raise SandboxFSError("Unknown seccomp setting(s): " + ", ".join(unknown))

        default_errno = parse_errno_value(
            settings.get("default_errno", settings.get("default-errno", errno.EPERM)),
            "default_errno",
        )
        default_action = parse_seccomp_action(
            settings.get("default_action", settings.get("default-action", "allow")),
            default_errno,
        )
        rules = []

        for syscall in normalize_syscall_list(settings.get("allow", []), "allow"):
            rules.append(([syscall], SECCOMP_ACT_ALLOW))
        for syscall in normalize_syscall_list(settings.get("deny", []), "deny"):
            rules.append(([syscall], SECCOMP_ACT_ERRNO | default_errno))

        raw_rules = settings.get("rules", [])
        if raw_rules is None:
            raw_rules = []
        if not isinstance(raw_rules, list):
            raise SandboxFSError("seccomp rules must be a list")
        for index, rule in enumerate(raw_rules):
            if not isinstance(rule, dict):
                raise SandboxFSError(f"seccomp rule {index} must be an object")
            syscalls = rule.get("syscalls", rule.get("syscall"))
            if syscalls is None:
                raise SandboxFSError(f"seccomp rule {index} is missing syscall/syscalls")
            action_errno = parse_errno_value(rule.get("errno", default_errno), f"seccomp rule {index} errno")
            action = parse_seccomp_action(rule.get("action", "errno"), action_errno)
            rules.append((normalize_syscall_list(syscalls, f"seccomp rule {index} syscalls"), action))

        return cls(
            enabled=bool_setting(settings, "enabled", True),
            default_action=default_action,
            no_new_privs=bool_setting(settings, "no_new_privs", bool_setting(settings, "no-new-privs", True)),
            rules=rules,
        )

    def any_enabled(self):
        return self.enabled and (self.default_action != SECCOMP_ACT_ALLOW or bool(self.rules))

    def prepare(self):
        if not self.any_enabled() or self.libseccomp is not None:
            return
        candidates = []
        found = ctypes.util.find_library("seccomp")
        if found:
            candidates.append(found)
        candidates.extend(["libseccomp.so.2", "libseccomp.so"])
        last_error = None
        for candidate in candidates:
            try:
                lib = ctypes.CDLL(candidate, use_errno=True)
                lib.seccomp_init.argtypes = [ctypes.c_uint32]
                lib.seccomp_init.restype = ctypes.c_void_p
                lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
                lib.seccomp_rule_add.restype = ctypes.c_int
                lib.seccomp_load.argtypes = [ctypes.c_void_p]
                lib.seccomp_load.restype = ctypes.c_int
                lib.seccomp_release.argtypes = [ctypes.c_void_p]
                lib.seccomp_release.restype = None
                lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
                lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
                self.libseccomp = lib
                return
            except OSError as exc:
                last_error = exc
        raise SandboxFSError(f"Could not load libseccomp: {last_error}")

    def apply(self):
        if not self.any_enabled():
            return
        self.prepare()
        if self.no_new_privs:
            set_no_new_privs()

        ctx = self.libseccomp.seccomp_init(ctypes.c_uint32(self.default_action))
        if not ctx:
            raise SandboxFSError("seccomp_init failed")
        try:
            for syscalls, action in self.rules:
                if action == self.default_action:
                    continue
                for syscall in syscalls:
                    syscall_number = self.libseccomp.seccomp_syscall_resolve_name(syscall.encode("utf-8"))
                    if syscall_number < 0:
                        raise SandboxFSError(f"Unknown seccomp syscall: {syscall}")
                    check_seccomp_result(
                        self.libseccomp.seccomp_rule_add(ctx, ctypes.c_uint32(action), syscall_number, 0),
                        f"seccomp rule for {syscall}",
                    )
            check_seccomp_result(self.libseccomp.seccomp_load(ctx), "seccomp_load")
        finally:
            self.libseccomp.seccomp_release(ctx)


def check_seccomp_result(result, label):
    if result < 0:
        raise SandboxFSError(f"{label} failed: {os.strerror(-result)}")


def set_no_new_privs():
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if result != 0:
        error = ctypes.get_errno()
        raise SandboxFSError(f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(error)}")


def write_text(path, value):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(str(value))


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def cgroup_file(cgroup_path, name):
    return os.path.join(cgroup_path, name)


def available_cgroup_controllers(cgroup_path):
    controllers_path = cgroup_file(cgroup_path, "cgroup.controllers")
    if not os.path.exists(controllers_path):
        return set()
    return set(read_text(controllers_path).split())


def enable_cgroup_controllers(parent_path, controllers):
    if not controllers:
        return
    available = available_cgroup_controllers(parent_path)
    missing = sorted(controller for controller in controllers if controller not in available)
    if missing:
        raise SandboxFSError("Missing cgroup controller(s): " + ", ".join(missing))

    subtree_control = cgroup_file(parent_path, "cgroup.subtree_control")
    for controller in sorted(controllers):
        try:
            write_text(subtree_control, "+" + controller)
        except OSError as exc:
            raise SandboxFSError(f"Could not enable cgroup controller {controller}: {exc}")


def detect_block_devices():
    devices = []
    candidates = glob.glob("/sys/block/*/dev") + glob.glob("/sys/block/*/*/dev")
    for dev_file in sorted(candidates):
        try:
            value = read_text(dev_file).strip()
        except OSError:
            continue
        if re.match(r"^\d+:\d+$", value) and value not in devices:
            devices.append(value)
    return devices


class CGroupLimitSet(object):
    def __init__(self, args, settings=None):
        settings = settings or {}
        for key in CGROUP_LIMIT_KEYS:
            value = settings.get(key)
            cli_value = getattr(args, key)
            if cli_value is not None:
                value = cli_value
            setattr(self, key, normalize_cgroup_value(value, key))

    def any_enabled(self):
        return any(value is not None for value in (
            self.max_cpu,
            self.max_mem,
            self.min_mem,
            self.max_swap,
            self.max_proc,
            self.max_io_read,
            self.max_io_write,
        ))

    def controllers(self):
        controllers = set()
        if self.max_cpu is not None:
            controllers.add("cpu")
        if self.max_mem is not None or self.min_mem is not None or self.max_swap is not None:
            controllers.add("memory")
        if self.max_proc is not None:
            controllers.add("pids")
        if self.max_io_read is not None or self.max_io_write is not None:
            controllers.add("io")
        return controllers


class CGroupSandbox(object):
    def __init__(self, limits):
        self.limits = limits
        self.name = "sdsandbox-" + uuid.uuid4().hex
        self.path = os.path.join(CGROUP_ROOT, self.name)

    def __enter__(self):
        if not os.path.isdir(CGROUP_ROOT):
            raise SandboxFSError("cgroup v2 root not found at /sys/fs/cgroup")
        if not os.path.exists(cgroup_file(CGROUP_ROOT, "cgroup.controllers")):
            raise SandboxFSError("cgroup v2 is not available at /sys/fs/cgroup")

        enable_cgroup_controllers(CGROUP_ROOT, self.limits.controllers())
        os.mkdir(self.path)
        try:
            self.apply_limits()
        except Exception:
            try:
                os.rmdir(self.path)
            except OSError:
                pass
            raise
        print("CGROUP_NAME=" + self.name, flush=True)
        return self

    def __exit__(self, _exc_type, _exc_value, _traceback):
        try:
            os.rmdir(self.path)
        except OSError as exc:
            print(f"[WARN] Could not remove cgroup {self.name}: {exc}", file=sys.stderr, flush=True)

    def preexec(self):
        write_text(cgroup_file(self.path, "cgroup.procs"), str(os.getpid()))

    def require_file(self, name):
        path = cgroup_file(self.path, name)
        if not os.path.exists(path):
            raise SandboxFSError(f"cgroup file missing: {name}")
        return path

    def apply_limits(self):
        if self.limits.max_cpu is not None:
            quota = parse_cpu_percent(self.limits.max_cpu)
            write_text(self.require_file("cpu.max"), f"{quota} {CGROUP_CPU_PERIOD_US}")

        if self.limits.max_mem is not None:
            write_text(self.require_file("memory.max"), str(parse_size(self.limits.max_mem)))
        if self.limits.min_mem is not None:
            write_text(self.require_file("memory.min"), str(parse_size(self.limits.min_mem)))
        if self.limits.max_swap is not None:
            write_text(self.require_file("memory.swap.max"), str(parse_size(self.limits.max_swap)))

        if self.limits.max_proc is not None:
            write_text(self.require_file("pids.max"), str(parse_positive_int(self.limits.max_proc, "--max-proc")))

        if self.limits.max_io_read is not None or self.limits.max_io_write is not None:
            self.apply_io_limits()

    def apply_io_limits(self):
        io_max = self.require_file("io.max")
        devices = detect_block_devices()
        if not devices:
            raise SandboxFSError("No block devices found for io.max limits")

        fields = []
        if self.limits.max_io_read is not None:
            fields.append("rbps=" + str(parse_size(self.limits.max_io_read)))
        if self.limits.max_io_write is not None:
            fields.append("wbps=" + str(parse_size(self.limits.max_io_write)))

        applied = 0
        for device in devices:
            try:
                write_text(io_max, device + " " + " ".join(fields))
                applied += 1
            except OSError:
                continue
        if applied == 0:
            raise SandboxFSError("No detected block device accepted io.max limits")


def path_is_explicit(value):
    return (
        value.startswith(".")
        or value.startswith("~")
        or value.startswith("/")
        or "\\" in value
        or "/" in value
        or ":" in value
    )


def looks_like_rootfs_arg(value):
    path = Path(value).expanduser()
    if path.exists():
        return path.is_dir()
    return path_is_explicit(value)


def normalize_args(argv):
    value_options = {
        "--rootfs",
        "--shell",
        "--workdir",
        "--max-cpu",
        "--max-mem",
        "--min-mem",
        "--max-swap",
        "--max-proc",
        "--max-io-read",
        "--max-io-write",
        "--cgroups-file",
        "--seccomp-file",
    }
    flag_options = {
        "--no-unshare",
        "--no-repair",
        "--disable-cgroups",
        "--disable-networking",
        "--root",
    }
    tokens = list(argv or [])

    if "--" in tokens:
        marker = tokens.index("--")
        scan_tokens = tokens[:marker]
        command_tokens = tokens[marker:]
    else:
        scan_tokens = tokens
        command_tokens = []

    sandbox_options = []
    command_prefix = []
    index = 0
    while index < len(scan_tokens):
        value = scan_tokens[index]
        if value in value_options:
            sandbox_options.append(value)
            if index + 1 < len(scan_tokens):
                sandbox_options.append(scan_tokens[index + 1])
                index += 2
            else:
                index += 1
            continue
        if any(value.startswith(option + "=") for option in value_options):
            sandbox_options.append(value)
            index += 1
            continue
        if value in flag_options:
            sandbox_options.append(value)
            index += 1
            continue
        command_prefix.append(value)
        index += 1

    has_rootfs = any(
        value == "--rootfs" or value.startswith("--rootfs=")
        for value in sandbox_options
    )
    if not has_rootfs:
        for index, value in enumerate(list(command_prefix)):
            if len(command_prefix) > 1 and looks_like_rootfs_arg(value):
                sandbox_options = ["--rootfs", value] + sandbox_options
                del command_prefix[index]
                break

    return sandbox_options + command_prefix + command_tokens


def select_shell(rootfs, requested, auto_repair):
    shell = rootfs.find_shell(requested)
    if shell:
        return shell
    if auto_repair:
        repair_rootfs(rootfs, use_cache=True, configure=False)
        shell = rootfs.find_shell(requested)
        if shell:
            return shell
    repair_hint = f"python3 {Path(__file__).with_name('sandbox_fs_manager.py')} --rootfs {rootfs.path} repair"
    raise SandboxFSError(f"No usable shell found in rootfs. Try: {repair_hint}")


def resolve_group_id(rootfs_path, group_value, default_gid=100):
    if str(group_value).isdigit():
        return int(group_value)
    group_file = Path(rootfs_path) / "etc" / "group"
    try:
        with open(group_file, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.rstrip("\n").split(":")
                if len(parts) >= 3 and parts[0] == group_value:
                    return int(parts[2])
    except (OSError, ValueError):
        pass
    return default_gid


def drop_to_user(uid, gid):
    try:
        os.setgroups([])
    except OSError:
        pass
    os.setgid(gid)
    os.setuid(uid)


def run_seccomp_child(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--shell", required=True)
    parser.add_argument("--workdir", default="/")
    parser.add_argument("--seccomp-file", required=True)
    parser.add_argument("--command", required=True)
    parser.add_argument("--uid", default="1000")
    parser.add_argument("--gid", default="users")
    parser.add_argument("--user", default="user")
    parser.add_argument("--home", default="/home/user")
    parser.add_argument("--run-as-root", action="store_true")
    parser.add_argument("--pulse-server")
    args = parser.parse_args(argv)

    policy = SeccompPolicy.from_settings(load_seccomp_settings(args.seccomp_file))
    if policy is not None:
        policy.prepare()

    rootfs_path = Path(args.rootfs).expanduser()
    if not rootfs_path.exists():
        raise SandboxFSError(f"Rootfs missing: {rootfs_path}")

    uid = parse_positive_int(args.uid, "--uid")
    gid = resolve_group_id(rootfs_path, args.gid)
    inner_command = f"cd {shlex.quote(args.workdir)} && exec {args.command}"

    os.chroot(str(rootfs_path))
    os.chdir("/")
    os.environ["HOME"] = args.home
    os.environ["USER"] = args.user
    os.environ["LOGNAME"] = args.user
    os.environ["SUDO_HOME"] = args.home
    os.environ["PATH"] = DEFAULT_PATH
    if args.pulse_server:
        os.environ["PULSE_SERVER"] = args.pulse_server

    if not args.run_as_root:
        drop_to_user(uid, gid)
    if policy is not None:
        policy.apply()
    os.execve(args.shell, [args.shell, "-lc", inner_command], os.environ)


def build_unshare_command(proc_mount, child_command, networking_enabled=True):
    command = [
        "unshare",
        "--mount",
        f"--mount-proc={proc_mount}",
        "--pid",
        "--fork",
    ]
    if not networking_enabled:
        command.append("--net")
    return command + child_command


def build_seccomp_child_command(
    rootfs,
    shell,
    command,
    workdir,
    use_unshare,
    seccomp_file,
    networking_enabled=True,
    run_as_root=False,
):
    user = "root" if run_as_root else "user"
    home_dir = "/root" if run_as_root else "/home/" + user
    helper_command = [
        sys.executable or "python3",
        str(Path(__file__).resolve()),
        SECCOMP_CHILD_ARG,
        "--rootfs",
        str(rootfs.path),
        "--shell",
        shell,
        "--workdir",
        workdir,
        "--seccomp-file",
        seccomp_file,
        "--command",
        command,
        "--uid",
        "1000",
        "--gid",
        "users",
        "--user",
        user,
        "--home",
        home_dir,
    ]
    if run_as_root:
        helper_command.append("--run-as-root")
    pulseaudio_server = find_pulseaudio_server(rootfs)
    if pulseaudio_server:
        helper_command.extend(["--pulse-server", "unix:" + pulseaudio_server])

    if not use_unshare:
        return helper_command

    proc_mount = rootfs.join("/proc")
    return build_unshare_command(proc_mount, helper_command, networking_enabled=networking_enabled)


def build_command(
    rootfs,
    shell,
    command,
    workdir,
    use_unshare,
    seccomp_file=None,
    networking_enabled=True,
    run_as_root=False,
):
    if seccomp_file:
        return build_seccomp_child_command(
            rootfs,
            shell,
            command,
            workdir,
            use_unshare,
            seccomp_file,
            networking_enabled=networking_enabled,
            run_as_root=run_as_root,
        )

    user = "root" if run_as_root else "user"
    home_dir = "/root" if run_as_root else "/home/" + user
    inner_command = f"cd {shlex.quote(workdir)} && exec {command}"
    chroot_command = ["chroot"]
    if not run_as_root:
        chroot_command.append("--userspec=1000:users")
    chroot_command.extend([
        str(rootfs.path),
        "env",
        f"HOME={home_dir}",
        f"USER={user}",
        f"LOGNAME={user}",
        f"SUDO_HOME={home_dir}",
    ])
    # add extra environment variables
    pulseaudio_server = find_pulseaudio_server(rootfs)
    if pulseaudio_server:
        chroot_command.append(f"PULSE_SERVER=unix:{pulseaudio_server}")
    # add command
    chroot_command.extend([
        shell,
        "-lc",
        inner_command
    ])
    if not use_unshare:
        return chroot_command

    proc_mount = rootfs.join("/proc")
    return build_unshare_command(proc_mount, chroot_command, networking_enabled=networking_enabled)

def setup_dev_mounts(rootfs):
    dev = os.path.join(str(rootfs.path), "dev")

    if not os.path.exists(dev):
        os.makedirs(dev)

    devices = [
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom"
    ]

    for device in devices:
        target = os.path.join(dev, os.path.basename(device))

        # Create placeholder if missing
        if not os.path.exists(target):
            open(target, "a").close()

        print(f"[INFO] Binding {device} -> {target}")

        subprocess.run([
            "mount",
            "--bind",
            device,
            target
        ], check=True)

def run_sandbox(
    rootfs,
    command,
    shell=None,
    workdir="/",
    use_unshare=True,
    auto_repair=True,
    cgroup_limits=None,
    disable_cgroups=False,
    seccomp_file=None,
    seccomp_policy=None,
    disable_networking=False,
    run_as_root=False,
):
    require_linux()
    require_tool("chroot")
    if use_unshare:
        require_tool("unshare")

    if disable_networking and not use_unshare:
        raise SandboxFSError("--disable-networking requires unshare; remove --no-unshare.")

    if not rootfs.path.exists():
        raise SandboxFSError(f"Rootfs missing: {rootfs.path}")

    selected_shell = select_shell(rootfs, shell, auto_repair)
    env = os.environ.copy()
    env["PATH"] = DEFAULT_PATH

    seccomp_path = None
    if seccomp_file and seccomp_policy is not None and seccomp_policy.any_enabled():
        seccomp_policy.prepare()
        seccomp_path = os.path.abspath(os.path.expanduser(seccomp_file))

    sandbox_command = build_command(
        rootfs,
        selected_shell,
        command,
        workdir,
        use_unshare,
        seccomp_path,
        networking_enabled=not disable_networking,
        run_as_root=run_as_root,
    )
    if not os.path.exists(os.path.join(rootfs.path, "dev")):
        setup_dev_mounts(rootfs)
    print("[SANDBOX] rootfs:", rootfs.path, flush=True)
    print("[SANDBOX] shell:", selected_shell, flush=True)
    print("[SANDBOX] command:", command, flush=True)
    print("[SANDBOX] user:", "root" if run_as_root else "user", flush=True)
    print("[SANDBOX] networking:", "disabled" if disable_networking else "enabled", flush=True)
    if seccomp_path:
        print("[SANDBOX] seccomp:", seccomp_path, flush=True)

    if disable_cgroups or cgroup_limits is None or not cgroup_limits.any_enabled():
        if disable_cgroups and cgroup_limits is not None and cgroup_limits.any_enabled():
            print("[SANDBOX] cgroups disabled; ignoring cgroup limits.", flush=True)
        return subprocess.run(sandbox_command, env=env).returncode

    with CGroupSandbox(cgroup_limits) as cgroup:
        return subprocess.run(sandbox_command, env=env, preexec_fn=cgroup.preexec).returncode


def build_parser():
    parser = argparse.ArgumentParser(
        description="Run a command inside the Linux sandbox rootfs.",
        epilog=(
            "Examples:\n"
            "  python3 sandbox.py ./rootfs 'echo ok'\n"
            "  python3 sandbox.py --rootfs ./rootfs 'echo ok'\n"
            "  python3 sandbox.py --no-unshare ./rootfs -- 'echo ok'"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--rootfs",
        default=os.environ.get("SANDBOX_ROOTFS", str(DEFAULT_ROOTFS)),
        help="Root filesystem path. Defaults to SANDBOX_ROOTFS or this script's ./rootfs.",
    )
    parser.add_argument("--shell", help="Shell path inside the rootfs. Defaults to auto-detect.")
    parser.add_argument("--workdir", default="/", help="Working directory inside the rootfs.")
    parser.add_argument("--root", action="store_true", help="Run inside the rootfs as root instead of the default user.")
    parser.add_argument("--no-unshare", action="store_true", help="Use plain chroot without Linux namespaces.")
    parser.add_argument("--no-repair", action="store_true", help="Do not auto-repair a missing /bin/sh.")
    parser.add_argument("--disable-cgroups", action="store_true", help="Disable cgroup creation and ignore cgroup limits.")
    parser.add_argument("--disable-networking", action="store_true", help="Create an empty network namespace with unshare --net.")
    parser.add_argument("--cgroups-file", help="Load cgroup limits from a JSON file; CLI cgroup flags override file values.")
    parser.add_argument("--seccomp-file", help="Load seccomp syscall filter policy from a JSON file.")
    parser.add_argument("--max-cpu", help="CPU quota as a percent of one CPU, for example 50%%.")
    parser.add_argument("--max-mem", help="Set cgroup memory.max, for example 512MB.")
    parser.add_argument("--min-mem", help="Set cgroup memory.min, for example 1MB.")
    parser.add_argument("--max-swap", help="Set cgroup memory.swap.max, for example 512MB.")
    parser.add_argument("--max-proc", help="Set cgroup pids.max, for example 100.")
    parser.add_argument("--max-io-read", help="Set cgroup io.max rbps per block device, for example 1MB.")
    parser.add_argument("--max-io-write", help="Set cgroup io.max wbps per block device, for example 1MB.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to run.")
    return parser


def main(argv=None):
    raw_args = argv or sys.argv[1:]

    try:
        if raw_args and raw_args[0] == SECCOMP_CHILD_ARG:
            return run_seccomp_child(raw_args[1:])

        parser = build_parser()
        args = parser.parse_args(normalize_args(raw_args))
        cgroup_settings = load_cgroup_settings(args.cgroups_file)
        disable_cgroups = args.disable_cgroups or cgroup_settings.get("disable_cgroups", False)
        seccomp_policy = SeccompPolicy.from_settings(load_seccomp_settings(args.seccomp_file))
        command = command_to_shell(args.command)
        return run_sandbox(
            RootFS.from_value(args.rootfs),
            command,
            shell=args.shell,
            workdir=args.workdir,
            use_unshare=not args.no_unshare,
            auto_repair=not args.no_repair,
            cgroup_limits=CGroupLimitSet(args, cgroup_settings),
            disable_cgroups=disable_cgroups,
            seccomp_file=args.seccomp_file,
            seccomp_policy=seccomp_policy,
            disable_networking=args.disable_networking,
            run_as_root=args.root,
        )
    except (SandboxFSError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
