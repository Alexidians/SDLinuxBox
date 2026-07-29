"""Start the fake sysfs emulator and print its events."""

from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path
import signal
import sys
import threading
from typing import Optional, Sequence

from sys_emulator import SysEmulator, SysfsEvent, WatchdogUnavailableError


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def _non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("value cannot be negative")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Materialize a watchdog-backed fake Linux /sys directory and "
            "print attribute and device events."
        )
    )
    parser.add_argument(
        "sys_root",
        type=Path,
        help="directory that should act as the fake /sys root",
    )
    parser.add_argument(
        "--cpus",
        type=_positive_int,
        default=4,
        help="number of virtual CPUs (default: 4)",
    )
    parser.add_argument(
        "--gpus",
        type=_non_negative_int,
        default=1,
        help="number of virtual GPUs and DRM devices (default: 1)",
    )
    parser.add_argument(
        "--memory-gib",
        type=_positive_int,
        default=8,
        help="virtual memory size in GiB (default: 8)",
    )
    parser.add_argument(
        "--block-device",
        action="append",
        dest="block_devices",
        metavar="NAME",
        help="virtual block metadata device; may be repeated (default: vda)",
    )
    parser.add_argument(
        "--network-interface",
        action="append",
        dest="network_interfaces",
        metavar="NAME",
        help="virtual network interface; may be repeated (default: eth0)",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="stop automatically after this many seconds",
    )
    return parser


def format_event(event: SysfsEvent) -> str:
    timestamp = datetime.fromtimestamp(event.timestamp).astimezone()
    fields = [
        timestamp.isoformat(timespec="milliseconds"),
        event.name,
        f"source={event.source}",
    ]
    if event.path:
        fields.append(f"path=/sys/{event.path}")
    if event.old_value is not None:
        fields.append(f"old={event.old_value!r}")
    if event.new_value is not None:
        fields.append(f"new={event.new_value!r}")
    if event.payload:
        details = ", ".join(
            f"{key}={value!r}"
            for key, value in sorted(event.payload.items())
        )
        fields.append(details)
    return " | ".join(fields)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    if arguments.duration is not None and arguments.duration < 0:
        parser.error("--duration cannot be negative")

    stop_requested = threading.Event()
    block_devices = tuple(arguments.block_devices or ("vda",))
    network_interfaces = tuple(arguments.network_interfaces or ("eth0",))
    emulator = SysEmulator(
        arguments.sys_root,
        cpu_count=arguments.cpus,
        gpu_count=arguments.gpus,
        memory_bytes=arguments.memory_gib * 1024**3,
        block_devices=block_devices,
        network_interfaces=network_interfaces,
    )
    emulator.on("*", lambda event: print(format_event(event), flush=True))

    def request_stop(_signal_number: int, _frame: object) -> None:
        stop_requested.set()

    for signal_name in ("SIGINT", "SIGTERM"):
        selected_signal = getattr(signal, signal_name, None)
        if selected_signal is not None:
            signal.signal(selected_signal, request_stop)

    try:
        emulator.start()
        print(
            f"Fake /sys active at {emulator.root} "
            f"({emulator.attribute_count} managed attributes).",
            flush=True,
        )
        print("Press Ctrl+C to stop.", flush=True)
        if arguments.duration is None:
            stop_requested.wait()
        else:
            stop_requested.wait(arguments.duration)
    except WatchdogUnavailableError as error:
        print(f"Cannot start sys emulator: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    except Exception as error:
        print(f"Sys emulator failed: {error}", file=sys.stderr)
        return 1
    finally:
        emulator.shutdown("CLI stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
