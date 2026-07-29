"""Watchdog-backed fake Linux ``/sys`` filesystem.

``SysEmulator`` materializes a managed directory that behaves like a practical
subset of Linux sysfs. It models CPU frequency controls, CPU hotplug state,
GPU/DRM controls, block metadata, network interfaces, power controls, PCI,
thermal, memory, kernel, firmware, module, and cgroup attributes.

The supplied root is the fake ``/sys`` directory itself. The real host ``/sys``
is explicitly rejected. This is a compatibility and control emulator; it does
not provide a security boundary or stronger process isolation.

Python 3.10 or newer and ``watchdog`` are required.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
import logging
import os
from pathlib import Path, PurePosixPath
from queue import Empty, Queue
import threading
import time
from typing import Any, Callable, Deque, Iterable, Mapping, MutableMapping, Optional
from urllib.parse import quote, unquote
from uuid import uuid4

try:
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # pragma: no cover
    FileSystemEvent = Any  # type: ignore[assignment,misc]
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment,misc]


__all__ = [
    "EventName",
    "EventSubscription",
    "SysEmulator",
    "SysfsAttribute",
    "SysfsEvent",
    "VirtualBlockDevice",
    "VirtualCPU",
    "VirtualDRM",
    "VirtualGPU",
    "VirtualNetDevice",
    "WatchdogUnavailableError",
]


LOGGER = logging.getLogger(__name__)
EventCallback = Callable[["SysfsEvent"], Any]
AttributeValidator = Callable[[str], str]
AttributeWriteHandler = Callable[["SysfsAttribute", str, str, str], None]


class WatchdogUnavailableError(RuntimeError):
    """Raised when watchdog is unavailable."""


class EventName(str, Enum):
    STARTED = "STARTED"
    STOPPED = "STOPPED"
    SHUTDOWN = "SHUTDOWN"
    TREE_SYNC = "TREE_SYNC"
    ATTRIBUTE_WRITE = "ATTRIBUTE_WRITE"
    ATTRIBUTE_CHANGED = "ATTRIBUTE_CHANGED"
    WRITE_REJECTED = "WRITE_REJECTED"
    UNHANDLED_WRITE = "UNHANDLED_WRITE"
    ERROR = "ERROR"
    CPU_FREQUENCY_CHANGED = "CPU_FREQUENCY_CHANGED"
    CPU_GOVERNOR_CHANGED = "CPU_GOVERNOR_CHANGED"
    CPU_ONLINE_CHANGED = "CPU_ONLINE_CHANGED"
    GPU_FREQUENCY_CHANGED = "GPU_FREQUENCY_CHANGED"
    DRM_MODE_CHANGED = "DRM_MODE_CHANGED"
    DRM_CONNECTOR_CHANGED = "DRM_CONNECTOR_CHANGED"
    BLOCK_SCHEDULER_CHANGED = "BLOCK_SCHEDULER_CHANGED"
    NETWORK_CHANGED = "NETWORK_CHANGED"
    POWER_STATE_REQUESTED = "POWER_STATE_REQUESTED"


def _event_key(event: EventName | str) -> str:
    if isinstance(event, EventName):
        return event.value
    key = str(event).strip()
    return "*" if key == "*" else key.upper()


def _clean_value(value: Any) -> str:
    return str(value).rstrip("\r\n")


def _choice_validator(
    choices: Iterable[str],
    *,
    case_sensitive: bool = True,
) -> AttributeValidator:
    available = tuple(str(choice) for choice in choices)
    if not available:
        raise ValueError("choice validator needs at least one value")

    def validate(value: str) -> str:
        candidate = _clean_value(value).strip()
        for choice in available:
            if candidate == choice:
                return choice
            if not case_sensitive and candidate.lower() == choice.lower():
                return choice
        raise ValueError(
            f"expected one of {', '.join(available)}; received {candidate!r}"
        )

    return validate


def _integer_validator(
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
) -> AttributeValidator:
    def validate(value: str) -> str:
        candidate = int(_clean_value(value).strip(), 0)
        if minimum is not None and candidate < minimum:
            raise ValueError(f"value must be at least {minimum}")
        if maximum is not None and candidate > maximum:
            raise ValueError(f"value must be at most {maximum}")
        return str(candidate)

    return validate


def _boolean_validator(value: str) -> str:
    candidate = _clean_value(value).strip().lower()
    values = {
        "0": "0",
        "1": "1",
        "false": "0",
        "true": "1",
        "off": "0",
        "on": "1",
        "no": "0",
        "yes": "1",
    }
    try:
        return values[candidate]
    except KeyError as error:
        raise ValueError("expected a boolean value") from error


def _hostname_validator(value: str) -> str:
    candidate = _clean_value(value).strip()
    if not candidate or len(candidate) > 64:
        raise ValueError("hostname must contain between 1 and 64 characters")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.")
    if any(character not in allowed for character in candidate):
        raise ValueError("hostname contains unsupported characters")
    return candidate


def _cpu_list(cpu_ids: Iterable[int]) -> str:
    ordered = sorted(set(cpu_ids))
    if not ordered:
        return ""
    ranges: list[str] = []
    start = previous = ordered[0]
    for cpu_id in ordered[1:]:
        if cpu_id == previous + 1:
            previous = cpu_id
            continue
        ranges.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = cpu_id
    ranges.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(ranges)


@dataclass(frozen=True, slots=True)
class SysfsEvent:
    name: str
    source: str
    path: Optional[str] = None
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    payload: Mapping[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: uuid4().hex)

    def __str__(self) -> str:
        location = f" at /sys/{self.path}" if self.path else ""
        return f"{self.name} event from {self.source}{location}"


@dataclass(slots=True)
class _Listener:
    token: str
    callback: EventCallback
    once: bool = False


class EventSubscription:
    def __init__(self, emitter: "_EventEmitter", event: str, token: str) -> None:
        self._emitter = emitter
        self.event = event
        self.token = token
        self._active = True
        self._lock = threading.Lock()

    @property
    def active(self) -> bool:
        return self._active

    def cancel(self) -> bool:
        with self._lock:
            if not self._active:
                return False
            removed = self._emitter._remove_token(self.event, self.token)
            self._active = False
            return removed

    def __enter__(self) -> "EventSubscription":
        return self

    def __exit__(self, *_: object) -> None:
        self.cancel()


class _EventEmitter:
    def __init__(
        self,
        source: str,
        forward: Optional[Callable[[SysfsEvent], None]] = None,
    ) -> None:
        self.source = source
        self._forward = forward
        self._listeners: MutableMapping[str, list[_Listener]] = defaultdict(list)
        self._lock = threading.RLock()

    def on(
        self,
        event: EventName | str,
        callback: Optional[EventCallback] = None,
    ) -> EventSubscription | Callable[[EventCallback], EventCallback]:
        key = _event_key(event)
        if callback is None:
            def decorator(function: EventCallback) -> EventCallback:
                self.on(key, function)
                return function

            return decorator
        if not callable(callback):
            raise TypeError("event callback must be callable")
        token = uuid4().hex
        with self._lock:
            self._listeners[key].append(_Listener(token, callback))
        return EventSubscription(self, key, token)

    def once(
        self,
        event: EventName | str,
        callback: EventCallback,
    ) -> EventSubscription:
        if not callable(callback):
            raise TypeError("event callback must be callable")
        key = _event_key(event)
        token = uuid4().hex
        with self._lock:
            self._listeners[key].append(_Listener(token, callback, once=True))
        return EventSubscription(self, key, token)

    def off(
        self,
        event: EventName | str,
        callback: Optional[EventCallback] = None,
    ) -> int:
        key = _event_key(event)
        with self._lock:
            listeners = self._listeners.get(key, [])
            if callback is None:
                removed = len(listeners)
                self._listeners.pop(key, None)
                return removed
            retained = [
                listener
                for listener in listeners
                if listener.callback is not callback
            ]
            removed = len(listeners) - len(retained)
            if retained:
                self._listeners[key] = retained
            else:
                self._listeners.pop(key, None)
            return removed

    def emit(
        self,
        event: EventName | str,
        *,
        path: Optional[str] = None,
        old_value: Optional[str] = None,
        new_value: Optional[str] = None,
        **payload: Any,
    ) -> SysfsEvent:
        emitted = SysfsEvent(
            name=_event_key(event),
            source=self.source,
            path=path,
            old_value=old_value,
            new_value=new_value,
            payload=dict(payload),
        )
        self._dispatch(emitted)
        if self._forward is not None:
            self._forward(emitted)
        return emitted

    def publish(self, event: SysfsEvent) -> None:
        self._dispatch(event)

    def _dispatch(self, event: SysfsEvent) -> None:
        with self._lock:
            listeners = [
                *self._listeners.get(event.name, ()),
                *self._listeners.get("*", ()),
            ]
            one_shot_tokens = {
                listener.token for listener in listeners if listener.once
            }
            if one_shot_tokens:
                for key in (event.name, "*"):
                    retained = [
                        listener
                        for listener in self._listeners.get(key, ())
                        if listener.token not in one_shot_tokens
                    ]
                    if retained:
                        self._listeners[key] = retained
                    else:
                        self._listeners.pop(key, None)
        for listener in listeners:
            try:
                listener.callback(event)
            except Exception:
                LOGGER.exception(
                    "sysfs callback failed for %s from %s",
                    event.name,
                    event.source,
                )

    def _remove_token(self, event: str, token: str) -> bool:
        with self._lock:
            listeners = self._listeners.get(event, [])
            retained = [
                listener for listener in listeners if listener.token != token
            ]
            removed = len(retained) != len(listeners)
            if retained:
                self._listeners[event] = retained
            else:
                self._listeners.pop(event, None)
            return removed


class _EventComponent:
    def __init__(
        self,
        source: str,
        event_sink: Callable[[SysfsEvent], None],
    ) -> None:
        self._events = _EventEmitter(source, event_sink)

    @property
    def source(self) -> str:
        return self._events.source

    def on(
        self,
        event: EventName | str,
        callback: Optional[EventCallback] = None,
    ) -> EventSubscription | Callable[[EventCallback], EventCallback]:
        return self._events.on(event, callback)

    def once(
        self,
        event: EventName | str,
        callback: EventCallback,
    ) -> EventSubscription:
        return self._events.once(event, callback)

    def off(
        self,
        event: EventName | str,
        callback: Optional[EventCallback] = None,
    ) -> int:
        return self._events.off(event, callback)

    def emit(
        self,
        event: EventName | str,
        *,
        path: Optional[str] = None,
        old_value: Optional[str] = None,
        new_value: Optional[str] = None,
        **payload: Any,
    ) -> SysfsEvent:
        return self._events.emit(
            event,
            path=path,
            old_value=old_value,
            new_value=new_value,
            **payload,
        )


@dataclass(slots=True)
class SysfsAttribute:
    primary_path: str
    value: str
    writable: bool = False
    validator: Optional[AttributeValidator] = None
    on_write: Optional[AttributeWriteHandler] = None
    description: str = ""
    component: str = "sysfs"
    aliases: set[str] = field(default_factory=set)

    @property
    def paths(self) -> tuple[str, ...]:
        return (self.primary_path, *sorted(self.aliases))


class _SysfsWatchHandler(FileSystemEventHandler):
    def __init__(self, emulator: "SysEmulator") -> None:
        super().__init__()
        self._emulator = emulator

    def on_created(self, event: FileSystemEvent) -> None:
        self._emulator._queue_watchdog_event(event.src_path, "created", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._emulator._queue_watchdog_event(event.src_path, "modified", event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._emulator._queue_watchdog_event(event.src_path, "deleted", event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._emulator._queue_watchdog_event(event.src_path, "deleted", event)
        destination = getattr(event, "dest_path", None)
        if destination:
            self._emulator._queue_watchdog_event(destination, "moved", event)


class SysEmulator:
    """Materialized, event-driven fake Linux sysfs tree."""

    def __init__(
        self,
        sys_root: str | Path,
        *,
        cpu_count: int = 4,
        gpu_count: int = 1,
        memory_bytes: int = 8 * 1024**3,
        block_devices: Iterable[str] = ("vda",),
        network_interfaces: Iterable[str] = ("eth0",),
        debounce_seconds: float = 0.04,
        event_history_size: int = 2048,
    ) -> None:
        if cpu_count <= 0:
            raise ValueError("cpu_count must be positive")
        if gpu_count < 0:
            raise ValueError("gpu_count cannot be negative")
        if memory_bytes <= 0:
            raise ValueError("memory_bytes must be positive")
        if debounce_seconds < 0:
            raise ValueError("debounce_seconds cannot be negative")
        self.root = Path(sys_root).expanduser().resolve()
        self.cpu_count = cpu_count
        self.gpu_count = gpu_count
        self.memory_bytes = memory_bytes
        self.debounce_seconds = debounce_seconds
        self._reject_real_sysfs_root()
        self._events = _EventEmitter("sysfs")
        self._attributes: dict[str, SysfsAttribute] = {}
        self._directories: set[str] = set()
        self._history: Deque[SysfsEvent] = deque(maxlen=event_history_size)
        self._lock = threading.RLock()
        self._changes: Queue[Optional[tuple[str, str]]] = Queue()
        self._observer: Any = None
        self._processor_thread: Optional[threading.Thread] = None
        self._running = False

        self._build_base_tree()
        self.cpus = [
            VirtualCPU(self, cpu_id, event_sink=self._publish_component_event)
            for cpu_id in range(cpu_count)
        ]
        self._refresh_cpu_masks()
        self.gpus = [
            VirtualGPU(self, gpu_id, event_sink=self._publish_component_event)
            for gpu_id in range(gpu_count)
        ]
        self.drms = [
            VirtualDRM(self, gpu, event_sink=self._publish_component_event)
            for gpu in self.gpus
        ]
        self.block_devices = [
            VirtualBlockDevice(
                self,
                name,
                index=index,
                event_sink=self._publish_component_event,
            )
            for index, name in enumerate(block_devices)
        ]
        self.network_interfaces = [
            VirtualNetDevice(
                self,
                name,
                index=index,
                event_sink=self._publish_component_event,
            )
            for index, name in enumerate(network_interfaces)
        ]
        self._build_thermal_tree()

    @property
    def running(self) -> bool:
        return self._running

    @property
    def cpu(self) -> "VirtualCPU":
        return self.cpus[0]

    @property
    def gpu(self) -> "VirtualGPU":
        if not self.gpus:
            raise RuntimeError("this virtual sysfs has no GPU")
        return self.gpus[0]

    @property
    def drm(self) -> "VirtualDRM":
        if not self.drms:
            raise RuntimeError("this virtual sysfs has no DRM device")
        return self.drms[0]

    @property
    def event_history(self) -> tuple[SysfsEvent, ...]:
        with self._lock:
            return tuple(self._history)

    @property
    def attribute_count(self) -> int:
        with self._lock:
            return len({id(attribute) for attribute in self._attributes.values()})

    def on(
        self,
        event: EventName | str,
        callback: Optional[EventCallback] = None,
    ) -> EventSubscription | Callable[[EventCallback], EventCallback]:
        return self._events.on(event, callback)

    def once(
        self,
        event: EventName | str,
        callback: EventCallback,
    ) -> EventSubscription:
        return self._events.once(event, callback)

    def off(
        self,
        event: EventName | str,
        callback: Optional[EventCallback] = None,
    ) -> int:
        return self._events.off(event, callback)

    def emit(
        self,
        event: EventName | str,
        *,
        path: Optional[str] = None,
        old_value: Optional[str] = None,
        new_value: Optional[str] = None,
        **payload: Any,
    ) -> SysfsEvent:
        emitted = self._events.emit(
            event,
            path=path,
            old_value=old_value,
            new_value=new_value,
            **payload,
        )
        with self._lock:
            self._history.append(emitted)
        return emitted

    def mkdir(self, path: str | Path) -> str:
        normalized = self._normalize(path)
        with self._lock:
            self._register_parent_directories(normalized)
            self._directories.add(normalized)
            if self._running:
                self._physical_path(normalized).mkdir(parents=True, exist_ok=True)
        return normalized

    def register_attribute(
        self,
        path: str | Path,
        value: Any,
        *,
        writable: bool = False,
        validator: Optional[AttributeValidator] = None,
        on_write: Optional[AttributeWriteHandler] = None,
        description: str = "",
        component: str = "sysfs",
        aliases: Iterable[str | Path] = (),
    ) -> SysfsAttribute:
        normalized = self._normalize(path)
        initial = _clean_value(value)
        if validator is not None:
            initial = validator(initial)
        with self._lock:
            if normalized in self._attributes:
                raise ValueError(f"sysfs attribute already exists: /sys/{normalized}")
            attribute = SysfsAttribute(
                primary_path=normalized,
                value=initial,
                writable=writable,
                validator=validator,
                on_write=on_write,
                description=description,
                component=component,
            )
            self._attributes[normalized] = attribute
            self._register_parent_directories(normalized)
            for alias in aliases:
                self._register_alias_locked(alias, attribute)
            if self._running:
                self._materialize_attribute(attribute)
            return attribute

    def register_alias(
        self,
        alias: str | Path,
        target: str | Path,
    ) -> None:
        target_path = self._normalize(target)
        with self._lock:
            try:
                attribute = self._attributes[target_path]
            except KeyError as error:
                raise KeyError(f"unknown sysfs target: /sys/{target_path}") from error
            self._register_alias_locked(alias, attribute)
            if self._running:
                self._materialize_attribute(attribute)

    def exists(self, path: str | Path) -> bool:
        normalized = self._normalize(path)
        with self._lock:
            return (
                normalized in self._attributes
                or normalized in self._directories
            )

    def is_writable(self, path: str | Path) -> bool:
        return self.describe(path).writable

    def describe(self, path: str | Path) -> SysfsAttribute:
        normalized = self._normalize(path)
        with self._lock:
            try:
                return self._attributes[normalized]
            except KeyError as error:
                raise KeyError(f"unknown sysfs attribute: /sys/{normalized}") from error

    def read(self, path: str | Path, *, newline: bool = False) -> str:
        value = self.describe(path).value
        return f"{value}\n" if newline else value

    def write(
        self,
        path: str | Path,
        value: Any,
        *,
        origin: str = "api",
    ) -> str:
        normalized = self._normalize(path)
        with self._lock:
            try:
                attribute = self._attributes[normalized]
            except KeyError as error:
                raise KeyError(f"unknown sysfs attribute: /sys/{normalized}") from error
            if not attribute.writable:
                self.emit(
                    EventName.WRITE_REJECTED,
                    path=normalized,
                    old_value=attribute.value,
                    new_value=_clean_value(value),
                    reason="read-only attribute",
                    origin=origin,
                )
                raise PermissionError(f"read-only sysfs attribute: /sys/{normalized}")
            return self._apply_attribute(
                normalized,
                attribute,
                _clean_value(value),
                origin=origin,
            )

    def set_kernel_value(
        self,
        path: str | Path,
        value: Any,
        *,
        origin: str = "kernel",
        emit_event: bool = True,
    ) -> str:
        normalized = self._normalize(path)
        with self._lock:
            try:
                attribute = self._attributes[normalized]
            except KeyError as error:
                raise KeyError(f"unknown sysfs attribute: /sys/{normalized}") from error
            return self._apply_attribute(
                normalized,
                attribute,
                _clean_value(value),
                origin=origin,
                validate=False,
                emit_event=emit_event,
            )

    def physical_path(self, path: str | Path = "") -> Path:
        return self._physical_path(self._normalize(path))

    def listdir(self, path: str | Path = "") -> tuple[str, ...]:
        normalized = self._normalize(path)
        prefix = f"{normalized}/" if normalized else ""
        children: set[str] = set()
        with self._lock:
            candidates = set(self._directories) | set(self._attributes)
            for candidate in candidates:
                if not candidate.startswith(prefix) or candidate == normalized:
                    continue
                remainder = candidate[len(prefix):]
                children.add(remainder.split("/", 1)[0])
        return tuple(sorted(children))

    def walk(self, path: str | Path = "") -> tuple[str, ...]:
        normalized = self._normalize(path)
        prefix = f"{normalized}/" if normalized else ""
        with self._lock:
            return tuple(
                sorted(
                    candidate
                    for candidate in set(self._directories) | set(self._attributes)
                    if candidate == normalized or candidate.startswith(prefix)
                )
            )

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            return {
                attribute.primary_path: attribute.value
                for attribute in {
                    id(item): item for item in self._attributes.values()
                }.values()
            }

    def restore(self, snapshot: Mapping[str, Any]) -> None:
        for path, value in snapshot.items():
            if self.exists(path):
                self.set_kernel_value(path, value, origin="snapshot")
        self.sync()

    def start(self) -> None:
        if Observer is None:
            raise WatchdogUnavailableError(
                "watchdog is required; install it with "
                "'python -m pip install watchdog'"
            )
        with self._lock:
            if self._running:
                return
            self._reject_real_sysfs_root()
            self.root.mkdir(parents=True, exist_ok=True)
            self._materialize_tree()
            self._processor_thread = threading.Thread(
                target=self._process_watchdog_changes,
                name="VirtualSysfsProcessor",
                daemon=True,
            )
            self._processor_thread.start()
            observer = Observer()
            observer.schedule(
                _SysfsWatchHandler(self),
                str(self.root),
                recursive=True,
            )
            try:
                observer.start()
            except Exception:
                self._changes.put(None)
                self._processor_thread.join(1.0)
                self._processor_thread = None
                raise
            self._observer = observer
            self._running = True
        self.emit(
            EventName.STARTED,
            root=self.root,
            attribute_count=self.attribute_count,
        )
        self.emit(
            EventName.TREE_SYNC,
            root=self.root,
            attribute_count=self.attribute_count,
            reason="start",
        )

    mount = start

    def stop(self, timeout: Optional[float] = 2.0) -> None:
        with self._lock:
            if not self._running:
                return
            observer = self._observer
            processor = self._processor_thread
            self._observer = None
            self._processor_thread = None
            self._running = False
        if observer is not None:
            observer.stop()
            observer.join(timeout)
        self._changes.put(None)
        if processor is not None and processor is not threading.current_thread():
            processor.join(timeout)
        self.emit(EventName.STOPPED, root=self.root)

    unmount = stop

    def shutdown(
        self,
        reason: str = "requested",
        *,
        timeout: Optional[float] = 2.0,
    ) -> None:
        self.stop(timeout)
        self.emit(EventName.SHUTDOWN, root=self.root, reason=reason)

    def sync(self) -> None:
        with self._lock:
            self._materialize_tree()
        self.emit(
            EventName.TREE_SYNC,
            root=self.root,
            attribute_count=self.attribute_count,
            reason="manual",
        )

    def __enter__(self) -> "SysEmulator":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.shutdown("context manager exit")

    def _build_base_tree(self) -> None:
        for directory in (
            "block",
            "bus",
            "bus/pci",
            "bus/pci/devices",
            "class",
            "class/block",
            "class/dmi/id",
            "class/drm",
            "class/graphics",
            "class/hwmon",
            "class/net",
            "class/power_supply",
            "class/thermal",
            "dev",
            "dev/block",
            "dev/char",
            "devices",
            "devices/system",
            "devices/system/cpu",
            "devices/system/cpu/cpufreq",
            "devices/system/cpu/smt",
            "devices/system/memory",
            "devices/system/node",
            "devices/system/node/node0",
            "devices/virtual",
            "devices/virtual/dmi",
            "devices/virtual/dmi/id",
            "devices/virtual/net",
            "firmware",
            "firmware/dmi",
            "fs",
            "fs/cgroup",
            "fs/selinux",
            "hypervisor",
            "kernel",
            "kernel/mm",
            "kernel/mm/transparent_hugepage",
            "kernel/random",
            "module",
            "module/sys_emulator",
            "module/sys_emulator/parameters",
            "power",
        ):
            self.mkdir(directory)

        self.register_attribute("kernel/ostype", "Linux")
        self.register_attribute("kernel/osrelease", "6.12.0-sys-emulator")
        self.register_attribute(
            "kernel/version",
            "#1 SMP PREEMPT_DYNAMIC Virtual SysEmulator",
        )
        self.register_attribute(
            "kernel/hostname",
            "sandbox",
            writable=True,
            validator=_hostname_validator,
        )
        self.register_attribute(
            "kernel/domainname",
            "localdomain",
            writable=True,
            validator=_hostname_validator,
        )
        self.register_attribute("kernel/tainted", "0")
        self.register_attribute("kernel/kexec_crash_loaded", "0")
        self.register_attribute("kernel/profiling", "0")
        self.register_attribute(
            "kernel/rcu_expedited",
            "0",
            writable=True,
            validator=_boolean_validator,
        )
        self.register_attribute("kernel/random/boot_id", str(uuid4()))
        self.register_attribute("kernel/random/entropy_avail", "256")
        self.register_attribute("kernel/random/poolsize", "256")
        self.register_attribute(
            "kernel/mm/transparent_hugepage/enabled",
            "madvise",
            writable=True,
            validator=_choice_validator(("always", "madvise", "never")),
        )
        self.register_attribute(
            "kernel/mm/transparent_hugepage/defrag",
            "defer+madvise",
            writable=True,
            validator=_choice_validator(
                ("always", "defer", "defer+madvise", "madvise", "never")
            ),
        )

        self.register_attribute(
            "power/state",
            "freeze",
            writable=True,
            validator=_choice_validator(("freeze", "mem", "disk")),
            on_write=self._on_power_state_write,
        )
        self.register_attribute(
            "power/disk",
            "platform",
            writable=True,
            validator=_choice_validator(
                ("platform", "shutdown", "reboot", "suspend", "test_resume")
            ),
        )
        self.register_attribute(
            "power/mem_sleep",
            "s2idle",
            writable=True,
            validator=_choice_validator(("s2idle", "shallow", "deep")),
        )
        self.register_attribute(
            "power/wakeup_count",
            "0",
            writable=True,
            validator=_integer_validator(0),
        )
        self.register_attribute(
            "power/pm_async",
            "1",
            writable=True,
            validator=_boolean_validator,
        )

        possible_cpus = _cpu_list(range(self.cpu_count))
        self.register_attribute("devices/system/cpu/possible", possible_cpus)
        self.register_attribute("devices/system/cpu/present", possible_cpus)
        self.register_attribute("devices/system/cpu/online", possible_cpus)
        self.register_attribute("devices/system/cpu/offline", "")
        self.register_attribute("devices/system/cpu/isolated", "")
        self.register_attribute("devices/system/cpu/nohz_full", "")
        self.register_attribute("devices/system/cpu/kernel_max", str(self.cpu_count - 1))
        self.register_attribute(
            "devices/system/cpu/smt/active",
            "1" if self.cpu_count > 1 else "0",
        )
        self.register_attribute(
            "devices/system/cpu/smt/control",
            "on" if self.cpu_count > 1 else "notsupported",
            writable=self.cpu_count > 1,
            validator=_choice_validator(
                ("on", "off", "forceoff", "notsupported")
            ),
        )
        self.register_attribute(
            "devices/system/cpu/cpufreq/boost",
            "1",
            writable=True,
            validator=_boolean_validator,
        )

        memory_block_size = 128 * 1024**2
        memory_blocks = max(1, self.memory_bytes // memory_block_size)
        self.register_attribute(
            "devices/system/memory/block_size_bytes",
            hex(memory_block_size),
        )
        self.register_attribute(
            "devices/system/memory/auto_online_blocks",
            "online",
            writable=True,
            validator=_choice_validator(("online", "offline")),
        )
        self.register_attribute(
            "devices/system/memory/possible",
            _cpu_list(range(memory_blocks)),
        )
        self.register_attribute(
            "devices/system/memory/online",
            _cpu_list(range(memory_blocks)),
        )
        self.register_attribute(
            "devices/system/memory/offline",
            "",
        )
        self.register_attribute("devices/system/node/possible", "0")
        self.register_attribute("devices/system/node/online", "0")
        self.register_attribute("devices/system/node/has_cpu", "0")
        self.register_attribute("devices/system/node/has_memory", "0")
        self.register_attribute("devices/system/node/node0/cpulist", possible_cpus)
        self.register_attribute("devices/system/node/node0/cpumap", "f")
        self.register_attribute("devices/system/node/node0/distance", "10")
        self.register_attribute(
            "devices/system/node/node0/meminfo",
            (
                f"Node 0 MemTotal:       {self.memory_bytes // 1024} kB\n"
                f"Node 0 MemFree:        {self.memory_bytes // 2048} kB\n"
                "Node 0 MemUsed:        0 kB"
            ),
        )

        self.register_attribute("hypervisor/type", "virtual")
        self.register_attribute("class/dmi/id/sys_vendor", "SysEmulator")
        self.register_attribute("class/dmi/id/product_name", "Virtual Sandbox")
        self.register_attribute("class/dmi/id/product_version", "1.0")
        self.register_attribute("class/dmi/id/board_vendor", "SysEmulator")
        self.register_attribute("class/dmi/id/board_name", "Virtual Mainboard")
        self.register_attribute("class/dmi/id/bios_vendor", "SysEmulator")
        self.register_attribute("class/dmi/id/bios_version", "1.0")
        self.register_attribute(
            "class/dmi/id/product_uuid",
            str(uuid4()),
        )

        self.register_attribute(
            "fs/cgroup/cgroup.controllers",
            "cpu cpuset io memory pids",
        )
        self.register_attribute(
            "fs/cgroup/cgroup.subtree_control",
            "",
            writable=True,
            validator=self._validate_cgroup_controllers,
        )
        self.register_attribute(
            "fs/cgroup/cgroup.procs",
            "",
            writable=True,
            validator=self._validate_pid_list,
        )
        self.register_attribute("fs/cgroup/cgroup.type", "domain")
        self.register_attribute("fs/cgroup/cgroup.events", "populated 1\nfrozen 0")
        self.register_attribute("fs/cgroup/cpu.max", "max 100000", writable=True)
        self.register_attribute("fs/cgroup/cpu.weight", "100", writable=True)
        self.register_attribute("fs/cgroup/memory.max", "max", writable=True)
        self.register_attribute("fs/cgroup/memory.current", "0")
        self.register_attribute("fs/cgroup/pids.max", "max", writable=True)
        self.register_attribute("fs/cgroup/pids.current", "1")
        self.register_attribute(
            "fs/selinux/enforce",
            "0",
            writable=True,
            validator=_boolean_validator,
        )

        self.register_attribute("module/sys_emulator/refcnt", "1")
        self.register_attribute("module/sys_emulator/taint", "")
        self.register_attribute(
            "module/sys_emulator/parameters/debug",
            "0",
            writable=True,
            validator=_boolean_validator,
        )
        self.register_attribute(
            "module/sys_emulator/parameters/strict_writes",
            "1",
            writable=True,
            validator=_boolean_validator,
        )

        pci_root = "bus/pci/devices/0000:00:00.0"
        self.mkdir(pci_root)
        self.register_attribute(f"{pci_root}/vendor", "0x1af4")
        self.register_attribute(f"{pci_root}/device", "0x1110")
        self.register_attribute(f"{pci_root}/subsystem_vendor", "0x1af4")
        self.register_attribute(f"{pci_root}/subsystem_device", "0x1100")
        self.register_attribute(f"{pci_root}/class", "0x060000")
        self.register_attribute(f"{pci_root}/revision", "0x01")
        self.register_attribute(
            f"{pci_root}/enable",
            "1",
            writable=True,
            validator=_boolean_validator,
        )
        self.register_attribute(f"{pci_root}/numa_node", "0")
        self.register_attribute(f"{pci_root}/local_cpulist", possible_cpus)
        self.register_attribute(f"{pci_root}/local_cpus", "f")
        self.register_attribute(
            f"{pci_root}/power/control",
            "auto",
            writable=True,
            validator=_choice_validator(("auto", "on")),
        )
        self.register_attribute(f"{pci_root}/power/runtime_status", "active")
        self.register_attribute(
            f"{pci_root}/uevent",
            (
                "DRIVER=sys_emulator\n"
                "PCI_CLASS=60000\n"
                "PCI_ID=1AF4:1110\n"
                "PCI_SLOT_NAME=0000:00:00.0"
            ),
        )

    def _build_thermal_tree(self) -> None:
        zone = "class/thermal/thermal_zone0"
        self.mkdir(zone)
        self.register_attribute(f"{zone}/type", "virtual-thermal")
        self.register_attribute(f"{zone}/temp", "42000")
        self.register_attribute(
            f"{zone}/mode",
            "enabled",
            writable=True,
            validator=_choice_validator(("enabled", "disabled")),
        )
        self.register_attribute(f"{zone}/policy", "step_wise")
        self.register_attribute(f"{zone}/trip_point_0_type", "critical")
        self.register_attribute(
            f"{zone}/trip_point_0_temp",
            "100000",
            writable=True,
            validator=_integer_validator(1000, 200000),
        )
        hwmon = "class/hwmon/hwmon0"
        self.mkdir(hwmon)
        self.register_attribute(f"{hwmon}/name", "sys_emulator")
        self.register_attribute(
            f"{hwmon}/temp1_input",
            "42000",
            aliases=(f"{zone}/hwmon_temp",),
        )
        self.register_attribute(f"{hwmon}/temp1_label", "Virtual CPU")
        self.register_attribute(
            f"{hwmon}/temp1_max",
            "85000",
            writable=True,
            validator=_integer_validator(1000, 200000),
        )
        self.register_attribute(
            f"{hwmon}/temp1_crit",
            "100000",
            writable=True,
            validator=_integer_validator(1000, 200000),
        )

    def _on_power_state_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        self.emit(
            EventName.POWER_STATE_REQUESTED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            origin=origin,
            state=new_value,
        )

    def _validate_cgroup_controllers(self, value: str) -> str:
        available = {"cpu", "cpuset", "io", "memory", "pids"}
        tokens = _clean_value(value).split()
        for token in tokens:
            controller = token.lstrip("+-")
            if controller not in available:
                raise ValueError(f"unsupported cgroup controller: {controller}")
        return " ".join(tokens)

    @staticmethod
    def _validate_pid_list(value: str) -> str:
        tokens = _clean_value(value).split()
        for token in tokens:
            if int(token) <= 0:
                raise ValueError("PIDs must be positive")
        return "\n".join(tokens)

    def _refresh_cpu_masks(self) -> None:
        online = [cpu.cpu_id for cpu in self.cpus if cpu.online]
        offline = [cpu.cpu_id for cpu in self.cpus if not cpu.online]
        self.set_kernel_value(
            "devices/system/cpu/online",
            _cpu_list(online),
            emit_event=False,
        )
        self.set_kernel_value(
            "devices/system/cpu/offline",
            _cpu_list(offline),
            emit_event=False,
        )

    def _normalize(self, path: str | Path) -> str:
        raw = str(path).replace("\\", "/").strip()
        root_text = str(self.root).replace("\\", "/")
        if raw == root_text:
            return ""
        if raw.startswith(f"{root_text}/"):
            raw = raw[len(root_text) + 1:]
        raw = raw.lstrip("/")
        if raw == "sys":
            return ""
        if raw.startswith("sys/"):
            raw = raw[4:]
        normalized = str(PurePosixPath(raw)) if raw else ""
        if normalized == ".":
            return ""
        parts = PurePosixPath(normalized).parts
        if any(part in {"", ".", ".."} for part in parts):
            raise ValueError(f"unsafe sysfs path: {path}")
        return normalized

    def _physical_path(self, normalized: str) -> Path:
        if not normalized:
            return self.root
        parts = PurePosixPath(normalized).parts
        if os.name == "nt":
            parts = tuple(
                quote(part, safe="-._()[]{}@+=,") for part in parts
            )
        return self.root.joinpath(*parts)

    def _register_parent_directories(self, path: str) -> None:
        parts = PurePosixPath(path).parts
        for length in range(1, len(parts)):
            self._directories.add("/".join(parts[:length]))

    def _register_alias_locked(
        self,
        alias: str | Path,
        attribute: SysfsAttribute,
    ) -> None:
        normalized = self._normalize(alias)
        if normalized in self._attributes:
            raise ValueError(f"sysfs path already exists: /sys/{normalized}")
        attribute.aliases.add(normalized)
        self._attributes[normalized] = attribute
        self._register_parent_directories(normalized)

    def _apply_attribute(
        self,
        path: str,
        attribute: SysfsAttribute,
        value: str,
        *,
        origin: str,
        validate: bool = True,
        emit_event: bool = True,
    ) -> str:
        canonical = _clean_value(value)
        if validate and attribute.validator is not None:
            canonical = attribute.validator(canonical)
        old_value = attribute.value
        attribute.value = canonical
        if self._running:
            self._materialize_attribute(attribute)
        if old_value == canonical:
            return canonical
        if emit_event:
            self.emit(
                EventName.ATTRIBUTE_WRITE,
                path=path,
                old_value=old_value,
                new_value=canonical,
                origin=origin,
                component=attribute.component,
            )
            self.emit(
                EventName.ATTRIBUTE_CHANGED,
                path=path,
                old_value=old_value,
                new_value=canonical,
                origin=origin,
                component=attribute.component,
            )
        if attribute.on_write is not None:
            try:
                attribute.on_write(attribute, old_value, canonical, origin)
            except Exception as error:
                self.emit(
                    EventName.ERROR,
                    path=path,
                    old_value=old_value,
                    new_value=canonical,
                    origin=origin,
                    operation="attribute callback",
                    error=error,
                )
                raise
        return canonical

    def _materialize_tree(self) -> None:
        for directory in sorted(
            self._directories,
            key=lambda candidate: (candidate.count("/"), candidate),
        ):
            self._physical_path(directory).mkdir(parents=True, exist_ok=True)
        unique = {id(item): item for item in self._attributes.values()}.values()
        for attribute in unique:
            self._materialize_attribute(attribute)

    def _materialize_attribute(self, attribute: SysfsAttribute) -> None:
        content = f"{attribute.value}\n"
        for path in attribute.paths:
            physical = self._physical_path(path)
            physical.parent.mkdir(parents=True, exist_ok=True)
            physical.write_text(content, encoding="utf-8")

    def _queue_watchdog_event(
        self,
        physical_path: str,
        operation: str,
        event: FileSystemEvent,
    ) -> None:
        if bool(getattr(event, "is_directory", False)):
            return
        try:
            relative = Path(physical_path).resolve().relative_to(self.root)
        except ValueError:
            return
        parts = relative.parts
        if os.name == "nt":
            parts = tuple(unquote(part) for part in parts)
        normalized = "/".join(parts)
        self._changes.put((normalized, operation))

    def _process_watchdog_changes(self) -> None:
        while True:
            try:
                first = self._changes.get(timeout=0.25)
            except Empty:
                continue
            if first is None:
                return
            pending: dict[str, str] = {first[0]: first[1]}
            deadline = time.monotonic() + self.debounce_seconds
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    change = self._changes.get(timeout=remaining)
                except Empty:
                    break
                if change is None:
                    for path, operation in pending.items():
                        self._process_external_change(path, operation)
                    return
                pending[change[0]] = change[1]
                deadline = time.monotonic() + self.debounce_seconds
            for path, operation in pending.items():
                self._process_external_change(path, operation)

    def _process_external_change(self, path: str, operation: str) -> None:
        with self._lock:
            attribute = self._attributes.get(path)
            if attribute is None:
                self.emit(
                    EventName.UNHANDLED_WRITE,
                    path=path,
                    operation=operation,
                    physical_path=self._physical_path(path),
                )
                return
            physical = self._physical_path(path)
            if operation == "deleted" or not physical.exists():
                self._materialize_attribute(attribute)
                self.emit(
                    EventName.WRITE_REJECTED,
                    path=path,
                    old_value=attribute.value,
                    reason="managed sysfs attributes cannot be deleted",
                    origin="watchdog",
                )
                return
            try:
                candidate = physical.read_text(encoding="utf-8").rstrip("\r\n")
            except (OSError, UnicodeError) as error:
                self._materialize_attribute(attribute)
                self.emit(
                    EventName.WRITE_REJECTED,
                    path=path,
                    old_value=attribute.value,
                    reason=str(error),
                    origin="watchdog",
                )
                return
            if candidate == attribute.value:
                return
            if not attribute.writable:
                self._materialize_attribute(attribute)
                self.emit(
                    EventName.WRITE_REJECTED,
                    path=path,
                    old_value=attribute.value,
                    new_value=candidate,
                    reason="read-only attribute",
                    origin="watchdog",
                )
                return
            try:
                self._apply_attribute(
                    path,
                    attribute,
                    candidate,
                    origin="watchdog",
                )
            except (TypeError, ValueError) as error:
                self._materialize_attribute(attribute)
                self.emit(
                    EventName.WRITE_REJECTED,
                    path=path,
                    old_value=attribute.value,
                    new_value=candidate,
                    reason=str(error),
                    origin="watchdog",
                )

    def _publish_component_event(self, event: SysfsEvent) -> None:
        with self._lock:
            self._history.append(event)
        self._events.publish(event)

    def _reject_real_sysfs_root(self) -> None:
        if os.name == "nt":
            return
        real_sys = Path("/sys").resolve()
        if self.root == real_sys or real_sys in self.root.parents:
            raise ValueError("the real host /sys tree cannot be emulated in place")


class VirtualCPU(_EventComponent):
    """CPU state exposed through ``devices/system/cpu``."""

    GOVERNORS = ("performance", "powersave", "schedutil", "userspace")

    def __init__(
        self,
        sysfs: SysEmulator,
        cpu_id: int,
        *,
        minimum_frequency_khz: int = 800_000,
        maximum_frequency_khz: int = 3_600_000,
        event_sink: Callable[[SysfsEvent], None],
    ) -> None:
        super().__init__(f"cpu:{cpu_id}", event_sink)
        if minimum_frequency_khz <= 0:
            raise ValueError("minimum CPU frequency must be positive")
        if maximum_frequency_khz < minimum_frequency_khz:
            raise ValueError("maximum CPU frequency must not be below minimum")
        self.sysfs = sysfs
        self.cpu_id = cpu_id
        self.minimum_frequency_khz = minimum_frequency_khz
        self.maximum_frequency_khz = maximum_frequency_khz
        self.base_path = f"devices/system/cpu/cpu{cpu_id}"
        self.cpufreq_path = f"{self.base_path}/cpufreq"
        self._online = True
        self._build_tree()

    @property
    def online(self) -> bool:
        return self._online

    @property
    def current_frequency_khz(self) -> int:
        return int(self.sysfs.read(f"{self.cpufreq_path}/scaling_cur_freq"))

    def set_current_frequency(self, frequency_khz: int) -> None:
        minimum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_min_freq"))
        maximum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_max_freq"))
        if not minimum <= frequency_khz <= maximum:
            raise ValueError(
                f"frequency must be between {minimum} and {maximum} kHz"
            )
        old_value = self.sysfs.read(f"{self.cpufreq_path}/scaling_cur_freq")
        new_value = self.sysfs.set_kernel_value(
            f"{self.cpufreq_path}/scaling_cur_freq",
            frequency_khz,
            origin=f"cpu:{self.cpu_id}",
        )
        self.emit(
            EventName.CPU_FREQUENCY_CHANGED,
            path=f"{self.cpufreq_path}/scaling_cur_freq",
            old_value=old_value,
            new_value=new_value,
            cpu_id=self.cpu_id,
            current_frequency_khz=int(new_value),
        )

    def set_online(self, online: bool) -> None:
        self.sysfs.write(f"{self.base_path}/online", "1" if online else "0")

    def _build_tree(self) -> None:
        self.sysfs.mkdir(self.base_path)
        self.sysfs.register_attribute(
            f"{self.base_path}/online",
            "1",
            writable=self.cpu_id != 0,
            validator=_boolean_validator,
            on_write=self._on_online_write,
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.base_path}/uevent",
            f"DRIVER=virtual_cpu\nCPU_ID={self.cpu_id}",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.base_path}/cpu_capacity",
            "1024",
            component=self.source,
        )

        topology = f"{self.base_path}/topology"
        self.sysfs.mkdir(topology)
        sibling = self.cpu_id ^ 1
        sibling_ids = sorted(
            {
                self.cpu_id,
                sibling if sibling < self.sysfs.cpu_count else self.cpu_id,
            }
        )
        self.sysfs.register_attribute(
            f"{topology}/core_id",
            str(self.cpu_id // 2),
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{topology}/physical_package_id",
            "0",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{topology}/die_id",
            "0",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{topology}/cluster_id",
            str(self.cpu_id // 2),
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{topology}/thread_siblings_list",
            _cpu_list(sibling_ids),
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{topology}/core_siblings_list",
            _cpu_list(range(self.sysfs.cpu_count)),
            component=self.source,
        )

        self._build_cpufreq_tree()
        self._build_cache_tree()
        self._build_cpuidle_tree()
        self._build_power_tree()

    def _build_cpufreq_tree(self) -> None:
        self.sysfs.mkdir(self.cpufreq_path)
        midpoint = (
            self.minimum_frequency_khz + self.maximum_frequency_khz
        ) // 2
        frequencies = (
            f"{self.minimum_frequency_khz} {midpoint} "
            f"{self.maximum_frequency_khz}"
        )
        attributes: tuple[
            tuple[str, Any, bool, Optional[AttributeValidator], Optional[AttributeWriteHandler]],
            ...,
        ] = (
            ("affected_cpus", str(self.cpu_id), False, None, None),
            ("related_cpus", str(self.cpu_id), False, None, None),
            (
                "cpuinfo_min_freq",
                self.minimum_frequency_khz,
                False,
                None,
                None,
            ),
            (
                "cpuinfo_max_freq",
                self.maximum_frequency_khz,
                False,
                None,
                None,
            ),
            (
                "cpuinfo_cur_freq",
                self.maximum_frequency_khz,
                False,
                None,
                None,
            ),
            ("scaling_available_frequencies", frequencies, False, None, None),
            (
                "scaling_available_governors",
                " ".join(self.GOVERNORS),
                False,
                None,
                None,
            ),
            ("scaling_driver", "virtual-cpufreq", False, None, None),
            (
                "scaling_cur_freq",
                self.maximum_frequency_khz,
                False,
                None,
                None,
            ),
            (
                "scaling_min_freq",
                self.minimum_frequency_khz,
                True,
                _integer_validator(
                    self.minimum_frequency_khz,
                    self.maximum_frequency_khz,
                ),
                self._on_frequency_limit_write,
            ),
            (
                "scaling_max_freq",
                self.maximum_frequency_khz,
                True,
                _integer_validator(
                    self.minimum_frequency_khz,
                    self.maximum_frequency_khz,
                ),
                self._on_frequency_limit_write,
            ),
            (
                "scaling_governor",
                "schedutil",
                True,
                _choice_validator(self.GOVERNORS),
                self._on_governor_write,
            ),
            (
                "scaling_setspeed",
                self.maximum_frequency_khz,
                True,
                self._validate_setspeed,
                self._on_setspeed_write,
            ),
        )
        policy_path = f"devices/system/cpu/cpufreq/policy{self.cpu_id}"
        self.sysfs.mkdir(policy_path)
        for name, value, writable, validator, on_write in attributes:
            primary = f"{self.cpufreq_path}/{name}"
            self.sysfs.register_attribute(
                primary,
                value,
                writable=writable,
                validator=validator,
                on_write=on_write,
                component=self.source,
                aliases=(f"{policy_path}/{name}",),
            )
        self.sysfs.describe(
            f"{self.cpufreq_path}/scaling_min_freq"
        ).validator = self._validate_scaling_min
        self.sysfs.describe(
            f"{self.cpufreq_path}/scaling_max_freq"
        ).validator = self._validate_scaling_max

    def _build_cache_tree(self) -> None:
        caches = (
            (0, 1, "Data", "32K", _cpu_list((self.cpu_id,))),
            (1, 1, "Instruction", "32K", _cpu_list((self.cpu_id,))),
            (
                2,
                2,
                "Unified",
                "512K",
                _cpu_list(
                    cpu_id
                    for cpu_id in range(self.sysfs.cpu_count)
                    if cpu_id // 2 == self.cpu_id // 2
                ),
            ),
            (
                3,
                3,
                "Unified",
                "8192K",
                _cpu_list(range(self.sysfs.cpu_count)),
            ),
        )
        for index, level, cache_type, size, shared in caches:
            cache_path = f"{self.base_path}/cache/index{index}"
            self.sysfs.mkdir(cache_path)
            values = {
                "level": level,
                "type": cache_type,
                "size": size,
                "coherency_line_size": 64,
                "number_of_sets": 64 if level == 1 else 1024,
                "physical_line_partition": 1,
                "ways_of_associativity": 8 if level < 3 else 16,
                "shared_cpu_list": shared,
            }
            for name, value in values.items():
                self.sysfs.register_attribute(
                    f"{cache_path}/{name}",
                    value,
                    component=self.source,
                )

    def _build_cpuidle_tree(self) -> None:
        states = (
            ("POLL", "CPUIDLE CORE POLL IDLE", 0, 0),
            ("C1", "MWAIT 0x00", 1, 2),
            ("C2", "MWAIT 0x10", 20, 100),
        )
        for index, (name, description, latency, residency) in enumerate(states):
            state_path = f"{self.base_path}/cpuidle/state{index}"
            self.sysfs.mkdir(state_path)
            self.sysfs.register_attribute(
                f"{state_path}/name",
                name,
                component=self.source,
            )
            self.sysfs.register_attribute(
                f"{state_path}/desc",
                description,
                component=self.source,
            )
            self.sysfs.register_attribute(
                f"{state_path}/latency",
                latency,
                component=self.source,
            )
            self.sysfs.register_attribute(
                f"{state_path}/residency",
                residency,
                component=self.source,
            )
            self.sysfs.register_attribute(
                f"{state_path}/time",
                "0",
                component=self.source,
            )
            self.sysfs.register_attribute(
                f"{state_path}/usage",
                "0",
                component=self.source,
            )
            self.sysfs.register_attribute(
                f"{state_path}/disable",
                "0",
                writable=True,
                validator=_boolean_validator,
                component=self.source,
            )

    def _build_power_tree(self) -> None:
        power_path = f"{self.base_path}/power"
        self.sysfs.mkdir(power_path)
        self.sysfs.register_attribute(
            f"{power_path}/control",
            "auto",
            writable=True,
            validator=_choice_validator(("auto", "on")),
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{power_path}/runtime_status",
            "active",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{power_path}/runtime_active_time",
            "0",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{power_path}/runtime_suspended_time",
            "0",
            component=self.source,
        )

    def _validate_scaling_min(self, value: str) -> str:
        candidate = int(_integer_validator(
            self.minimum_frequency_khz,
            self.maximum_frequency_khz,
        )(value))
        maximum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_max_freq"))
        if candidate > maximum:
            raise ValueError("scaling_min_freq cannot exceed scaling_max_freq")
        return str(candidate)

    def _validate_scaling_max(self, value: str) -> str:
        candidate = int(_integer_validator(
            self.minimum_frequency_khz,
            self.maximum_frequency_khz,
        )(value))
        minimum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_min_freq"))
        if candidate < minimum:
            raise ValueError("scaling_max_freq cannot be below scaling_min_freq")
        return str(candidate)

    def _validate_setspeed(self, value: str) -> str:
        candidate = int(_clean_value(value).strip(), 0)
        minimum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_min_freq"))
        maximum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_max_freq"))
        if not minimum <= candidate <= maximum:
            raise ValueError(
                f"frequency must be between {minimum} and {maximum} kHz"
            )
        return str(candidate)

    def _on_frequency_limit_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        current = self.current_frequency_khz
        minimum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_min_freq"))
        maximum = int(self.sysfs.read(f"{self.cpufreq_path}/scaling_max_freq"))
        target = max(minimum, min(current, maximum))
        self.sysfs.set_kernel_value(
            f"{self.cpufreq_path}/scaling_cur_freq",
            target,
            origin=self.source,
        )
        self.sysfs.set_kernel_value(
            f"{self.cpufreq_path}/cpuinfo_cur_freq",
            target,
            origin=self.source,
        )
        self.emit(
            EventName.CPU_FREQUENCY_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            cpu_id=self.cpu_id,
            minimum_frequency_khz=minimum,
            maximum_frequency_khz=maximum,
            current_frequency_khz=target,
            origin=origin,
        )

    def _on_governor_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        self.emit(
            EventName.CPU_GOVERNOR_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            cpu_id=self.cpu_id,
            governor=new_value,
            origin=origin,
        )

    def _on_setspeed_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        target = int(new_value)
        self.sysfs.set_kernel_value(
            f"{self.cpufreq_path}/scaling_cur_freq",
            target,
            origin=self.source,
        )
        self.sysfs.set_kernel_value(
            f"{self.cpufreq_path}/cpuinfo_cur_freq",
            target,
            origin=self.source,
        )
        self.emit(
            EventName.CPU_FREQUENCY_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            cpu_id=self.cpu_id,
            current_frequency_khz=target,
            origin=origin,
        )

    def _on_online_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        self._online = new_value == "1"
        self.sysfs._refresh_cpu_masks()
        self.emit(
            EventName.CPU_ONLINE_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            cpu_id=self.cpu_id,
            online=self._online,
            origin=origin,
        )


class VirtualGPU(_EventComponent):
    """GPU controls represented beneath ``class/drm/cardN/device``."""

    def __init__(
        self,
        sysfs: SysEmulator,
        gpu_id: int,
        *,
        minimum_frequency_mhz: int = 300,
        maximum_frequency_mhz: int = 1800,
        event_sink: Callable[[SysfsEvent], None],
    ) -> None:
        super().__init__(f"gpu:{gpu_id}", event_sink)
        self.sysfs = sysfs
        self.gpu_id = gpu_id
        self.minimum_frequency_mhz = minimum_frequency_mhz
        self.maximum_frequency_mhz = maximum_frequency_mhz
        self.card_path = f"class/drm/card{gpu_id}"
        self.device_path = f"{self.card_path}/device"
        self.virtual_path = f"devices/virtual/drm/card{gpu_id}"
        self._build_tree()

    @property
    def current_frequency_mhz(self) -> int:
        return int(self.sysfs.read(f"{self.device_path}/gt_cur_freq_mhz"))

    def set_current_frequency(self, frequency_mhz: int) -> None:
        minimum = int(self.sysfs.read(f"{self.device_path}/gt_min_freq_mhz"))
        maximum = int(self.sysfs.read(f"{self.device_path}/gt_max_freq_mhz"))
        if not minimum <= frequency_mhz <= maximum:
            raise ValueError(
                f"GPU frequency must be between {minimum} and {maximum} MHz"
            )
        old_value = self.sysfs.read(f"{self.device_path}/gt_cur_freq_mhz")
        new_value = self.sysfs.set_kernel_value(
            f"{self.device_path}/gt_cur_freq_mhz",
            frequency_mhz,
            origin=self.source,
        )
        self.emit(
            EventName.GPU_FREQUENCY_CHANGED,
            path=f"{self.device_path}/gt_cur_freq_mhz",
            old_value=old_value,
            new_value=new_value,
            gpu_id=self.gpu_id,
            current_frequency_mhz=frequency_mhz,
        )

    def _build_tree(self) -> None:
        self.sysfs.mkdir(self.card_path)
        self.sysfs.mkdir(self.device_path)
        self.sysfs.mkdir(self.virtual_path)
        aliases = {
            "vendor": f"{self.virtual_path}/vendor",
            "device": f"{self.virtual_path}/device",
            "revision": f"{self.virtual_path}/revision",
            "class": f"{self.virtual_path}/class",
        }
        fixed = {
            "vendor": "0x1af4",
            "device": f"0x{0x1050 + self.gpu_id:04x}",
            "revision": "0x01",
            "class": "0x030000",
            "numa_node": "0",
            "boot_vga": "1" if self.gpu_id == 0 else "0",
        }
        for name, value in fixed.items():
            alias = (aliases[name],) if name in aliases else ()
            self.sysfs.register_attribute(
                f"{self.device_path}/{name}",
                value,
                component=self.source,
                aliases=alias,
            )
        self.sysfs.register_attribute(
            f"{self.device_path}/gt_RPn_freq_mhz",
            self.minimum_frequency_mhz,
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.device_path}/gt_RP1_freq_mhz",
            (self.minimum_frequency_mhz + self.maximum_frequency_mhz) // 2,
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.device_path}/gt_RP0_freq_mhz",
            self.maximum_frequency_mhz,
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.device_path}/gt_cur_freq_mhz",
            self.maximum_frequency_mhz,
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.device_path}/gt_min_freq_mhz",
            self.minimum_frequency_mhz,
            writable=True,
            validator=_integer_validator(
                self.minimum_frequency_mhz,
                self.maximum_frequency_mhz,
            ),
            on_write=self._on_frequency_limit,
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.device_path}/gt_max_freq_mhz",
            self.maximum_frequency_mhz,
            writable=True,
            validator=_integer_validator(
                self.minimum_frequency_mhz,
                self.maximum_frequency_mhz,
            ),
            on_write=self._on_frequency_limit,
            component=self.source,
        )
        self.sysfs.describe(
            f"{self.device_path}/gt_min_freq_mhz"
        ).validator = self._validate_minimum_frequency
        self.sysfs.describe(
            f"{self.device_path}/gt_max_freq_mhz"
        ).validator = self._validate_maximum_frequency
        self.sysfs.register_attribute(
            f"{self.device_path}/power/control",
            "auto",
            writable=True,
            validator=_choice_validator(("auto", "on")),
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.device_path}/power/runtime_status",
            "active",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.device_path}/uevent",
            (
                "DRIVER=virtual_drm\n"
                f"PCI_ID=1AF4:{0x1050 + self.gpu_id:04X}\n"
                f"GPU_ID={self.gpu_id}"
            ),
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{self.card_path}/uevent",
            f"MAJOR=226\nMINOR={self.gpu_id}\nDEVNAME=dri/card{self.gpu_id}",
            component=self.source,
        )

        framebuffer = f"class/graphics/fb{self.gpu_id}"
        self.sysfs.mkdir(framebuffer)
        self.sysfs.register_attribute(
            f"{framebuffer}/name",
            f"virtualdrmfb{self.gpu_id}",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{framebuffer}/bits_per_pixel",
            "32",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{framebuffer}/virtual_size",
            "1920,1080",
            component=self.source,
        )
        self.sysfs.register_attribute(
            f"{framebuffer}/blank",
            "0",
            writable=True,
            validator=_integer_validator(0, 4),
            component=self.source,
        )

    def _validate_minimum_frequency(self, value: str) -> str:
        candidate = int(_integer_validator(
            self.minimum_frequency_mhz,
            self.maximum_frequency_mhz,
        )(value))
        maximum = int(self.sysfs.read(f"{self.device_path}/gt_max_freq_mhz"))
        if candidate > maximum:
            raise ValueError("GPU minimum frequency cannot exceed maximum")
        return str(candidate)

    def _validate_maximum_frequency(self, value: str) -> str:
        candidate = int(_integer_validator(
            self.minimum_frequency_mhz,
            self.maximum_frequency_mhz,
        )(value))
        minimum = int(self.sysfs.read(f"{self.device_path}/gt_min_freq_mhz"))
        if candidate < minimum:
            raise ValueError("GPU maximum frequency cannot be below minimum")
        return str(candidate)

    def _on_frequency_limit(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        minimum = int(self.sysfs.read(f"{self.device_path}/gt_min_freq_mhz"))
        maximum = int(self.sysfs.read(f"{self.device_path}/gt_max_freq_mhz"))
        current = max(minimum, min(self.current_frequency_mhz, maximum))
        self.sysfs.set_kernel_value(
            f"{self.device_path}/gt_cur_freq_mhz",
            current,
            origin=self.source,
        )
        self.emit(
            EventName.GPU_FREQUENCY_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            gpu_id=self.gpu_id,
            minimum_frequency_mhz=minimum,
            maximum_frequency_mhz=maximum,
            current_frequency_mhz=current,
            origin=origin,
        )


class VirtualDRM(_EventComponent):
    """DRM connector and mode controls beneath ``class/drm``."""

    DEFAULT_MODES = (
        "3840x2160",
        "2560x1440",
        "1920x1080",
        "1280x720",
        "1024x768",
    )

    def __init__(
        self,
        sysfs: SysEmulator,
        gpu: VirtualGPU,
        *,
        connector_name: str = "Virtual-1",
        modes: Iterable[str] = DEFAULT_MODES,
        event_sink: Callable[[SysfsEvent], None],
    ) -> None:
        super().__init__(f"drm:{gpu.gpu_id}", event_sink)
        self.sysfs = sysfs
        self.gpu = gpu
        self.connector_name = connector_name
        self.modes = tuple(modes)
        if not self.modes:
            raise ValueError("virtual DRM requires at least one mode")
        self.connector_path = (
            f"class/drm/card{gpu.gpu_id}-{connector_name}"
        )
        self._build_tree()

    @property
    def mode(self) -> str:
        return self.sysfs.read(f"{self.connector_path}/mode")

    @property
    def connected(self) -> bool:
        return self.sysfs.read(f"{self.connector_path}/status") == "connected"

    def set_mode(self, mode: str) -> None:
        self.sysfs.write(f"{self.connector_path}/mode", mode)

    def set_connected(self, connected: bool) -> None:
        self.sysfs.write(
            f"{self.connector_path}/status",
            "connected" if connected else "disconnected",
        )

    def _build_tree(self) -> None:
        self.sysfs.mkdir(self.connector_path)
        device_connector = (
            f"{self.gpu.device_path}/drm/"
            f"card{self.gpu.gpu_id}-{self.connector_name}"
        )
        self.sysfs.mkdir(device_connector)
        self.sysfs.register_attribute(
            f"{self.connector_path}/status",
            "connected",
            writable=True,
            validator=_choice_validator(("connected", "disconnected", "unknown")),
            on_write=self._on_status_write,
            component=self.source,
            aliases=(f"{device_connector}/status",),
        )
        self.sysfs.register_attribute(
            f"{self.connector_path}/enabled",
            "enabled",
            component=self.source,
            aliases=(f"{device_connector}/enabled",),
        )
        self.sysfs.register_attribute(
            f"{self.connector_path}/dpms",
            "On",
            writable=True,
            validator=_choice_validator(
                ("On", "Standby", "Suspend", "Off"),
                case_sensitive=False,
            ),
            component=self.source,
            aliases=(f"{device_connector}/dpms",),
        )
        self.sysfs.register_attribute(
            f"{self.connector_path}/modes",
            "\n".join(self.modes),
            component=self.source,
            aliases=(f"{device_connector}/modes",),
        )
        self.sysfs.register_attribute(
            f"{self.connector_path}/mode",
            self.modes[0],
            writable=True,
            validator=_choice_validator(self.modes),
            on_write=self._on_mode_write,
            component=self.source,
            aliases=(f"{device_connector}/mode",),
        )
        self.sysfs.register_attribute(
            f"{self.connector_path}/edid",
            "00ffffffffffff005359530000000001",
            component=self.source,
            aliases=(f"{device_connector}/edid",),
        )
        self.sysfs.register_attribute(
            f"{self.connector_path}/subconnector",
            "Unknown",
            component=self.source,
        )

    def _on_status_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        enabled = "enabled" if new_value == "connected" else "disabled"
        self.sysfs.set_kernel_value(
            f"{self.connector_path}/enabled",
            enabled,
            origin=self.source,
        )
        self.emit(
            EventName.DRM_CONNECTOR_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            gpu_id=self.gpu.gpu_id,
            connector=self.connector_name,
            connected=new_value == "connected",
            origin=origin,
        )

    def _on_mode_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        width, height = (int(part) for part in new_value.split("x", 1))
        self.sysfs.set_kernel_value(
            f"class/graphics/fb{self.gpu.gpu_id}/virtual_size",
            f"{width},{height}",
            origin=self.source,
        )
        self.emit(
            EventName.DRM_MODE_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            gpu_id=self.gpu.gpu_id,
            connector=self.connector_name,
            width=width,
            height=height,
            origin=origin,
        )


class VirtualBlockDevice(_EventComponent):
    """Block-device metadata in ``/sys/block`` and ``/sys/class/block``."""

    SCHEDULERS = ("none", "mq-deadline", "kyber", "bfq")

    def __init__(
        self,
        sysfs: SysEmulator,
        name: str,
        *,
        index: int,
        size_bytes: int = 64 * 1024**3,
        logical_block_size: int = 512,
        event_sink: Callable[[SysfsEvent], None],
    ) -> None:
        super().__init__(f"block:{name}", event_sink)
        if not name or "/" in name or "\\" in name:
            raise ValueError("invalid virtual block-device name")
        self.sysfs = sysfs
        self.name = name
        self.index = index
        self.size_bytes = size_bytes
        self.logical_block_size = logical_block_size
        self.base_path = f"block/{name}"
        self.class_path = f"class/block/{name}"
        self._read_ios = 0
        self._read_sectors = 0
        self._write_ios = 0
        self._write_sectors = 0
        self._build_tree()

    def account_io(
        self,
        *,
        read_bytes: int = 0,
        written_bytes: int = 0,
    ) -> None:
        if read_bytes < 0 or written_bytes < 0:
            raise ValueError("I/O byte counts cannot be negative")
        if read_bytes:
            self._read_ios += 1
            self._read_sectors += (
                read_bytes + self.logical_block_size - 1
            ) // self.logical_block_size
        if written_bytes:
            self._write_ios += 1
            self._write_sectors += (
                written_bytes + self.logical_block_size - 1
            ) // self.logical_block_size
        stat = (
            f"{self._read_ios} 0 {self._read_sectors} 0 "
            f"{self._write_ios} 0 {self._write_sectors} 0 0 0 0 0 0 0 0 0 0"
        )
        self.sysfs.set_kernel_value(
            f"{self.base_path}/stat",
            stat,
            origin=self.source,
        )

    def _build_tree(self) -> None:
        self.sysfs.mkdir(self.base_path)
        self.sysfs.mkdir(self.class_path)
        major = 252
        minor = self.index * 16
        fixed = {
            "dev": f"{major}:{minor}",
            "range": "16",
            "removable": "0",
            "size": str(self.size_bytes // 512),
            "ro": "0",
            "ext_range": "256",
            "inflight": "0 0",
            "stat": "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
            "uevent": (
                f"MAJOR={major}\nMINOR={minor}\nDEVNAME={self.name}\n"
                "DEVTYPE=disk"
            ),
        }
        for name, value in fixed.items():
            writable = name == "ro"
            self.sysfs.register_attribute(
                f"{self.base_path}/{name}",
                value,
                writable=writable,
                validator=_boolean_validator if writable else None,
                component=self.source,
                aliases=(f"{self.class_path}/{name}",),
            )

        queue_path = f"{self.base_path}/queue"
        class_queue_path = f"{self.class_path}/queue"
        self.sysfs.mkdir(queue_path)
        self.sysfs.mkdir(class_queue_path)
        queue_values = {
            "logical_block_size": self.logical_block_size,
            "physical_block_size": 4096,
            "minimum_io_size": 4096,
            "optimal_io_size": 0,
            "max_sectors_kb": 1280,
            "max_hw_sectors_kb": 1280,
            "max_segments": 128,
            "max_segment_size": 65536,
            "read_ahead_kb": 128,
            "rotational": 0,
            "dax": 0,
            "discard_granularity": 4096,
            "discard_max_bytes": 4294966784,
            "write_cache": "write back",
            "stable_writes": 0,
            "nr_requests": 256,
            "rq_affinity": 1,
            "nomerges": 0,
            "iostats": 1,
            "add_random": 0,
        }
        for name, value in queue_values.items():
            writable = name in {
                "read_ahead_kb",
                "nr_requests",
                "rq_affinity",
                "nomerges",
                "iostats",
                "add_random",
            }
            validator = _integer_validator(0) if writable else None
            self.sysfs.register_attribute(
                f"{queue_path}/{name}",
                value,
                writable=writable,
                validator=validator,
                component=self.source,
                aliases=(f"{class_queue_path}/{name}",),
            )
        self.sysfs.register_attribute(
            f"{queue_path}/scheduler",
            "none",
            writable=True,
            validator=_choice_validator(self.SCHEDULERS),
            on_write=self._on_scheduler_write,
            component=self.source,
            aliases=(f"{class_queue_path}/scheduler",),
        )

        device_path = f"{self.base_path}/device"
        class_device_path = f"{self.class_path}/device"
        self.sysfs.mkdir(device_path)
        self.sysfs.mkdir(class_device_path)
        for name, value in {
            "vendor": "SysEmu",
            "model": "Virtual Disk",
            "rev": "1.0",
            "type": "0",
            "state": "running",
            "timeout": "30",
        }.items():
            self.sysfs.register_attribute(
                f"{device_path}/{name}",
                value,
                component=self.source,
                aliases=(f"{class_device_path}/{name}",),
            )

    def _on_scheduler_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        self.emit(
            EventName.BLOCK_SCHEDULER_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            device=self.name,
            scheduler=new_value,
            origin=origin,
        )


class VirtualNetDevice(_EventComponent):
    """Network-interface state represented beneath ``class/net``."""

    def __init__(
        self,
        sysfs: SysEmulator,
        name: str,
        *,
        index: int,
        event_sink: Callable[[SysfsEvent], None],
    ) -> None:
        super().__init__(f"net:{name}", event_sink)
        if not name or "/" in name or "\\" in name:
            raise ValueError("invalid virtual network-interface name")
        self.sysfs = sysfs
        self.name = name
        self.index = index
        self.base_path = f"class/net/{name}"
        self.virtual_path = f"devices/virtual/net/{name}"
        self._build_tree()

    def add_traffic(
        self,
        *,
        received_bytes: int = 0,
        transmitted_bytes: int = 0,
        received_packets: int = 0,
        transmitted_packets: int = 0,
    ) -> None:
        updates = {
            "rx_bytes": received_bytes,
            "tx_bytes": transmitted_bytes,
            "rx_packets": received_packets,
            "tx_packets": transmitted_packets,
        }
        for statistic, increment in updates.items():
            if increment < 0:
                raise ValueError("network counters cannot decrease")
            path = f"{self.base_path}/statistics/{statistic}"
            current = int(self.sysfs.read(path))
            self.sysfs.set_kernel_value(
                path,
                current + increment,
                origin=self.source,
            )

    def _build_tree(self) -> None:
        self.sysfs.mkdir(self.base_path)
        self.sysfs.mkdir(self.virtual_path)
        mac_suffix = f"{self.index + 1:02x}"
        values: dict[str, tuple[Any, bool, Optional[AttributeValidator]]] = {
            "address": (f"02:00:00:00:00:{mac_suffix}", False, None),
            "addr_assign_type": ("3", False, None),
            "addr_len": ("6", False, None),
            "broadcast": ("ff:ff:ff:ff:ff:ff", False, None),
            "carrier": ("1", False, None),
            "carrier_changes": ("0", False, None),
            "carrier_down_count": ("0", False, None),
            "carrier_up_count": ("1", False, None),
            "dev_id": ("0x0", False, None),
            "dev_port": ("0", False, None),
            "dormant": ("0", False, None),
            "duplex": ("full", False, None),
            "flags": ("0x1003", False, None),
            "ifalias": ("virtual interface", True, None),
            "ifindex": (str(self.index + 2), False, None),
            "iflink": (str(self.index + 2), False, None),
            "link_mode": ("0", False, None),
            "mtu": ("1500", True, _integer_validator(68, 65535)),
            "name_assign_type": ("1", False, None),
            "netdev_group": ("0", True, _integer_validator(0)),
            "operstate": (
                "up",
                True,
                _choice_validator(
                    ("unknown", "notpresent", "down", "lowerlayerdown", "testing", "dormant", "up")
                ),
            ),
            "proto_down": ("0", True, _boolean_validator),
            "speed": ("10000", False, None),
            "tx_queue_len": ("1000", True, _integer_validator(0)),
            "type": ("1", False, None),
        }
        for name, (value, writable, validator) in values.items():
            self.sysfs.register_attribute(
                f"{self.base_path}/{name}",
                value,
                writable=writable,
                validator=validator,
                on_write=self._on_network_write if writable else None,
                component=self.source,
                aliases=(f"{self.virtual_path}/{name}",),
            )
        statistics = (
            "collisions",
            "multicast",
            "rx_bytes",
            "rx_compressed",
            "rx_crc_errors",
            "rx_dropped",
            "rx_errors",
            "rx_fifo_errors",
            "rx_frame_errors",
            "rx_length_errors",
            "rx_missed_errors",
            "rx_nohandler",
            "rx_over_errors",
            "rx_packets",
            "tx_aborted_errors",
            "tx_bytes",
            "tx_carrier_errors",
            "tx_compressed",
            "tx_dropped",
            "tx_errors",
            "tx_fifo_errors",
            "tx_heartbeat_errors",
            "tx_packets",
            "tx_window_errors",
        )
        for statistic in statistics:
            self.sysfs.register_attribute(
                f"{self.base_path}/statistics/{statistic}",
                "0",
                component=self.source,
                aliases=(f"{self.virtual_path}/statistics/{statistic}",),
            )
        self.sysfs.register_attribute(
            f"{self.base_path}/uevent",
            (
                f"INTERFACE={self.name}\n"
                f"IFINDEX={self.index + 2}\n"
                "DEVTYPE=virtual"
            ),
            component=self.source,
            aliases=(f"{self.virtual_path}/uevent",),
        )

    def _on_network_write(
        self,
        attribute: SysfsAttribute,
        old_value: str,
        new_value: str,
        origin: str,
    ) -> None:
        self.emit(
            EventName.NETWORK_CHANGED,
            path=attribute.primary_path,
            old_value=old_value,
            new_value=new_value,
            interface=self.name,
            origin=origin,
        )
