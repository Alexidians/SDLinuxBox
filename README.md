# SDLinuxBox
A shared-kernel sandbox made for Linux

## Rootfs initialization
How to get help for rootfs initalization:
```bash
sudo py sandbox_fs_manager.py init --help
```

To create a sandbox rootfs. Run:
```bash
sudo py sandbox_fs_manager.py init --rootfs /mnt/MyDebianSandbox --distrotype debian --distro bookworm
```
Available arguments:
- `--rootfs` The rootfs where the sandbox will be stored
- `--distrotype` The linux distro to use
- `--distro` The version of the selected distro. E.g bookworm for debian
  
> [!NOTE]
> Debian boxes are only available on Debian

To get a list of available distrotypes. Run:
```bash
sudo py sandbox_fs_manager.py init --distrotype list
```

## Starting your sandbox
To start a sandbox. Run:
```bash
sudo py sandbox.py /bin/bash --rootfs /mnt/MyDebianSandbox
```
Available parameters:
- `--no-unshare`: Disables usage of `unshare`
- `--root`: Runs the sandbox process as root (superuser) inside the sandbox.
- `--disable-networking`: Disables networking

> [!WARNING]
> `--no-unshare` disables Linux namespaces. This reduces isolation by exposing host resources such as the process list and may allow sandbox processes to interact with host processes.
>
> `--root` runs the sandbox process as root (superuser) inside the sandbox. Only use this with trusted rootfs contents and commands.

How to start a `/sys/` emulator:
```bash
sudo py sys_emulator_start.py /mnt/MyDebianSandbox
```

## GUI and audio
To enable X11 passthrough use:
```bash
sudo -E py sandbox_fs_manager.py enable-x11 --rootfs /mnt/MyDebianSandbox
```

> [!NOTE]
> Passthrough settings get reset on reboot

Wayland passthrough is supported through:
```bash
sudo -E py sandbox_fs_manager.py enable-wayland --rootfs /mnt/MyDebianSandbox
```

Audio passthrough is only supported on PulseAudio:
```bash
sudo -E py sandbox_fs_manager.py enable-pulseaudio --rootfs /mnt/MyDebianSandbox
```

## Device passthrough
To passthrough a device from `/dev/`
```bash
sudo py sandbox_fs_manager.py add-dev sda --rootfs /mnt/MyDebianSandbox
```
Where `sda` is replaced with the device name.

To remove a `/dev/` passthrough run:
```bash
sudo py sandbox_fs_manager.py remove-dev sda --rootfs /mnt/MyDebianSandbox
```
Where `sda` is replaced with the device name.

To enable `/sys/` passthrough run:
```bash
sudo py sandbox_fs_manager.py enable-sys --rootfs /mnt/MyDebianSandbox
```
> [!WARNING]
> Enabling `/sys/` passthrough is insecure because it exposes host kernel interfaces.

To disable `/sys/` passthrough run:
```bash
sudo py sandbox_fs_manager.py disable-sys --rootfs /mnt/MyDebianSandbox
```
