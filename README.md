# SDLinuxBox
A sandbox made for linux

How to get help menu:
`sudo py sandbox_fs_manager.py init --help`

To create a sandbox rootfs. Run:
`sudo py sandbox_fs_manager.py init --rootfs /mnt/MyDebianSandbox --distrotype debian`
> [!NOTE]
> Debian boxes are only available on debian



To get a list of available distrotypes. Run:
`sudo py sandbox_fs_manager.py init --distrotype list`



To start a sandbox. Run:
`sudo py sandbox.py /bin/bash --rootfs /mnt/MyDebianSandbox`
List of allowed parameters:
`--no-unshare`: Disables usage of unshare
`--root`: Runs sandbox as root
`--disable-networking`: Disables networking


How to start a SYS emulator:
`sudo py sys_emulator_start.py /mnt/MyDebianSandbox`
