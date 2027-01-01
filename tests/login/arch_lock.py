#!/usr/bin/env python3
"""Type at the lock screen of Arch Linux, in a virtual machine.

    arch_lock.py build INPUTS DIRECTORY     make the disk in DIRECTORY
    arch_lock.py control INPUTS DIRECTORY   the lock without a line of Cifra
    arch_lock.py check INPUTS DIRECTORY     the lock with the PAM files of Cifra

INPUTS is the package `arch-lock`. The passwords are synthetic, and the machine has no network.
`just arch-lock` runs all three.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from arch import SETUP, build_image

IMAGE = "localhost/cifra-arch-lock"
# Each act ends in less than two minutes.
SECONDS = 900

# The configuration of the initramfs must exist before the package of the kernel builds it.
CONTAINERFILE = """
FROM {image}
RUN printf '{servers}' > /etc/pacman.d/mirrorlist
RUN pacman -Syu --noconfirm --needed mkinitcpio && printf '%s\\n' \
    'MODULES=(virtio_pci virtio_blk ext4)' 'HOOKS=(base systemd modconf block)' > /etc/mkinitcpio.conf
# The archive can stall. The second try keeps the finished downloads.
RUN install() {{ pacman -S --noconfirm --needed e2fsprogs grim hyprland hyprlock libsecret linux ttf-dejavu; }}; \\
    install || install && pacman -Scc --noconfirm
ARG INPUTS
COPY setup.sh /root/
RUN bash /root/setup.sh "$INPUTS"/fixture "$INPUTS"/files
"""

INSTALL = f"""
{SETUP}
cd "$2"
install -D -m 644 -t /etc/lock hyprland.lua hyprlock.conf
install -D -m 644 getty.conf /etc/systemd/system/getty@tty1.service.d/overrides.conf
install -m 644 -t /etc/systemd/system backdoor.service
install -m 644 fstab /etc/fstab
echo 'auth requisite pam_unix.so' > /etc/pam.d/hyprlock
ln -s "$fixture"/share/dbus-1/services/*.service /usr/share/dbus-1/services/
systemctl enable backdoor.service getty@tty1.service
systemctl set-default multi-user.target
"""

# The disk keeps each owner, because the root of the image is a directory here.
DISK = """
rm -f /out/disk.img
truncate --size 6G /out/disk.img
mkfs.ext4 -q -F -d /root-image /out/disk.img
cp /root-image/boot/vmlinuz-linux /root-image/boot/initramfs-linux.img /out/
"""


def build(inputs: Path, directory: Path) -> None:
    with tempfile.TemporaryDirectory() as context:
        (Path(context) / "setup.sh").write_text(INSTALL)
        store = ("--volume", "/nix/store:/nix/store:ro", "--build-arg", f"INPUTS={inputs}")
        build_image(IMAGE, CONTAINERFILE, Path(context), *store)

    root = f"type=image,source={IMAGE},target=/root-image"
    command = ["podman", "run", "--rm", "--network", "none", "--mount", root]
    command += ["--volume", f"{directory}:/out", IMAGE, "bash", "-euc", DISK]
    subprocess.run(command, check=True, timeout=SECONDS)


def test(act: str, inputs: Path, directory: Path) -> None:
    # The driver keeps its sockets in XDG_RUNTIME_DIR. It gets no other variable of the session, so
    # QEMU opens no window there.
    environment = {
        "ARCH_LOCK": str(directory),
        "HOME": str(directory),
        "PATH": os.environ["PATH"],
        "XDG_RUNTIME_DIR": str(directory),
    }
    command = [f"{inputs}/driver/bin/nixos-test-driver", "--config", f"{inputs}/{act}.json"]
    command += ["--output_directory", str(directory)]
    subprocess.run(command, check=True, env=environment, timeout=SECONDS)


def main() -> None:
    act, inputs, directory = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]).resolve()
    # QEMU names only its accelerator.
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise SystemExit("This user cannot read and write /dev/kvm.")

    if act == "build":
        build(inputs, directory)
    elif act in ("control", "check"):
        test(act, inputs, directory)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
