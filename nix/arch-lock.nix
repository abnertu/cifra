# The lock screen on Arch Linux: a virtual machine with its hyprlock, Hyprland and PAM. The test
# driver of NixOS starts it and types. `tests/login/arch_lock.py` builds the disk and runs the driver.
{
  pkgs,
  tools,
  hyprlockConfig,
}:
let
  # The side of the driver in the machine, as `test-instrumentation.nix` of NixOS has it.
  backdoor = ''
    [Unit]
    Requires=dev-hvc0.device dev-ttyS0.device
    After=dev-hvc0.device dev-ttyS0.device

    [Service]
    Environment=HOME=/root PAGER= USER=root
    ExecStart=/usr/bin/bash -c 'exec </dev/hvc0 >/dev/hvc0 2>/dev/ttyS0; stty -F /dev/hvc0 raw -echo; echo "Spawning backdoor root shell..."; PS1= exec bash --norc /dev/hvc0'
    KillSignal=SIGHUP

    [Install]
    WantedBy=multi-user.target
  '';
  getty = ''
    [Service]
    ExecStart=
    ExecStart=/usr/bin/Hyprland --config /etc/lock/hyprland.lua
    User=alice
    PAMName=login
    UtmpMode=user
    RestartSec=2
  '';
  # This version reads Lua.
  compositor = ''
    hl.config({
      misc = { disable_hyprland_logo = true, disable_splash_rendering = true },
      animations = { enabled = false },
    })
    hl.on("hyprland.start", function()
      hl.exec_cmd("hyprlock --config /etc/lock/hyprlock.conf")
    end)
  '';
  # The programs of the fixture come from the store of the host, as in the machines of NixOS.
  store = "nix-store /nix/store 9p trans=virtio,version=9p2000.L,msize=131072,cache=loose,ro 0 0\n";
  # The changes of a run go to a file in the directory of the driver, so they outlive a restart.
  start = pkgs.writeShellScript "run-machine-vm" ''
    set -eu
    test -e machine.qcow2 ||
      ${pkgs.qemu_test}/bin/qemu-img create -q -f qcow2 -b "$ARCH_LOCK/disk.img" -F raw machine.qcow2
    exec ${pkgs.qemu_test}/bin/qemu-system-x86_64 \
      -name machine -accel kvm -cpu host -smp 2 -m 2048 -nic none \
      -vga none -device virtio-gpu-pci -device virtio-keyboard-pci \
      -drive file=machine.qcow2,if=virtio,format=qcow2 \
      -virtfs local,path=/nix/store,security_model=none,mount_tag=nix-store,readonly=on \
      -kernel "$ARCH_LOCK/vmlinuz-linux" -initrd "$ARCH_LOCK/initramfs-linux.img" \
      -append 'root=/dev/vda rw systemd.firstboot=off systemd.getty_auto=no console=ttyS0 console=tty0' \
      "$@"
  '';
  driver =
    name: act:
    pkgs.writeText "${name}.json" (
      builtins.toJSON {
        vms.machine = {
          name = "machine";
          start_script = start;
        };
        containers = { };
        vlans = [ ];
        # Less than the limit of arch_lock.py, so that the driver stops QEMU itself.
        global_timeout = 600;
        enable_ssh_backdoor = false;
        test_script = pkgs.writeText "${name}.py" ''
          import sys

          sys.path.insert(0, "${tools.tests}")

          import lock_screen
          from vm import Vm

          vm = Vm(machine, ${builtins.toJSON tools})
          vm.path = "/usr/bin"
          vm.group = 1000
          # The command fails and names each package that is missing.
          machine.log(machine.succeed("pacman -Q hyprland hyprlock linux pam"))
          ${act}
        '';
      }
    );
in
pkgs.linkFarm "cifra-arch-lock" {
  inherit (tools) fixture;
  "files/backdoor.service" = pkgs.writeText "backdoor.service" backdoor;
  "files/fstab" = pkgs.writeText "fstab" store;
  "files/getty.conf" = pkgs.writeText "getty.conf" getty;
  "files/hyprland.lua" = pkgs.writeText "hyprland.lua" compositor;
  "files/hyprlock.conf" = pkgs.writeText "hyprlock.conf" hyprlockConfig;
  driver = pkgs.nixos-test-driver;
  # The control has no line of Cifra in a PAM file.
  "control.json" = driver "control" "lock_screen.control(vm)";
  "check.json" = driver "check" ''
    machine.succeed("""
      cd /etc/pam.d
      cat ${tools.fixture}/share/cifra/pam/lock >>hyprlock
      cat ${tools.fixture}/share/cifra/pam/passwd >passwd
    """)
    lock_screen.run(vm)
  '';
}
