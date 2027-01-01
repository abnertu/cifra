# Threat model

This document states what the finished daemon protects and what it does not. It holds no real secret before [the gates](adr/0008-gates-for-real-secrets.md) pass.

## Protected

- **Secrets on the disk.** A person with a stolen disk, a leaked backup or another account needs the login password. Argon2id makes each guess expensive.
- **Secrets in a crash.** After a crash, a power loss or a full disk, a store holds its old state or its new state. This holds for ext4, btrfs and XFS under [three assumptions](durability.md#limits-of-the-claim).
- **Secrets in the daemon.** They stay out of its logs, its arguments and its core dumps. The keys stay out of swap within the memory lock limit of the process.

## Not protected

- **Against a program of the same user.** While the keyring is open, each such program can ask for each secret. The Secret Service API has no access control. gnome-keyring, KWallet and oo7 have the same limit.
- **Against the system.** Root, the kernel, the compositor and a person with access to the running machine can read the secrets.
- **Outside of the unit.** The sandbox belongs to `cifra.service`. A daemon that a person starts by hand has none.
- **After the answer.** The daemon does not control the memory of a client, the buffers of the bus or the clipboard.
- **In hibernation.** The image on the disk holds locked memory too.
- **On a hostile bus.** The session encryption has no authentication. It hides a secret from a passive capture, and not from a program that controls the bus.
- **With a weak password.** The keyring password is the login password.

## Known exposures of the design

- A file shows the item IDs, the times and a salted hash of each attribute pair. A list of likely attributes can match those hashes.
- A person who can write the directory can put an older file back.
- An old password of the login opens the store until the next unlock of the screen with the new one. A mistyped password of `cifra repair-password` does the same.
- A program of the same user can replace the control socket. It then takes the next password of the login, at an unlock of the screen or at `passwd`. The helper checks the user of the other side, and not its program. That password can also give the rights of root, through `sudo`.
- The sandbox does not hold a daemon that an attacker controls. The daemon needs the session bus, and the user manager on that bus starts programs outside of the sandbox. The sandbox stops a direct write to other files, the network, and each other socket of the session and the system except the journal. The daemon can read the other files in `$XDG_DATA_HOME`.
- While the keyring is open, the daemon keeps the master key to add a password.
- A program of the same user can add a password to an open keyring. A copy of that key file then opens each later collection file, also after the slot is gone from the store.
- The same program can also remove the password of the login from an open keyring. It sends a password of its own two times as that of the login, and the daemon cannot tell it from the helper. After the next lock of the keyring, the password of the login opens nothing. Only an older copy of `keys` then opens the store again ([Control socket](control-socket.md#when-no-known-password-opens-the-keyring)).
- `cifra status` shows no attention then, and names `stale password` only after the next unlock of the screen. A line about changed slots would prove nothing. The same program can lock and unlock the keyring with its password, as the lock screen does.
- Each password that reaches the helper becomes a password of an open keyring. With a wrong order of the PAM lines, that can be any text typed at the lock screen ([PAM](pam.md#the-lines)).
- A password change keeps the master key. An old copy of the key file, with the old password, opens later collection files too. After a leak of both, change the secrets at their services.
- The D-Bus library of the daemon copies each message into buffers of its own, and does not overwrite them after use. In a `plain` session, such a buffer holds a secret in clear text. These buffers can reach swap, but not in `cifra.service`, which has none. They stay out of core dumps, as the whole memory of the daemon does.
- The code of the encrypted session wipes each block with a secret before it frees the block, and a test searches the freed blocks. The test does not look at the stack or at registers. It also does not look for the session key and the private exponent. The library `hkdf` does not wipe its state.
- `pam_exec` and the programs of PAM hold the password of the login in memory that Cifra does not control.
- The key derivation needs 64 to 1024 MiB, which exceed the usual memory lock limit. Outside of `cifra.service`, its memory can reach swap while it runs, and its last block gives the key of a slot. That holds for `init`, `import`, `export`, `verify`, `recover` and `change-password` of `cifra` too. Encrypt the swap.
- A password change removes the old key slot from the store and not from the disk. The slot can stay in an older copy of the key file and in free blocks.
- A crash or a failed write during a password change can leave the old key slot in `keys.copy`. The next unlock of the screen or `cifra verify --repair` removes it. When `keys` is lost before that, only the old password opens the store ([Durability](durability.md#why-each-crash-point-is-safe)).
- The daemon can put back a lost `keys.copy` beside a `keys` that another program replaced. The copy then opens with the password of the last unlock, also when the new `keys` does not.
- A removed item, and the old value of a changed one, stay in the older files of the collection, also in `.refused.<n>`. The password opens them.
- After `cifra import`, the old keyring file still has each secret. Its password is the first one of the store, and its key derivation is weaker than that of Cifra ([ADR 0019](adr/0019-open-the-old-keyring-file.md)).
- A password that a program stores after the switch is only in Cifra until an export. Today `cifra export` accepts only gnome-keyring as its target. A lost store without a backup loses those passwords.
- `cifra import` holds the decrypted old file and each secret of it in its memory, also with `--dry-run` or `--verify`. This memory can reach swap.
- `cifra verify` and `cifra recover` open the secrets of each file that they check, one at a time. This memory can reach swap.
- `cifra export` holds each secret of the store and of the target in its memory. Its D-Bus library copies each message into buffers that it does not overwrite. The session encryption hides the secret in them, and not the labels and the attributes. This memory can reach swap.
- A [scope without swap](move-passwords.md) keeps the memory of these commands out of swap. Without one, each of them and `init` and `change-password` warn when the system has swap. They cannot tell whether that swap is encrypted. The image of a hibernation can still hold it.
- `cifra export` cannot prove that its target is gnome-keyring. A program of the same user can own both names and take each secret.
- Until the gates pass, `cifra import` refuses the files in `.local/share/keyrings` and `.gnome2/keyrings` of the home in the password database. It does not know a keyring at another place, such as another `$XDG_DATA_HOME` or a copy.
- `cifra import` cannot tell a file that was changed in its open part. Nothing authenticates the IDs and the types there.
- Two items with an equal attribute have an equal hash in the file.
- Nothing authenticates the view of a locked collection. The unlock finds a changed file.
- A locked item answers an empty label and no attributes. Its path, its times and the result of a search stay open to each program of the user.
- An attacker can make a key slot that opens under two chosen passwords. The program gives one answer for such a slot and for a wrong password. The time differs by one short computation. Only a program on the same machine can measure that, and it can ask the open daemon for each secret anyway.
