# Changelog

## 0.1.0 (2027-01-01)

### Features

- **transport**: Add the two session algorithms
- **daemon**: Own the name on a private bus and refuse a login session
- **service**: Serve the five interfaces from a keyring in memory
- **service**: Give the collection session its alias
- **crypto**: Keep keys in guarded memory and seal with them
- **store**: Read and write the key file
- **store**: Read and write a collection file
- **store**: Replace a file in one step under a lock
- **cli**: Add init, verify and change-password
- **store**: Write one change from a copy, and heal a decayed file
- **store**: Search a collection by its index, also when it is locked
- **control**: Add the frames of the control socket
- **service**: Refuse an item above a limit
- **service**: Keep the collection login in the store
- **daemon**: Serve the store and open it through a control socket
- **cli**: Add unlock, lock and status
- **service**: Bring back a lost file before the keys go
- **store**: Write lost key files back from the memory
- **store**: Keep the file before each change
- **store**: Keep 7 daily snapshots
- **cli**: Restore an older generation with recover
- **store**: Keep the key file in step with the login password
- **daemon**: Follow the password of the login
- **daemon**: Serve under systemd
- **nix**: Add the package fixture with the user units
- **nix**: Add the PAM files and the login checks
- **store**: Name the broken files that a recovery kept
- **service**: Let a prompt wait for the unlock
- **service**: Tell each item of an unlock
- **legacy**: Read the keyring file of gnome-keyring
- **service**: Give the newest item of a search first
- **cli**: Import the items of an old keyring file
- **cli**: Export the store into a running gnome-keyring
- **cli**: Warn when secrets can reach swap
- **nix**: Let the default package run in a login session

### Fixes

- **service**: Limit the sessions and prompts of one client
- **transport**: Wipe each reply that holds a plain secret
- **service**: Report a lost key file when the keys go
- **store**: Keep the only file with the newest generation
- **store**: Lose no item ID and no generation beside an old file
- **daemon**: Keep each newer password of the login
- **daemon**: Drop a login that nobody waits for
- **nix**: Let the daemon write only to its store
- **nix**: Start the units again without a limit
- **ci**: Pin a day that the Arch archive has
- **soak**: Keep the marker when the output fails too
- **nix**: Start a failing daemon at a slower and slower pace
- **nix**: Give both units an empty root with named paths
- **soak**: Let no fault pass at a stop, a kill or a full disk
- **daemon**: Keep the exit status without a reader of the errors
- **deps**: Update zbus to 6.12.0
- **transport**: Wipe a secret that a session refuses
- **nix**: Keep the running daemon over a deployment
- **store**: Keep a refused key file at a change of the password
- **ci**: Count the gates again after a change of their limits
- **store**: Keep the refused key file when the user follows the hint

### Refactoring

- **service**: Register each interface behind the panic boundary
- Rename the project to Cifra (breaking)
- **store**: Reach the directory through one trait

### Documentation

- Add the README, the agent rules and the threat model
- **readme**: Add install and usage
- **reference**: Generate the D-Bus and the command line reference
- **learn**: Add the chapters on D-Bus and on the session encryption
- Correct the reason for the single transfer error
- **format**: Describe the key file and the collection file
- **reference**: Add the command operculum
- **format**: Say how far a refused collection reaches
- **learn**: Add the chapter on the password hash
- **learn**: Add the chapter on sealed records
- **durability**: Describe the write of a change and the control socket
- **learn**: Add chapter 05, writing a file that survives a crash
- **adr**: Record how the key file follows the login
- **adr**: Count 48 hours and 28 runs
- Describe Cifra by what it does
- **adr**: Name two further limits of the short gates
- Explain the units, the PAM lines and the places where secrets leak
- **readme**: Show the mascot of Cifra
- **store**: Name the limit between the two key files
- Name two ways to lose the password slot of the login
- **learn**: Show what clients do with the Secret Service
- **soak**: Tell what a busy machine does to the counts
- Describe how passwords come in and go out
- **learn**: Add the chapter about a move between keyrings
- **format**: Name no file of an earlier build
- **agents**: Follow the template and state the release facts
- Move the passwords in a scope without swap
- **adr**: Let one model family make both security reviews
- **control**: Keep a refused key file before the repair
