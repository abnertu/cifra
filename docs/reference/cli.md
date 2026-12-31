<!-- `just docs` generates this file. Do not edit it. -->

# Command line

## operculumd

```text
Provide the Secret Service API to the programs of a session.

Exit status: 0 after a signal, 1 after a fault, 2 for a wrong option, 3 when another program owns org.freedesktop.secrets, 4 when the bus belongs to a login session.

Usage: operculumd --ephemeral

Options:
      --ephemeral
          Keep the secrets in memory only, and lose them at the end. No other mode exists yet

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```
