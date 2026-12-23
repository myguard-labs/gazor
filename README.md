# gazor

[![CI](https://github.com/myguard-labs/gazor/actions/workflows/ci.yml/badge.svg)](https://github.com/myguard-labs/gazor/actions/workflows/ci.yml)
[![Release](https://github.com/myguard-labs/gazor/actions/workflows/release.yml/badge.svg)](https://github.com/myguard-labs/gazor/actions/workflows/release.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/myguard-labs/gazor.svg)](https://pkg.go.dev/github.com/myguard-labs/gazor)

gazor is a [Razor 2](https://razor.sourceforge.net/) client in Go. Razor computes
signatures of a mail and looks them up in a catalogue, run by Cloudmark, of what other
people reported as spam.

The original client, `razor-agents`, is written in Perl, so a mail filter starts an
interpreter for every message. gazor is a single binary, or a Go library you call from
your own program. It uses only the standard library, reads the message from memory and
never writes it to disk.

The signatures have to be exact, or the server has never heard of your message. gazor
computes the same ones as the Perl client, and [CI checks that](#are-the-signatures-right).

## Quick start

```sh
gazor check < message.eml && echo spam    # exits 0 if listed, 1 if not
```

```go
import "github.com/myguard-labs/gazor/razor"

c := &razor.Client{}                        // finds the servers by itself
spam, err := c.Check(msg)                   // is this known spam?

c.Ident = &razor.Identity{User: u, Pass: p} // reporting needs an identity
_ = c.Report(msg)
_ = c.Revoke(msg)

sigs := razor.Signatures(msg)               // only compute, no network
```

A `Client` handles one operation at a time. For parallel lookups, make one per message.
They can reuse each other's list of servers, which is kept for five minutes.

## Install

[Releases](https://github.com/myguard-labs/gazor/releases) have binaries for Linux,
FreeBSD and OpenBSD, on amd64 and arm64. A script in the gozer repository fetches the
latest one and installs it only if it matches the release's `checksums.txt`. Tell it
the OS, the architecture, where to put the binary, and `gazor`:

```sh
curl -fsSLO https://raw.githubusercontent.com/myguard-labs/gozer/main/download.sh
sh download.sh linux amd64 /usr/local/bin gazor
```

No curl? Download the script with `fetch` on FreeBSD or `ftp` on OpenBSD. The script
itself uses whichever it finds.

The Linux and FreeBSD binaries are static. OpenBSD wants system calls to go through
its libc, so those link to libc and libpthread from the base system.

Or build it: `go build ./cmd/gazor`.

## Commands

```sh
gazor check    < message.eml   # exits 0 if listed as spam, 1 if not
gazor report   < message.eml   # report as spam, needs an identity
gazor revoke   < message.eml   # take a report back, needs an identity
gazor register                 # get an identity, save it and print it
gazor sig      < message.eml   # print the signatures, no network
gazor serve                    # HTTP server
```

**A report can send the mail itself.** If the server does not know a reported part yet,
it asks for the text, and gazor uploads that part with the message headers. The Perl
client does the same. A check sends only signatures.

### Options

Every option is a flag or an environment variable. The flag wins, then the
environment, then the identity file. A bad value in the environment is reported, and
the default is used.

| Flag | Variable | Meaning |
| --- | --- | --- |
| `--server` | `GAZOR_SERVER` | Use this server and skip discovery. |
| `--discovery` | `GAZOR_DISCOVERY` | Comma-separated discovery servers, tried in order. For when DNS lets you down. |
| `--port` | `GAZOR_PORT` | Server port. |
| `--timeout` | `GAZOR_TIMEOUT` | Time for one operation. |
| `--min-cf` | `GAZOR_MIN_CF` | Lowest confidence that counts: `ac` (the server's average), `ac+N`, `ac-N` or a number. |
| `--homedir` | `GAZOR_HOMEDIR` | Directory with the `identity` file. Default `~/.razor`; `RAZOR_HOME` works too. |
| `--user`, `--pass` | `GAZOR_USER`, `GAZOR_PASS` | Identity. `RAZOR_USER` and `RAZOR_PASS` work too. |
| `--verbose` | `GAZOR_VERBOSE` | Log every operation. Errors are always logged. |
| `--listen` | `GAZOR_LISTEN` | `serve`: address, default `127.0.0.1:8079`. |
| `--unix` | `GAZOR_UNIX` | `serve`: Unix socket. |
| `--token` | `GAZOR_TOKEN` | `serve`: shared secret. Required for any TCP address other than loopback. |
| `--max-concurrent` | `GAZOR_MAX_CONCURRENT` | `serve`: requests handled at once. Default the number of CPUs. |
| `--log-stdout` | `GAZOR_LOG_STDOUT` | `serve`: send informational lines to stdout. Errors and warnings stay on stderr. |

### Identity

Checking is anonymous. For reporting, register once:

```sh
gazor register
```

This saves the identity to `identity` in the home directory, readable only by you, and
prints it as `GAZOR_USER=` and `GAZOR_PASS=` lines. If there already is an identity, it
stays, and the new one goes to `identity-<user>`. `--out FILE` picks another place. For
environment variables, use `gazor register | grep '^GAZOR_' > gazor.env`.

Razor has no encryption. Registering sends the password in the clear, so do not use one
you use anywhere else. Later logins send only a hash based on it.

## HTTP server

```sh
gazor serve --token s3cret &

curl -s --data-binary @message.eml -H 'X-GAZOR-Token: s3cret' http://127.0.0.1:8079/check
# {"action":"accept","spam":false}
```

Use `--data-binary`. Plain `-d` strips the newlines, and then you get the signatures of
a different message.

| Request | Answer |
| --- | --- |
| `POST /check` | `action` is `reject` (listed), `accept` (not listed) or `unknown`. |
| `POST /report` | `{"reported":true}`, needs an identity |
| `POST /revoke` | `{"revoked":true}`, needs an identity |
| `GET /metrics` | Prometheus metrics, no token |
| `GET /healthz` | health check, no token |

| Status | Meaning |
| --- | --- |
| `401` | wrong or missing token |
| `403` | the request has an `Origin` header, so it comes from a web page |
| `413` | message over 16 MiB |
| `502` | the server failed; a check then says `unknown`, not `accept` |
| `503` | too many requests at once |

A message with more than 1,024 parts or links can get a `502` too. gazor looks at 1,024
of each, and if none of those is listed it does not call the message clean. In the
library that is `razor.ErrIncomplete`.

The token goes in `X-GAZOR-Token` or `Authorization: Bearer`. On loopback or a Unix
socket you can do without one. On any other address gazor refuses to start.

An existing file at the `--unix` path is replaced only if it is a socket nobody
listens on. `/report` and `/revoke` are always logged, `/check` only with `--verbose`.

To look a message up in DCC and Pyzor as well, use
[gozer](https://github.com/myguard-labs/gozer) instead of three separate servers.

## Are the signatures right?

gazor has Razor's two signature engines: Ephemeral (VR4), which hashes pieces of the
text, and Whiplash (VR8), which hashes the hosts in links. The engines, everything that
happens to a mail before it reaches them, and the protocol are ports of the Perl
modules in `Razor2::*`.

That includes the odd parts. Razor's Perl looks for the next link with
`m"http://(.*)$"`, and without `/s` that dot stops at a newline. So Razor looks at the first
`http://` link of a message and at those on its last line, and skips the ones in between.
gazor does the same, because no other Razor client computes signatures for the rest.

The tests compare with values recorded from the real thing:

| Test in `razor/` | What it compares |
| --- | --- |
| `sig_test.go` | both signature engines |
| `protocol_test.go` | whole mails, from raw text to the signatures that are sent |
| `wire_test.go` | whole sessions of `razor-check`, `razor-report`, `razor-revoke` and `razor-admin`, byte for byte |
| `units_test.go` | the smaller parts of the protocol, such as encoding and login |

The recorded values are in `razor/testdata`. The scripts `gen_expected.pl`,
`gen_protocol.pl` and `gen_wire.pl` there make them again.

gazor is stricter than it has to be with what comes back. An answer has a deadline and
a maximum size and must match the number of questions. A server that will not agree on
an engine is an error, not a "not spam". Long reports are split up, not cut off.

## Tests

```sh
go test ./...
go test -fuzz=FuzzSignatures ./razor
```

## The family

| Repository | What it is |
| --- | --- |
| [gdcc](https://github.com/myguard-labs/gdcc) | DCC client, library and command |
| [gazor](https://github.com/myguard-labs/gazor) | Razor client, library and command |
| [gyzor](https://github.com/myguard-labs/gyzor) | Pyzor client, library and command |
| [gozer](https://github.com/myguard-labs/gozer) | HTTP server with all three built in |
| [rspamd-dcc-razor-pyzor](https://github.com/myguard-labs/rspamd-dcc-razor-pyzor) | Docker image, and plugins for rspamd, SpamAssassin and Dovecot |

The article [Rspamd DCC, Razor and Pyzor in one Go backend](https://deb.myguard.nl/articles/rspamd-dcc-razor-pyzor/)
shows how they fit together.

## License

GPLv3, see [LICENSE](LICENSE). gazor is a port of `razor-agents`, which has the Artistic
License 2.0. That licence allows a modified version to be released under the GPL.
