# AGENTS.md

## Dev workflow

Load the `dev-flow` skill before starting any task — a feature, a bugfix, or workflow setup — and follow its lane (unless the user chooses not to).

## What this is

`homeproxy` — an authenticated forward HTTP proxy for an iPhone's Wi-Fi proxy setting.
It accepts absolute-form HTTP requests and `CONNECT` tunnels, authorizes a client by Basic
credential or by trusted address, and forwards to a configurable upstream proxy (direct when the
upstream is unset). It serves a generated PAC file at origin-form `GET /proxy.pac` on the proxy port,
so a client can route per host. Optionally it also keeps one selector group of a clash-compatible
instance on a configured member through that instance's controller (`managed-clash.*`); that
instance need not be homeproxy's upstream, and the feature touches no egress, PAC, or listener
setting.

Stack: Go + miso (`github.com/curtisnewbie/miso`). Load the `miso` skill for framework questions.

## Build & Run

```bash
go build -o homeproxy .
./homeproxy configFile=conf.yml
go test -count=1 ./...
```

## Docs

Configuration reference: `doc/config.md`, generated from the `misoconfig-*` annotations and never
hand-edited.
