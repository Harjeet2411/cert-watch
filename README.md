# cert-watch

[![CI](https://github.com/Harjeet2411/cert-watch/actions/workflows/ci.yml/badge.svg)](https://github.com/Harjeet2411/cert-watch/actions/workflows/ci.yml)

Check TLS certificate expiry and weak TLS settings for a list of hosts, and **fail CI before a certificate lapses**.
A few small Python modules, standard library only, nothing to configure.

For every `host[:port]` it reports:

- days until the certificate expires (warn under 30 days, fail under 7, both adjustable)
- certificates the client refuses: expired, wrong host name, unknown or self-signed CA
- the TLS version and cipher the server negotiates, failing on RC4, 3DES, DES, NULL, EXPORT, MD5 and anonymous suites
- whether the server still accepts **TLS 1.0 or 1.1**

## Install and use

```bash
pip install .
cert-watch example.com api.example.com:8443
cert-watch -f hosts.txt --format markdown > report.md
```

`hosts.txt` is one `host` or `host:port` per line, `#` starts a comment, and IPv6 is `[::1]:443`.

| Option | What it does |
|---|---|
| `--warn-days N` / `--fail-days N` | expiry windows, default 30 and 7 |
| `--ca-file PATH` | trust a private CA bundle instead of the system one |
| `--timeout S` | seconds per connection, default 5 |
| `--no-legacy-check` | skip the TLS 1.0 / 1.1 probe |
| `--strict` | exit 2 on warnings too |
| `--format text\|markdown\|json` | output format |

Exit codes: `0` nothing failed, `2` at least one host failed (or warned with `--strict`), `64` bad arguments.

## Demo

`examples/demo_servers.py` starts six local TLS servers with certificates from a throwaway CA (synthetic, nothing leaves your machine): healthy, expiring in 19 days, expiring in 3 days, already expired, still accepting TLS 1.1, and one issued for a different host name.

```
$ python examples/demo_servers.py          # in one terminal, prints the CA and hosts file paths
$ cert-watch --ca-file /tmp/tmpynvwm_sw/ca.pem -f /tmp/tmpynvwm_sw/hosts.txt
STATUS  HOST             DAYS  TLS      CIPHER
ok      127.0.0.1:60667  199   TLSv1.3  TLS_AES_256_GCM_SHA384
WARN    127.0.0.1:53697  18    TLSv1.3  TLS_AES_256_GCM_SHA384
FAIL    127.0.0.1:45773  2     TLSv1.3  TLS_AES_256_GCM_SHA384
FAIL    127.0.0.1:58435  -     TLSv1.3  TLS_AES_256_GCM_SHA384
FAIL    127.0.0.1:34153  199   TLSv1.3  TLS_AES_256_GCM_SHA384
FAIL    127.0.0.1:39747  -     TLSv1.3  TLS_AES_256_GCM_SHA384
  127.0.0.1:53697  warn: certificate expires in 18 day(s)
  127.0.0.1:45773  fail: certificate expires in 2 day(s)
  127.0.0.1:58435  fail: certificate refused (certificate has expired)
  127.0.0.1:34153  fail: server still accepts TLSv1.1
  127.0.0.1:39747  fail: certificate refused (IP address mismatch, certificate is not valid for '127.0.0.1'.)

6 host(s): 1 ok, 1 warn, 4 fail
$ echo $?
2
```

The same run with `--format markdown`, ready to paste into a pull request or an issue:

| Status | Host | Days left | TLS | Findings |
|---|---|---|---|---|
| ok | `127.0.0.1:60667` | 199 | TLSv1.3 | - |
| WARN | `127.0.0.1:53697` | 18 | TLSv1.3 | certificate expires in 18 day(s) |
| FAIL | `127.0.0.1:45773` | 2 | TLSv1.3 | certificate expires in 2 day(s) |
| FAIL | `127.0.0.1:58435` | - | TLSv1.3 | certificate refused (certificate has expired) |
| FAIL | `127.0.0.1:34153` | 199 | TLSv1.3 | server still accepts TLSv1.1 |
| FAIL | `127.0.0.1:39747` | - | TLSv1.3 | certificate refused (IP address mismatch, certificate is not valid for '127.0.0.1'.) |

## Use it in CI

A scheduled workflow that fails (and so notifies you) when a certificate gets close to expiry:

```yaml
name: certs
on:
  schedule: [{ cron: "0 6 * * *" }]
jobs:
  watch:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/Harjeet2411/cert-watch
      - run: cert-watch -f hosts.txt --warn-days 21 --strict
```

## How it works and what to know

- A normal verified TLS 1.2+ handshake gives the expiry date, subject, issuer, version and cipher. When the certificate is refused, the reason is reported and a second unverified handshake still records the version and cipher.
- The expiry date is only known when the certificate verifies. An already expired certificate is reported as refused with the reason from the TLS library, not as a number of days.
- The TLS 1.0 / 1.1 probe makes a handshake restricted to each old version. Some OpenSSL builds cannot offer those versions at all; in that case the check is skipped for that version rather than reported as safe, and the JSON/Python `Probe` records which versions were not testable.
- Checks run in parallel (up to 16 hosts at once) and the output keeps the order you gave.
- No certificate or key material is ever stored, and nothing is sent anywhere except the TLS handshakes to the hosts you list.

## Tests

```bash
python -m unittest discover -s tests -v
```

29 tests: the evaluation rules with a fixed clock (window boundaries, expired, weak cipher, old protocols), argument handling, output formats, and live handshakes against local servers whose certificates come from a throwaway CA built with the `openssl` command line tool (those are skipped when `openssl` is missing).

## Roadmap

- Read hosts from a Kubernetes Ingress list or a Terraform plan
- Check the whole chain and warn on intermediates expiring first
- Optional webhook notification

## License

MIT
