# tlsexp-cli

A small TLS expiry checker I wrote while learning how Python exposes certificate dates. It reads a host list, checks each certificate, and prints the days left before expiry.

## Behaviour

- Reads one `host` or `host:port` per line.
- Skips blank lines and lines starting with `#`.
- Uses SNI and the system trust store.
- Warns when a certificate is inside `--days` (default 21).
- Reports expired certificates and connection errors per host.
- Exits 1 when any host is expiring, expired, or unreachable.
- Exits 2 for bad input such as a missing file or invalid port.

## Usage

```sh
python src/tlsexp.py hosts.txt --days 21
```

Example `hosts.txt`:

```text
pypi.org
docs.python.org:443
```

Example output:

```text
HOST             PORT  EXPIRES     DAYS  STATUS
pypi.org         443   2025-08-14  32    ok
docs.python.org  443   2025-07-01  12    expiring
```

## CSV export

```sh
python src/tlsexp.py hosts.txt --days 14 --csv reports/expiry.csv
```

The CSV columns are `host`, `port`, `expires_on`, `days_left`, `status`, and `detail`.

## Tests

```sh
PYTHONPATH=src python -m unittest discover -s tests
```

## Limits

- Host parsing is deliberately simple; IPv6 literals are not split into host and port.
- The checker needs outbound TLS access and does not use a proxy.
- Dates come from the remote certificate, so local clock skew can change the day count.
