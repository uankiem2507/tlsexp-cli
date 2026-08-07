'''TLS certificate expiry checker for a host list.'''
from __future__ import annotations

import argparse
import csv
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

EXIT_OK = 0
EXIT_EXPIRING = 1
EXIT_INPUT = 2
DEFAULT_PORT = 443
DEFAULT_TIMEOUT = 5.0


@dataclass(frozen=True)
class Host:
    name: str
    port: int = DEFAULT_PORT

    @property
    def label(self) -> str:
        if self.port == DEFAULT_PORT:
            return self.name
        return f'{self.name}:{self.port}'


@dataclass(frozen=True)
class Result:
    host: str
    port: int
    expires_on: str
    days_left: int | None
    status: str
    detail: str = ''


def parse_host_line(line: str) -> Host | None:
    text = line.strip()
    if not text or text.startswith('#'):
        return None
    if text.count(':') == 1:
        name, port_text = text.rsplit(':', 1)
        if not name:
            raise ValueError('host name is empty')
        if not port_text.isdigit():
            raise ValueError(f'invalid port: {port_text}')
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError(f'port out of range: {port}')
        return Host(name, port)
    return Host(text, DEFAULT_PORT)


def load_hosts(path: Path) -> list[Host]:
    hosts: list[Host] = []
    lines = path.read_text(encoding='utf-8').splitlines()
    for number, line in enumerate(lines, start=1):
        try:
            host = parse_host_line(line)
        except ValueError as exc:
            raise ValueError(f'line {number}: {exc}') from exc
        if host is not None:
            hosts.append(host)
    return hosts


def certificate_expiry(host: Host, timeout: float = DEFAULT_TIMEOUT, context: ssl.SSLContext | None = None) -> datetime:
    ctx = context or ssl.create_default_context()
    with socket.create_connection((host.name, host.port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host.name) as tls:
            cert = tls.getpeercert()
    not_after = cert.get('notAfter')
    if not not_after:
        raise ValueError('certificate has no notAfter field')
    stamp = ssl.cert_time_to_seconds(not_after)
    return datetime.fromtimestamp(stamp, tz=timezone.utc)


def evaluate(hosts: Sequence[Host], threshold_days: int, now: datetime | None = None, timeout: float = DEFAULT_TIMEOUT) -> list[Result]:
    moment = now or datetime.now(timezone.utc)
    results: list[Result] = []
    for host in hosts:
        try:
            expiry = certificate_expiry(host, timeout=timeout)
        except (OSError, ssl.SSLError, ValueError) as exc:
            results.append(Result(host.name, host.port, '', None, 'error', str(exc)))
            continue
        days_left = (expiry - moment).days
        if days_left < 0:
            status = 'expired'
        elif days_left <= threshold_days:
            status = 'expiring'
        else:
            status = 'ok'
        results.append(Result(host.name, host.port, expiry.date().isoformat(), days_left, status))
    return results


def needs_attention(results: Iterable[Result]) -> bool:
    return any(item.status in {'expiring', 'expired', 'error'} for item in results)


def write_csv(path: Path, results: Sequence[Result]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle)
        writer.writerow(['host', 'port', 'expires_on', 'days_left', 'status', 'detail'])
        for item in results:
            days = '' if item.days_left is None else item.days_left
            writer.writerow([item.host, item.port, item.expires_on, days, item.status, item.detail])


def format_table(results: Sequence[Result]) -> str:
    rows = [('HOST', 'PORT', 'EXPIRES', 'DAYS', 'STATUS')]
    for item in results:
        days = '-' if item.days_left is None else str(item.days_left)
        rows.append((item.host, str(item.port), item.expires_on or '-', days, item.status))
    widths = [max(len(row[index]) for row in rows) for index in range(len(rows[0]))]
    lines = []
    for index, row in enumerate(rows):
        line = '  '.join(value.ljust(widths[pos]) for pos, value in enumerate(row)).rstrip()
        lines.append(line)
        if index == 0:
            lines.append('  '.join('-' * width for width in widths))
    return '\n'.join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='tlsexp', description='Check TLS certificate expiry for a host list.')
    parser.add_argument('hosts', type=Path, help='file with one host per line')
    parser.add_argument('--days', type=int, default=21, help='warn threshold in days (default: 21)')
    parser.add_argument('--timeout', type=float, default=DEFAULT_TIMEOUT, help='socket timeout in seconds')
    parser.add_argument('--csv', type=Path, help='write results to this CSV file')
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.days < 0:
        print('error: --days must be zero or greater')
        return EXIT_INPUT
    try:
        hosts = load_hosts(args.hosts)
    except (OSError, ValueError) as exc:
        print(f'error: {exc}')
        return EXIT_INPUT
    if not hosts:
        print('error: host list is empty')
        return EXIT_INPUT
    results = evaluate(hosts, args.days, timeout=args.timeout)
    print(format_table(results))
    if args.csv:
        write_csv(args.csv, results)
    return EXIT_EXPIRING if needs_attention(results) else EXIT_OK


if __name__ == '__main__':
    raise SystemExit(main())
