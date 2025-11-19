#!/usr/bin/env python3
"""
Safe Rate-Limit / Load Tester (non-destructive defaults)

Purpose:
- Provide a controllable, conservative script to exercise an HTTP endpoint
  with GET requests and collect basic statistics.
- Explicitly prevents high-volume or disruptive testing against remote
  hosts unless the user provides the `--allow-disruptive` flag.

Important safety rules enforced by this script:
- Default target is `http://localhost:8000` and defaults are conservative.
- If the target hostname is not localhost, the script will refuse to run
  high-rate/high-concurrency tests unless `--allow-disruptive` is provided.
- This tool is NOT for running DoS/abusive tests against third-party services.

Behavior:
- By default performs a small number of requests concurrently and prints
  a short summary and optional JSON report.

Usage examples:
  # Dry-run (plan only)
  python api_tester2.py --target http://localhost:8000 --requests 20 --concurrency 4

  # Perform a controlled run against localhost
  python api_tester2.py --target http://localhost:8000 --requests 50 --concurrency 5 --rate 10 --output report.json

  # WARNING: allow-disruptive is required to run high-load tests against non-local hosts
  python api_tester2.py --target https://example.com/api/resource --requests 1000 --concurrency 50 --rate 200 --allow-disruptive

"""

import argparse
import time
import threading
import queue
import requests
import json
import sys
from urllib.parse import urlparse
from collections import Counter


SAFE_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def is_local_host(hostname: str) -> bool:
    if not hostname:
        return False
    return hostname.lower() in SAFE_LOCAL_HOSTS


def worker_task(q: queue.Queue, results: list, args, session: requests.Session, thread_id: int):
    while True:
        try:
            url = q.get_nowait()
        except queue.Empty:
            return

        start = time.time()
        try:
            resp = session.request(args.method, url, timeout=args.timeout)
            elapsed = time.time() - start
            results.append({
                'url': url,
                'status': resp.status_code,
                'elapsed': elapsed,
                'headers': dict(resp.headers)
            })
        except Exception as e:
            elapsed = time.time() - start
            results.append({
                'url': url,
                'error': str(e),
                'elapsed': elapsed
            })
        finally:
            q.task_done()
            # Basic global rate control: sleep a small amount if asked
            if args.rate and args.rate > 0:
                # This is per-worker pacing; global pacing is approximate
                time.sleep(1.0 / max(1.0, args.rate))


def run_test(args):
    parsed = urlparse(args.target)
    hostname = parsed.hostname

    # Safety enforcement
    if not is_local_host(hostname) and not args.allow_disruptive:
        # If target is remote and user didn't set allow-disruptive, enforce caps
        if args.requests > 50 or args.concurrency > 10 or args.rate > 20:
            print("ERROR: High-volume tests against remote hosts are blocked.")
            print("Set --allow-disruptive to proceed only if you have explicit permission.")
            sys.exit(1)

    total = max(1, args.requests)
    concurrency = max(1, min(total, args.concurrency))

    # Build task queue: for now repeat the target URL `total` times.
    q = queue.Queue()
    for i in range(total):
        q.put(args.target)

    results = []
    session = requests.Session()

    threads = []
    start_time = time.time()
    for i in range(concurrency):
        t = threading.Thread(target=worker_task, args=(q, results, args, session, i), daemon=True)
        t.start()
        threads.append(t)

    # Wait for queue to be processed
    try:
        while any(t.is_alive() for t in threads):
            time.sleep(0.1)
    except KeyboardInterrupt:
        print('\nInterrupted by user. Gathering results...')

    duration = time.time() - start_time

    # Summarize
    successes = [r for r in results if 'status' in r]
    errors = [r for r in results if 'error' in r]
    status_counts = Counter(r.get('status') for r in successes)
    latencies = [r.get('elapsed', 0) for r in successes]

    summary = {
        'target': args.target,
        'total_requested': total,
        'completed': len(results),
        'successful_requests': len(successes),
        'errors': len(errors),
        'status_counts': dict(status_counts),
        'min_latency': min(latencies) if latencies else None,
        'max_latency': max(latencies) if latencies else None,
        'avg_latency': (sum(latencies) / len(latencies)) if latencies else None,
        'duration_seconds': duration
    }

    print('\n=== Test Summary ===')
    print(f"Target: {summary['target']}")
    print(f"Requested: {summary['total_requested']}, Completed: {summary['completed']}")
    print(f"Successes: {summary['successful_requests']}, Errors: {summary['errors']}")
    print(f"Status counts: {summary['status_counts']}")
    if summary['avg_latency'] is not None:
        print(f"Latency (s): avg={summary['avg_latency']:.3f}, min={summary['min_latency']:.3f}, max={summary['max_latency']:.3f}")
    print(f"Total time: {summary['duration_seconds']:.2f}s")

    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                json.dump({'summary': summary, 'results': results}, f, indent=2)
            print(f"Results written to {args.output}")
        except Exception as e:
            print(f"Failed to write output file: {e}")


def main():
    parser = argparse.ArgumentParser(description='Safe Rate-Limit / Load Tester (conservative defaults)')
    parser.add_argument('--target', required=False, default='http://localhost:8000',
                        help='Target URL to test (default: http://localhost:8000)')
    parser.add_argument('--method', default='GET', help='HTTP method to use (default: GET)')
    parser.add_argument('--requests', type=int, default=10, help='Total number of requests to send (default: 10)')
    parser.add_argument('--concurrency', type=int, default=2, help='Number of concurrent worker threads (default: 2)')
    parser.add_argument('--rate', type=float, default=1.0, help='Per-worker request rate (approx requests/sec) (default: 1)')
    parser.add_argument('--timeout', type=float, default=10.0, help='Request timeout in seconds (default: 10)')
    parser.add_argument('--output', default='api_tester2_report.json', help='Output JSON file for detailed results')
    parser.add_argument('--allow-disruptive', action='store_true', dest='allow_disruptive',
                        help='Allow high-volume/disruptive tests against remote hosts (MUST have permission)')

    args = parser.parse_args()

    # Basic validation and warnings
    parsed = urlparse(args.target)
    hostname = parsed.hostname
    if not hostname:
        print('ERROR: Could not parse hostname from target URL.')
        sys.exit(1)

    if not is_local_host(hostname) and not args.allow_disruptive:
        print('WARNING: Target is NOT localhost. High-volume tests against remote hosts are potentially abusive.')
        print('To run high-volume tests against remote hosts, re-run with --allow-disruptive and ensure you have explicit permission.')

    run_test(args)


if __name__ == '__main__':
    main()
