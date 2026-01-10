# harComparator.py
# Compare two HAR files (working vs non-working)
# Focus: identify WHERE requests failed (DNS / SSL / Connect / Wait)
# Enhancements:
# - Handles multiple hits of the same URL
# - Shows failed URLs at the end
# - Displays readable timing units (ms / s / min)
# - Separates SSL "not applied" vs "slow"

from haralyzer import HarParser
from termcolor import colored
from colorama import init

init()


# -------------------------
# Time formatting helpers
# -------------------------

def format_time(ms):
    """
    Convert milliseconds into a human-readable format.
    """
    if ms == -1:
        return "N/A"

    if ms < 1000:
        return f"{ms} ms"

    seconds = ms / 1000
    if seconds < 60:
        return f"{round(seconds, 2)} s"

    minutes = seconds / 60
    return f"{round(minutes, 2)} min"


def format_timings(timings):
    """
    Create a readable timing summary string (used only for failures).
    """
    parts = []

    parts.append(f"DNS: {format_time(timings.get('dns', -1))}")
    parts.append(f"SSL: {format_time(timings.get('ssl', -1))}")
    parts.append(f"Connect: {format_time(timings.get('connect', -1))}")
    parts.append(f"Wait: {format_time(timings.get('wait', -1))}")

    return ", ".join(parts)


# -------------------------
# Timing interpretation
# -------------------------

def analyze_timings(timings):
    """
    Explain the most likely failure phase.
    """
    dns = timings.get("dns", 0)
    ssl = timings.get("ssl", 0)
    connect = timings.get("connect", 0)
    wait = timings.get("wait", 0)

    if dns > 500:
        return "DNS resolution slow"

    if ssl > 500:
        return "SSL handshake slow"

    if ssl == -1:
        return "SSL not applied (connection reuse / HTTP)"

    if connect > 500:
        return "Connection establishment slow"

    if wait > 2000:
        return "Server response stalled"

    return "No obvious timing issue"


# -------------------------
# Build URL index (multi-hit)
# -------------------------

def build_url_index(har_data):
    """
    Build URL -> list of request occurrences.
    This prevents overwriting when the same URL appears multiple times.
    """
    parser = HarParser(har_data)
    index = {}

    for page in parser.pages:
        for entry in page.entries:  # type: ignore
            url = entry.request.url
            timings = entry.timings or {}

            # Extract Server header (HAR headers are a list)
            server = "N/A"
            if entry.response.headers:
                for header in entry.response.headers:
                    if header.get("name", "").lower() == "server":
                        server = header.get("value", "N/A")
                        break

            record = {
                "status_code": entry.response.status,
                "timings": timings,
                "total_time": entry.get("time", 0),
                "server": server,
                "remote_ip": entry.get("serverIPAddress", "N/A"),
            }

            if url not in index:
                index[url] = []

            index[url].append(record)

    return index


# -------------------------
# HAR summary
# -------------------------

def summarize_har(har_data):
    """
    High-level HAR summary with timing insights.
    """
    parser = HarParser(har_data)

    total_requests = 0
    errors = 0
    total_time = 0
    max_time = 0

    dns_issues = 0
    ssl_not_applied = 0
    ssl_slow = 0

    for page in parser.pages:
        for entry in page.entries:  # type: ignore
            total_requests += 1

            status = entry.response.status
            timings = entry.timings or {}
            time_taken = entry.get("time", 0)

            total_time += time_taken
            if time_taken > max_time:
                max_time = time_taken

            if status >= 400:
                errors += 1

            if timings.get("dns", 0) > 500:
                dns_issues += 1

            ssl_time = timings.get("ssl", 0)
            if ssl_time == -1:
                ssl_not_applied += 1
            elif ssl_time > 500:
                ssl_slow += 1

    if total_requests > 0:
        avg_time = round(total_time / total_requests, 2)
    else:
        avg_time = 0

    return {
        "requests": total_requests,
        "errors": errors,
        "avg_time": avg_time,
        "max_time": max_time,
        "dns_issues": dns_issues,
        "ssl_not_applied": ssl_not_applied,
        "ssl_slow": ssl_slow,
    }


# -------------------------
# Per-URL comparison
# -------------------------

def compare_single_url(url, ok_hits, bad_hits):
    """
    Compare all hits for a single URL.
    """
    print("\nURL:", url)

    print(f"Working HAR hits     : {len(ok_hits)}")
    print(f"Non-working HAR hits : {len(bad_hits)}")

    failures = []
    for hit in bad_hits:
        if hit["status_code"] >= 400:
            failures.append(hit)

    if failures:
        first_fail = failures[0]
        reason = analyze_timings(first_fail["timings"])

        print(colored(
            f"❌ Failure after initial success "
            f"(Status {first_fail['status_code']}, Server {first_fail['server']})",
            "red"
        ))
        print(colored(f"Likely cause: {reason}", "yellow"))
    else:
        print(colored("✅ All hits successful", "green"))


# -------------------------
# Main comparison entry
# -------------------------

def compare_hars(har_ok, har_bad, keyword=None):
    """
    Compare two HAR files.
    Successful URLs are shown first, failed URLs at the end.
    """
    idx_ok = build_url_index(har_ok)
    idx_bad = build_url_index(har_bad)

    successful_urls = []
    failed_urls = []

    if keyword:
        for url in idx_ok:
            if keyword.lower() in url.lower():
                ok_hits = idx_ok.get(url, [])
                bad_hits = idx_bad.get(url, [])

                failed = False
                for hit in bad_hits:
                    if hit["status_code"] >= 400:
                        failed = True
                        break

                if failed:
                    failed_urls.append((url, ok_hits, bad_hits))
                else:
                    successful_urls.append((url, ok_hits, bad_hits))

    # Successful URLs first
    if successful_urls:
        print(colored("\n=== SUCCESSFUL URL COMPARISON ===", "green", attrs=["bold"]))
        for url, ok_hits, bad_hits in successful_urls:
            compare_single_url(url, ok_hits, bad_hits)

    # Failed URLs next
    if failed_urls:
        print(colored("\n=== FAILED URL COMPARISON ===", "red", attrs=["bold"]))
        for url, ok_hits, bad_hits in failed_urls:
            compare_single_url(url, ok_hits, bad_hits)

    # Failure summary (with timings)
    if failed_urls:
        print(colored("\n=== FAILED URL SUMMARY ===", "red", attrs=["bold"]))

        for url, _, bad_hits in failed_urls:
            for hit in bad_hits:
                if hit["status_code"] >= 400:
                    reason = analyze_timings(hit["timings"])
                    timing_info = format_timings(hit["timings"])

                    print("\nURL:", url)
                    print(colored(
                        f"Status: {hit['status_code']} | Server: {hit['server']}",
                        "red"
                    ))
                    print(colored(f"Reason: {reason}"))
                    print(colored(f"Timings: {timing_info}", "cyan"))
                    break

        print(colored(f"\nTotal failed URLs: {len(failed_urls)}"))
    else:
        print(colored("\n✅ No failed URLs detected for given keyword.", "green"))

    # HAR summary
    print(colored("\n=== HAR SUMMARY COMPARISON ( Working -> Non Working ) ===", "cyan", attrs=["bold"]))

    s1 = summarize_har(har_ok)
    s2 = summarize_har(har_bad)

    def print_line(label, v1, v2):
        print(f"{label:22}: {v1} → {v2}")

    print_line("Total Requests", s1["requests"], s2["requests"])
    print_line("Error Requests", s1["errors"], s2["errors"])
    print_line("Avg Time", format_time(s1["avg_time"]), format_time(s2["avg_time"]))
    print_line("Max Time", format_time(s1["max_time"]), format_time(s2["max_time"]))
    print_line("DNS Issues", s1["dns_issues"], s2["dns_issues"])
    print_line("SSL Not Applied", s1["ssl_not_applied"], s2["ssl_not_applied"])
    print_line("SSL Slow", s1["ssl_slow"], s2["ssl_slow"])
