from haralyzer import HarParser
from termcolor import colored

def analyze_performance(har_data, target_keyword):
    """
    Analyze and sort performance data for URLs matching a keyword or domain.
    - har_data: Parsed HAR JSON or an object the HarParser accepts
    - target_keyword: a string used to filter entries (e.g., 'google.com' or 'login')
    This version treats negative timing values (e.g., -1) as 0 so total_time is not undercounted.
    """

    def clamp_ms(value):
        """Return 0 for None or negative values; otherwise the original value."""
        try:
            if value is None or value < 0:
                return 0
            return value
        except TypeError:
            # In case value is not a number
            return 0

    har_parser = HarParser(har_data)
    performance_results = []

    for page in har_parser.pages:
        for entry in page.entries:
            url = entry.request.url or ""
            if target_keyword.lower() in url.lower():
                timings = entry.timings or {}

                # Clamp each timing component to 0 if negative
                blocked = clamp_ms(timings.get('blocked', 0))
                dns = clamp_ms(timings.get('dns', 0))
                connect = clamp_ms(timings.get('connect', 0))
                send = clamp_ms(timings.get('send', 0))
                wait = clamp_ms(timings.get('wait', 0))
                receive = clamp_ms(timings.get('receive', 0))

                total_time = blocked + dns + connect + send + wait + receive

                # Extract headers into simple lookup dicts (lowercased names)
                request_headers = {h.get('name', '').lower(): h.get('value', '') for h in (entry.request.headers or [])}
                response_headers = {h.get('name', '').lower(): h.get('value', '') for h in (entry.response.headers or [])}

                performance_results.append({
                    "url": url,
                    "status_code": entry.response.status,
                    "timings": {
                        "blocked": blocked,
                        "dns": dns,
                        "connect": connect,
                        "send": send,
                        "wait": wait,
                        "receive": receive,
                    },
                    "total_time": total_time,
                    "server": response_headers.get("server", "N/A"),
                    "redirect_url": getattr(entry.response, "redirectURL", None) or "N/A",
                    "accept_encoding": request_headers.get("accept-encoding", "N/A"),
                    "user_agent": request_headers.get("user-agent", "N/A"),
                })

    # Sort the results by status code (ascending: 200 -> 404/500). Set reverse=True for descending.
    performance_results.sort(key=lambda x: x.get("status_code", 0), reverse=False)

    return performance_results