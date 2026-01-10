from haralyzer import HarParser
from termcolor import colored

from colorama import init
# Initialize colorama
init()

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
        for entry in page.entries: # type: ignore
            url = entry.request.url or ""
            if target_keyword.lower() in url.lower():
                timings = entry.timings or {}
                # Clamp each timing component to 0 if negative
                # blocked phase is one of the timing components in HAR files. It captures the time (in milliseconds) spent waiting for the browser to start processing the request 
                
                blocked = clamp_ms(timings.get('blocked', 0))
                dns = clamp_ms(timings.get('dns', 0))
                ssl = clamp_ms(timings.get('ssl', 0))
                connect = clamp_ms(timings.get('connect', 0))
                send = clamp_ms(timings.get('send', 0))
                wait = clamp_ms(timings.get('wait', 0))
                receive = clamp_ms(timings.get('receive', 0))
                total_time = entry.get("time","0")          
                server_addresss = entry.get("serverIPAddress", "Field Missing")
                
                # Extract headers into simple lookup dicts (lowercased names)
                request_headers = {}
                response_headers = {}
                
                if entry.request.headers:
                    for header in entry.request.headers:
                        header_name = header.get('name', '').lower()  
                        header_value = header.get('value', '')       
                        request_headers[header_name] = header_value  
                if entry.response.headers:
                    for header in entry.response.headers:
                        header_name = header.get('name', '').lower()  
                        header_value = header.get('value', '')       
                        response_headers[header_name] = header_value  
                        
                performance_results.append({
                    "url": url,
                    "status_code": entry.response.status,
                    "timings": {
                        "blocked": blocked,
                        "dns": dns,
                        "ssl": ssl,
                        "connect": connect,
                        "send": send,
                        "wait": wait,
                        "receive": receive,
                    },
                    "total_time": total_time,
                    "server": response_headers.get("server", "N/A"),
                    "remote_address": server_addresss,
                    "redirect_url": getattr(entry.response, "redirectURL", None) or "N/A",
                    "accept_encoding": request_headers.get("accept-encoding", "N/A"),
                    "user_agent": request_headers.get("user-agent", "N/A"),
                })

    # Sort the results by status code (ascending: 200 -> 404/500). Set reverse=True for descending.
    performance_results.sort(key=lambda x: x.get("status_code", 0), reverse=False)

    return performance_results