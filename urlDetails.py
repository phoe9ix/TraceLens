from haralyzer import HarParser
from urllib.parse import urlparse

def extract_urls(har_data, extract_domains=False):
    """
    Extract full URLs or unique domains from HAR data.

    Args:
        har_data (dict): HAR file data as a Python dictionary.
        extract_domains (bool): If True, extract only unique domains/SNIs.

    Returns:
        If `extract_domains=True`: A list of unique domains/SNIs.
        Else: A list of full URL details (status code, timings, etc.).
        
    Important is the use of netloc => depending on the pythosn builtin urllib module to fetch the SNI correctly usign urls parse and netloc
    """
    har_parser = HarParser(har_data)

    if extract_domains:
        # Extract unique domains/SNIs
        unique_domains = set()  # Use set to avoid duplicates
        for page in har_parser.pages:
            for entry in page.entries: # type: ignore
               # print(entry)
                url = entry.request.url
                domain = urlparse(url).netloc  # Extract domain (with port if present)
                unique_domains.add(domain)  # Add to set (automatically removes duplicates)
        result = []
        for domain in unique_domains:
            result.append({"domain": domain})
        return result
    else:
        urls = []
        for page in har_parser.pages:
            for entry in page.entries: # type: ignore (ignore this error) 
                total_time = entry.get("time","0")     
                url = entry.request.url
                remoteip = entry.get("serverIPAddress","NA")
                server = "NA"
                if entry.response.headers:
                    for header in entry.response.headers:
                        if header.get("name", "").lower() == "server":
                            server = header.get("value", "NA")
                            break
                
                url_details = {
                    "url": url,
                    "status_code": entry.response.status,
                    "timings": entry.timings,
                    "total_time":total_time,
                    "rserver":remoteip,
                    "Server":server
                }
                if entry.request.method in ["POST", "PUT"]:
                    post_data = entry.request.get("postData", {})
                    url_details["post_data"] = post_data.get("text", None)
                urls.append(url_details)
        return urls
    
    
def highlight_bad_status(urls):
    """Find URLs with HTTP status codes indicating errors."""
    bad_urls = []
    if "status_code" in urls[0]:
        for url in urls:
            if 400 <= url["status_code"] < 600:
                bad_urls.append(url)
            elif url["status_code"] == 307:
                bad_urls.append(url)
    return bad_urls