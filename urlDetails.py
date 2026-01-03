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
            for entry in page.entries:
                url = entry.request.url
                domain = urlparse(url).netloc  # Extract domain (with port if present)
                unique_domains.add(domain)  # Add to set (automatically removes duplicates)
        return [{"domain": domain} for domain in unique_domains]  # Convert to list of dictionaries
    else:
        # Extract full URL details
        urls = []
        for page in har_parser.pages:
            for entry in page.entries:
                url = entry.request.url
                url_details = {
                    "url": url,
                    "status_code": entry.response.status,
                    "timings": entry.timings
                }
                if entry.request.method in ["POST", "PUT"]:
                    post_data = entry.request.get("postData", {})
                    url_details["post_data"] = post_data.get("text", None)
                urls.append(url_details)
        return urls
    
    
def highlight_bad_status(urls):
    """Find URLs with HTTP status codes indicating errors."""
    if "status_code" in urls[0]:  # Ensure full URL data is being analyzed
        return [url for url in urls if 400 <= url["status_code"] < 600]
    return []