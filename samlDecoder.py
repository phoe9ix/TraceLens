# samlDecoder.py
import base64
import zlib
import xml.etree.ElementTree as ET
import urllib.parse
import re
from xml.dom import minidom

# Public API:
# - detect_saml(har_data): returns a list of raw SAML values found in HAR (only the value)
# - decode_saml(saml_text): returns decoded XML string
# - parse_saml_xml(saml_xml): returns dict of key SAML fields
# - pretty_print_xml(xml_text): returns pretty-printed XML string
# - extract_key_fields_readable(saml_fields): returns readable key fields text


def detect_saml(har_data):
    """
    Detect SAMLRequest/SAMLResponse values from HAR entries.
    Returns a list containing ONLY the raw SAML value (not the full form body).
    Checks POST text (form-encoded), POST params, and URL query strings.
    """
    saml_values = []

    for entry in har_data.get('log', {}).get('entries', []):
        req = entry.get("request", {}) or {}

        # 1) POST body (text) - often application/x-www-form-urlencoded
        post_data = req.get("postData", {}) or {}
        text = (post_data.get("text") or "").strip()

        # If the raw text contains SAMLResponse/SAMLRequest in a form body, extract the value w/ regex
        # This avoids '+' turning into spaces (which corrupts Base64).
        if "SAMLResponse=" in text or "SAMLRequest=" in text:
            # Find all occurrences like ...&SAMLResponse=VALUE&... (VALUE may be URL-encoded)
            for m in re.finditer(r'(?:^|[&])(SAMLResponse|SAMLRequest)=([^&]+)', text):
                raw_val = m.group(2)
                if raw_val:
                    saml_values.append(raw_val)

        # 2) POST params array (name/value pairs)
        for param in post_data.get("params", []) or []:
            name = param.get("name", "")
            value = param.get("value", "")
            if name in ("SAMLResponse", "SAMLRequest") and value:
                saml_values.append(value)

        # 3) GET query string (Redirect binding)
        url = req.get("url", "")
        if url:
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            for key in ("SAMLResponse", "SAMLRequest"):
                for v in qs.get(key, []) or []:
                    if v:
                        saml_values.append(v)

    return saml_values


def _strip_non_b64(s):
    """Remove characters that are not valid in standard Base64 (keep A-Z a-z 0-9 + / =)."""
    return re.sub(r'[^A-Za-z0-9+/=]', '', s)


def _normalize_candidates(s):
    """
    Produce candidate strings for Base64 decoding by applying different normalization strategies:
    - As-is (trimmed, remove whitespace)
    - URL-decoded with unquote_plus (treats '+' as space)
    - URL-decoded with unquote (preserves '+')
    Each candidate has padding fixed to a multiple of 4.
    """
    if not isinstance(s, str):
        s = str(s or "")
    base = s.strip()

    # Remove internal whitespace/newlines
    base_nowhite = "".join(base.split())

    # Prepare candidates
    cand = []

    # 1) As-is (after whitespace removal)
    cand.append(base_nowhite)

    # 2) URL-decoded (plus-to-space) then whitespace removal
    try:
        up = urllib.parse.unquote_plus(base).strip()
        cand.append("".join(up.split()))
    except Exception:
        pass

    # 3) URL-decoded without changing '+' then whitespace removal
    try:
        u = urllib.parse.unquote(base).strip()
        cand.append("".join(u.split()))
    except Exception:
        pass

    # Deduplicate while preserving order
    seen = set()
    normed = []
    for c in cand:
        if c and c not in seen:
            seen.add(c)
            # Fix Base64 padding to multiple of 4 if needed
            pad = len(c) % 4
            if pad:
                c = c + "=" * (4 - pad)
            normed.append(c)

    return normed


def _b64decode_try_all(s):
    """
    Try multiple Base64 decode strategies:
    - raw candidate
    - strip non-Base64 characters (if present due to bad capture)
    Returns bytes on success, raises last exception on failure.
    """
    last_err = None
    for cand in _normalize_candidates(s):
        # First pass: attempt decode directly
        for attempt in (cand, _strip_non_b64(cand)):
            try:
                return base64.b64decode(attempt, validate=False)
            except Exception as e:
                last_err = e
                continue
    raise last_err if last_err else ValueError("Unable to Base64 decode input")


def _bytes_to_text(data_bytes):
    """
    Convert bytes to text using XML prolog encoding if available.
    Fallback to UTF-8, then Latin-1 with replacement (never raises UnicodeDecodeError).
    """
    head = data_bytes[:200].decode("latin-1", errors="ignore")
    m = re.search(r'encoding=["\']([\w\-]+)["\']', head, flags=re.IGNORECASE)
    if m:
        enc = m.group(1)
        try:
            return data_bytes.decode(enc)
        except Exception:
            pass
    try:
        return data_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return data_bytes.decode("latin-1", errors="replace")


def decode_saml(saml_text):
    """
    Decode SAMLRequest/SAMLResponse into XML text (str).
    Handles URL-encoding, Base64 padding, and optional DEFLATE (Redirect binding).
    If the input already looks like XML (starts with '<'), returns it as-is.
    """
    if isinstance(saml_text, str) and saml_text.strip().startswith("<"):
        return saml_text.strip()

    try:
        decoded = _b64decode_try_all(saml_text)

        # Try raw DEFLATE (Redirect binding)
        try:
            inflated = zlib.decompress(decoded, -15)  # raw DEFLATE
            data_bytes = inflated
        except zlib.error:
            # Try zlib-wrapped DEFLATE
            try:
                inflated = zlib.decompress(decoded)
                data_bytes = inflated
            except zlib.error:
                # Assume POST binding (already XML bytes)
                data_bytes = decoded

        return _bytes_to_text(data_bytes)

    except Exception as e:
        raise ValueError(f"Failed to decode SAMLResponse: {e}")


def parse_saml_xml(saml_xml):
    """
    Parse decoded SAML XML and extract key fields using SAML 2.0 namespaces.
    Returns a dict with Issuer, Audience, NameID, NotOnOrAfter.
    """
    ns = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
    try:
        root = ET.fromstring(saml_xml)
    except ET.ParseError as e:
        return {
            "Issuer": None,
            "Audience": None,
            "NameID": None,
            "NotOnOrAfter": None,
            "parse_error": str(e),
        }

    issuer_el = root.find(".//saml:Issuer", ns)
    audience_el = root.find(".//saml:AudienceRestriction/saml:Audience", ns)
    nameid_el = root.find(".//saml:Subject/saml:NameID", ns)

    not_on_or_after = None
    conditions_el = root.find(".//saml:Conditions", ns)
    if conditions_el is not None:
        not_on_or_after = conditions_el.get("NotOnOrAfter")
    if not not_on_or_after:
        scd_el = root.find(".//saml:SubjectConfirmation/saml:SubjectConfirmationData", ns)
        if scd_el is not None:
            not_on_or_after = scd_el.get("NotOnOrAfter")

    return {
        "Issuer": issuer_el.text if issuer_el is not None else None,
        "Audience": audience_el.text if audience_el is not None else None,
        "NameID": nameid_el.text if nameid_el is not None else None,
        "NotOnOrAfter": not_on_or_after,
    }


def pretty_print_xml(xml_text):
    """Return a pretty-printed XML string for display."""
    try:
        reparsed = minidom.parseString(xml_text.encode("utf-8", errors="ignore"))
        return reparsed.toprettyxml(indent="  ")
    except Exception:
        return xml_text


def extract_key_fields_readable(saml_fields):
    """Turn parsed fields into a readable multi-line string."""
    lines = [
        f"Issuer: {saml_fields.get('Issuer') or 'N/A'}",
        f"Audience: {saml_fields.get('Audience') or 'N/A'}",
        f"NameID: {saml_fields.get('NameID') or 'N/A'}",
        f"NotOnOrAfter: {saml_fields.get('NotOnOrAfter') or 'N/A'}",
    ]
    if saml_fields.get("parse_error"):
        lines.append(f"Parse Error: {saml_fields['parse_error']}")
    return "\n".join(lines)