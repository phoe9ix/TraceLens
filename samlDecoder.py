# samlDecoder.py
import base64
import zlib
import xml.etree.ElementTree as ET
import urllib.parse
import re
from xml.dom import minidom

from colorama import init
# Initialize colorama
init()


# - detect_saml(har_data): returns a list of raw SAML values found in HAR (only the value).
# - decode_saml(saml_text): returns decoded XML string.
# - parse_saml_xml(saml_xml): returns dict of key SAML fields and attributes.
# - pretty_print_xml(xml_text): returns pretty-printed XML string.
# - extract_key_fields_readable(saml_fields): returns readable key fields text.


def detect_saml(har_data):
    """
    Detect SAMLRequest/SAMLResponse values from HAR entries.
    Returns a list containing ONLY the raw SAML value (not the full form body).
    Checks POST body text, POST params, and URL query strings.
    """
    saml_values = []

    for entry in har_data.get('log', {}).get('entries', []):
        req = entry.get("request", {}) or {}

        # 1) Check POST body (form-encoded, under "postData" and "text").
        post_data = req.get("postData", {}) or {}
        text = post_data.get("text", "").strip()

        if "SAMLResponse=" in text or "SAMLRequest=" in text:
            # Extract SAML value from form-encoded text.
            # re.finditer is an reged that we used to extract the raw saml data
            for match in re.finditer(r'(?:^|[&])(SAMLResponse|SAMLRequest)=([^&]+)', text):
                raw_val = match.group(2)
                if raw_val:
                    saml_values.append(raw_val)

        # 2) Check POST parameters (array of name/value pairs).
        for param in post_data.get("params", []) or []:
            name, value = param.get("name", ""), param.get("value", "")
            if name in ("SAMLResponse", "SAMLRequest") and value:
                saml_values.append(value)

        # 3) Check GET query string (Redirect binding).
        url = req.get("url", "")
        if url:
            parsed = urllib.parse.urlparse(url)
            query_params = urllib.parse.parse_qs(parsed.query)
            for key in ("SAMLResponse", "SAMLRequest"):
                for v in query_params.get(key, []):
                    if v:
                        saml_values.append(v)

    return saml_values


def _normalize_base64(s):
    """
    Normalize Base64:
    - URL-decode first.
    - Strip any whitespace or newlines.
    - Fix Base64 padding to be a multiple of 4.
    """
    if not isinstance(s, str):
        s = str(s or "")
    s = urllib.parse.unquote_plus(s).strip()
    s = "".join(s.split())  # Remove internal whitespaces/newlines.
    pad = len(s) % 4
    if pad:  # Fix padding for Base64 decoding.
        s += "=" * (4 - pad)
    return s


def decode_saml(saml_text):
    """
    Decode SAML data (Base64 and optional DEFLATE) into an XML string.
    Handles URL-encoding, Base64 normalization, and decompresses DEFLATE when required.
    Returns the decoded XML string or raises ValueError for corrupted SAML input.
    """
    if isinstance(saml_text, str) and saml_text.strip().startswith("<"):
        return saml_text.strip()  # Return as-is if it already looks like XML.

    try:
        norm = _normalize_base64(saml_text)
        decoded_bytes = base64.b64decode(norm, validate=False)

        # Attempt DEFLATE decompression (Redirect binding).
        try:
            decompressed = zlib.decompress(decoded_bytes, -15)
            decoded_bytes = decompressed
        except zlib.error:
            pass  # If not compressed, use Base64 decoded content.

        # Convert bytes to text (try UTF-8, fallback as needed).
        try:
            return decoded_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return decoded_bytes.decode("latin-1", errors="replace")
    except Exception as e:
        raise ValueError(f"Failed to decode SAML text: {e}")


def parse_saml_xml(saml_xml):
    """
    Parse decoded SAML XML to extract key fields and attributes.
    Returns:
    - Key fields: Issuer, Audience, NameID, NotOnOrAfter.
    - Attributes: A dictionary of all unique attribute names and their values.
    """
    
    # Setup XML namespace for SAML 2.0
    namespace = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
    attributes = {}  # Dictionary to hold attribute names and their values.

    try:
        # Parse the XML and get its root element
        root = ET.fromstring(saml_xml)
    except ET.ParseError as error:
        # Handle malformed XML and return an error message
        return {
            "Issuer": None,
            "Audience": None,
            "NameID": None,
            "NotOnOrAfter": None,
            "Attributes": {},
            "Parse Error": str(error),
        }

    # Extract standard SAML fields
    issuer = None
    issuer_element = root.find(".//saml:Issuer", namespace)
    if issuer_element is not None:
        issuer = issuer_element.text

    audience = None
    audience_element = root.find(".//saml:AudienceRestriction/saml:Audience", namespace)
    if audience_element is not None:
        audience = audience_element.text

    name_id = None
    name_id_element = root.find(".//saml:Subject/saml:NameID", namespace)
    if name_id_element is not None:
        name_id = name_id_element.text

    not_on_or_after = None
    conditions_element = root.find(".//saml:Conditions", namespace)
    if conditions_element is not None:
        not_on_or_after = conditions_element.get("NotOnOrAfter")

    # If not found, check in SubjectConfirmationData
    if not_on_or_after is None:
        confirmation_data_element = root.find(".//saml:SubjectConfirmation/saml:SubjectConfirmationData", namespace)
        if confirmation_data_element is not None:
            not_on_or_after = confirmation_data_element.get("NotOnOrAfter")

    # Extract attributes from <saml:Attribute> elements
    for attribute in root.findall(".//saml:Attribute", namespace):
        attribute_name = attribute.get("Name")
        attribute_values = [value.text for value in attribute.findall(".//saml:AttributeValue", namespace) if value.text]
        if attribute_name:
            # Ensure no duplicate values
            if attribute_name in attributes:
                attributes[attribute_name].extend(attribute_values)
            else:
                attributes[attribute_name] = attribute_values

    # Return the parsed data
    return {
        "Issuer": issuer,
        "Audience": audience,
        "NameID": name_id,
        "NotOnOrAfter": not_on_or_after,
        "Attributes": attributes,
        "Parse Error": None,
    }
    
    
def pretty_print_xml(xml_text):
    """Return a pretty-printed XML string."""
    try:
        reparsed = minidom.parseString(xml_text.encode("utf-8", errors="ignore"))
        return reparsed.toprettyxml(indent="  ")
    except Exception as e:
        return f"Failed to pretty-print XML: {e}\nOriginal XML:\n{xml_text}"


def extract_key_fields_readable(saml_fields):
    """
    Convert parsed SAML fields into a readable text format.
    Also includes all detected attributes.
    """
    lines = [
        f"Issuer: {saml_fields.get('Issuer') or 'N/A'}",
        f"Audience: {saml_fields.get('Audience') or 'N/A'}",
        f"NameID: {saml_fields.get('NameID') or 'N/A'}",
        f"NotOnOrAfter: {saml_fields.get('NotOnOrAfter') or 'N/A'}",
        "\nAttributes:",
    ]
    attributes = saml_fields.get("Attributes", {})
    if not attributes:
        lines.append("  No attributes found.")
    else:
        for attr_name, attr_values in attributes.items():
            lines.append(f"  {attr_name}: {', '.join(attr_values)}")

    if saml_fields.get("Parse Error"):
        lines.append(f"Parse Error: {saml_fields['Parse Error']}")

    return "\n".join(lines)