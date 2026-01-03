import json

def load_har(file_path):
    """Load and validate a HAR file."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            har_data = json.load(f)
        return har_data
    except json.JSONDecodeError as e:
        raise ValueError(f"Error loading HAR file: {e}")