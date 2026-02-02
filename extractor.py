import re
import json

"""
Regex-Based Data Extraction & Secure Validation
Author: Junior Frontend Developer
Purpose:
- Extract structured data from raw text
- Validate inputs using regex
- Ignore unsafe or malicious input
- Mask sensitive information (credit cards)
"""

# =========================
# REGEX PATTERNS
# =========================

PATTERNS = {
    # Email addresses (standard formats)
    "emails": re.compile(
        r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
    ),

    # URLs (http / https only)
    "urls": re.compile(
        r"\bhttps?:\/\/[^\s<>\"']+\b"
    ),

    # Phone numbers (Rwandan formats included)
    "phone_numbers": re.compile(
        r"\b(?:\+?\d{1,3}\s?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}\b"
    ),

    # Credit card numbers (space or dash separated)
    "credit_cards": re.compile(
        r"\b(?:\d{4}[- ]?){3}\d{4}\b"
    ),

    # Time formats: 12-hour and 24-hour
    "time": re.compile(
        r"\b(?:[01]?\d|2[0-3]):[0-5]\d\b|\b(?:1[0-2]|[1-9]):[0-5]\d\s?(?:AM|PM)\b",
        re.IGNORECASE
    ),

    # Hashtags
    "hashtags": re.compile(
        r"\#[a-zA-Z0-9_]+\b"
    ),

    # HTML tags (detected, not executed)
    "html_tags": re.compile(
        r"<\/?[a-z][^>]*>",
        re.IGNORECASE
    )
}

# =========================
# SECURITY VALIDATION
# =========================

def is_safe(value: str) -> bool:
    """
    Reject potentially malicious input such as script injection.
    """
    dangerous_patterns = [
        "<script",
        "javascript:",
        "onerror",
        "onload"
    ]

    for pattern in dangerous_patterns:
        if pattern.lower() in value.lower():
            return False

    return True

# =========================
# DATA EXTRACTION LOGIC
# =========================

def extract_data(text: str) -> dict:
    """
    Extract and validate data using regex patterns.
    Mask sensitive information where required.
    """
    results = {}

    for category, regex in PATTERNS.items():
        matches = regex.findall(text)

        # Remove unsafe matches
        safe_matches = [m for m in matches if is_safe(m)]

        # Mask credit card numbers
        if category == "credit_cards":
            safe_matches = [
                m[:4] + " **** **** " + m[-4:]
                for m in safe_matches
            ]

        # Remove duplicates
        results[category] = list(set(safe_matches))

    return results

# =========================
# MAIN EXECUTION
# =========================

def main():
    """
    Read input, extract data, and write output securely.
    """
    try:
        with open("sample_input.txt", "r", encoding="utf-8") as file:
            raw_text = file.read()

        extracted_data = extract_data(raw_text)

        with open("sample_output.json", "w", encoding="utf-8") as output:
            json.dump(extracted_data, output, indent=4)

        print("✅ Data extraction completed securely.")

    except FileNotFoundError:
        print("❌ sample_input.txt not found. Please add the input file.")

if __name__ == "__main__":
    main()
