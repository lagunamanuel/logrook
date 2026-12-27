import os

import requests

from logrook.terminal import safe_text


VT_TIMEOUT = (5, 20)


def summarize_vt_data(ip: str, vt_data: dict) -> dict:
    """
    Interprets a VirusTotal response without performing I/O.

    Preserves valid non-negative engine counts, including zero.
    Missing or invalid counts become 'N/A', never a false zero.

    Args:
        ip (str): The IP address that was checked.
        vt_data (dict): The VirusTotal response payload.

    Returns:
        dict: A summary with 'ip' and 'malicious_engines' keys.
    """
    try:
        malicious = vt_data["data"]["attributes"]["last_analysis_stats"]["malicious"]
    except (KeyError, TypeError):
        malicious = None

    if (
        not isinstance(malicious, int)
        or isinstance(malicious, bool)
        or malicious < 0
    ):
        return {"ip": ip, "malicious_engines": "N/A"}

    return {"ip": ip, "malicious_engines": malicious}


def check_ip_virustotal(ip_address: str, *, quiet: bool = False) -> dict:
    """
    Queries VirusTotal for information about an IP address.

    Args:
        ip_address (str): The IP address to query.
        quiet (bool): Suppress console messages when the caller handles
            presentation.

    Returns:
        dict: The response payload, or an empty dict when the request
            fails or the response is not a JSON object.

    Raises:
        EnvironmentError: If VT_API_KEY is not set.
    """
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        raise EnvironmentError("VT_API_KEY environment variable is not set.")

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    headers = {
        "accept": "application/json",
        "x-apikey": api_key,
    }

    try:
        # Keep the custom API key header on the configured endpoint only.
        response = requests.get(
            url, headers=headers, timeout=VT_TIMEOUT, allow_redirects=False,
        )

        if response.status_code != 200:
            if not quiet:
                print(
                    f"[!] Error: VirusTotal request for {safe_text(ip_address)} "
                    f"failed with status code {response.status_code}"
                )
            return {}

        result_data = response.json()

    except requests.exceptions.RequestException:
        if not quiet:
            print(
                f"[!] Error: VirusTotal request failed "
                f"for {safe_text(ip_address)}"
            )
        return {}
    if not isinstance(result_data, dict):
        if not quiet:
            print(f"[!] Error: Invalid VirusTotal response for {safe_text(ip_address)}")
        return {}

    return result_data
