import ipaddress
import socket
from urllib.parse import urlparse

import requests


class ScanError(Exception):
    """An expected, user-friendly scanning error."""


SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "risk": "Medium",
        "why": "Helps reduce the impact of some cross-site scripting (XSS) attacks.",
        "fix": "Create and test a Content-Security-Policy suited to the website."
    },
    "X-Frame-Options": {
        "risk": "Medium",
        "why": "Helps protect pages from being embedded in frames by other sites.",
        "fix": "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors."
    },
    "X-Content-Type-Options": {
        "risk": "Low",
        "why": "Helps prevent browsers from guessing a different content type.",
        "fix": "Set X-Content-Type-Options: nosniff."
    },
    "Referrer-Policy": {
        "risk": "Low",
        "why": "Controls how much referrer information the browser shares.",
        "fix": "Choose a suitable policy, for example strict-origin-when-cross-origin."
    },
    "Permissions-Policy": {
        "risk": "Low",
        "why": "Can restrict browser features such as camera and microphone access.",
        "fix": "Set a Permissions-Policy that allows only features the site needs."
    },
    "Strict-Transport-Security": {
        "risk": "Medium",
        "why": "Tells browsers to use HTTPS for future visits.",
        "fix": "After confirming HTTPS works across the site, configure HSTS."
    }
}


def normalize_and_validate_url(raw_url):
    """Accept only public HTTP/HTTPS website URLs."""
    if not raw_url:
        raise ScanError("Please enter a website URL.")

    if len(raw_url) > 2048:
        raise ScanError("The URL is too long.")

    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)

    if parsed.scheme not in ("http", "https"):
        raise ScanError("Only http:// and https:// URLs are allowed.")

    if not parsed.hostname:
        raise ScanError("Please enter a valid website address.")

    if parsed.username or parsed.password:
        raise ScanError("URLs containing usernames or passwords are not allowed.")

    # Avoid scanning localhost, private networks, and internal server addresses.
    try:
        addresses = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        raise ScanError("The domain could not be found. Check the website address.")

    for address in addresses:
        ip_text = address[4][0]
        ip = ipaddress.ip_address(ip_text)
        if not ip.is_global:
            raise ScanError(
                "For safety, this demo scans public website addresses only. "
                "Local, private, and internal network addresses are blocked."
            )

    return raw_url


def cookie_has_httponly(cookie):
    """Check cookie attributes returned by Requests."""
    attributes = getattr(cookie, "_rest", {})
    return any(str(key).lower() == "httponly" for key in attributes)


def scan_website(raw_url):
    url = normalize_and_validate_url(raw_url)

    try:
        response = requests.get(
            url,
            timeout=8,
            allow_redirects=False,
            headers={"User-Agent": "CollegeWebsiteSecurityScanner/1.0"}
        )
    except requests.exceptions.SSLError:
        raise ScanError("The HTTPS certificate could not be verified.")
    except requests.exceptions.Timeout:
        raise ScanError("The website took too long to respond (timeout).")
    except requests.exceptions.ConnectionError:
        raise ScanError("Could not connect to the website. Check the URL or network.")
    except requests.exceptions.RequestException:
        raise ScanError("The request failed. Check the website address and try again.")

    headers = response.headers
    is_https = url.lower().startswith("https://")

    header_results = []
    missing_count = 0

    # HSTS is meaningful only for HTTPS websites.
    for name, details in SECURITY_HEADERS.items():
        if name == "Strict-Transport-Security" and not is_https:
            continue

        present = name in headers
        if not present:
            missing_count += 1

        header_results.append({
            "name": name,
            "present": present,
            "risk": details["risk"],
            "why": details["why"],
            "fix": details["fix"]
        })

    cookie_results = []
    for cookie in response.cookies:
        cookie_results.append({
            "name": cookie.name,
            "secure": bool(cookie.secure),
            "httponly": cookie_has_httponly(cookie),
            "fix": "Use Secure on HTTPS cookies and HttpOnly for cookies not accessed by JavaScript."
        })

    recommendations = []

    if not is_https:
        recommendations.append({
            "risk": "High",
            "issue": "The submitted URL uses HTTP instead of HTTPS.",
            "fix": "Enable HTTPS with a valid TLS certificate and redirect HTTP traffic to HTTPS."
        })

    for item in header_results:
        if not item["present"]:
            recommendations.append({
                "risk": item["risk"],
                "issue": f"Missing security header: {item['name']}.",
                "fix": item["fix"]
            })

    for cookie in cookie_results:
        if not cookie["secure"] or not cookie["httponly"]:
            missing_flags = []
            if not cookie["secure"]:
                missing_flags.append("Secure")
            if not cookie["httponly"]:
                missing_flags.append("HttpOnly")
            recommendations.append({
                "risk": "Medium",
                "issue": f"Cookie '{cookie['name']}' is missing: {', '.join(missing_flags)}.",
                "fix": cookie["fix"]
            })

    server_value = headers.get("Server", "Not disclosed")
    if server_value != "Not disclosed":
        recommendations.append({
            "risk": "Low",
            "issue": "The response discloses a Server header.",
            "fix": "Consider hiding detailed server and version information in production."
        })

    return {
        "url": url,
        "status_code": response.status_code,
        "https": is_https,
        "headers": header_results,
        "cookies": cookie_results,
        "server": server_value,
        "recommendations": recommendations,
        "missing_header_count": missing_count,
        "note": (
            "This is a basic, non-invasive check of the HTTP response. "
            "A missing header is not proof that a website is exploitable. "
            "The scanner does not test for SQL injection, XSS, authentication flaws, "
            "or other vulnerabilities."
        )
    }
