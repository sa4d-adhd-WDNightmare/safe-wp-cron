
#!/usr/bin/env python3
"""
WP-Cron Security Research Tool
Reference: CVE-2023-22622

Workflow:
    1. Validate target URL
    2. Resolve DNS
    3. Check HTTP reachability
    4. Follow and display redirects
    5. Confirm final destination with user
    6. Detect WordPress fingerprints
    7. Send one unauthenticated GET to wp-cron.php
    8. Display administrator verification instructions

IMPORTANT:
    Endpoint accessibility does not prove CVE-2023-22622.
    No DoS testing, flooding, retries, or data exfiltration.
"""

import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from pyfiglet import Figlet
from rich.console import Console

console = Console()

# ---------------- CONFIGURATION ----------------

VERSION = "1.3"
TIMEOUT = 10

USER_AGENT = f"WP-Cron-Safe-Research/{VERSION}"


# ---------------- BANNER ----------------

figlet = Figlet(font="slant")

banner = figlet.renderText(
    "Safe PoC\nWP-Cron Research\nWP-Nightmare"
)

lines = banner.splitlines()
mid = len(lines) // 2

for i, line in enumerate(lines):
    color = "bold red" if i < mid else "bold green"
    console.print(line, style=color)

console.print(
    "\n          Security Researcher handle: s4ad_adhd\n"
    f" Version: {VERSION}",
    style="cyan"
)


# ---------------- TARGET INPUT ----------------

def get_target():

    domain = input(
        "\n[?] Enter target domain (e.g. https://example.com): "
    ).strip()

    if not domain:
        console.print("[!] No domain entered.", style="bold red")
        return None

    if "://" not in domain:
        domain = "https://" + domain

    parsed = urlparse(domain)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or any(c.isspace() for c in parsed.netloc)
    ):
        console.print("[!] Invalid URL.", style="bold red")
        return None

    if parsed.path not in ("", "/"):
        console.print(
            "[!] Enter the domain only, without a path.",
            style="bold red"
        )
        return None

    try:
        port = parsed.port
    except ValueError:
        console.print("[!] Invalid port.", style="bold red")
        return None

    if port == 0:
        console.print("[!] Invalid port.", style="bold red")
        return None

    domain = f"{parsed.scheme}://{parsed.netloc}"

    return domain, parsed.hostname, port, parsed.scheme


# ---------------- DNS CHECK ----------------

def check_dns(hostname, port, scheme):

    console.print(
        "\n[*] Resolving DNS...",
        style="yellow"
    )

    try:

        service_port = port or (443 if scheme == "https" else 80)

        results = socket.getaddrinfo(
            hostname,
            service_port,
            type=socket.SOCK_STREAM
        )

        addresses = sorted({
            result[4][0] for result in results
        })

        for address in addresses:
            console.print(
                f"[+] Resolved: {address}",
                style="green"
            )

        return True

    except (socket.gaierror, OSError) as e:

        console.print(
            f"[!] DNS resolution failed: {e}",
            style="bold red"
        )

        return False


# ---------------- HTTP + REDIRECT CHECK ----------------

def check_domain(domain, session):

    console.print(
        "\n[*] Checking HTTP reachability...",
        style="yellow"
    )

    try:

        response = session.get(
            domain,
            timeout=TIMEOUT,
            allow_redirects=True
        )

        # Display redirect history
        if response.history:

            console.print(
                "\n[Redirect Chain]",
                style="bold cyan"
            )

            for index, redirect in enumerate(response.history, 1):

                console.print(
                    f"{index}. {redirect.status_code} "
                    f"{redirect.url}",
                    style="yellow"
                )

                console.print(
                    f"   Location: "
                    f"{redirect.headers.get('Location', 'Unknown')}",
                    style="cyan"
                )

            console.print(
                f"\n[+] Final destination: {response.url}",
                style="bold green"
            )

        else:

            console.print(
                "[+] No redirect detected.",
                style="green"
            )

            console.print(
                f"[+] Destination: {response.url}",
                style="cyan"
            )

        console.print(
            f"[+] HTTP response: {response.status_code}",
            style="green"
        )

        console.print(
            f"[+] Response time: "
            f"{response.elapsed.total_seconds():.3f}s",
            style="cyan"
        )

        return response

    except requests.exceptions.Timeout:

        console.print(
            "[!] Connection timed out.",
            style="bold red"
        )

    except requests.exceptions.ConnectionError:

        console.print(
            "[!] Connection failed.",
            style="bold red"
        )

    except requests.exceptions.RequestException as e:

        console.print(
            f"[!] HTTP error: {e}",
            style="bold red"
        )

    return None


# ---------------- CONFIRM FINAL DOMAIN ----------------

def confirm_destination(response):

    parsed = urlparse(response.url)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):

        console.print(
            "[!] Invalid final destination.",
            style="bold red"
        )

        return None

    final_domain = f"{parsed.scheme}://{parsed.netloc}"

    console.print(
        "\n[Destination Verification]",
        style="bold yellow"
    )

    console.print(
        f"[+] Original domain: {response.request.url}",
        style="cyan"
    )

    console.print(
        f"[+] Final domain: {final_domain}",
        style="bold green"
    )

    confirm = input(
        "\n[?] Is this the correct domain you are authorized "
        "to test? (yes/no): "
    ).strip().lower()

    if confirm != "yes":

        console.print(
            "[STOP] Destination not confirmed.",
            style="bold red"
        )

        return None

    return final_domain


# ---------------- WORDPRESS DETECTION ----------------

def detect_wordpress(response):

    console.print(
        "\n[*] Checking WordPress fingerprints...",
        style="yellow"
    )

    html = response.text[:1_000_000].lower()

    evidence = []

    if "wp-content/" in html:
        evidence.append("wp-content directory")

    if "wp-includes/" in html:
        evidence.append("wp-includes directory")

    if "wordpress" in html and "generator" in html:
        evidence.append("WordPress generator metadata")

    if "api.w.org" in response.headers.get("Link", "").lower():
        evidence.append("WordPress REST API relation")

    if evidence:

        console.print(
            "[+] WordPress fingerprints detected.",
            style="bold green"
        )

        for item in evidence:
            console.print(f"    - {item}", style="green")

        return True

    console.print(
        "[!] WordPress fingerprints not detected.",
        style="bold yellow"
    )

    console.print(
        "[!] WordPress might be hidden or installed elsewhere."
    )

    return False


# ---------------- ADMIN VERIFICATION ----------------

def admin_verification(timestamp, target):

    console.print(
        "\n\n==============================================",
        style="bold cyan"
    )

    console.print(
        "       ADMINISTRATOR VERIFICATION",
        style="bold cyan"
    )

    console.print(
        "==============================================",
        style="bold cyan"
    )

    console.print("\n[Target Information]", style="bold yellow")

    console.print(f"Target: {target}")
    console.print(f"PoC UTC timestamp: {timestamp}")

    console.print(
        "\n[Administrator: Run these commands on the server]",
        style="bold yellow"
    )

    console.print("\n1. Check WordPress version:")
    console.print("   wp core version", style="green")

    console.print("\n2. Check WP-Cron configuration:")
    console.print("   wp config get DISABLE_WP_CRON", style="green")

    console.print("\n3. List scheduled events:")
    console.print("   wp cron event list", style="green")

    console.print("\n4. Test cron spawning:")
    console.print("   wp cron test", style="green")

    console.print("\n5. Check system schedulers:")
    console.print("   crontab -l", style="green")
    console.print("   systemctl list-timers --all", style="green")

    console.print(
        "\n[Actual execution verification]",
        style="bold yellow"
    )

    console.print(
        "- Identify a controlled scheduled test hook."
    )

    console.print(
        "- Enable server-side logging for that hook."
    )

    console.print(
        "- Verify whether the hook actually executed."
    )

    console.print(
        "- Correlate its execution log with the PoC timestamp."
    )

    console.print(
        "- Investigate whether scheduled security updates were delayed."
    )

    console.print(
        "\n[Important interpretation]",
        style="bold red"
    )

    console.print(
        "HTTP 200 does not prove cron execution."
    )

    console.print(
        "A registered event does not prove it executed."
    )

    console.print(
        "Cron execution alone does not confirm CVE-2023-22622."
    )


# ---------------- MAIN ----------------

def main():

    # 1. Target input

    result = get_target()

    if not result:
        return

    domain, hostname, port, scheme = result

    # 2. Authorization before network activity

    confirm = input(
        "\n[?] Do you own this website or have explicit "
        "permission to test it? (yes/no): "
    ).strip().lower()

    if confirm != "yes":

        console.print(
            "[STOP] Authorization not confirmed.",
            style="bold red"
        )

        return

    session = requests.Session()

    session.headers.update({
        "User-Agent": USER_AGENT
    })

    try:

        # 3. DNS

        if not check_dns(hostname, port, scheme):

            console.print(
                "[STOP] DNS check failed.",
                style="bold red"
            )

            return

        # 4. HTTP + redirects

        homepage = check_domain(domain, session)

        if homepage is None:

            console.print(
                "[STOP] HTTP check failed.",
                style="bold red"
            )

            return

        # 5. Confirm final destination

        final_domain = confirm_destination(homepage)

        if not final_domain:
            return

        # 6. WordPress fingerprint

        if not detect_wordpress(homepage):

            console.print(
                "[STOP] WordPress was not confirmed.",
                style="bold red"
            )

            return

        # 7. Construct endpoint from confirmed domain

        target = f"{final_domain}/wp-cron.php"

        console.print(
            f"\n[Confirmed Endpoint] {target}",
            style="cyan"
        )

        # 8. Timestamp

        timestamp = datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        )

        console.print(
            f"\n[*] Test timestamp: {timestamp}",
            style="cyan"
        )

        # 9. Single endpoint request

        console.print(
            "\n[*] Sending one wp-cron.php request...",
            style="yellow"
        )

        response = session.get(
            target,
            timeout=TIMEOUT,
            allow_redirects=False
        )

        # 10. Results

        console.print(
            "\n[Endpoint Response]",
            style="bold cyan"
        )

        console.print(
            f"[+] HTTP status: {response.status_code}"
        )

        console.print(
            f"[+] Response time: "
            f"{response.elapsed.total_seconds():.3f}s"
        )

        console.print(
            f"[+] Content-Type: "
            f"{response.headers.get('Content-Type', 'Not provided')}"
        )

        console.print(
            f"[+] Server: "
            f"{response.headers.get('Server', 'Not provided')}"
        )

        if 300 <= response.status_code < 400:

            console.print(
                "[!] Endpoint returned a redirect.",
                style="yellow"
            )

            console.print(
                f"[!] Location: "
                f"{response.headers.get('Location', 'Unknown')}"
            )

        elif 200 <= response.status_code < 300:

            console.print(
                "[+] Endpoint returned a successful HTTP response.",
                style="green"
            )

        else:

            console.print(
                "[!] Endpoint returned a non-success response.",
                style="yellow"
            )

        # 11. Administrator report

        admin_verification(timestamp, target)

        # 12. Final assessment

        console.print(
            "\n[ASSESSMENT] Preliminary endpoint observation only.",
            style="bold yellow"
        )

        console.print(
            "[STOP] One wp-cron.php request sent.",
            style="bold green"
        )

        console.print(
            "No retries. No flood. No DoS."
        )

    except requests.exceptions.Timeout:

        console.print(
            "[ERROR] Request timed out.",
            style="bold red"
        )

    except requests.exceptions.ConnectionError:

        console.print(
            "[ERROR] Connection failed.",
            style="bold red"
        )

    except requests.exceptions.RequestException as e:

        console.print(
            f"[ERROR] Request failed: {e}",
            style="bold red"
        )

    finally:

        session.close()


if __name__ == "__main__":
    main()
