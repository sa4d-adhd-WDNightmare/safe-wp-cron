# WP-Nightmare

A lightweight Python tool for WordPress WP-Cron endpoint inspection and security research related to **CVE-2023-22622**.

## Features

- Accepts a target domain from the user.
- Validates the URL and checks DNS resolution.
- Follows HTTP redirects and displays the final destination for confirmation.
- Performs basic WordPress fingerprinting.
- Sends a single HTTP GET request to `/wp-cron.php`.
- Displays the HTTP response and timing information.
- Provides administrator-side verification guidance.

> **Note:** Public accessibility of `wp-cron.php` does not automatically indicate a vulnerability. The results are preliminary and require administrator-side verification.

## Requirements

- Python 3.8+
- Git
- Internet connection

## Installation

### Linux

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/WP-Nightmare.git
cd WP-Nightmare
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python3 -m pip install -r requirements.txt
```

Run the tool:

```bash
python3 Poc-CVE-2023-22622-safe.py
```

### Windows

Clone the repository:

```powershell
git clone https://github.com/YOUR-USERNAME/WP-Nightmare.git
cd WP-Nightmare
```

Create a virtual environment:

```powershell
py -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\activate
```

Install dependencies:

```powershell
py -m pip install -r requirements.txt
```

Run the tool:

```powershell
py Poc-CVE-2023-22622-safe.py
```

## Usage

1. Start the script.
2. Enter the target domain.
3. Confirm that you are authorized to test the destination.
4. Review the redirect destination and confirm it is correct.
5. The tool performs basic WordPress fingerprinting.
6. Review the WP-Cron endpoint response and administrator verification instructions.

## Disclaimer

This tool is intended for authorized security testing and educational purposes only.

Only test websites for which you have explicit permission. The tool performs a limited inspection and does not independently confirm CVE-2023-22622.

The author is not responsible for misuse or damage resulting from unauthorized testing.

## Author

**s4ad_adhd**

## Version

1.3

## License

No license has been specified yet. All rights reserved unless a license is added to this repository.
