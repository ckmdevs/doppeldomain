# Doppeldomain 🕵️‍♂️🐍

Takes a domain and checks newly registered domains, certificate transparency logs, and DNS records for any lookalikes

![Python](https://shields.io)
![License](https://shields.io)
![Status](https://shields.io)

### What it does: 

**Doppeldomain** helps security analysts, blue teams, and brand defenders with spotting suspicious domains before they are used. It generates realistic domain permutations, queries certificate transparency logs for newly issued SSL certificates, and perfoms fast DNS & RDAP checks to highlight any higher-rish infrastructure that might surface soon. 

### Features:

- **Smart Permutation Engine:** Generates typo variations, omissions, homoglyphs, TLD swaps, and combo-squatting keywwords
- **Certificate Monitoring:** Queries `crt.sh` for new `SSL/TLS` certs matching target keywords
- **DNS & Mail Checks:** Concurrent `A, AAAA, NS, and MX` resolution via. basic `dnspython` to flag active hosts
- **Registration Age & Risk:** Checks RDAP registration dates and scores finding (LOW, MEDIUM, HIGH) based on the live DNS, SSL certs & MX records
- **Super Clean Output:** Beautiful terminal design, + `--json & --csv` export

### Installation

Requires **Python 3.10+** on Windows, Linux, or macOS.

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd Doppeldomain/pythonversion
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
   *(On Windows, use `py -m pip install -r requirements.txt` if `pip` is not recognized.)*

### Usage Guide:

Scan a domain for active lookalikes and recent SSL certificates:

```bash
doppeldomain scan example.com
```

Export high-confidence matches to JSON:

```bash
doppeldomain scan example.com --active-only --output results.json
```

### Example Output:

<img width="1074" height="850" alt="image" src="https://github.com/user-attachments/assets/27a60a5b-1ecc-4159-91d2-b13d5d913a5a" />

### Disclaimer:

This project is developed strictly for **defensive security research, brand protection, threat intelligence, and authorized security assessments**.

* All example domains and IP addresses shown in documentation use RFC 2606 (`example.com`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) reserved documentation ranges.
* Users are responsible for complying with all applicable laws and API rate limits when querying public DNS, RDAP, and Certificate Transparency services.







