# PhishLens

PhishLens is an offline phishing email and URL triage tool for security operations centre analysts. It scores visible indicators in a message or link, explains each signal in plain English, and keeps a local record for review.

## The problem it solves

Analysts often need a quick, repeatable first look at a suspicious email without opening its links or sending the message to a third-party scanning service. PhishLens performs static checks on the text provided, shows why signals matter, and keeps the evidence beside the score.

PhishLens is a triage aid, not an attribution or incident-response decision engine.

## Features

- Analyse raw email text with headers or a single URL.
- Check sender authentication, sender and reply-path alignment, display-name claims, link patterns, and common social-engineering language.
- Score findings from 0 to 100 with Low, Suspicious, and High Risk verdicts.
- Extract domains, URLs, IP addresses, and email addresses.
- Copy indicators, export a result as JSON, and switch to a defanged view.
- Review searchable history, filter by verdict, reopen or delete an analysis.
- View local dashboard summaries for verdicts, common findings, and daily activity.
- Load five included email examples for demonstrations.
- Use the JSON API without visiting or fetching submitted URLs.

## Architecture

The Flask application is created by `app.create_app()`. Routes validate input, call the analysis service, and persist each result with SQLAlchemy in a local SQLite database.

`BaseAnalyzer` defines the analyzer interface. `HeaderAnalyzer`, `URLAnalyzer`, and `ContentAnalyzer` return a list of `Finding` objects. `RiskScorer` totals finding weights, caps the score at 100, selects a verdict band, and adds relevant MITRE ATT&CK technique references. Jinja templates render the server-side pages and escape submitted content. Vanilla JavaScript handles the input tabs, sample loading, IOC actions, and charts.

The dashboard uses Chart.js when the browser can load its optional CDN script. Local SVG fallbacks keep the charts available without a network connection.

## Detection logic

Weights are added for each finding. Repeated independent signals can contribute more than once, and the final score is capped at 100.

| Indicator | Why it matters | Weight |
| --- | --- | ---: |
| Authentication results missing | Sender authentication cannot be verified from the provided headers. | 7, plus 4 for each missing SPF, DKIM, and DMARC result |
| SPF, DKIM, or DMARC failure | The sender domain did not pass an authentication check. | 14 each |
| From and Return-Path or Reply-To domains differ | Replies or bounces may be routed to another domain. | 9 each |
| Brand display-name spoofing | A familiar brand name is paired with an unrelated sender domain. | 15 |
| Lookalike domain | A domain resembles a commonly impersonated brand. | 18 |
| IP address used as host | A link uses a raw IP address instead of a recognisable domain. | 15 |
| Punycode domain | Encoded labels can disguise characters that resemble another domain. | 12 |
| Visible link text mismatch | The displayed destination differs from the actual link target. | 14 |
| At-sign in URL | The text before the at-sign can disguise the actual destination. | 12 |
| Suspicious top-level domain | Some low-cost or frequently abused endings merit closer review. | 8 |
| URL shortener | The final destination is hidden behind a redirect service. | 7 |
| Excessive subdomains | Many nested labels can make the registered domain harder to spot. | 7 |
| Unencrypted HTTP | The link does not use an encrypted web connection. | 6 |
| Very long URL | Long paths and parameters can obscure tracking or redirect behaviour. | 4 |
| Urgency language | Pressure to act quickly can discourage independent verification. | 11 |
| Credential request | The message asks for a password, sign-in detail, or security code. | 14 |
| Payment request | The message asks the recipient to act on payment or financial details. | 13 |
| Threat or consequence | A threatened penalty or account consequence can pressure a response. | 9 |
| Generic greeting | The message does not address the recipient specifically. | 4 |
| Dangerous attachment mention | The named file type can contain executable code or active content. | 14 |

The score bands are Low (0 to 29), Suspicious (30 to 59), and High Risk (60 to 100).

## MITRE ATT&CK references

| Technique | Name | Example evidence |
| --- | --- | --- |
| T1566.001 | Spearphishing Attachment | A dangerous attachment filename is mentioned. |
| T1566.002 | Spearphishing Link | A lookalike, raw-IP, punycode, or mismatched visible link is detected. |
| T1656 | Impersonation | Sender display name or reply-path domains suggest impersonation. |

These mappings are contextual references only. They do not identify an actor or prove intent.

## Technology

- Python 3.11
- Flask and Jinja2
- SQLAlchemy with SQLite
- Vanilla JavaScript and plain CSS
- Chart.js CDN with local SVG chart fallbacks
- pytest

No threat-intelligence API, reputation lookup, or URL fetch is used.

## Run locally

From the PhishLens directory:

```bash
python -m pip install -r requirements.txt
python main.py
```

Open `http://127.0.0.1:5000`. The app binds to `0.0.0.0` and reads its port from the `PORT` environment variable when run in a hosted environment. The database is created under `instance/phishlens.db`, and the five sample analyses are added on first run.

## Run tests

From the PhishLens directory:

```bash
pytest
```

The suite covers each analyzer, score bands and ATT&CK mappings, lookalike domains, input validation, result escaping, history actions, and the JSON endpoints.

## JSON API

Submit an email or URL as JSON:

```bash
curl -X POST http://127.0.0.1:5000/api/analyze \
  -H 'Content-Type: application/json' \
  -d '{"type":"url","content":"https://paypa1.example/login"}'
```

The response includes the analysis ID, score, verdict, findings, extracted IOCs, and ATT&CK technique references. Retrieve saved summaries with:

```bash
curl http://127.0.0.1:5000/api/history
```


## Limitations and future improvements

History is stored in SQLite and resets on redeploy in this demo.

This first version uses deterministic string and header checks. It does not query DNS, follow redirects, inspect attached file bytes, or determine whether a site is currently compromised. A production SOC workflow could add opt-in VirusTotal or URLhaus integrations, a carefully evaluated machine-learning classifier, and a container-based deployment. Those additions are not included here.
