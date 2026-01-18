# Automated Vulnerability Contextualizer (Agentic AI)

An autonomous security agent system designed to automate the initial triage of CVEs (Common Vulnerabilities and Exposures).

Unlike traditional vulnerability scanners that rely solely on static CVSS scores, this system uses **Agentic AI** to perform "Contextual Prioritization" by synthesizing external threat intelligence (PoC availability) with internal asset exposure data.

## 🎯 Features

- **Automated CVE Research**: AI-powered threat intelligence gathering
- **Asset Inventory Correlation**: Automatically matches CVEs with your infrastructure
- **Risk Assessment**: SSVC-based risk evaluation with actionable recommendations
- **Comprehensive Reporting**: Detailed markdown reports with timestamps
- **Retry Logic**: Automatic retry on API failures
- **Logging**: Detailed logs for debugging and audit trails
- **Command-line Interface**: Easy-to-use CLI with flexible options

## 🏗️ Architecture

The system orchestrates three specialized AI agents using the **CrewAI** framework and **Google Gemini 1.5 Flash** as the inference engine.

1.  **Threat Researcher:** Queries real-time sources to determine if a CVE is actively exploited in the wild, checks for PoC exploits, and analyzes exploit maturity.
2.  **Infrastructure Auditor:** Parses internal inventory logs (`inventory.json`) to identify affected assets and their network exposure (Public vs. Private).
3.  **Risk Manager:** Applies **SSVC (Stakeholder-Specific Vulnerability Categorization)** logic to recommend actionable decisions (Immediate Patch / Scheduled / Defer).

## 🚀 Getting Started

### Prerequisites

* Python 3.10 or higher
* Google Gemini API Key ([Get it here](https://makersuite.google.com/app/apikey))
* Serper.dev API Key ([Get it here](https://serper.dev/api-key))

### Installation

1.  Clone the repository:
    ```bash
    git clone https://github.com/YOUR_USERNAME/vulnerability-contextualizer.git
    cd vulnerability-contextualizer
    ```

2.  Create and activate a virtual environment (recommended):
    ```bash
    python3 -m venv venv
    source venv/bin/activate  # On Windows: venv\Scripts\activate
    ```

3.  Install dependencies:
    ```bash
    pip install -r requirements.txt
    ```

### Configuration

Create a `.env` file in the root directory to store your credentials securely. **Do not commit this file to version control.**

You can copy the `.env.example` template:
```bash
cp .env.example .env
```

Then edit `.env` and add your API keys:
```text
GOOGLE_API_KEY=your_google_api_key_here
SERPER_API_KEY=your_serper_api_key_here
```

### Usage

Basic usage:
```bash
python main.py CVE-2021-41773
```

Save report to a custom directory:
```bash
python main.py CVE-2021-41773 --output-dir ./my_reports
```

Run without saving report to file:
```bash
python main.py CVE-2021-41773 --no-save
```

### Command-line Options

- `cve_id`: (Required) CVE identifier to analyze (e.g., CVE-2021-41773)
- `--output-dir`: Directory to save reports (default: `./reports`)
- `--no-save`: Don't save the report to a file (only display in console)

### Output

The tool generates:
- **Console output**: Real-time progress and final report
- **Report files**: Markdown reports saved to `./reports/` (or custom directory) with timestamp
- **Log files**: Detailed logs saved to `cve_research.log`

Report format:
```
reports/
  └── CVE-2021-41773_20241215_143022.md
```

## 📋 Inventory File Format

The `inventory.json` file should contain your infrastructure assets in the following format:

```json
[
  {
    "hostname": "server-A",
    "ip": "192.168.1.10",
    "software": "Apache 2.4.49",
    "status": "Public"
  },
  {
    "hostname": "server-B",
    "ip": "10.0.0.5",
    "software": "MySQL 8.0",
    "status": "Private"
  }
]
