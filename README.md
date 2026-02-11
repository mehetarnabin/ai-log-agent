# AI Log Agent

**Autonomous, Multi-Language Log Diagnosis & Remediation Engine**

The **AI Log Agent** (formerly Antigravity Sentinel) monitors your application logs in real-time. It autonomously detects errors across multiple languages (Python, PHP, Node.js, Java), identifies the root cause using local AI (Ollama), and generates secure, actionable code fixes.

## 🚀 Key Features

* **Universal Error Detection**: Supports Python tracebacks, PHP fatal errors, Node.js stack traces, and Java exceptions.
* **Real-Time Monitoring**: Instantly detects and analyzes new log entries.
* **AI-Powered Analysis**: Uses local LLMs (DeepSeek, Qwen) to understand code context.
* **Intelligent Deduplication**: Smart alerting prevents notification floods for the same error.
* **Privacy First**: 100% on-premise execution with PII redaction (Emails, IPs, API Keys).
* **Notifications**: Built-in webhook support for Slack/Teams alerts.
* **Live Dashboard**: Modern HTML5 dashboard for viewing remediation reports in real-time.

## 🛠️ Quick Start

### 1. Requirements

* **OS**: Windows / Linux
* **Runtime**: Python 3.10+
* **AI Model**: Ollama installed (Recommended: `qwen2.5-coder:1.5b-base` or `deepseek-coder:6.7b`).

### 2. Installation

```bash
pip install -r requirements.txt
```

### 3. Configuration (`config.json`)

* **`log_files`**: Paths to logs (e.g., `D:/xampp/apache/logs/error.log`).
* **`webhook_url`**: Optional URL for Slack/Teams notifications.
* **`context_lines`**: Number of source code lines to analyze (Default: 30).

### 4. Run the Agent

```bash
python sentinel_engine.py
```

### 5. Access Dashboard

**[http://localhost/ai-log-agent/dashboard.html](http://localhost/ai-log-agent/dashboard.html)**
*(Ensure XAMPP/Apache is running)*

## 🧪 Verification

Test the agent with the included scripts:

* **Python**: `python test_script.py 2>> logs\error.log`
* **PHP**: `php test_error.php 2>> logs\error.log`

Check the dashboard to see the AI's instant analysis!
