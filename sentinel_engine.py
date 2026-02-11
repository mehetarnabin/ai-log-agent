import time
import re
import os
import requests
import json
import logging
import hashlib
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Configure robust logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("ailogagent_audit.log"),
        logging.StreamHandler()
    ]
)

class AgentConfig:
    def __init__(self, config_path="config.json"):
        with open(config_path, 'r') as f:
            self.config = json.load(f)
        
        self.PROJECT_ROOT = self.config.get("project_root", ".")
        self.MODEL_NAME = self.config.get("model_name", "qwen2.5-coder:1.5b-base")
        self.OLLAMA_API = self.config.get("ollama_api", "http://localhost:11434/api/generate")
        self.LOG_FILES = self.config.get("log_files", [])
        self.PII_PATTERNS = self.config.get("pii_patterns", {})
        self.CONTEXT_LINES = self.config.get("context_lines", 30)
        self.DEDUPLICATION_WINDOW_SECONDS = self.config.get("deduplication_seconds", 300)
        self.WEBHOOK_URL = self.config.get("webhook_url", "")

class LogAgent:
    def __init__(self, config):
        self.config = config
        self.processed_hashes = {}  # {hash: timestamp}
        
        # Multilingual Error Patterns
        self.patterns = [
            # Python: File "path/to/file.py", line 123
            r'File "(.*?)", line (\d+)',
            # PHP: in /path/to/file.php on line 123 OR D:\path\to\file.php
            r'in (.*\.php) on line (\d+)',
            # Node.js: at Object.<anonymous> (/path/to/file.js:123:45)
            r'at .* \((.*\.(?:js|ts)):(\d+):(\d+)\)',
            # Java: at com.example.MyClass.method(MyClass.java:123)
            # This is harder because it doesn't give full path usually, but let's try
            r'\((.*\.java):(\d+)\)' 
        ]

    def sanitize(self, text):
        """Removes PII before sending to AI."""
        for label, pattern in self.config.PII_PATTERNS.items():
            text = re.sub(pattern, f"[REDACTED_{label.upper()}]", text)
        return text

    def get_source_context(self, file_path, line_num):
        """Extracts code around the error."""
        full_path = file_path
        if not os.path.isabs(full_path):
             # Try to resolve relative path against project root
             full_path = os.path.join(self.config.PROJECT_ROOT, file_path)
        
        if not os.path.exists(full_path):
            # Fallback: Search for filename in project root recursively? 
            # For now, strict path matching to avoid performance hit
            return None

        try:
            with open(full_path, 'r', errors='ignore') as f:
                lines = f.readlines()
            
            idx = line_num - 1
            window = self.config.CONTEXT_LINES
            start = max(0, idx - window)
            end = min(len(lines), idx + window)
            
            snippet = []
            for i in range(start, end):
                prefix = ">> " if i == idx else "   "
                snippet.append(f"{prefix}{i+1}: {lines[i].rstrip()}")
            
            return "\n".join(snippet)
        except Exception as e:
            logging.error(f"Error reading source file {full_path}: {e}")
            return None

    def ask_ai(self, log_error, source_code):
        """Interact with Ollama LLM with retry logic."""
        prompt = f"""
        ### Instruction:
        You are an expert Generic AI Log Agent.
        Analyze the following error and source code.
        
        ERROR LOG:
        {log_error}
        
        SOURCE CODE CONTEXT:
        {source_code}
        
        ### Task:
        1. Identify the root cause.
        2. Write a secure patch/fix for the code.
        3. Explain why the fix works.
        4. Generate a Unified Diff (git patch) that can be applied with `git apply`.

        ### Response (JSON Format Only):
        {{
            "analysis": "...",
            "fix_code": "...",
            "git_patch": "diff --git a/file.py b/file.py\\n...",
            "confidence": "High/Medium/Low"
        }}
        """
        
        sanitized_log = self.sanitize(log_error)
        sanitized_code = self.sanitize(source_code)
        sanitized_prompt = prompt.replace(log_error, sanitized_log).replace(source_code, sanitized_code)

        payload = {
            "model": self.config.MODEL_NAME,
            "prompt": sanitized_prompt,
            "stream": False,
            "format": "json" 
        }

        attempts = 0
        max_attempts = 3
        
        while attempts < max_attempts:
            try:
                res = requests.post(self.config.OLLAMA_API, json=payload, timeout=60)
                
                if res.status_code == 200:
                    response_json = res.json()
                    if "response" in response_json:
                        logging.info(f"AI response length: {len(response_json['response'])}")
                        return response_json["response"]
                    else:
                        logging.error(f"Error from Ollama: {response_json}")
                        return f"Error from Ollama: {response_json}"
                else:
                    logging.warning(f"Ollama returned status {res.status_code}, retrying...")
            
            except requests.exceptions.Timeout:
                 logging.warning("Ollama request timed out, retrying...")
            except Exception as e:
                logging.error(f"AI Connection Error: {e}")
            
            attempts += 1
            time.sleep(2)
            
        return "Error: Failed to get response from AI after multiple attempts."

    def notify_webhook(self, report):
        """Sends a notification to a webhook (Slack/Teams)."""
        if not self.config.WEBHOOK_URL:
            return

        try:
            payload = {
                "text": f"🚨 **AI Log Agent Detection**\nFile: `{report['file']}`\nLine: `{report['line']}`\nConfidence: {report['ai_response'].get('confidence', 'Unknown')}\nCheck Dashboard for details."
            }
            requests.post(self.config.WEBHOOK_URL, json=payload, timeout=5)
        except Exception as e:
            logging.error(f"Webhook Notification failed: {e}")

    def process_log_entry(self, log_line):
        """
        Analyzes a single log line to see if it's an error worth investigating.
        """
        file_path = None
        line_num = 0

        # Try all patterns
        for pattern in self.patterns:
            match = re.search(pattern, log_line)
            if match:
                file_path = match.group(1)
                line_num = int(match.group(2))
                break
        
        if file_path:
            error_hash = hashlib.md5(f"{file_path}:{line_num}:{log_line}".encode()).hexdigest()
            now = time.time()
            
            # Deduplication Check
            if error_hash in self.processed_hashes:
                last_processed = self.processed_hashes[error_hash]
                if now - last_processed < self.config.DEDUPLICATION_WINDOW_SECONDS:
                    logging.info(f"Skipping duplicate error (processed {int(now - last_processed)}s ago).")
                    return

            logging.info(f"Detected Error in {file_path} at line {line_num}")
            
            source_context = self.get_source_context(file_path, line_num)
            if source_context:
                logging.info("Source context retrieved. Asking AI...")
                analysis = self.ask_ai(log_line, source_context)
                self.save_report(file_path, line_num, log_line, analysis)
                self.processed_hashes[error_hash] = now
            else:
                logging.warning(f"Could not retrieve source context for {file_path}")

    def save_report(self, file_path, line_num, log_error, analysis_json):
        """Saves the AI analysis to a JSON file in the reports directory."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_filename = os.path.basename(file_path).replace('.', '_')
        report_filename = f"reports/remediation_{timestamp}_{safe_filename}.json"
        
        try:
            report_content = json.loads(analysis_json) if isinstance(analysis_json, str) else analysis_json
        except json.JSONDecodeError:
            logging.warning("AI response was not valid JSON. Saving raw response.")
            report_content = {"raw_response": analysis_json}

        # Save patch if available
        patch_file = None
        if isinstance(report_content, dict) and "git_patch" in report_content:
            patch_content = report_content["git_patch"]
            if patch_content and patch_content.strip():
                patch_file = f"patches/patch_{timestamp}_{safe_filename}.diff"
                os.makedirs("patches", exist_ok=True)
                with open(patch_file, 'w') as f:
                    f.write(patch_content)

        report = {
            "timestamp": timestamp,
            "file": file_path,
            "line": line_num,
            "error_log": log_error,
            "ai_response": report_content,
            "patch_file": patch_file
        }
        
        # Ensure reports directory exists
        os.makedirs("reports", exist_ok=True)
        
        with open(report_filename, 'w') as f:
            json.dump(report, f, indent=4)
        
        logging.info(f"Remediation report saved to {report_filename}")
        self.notify_webhook(report)


class LogFileHandler(FileSystemEventHandler):
    def __init__(self, agent, file_path):
        self.agent = agent
        self.file_path = file_path
        try:
            self.f = open(file_path, 'r')
            self.f.seek(0, 2) # Go to end of file
        except FileNotFoundError:
            self.f = None

    def on_modified(self, event):
        if event.src_path == os.path.abspath(self.file_path):
            if not self.f:
                try:
                    self.f = open(self.file_path, 'r')
                    self.f.seek(0, 2)
                except:
                    return
            
            line = self.f.readline()
            while line:
                if line.strip():
                    self.agent.process_log_entry(line)
                line = self.f.readline()

def main():
    if not os.path.exists("config.json"):
        print("Error: config.json not found.")
        return

    config = AgentConfig()
    agent = LogAgent(config)
    
    print(f"AI Log Agent Engine Active.")
    print(f"Model: {config.MODEL_NAME}")
    print(f"Monitoring {len(config.LOG_FILES)} files...")
    
    observer = Observer()
    handlers = []
    
    for log_file in config.LOG_FILES:
        log_dir = os.path.dirname(os.path.abspath(log_file))
        if not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)
            
        # Ensure file exists to be watched
        if not os.path.exists(log_file):
            open(log_file, 'a').close()

        print(f"Watching: {log_file}")
        handler = LogFileHandler(agent, log_file)
        handlers.append(handler)
        observer.schedule(handler, path=log_dir, recursive=False)

    observer.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    
    observer.join()

if __name__ == "__main__":
    main()
