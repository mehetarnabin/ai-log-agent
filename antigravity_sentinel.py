import time
import re
import os
import requests
import json
import logging
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Configure logging for the sentinel itself
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("antigravity_sentinel_audit.log"),
        logging.StreamHandler()
    ]
)

class SentinelConfig:
    def __init__(self, config_path="config.json"):
        with open(config_path, 'r') as f:
            self.config = json.load(f)
        
        self.PROJECT_ROOT = self.config.get("project_root", ".")
        self.MODEL_NAME = self.config.get("model_name", "deepseek-coder:6.7b")
        self.OLLAMA_API = self.config.get("ollama_api", "http://localhost:11434/api/generate")
        self.LOG_FILES = self.config.get("log_files", [])
        self.PII_PATTERNS = self.config.get("pii_patterns", {})

class Sentinel:
    def __init__(self, config):
        self.config = config

    def sanitize(self, text):
        """Removes PII before sending to AI."""
        for label, pattern in self.config.PII_PATTERNS.items():
            text = re.sub(pattern, f"[REDACTED_{label.upper()}]", text)
        return text

    def get_source_context(self, file_path, line_num):
        """Extracts code around the error."""
        # Clean up file path if it contains stripped project root or is relative
        # This implementation assumes file_path might be absolute or relative to project root
        
        full_path = file_path
        if not os.path.isabs(full_path):
             full_path = os.path.join(self.config.PROJECT_ROOT, file_path)
        
        # Determine if the file exists
        if not os.path.exists(full_path):
            # Try searching within the project root if the path was captured relatively to a different cwd
            # This is a basic heuristic
            potential_path = os.path.join(self.config.PROJECT_ROOT, os.path.basename(file_path))
            if os.path.exists(potential_path):
                full_path = potential_path
            else:
                return None

        try:
            with open(full_path, 'r', errors='ignore') as f:
                lines = f.readlines()
            
            # line_num is 1-indexed, lists are 0-indexed
            idx = line_num - 1
            start = max(0, idx - 15)
            end = min(len(lines), idx + 15)
            
            snippet = []
            for i in range(start, end):
                prefix = ">> " if i == idx else "   "
                snippet.append(f"{prefix}{i+1}: {lines[i].rstrip()}")
            
            return "\n".join(snippet)
        except Exception as e:
            logging.error(f"Error reading source file {full_path}: {e}")
            return None

    def ask_deepseek(self, log_error, source_code):
        """The Prompt Engineering Strategy."""
        prompt = f"""
        ### Instruction:
        You are a Senior Security Engineer at Antigravity.
        Analyze the following error and source code.
        
        ERROR LOG:
        {log_error}
        
        SOURCE CODE CONTEXT:
        {source_code}
        
        ### Task:
        1. Identify the root cause.
        2. Write a secure patch/fix for the code.
        3. Explain why the fix works.
        
        ### Response (JSON Format Only):
        {{
            "analysis": "...",
            "fix_code": "...",
            "confidence": "High/Medium/Low"
        }}
        """
        
        try:
            # PII Redaction before sending
            sanitized_log = self.sanitize(log_error)
            sanitized_code = self.sanitize(source_code)
            
            sanitized_prompt = prompt.replace(log_error, sanitized_log).replace(source_code, sanitized_code)

            res = requests.post(self.config.OLLAMA_API, json={
                "model": self.config.MODEL_NAME,
                "prompt": sanitized_prompt,
                "stream": False,
                "format": "json" 
            })
            
            response_json = res.json()
            if "response" in response_json:
                logging.info(f"Ollama response length: {len(response_json['response'])}")
                return response_json["response"]
            else:
                logging.error(f"Error from Ollama: {response_json}")
                return f"Error from Ollama: {response_json}"
                
        except Exception as e:
            return f"AI Connection Error: {e}"

    def process_log_entry(self, log_line):
        """
        Analyzes a single log line to see if it's an error worth investigating.
        If it contains a file path and line number (common in stack traces), it triggers the AI.
        """
        # Regex to find "File "path/to/file.py", line 123" pattern common in Python
        # Adjust regex for other languages as needed
        match = re.search(r'File "(.*?)", line (\d+)', log_line)
        if match:
            file_path = match.group(1)
            line_num = int(match.group(2))
            
            logging.info(f"Detected Error in {file_path} at line {line_num}")
            
            source_context = self.get_source_context(file_path, line_num)
            if source_context:
                logging.info("Source context retrieved. Asking DeepSeek...")
                analysis = self.ask_deepseek(log_line, source_context)
                self.save_report(file_path, line_num, log_line, analysis)
            else:
                logging.warning(f"Could not retrieve source context for {file_path}")
        else:
            # For demo purposes, we might want to log that we saw a line but didn't act
            pass

    def save_report(self, file_path, line_num, log_error, analysis_json):
        """Saves the AI analysis to a JSON file."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"remediation_{timestamp}.json"
        
        try:
            report_content = json.loads(analysis_json) if isinstance(analysis_json, str) else analysis_json
        except json.JSONDecodeError:
            logging.warning("AI response was not valid JSON. Saving raw response.")
            report_content = {"raw_response": analysis_json}

        report = {
            "timestamp": timestamp,
            "file": file_path,
            "line": line_num,
            "error_log": log_error,
            "ai_response": report_content
        }
        
        with open(filename, 'w') as f:
            json.dump(report, f, indent=4)
        
        logging.info(f"Remediation report saved to {filename}")


class LogFileHandler(FileSystemEventHandler):
    def __init__(self, sentinel, file_path):
        self.sentinel = sentinel
        self.file_path = file_path
        self.f = open(file_path, 'r')
        self.f.seek(0, 2) # Go to end of file

    def on_modified(self, event):
        if event.src_path == os.path.abspath(self.file_path):
            line = self.f.readline()
            while line:
                if line.strip():
                    self.sentinel.process_log_entry(line)
                line = self.f.readline()

def main():
    if not os.path.exists("config.json"):
        print("Error: config.json not found.")
        return

    config = SentinelConfig()
    sentinel = Sentinel(config)
    
    print(f"Antigravity Sentinel Active. Monitoring {len(config.LOG_FILES)} files...")
    print(f"Model: {config.MODEL_NAME}")
    
    observer = Observer()
    handlers = []
    
    for log_file in config.LOG_FILES:
        if os.path.exists(log_file):
            print(f"Watching: {log_file}")
            handler = LogFileHandler(sentinel, log_file)
            handlers.append(handler)
            # Watch the directory containing the log file
            log_dir = os.path.dirname(os.path.abspath(log_file))
            observer.schedule(handler, path=log_dir, recursive=False)
        else:
            print(f"Warning: Log file {log_file} does not exist. Waiting for it to be created...")

    observer.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    
    observer.join()

if __name__ == "__main__":
    main()
