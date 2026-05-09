#!/usr/bin/env python3
"""
SamRecon - Enhanced Reconnaissance Tool
Version: 2.0.0
Author: Your Name
Description: Comprehensive reconnaissance tool
"""

import subprocess
import os
import sys
import argparse
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from pathlib import Path
import concurrent.futures
from dataclasses import dataclass, asdict
import shutil


@dataclass
class ScanResult:
    """Data class for storing scan results."""
    tool_name: str
    status: str
    results_count: int
    execution_time: float
    error_message: Optional[str] = None


class SamRecon:
    """SamRecon - Enhanced reconnaissance tool."""
    
    VERSION = "2.0.0"
    
    def __init__(self, target: str, output_dir: str = "Recon_output", 
                 verbose: bool = False, parallel: bool = False, 
                 timeout: int = 600, skip_tools: Optional[List[str]] = None):
        
        self.target = self._sanitize_target(target)
        self.output_dir = Path(output_dir)
        self.verbose = verbose
        self.parallel = parallel
        self.timeout = timeout
        self.skip_tools = skip_tools or []
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Initialize results structure - YAHAN SAMRECON SET KIYA HAI
        self.results: Dict = {
            "target": self.target,
            "timestamp": self.timestamp,
            "tool": "SamRecon",  # YAHAN CYBERSIFT KI JAGAH SAMRECON HAI
            "version": self.VERSION,
            "verbose": self.verbose,
            "parallel": self.parallel,
            "scan_results": {},
            "ports": "",
            "subdomains": [],
            "directories": [],
            "ffuf_results": [],
            "nuclei_results": [],
            "nikto_results": []
        }
        
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._setup_logging()
        self._check_dependencies()
    
    def _sanitize_target(self, target: str) -> str:
        target = target.strip().lower()
        target = target.replace('http://', '').replace('https://', '')
        target = target.rstrip('/')
        target = target.split('/')[0]
        return target
    
    def _setup_logging(self):
        log_file = self.output_dir / f"samrecon_{self.timestamp}.log"
        log_level = logging.DEBUG if self.verbose else logging.INFO
        
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def _check_dependencies(self):
        tools = {
            'nmap': 'nmap',
            'subfinder': 'subfinder', 
            'amass': 'amass',
            'sublist3r': 'sublist3r',
            'dirb': 'dirb',
            'ffuf': 'ffuf',
            'nuclei': 'nuclei',
            'nikto': 'nikto'
        }
        
        missing_tools = []
        for tool_name, command in tools.items():
            if tool_name not in self.skip_tools:
                if not shutil.which(command):
                    missing_tools.append(tool_name)
                    self.logger.warning(f"Tool '{tool_name}' not found. It will be skipped.")
                    self.skip_tools.append(tool_name)
        
        if missing_tools:
            self.logger.warning(f"Missing tools: {', '.join(missing_tools)}")
    
    def log(self, message: str, level: str = "INFO"):
        log_method = getattr(self.logger, level.lower(), self.logger.info)
        log_method(message)
    
    def print_banner(self):
        """Display SamRecon banner - YAHAN BANNER SAMRECON KA HAI"""
        banner = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║    ███████╗ █████╗ ███╗   ███╗██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗   ║
║    ██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔════╝██╔═══██╗██╔══██╗████╗  ██║   ║
║    ███████╗███████║██╔████╔██║██████╔╝█████╗  ██║   ██║██████╔╝██╔██╗ ██║   ║
║    ╚════██║██╔══██║██║╚██╔╝██║██╔══██╗██╔══╝  ██║   ██║██╔══██╗██║╚██╗██║   ║
║    ███████║██║  ██║██║ ╚═╝ ██║██║  ██║███████╗╚██████╔╝██║  ██║██║ ╚████║   ║
║    ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝   ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
        """
        print(banner)
        print(f"                    SamRecon v{self.VERSION} - Reconnaissance Tool")
        print(f"                    Target: {self.target} | Time: {self.timestamp}")
        print("=" * 80)
    
    def run_command(self, cmd: str, output_file: Optional[str] = None) -> Tuple[Optional[str], bool]:
        self.log(f"Executing: {cmd}", level="DEBUG")
        
        try:
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=self.timeout
            )
            
            if result.stderr and self.verbose:
                for line in result.stderr.strip().splitlines():
                    if line.strip():
                        self.log(f"stderr: {line}", level="DEBUG")
            
            output = result.stdout.strip()
            
            if output_file:
                file_path = self.output_dir / output_file
                try:
                    with open(file_path, "w", encoding='utf-8') as f:
                        f.write(output + "\n")
                    self.log(f"Output saved to {file_path}", level="DEBUG")
                except Exception as e:
                    self.log(f"Failed to write output file {file_path}: {e}", level="ERROR")
                    return output, False
            
            if result.returncode != 0:
                self.log(f"Command exited with code {result.returncode}", level="WARNING")
                return output, False
            
            return output, True
            
        except subprocess.TimeoutExpired:
            self.log(f"Command timed out after {self.timeout}s: {cmd}", level="ERROR")
            return None, False
        except Exception as e:
            self.log(f"Exception executing command '{cmd}': {str(e)}", level="ERROR")
            return None, False

    def port_scanning(self) -> ScanResult:
        start_time = datetime.now()
        tool_name = "nmap"
        
        if tool_name in self.skip_tools:
            return ScanResult(tool_name, "skipped", 0, 0.0)
        
        self.log(f"Starting port scanning for {self.target}...", level="INFO")
        
        nmap_file = "nmap.txt"
        nmap_cmd = f"nmap -sS -T4 --top-ports 1000 {self.target} -oN {self.output_dir / nmap_file}"
        
        output, success = self.run_command(nmap_cmd, nmap_file)
        execution_time = (datetime.now() - start_time).total_seconds()
        
        if success and output:
            self.results["ports"] = output
            open_ports = [line for line in output.splitlines() if "/tcp" in line and "open" in line]
            self.log(f"Port scanning completed. Found {len(open_ports)} open ports.", level="INFO")
            return ScanResult(tool_name, "success", len(open_ports), execution_time)
        else:
            self.log("Port scanning failed.", level="WARNING")
            return ScanResult(tool_name, "failed", 0, execution_time, "No output or command failed")

    def subdomain_enumeration(self) -> ScanResult:
        start_time = datetime.now()
        self.log(f"Starting subdomain enumeration for {self.target}...", level="INFO")
        
        all_subdomains = []
        tools_run = 0
        
        if "subfinder" not in self.skip_tools:
            subfinder_file = "subfinder.txt"
            subfinder_cmd = f"subfinder -d {self.target} -o {self.output_dir / subfinder_file} -silent"
            output, success = self.run_command(subfinder_cmd, subfinder_file)
            if success and output:
                subdomains = [line.strip() for line in output.splitlines() if line.strip()]
                all_subdomains.extend(subdomains)
                tools_run += 1
                self.log(f"Found {len(subdomains)} subdomains with Subfinder.", level="INFO")
        
        unique_subdomains = sorted(list(set(all_subdomains)))
        self.results["subdomains"] = unique_subdomains
        execution_time = (datetime.now() - start_time).total_seconds()
        
        self.log(f"Total unique subdomains found: {len(unique_subdomains)}", level="INFO")
        
        combined_file = self.output_dir / "subdomains_combined.txt"
        with open(combined_file, "w", encoding='utf-8') as f:
            f.write("\n".join(unique_subdomains))
        
        return ScanResult("subdomain_enum", "success", len(unique_subdomains), execution_time)

    def directory_enumeration(self) -> ScanResult:
        start_time = datetime.now()
        tool_name = "dirb"
        
        if tool_name in self.skip_tools:
            return ScanResult(tool_name, "skipped", 0, 0.0)
        
        self.log(f"Starting directory enumeration for {self.target}...", level="INFO")
        
        dirb_file = "dirb.txt"
        wordlist_paths = [
            "/usr/share/dirb/wordlists/common.txt",
            "/usr/share/wordlists/dirb/common.txt", 
            "./common.txt"
        ]
        
        wordlist_path = None
        for path in wordlist_paths:
            if os.path.isfile(path):
                wordlist_path = path
                break
        
        if not wordlist_path:
            return ScanResult(tool_name, "failed", 0, 0.0, "Wordlist not found")
        
        dirb_cmd = f"dirb http://{self.target} {wordlist_path} -o {self.output_dir / dirb_file} -S -r"
        output, success = self.run_command(dirb_cmd, dirb_file)
        execution_time = (datetime.now() - start_time).total_seconds()
        
        if success and output:
            directories = [line.strip() for line in output.splitlines() if line.strip() and line.startswith("+ ")]
            directories = [line[2:].split(" ")[0] for line in directories]
            self.results["directories"] = directories
            self.log(f"Found {len(directories)} directories.", level="INFO")
            return ScanResult(tool_name, "success", len(directories), execution_time)
        else:
            self.log("Directory enumeration failed.", level="WARNING")
            return ScanResult(tool_name, "failed", 0, execution_time, "No output or command failed")

    def run(self):
        """Execute the full reconnaissance workflow."""
        self.print_banner()
        start_time = datetime.now()
        self.log(f"Starting reconnaissance for '{self.target}'", level="INFO")
        
        scan_tasks = [
            ('port_scan', self.port_scanning),
            ('subdomain_enum', self.subdomain_enumeration), 
            ('directory_enum', self.directory_enumeration),
        ]
        
        if self.parallel:
            self.log("Running scans in parallel mode...", level="INFO")
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
                future_to_scan = {
                    executor.submit(scan_func): scan_name for scan_name, scan_func in scan_tasks
                }
                
                for future in concurrent.futures.as_completed(future_to_scan):
                    scan_name = future_to_scan[future]
                    try:
                        result = future.result()
                        self.results['scan_results'][scan_name] = result
                    except Exception as e:
                        self.log(f"Scan {scan_name} failed: {e}", level="ERROR")
                        self.results['scan_results'][scan_name] = ScanResult(scan_name, "failed", 0, 0.0, str(e))
        else:
            self.log("Running scans sequentially...", level="INFO")
            for scan_name, scan_func in scan_tasks:
                try:
                    result = scan_func()
                    self.results['scan_results'][scan_name] = result
                except Exception as e:
                    self.log(f"Scan {scan_name} failed: {e}", level="ERROR")
                    self.results['scan_results'][scan_name] = ScanResult(scan_name, "failed", 0, 0.0, str(e))
        
        self.save_report()
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        self.log("=" * 80, level="INFO")
        self.log(f"SamRecon completed in {duration:.2f} seconds", level="INFO")
        self.log(f"Results saved in: {self.output_dir}", level="INFO")
        self.log("=" * 80, level="INFO")

    def save_report(self):
        """Save reports."""
        txt_report = self.output_dir / f"samrecon_report_{self.timestamp}.txt"
        self._save_txt_report(txt_report)
        
        json_report = self.output_dir / f"samrecon_report_{self.timestamp}.json" 
        self._save_json_report(json_report)
        
        self.log(f"Reports saved: {txt_report}, {json_report}", level="INFO")

    def _save_txt_report(self, report_file: Path):
        try:
            with open(report_file, "w", encoding='utf-8') as f:
                f.write("=" * 80 + "\n")
                f.write("SamRecon Report\n")  # YAHAN SAMRECON LIKHA HAI
                f.write("=" * 80 + "\n")
                f.write(f"Tool: {self.results['tool']} v{self.results['version']}\n")
                f.write(f"Target: {self.results['target']}\n")
                f.write(f"Timestamp: {self.results['timestamp']}\n\n")
                
                if self.results.get('scan_results'):
                    f.write("Scan Results:\n")
                    f.write("-" * 80 + "\n")
                    for tool, result in self.results['scan_results'].items():
                        f.write(f"{tool}: {result.status} - {result.results_count} results\n")
                
                f.write("\nSubdomains Found:\n")
                f.write("-" * 80 + "\n")
                for subdomain in self.results.get('subdomains', []):
                    f.write(f"{subdomain}\n")
                    
        except Exception as e:
            self.log(f"Failed to save text report: {str(e)}", level="ERROR")

    def _save_json_report(self, report_file: Path):
        try:
            json_results = self.results.copy()
            if 'scan_results' in json_results:
                json_results['scan_results'] = {
                    k: asdict(v) for k, v in json_results['scan_results'].items()
                }
            
            with open(report_file, "w", encoding='utf-8') as f:
                json.dump(json_results, f, indent=2, ensure_ascii=False)
        except Exception as e:
            self.log(f"Failed to save JSON report: {str(e)}", level="ERROR")


def main():
    parser = argparse.ArgumentParser(description="SamRecon v2.0 - Reconnaissance Tool")
    
    parser.add_argument("target", help="Target domain (e.g., example.com)")
    parser.add_argument("-o", "--output", default="Recon_output", help="Output directory")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    parser.add_argument("-p", "--parallel", action="store_true", help="Enable parallel execution")
    parser.add_argument("-t", "--timeout", type=int, default=600, help="Command timeout in seconds")
    parser.add_argument("--skip-tools", nargs='+', help="List of tools to skip")
    parser.add_argument("--version", action="version", version=f"SamRecon v{SamRecon.VERSION}")
    
    args = parser.parse_args()
    
    try:
        recon = SamRecon(
            target=args.target,
            output_dir=args.output,
            verbose=args.verbose,
            parallel=args.parallel,
            timeout=args.timeout,
            skip_tools=args.skip_tools
        )
        recon.run()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    main()