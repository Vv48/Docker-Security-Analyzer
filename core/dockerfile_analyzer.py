"""
Dockerfile Analyzer - Analyzes Dockerfile files for security issues
"""

import re
import os
from pathlib import Path
from typing import List, Dict, Any

class DockerfileAnalyzer:
    def __init__(self):
        self.security_issues = []
        self.recommendations = []
        
    def analyze(self, dockerfile_path: str) -> Dict[str, Any]:
        """Analyze Dockerfile"""
        self.security_issues = []
        self.recommendations = []
        
        if not os.path.exists(dockerfile_path):
            raise FileNotFoundError(f"Dockerfile not found: {dockerfile_path}")
            
        with open(dockerfile_path, 'r', encoding='utf-8') as file:
            lines = file.readlines()
            
        results = {
            "file_path": dockerfile_path,
            "total_lines": len(lines),
            "security_score": 0,
            "issues": [],
            "recommendations": [],
            "summary": {}
        }
        
        # Analyze line by line
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if line and not line.startswith('#'):
                self._analyze_line(line, line_num)
                
        # Calculate security score
        results["security_score"] = self._calculate_security_score(len(lines))
        results["issues"] = self.security_issues
        results["recommendations"] = self.recommendations
        results["summary"] = self._generate_summary()
        
        return results
    
    def _analyze_line(self, line: str, line_num: int):
        """Analyze individual line"""
        line_upper = line.upper()
        
        # Check FROM with latest tag
        if line_upper.startswith('FROM'):
            self._check_base_image(line, line_num)
            
        # Check USER
        if line_upper.startswith('USER'):
            self._check_user(line, line_num)
            
        # Check ADD/COPY
        if line_upper.startswith('ADD') or line_upper.startswith('COPY'):
            self._check_add_copy(line, line_num)
            
        # Check ENV/ARG for secrets
        if line_upper.startswith('ENV') or line_upper.startswith('ARG'):
            self._check_secrets(line, line_num)
            
        # Check EXPOSE
        if line_upper.startswith('EXPOSE'):
            self._check_exposed_ports(line, line_num)
            
        # Check RUN with sudo/su
        if line_upper.startswith('RUN'):
            self._check_run_commands(line, line_num)
    
    def _check_base_image(self, line: str, line_num: int):
        """Check Base Image"""
        if ':latest' in line or line.count(':') == 0:
            self.security_issues.append({
                "type": "Base Image",
                "severity": "medium",
                "line": line_num,
                "description": "Using latest tag or no specific tag",
                "recommendation": "Use specific tag like ubuntu:22.04"
            })
    
    def _check_user(self, line: str, line_num: int):
        """Check user configuration"""
        if 'root' in line.lower():
            self.security_issues.append({
                "type": "User Privileges",
                "severity": "high",
                "line": line_num,
                "description": "Running as root user",
                "recommendation": "Create non-root user: RUN adduser --disabled-password myuser && USER myuser"
            })
    
    def _check_add_copy(self, line: str, line_num: int):
        """Check ADD/COPY commands"""
        if line.upper().startswith('ADD') and ('http://' in line or 'https://' in line):
            self.security_issues.append({
                "type": "Remote Downloads",
                "severity": "medium",
                "line": line_num,
                "description": "Downloading files from URL with ADD",
                "recommendation": "Use RUN curl or wget instead of ADD from URL"
            })
    
    def _check_secrets(self, line: str, line_num: int):
        """Check for secrets in code"""
        secrets_patterns = [
            r'password\s*=\s*["\'].*["\']',
            r'secret\s*=\s*["\'].*["\']',
            r'key\s*=\s*["\'].*["\']',
            r'token\s*=\s*["\'].*["\']'
        ]
        
        for pattern in secrets_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                self.security_issues.append({
                    "type": "Secrets Exposure",
                    "severity": "critical",
                    "line": line_num,
                    "description": "Secret or password exposed in code",
                    "recommendation": "Use Docker Secrets or runtime environment variables"
                })
    
    def _check_exposed_ports(self, line: str, line_num: int):
        """Check exposed ports"""
        sensitive_ports = ['22', '3306', '5432', '6379', '27017']
        for port in sensitive_ports:
            if port in line:
                self.security_issues.append({
                    "type": "Port Exposure",
                    "severity": "medium",
                    "line": line_num,
                    "description": f"Exposing sensitive port: {port}",
                    "recommendation": "Ensure the port really needs to be exposed and is secured"
                })
    
    def _check_run_commands(self, line: str, line_num: int):
        """Check RUN commands"""
        if 'sudo' in line.lower() or 'su ' in line.lower():
            self.security_issues.append({
                "type": "Privilege Escalation",
                "severity": "high",
                "line": line_num,
                "description": "Using sudo or su in RUN command",
                "recommendation": "Avoid sudo/su usage, use appropriate user from start"
                })
    
    def _calculate_security_score(self, total_lines: int) -> int:
        """Calculate security score"""
        if not self.security_issues:
            return 100
            
        critical_count = sum(1 for issue in self.security_issues if issue['severity'] == 'critical')
        high_count = sum(1 for issue in self.security_issues if issue['severity'] == 'high')
        medium_count = sum(1 for issue in self.security_issues if issue['severity'] == 'medium')
        
        # Scoring based on issue severity
        penalty = (critical_count * 30) + (high_count * 20) + (medium_count * 10)
        score = max(0, 100 - penalty)
        
        return score
    
    def _generate_summary(self) -> Dict[str, Any]:
        """Generate summary"""
        critical = sum(1 for issue in self.security_issues if issue['severity'] == 'critical')
        high = sum(1 for issue in self.security_issues if issue['severity'] == 'high')
        medium = sum(1 for issue in self.security_issues if issue['severity'] == 'medium')
        
        return {
            "total_issues": len(self.security_issues),
            "critical": critical,
            "high": high,
            "medium": medium,
            "status": "Secure" if len(self.security_issues) == 0 else "Needs Fix"
        }