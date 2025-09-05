"""
Security Rules - Repository of Docker security rules and information
"""

from typing import Dict, List, Any

class SecurityRules:
    def __init__(self):
        self.dockerfile_rules = self._load_dockerfile_rules()
        self.container_rules = self._load_container_rules()
        self.best_practices = self._load_best_practices()
    
    def _load_dockerfile_rules(self) -> Dict[str, Any]:
        """Rules for Dockerfile analysis"""
        return {
            "base_image": {
                "description": "Using secure Base Images",
                "rules": [
                    "Use specific tags instead of latest",
                    "Use official and secure images",
                    "Check vulnerabilities in base image"
                ]
            },
            "user_privileges": {
                "description": "User permissions",
                "rules": [
                    "Don't run as root",
                    "Create dedicated user for application",
                    "Use USER directive"
                ]
            },
            "secrets_management": {
                "description": "Secrets management",
                "rules": [
                    "Don't include passwords in code",
                    "Use Docker Secrets",
                    "Use runtime environment variables"
                ]
            },
            "network_security": {
                "description": "Network security",
                "rules": [
                    "Expose only required ports",
                    "Avoid exposing sensitive ports",
                    "Use custom networks"
                ]
            }
        }
    
    def _load_container_rules(self) -> Dict[str, Any]:
        """Rules for running container analysis"""
        return {
            "runtime_security": {
                "description": "Runtime security",
                "rules": [
                    "Don't run in privileged mode",
                    "Limit capabilities",
                    "Use security profiles (AppArmor/SELinux)"
                ]
            },
            "resource_limits": {
                "description": "Resource limitations",
                "rules": [
                    "Set memory limits",
                    "Set CPU limits",
                    "Prevent resource exhaustion"
                ]
            },
            "volume_mounts": {
                "description": "Volume mounting",
                "rules": [
                    "Avoid mounting Docker socket",
                    "Use volumes instead of bind mounts",
                    "Set read-only permissions when possible"
                ]
            }
        }
    
    def _load_best_practices(self) -> List[Dict[str, str]]:
        """General Docker security best practices"""
        return [
            {
                "category": "Images",
                "practice": "Scan images before use",
                "description": "Use tools like Trivy or Clair to scan for vulnerabilities"
            },
            {
                "category": "Networking",
                "practice": "Use custom networks",
                "description": "Don't use default bridge network for production applications"
            },
            {
                "category": "Logging",
                "practice": "Enable centralized logging",
                "description": "Send logs to centralized log management system"
            },
            {
                "category": "Updates",
                "practice": "Update images regularly",
                "description": "Check and update base images to secure versions"
            },
            {
                "category": "Secrets",
                "practice": "Use secrets management",
                "description": "Don't store secrets in images or environment variables"
            }
        ]
    
    def get_rules_info(self) -> Dict[str, Any]:
        """Get all security rules information"""
        return {
            "dockerfile_rules": self.dockerfile_rules,
            "container_rules": self.container_rules,
            "best_practices": self.best_practices,
            "total_rules": len(self.dockerfile_rules) + len(self.container_rules),
            "total_practices": len(self.best_practices)
        }
    
    def get_severity_info(self) -> Dict[str, str]:
        """Information about severity levels"""
        return {
            "critical": "Critical issue - immediate fix required",
            "high": "High severity issue - high priority fix",
            "medium": "Medium issue - recommended to fix",
            "low": "Low issue - consider fixing"
        }