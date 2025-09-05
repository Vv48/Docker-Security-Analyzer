"""
Docker Security Analyzer
Tool for analyzing Docker security - Dockerfiles and running containers
"""

import eel
import os
import sys
from pathlib import Path

# Add core path to modules
sys.path.append(os.path.join(os.path.dirname(__file__), 'core'))

from core.dockerfile_analyzer import DockerfileAnalyzer
from core.container_analyzer import ContainerAnalyzer
from core.security_rules import SecurityRules

# Eel configuration
eel.init('web')

class DockerSecurityApp:
    def __init__(self):
        self.dockerfile_analyzer = DockerfileAnalyzer()
        self.container_analyzer = ContainerAnalyzer()
        self.security_rules = SecurityRules()
        
    def start(self):
        """Start the application"""
        print("🐳 Starting Docker Security Tool...")
        print("🌐 Interface will open in browser at: http://localhost:8080")
        try:
            eel.start('index.html', size=(1200, 800), port=8080)
        except Exception as e:
            print(f"Error starting application: {e}")

@eel.expose
def analyze_dockerfile(dockerfile_path):
    """Analyze Dockerfile"""
    try:
        app = DockerSecurityApp()
        results = app.dockerfile_analyzer.analyze(dockerfile_path)
        return {"success": True, "results": results}
    except Exception as e:
        return {"success": False, "error": str(e)}

@eel.expose
def analyze_containers():
    """Analyze running containers"""
    print("📄 Debug: analyze_containers function called")
    try:
        app = DockerSecurityApp()
        print("📄 Debug: Created application")
        results = app.container_analyzer.analyze()
        print(f"📄 Debug: Results: {results}")
        
        # If results contain an error, return them directly
        if isinstance(results, dict) and "success" in results and not results["success"]:
            return results
        
        return {"success": True, "results": results}
    except Exception as e:
        print(f"📄 Debug: Error: {str(e)}")
        return {"success": False, "error": str(e)}

@eel.expose
def get_security_info():
    """Get security rules information"""
    try:
        app = DockerSecurityApp()
        info = app.security_rules.get_rules_info()
        return {"success": True, "info": info}
    except Exception as e:
        return {"success": False, "error": str(e)}

if __name__ == "__main__":
    print("=" * 50)
    print("🐳 Docker Security Analyzer")
    print("=" * 50)
    print("Docker Security Analysis Tool")
    print("Developed for the community challenge")
    print("=" * 50)
    
    app = DockerSecurityApp()
    app.start()