"""
Container Analyzer - Analyzes running containers for security issues
"""

import docker
from typing import List, Dict, Any

class ContainerAnalyzer:
    def __init__(self):
        self.client = None
        self.connection_error = None
        try:
            # ניסיון התחברות ל-Docker עם תמיכה ב-Windows
            try:
                # First attempt with default settings
                self.client = docker.from_env()
                self.client.ping()
                print("Docker connection successful!")
            except Exception as e:
                print(f"First attempt failed: {e}")
                # Second attempt with explicit Windows Docker Desktop configuration
                try:
                    self.client = docker.DockerClient(base_url='npipe:////./pipe/docker_cli')
                    self.client.ping()
                    print("Connection successful on second attempt!")
                except Exception as e2:
                    print(f"Second attempt failed: {e2}")
                    # Third attempt with regular pipe
                    try:
                        self.client = docker.DockerClient(base_url='npipe:////./pipe/dockerDesktopLinuxEngine')
                        self.client.ping()
                        print("Connection successful on third attempt!")
                    except Exception as e3:
                        print(f"Third attempt failed: {e3}")
                        # Fourth attempt with another pipe
                        try:
                            self.client = docker.DockerClient(base_url='npipe:////./pipe/docker_engine')
                            self.client.ping()
                            print("Connection successful on fourth attempt!")
                        except Exception as e4:
                            print(f"Fourth attempt failed: {e4}")
                            raise e4
        except docker.errors.DockerException as e:
            self.connection_error = f"Docker Error: {str(e)}"
        except Exception as e:
            self.connection_error = f"Cannot connect to Docker: {str(e)}"
            
    def analyze(self) -> Dict[str, Any]:
        """Analyze all running containers"""
        if not self.client or self.connection_error:
            return {
                "success": False,
                "error": self.connection_error or "Cannot connect to Docker Engine",
                "help": "Please ensure Docker Desktop is installed and running on your computer."
            }
            
        try:
            containers = self.client.containers.list()
            print(f"🔍 Debug: Found {len(containers)} running containers")
            
            for container in containers:
                print(f"🐳 Debug: Container - {container.name} ({container.id[:12]})")
            
            results = {
                "total_containers": len(containers),
                "containers": [],
                "summary": {
                    "running_as_root": 0,
                    "exposed_sensitive_ports": 0,
                    "mounted_docker_socket": 0,
                    "privileged_containers": 0
                }
            }
            
            for container in containers:
                container_analysis = self._analyze_container(container)
                results["containers"].append(container_analysis)
                
                # Update summary - only if no error
                if "error" not in container_analysis:
                    if container_analysis["security_issues"]["running_as_root"]:
                        results["summary"]["running_as_root"] += 1
                    if container_analysis["security_issues"]["exposed_sensitive_ports"]:
                        results["summary"]["exposed_sensitive_ports"] += len(container_analysis["security_issues"]["exposed_sensitive_ports"])
                    if container_analysis["security_issues"]["mounted_docker_socket"]:
                        results["summary"]["mounted_docker_socket"] += 1
                    if container_analysis["security_issues"]["privileged"]:
                        results["summary"]["privileged_containers"] += 1
                    
            print(f"📈 Debug: Final results - {len(results['containers'])} containers in list")
            print(f"📈 Debug: Summary - {results['summary']}")
            return results
            
        except Exception as e:
            return {
                "success": False,
                "error": f"Error analyzing containers: {str(e)}"
            }
    
    def _analyze_container(self, container) -> Dict[str, Any]:
        """Analyze individual container"""
        try:
            # Get container details
            attrs = container.attrs
            config = attrs.get('Config', {})
            host_config = attrs.get('HostConfig', {})
            
            # Analyze security issues
            security_issues = {
                "running_as_root": self._check_root_user(config),
                "exposed_sensitive_ports": self._check_exposed_ports(config, host_config),
                "mounted_docker_socket": self._check_docker_socket_mount(host_config),
                "privileged": self._check_privileged_mode(host_config),
                "capabilities": self._check_capabilities(host_config)
            }
            
            # Calculate security score
            security_score = self._calculate_container_security_score(security_issues)
            
            result = {
                "id": container.id[:12],
                "name": container.name,
                "image": config.get('Image', 'unknown'),
                "status": container.status,
                "created": attrs.get('Created', 'unknown'),
                "security_score": security_score,
                "security_issues": security_issues,
                "recommendations": self._generate_recommendations(security_issues)
            }
            
            return result
            
        except Exception as e:
            return {
                "id": "unknown",
                "name": "unknown",
                "image": "unknown",
                "status": "error",
                "created": "unknown",
                "security_score": 0,
                "security_issues": {
                    "running_as_root": False,
                    "exposed_sensitive_ports": [],
                    "mounted_docker_socket": False,
                    "privileged": False,
                    "capabilities": {
                        "dangerous_added": [],
                        "capabilities_dropped": []
                    }
                },
                "recommendations": [],
                "error": f"Error analyzing container: {str(e)}"
            }
    
    def _check_root_user(self, config: Dict) -> bool:
        """Check if container runs as root"""
        user = config.get('User', '')
        return user == '' or user == 'root' or user == '0'
    
    def _check_exposed_ports(self, config: Dict, host_config: Dict) -> List[str]:
        """Check for exposed sensitive ports"""
        sensitive_ports = ['22/tcp', '3306/tcp', '5432/tcp', '6379/tcp', '27017/tcp']
        exposed_ports = []
        
        # Check exposed ports in configuration
        exposed_config = config.get('ExposedPorts', {})
        port_bindings = host_config.get('PortBindings', {})
        
        for port in sensitive_ports:
            if port in exposed_config and port in port_bindings:
                host_port = port_bindings[port][0]['HostPort'] if port_bindings[port] else 'random'
                exposed_ports.append(f"{port} -> {host_port}")
                
        return exposed_ports
    
    def _check_docker_socket_mount(self, host_config: Dict) -> bool:
        """Check if Docker socket is mounted"""
        binds = host_config.get('Binds', [])
        if binds:
            for bind in binds:
                if '/var/run/docker.sock' in bind:
                    return True
        return False
    
    def _check_privileged_mode(self, host_config: Dict) -> bool:
        """Check if container runs in privileged mode"""
        return host_config.get('Privileged', False)
    
    def _check_capabilities(self, host_config: Dict) -> Dict[str, List]:
        """Check for dangerous capabilities"""
        dangerous_caps = ['SYS_ADMIN', 'NET_ADMIN', 'SYS_MODULE', 'DAC_OVERRIDE']
        
        cap_add = host_config.get('CapAdd', [])
        cap_drop = host_config.get('CapDrop', [])
        
        dangerous_added = [cap for cap in cap_add if cap in dangerous_caps] if cap_add else []
        
        return {
            "dangerous_added": dangerous_added,
            "capabilities_dropped": cap_drop if cap_drop else []
        }
    
    def _calculate_container_security_score(self, security_issues: Dict) -> int:
        """Calculate security score for container"""
        score = 100
        
        if security_issues["running_as_root"]:
            score -= 25
        if security_issues["privileged"]:
            score -= 30
        if security_issues["mounted_docker_socket"]:
            score -= 35
        if security_issues["exposed_sensitive_ports"]:
            score -= len(security_issues["exposed_sensitive_ports"]) * 10
        if security_issues["capabilities"]["dangerous_added"]:
            score -= len(security_issues["capabilities"]["dangerous_added"]) * 15
            
        return max(0, score)
    
    def _generate_recommendations(self, security_issues: Dict) -> List[str]:
        """Generate fix recommendations"""
        recommendations = []
        
        if security_issues["running_as_root"]:
            recommendations.append("Set non-root user: --user 1000:1000")
            
        if security_issues["privileged"]:
            recommendations.append("Remove --privileged and use specific permissions")
            
        if security_issues["mounted_docker_socket"]:
            recommendations.append("Avoid mounting Docker socket (/var/run/docker.sock)")
            
        if security_issues["exposed_sensitive_ports"]:
            recommendations.append("Review if sensitive ports really need to be exposed")
            
        if security_issues["capabilities"]["dangerous_added"]:
            recommendations.append("Remove dangerous capabilities and use only required ones")
            
        return recommendations