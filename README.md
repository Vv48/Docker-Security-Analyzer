# 🐳 Docker Security Analyzer

Advanced Docker security analysis tool developed as part of the community challenge.

## Tool Description

This tool enables scanning and analyzing:
- Dockerfile files for common security issues
- Running containers for unsafe configurations
- Providing fix recommendations and security improvements

## Features

### Dockerfile Analysis
- ✅ Check for latest tag usage
- ✅ Detect root user execution
- ✅ Identify exposed secrets (passwords, keys)
- ✅ Check sensitive ports
- ✅ Detect sudo/su commands
- ✅ Check unsafe URL downloads

### Running Container Analysis
- ✅ Identify containers running as root
- ✅ Check privileged mode
- ✅ Detect Docker socket mounting
- ✅ Check exposed sensitive ports
- ✅ Identify dangerous capabilities

### Graphical User Interface
- 🎨 Intuitive interface with Eel
- 📊 Visual security scores
- 🔍 Detailed reports
- 💡 Fix recommendations

## Installation and Usage

### Prerequisites
- Python 3.8 and above
- Docker Desktop (for container analysis)

### Setup
1. Download the project
2. Create virtual environment:
   ```bash
   python -m venv docker_security_venv
   docker_security_venv\Scripts\activate  # Windows
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Run the tool:
   ```bash
   python app.py
   ```

## Project Structure

```
docker-security-analyzer/
├── app.py                          # Main application file
├── requirements.txt                # Python dependencies
├── core/                          # Core modules
│   ├── __init__.py
│   ├── dockerfile_analyzer.py     # Dockerfile analysis
│   ├── container_analyzer.py      # Container analysis
│   └── security_rules.py          # Security rules
├── web/                           # User interface
│   ├── index.html                 # Main page
│   ├── css/style.css              # Styling
│   └── js/app.js                  # Client-side logic
└── reports/                       # Generated reports
```

## Usage

### Dockerfile Analysis
1. Select "Dockerfile Analysis" tab
2. Load a Dockerfile
3. Click "Analyze File"
4. View results and recommendations

### Running Container Analysis
1. Select "Running Containers" tab
2. Click "Scan Containers"
3. View container list and security issues

### Security Information
- View existing security rules
- Get general recommendations
- Learn about best practices

## Example Issues the Tool Detects

### Unsafe Dockerfile:
```dockerfile
FROM ubuntu:latest
RUN apt-get update && apt-get install -y curl
ENV PASSWORD=123456
EXPOSE 22
RUN sudo apt-get install something
USER root
```

### Fix Recommendations:
```dockerfile
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*
# Use Docker Secrets or runtime environment variables
# EXPOSE 22 - only if really needed
RUN apt-get install something  # without sudo
RUN adduser --disabled-password myuser
USER myuser
```

## Contributing

The project is open to contributions! You can add:
- Additional security rules
- User interface improvements
- Support for additional formats
- PDF/HTML report generation

## License

MIT License

## Author

Developed as part of the Docker security community challenge.

---

**Warning:** This tool is intended to help identify basic security issues. It does not replace professional security audits.