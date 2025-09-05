/**
 * Docker Security Analyzer - Frontend JavaScript
 */

// Tab Management
function openTab(evt, tabName) {
    var i, tabcontent, tablinks;
    
    // Hide all tab content
    tabcontent = document.getElementsByClassName("tab-content");
    for (i = 0; i < tabcontent.length; i++) {
        tabcontent[i].classList.remove("active");
    }
    
    // Remove active class from all tab buttons
    tablinks = document.getElementsByClassName("tab-button");
    for (i = 0; i < tablinks.length; i++) {
        tablinks[i].classList.remove("active");
    }
    
    // Show the selected tab and mark button as active
    document.getElementById(tabName).classList.add("active");
    evt.currentTarget.classList.add("active");
}

// Dockerfile Analysis
async function analyzeDockerfile() {
    const fileInput = document.getElementById('dockerfile-input');
    const resultsDiv = document.getElementById('dockerfile-results');
    
    if (!fileInput.files[0]) {
        showError(resultsDiv, 'Please select a Dockerfile to analyze');
        return;
    }
    
    const file = fileInput.files[0];
    const filePath = file.name; // In real implementation, this would be the full path
    
    showLoading(resultsDiv);
    
    try {
        // Read file content (for demonstration)
        const fileContent = await readFileContent(file);
        
        // Call Python backend
        const result = await eel.analyze_dockerfile(filePath)();
        
        if (result.success) {
            displayDockerfileResults(resultsDiv, result.results);
        } else {
            showError(resultsDiv, result.error);
        }
    } catch (error) {
        showError(resultsDiv, 'Error analyzing file: ' + error.message);
    }
}

// Container Analysis
async function analyzeContainers() {
    const resultsDiv = document.getElementById('containers-results');
    
    showLoading(resultsDiv);
    
    try {
        const result = await eel.analyze_containers()();
        console.log('📄 Debug: Result from Python:', result);
        
        if (result.success) {
            console.log('📄 Debug: success=true, calling displayContainerResults');
            displayContainerResults(resultsDiv, result.results);
        } else {
            console.log('📄 Debug: success=false, calling showDockerError');
            showDockerError(resultsDiv, result.error, result.help);
        }
    } catch (error) {
        showError(resultsDiv, 'Error analyzing containers: ' + error.message);
    }
}

// Security Info
async function loadSecurityInfo() {
    const resultsDiv = document.getElementById('security-info-results');
    
    showLoading(resultsDiv);
    
    try {
        const result = await eel.get_security_info()();
        
        if (result.success) {
            displaySecurityInfo(resultsDiv, result.info);
        } else {
            showError(resultsDiv, result.error);
        }
    } catch (error) {
        showError(resultsDiv, 'Error loading security info: ' + error.message);
    }
}

// Display Functions
function displayDockerfileResults(container, results) {
    const html = `
        <div class="dockerfile-analysis">
            <h3>Dockerfile Analysis Results</h3>
            <div class="analysis-summary">
                <p><strong>File:</strong> ${results.file_path}</p>
                <p><strong>Lines:</strong> ${results.total_lines}</p>
                <p><strong>Security Score:</strong> ${getSecurityScoreHtml(results.security_score)}</p>
                <p><strong>Status:</strong> ${results.summary.status}</p>
            </div>
            
            <div class="issues-summary">
                <h4>Issues Summary</h4>
                <p>🔴 Critical: ${results.summary.critical}</p>
                <p>🟠 High: ${results.summary.high}</p>
                <p>🟡 Medium: ${results.summary.medium}</p>
                <p><strong>Total Issues:</strong> ${results.summary.total_issues}</p>
            </div>
            
            ${results.issues.length > 0 ? generateIssuesHtml(results.issues) : '<p>No security issues found! 🎉</p>'}
        </div>
    `;
    
    container.innerHTML = html;
    
    // Show export buttons
    document.getElementById('dockerfile-export').style.display = 'block';
    
    // Store results for export
    window.lastDockerfileResults = results;
}

function displayContainerResults(container, results) {
    // Handle case where results might not have expected structure
    if (!results || typeof results.total_containers === 'undefined') {
        container.innerHTML = '<p>Error reading analysis results</p>';
        return;
    }
    
    if (results.total_containers === 0) {
        container.innerHTML = '<p>No running containers found</p>';
        return;
    }
    
    // Ensure results.summary exists with default values
    const summary = results.summary || {
        running_as_root: 0,
        privileged_containers: 0,
        mounted_docker_socket: 0,
        exposed_sensitive_ports: 0
    };
    
    // Ensure results.containers exists
    const containers = results.containers || [];
    
    const html = `
        <div class="container-analysis">
            <h3>Container Analysis Results (${results.total_containers})</h3>
            
            <div class="summary-stats">
                <div class="stat-item">
                    <span class="stat-number">${summary.running_as_root}</span>
                    <span class="stat-label">Running as root</span>
                </div>
                <div class="stat-item">
                    <span class="stat-number">${summary.privileged_containers}</span>
                    <span class="stat-label">Privileged mode</span>
                </div>
                <div class="stat-item">
                    <span class="stat-number">${summary.mounted_docker_socket}</span>
                    <span class="stat-label">Docker socket mounted</span>
                </div>
                <div class="stat-item">
                    <span class="stat-number">${summary.exposed_sensitive_ports}</span>
                    <span class="stat-label">Sensitive ports</span>
                </div>
            </div>
            
            <div class="containers-list">
                ${containers.map(containerItem => generateContainerCardHtml(containerItem)).join('')}
            </div>
        </div>
    `;
    
    container.innerHTML = html;
    
    // Show export buttons
    document.getElementById('containers-export').style.display = 'block';
    
    // Store results for export
    window.lastContainerResults = results;
}

function displaySecurityInfo(container, info) {
    const html = `
        <div class="security-info">
            <h3>Docker Security Information</h3>
            
            <div class="rules-section">
                <h3>Dockerfile Rules (${Object.keys(info.dockerfile_rules).length})</h3>
                ${Object.entries(info.dockerfile_rules).map(([key, rule]) => 
                    generateRuleCategoryHtml(rule.description, rule.rules)
                ).join('')}
            </div>
            
            <div class="rules-section">
                <h3>Container Rules (${Object.keys(info.container_rules).length})</h3>
                ${Object.entries(info.container_rules).map(([key, rule]) => 
                    generateRuleCategoryHtml(rule.description, rule.rules)
                ).join('')}
            </div>
            
            <div class="rules-section">
                <h3>General Recommendations (${info.total_practices})</h3>
                ${info.best_practices.map(practice => 
                    generateBestPracticeHtml(practice)
                ).join('')}
            </div>
        </div>
    `;
    
    container.innerHTML = html;
}

// Helper Functions
function generateIssuesHtml(issues) {
    return `
        <div class="issues-list">
            <h4>Issues Found</h4>
            ${issues.map(issue => `
                <div class="issue-item issue-${issue.severity}">
                    <div class="issue-header">
                        <span class="issue-type">${issue.type}</span>
                        <span class="issue-severity severity-${issue.severity}">${issue.severity}</span>
                    </div>
                    <div class="issue-description">
                        <strong>Line ${issue.line}:</strong> ${issue.description}
                    </div>
                    <div class="issue-recommendation">
                        <strong>Recommendation:</strong> ${issue.recommendation}
                    </div>
                </div>
            `).join('')}
        </div>
    `;
}

function generateContainerCardHtml(container) {
    // Handle case where container might not have expected structure
    if (!container) {
        return '<div class="container-card error">Error reading container data</div>';
    }
    
    // Provide default values for missing properties
    const name = container.name || 'Unknown';
    const id = container.id || 'Unknown';
    const image = container.image || 'Unknown';
    const status = container.status || 'Unknown';
    const security_score = container.security_score || 0;
    const security_issues = container.security_issues || {};
    const recommendations = container.recommendations || [];
    
    return `
        <div class="container-card">
            <div class="container-header">
                <div class="container-name">${name}</div>
                <div class="container-id">${id}</div>
                ${getSecurityScoreHtml(security_score)}
            </div>
            
            <div class="container-info">
                <div class="info-item">
                    <span class="info-label">Image:</span>
                    <span class="info-value">${image}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Status:</span>
                    <span class="info-value">${status}</span>
                </div>
            </div>
            
            <div class="security-issues">
                <h4>Security Issues</h4>
                ${container.error ? 
                    `<div class="issue-item issue-critical">Error analyzing this container: ${container.error}</div>` :
                    generateContainerIssuesHtml(security_issues)
                }
            </div>
            
            ${recommendations.length > 0 ? `
                <div class="recommendations">
                    <h4>Recommendations</h4>
                    ${recommendations.map(rec => 
                        `<div class="recommendation-item">${rec}</div>`
                    ).join('')}
                </div>
            ` : ''}
        </div>
    `;
}

function generateContainerIssuesHtml(issues) {
    // Handle case where issues might be undefined or not properly structured
    if (!issues) {
        return '<div class="no-issues">❓ Unable to analyze security issues</div>';
    }
    
    const issuesList = [];
    
    // Safely check each property
    if (issues.running_as_root === true) {
        issuesList.push('🔴 Running as root user');
    }
    if (issues.privileged === true) {
        issuesList.push('🔴 Running in privileged mode');
    }
    if (issues.mounted_docker_socket === true) {
        issuesList.push('🔴 Docker socket mounted');
    }
    if (issues.exposed_sensitive_ports && Array.isArray(issues.exposed_sensitive_ports) && issues.exposed_sensitive_ports.length > 0) {
        issuesList.push(`🟡 Sensitive ports: ${issues.exposed_sensitive_ports.join(', ')}`);
    }
    if (issues.capabilities && issues.capabilities.dangerous_added && Array.isArray(issues.capabilities.dangerous_added) && issues.capabilities.dangerous_added.length > 0) {
        issuesList.push(`🟠 Dangerous capabilities: ${issues.capabilities.dangerous_added.join(', ')}`);
    }
    
    return issuesList.length > 0 ? 
        issuesList.map(issue => `<div class="issue-item">${issue}</div>`).join('') :
        '<div class="no-issues">✅ No security issues found</div>';
}

function generateRuleCategoryHtml(description, rules) {
    return `
        <div class="rule-category">
            <div class="rule-title">${description}</div>
            <ul class="rule-list">
                ${rules.map(rule => `<li>${rule}</li>`).join('')}
            </ul>
        </div>
    `;
}

function generateBestPracticeHtml(practice) {
    return `
        <div class="rule-category">
            <div class="rule-title">${practice.practice}</div>
            <div class="rule-description">${practice.description}</div>
        </div>
    `;
}

function getSecurityScoreHtml(score) {
    let className = 'score-danger';
    if (score >= 80) className = 'score-excellent';
    else if (score >= 60) className = 'score-good';
    else if (score >= 40) className = 'score-warning';
    
    return `<span class="security-score ${className}">${score}/100</span>`;
}

function showLoading(container) {
    container.innerHTML = `
        <div class="loading">
            <div class="spinner"></div>
            <p>Processing...</p>
        </div>
    `;
}

function showError(container, message) {
    container.innerHTML = `
        <div class="error">
            <p style="color: red;">❌ ${message}</p>
        </div>
    `;
}

function showDockerError(container, error, help) {
    container.innerHTML = `
        <div class="docker-error">
            <h3>🐳 Docker Not Available</h3>
            <div class="error-details">
                <p><strong>Error:</strong> ${error}</p>
                ${help ? `<p><strong>Help:</strong> ${help}</p>` : ''}
            </div>
            <div class="docker-help">
                <h4>📋 To test with real containers:</h4>
                <ol>
                    <li>Install Docker Desktop from <a href="https://www.docker.com/products/docker-desktop" target="_blank">docker.com</a></li>
                    <li>Start Docker Desktop</li>
                    <li>Run some test containers:</li>
                </ol>
                <div class="code-example">
                    <pre><code># Unsafe container - runs as root
docker run -d --name test-unsafe -p 2222:22 ubuntu:latest sleep 3600

# Dangerous container - privileged
docker run -d --name test-dangerous --privileged alpine sleep 3600

# Secure container - regular user
docker run -d --name test-secure --user 1000:1000 nginx:alpine</code></pre>
                </div>
                <p>Then refresh the page and try again!</p>
            </div>
        </div>
    `;
}

function readFileContent(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = (e) => resolve(e.target.result);
        reader.onerror = (e) => reject(e);
        reader.readAsText(file);
    });
}

// Export Functions
function exportDockerfileReport(format) {
    if (!window.lastDockerfileResults) {
        alert('No Dockerfile analysis results to export!');
        return;
    }
    
    const results = window.lastDockerfileResults;
    const timestamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
    
    if (format === 'json') {
        const dataStr = JSON.stringify(results, null, 2);
        downloadFile(`dockerfile-analysis-${timestamp}.json`, dataStr, 'application/json');
    } else if (format === 'html') {
        const htmlReport = generateHTMLReport(results, 'Dockerfile Analysis');
        downloadFile(`dockerfile-analysis-${timestamp}.html`, htmlReport, 'text/html');
    }
}

function exportContainerReport(format) {
    if (!window.lastContainerResults) {
        alert('No container analysis results to export!');
        return;
    }
    
    const results = window.lastContainerResults;
    const timestamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
    
    if (format === 'json') {
        const dataStr = JSON.stringify(results, null, 2);
        downloadFile(`container-analysis-${timestamp}.json`, dataStr, 'application/json');
    } else if (format === 'html') {
        const htmlReport = generateHTMLReport(results, 'Container Analysis');
        downloadFile(`container-analysis-${timestamp}.html`, htmlReport, 'text/html');
    }
}

function downloadFile(filename, content, contentType) {
    const blob = new Blob([content], { type: contentType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
}

function generateHTMLReport(results, title) {
    const timestamp = new Date().toLocaleString();
    
    return `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${title} Report</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        .container { max-width: 800px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 4px 12px rgba(0,0,0,0.1); }
        h1 { color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }
        h2 { color: #34495e; margin-top: 30px; }
        .summary { background: #ecf0f1; padding: 20px; border-radius: 8px; margin: 20px 0; }
        .score { font-size: 24px; font-weight: bold; padding: 10px 20px; border-radius: 20px; display: inline-block; }
        .score-excellent { background: #27ae60; color: white; }
        .score-good { background: #3498db; color: white; }
        .score-warning { background: #f39c12; color: white; }
        .score-danger { background: #e74c3c; color: white; }
        .issue { margin: 15px 0; padding: 15px; border-left: 4px solid #3498db; background: #f8f9fa; }
        .issue-critical { border-left-color: #e74c3c; background: #fdf2f2; }
        .issue-high { border-left-color: #f39c12; background: #fef9e7; }
        .issue-medium { border-left-color: #f1c40f; background: #fefbea; }
        .footer { margin-top: 40px; text-align: center; color: #7f8c8d; border-top: 1px solid #ecf0f1; padding-top: 20px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🐳 ${title} Report</h1>
        <p><strong>Generated:</strong> ${timestamp}</p>
        <p><strong>Tool:</strong> Docker Security Analyzer by Yaakov Zetz</p>
        
        ${generateReportContent(results, title)}
        
        <div class="footer">
            <p>🚀 Generated by Docker Security Analyzer</p>
            <p>Built by <strong>Yaakov Zetz</strong> | <a href="https://t.me/CyberSecurityCoding">Join our Telegram Channel</a></p>
        </div>
    </div>
</body>
</html>
    `;
}

function generateReportContent(results, title) {
    if (title === 'Dockerfile Analysis') {
        const scoreClass = results.security_score >= 80 ? 'excellent' : 
                          results.security_score >= 60 ? 'good' : 
                          results.security_score >= 40 ? 'warning' : 'danger';
        
        return `
            <div class="summary">
                <h2>Analysis Summary</h2>
                <p><strong>File:</strong> ${results.file_path}</p>
                <p><strong>Lines:</strong> ${results.total_lines}</p>
                <p><strong>Security Score:</strong> <span class="score score-${scoreClass}">${results.security_score}/100</span></p>
                <p><strong>Status:</strong> ${results.summary.status}</p>
            </div>
            
            <h2>Issues Summary</h2>
            <ul>
                <li>🔴 Critical: ${results.summary.critical}</li>
                <li>🟠 High: ${results.summary.high}</li>
                <li>🟡 Medium: ${results.summary.medium}</li>
            </ul>
            
            <h2>Detailed Issues</h2>
            ${results.issues.map(issue => `
                <div class="issue issue-${issue.severity}">
                    <h3>${issue.type} (${issue.severity})</h3>
                    <p><strong>Line ${issue.line}:</strong> ${issue.description}</p>
                    <p><strong>Recommendation:</strong> ${issue.recommendation}</p>
                </div>
            `).join('')}
        `;
    } else {
        return `
            <div class="summary">
                <h2>Container Analysis Summary</h2>
                <p><strong>Total Containers:</strong> ${results.total_containers}</p>
                <p><strong>Running as Root:</strong> ${results.summary?.running_as_root || 0}</p>
                <p><strong>Privileged Containers:</strong> ${results.summary?.privileged_containers || 0}</p>
                <p><strong>Docker Socket Mounted:</strong> ${results.summary?.mounted_docker_socket || 0}</p>
            </div>
            
            <h2>Container Details</h2>
            ${(results.containers || []).map(container => `
                <div class="issue">
                    <h3>🐳 ${container.name || 'Unknown'} (${container.id || 'Unknown'})</h3>
                    <p><strong>Image:</strong> ${container.image || 'Unknown'}</p>
                    <p><strong>Security Score:</strong> <span class="score score-${container.security_score >= 80 ? 'excellent' : container.security_score >= 60 ? 'good' : container.security_score >= 40 ? 'warning' : 'danger'}">${container.security_score || 0}/100</span></p>
                    <p><strong>Recommendations:</strong></p>
                    <ul>
                        ${(container.recommendations || []).map(rec => `<li>${rec}</li>`).join('')}
                    </ul>
                </div>
            `).join('')}
        `;
    }
}

// Initialize
document.addEventListener('DOMContentLoaded', function() {
    console.log('🐳 Docker Security Analyzer loaded!');
});