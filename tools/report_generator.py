import json
import os
from datetime import datetime
from jinja2 import Template
import base64

class ReportGenerator:
    """Security report generator"""
    
    def __init__(self):
        self.report_templates = {
            'html': self.get_html_template(),
            'json': self.get_json_template()
        }
    
    def generate(self, report_type='full', data=None):
        """Generate security report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if report_type == 'json':
            return self.generate_json_report(data, timestamp)
        elif report_type == 'html':
            return self.generate_html_report(data, timestamp)
        else:
            # Generate full report with both formats
            json_report = self.generate_json_report(data, timestamp)
            html_report = self.generate_html_report(data, timestamp)
            
            return {
                'json_report': json_report,
                'html_report': html_report,
                'timestamp': timestamp
            }
    
    def generate_json_report(self, data=None, timestamp=None):
        """Generate JSON report"""
        if timestamp is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if data is None:
            data = self.collect_default_data()
        
        report = {
            'report_metadata': {
                'generated_at': datetime.now().isoformat(),
                'report_type': 'security_assessment',
                'version': '1.0'
            },
            'data': data
        }
        
        # Save to file
        os.makedirs('reports', exist_ok=True)
        output_file = f'reports/security_report_{timestamp}.json'
        
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        return output_file
    
    def generate_html_report(self, data=None, timestamp=None):
        """Generate HTML report"""
        if timestamp is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if data is None:
            data = self.collect_default_data()
        
        # Prepare template data
        template_data = {
            'title': 'Security Assessment Report',
            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'data': data,
            'timestamp': timestamp
        }
        
        # Render HTML template
        template = Template(self.report_templates['html'])
        html_content = template.render(**template_data)
        
        # Save to file
        os.makedirs('reports', exist_ok=True)
        output_file = f'reports/security_report_{timestamp}.html'
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return output_file
    
    def collect_default_data(self):
        """Collect default data for report"""
        return {
            'executive_summary': {
                'assessment_date': datetime.now().strftime('%Y-%m-%d'),
                'target': 'localhost',
                'findings_summary': 'Assessment completed successfully'
            },
            'findings': [],
            'recommendations': []
        }
    
    def get_html_template(self):
        """Get HTML report template"""
        return '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }}</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: #f4f4f4;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        .header {
            text-align: center;
            border-bottom: 3px solid #333;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }
        .header h1 {
            color: #333;
            margin: 0;
        }
        .section {
            margin-bottom: 30px;
        }
        .section h2 {
            color: #444;
            border-bottom: 2px solid #ddd;
            padding-bottom: 10px;
        }
        .section h3 {
            color: #666;
        }
        .finding {
            background: #f9f9f9;
            border-left: 4px solid #007cba;
            padding: 15px;
            margin-bottom: 15px;
        }
        .finding.high {
            border-left-color: #d32f2f;
        }
        .finding.medium {
            border-left-color: #f57c00;
        }
        .finding.low {
            border-left-color: #388e3c;
        }
        .recommendation {
            background: #e8f5e8;
            border-left: 4px solid #4caf50;
            padding: 15px;
            margin-bottom: 15px;
        }
        .metadata {
            background: #f5f5f5;
            padding: 15px;
            border-radius: 5px;
            font-size: 14px;
            color: #666;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 20px;
        }
        th, td {
            border: 1px solid #ddd;
            padding: 12px;
            text-align: left;
        }
        th {
            background-color: #f2f2f2;
            font-weight: bold;
        }
        .severity-high { color: #d32f2f; font-weight: bold; }
        .severity-medium { color: #f57c00; font-weight: bold; }
        .severity-low { color: #388e3c; font-weight: bold; }
        .code {
            background-color: #f5f5f5;
            border: 1px solid #ddd;
            border-radius: 4px;
            padding: 10px;
            font-family: 'Courier New', monospace;
            font-size: 14px;
            overflow-x: auto;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{{ title }}</h1>
            <p>Generated on: {{ generated_at }}</p>
        </div>

        <div class="section">
            <h2>Executive Summary</h2>
            {% if data.executive_summary %}
                <div class="metadata">
                    <p><strong>Target:</strong> {{ data.executive_summary.get('target', 'N/A') }}</p>
                    <p><strong>Assessment Date:</strong> {{ data.executive_summary.get('assessment_date', 'N/A') }}</p>
                    <p><strong>Duration:</strong> {{ data.executive_summary.get('duration', 'N/A') }}</p>
                    <p><strong>Status:</strong> {{ data.executive_summary.get('status', 'N/A') }}</p>
                </div>
                
                {% if data.executive_summary.get('findings') %}
                <h3>Findings Summary</h3>
                <table>
                    <tr>
                        <th>Finding Type</th>
                        <th>Count</th>
                    </tr>
                    {% for finding_type, count in data.executive_summary.findings.items() %}
                    <tr>
                        <td>{{ finding_type.replace('_', ' ').title() }}</td>
                        <td>{{ count }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% endif %}
            {% else %}
                <p>No executive summary available.</p>
            {% endif %}
        </div>

        {% if data.get('pipeline_results') %}
        <div class="section">
            <h2>Detailed Findings</h2>
            
            {% set results = data.pipeline_results.get('results', {}) %}
            
            {% if results.get('port_scan') %}
            <h3>Port Scan Results</h3>
            {% set port_scan = results.port_scan %}
            <p><strong>Target:</strong> {{ port_scan.get('target', 'N/A') }}</p>
            <p><strong>Total Ports Scanned:</strong> {{ port_scan.get('total_ports', 0) }}</p>
            
            {% if port_scan.get('open_ports') %}
            <h4>Open Ports</h4>
            <table>
                <tr>
                    <th>Port</th>
                    <th>Service</th>
                    <th>Status</th>
                </tr>
                {% for port in port_scan.open_ports %}
                <tr>
                    <td>{{ port.port }}</td>
                    <td>{{ port.get('service', 'Unknown') }}</td>
                    <td>{{ port.status }}</td>
                </tr>
                {% endfor %}
            </table>
            {% endif %}
            {% endif %}

            {% if results.get('web_fuzz') %}
            <h3>Web Fuzzing Results</h3>
            {% for service, fuzz_results in results.web_fuzz.items() %}
                {% if fuzz_results.get('url') %}
                <h4>{{ fuzz_results.url }}</h4>
                
                {% if fuzz_results.get('directories', {}).get('found_urls') %}
                <h5>Discovered Directories</h5>
                <table>
                    <tr>
                        <th>URL</th>
                        <th>Status Code</th>
                        <th>Content Length</th>
                    </tr>
                    {% for finding in fuzz_results.directories.found_urls %}
                    <tr>
                        <td>{{ finding.url }}</td>
                        <td>{{ finding.status_code }}</td>
                        <td>{{ finding.content_length }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% endif %}
                
                {% if fuzz_results.get('files', {}).get('found_urls') %}
                <h5>Discovered Files</h5>
                <table>
                    <tr>
                        <th>URL</th>
                        <th>Status Code</th>
                        <th>Content Length</th>
                    </tr>
                    {% for finding in fuzz_results.files.found_urls %}
                    <tr>
                        <td>{{ finding.url }}</td>
                        <td>{{ finding.status_code }}</td>
                        <td>{{ finding.content_length }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% endif %}
                {% endif %}
            {% endfor %}
            {% endif %}

            {% if results.get('log_analysis') %}
            <h3>Log Analysis Results</h3>
            {% for log_name, log_results in results.log_analysis.items() %}
                {% if log_results.get('alerts') %}
                <h4>{{ log_name }} - Security Alerts</h4>
                {% for alert in log_results.alerts %}
                <div class="finding {{ alert.get('severity', 'medium').lower() }}">
                    <h5>{{ alert.get('type', 'Security Alert') }}</h5>
                    <p><strong>Severity:</strong> <span class="severity-{{ alert.get('severity', 'medium').lower() }}">{{ alert.get('severity', 'Medium') }}</span></p>
                    <p><strong>Description:</strong> {{ alert.get('description', 'N/A') }}</p>
                    {% if alert.get('count') %}
                    <p><strong>Occurrences:</strong> {{ alert.count }}</p>
                    {% endif %}
                </div>
                {% endfor %}
                {% endif %}
            {% endfor %}
            {% endif %}
        </div>
        {% endif %}

        {% if data.get('recommendations') %}
        <div class="section">
            <h2>Recommendations</h2>
            {% for rec in data.recommendations %}
            <div class="recommendation">
                <h4>{{ rec.get('finding', 'Security Recommendation') }}</h4>
                <p><strong>Category:</strong> {{ rec.get('category', 'General') }}</p>
                <p><strong>Priority:</strong> <span class="severity-{{ rec.get('priority', 'medium').lower() }}">{{ rec.get('priority', 'Medium') }}</span></p>
                <p><strong>Recommendation:</strong> {{ rec.get('recommendation', 'N/A') }}</p>
            </div>
            {% endfor %}
        </div>
        {% endif %}

        <div class="section">
            <h2>Report Metadata</h2>
            <div class="metadata">
                <p><strong>Report Generated:</strong> {{ generated_at }}</p>
                <p><strong>Report ID:</strong> {{ timestamp }}</p>
                <p><strong>Tool:</strong> Ethical Hacking Laboratory</p>
                <p><strong>Version:</strong> 1.0</p>
            </div>
        </div>
    </div>
</body>
</html>
        '''
    
    def get_json_template(self):
        """Get JSON report template structure"""
        return {
            "report_metadata": {
                "generated_at": "",
                "report_type": "security_assessment",
                "version": "1.0"
            },
            "executive_summary": {
                "target": "",
                "assessment_date": "",
                "findings_summary": ""
            },
            "findings": [],
            "recommendations": [],
            "technical_details": {}
        }
    
    def generate_pdf_report(self, data=None, timestamp=None):
        """Generate PDF report (requires additional libraries)"""
        # This would require libraries like reportlab or weasyprint
        # For now, we'll create a placeholder
        
        if timestamp is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        output_file = f'reports/security_report_{timestamp}.pdf'
        
        # Create a simple text file as placeholder
        with open(output_file.replace('.pdf', '.txt'), 'w') as f:
            f.write("PDF Report Generation\n")
            f.write("===================\n\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("Note: PDF generation requires additional libraries.\n")
            f.write("Use HTML report for formatted output.\n")
        
        return output_file.replace('.pdf', '.txt')
    
    def create_dashboard_data(self, data):
        """Create data for dashboard visualization"""
        dashboard = {
            'summary_stats': {
                'total_scans': 1,
                'open_ports': 0,
                'vulnerabilities': 0,
                'alerts': 0
            },
            'charts': {
                'port_distribution': {},
                'severity_breakdown': {},
                'timeline': []
            }
        }
        
        # Extract stats from data
        if isinstance(data, dict):
            # Port scan stats
            if 'port_scan' in data:
                port_scan = data['port_scan']
                if 'open_ports' in port_scan:
                    dashboard['summary_stats']['open_ports'] = len(port_scan['open_ports'])
            
            # Log analysis stats
            if 'log_analysis' in data:
                for log_results in data['log_analysis'].values():
                    if isinstance(log_results, dict) and 'alerts' in log_results:
                        dashboard['summary_stats']['alerts'] += len(log_results['alerts'])
        
        return dashboard