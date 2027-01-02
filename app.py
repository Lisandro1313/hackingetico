from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import logging
import os
import secrets
from datetime import datetime
import json

# Import our security tools
from tools.port_scanner import PortScanner
from tools.password_checker import PasswordChecker
from tools.secret_hunter import SecretHunter
from tools.web_fuzzer import WebFuzzer
from tools.log_analyzer import LogAnalyzer
from tools.automation_pipeline import AutomationPipeline
from tools.report_generator import ReportGenerator

# Import vulnerable app
from vulnerable_app.vulnerable_routes import vulnerable_bp

app = Flask(__name__, template_folder='app/templates')
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)

# Register vulnerable app blueprint
app.register_blueprint(vulnerable_bp, url_prefix='/vulnerable')

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/app.log'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)

# Initialize database
def init_db():
    """Initialize the database"""
    os.makedirs('logs', exist_ok=True)
    os.makedirs('reports', exist_ok=True)
    
    conn = sqlite3.connect('hacking_lab.db')
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create scan_results table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            target TEXT NOT NULL,
            results TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    conn.commit()
    conn.close()

@app.route('/')
def index():
    """Main dashboard"""
    return render_template('index.html')

@app.route('/tools')
def tools():
    """Tools page"""
    return render_template('tools.html')

@app.route('/scanner')
def scanner():
    """Port scanner page"""
    return render_template('scanner.html')

@app.route('/api/scan', methods=['POST'])
def api_scan():
    """API endpoint for port scanning"""
    try:
        data = request.get_json()
        target = data.get('target', 'localhost')
        ports = data.get('ports', '1-1000')
        
        scanner = PortScanner()
        results = scanner.scan(target, ports)
        
        # Save results to database
        conn = sqlite3.connect('hacking_lab.db')
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO scan_results (scan_type, target, results) VALUES (?, ?, ?)",
            ('port_scan', target, json.dumps(results))
        )
        conn.commit()
        conn.close()
        
        logger.info(f"Port scan completed for {target}")
        return jsonify({'success': True, 'results': results})
        
    except Exception as e:
        logger.error(f"Port scan error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/password-checker')
def password_checker():
    """Password strength checker page"""
    return render_template('password_checker.html')

@app.route('/api/check-password', methods=['POST'])
def api_check_password():
    """API endpoint for password checking"""
    try:
        data = request.get_json()
        password = data.get('password', '')
        
        checker = PasswordChecker()
        results = checker.check_strength(password)
        
        return jsonify({'success': True, 'results': results})
        
    except Exception as e:
        logger.error(f"Password check error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/secret-hunter')
def secret_hunter():
    """Secret hunter page"""
    return render_template('secret_hunter.html')

@app.route('/api/hunt-secrets', methods=['POST'])
def api_hunt_secrets():
    """API endpoint for secret hunting"""
    try:
        data = request.get_json()
        path = data.get('path', '.')
        
        hunter = SecretHunter()
        results = hunter.hunt(path)
        
        return jsonify({'success': True, 'results': results})
        
    except Exception as e:
        logger.error(f"Secret hunting error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/fuzzer')
def fuzzer():
    """Web fuzzer page"""
    return render_template('fuzzer.html')

@app.route('/api/fuzz', methods=['POST'])
def api_fuzz():
    """API endpoint for web fuzzing"""
    try:
        data = request.get_json()
        target_url = data.get('url', '')
        wordlist = data.get('wordlist', 'common')
        
        fuzzer = WebFuzzer()
        results = fuzzer.fuzz(target_url, wordlist)
        
        return jsonify({'success': True, 'results': results})
        
    except Exception as e:
        logger.error(f"Web fuzzing error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/log-analyzer')
def log_analyzer():
    """Log analyzer page"""
    return render_template('log_analyzer.html')

@app.route('/api/analyze-logs', methods=['POST'])
def api_analyze_logs():
    """API endpoint for log analysis"""
    try:
        data = request.get_json()
        log_file = data.get('log_file', 'logs/app.log')
        
        analyzer = LogAnalyzer()
        results = analyzer.analyze(log_file)
        
        return jsonify({'success': True, 'results': results})
        
    except Exception as e:
        logger.error(f"Log analysis error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/automation')
def automation():
    """Automation pipeline page"""
    return render_template('automation.html')

@app.route('/api/run-pipeline', methods=['POST'])
def api_run_pipeline():
    """API endpoint for running automation pipeline"""
    try:
        data = request.get_json()
        target = data.get('target', 'localhost')
        
        pipeline = AutomationPipeline()
        results = pipeline.run(target)
        
        return jsonify({'success': True, 'results': results})
        
    except Exception as e:
        logger.error(f"Pipeline error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/reports')
def reports():
    """Reports page"""
    return render_template('reports.html')

@app.route('/api/generate-report', methods=['POST'])
def api_generate_report():
    """API endpoint for report generation"""
    try:
        data = request.get_json()
        report_type = data.get('type', 'full')
        
        generator = ReportGenerator()
        report_path = generator.generate(report_type)
        
        return jsonify({'success': True, 'report_path': report_path})
        
    except Exception as e:
        logger.error(f"Report generation error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/about')
def about():
    """About page"""
    return render_template('about.html')

if __name__ == '__main__':
    init_db()
    # Intentionally vulnerable app: only reachable from this machine unless HOST says otherwise.
    app.run(host=os.environ.get('HOST', '127.0.0.1'), port=5000)
