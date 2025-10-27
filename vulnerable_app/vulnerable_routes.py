from flask import Blueprint, render_template, request, jsonify, session, redirect, url_for, flash
import sqlite3
import os
import hashlib

vulnerable_bp = Blueprint('vulnerable', __name__)

# Initialize vulnerable database
def init_vulnerable_db():
    """Initialize vulnerable database with sample data"""
    os.makedirs('vulnerable_app', exist_ok=True)
    conn = sqlite3.connect('vulnerable_app/vulnerable.db')
    cursor = conn.cursor()
    
    # Create vulnerable users table (SQL injection vulnerable)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vulnerable_users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    ''')
    
    # Create comments table (XSS vulnerable)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY,
            author TEXT,
            content TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Insert sample data
    cursor.execute("INSERT OR IGNORE INTO vulnerable_users (id, username, password, email, role) VALUES (1, 'admin', 'admin123', 'admin@example.com', 'admin')")
    cursor.execute("INSERT OR IGNORE INTO vulnerable_users (id, username, password, email, role) VALUES (2, 'user', 'password', 'user@example.com', 'user')")
    cursor.execute("INSERT OR IGNORE INTO vulnerable_users (id, username, password, email, role) VALUES (3, 'test', 'test123', 'test@example.com', 'user')")
    
    conn.commit()
    conn.close()

@vulnerable_bp.route('/')
def index():
    """Vulnerable app main page"""
    return render_template('vulnerable/index.html')

@vulnerable_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Vulnerable login (SQL Injection)"""
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        
        # VULNERABLE: Direct SQL query without parameterization
        conn = sqlite3.connect('vulnerable_app/vulnerable.db')
        cursor = conn.cursor()
        
        # This is intentionally vulnerable to SQL injection
        query = f"SELECT * FROM vulnerable_users WHERE username = '{username}' AND password = '{password}'"
        
        try:
            cursor.execute(query)
            user = cursor.fetchone()
            conn.close()
            
            if user:
                session['user_id'] = user[0]
                session['username'] = user[1]
                session['role'] = user[4]
                flash('Login successful!', 'success')
                return redirect(url_for('vulnerable.dashboard'))
            else:
                flash('Invalid credentials!', 'error')
                
        except sqlite3.Error as e:
            conn.close()
            flash(f'Database error: {str(e)}', 'error')
    
    return render_template('vulnerable/login.html')

@vulnerable_bp.route('/dashboard')
def dashboard():
    """User dashboard"""
    if 'user_id' not in session:
        return redirect(url_for('vulnerable.login'))
    
    return render_template('vulnerable/dashboard.html')

@vulnerable_bp.route('/profile')
def profile():
    """User profile with file inclusion vulnerability"""
    if 'user_id' not in session:
        return redirect(url_for('vulnerable.login'))
    
    # VULNERABLE: Local File Inclusion
    page = request.args.get('page', 'profile')
    
    try:
        # This allows directory traversal
        with open(f'vulnerable_app/pages/{page}.txt', 'r') as f:
            content = f.read()
    except:
        content = "Default profile content"
    
    return render_template('vulnerable/profile.html', content=content)

@vulnerable_bp.route('/search')
def search():
    """Search with XSS vulnerability"""
    query = request.args.get('q', '')
    
    # VULNERABLE: XSS - query is not escaped
    results = []
    
    if query:
        conn = sqlite3.connect('vulnerable_app/vulnerable.db')
        cursor = conn.cursor()
        
        # Search in users (also vulnerable to SQL injection)
        try:
            search_query = f"SELECT username, email FROM vulnerable_users WHERE username LIKE '%{query}%' OR email LIKE '%{query}%'"
            cursor.execute(search_query)
            results = cursor.fetchall()
        except:
            results = []
        
        conn.close()
    
    return render_template('vulnerable/search.html', query=query, results=results)

@vulnerable_bp.route('/comments', methods=['GET', 'POST'])
def comments():
    """Comments section with XSS vulnerability"""
    if request.method == 'POST':
        author = request.form.get('author', 'Anonymous')
        content = request.form.get('content', '')
        
        # VULNERABLE: No input sanitization
        conn = sqlite3.connect('vulnerable_app/vulnerable.db')
        cursor = conn.cursor()
        cursor.execute("INSERT INTO comments (author, content) VALUES (?, ?)", (author, content))
        conn.commit()
        conn.close()
        
        flash('Comment added!', 'success')
    
    # Get all comments
    conn = sqlite3.connect('vulnerable_app/vulnerable.db')
    cursor = conn.cursor()
    cursor.execute("SELECT author, content, created_at FROM comments ORDER BY created_at DESC")
    comments = cursor.fetchall()
    conn.close()
    
    return render_template('vulnerable/comments.html', comments=comments)

@vulnerable_bp.route('/admin')
def admin():
    """Admin panel with authorization bypass"""
    # VULNERABLE: Weak authorization check
    if session.get('role') != 'admin':
        # But we can bypass this by manipulating session or using admin=1 parameter
        if request.args.get('admin') == '1':
            session['role'] = 'admin'
        else:
            flash('Access denied!', 'error')
            return redirect(url_for('vulnerable.dashboard'))
    
    # Get all users
    conn = sqlite3.connect('vulnerable_app/vulnerable.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role FROM vulnerable_users")
    users = cursor.fetchall()
    conn.close()
    
    return render_template('vulnerable/admin.html', users=users)

@vulnerable_bp.route('/api/user/<user_id>')
def api_user(user_id):
    """API endpoint with IDOR vulnerability"""
    # VULNERABLE: Insecure Direct Object Reference
    # No authorization check - any user can access any user's data
    
    conn = sqlite3.connect('vulnerable_app/vulnerable.db')
    cursor = conn.cursor()
    cursor.execute("SELECT username, email, role FROM vulnerable_users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()
    
    if user:
        return jsonify({
            'username': user[0],
            'email': user[1],
            'role': user[2]
        })
    else:
        return jsonify({'error': 'User not found'}), 404

@vulnerable_bp.route('/upload', methods=['GET', 'POST'])
def upload():
    """File upload with vulnerabilities"""
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected!', 'error')
            return redirect(request.url)
        
        file = request.files['file']
        if file.filename == '':
            flash('No file selected!', 'error')
            return redirect(request.url)
        
        # VULNERABLE: No file type validation, path traversal possible
        filename = file.filename
        
        # Create uploads directory
        os.makedirs('vulnerable_app/uploads', exist_ok=True)
        
        # Save file (vulnerable to path traversal)
        file_path = os.path.join('vulnerable_app/uploads', filename)
        file.save(file_path)
        
        flash(f'File {filename} uploaded successfully!', 'success')
    
    # List uploaded files
    upload_dir = 'vulnerable_app/uploads'
    files = []
    if os.path.exists(upload_dir):
        files = os.listdir(upload_dir)
    
    return render_template('vulnerable/upload.html', files=files)

@vulnerable_bp.route('/logout')
def logout():
    """Logout"""
    session.clear()
    flash('Logged out successfully!', 'success')
    return redirect(url_for('vulnerable.index'))

# Initialize vulnerable database when blueprint is imported
init_vulnerable_db()