"""Forensic Evidence Protection System using a blockchain-style ledger.

Flask app with role-based access (admin / collector / police), SHA-256 evidence
hashing, a hash-linked block chain, digital signatures, smart-contract rules,
unauthorized-access logging and PDF report export.
"""

import os
import datetime
import hashlib
import json
from flask import Flask, request, render_template, redirect, url_for, flash, session, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import io
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter

app = Flask(__name__)
# Set SECRET_KEY in the environment for sessions that survive restarts.
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(32)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///blockchain.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
UPLOAD_FOLDER = 'uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

if os.path.exists('blockchain.db'):
    os.remove('blockchain.db')

db = SQLAlchemy(app)

# --- Blockchain Model ---
class BlockModel(db.Model):
    index = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.String(50), nullable=False)
    evidence_hash = db.Column(db.String(64), nullable=False)
    previous_hash = db.Column(db.String(64), nullable=False)
    nonce = db.Column(db.Integer, nullable=False)
    block_hash = db.Column(db.String(64), nullable=False)
    category = db.Column(db.String(50), nullable=False)
    uploader_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    uploader = db.relationship('User', backref='uploaded_blocks')
    digital_signature = db.Column(db.String(128), nullable=False)
    smart_contract = db.Column(db.Text, nullable=True)

# --- User Model ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False)

# --- Unauthorized Log Model ---
class UnauthorizedLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80))
    ip_address = db.Column(db.String(100))
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    status = db.Column(db.String(100))

# --- Decorators ---
def login_required(role=None):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                flash("Please log in first.", "warning")
                return redirect(url_for('login'))
            if role and session.get('role') != role:
                flash("Unauthorized access.", "danger")
                return redirect(url_for('unauthorized'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# --- Utility Functions ---
def generate_signature(data):
    return hashlib.sha512(data.encode()).hexdigest()

def compute_block_hash(timestamp, evidence_hash, previous_hash, nonce, category):
    payload = f"{timestamp}|{evidence_hash}|{previous_hash}|{nonce}|{category}"
    return hashlib.sha256(payload.encode()).hexdigest()

def is_chain_valid():
    """Re-compute every block hash and check each block links to the one before it."""
    previous_hash = '0'
    for block in BlockModel.query.order_by(BlockModel.index.asc()).all():
        expected = compute_block_hash(block.timestamp, block.evidence_hash,
                                      block.previous_hash, block.nonce, block.category)
        if block.previous_hash != previous_hash or block.block_hash != expected:
            return False
        previous_hash = block.block_hash
    return True

def flash_chain_status():
    if is_chain_valid():
        flash("Blockchain integrity verified: no tampering detected.", "success")
    else:
        flash("WARNING: blockchain integrity check failed - records may have been tampered with.", "danger")

def generate_smart_contract(evidence_hash, category, uploader):
    contract = {
        "rules": f"Evidence in category '{category}' must be accessed only by police and admin.",
        "uploader": uploader,
        "timestamp": str(datetime.datetime.utcnow()),
        "evidence_hash": evidence_hash
    }
    return json.dumps(contract, indent=2)

def verify_signature(evidence_hash, timestamp, digital_signature):
    expected_signature = generate_signature(evidence_hash + timestamp)
    return expected_signature == digital_signature

def get_total_evidence():
    return BlockModel.query.count()

def get_total_users():
    return User.query.filter(User.role != 'admin').count()

def get_evidence_count_by_category():
    from sqlalchemy import func
    results = db.session.query(BlockModel.category, func.count(BlockModel.category)).group_by(BlockModel.category).all()
    return {category: count for category, count in results}

def generate_pdf_report(blocks):
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    y = height - 40

    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(40, y, "Evidence Report")
    y -= 30

    pdf.setFont("Helvetica", 10)
    for block in blocks:
        if y < 60:
            pdf.showPage()
            y = height - 40
        pdf.drawString(40, y, f"Index: {block.index}, Category: {block.category}, Hash: {block.evidence_hash[:20]}...")
        y -= 15
        pdf.drawString(60, y, f"Uploader: {block.uploader.username}, Timestamp: {block.timestamp}")
        y -= 25

    pdf.save()
    buffer.seek(0)
    return buffer

# --- Routes ---
@app.route('/')
def home():
    return render_template('home.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role
            flash("Logged in successfully.", "success")
            return redirect(url_for('dashboard'))
        else:
            log = UnauthorizedLog(username=username, ip_address=request.remote_addr, status='Unauthorized Attempt')
            db.session.add(log)
            db.session.commit()
            flash("Invalid credentials.", "danger")
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = request.form['role']
        if role not in ('collector', 'police'):
            flash('Invalid role selected.', 'danger')
            return render_template('register.html')
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('Username already exists.', 'warning')
        else:
            hashed_password = generate_password_hash(password)
            user = User(username=username, password=hashed_password, role=role)
            db.session.add(user)
            db.session.commit()
            flash('User registered successfully.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/dashboard')
@login_required()
def dashboard():
    role = session.get('role')
    total_evidence = get_total_evidence()
    total_users = get_total_users()
    category_counts = get_evidence_count_by_category()

    if role == 'admin':
        return render_template('admin_dashboard.html', total_evidence=total_evidence, total_users=total_users, category_counts=category_counts)
    elif role == 'collector':
        return render_template('collector_dashboard.html', total_evidence=total_evidence, total_users=total_users, category_counts=category_counts)
    elif role == 'police':
        return render_template('police_dashboard.html', total_evidence=total_evidence, total_users=total_users, category_counts=category_counts)
    return "Unknown role"

@app.route('/unauthorized')
def unauthorized():
    return render_template('unauthorized.html')

@app.route('/logout')
@login_required()
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for('login'))

@app.route('/admin/unauthorized-logs')
@login_required(role='admin')
def view_unauthorized_logs():
    logs = UnauthorizedLog.query.order_by(UnauthorizedLog.timestamp.desc()).all()
    return render_template('unauthorized_logs.html', logs=logs)

@app.route('/upload-evidence', methods=['GET', 'POST'])
@login_required(role='collector')
def upload_evidence():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file part', 'warning')
            return redirect(request.url)
        file = request.files['file']
        if file.filename == '':
            flash('No selected file', 'warning')
            return redirect(request.url)

        filename = secure_filename(file.filename)
        if not filename:
            flash('Invalid file name', 'warning')
            return redirect(request.url)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)

        category = request.form['category']

        with open(file_path, 'rb') as f:
            content = f.read()
            file_hash = hashlib.sha256(content).hexdigest()

        previous_block = BlockModel.query.order_by(BlockModel.index.desc()).first()
        previous_hash = previous_block.block_hash if previous_block else '0'

        timestamp = str(datetime.datetime.utcnow())
        digital_signature = generate_signature(file_hash + timestamp)
        smart_contract = generate_smart_contract(file_hash, category, session.get('username'))

        new_block = BlockModel(
            timestamp=timestamp,
            evidence_hash=file_hash,
            previous_hash=previous_hash,
            nonce=0,
            block_hash=compute_block_hash(timestamp, file_hash, previous_hash, 0, category),
            category=category,
            uploader_id=session.get('user_id'),
            digital_signature=digital_signature,
            smart_contract=smart_contract
        )

        db.session.add(new_block)
        db.session.commit()
        flash('Evidence uploaded and recorded in blockchain.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('upload_evidence.html')

@app.route('/my-evidence')
@login_required(role='collector')
def my_evidence():
    my_blocks = BlockModel.query.filter_by(uploader_id=session.get('user_id')).order_by(BlockModel.index.asc()).all()
    return render_template('my_evidence.html', blocks=my_blocks)

@app.route('/view-evidence')
@login_required(role='police')
def view_evidence():
    flash_chain_status()
    blocks = BlockModel.query.order_by(BlockModel.index.asc()).all()
    return render_template('view_evidence.html', blocks=blocks, verify_signature=verify_signature)

@app.route('/admin/all-evidence')
@login_required(role='admin')
def admin_all_evidence():
    flash_chain_status()
    category = request.args.get('category')
    if category:
        blocks = BlockModel.query.filter_by(category=category).order_by(BlockModel.index.asc()).all()
    else:
        blocks = BlockModel.query.order_by(BlockModel.index.asc()).all()
    return render_template('admin_all_evidence.html', blocks=blocks, selected_category=category, verify_signature=verify_signature)

@app.route('/download-pdf-report')
@login_required(role='admin')
def download_pdf_report():
    category = request.args.get('category')
    if category:
        blocks = BlockModel.query.filter_by(category=category).order_by(BlockModel.index.asc()).all()
    else:
        blocks = BlockModel.query.order_by(BlockModel.index.asc()).all()

    pdf_buffer = generate_pdf_report(blocks)
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name='evidence_report.pdf',
        mimetype='application/pdf'
    )

if __name__ == '__main__':
    with app.app_context():
        db.create_all()

        if not User.query.filter_by(username='admin').first():
            admin_user = User(username='admin', password=generate_password_hash('admin123'), role='admin')
            db.session.add(admin_user)

        if not User.query.filter_by(username='collector1').first():
            collector_user = User(username='collector1', password=generate_password_hash('collector123'), role='collector')
            db.session.add(collector_user)

        if not User.query.filter_by(username='police1').first():
            police_user = User(username='police1', password=generate_password_hash('police123'), role='police')
            db.session.add(police_user)

        db.session.commit()

    # Debug mode is off by default; enable locally with FLASK_DEBUG=1.
    app.run(debug=os.environ.get('FLASK_DEBUG') == '1')
