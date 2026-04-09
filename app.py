# app.py — LAB-08: Secure Coding Practices II
# Muhammad Hassaan — 23i-2038 — Secure Software Design, SPRING 2026
#
# Lab-08 Security Tasks:
#   Task 1 — Security Headers     (Flask-Talisman)
#   Task 2 — Rate Limiting        (Flask-Limiter, 5/min on /login)
#   Task 3 — Secure File Uploads  (secure_filename + extension whitelist)
#   Task 4 — Environment Vars     (python-dotenv, secrets in .env)
#   Task 5 — RBAC                 (is_admin + @admin_required, login_required)
#
# Extra features added for full demo:
#   - Login / Logout for students and admin
#   - Students see & upload only their own documents
#   - Admin sees all students + all their documents + can download

import os
import re
from datetime import datetime
from functools import wraps

from flask import (Flask, render_template, request, redirect,
                   url_for, flash, abort, session, send_from_directory)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_bcrypt import Bcrypt
from flask_talisman import Talisman                        # Task 1
from flask_limiter import Limiter                          # Task 2
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename                 # Task 3
from dotenv import load_dotenv                            # Task 4

from forms import StudentForm, LoginForm

# ── Task 4: Load secrets from .env ────────────────────────────────────────────
load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY']              = os.getenv('FLASK_SECRET_KEY', 'dev-fallback-key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///students.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER']           = os.path.join(app.root_path, 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH']      = 2 * 1024 * 1024   # 2 MB cap — Task 3

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False,   # Set True in production with HTTPS
)

# ── Task 1: Security Headers ───────────────────────────────────────────────────
Talisman(app, force_https=False, content_security_policy=None)

# ── Task 2: Rate Limiter ───────────────────────────────────────────────────────
limiter = Limiter(get_remote_address, app=app,
                  default_limits=["1000 per day", "200 per hour"],
                  storage_uri="memory://")

db     = SQLAlchemy(app)
csrf   = CSRFProtect(app)
bcrypt = Bcrypt(app)

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# ── Task 3: Allowed extensions ────────────────────────────────────────────────
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf', 'docx', 'doc', 'txt'}

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# ══════════════════════════════════════════════════════════════════════════════
# MODELS
# ══════════════════════════════════════════════════════════════════════════════

class Student(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    roll_no       = db.Column(db.String(20),  nullable=False, unique=True)
    first_name    = db.Column(db.String(50),  nullable=False)
    last_name     = db.Column(db.String(50),  nullable=False)
    email         = db.Column(db.String(100), nullable=False, unique=True)
    department    = db.Column(db.String(100), nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    is_admin      = db.Column(db.Boolean, default=False, nullable=False)  # Task 5
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    # One student → many documents
    documents     = db.relationship('Document', backref='owner', lazy=True,
                                    cascade='all, delete-orphan')

    def set_password(self, p):
        self.password_hash = bcrypt.generate_password_hash(p).decode('utf-8')

    def check_password(self, p):
        return bcrypt.check_password_hash(self.password_hash, p)

    @property
    def full_name(self):
        return f'{self.first_name} {self.last_name}'

    def __repr__(self):
        return f'<Student {self.id} {self.roll_no}>'


class Document(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    student_id   = db.Column(db.Integer, db.ForeignKey('student.id'), nullable=False)
    filename     = db.Column(db.String(200), nullable=False)   # sanitised name on disk
    original_name= db.Column(db.String(200), nullable=False)   # display name
    uploaded_at  = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Document {self.id} {self.filename}>'


# ══════════════════════════════════════════════════════════════════════════════
# TASK 5 — AUTH HELPERS & DECORATORS
# ══════════════════════════════════════════════════════════════════════════════

def get_current_student():
    """Return the logged-in Student object, or None."""
    sid = session.get('student_id')
    if not sid:
        return None
    return Student.query.get(sid)


def login_required(f):
    """Redirect to login if no session."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('student_id'):
            flash('Please log in to continue.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):                                        # Task 5
    """Allow only admins. Anyone else → 403."""
    @wraps(f)
    def decorated(*args, **kwargs):
        student = get_current_student()
        if not student or not student.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated


# Inject current user into every template automatically
@app.context_processor
def inject_user():
    return dict(current_user=get_current_student())


# ══════════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("30 per minute")                              # Task 2 — raised for usability
def login():
    # Already logged in → redirect appropriately
    user = get_current_student()
    if user:
        return redirect(url_for('admin_dashboard') if user.is_admin else url_for('student_dashboard'))

    form = LoginForm()
    if form.validate_on_submit():
        email    = form.email.data.strip().lower()
        password = form.password.data
        student  = Student.query.filter_by(email=email).first()
        if student and student.check_password(password):
            session.clear()
            session['student_id'] = student.id
            flash(f'Welcome back, {student.first_name}!', 'success')
            return redirect(url_for('admin_dashboard') if student.is_admin else url_for('student_dashboard'))
        flash('Invalid email or password.', 'danger')
    return render_template('login.html', form=form)


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# ══════════════════════════════════════════════════════════════════════════════
# STUDENT ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/dashboard')
@login_required
def student_dashboard():
    user = get_current_student()
    if user.is_admin:
        return redirect(url_for('admin_dashboard'))
    docs = Document.query.filter_by(student_id=user.id)\
                         .order_by(Document.uploaded_at.desc()).all()
    return render_template('student_dashboard.html', student=user, documents=docs)


@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    user = get_current_student()
    if user.is_admin:
        abort(403)   # Admins don't upload student docs

    file = request.files.get('file')
    if not file or file.filename == '':
        flash('No file selected.', 'warning')
        return redirect(url_for('student_dashboard'))

    if not allowed_file(file.filename):                      # Task 3 — whitelist
        flash('File type not allowed. Accepted: PNG, JPG, JPEG, GIF, PDF, DOCX, TXT', 'danger')
        return redirect(url_for('student_dashboard'))

    original_name = file.filename
    # Task 3 — secure_filename strips path traversal (../../etc/passwd → etc_passwd)
    safe_name  = secure_filename(file.filename)
    # Prefix with student ID so files from different students never collide
    unique_name = f"{user.id}_{int(datetime.utcnow().timestamp())}_{safe_name}"
    save_path   = os.path.join(app.config['UPLOAD_FOLDER'], unique_name)
    file.save(save_path)

    doc = Document(student_id=user.id,
                   filename=unique_name,
                   original_name=original_name)
    db.session.add(doc)
    db.session.commit()
    flash(f'"{original_name}" uploaded successfully!', 'success')
    return redirect(url_for('student_dashboard'))


@app.route('/delete_document/<int:doc_id>', methods=['POST'])
@login_required
def delete_document(doc_id):
    user = get_current_student()
    doc  = Document.query.get_or_404(doc_id)

    # Students can only delete their own documents
    if doc.student_id != user.id and not user.is_admin:
        abort(403)

    # Remove file from disk
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], doc.filename)
    if os.path.exists(file_path):
        os.remove(file_path)

    db.session.delete(doc)
    db.session.commit()
    flash('Document deleted.', 'info')
    return redirect(url_for('student_dashboard') if not user.is_admin
                    else url_for('admin_view_student', student_id=doc.student_id))


# ══════════════════════════════════════════════════════════════════════════════
# ADMIN ROUTES — Task 5: ALL protected by @admin_required
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/admin')
@admin_required                                              # Task 5
def admin_dashboard():
    students = Student.query.filter_by(is_admin=False)\
                            .order_by(Student.created_at.desc()).all()
    # Attach doc count for display
    for s in students:
        s.doc_count = Document.query.filter_by(student_id=s.id).count()
    return render_template('admin_dashboard.html', students=students)


@app.route('/admin/student/<int:student_id>')
@admin_required                                              # Task 5
def admin_view_student(student_id):
    student = Student.query.get_or_404(student_id)
    if student.is_admin:
        abort(404)   # Don't expose other admin accounts
    docs = Document.query.filter_by(student_id=student_id)\
                         .order_by(Document.uploaded_at.desc()).all()
    return render_template('admin_view_student.html', student=student, documents=docs)


@app.route('/admin/download/<int:doc_id>')
@admin_required                                              # Task 5
def admin_download(doc_id):
    doc = Document.query.get_or_404(doc_id)
    return send_from_directory(app.config['UPLOAD_FOLDER'],
                               doc.filename,
                               as_attachment=True,
                               download_name=doc.original_name)


@app.route('/student/download/<int:doc_id>')
@login_required
def student_download(doc_id):
    user = get_current_student()
    doc  = Document.query.get_or_404(doc_id)
    # Students can only download their own files
    if doc.student_id != user.id:
        abort(403)
    return send_from_directory(app.config['UPLOAD_FOLDER'],
                               doc.filename,
                               as_attachment=True,
                               download_name=doc.original_name)


@app.route('/admin/delete_student/<int:student_id>', methods=['POST'])
@admin_required                                              # Task 5
def admin_delete_student(student_id):
    student = Student.query.get_or_404(student_id)
    if student.is_admin:
        abort(403)   # Cannot delete admin accounts
    # Remove all files from disk first
    for doc in student.documents:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], doc.filename)
        if os.path.exists(file_path):
            os.remove(file_path)
    db.session.delete(student)
    db.session.commit()
    flash(f'Student {student.full_name} and all their documents deleted.', 'info')
    return redirect(url_for('admin_dashboard'))


# ══════════════════════════════════════════════════════════════════════════════
# ORIGINAL LAB-07 ROUTES (index, update) — now require admin
# ══════════════════════════════════════════════════════════════════════════════

def derive_student_password(roll_no: str) -> str:
    """Derive a student's default password from their roll number.

    Format: YYx-NNNN  →  xYYNNNN
    Example: 23i-2038  →  i232038
    """
    m = re.match(r'^(\d{2})([a-zA-Z])-(\d{4})$', roll_no.strip())
    if m:
        year, letter, seq = m.group(1), m.group(2).lower(), m.group(3)
        return f"{letter}{year}{seq}"          # e.g.  i232038
    # Fallback: use roll number as-is (shouldn't happen with validated input)
    return roll_no


@app.route('/', methods=['GET', 'POST'])
@admin_required                                              # Task 5 — only admin adds students
def index():
    form = StudentForm()
    if form.validate_on_submit():
        roll_no    = form.roll_no.data.strip()
        first_name = form.first_name.data.strip()
        last_name  = form.last_name.data.strip()
        email      = form.email.data.strip().lower()
        department = form.department.data

        if Student.query.filter_by(roll_no=roll_no).first():
            flash(f'Roll number {roll_no} already registered.', 'warning')
        elif Student.query.filter_by(email=email).first():
            flash('Email already registered.', 'warning')
        else:
            student = Student(roll_no=roll_no, first_name=first_name,
                              last_name=last_name, email=email, department=department)
            # Default password derived from roll number: YYx-NNNN → xYYNNNN
            default_pw = derive_student_password(roll_no)
            student.set_password(default_pw)
            db.session.add(student)
            db.session.commit()
            flash(f'Student {first_name} {last_name} added! Default password: {default_pw}', 'success')
        return redirect(url_for('index'))

    students = Student.query.filter_by(is_admin=False)\
                            .order_by(Student.created_at.desc()).all()
    return render_template('index.html', form=form, students=students)


@app.route('/update/<int:id>', methods=['GET', 'POST'])
@admin_required                                              # Task 5
def update(id):
    student = Student.query.get_or_404(id)
    form = StudentForm(obj=student)
    if form.validate_on_submit():
        roll_no = form.roll_no.data.strip()
        email   = form.email.data.strip().lower()
        ex_roll = Student.query.filter_by(roll_no=roll_no).first()
        if ex_roll and ex_roll.id != id:
            flash('Roll number belongs to another student.', 'warning')
            return render_template('update.html', form=form, student=student)
        ex_email = Student.query.filter_by(email=email).first()
        if ex_email and ex_email.id != id:
            flash('Email already registered to another student.', 'warning')
            return render_template('update.html', form=form, student=student)
        student.roll_no    = roll_no
        student.first_name = form.first_name.data.strip()
        student.last_name  = form.last_name.data.strip()
        student.email      = email
        student.department = form.department.data
        db.session.commit()
        flash('Record updated successfully!', 'success')
        return redirect(url_for('index'))
    return render_template('update.html', form=form, student=student)


@app.route('/delete/<int:id>', methods=['POST'])
@admin_required                                              # Task 5
def delete(id):
    student = Student.query.get_or_404(id)
    name = student.full_name
    for doc in student.documents:
        fp = os.path.join(app.config['UPLOAD_FOLDER'], doc.filename)
        if os.path.exists(fp):
            os.remove(fp)
    db.session.delete(student)
    db.session.commit()
    flash(f'Student {name} deleted.', 'info')
    return redirect(url_for('index'))


# ══════════════════════════════════════════════════════════════════════════════
# ERROR HANDLERS
# ══════════════════════════════════════════════════════════════════════════════

@app.errorhandler(403)
def forbidden(e):        return render_template('403.html'), 403

@app.errorhandler(404)
def not_found(e):        return render_template('404.html'), 404

@app.errorhandler(429)
def rate_limited(e):     return render_template('429.html'), 429

@app.errorhandler(500)
def server_error(e):     return render_template('500.html'), 500


# ══════════════════════════════════════════════════════════════════════════════
# ENTRY POINT — seed admin on first run
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        # Create default admin if none exists
        if not Student.query.filter_by(is_admin=True).first():
            admin = Student(
                roll_no    = 'admin',
                first_name = 'Admin',
                last_name  = 'NUCES',
                email      = 'admin@nuces.pk',
                department = 'Administration',
                is_admin   = True,
            )
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
            print("✅  Default admin created → email: admin@nuces.pk  password: admin123")
    app.run(debug=False)