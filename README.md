# Flask Student Management System - Lab 8
**Secure Software Design - Spring 2026**  
**Muhammad Hassaan - 23i-2038**

## Overview
A secure Flask web application implementing student management with role-based access control, file uploads, and comprehensive security features.

## Security Features Implemented

### Task 1: Security Headers
- **Flask-Talisman** for automatic security headers
- Content Security Policy
- HTTPS enforcement (configurable)

### Task 2: Rate Limiting
- **Flask-Limiter** implementation
- Login endpoint: 30 requests per minute
- Global limits: 1000/day, 200/hour

### Task 3: Secure File Uploads
- `secure_filename()` for file sanitization
- Extension whitelist: png, jpg, jpeg, gif, pdf, docx, doc, txt
- File size limit: 2MB maximum
- Secure storage in `/static/uploads`

### Task 4: Environment Variables
- **python-dotenv** for secrets management
- Sensitive data stored in `.env` file
- Secret key and database URL externalized

### Task 5: Role-Based Access Control (RBAC)
- Two roles: Admin and Student
- `@login_required` decorator for authentication
- `@admin_required` decorator for authorization
- Students: View/upload own documents only
- Admin: Manage all students and documents

## Features

### For Students
- Login with email and password
- View personal dashboard
- Upload documents (images, PDFs, Word docs)
- Download own files
- Secure session management

### For Admin
- View all students
- Add new students with auto-generated passwords
- Update student information
- Delete students and their documents
- Download any student's files
- View document counts per student

## Installation

1. **Clone the repository**
```bash
git clone <your-repo-url>
cd flask-app-lab8-clean
```

2. **Install dependencies**
```bash
pip install -r requirements.txt
```

3. **Configure environment**
Create a `.env` file:
```
FLASK_SECRET_KEY=your-secret-key-here
DATABASE_URL=sqlite:///students.db
```

4. **Run the application**
```bash
python app.py
```

## Default Credentials

**Admin Account:**
- Email: `admin@nuces.pk`
- Password: `admin123`

**Student Accounts:**
Default password format: Roll number `YYx-NNNN` becomes `xYYNNNN`
- Example: `23i-2038` → Password: `i232038`

## Technology Stack

- **Framework:** Flask 3.x
- **Database:** SQLAlchemy with SQLite
- **Security:** Flask-Talisman, Flask-Limiter, Flask-WTF (CSRF), Bcrypt
- **Forms:** WTForms with validation
- **File Handling:** Werkzeug secure_filename

## Project Structure

```
flask-app-lab8-clean/
├── app.py                  # Main application
├── forms.py                # WTForms definitions
├── requirements.txt        # Dependencies
├── .env                    # Environment variables (not in git)
├── .gitignore             # Git ignore rules
├── static/
│   ├── css/               # Stylesheets
│   ├── js/                # JavaScript
│   └── uploads/           # User-uploaded files
├── templates/             # HTML templates
└── instance/              # SQLite database
```

## Security Considerations

- ✅ CSRF protection enabled
- ✅ Password hashing with Bcrypt
- ✅ Secure session cookies (HttpOnly, SameSite)
- ✅ File upload validation
- ✅ Rate limiting on login
- ✅ SQL injection prevention (SQLAlchemy ORM)
- ✅ XSS prevention (Jinja2 auto-escaping)
- ✅ Authorization checks on all routes

## Lab 10 Analysis

This application is being analyzed for:
1. **Static Code Analysis** - Codacy
2. **Dynamic Code Analysis** - OWASP ZAP

See lab report for detailed security findings and recommendations.

## Author
Muhammad Hassaan (23i-2038)  
NUCES Islamabad - Cyber Security Department
