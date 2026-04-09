# forms.py — Lab-08
from flask_wtf import FlaskForm
from wtforms import StringField, SelectField, SubmitField, PasswordField
from wtforms.validators import DataRequired, Email, Length, Regexp

DEPARTMENTS = [
    ('', 'Select department'),
    ('Cyber Security', 'Cyber Security'),
    ('Computer Science', 'Computer Science'),
    ('Software Engineering', 'Software Engineering'),
    ('Artificial Intelligence', 'Artificial Intelligence'),
    ('Data Science', 'Data Science'),
    ('Electrical Engineering', 'Electrical Engineering'),
]

class StudentForm(FlaskForm):
    roll_no = StringField('Roll Number', validators=[
        DataRequired(), Length(max=20),
        Regexp(r'^\d{2}[a-zA-Z]-\d{4}$', message="Format: YYx-NNNN e.g. 23i-2038")
    ])
    first_name = StringField('First Name', validators=[
        DataRequired(), Length(min=2, max=50),
        Regexp(r'^[A-Za-z\s\-]+$', message="Letters, spaces, hyphens only.")
    ])
    last_name = StringField('Last Name', validators=[
        DataRequired(), Length(min=2, max=50),
        Regexp(r'^[A-Za-z\s\-]+$', message="Letters, spaces, hyphens only.")
    ])
    email = StringField('Email Address', validators=[
        DataRequired(), Email(), Length(max=100)
    ])
    department = SelectField('Department', choices=DEPARTMENTS,
                             validators=[DataRequired()])
    submit = SubmitField('Submit')


class LoginForm(FlaskForm):
    email    = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit   = SubmitField('Login')