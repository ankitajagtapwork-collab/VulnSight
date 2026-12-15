from flask_login import current_user
from flask_wtf import FlaskForm
from sqlalchemy import func
from wtforms import BooleanField, PasswordField, StringField, TextAreaField
from wtforms.validators import (DataRequired, Email, EqualTo, Length, Optional,
                                Regexp, ValidationError)

from .models import User
from .scanner.safety import UnsafeTargetError, normalise_url


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[
        DataRequired(), Length(3, 40),
        Regexp(r"^[A-Za-z0-9_.-]+$", message="Use letters, numbers, dot, dash or underscore only.")])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField("Password", validators=[DataRequired(), Length(8, 128)])
    confirm = PasswordField("Confirm password", validators=[
        DataRequired(), EqualTo("password", message="Passwords must match.")])

    def validate_username(self, field):
        if User.query.filter(func.lower(User.username) == field.data.strip().lower()).first():
            raise ValidationError("That username is already taken.")

    def validate_email(self, field):
        if User.query.filter_by(email=field.data.strip().lower()).first():
            raise ValidationError("That email is already registered.")


class LoginForm(FlaskForm):
    identifier = StringField("Username or email", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    remember = BooleanField("Keep me signed in")


class TargetForm(FlaskForm):
    name = StringField("Target name", validators=[DataRequired(), Length(2, 80)])
    url = StringField("Website URL", validators=[DataRequired(), Length(max=2048)])
    notes = TextAreaField("Notes", validators=[Optional(), Length(max=1000)])
    authorised = BooleanField("I own this website or have explicit permission to test it")

    def validate_url(self, field):
        try:
            normalise_url(field.data)
        except UnsafeTargetError as exc:
            raise ValidationError(str(exc))

    def validate_authorised(self, field):
        if not field.data:
            raise ValidationError("You must confirm you are authorised to test this website.")


class ProfileForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=120)])
    current_password = PasswordField("Current password", validators=[Optional()])
    new_password = PasswordField("New password", validators=[Optional(), Length(8, 128)])
    confirm_password = PasswordField("Confirm new password", validators=[
        EqualTo("new_password", message="Passwords must match.")])

    def validate_email(self, field):
        other = User.query.filter(User.email == field.data.strip().lower(),
                                  User.id != current_user.id).first()
        if other:
            raise ValidationError("That email is already in use.")

    def validate_new_password(self, field):
        if field.data and not current_user.check_password(self.current_password.data or ""):
            raise ValidationError("Enter your correct current password to set a new one.")