import os
import random
import smtplib
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, url_for, flash, redirect, request, session
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, current_user, logout_user, login_required
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, DateTimeField
from wtforms.validators import DataRequired, Length, Email, EqualTo, ValidationError
from dotenv import load_dotenv
from itsdangerous import URLSafeTimedSerializer

load_dotenv()

# ==============================================================================
# 1. APPLICATION SETUP & CONFIGURATION
# ==============================================================================

app = Flask(__name__)
app.config['SECRET_KEY'] = 'a_very_secret_key_that_is_hard_to_guess'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['OTP_EXPIRATION_SECONDS'] = 120

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'
s = URLSafeTimedSerializer(app.config['SECRET_KEY'])

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash('You do not have permission to access this page.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ==============================================================================
# 2. DATABASE MODELS
# ==============================================================================

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(60), nullable=False)
    has_voted = db.Column(db.Boolean, default=False, nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)

class Position(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    candidates = db.relationship('Candidate', backref='position', lazy=True, cascade="all, delete-orphan")

class Candidate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    position_id = db.Column(db.Integer, db.ForeignKey('position.id'), nullable=False)
    votes_received = db.relationship('Vote', backref='candidate', lazy=True, cascade="all, delete-orphan")

class Vote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey('candidate.id'), nullable=False)

class AppSettings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(50), unique=True, nullable=False)
    value = db.Column(db.String(200), nullable=True)

# ==============================================================================
# 3. WEB FORMS
# ==============================================================================

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=2, max=20)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Sign Up')

    def validate_username(self, username):
        if User.query.filter_by(username=username.data).first():
            raise ValidationError('That username is taken.')
    def validate_email(self, email):
        if User.query.filter_by(email=email.data).first():
            raise ValidationError('That email is taken.')
        if not email.data.endswith('@student.mes.ac.in'):
            raise ValidationError('Registration is only allowed with an MES ID.')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class OTPForm(FlaskForm):
    otp = StringField('OTP', validators=[DataRequired(), Length(min=6, max=6)])
    submit = SubmitField('Verify')

class RequestResetForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    submit = SubmitField('Request Password Reset')
    def validate_email(self, email):
        if User.query.filter_by(email=email.data).first() is None:
            raise ValidationError('There is no account with that email.')

class ResetPasswordForm(FlaskForm):
    password = PasswordField('Password', validators=[DataRequired()])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Reset Password')

class PositionForm(FlaskForm):
    name = StringField('Position Name', validators=[DataRequired()])
    submit = SubmitField('Add Position')

class CandidateForm(FlaskForm):
    name = StringField('Candidate Name', validators=[DataRequired()])
    submit = SubmitField('Add Candidate')

class SetResultsTimeForm(FlaskForm):
    release_time = DateTimeField('Results Release Date and Time', format='%Y-%m-%dT%H:%M', validators=[DataRequired()])
    submit = SubmitField('Set Time')

# ==============================================================================
# 4. HELPER FUNCTIONS (EMAIL SENDING)
# ==============================================================================

def send_otp_email(recipient_email, otp):
    SENDER_EMAIL = os.environ.get('EMAIL_USER')
    SENDER_PASSWORD = os.environ.get('EMAIL_PASS')
    if not SENDER_EMAIL or not SENDER_PASSWORD:
        print("\n" + "!"*60)
        print("WARNING: Email credentials are not set. Check your .env file!")
        print(f"For testing, the OTP for {recipient_email} is: {otp}")
        print("!"*60 + "\n")
        return
    message = f"Subject: Your OTP for E-Voting Platform\n\nYour One-Time Password is: {otp}"
    try:
        with smtplib.SMTP('smtp.gmail.com', 587) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, recipient_email, message)
    except Exception as e:
        print(f"❌ Error sending email: {e}")

def send_reset_email(user):
    token = s.dumps(user.email, salt='password-reset-salt')
    reset_url = url_for('reset_password', token=token, _external=True)
    SENDER_EMAIL = os.environ.get('EMAIL_USER')
    SENDER_PASSWORD = os.environ.get('EMAIL_PASS')
    if not SENDER_EMAIL or not SENDER_PASSWORD:
        print("\n" + "!"*60)
        print("WARNING: Email credentials are not set. Check your .env file!")
        print(f"For testing, the reset URL for {user.email} is: {reset_url}")
        print("!"*60 + "\n")
        return
    message = f"Subject: Password Reset Request\n\nTo reset your password, visit the following link:\n{reset_url}"
    try:
        with smtplib.SMTP('smtp.gmail.com', 587) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, user.email, message)
    except Exception as e:
        print(f"❌ Error sending password reset email: {e}")

# ==============================================================================
# 5. ROUTES AND LOGIC
# ==============================================================================

@app.route("/")
@app.route("/home")
def home():
    return redirect(url_for('login'))

@app.route("/register", methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('vote'))
    form = RegistrationForm()
    if form.validate_on_submit():
        hashed_password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        user = User(username=form.username.data, email=form.email.data, password=hashed_password)
        db.session.add(user)
        db.session.commit()
        flash('Your account has been created! You can now log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form, title="Register")

@app.route("/login", methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('vote'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            session['user_id_for_otp'] = user.id
            otp = str(random.randint(100000, 999999))
            session['otp'] = otp
            session['otp_time'] = datetime.now().isoformat()
            send_otp_email(user.email, otp)
            flash('An OTP has been sent to your email.', 'info')
            return redirect(url_for('verify_otp'))
        else:
            flash('Login Unsuccessful. Please check email and password.', 'danger')
    return render_template('login.html', form=form, title="Login")

@app.route("/verify_otp", methods=['GET', 'POST'])
def verify_otp():
    if 'user_id_for_otp' not in session:
        return redirect(url_for('login'))
    
    otp_timestamp_str = session.get('otp_time')
    if otp_timestamp_str:
        otp_timestamp = datetime.fromisoformat(otp_timestamp_str)
        if datetime.now() - otp_timestamp > timedelta(seconds=app.config['OTP_EXPIRATION_SECONDS']):
            flash('OTP has expired. Please log in again or request a new one.', 'danger')
            return redirect(url_for('login'))
            
    form = OTPForm()
    if form.validate_on_submit():
        if form.otp.data == session.get('otp'):
            user = User.query.get(session['user_id_for_otp'])
            login_user(user)
            session.pop('user_id_for_otp', None)
            session.pop('otp', None)
            session.pop('otp_time', None)
            flash('You have been logged in successfully!', 'success')
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('vote'))
        else:
            flash('Invalid OTP. Please try again.', 'danger')
    return render_template('verify_otp.html', form=form, title="Verify OTP")

@app.route("/resend_otp")
def resend_otp():
    if 'user_id_for_otp' not in session:
        flash('No active login attempt. Please log in first.', 'danger')
        return redirect(url_for('login'))
    user = User.query.get(session['user_id_for_otp'])
    otp = str(random.randint(100000, 999999))
    session['otp'] = otp
    session['otp_time'] = datetime.now().isoformat()
    send_otp_email(user.email, otp)
    flash('A new OTP has been sent to your email.', 'info')
    return redirect(url_for('verify_otp'))

@app.route("/reset_password", methods=['GET', 'POST'])
def request_reset():
    if current_user.is_authenticated:
        return redirect(url_for('vote'))
    form = RequestResetForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        send_reset_email(user)
        flash('An email has been sent with instructions to reset your password.', 'info')
        return redirect(url_for('login'))
    return render_template('request_reset.html', title='Reset Password', form=form)

@app.route("/reset_password/<token>", methods=['GET', 'POST'])
def reset_password(token):
    if current_user.is_authenticated:
        return redirect(url_for('vote'))
    try:
        email = s.loads(token, salt='password-reset-salt', max_age=1800) # Token valid for 30 mins
    except:
        flash('That is an invalid or expired token.', 'warning')
        return redirect(url_for('request_reset'))
    user = User.query.filter_by(email=email).first()
    form = ResetPasswordForm()
    if form.validate_on_submit():
        hashed_password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        user.password = hashed_password
        db.session.commit()
        flash('Your password has been updated! You can now log in.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_password.html', title='Reset Password', form=form)

@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route("/vote", methods=['GET', 'POST'])
@login_required
def vote():
    if request.method == 'POST':
        if current_user.has_voted:
            flash('You have already submitted your vote.', 'warning')
            return redirect(url_for('results'))
            
        positions = Position.query.all()
        for position in positions:
            candidate_id = request.form.get(f'position_{position.id}')
            if candidate_id:
                vote = Vote(user_id=current_user.id, candidate_id=int(candidate_id))
                db.session.add(vote)
        current_user.has_voted = True
        db.session.commit()
        flash('Your vote has been successfully casted!', 'success')
        return redirect(url_for('results'))

    if current_user.has_voted:
        flash('You have already cast your vote.', 'info')
        return redirect(url_for('results'))
        
    positions = Position.query.all()
    return render_template('vote.html', positions=positions, title="Vote")

@app.route("/results")
@login_required
def results():
    release_time_setting = AppSettings.query.filter_by(key='results_release_time').first()
    release_time = None
    if release_time_setting and release_time_setting.value:
        release_time = datetime.fromisoformat(release_time_setting.value)

    if not release_time or datetime.now() < release_time:
        return render_template('results_locked.html', 
                               release_time=release_time, 
                               message="Results are not yet scheduled for release." if not release_time else None)

    results_data = {}
    winners = {} # ✅ NEW: Dictionary to hold the winners
    positions = Position.query.all()
    for position in positions:
        candidates_in_pos = Candidate.query.filter_by(position_id=position.id).all()
        candidate_results = [{'name': c.name, 'votes': len(c.votes_received)} for c in candidates_in_pos]
        
        total_votes = sum(c['votes'] for c in candidate_results)
        for candidate in candidate_results:
            candidate['percentage'] = round((candidate['votes'] / total_votes) * 100) if total_votes > 0 else 0
        
        candidate_results.sort(key=lambda x: x['votes'], reverse=True)
        results_data[position.name] = candidate_results
        
        # ✅ NEW: Determine the winner for the pop-up
        if candidate_results and candidate_results[0]['votes'] > 0:
            winners[position.name] = candidate_results[0]['name']
        else:
            winners[position.name] = "No winner (no votes cast)"
            
    return render_template('results.html', title="Results", results=results_data, winners=winners)

@app.route('/admin', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_dashboard():
    position_form = PositionForm()
    candidate_form = CandidateForm()
    time_form = SetResultsTimeForm()
    
    if 'submit_time' in request.form and time_form.validate_on_submit():
        release_time = time_form.release_time.data
        setting = AppSettings.query.filter_by(key='results_release_time').first()
        if setting:
            setting.value = release_time.isoformat()
        else:
            setting = AppSettings(key='results_release_time', value=release_time.isoformat())
            db.session.add(setting)
        db.session.commit()
        flash(f"Results release time set to {release_time.strftime('%Y-%m-%d %I:%M %p')}", 'success')
        return redirect(url_for('admin_dashboard'))

    positions = Position.query.order_by(Position.name).all()
    candidates = Candidate.query.all()
    
    current_release_time_setting = AppSettings.query.filter_by(key='results_release_time').first()
    current_release_time = None
    if current_release_time_setting and current_release_time_setting.value:
        current_release_time = datetime.fromisoformat(current_release_time_setting.value)

    return render_template('admin_dashboard.html', 
                           position_form=position_form, 
                           candidate_form=candidate_form,
                           positions=positions, 
                           candidates=candidates, 
                           time_form=time_form,
                           current_release_time=current_release_time, 
                           title="Admin Dashboard")

@app.route('/admin/position/add', methods=['POST'])
@login_required
@admin_required
def add_position():
    if 'submit_position' in request.form:
        form = PositionForm()
        if form.validate_on_submit():
            position = Position(name=form.name.data)
            db.session.add(position)
            db.session.commit()
            flash('Position has been added!', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/position/<int:position_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_position(position_id):
    position = Position.query.get_or_404(position_id)
    db.session.delete(position)
    db.session.commit()
    flash('Position has been deleted!', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/candidate/add', methods=['POST'])
@login_required
@admin_required
def add_candidate():
    if 'submit_candidate' in request.form:
        form = CandidateForm()
        if form.validate_on_submit():
            candidate = Candidate(name=form.name.data, position_id=int(request.form.get('position_id')))
            db.session.add(candidate)
            db.session.commit()
            flash('Candidate has been added!', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/candidate/<int:candidate_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_candidate(candidate_id):
    candidate = Candidate.query.get_or_404(candidate_id)
    db.session.delete(candidate)
    db.session.commit()
    flash('Candidate has been deleted!', 'success')
    return redirect(url_for('admin_dashboard'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)