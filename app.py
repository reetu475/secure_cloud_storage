from flask import Flask, render_template, request, redirect, session, url_for,send_file,flash,make_response
from flask_sqlalchemy import SQLAlchemy
from flask_mail import Mail, Message
import random
from twilio_helper import send_otp_sms
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet
import firebase_admin
from firebase_admin import credentials, storage
import os

from twilio_helper import send_otp_sms
print("DB path:", os.path.abspath("database.db"))
app = Flask(__name__)
# ---------------- MAIL CONFIG ----------------

app.config['MAIL_SERVER'] = 'smtp.gmail.com'

app.config['MAIL_PORT'] = 587

app.config['MAIL_USE_TLS'] = True

app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME', '')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD', '')

mail = Mail(app)
app.secret_key = os.getenv('FLASK_SECRET_KEY', 'development-only-change-me')
#----------------/ route for home page ----------------
@app.route('/')
def home():
    return redirect('/login')

# ---------------- DATABASE ----------------
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
db = SQLAlchemy(app)

# ---------------- USER MODEL ----------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True)
    phone=db.Column(db.String(20), unique=True)
    password = db.Column(db.String(200))
    decrypt_password = db.Column(db.String(200))
    email=db.Column(db.String(100), unique=True)

# ---------------- AES KEY ----------------

if not os.path.exists("key.key"):

    key = Fernet.generate_key()

    with open("key.key", "wb") as key_file:
        key_file.write(key)

else:
    with open("key.key", "rb") as key_file:
        key = key_file.read()

cipher = Fernet(key)
#---------------encrypt and decrypt functions----------------
def encrypt_file(data):
    return cipher.encrypt(data)
def decrypt_file(data):
    return cipher.decrypt(data)
# ---------------- FIREBASE SETUP ----------------
cred = credentials.Certificate("firebase_key.json")
firebase_admin.initialize_app(cred, {
    'storageBucket': 'cloud-storage-783cd.firebasestorage.app'
})

bucket = storage.bucket()

# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        decrypt_password = request.form['decrypt_password']
        email = request.form['email']
        phone = request.form['phone']
        print(f"Email: {email}, Phone: {phone}")

        existing = User.query.filter_by(username=username).first()
        if existing:
            return "User already exists"

        hashed = generate_password_hash(password)
        new_user = User(username=username, password=hashed,decrypt_password=decrypt_password,email=email,phone=phone)
        db.session.add(new_user)
        db.session.commit()

        return redirect('/login')

    return render_template('register.html')

# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password, password):
            session['user'] = username
            return redirect('/dashboard')

        return "Invalid Username or Password"

    return render_template('login.html')

# ---------------- FORGOT PASSWORD ----------------
@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        phone = request.form.get('phone')
        user = User.query.filter_by(phone=phone).first()
        if not user:
            flash("Phone number not found", "error")
            return render_template('forgot_password.html')

        otp = str(random.randint(100000, 999999))
        session['reset_phone'] = user.phone
        session['reset_otp'] = otp
        send_otp_sms(user.phone, otp)
        print(f"Generated OTP for {phone}: {otp}")  # Debugging line
        return redirect('/verify_reset_otp')
        phone = request.form['phone'].strip()
        print(f"Received phone number: {phone}")  # Debugging line
    return render_template('forgot_password.html')

# ---------------- VERIFY RESET OTP ----------------
@app.route('/verify_reset_otp', methods=['GET', 'POST'])
def verify_reset_otp():
    if request.method == 'POST':
        entered_otp = request.form['otp']
        
        if session.get('reset_otp') != entered_otp:
            flash("Invalid OTP", "error")
            return render_template('verify_reset_otp.html')
        
        flash("OTP verified. Enter your new password", "success")
        return redirect('/reset_password')
    
    return render_template('verify_reset_otp.html')

# ---------------- RESET PASSWORD ----------------
@app.route('/reset_password', methods=['GET', 'POST'])
def reset_password():
    if request.method == 'POST':
        new_password = request.form['new_password']
        phone = session.get('reset_phone')

        if not phone:
            return redirect('/forgot_password')

        user = User.query.filter_by(phone=phone).first()
        if not user:
            return "User not found"

        user.password = generate_password_hash(new_password)
        db.session.commit()

        session.pop('reset_phone', None)
        session.pop('reset_otp', None)

        flash("Password reset successfully! Please login with your new password", "success")
        return redirect('/login')

    return render_template('reset_password.html')

# ---------------- DASHBOARD ----------------
@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect('/login')
    return render_template('dashboard.html', user=session['user'])

# ---------------- UPLOAD ----------------
@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if 'user' not in session:
        return redirect('/login')

    if request.method == 'POST':
        file = request.files['file']
        data = file.read()

        encrypted = encrypt_file(data)

        blob = bucket.blob(f"{session['user']}/{file.filename}.enc")
        blob.upload_from_string(encrypted)
        user = User.query.filter_by(username=session['user']).first()

        msg = Message(
            'File Uploaded Successfully',
            sender=app.config['MAIL_USERNAME'],
            recipients=[user.email])
        msg.body = f'''
            Hello {user.username},
            Your file "{file.filename}" was uploaded securely to cloud storage.
            Encryption: AES
            Storage: Firebase Secure Cloud
            Thank you for using Secure Cloud Storage System.'''
        mail.send(msg)

        flash("File uploaded securely!", "success")
        return redirect('/login')


    return render_template('upload.html')

# ---------------- FILE LIST ----------------
@app.route('/files')
def files():
    if 'user' not in session:
        return redirect('/login')

    blobs = bucket.list_blobs(prefix=session['user'] + "/")

    file_list = []
    for blob in blobs:
        file_list.append(blob.name.split("/")[-1])

    return render_template('files.html', files=file_list)
    #------------------- PASSWORD VERIFICATION ----------------
@app.route('/verify_password/<filename>', methods=['GET', 'POST'])
def verify_password(filename):

    if 'user' not in session:
        return redirect('/login')

    user = User.query.filter_by(username=session['user']).first()

    if request.method == 'POST':

        entered_password = request.form['decrypt_password']

        if entered_password == user.decrypt_password:

            otp = str(random.randint(100000, 999999))

            session['otp'] = otp

            session['download_file'] = filename

            msg = Message(
                'Your Download OTP',
                sender=app.config['MAIL_USERNAME'],
                recipients=[user.email]
            )

            msg.body = f'Your OTP is: {otp}'

            mail.send(msg)

            return redirect('/verify_otp')

        return "Wrong Download Password"

    return render_template('verify_password.html', filename=filename)
#--------------------- OTP VERIFICATION ----------------
@app.route('/verify_otp', methods=['GET', 'POST'])
def verify_otp():

    if request.method == 'POST':

        entered_otp = request.form['otp']

        if entered_otp == session['otp']:

            filename = session['download_file']

            blob = bucket.blob(f"{session['user']}/{filename}")

            encrypted_data = blob.download_as_bytes()

            decrypted_data = decrypt_file(encrypted_data)
            user = User.query.filter_by(username=session['user']).first()
            msg = Message(
                'File Downloaded Successfully',
                sender=app.config['MAIL_USERNAME'],
                recipients=[user.email])

            msg.body = f'''
                Hello {user.username},
                Your file "{filename.replace('.enc', '')}" was successfully and securely downloaded.
                Security Verification:
                    ✔ Download Password Verified
                    ✔ OTP Authentication Verified
                    ✔ AES Decryption Successful
                Thank you for using Secure Cloud Storage System.'''
            mail.send(msg)

            import io
            response = make_response(send_file(
                io.BytesIO(decrypted_data),
                download_name=filename.replace('.enc', ''),
                as_attachment=True
            ))

            response.headers["Refresh"] = "2;url=/download_success"
            return response

    return render_template('verify_otp.html')
#-------------------Download sucess ------------
@app.route('/download_success')
def download_success():
    return render_template("download_success.html")
# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

# ---------------- INIT DB ----------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()

    app.run(debug=True)