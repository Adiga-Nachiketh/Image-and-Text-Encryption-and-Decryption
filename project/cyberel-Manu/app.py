from flask import Flask, request, render_template, redirect, url_for, send_from_directory
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto import Random
from Crypto.Hash import SHA256
from base64 import b64encode, b64decode
import os

# Initialize app
app = Flask(__name__, static_url_path="/static")

# Directories
DIR_PATH = os.path.dirname(os.path.realpath(__file__))
UPLOAD_FOLDER = os.path.join(DIR_PATH, 'uploads')
DOWNLOAD_FOLDER = os.path.join(DIR_PATH, 'downloads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

# Configs
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['DOWNLOAD_FOLDER'] = DOWNLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024  # 8 MB

# ========== ROUTES ==========

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/home')
def home_page():
    return render_template('home.html')

@app.route('/encrypt', methods=['GET', 'POST'])
def encrypt():
    if request.method == 'POST':
        if 'file' not in request.files:
            return redirect(request.url)
        file = request.files['file']
        text = request.form['text']
        if file.filename == '':
            return redirect(request.url)
        if text == "":
            error = 'KEY REQUIRED !'
            return render_template('encrypt.html', error=error)
        if file and allowed_file(file.filename):
            filename = "enc_" + secure_filename(file.filename)
            hash_obj = SHA256.new(text.encode('utf-8'))
            key = hash_obj.digest()
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            encrypt_file(os.path.join(app.config['UPLOAD_FOLDER'], filename), filename, key)
            return redirect(url_for('uploaded_file', filename=filename))
    return render_template('encrypt.html')

@app.route('/decrypt', methods=['GET', 'POST'])
def decrypt():
    if request.method == 'POST':
        if 'file' not in request.files:
            return redirect(request.url)
        file = request.files['file']
        text = request.form['text']
        if file.filename == '':
            return redirect(request.url)
        if text == "":
            error = 'KEY REQUIRED !'
            return render_template('decrypt.html', error=error)
        if file and allowed_file(file.filename):
            filename = "dec" + secure_filename(file.filename)[3:]
            hash_obj = SHA256.new(text.encode('utf-8'))
            key = hash_obj.digest()
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            decrypt_file(os.path.join(app.config['UPLOAD_FOLDER'], filename), filename, key)
            return redirect(url_for('uploaded_file', filename=filename))
    return render_template('decrypt.html')

@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['DOWNLOAD_FOLDER'], filename, as_attachment=True)

# ========== TEXT ENCRYPTION ROUTES ==========

@app.route('/text/home')
def text_home():
    return render_template('text/home.html')

@app.route('/text/encrypt', methods=['GET', 'POST'])
def text_encrypt():
    if request.method == 'POST':
        plaintext = request.form.get('text')
        key_text = request.form.get('key')
        if not plaintext or not key_text:
            return render_template('text/encrypt.html', encrypted='Missing text or key!')
        key = SHA256.new(key_text.encode('utf-8')).digest()
        padded = plaintext.encode() + b"\0" * (AES.block_size - len(plaintext.encode()) % AES.block_size)
        iv = Random.new().read(AES.block_size)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted = iv + cipher.encrypt(padded)
        return render_template('text/encrypt.html', encrypted=b64encode(encrypted).decode('utf-8'))
    return render_template('text/encrypt.html')

@app.route('/text/decrypt', methods=['GET', 'POST'])
def text_decrypt():
    if request.method == 'POST':
        ciphertext = request.form.get('ciphertext')
        key_text = request.form.get('key')
        if not ciphertext or not key_text:
            return render_template('text/decrypt.html', decrypted='Missing ciphertext or key!')
        key = SHA256.new(key_text.encode('utf-8')).digest()
        try:
            encrypted = b64decode(ciphertext)
            iv = encrypted[:AES.block_size]
            cipher = AES.new(key, AES.MODE_CBC, iv)
            decrypted = cipher.decrypt(encrypted[AES.block_size:]).rstrip(b"\0")
            return render_template('text/decrypt.html', decrypted=decrypted.decode('utf-8', errors='ignore'))
        except Exception as e:
            return render_template('text/decrypt.html', decrypted=f'Error: {str(e)}')
    return render_template('text/decrypt.html')

# ========== HELPERS ==========

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def encryption(message, key):
    message = message + b"\0" * (AES.block_size - len(message) % AES.block_size)
    iv = Random.new().read(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(message)

def encrypt_file(path, filename, key):
    with open(path, "rb") as f:
        plaintext = f.read()
    enc = encryption(plaintext, key)
    with open(os.path.join(app.config['DOWNLOAD_FOLDER'], filename), "wb") as f:
        f.write(enc)

def decryption(ciphertext, key):
    iv = ciphertext[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = cipher.decrypt(ciphertext[AES.block_size:])
    return plaintext.rstrip(b"\0")

def decrypt_file(path, filename, key):
    with open(path, "rb") as f:
        ciphertext = f.read()
    dec = decryption(ciphertext, key)
    with open(os.path.join(app.config['DOWNLOAD_FOLDER'], filename), "wb") as f:
        f.write(dec)

# ========== RUN APP ==========

if __name__ == '__main__':
    app.run(port=5000, debug=True)
