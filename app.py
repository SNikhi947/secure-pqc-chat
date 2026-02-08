from flask import Flask, render_template, request, redirect, session, jsonify
from database.db import init_db, get_db
from crypto.rsa_utils import generate_rsa_keys, encrypt_private_key, decrypt_private_key, rsa_encrypt_session_key, rsa_decrypt_session_key
from crypto.aes_utils import aes_encrypt, aes_decrypt
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import os, datetime, base64

app = Flask(__name__)
app.secret_key = os.urandom(32)

init_db()

# --- AUTH ROUTES ---
@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        db = get_db()
        username = request.form['username']
        password = request.form['password']
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        
        if user:
            h = SHA256.new(password.encode()).hexdigest()
            if h == user['password_hash']:
                session['user_id'] = user['id']
                session['username'] = user['username']
                # Store password temporarily in session to decrypt private key later (In prod, use a better key manager)
                session['temp_pwd'] = password 
                db.execute("UPDATE users SET online=1, last_active=? WHERE id=?", (datetime.datetime.now(), user['id']))
                db.commit()
                return redirect('/dashboard')
        return render_template('login.html', error="Access Denied")
    return render_template('login.html')

@app.route('/register', methods=['POST'])
def register():
    db = get_db()
    username = request.form['username']
    password = request.form['password']
    
    # 1. Generate RSA Keys (Classical)
    rsa_pub, rsa_priv = generate_rsa_keys()
    # 2. Encrypt Private Key with User Password
    priv_enc = encrypt_private_key(rsa_priv, password)
    
    try:
        db.execute("INSERT INTO users(username,password_hash,public_key,private_key_enc,online) VALUES(?,?,?,?,0)",
                  (username, SHA256.new(password.encode()).hexdigest(), rsa_pub, priv_enc))
        db.commit()
    except:
        return "Username taken"
    return redirect('/')

@app.route('/logout')
def logout():
    if 'user_id' in session:
        db = get_db()
        db.execute("UPDATE users SET online=0 WHERE id=?", (session['user_id'],))
        db.commit()
    session.clear()
    return redirect('/')

# --- DASHBOARD & REQUEST LOGIC ---
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session: return redirect('/')
    db = get_db()
    my_id = session['user_id']
    
    # Get all other users
    users = db.execute("SELECT id, username, online FROM users WHERE id!=?", (my_id,)).fetchall()
    
    # Get my sent requests
    sent_reqs = db.execute("SELECT receiver_id, status FROM chat_requests WHERE sender_id=?", (my_id,)).fetchall()
    sent_map = {row['receiver_id']: row['status'] for row in sent_reqs}
    
    # Get my received requests (pending only)
    received_reqs = db.execute("""
        SELECT r.id, u.username, r.status 
        FROM chat_requests r 
        JOIN users u ON r.sender_id = u.id 
        WHERE r.receiver_id=? AND r.status='pending'
    """, (my_id,)).fetchall()
    
    # Get Accepted Friends (Active Chats)
    friends = db.execute("""
        SELECT u.id, u.username, u.online 
        FROM users u
        JOIN chat_requests r ON (u.id = r.sender_id OR u.id = r.receiver_id)
        WHERE (r.sender_id=? OR r.receiver_id=?) AND r.status='accepted' AND u.id != ?
    """, (my_id, my_id, my_id)).fetchall()

    return render_template('dashboard.html', 
                           all_users=users, 
                           sent_map=sent_map, 
                           incoming_requests=received_reqs,
                           friends=friends,
                           my_username=session['username'])

@app.route('/send_request/<int:receiver_id>')
def send_request(receiver_id):
    if 'user_id' not in session: return jsonify({'error': 'auth'})
    db = get_db()
    try:
        db.execute("INSERT INTO chat_requests(sender_id, receiver_id, timestamp) VALUES(?,?,?)",
                   (session['user_id'], receiver_id, datetime.datetime.now()))
        db.commit()
    except:
        pass # Already exists
    return redirect('/dashboard')

@app.route('/accept_request/<int:req_id>')
def accept_request(req_id):
    if 'user_id' not in session: return jsonify({'error': 'auth'})
    db = get_db()
    db.execute("UPDATE chat_requests SET status='accepted' WHERE id=? AND receiver_id=?", 
               (req_id, session['user_id']))
    db.commit()
    return redirect('/dashboard')

# --- MESSAGING & HYBRID CRYPTO ---
@app.route('/send_message', methods=['POST'])
def send_message():
    if 'user_id' not in session: return jsonify({"status": "error"})
    db = get_db()
    sender_id = session['user_id']
    receiver_id = request.form['receiver_id']
    message = request.form['message']

    # 1. Fetch Receiver's Public Key
    receiver = db.execute("SELECT public_key FROM users WHERE id=?", (receiver_id,)).fetchone()
    if not receiver: return jsonify({"status": "User not found"})
    
    # 2. HYBRID ENCRYPTION PROTOCOL
    # A. Generate a random AES Session Key (32 bytes)
    session_key = get_random_bytes(32) 
    
    # B. Encrypt Message with Session Key (AES-GCM)
    ciphertext, nonce, tag = aes_encrypt(message, session_key)
    
    # C. Encrypt Session Key with RSA (Classical Layer) - So receiver can open it
    enc_session_key = rsa_encrypt_session_key(session_key, receiver['public_key'])
    
    # D. Simulate Kyber Encapsulation (Quantum Layer)
    # In a real app, this would use liboqs to encapsulate the session key
    pqc_capsule = base64.b64encode(get_random_bytes(32)).decode() 

    # 3. Store in DB
    db.execute("""
        INSERT INTO messages(sender_id, receiver_id, ciphertext, iv, encrypted_session_key, pqc_capsule, timestamp)
        VALUES(?,?,?,?,?,?,?)
    """, (sender_id, receiver_id, ciphertext, nonce, enc_session_key, pqc_capsule, datetime.datetime.now()))
    db.commit()
    
    return jsonify({"status": "sent"})

@app.route('/fetch_messages/<int:partner_id>')
def fetch_messages_route(partner_id):
    if 'user_id' not in session: return jsonify([])
    db = get_db()
    my_id = session['user_id']
    
    # Fetch raw encrypted messages
    raw_msgs = db.execute("""
        SELECT * FROM messages 
        WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?)
        ORDER BY timestamp
    """, (my_id, partner_id, partner_id, my_id)).fetchall()
    
    decrypted_msgs = []
    
    # Get My Private Key
    me = db.execute("SELECT private_key_enc FROM users WHERE id=?", (my_id,)).fetchone()
    my_priv_key_pem = decrypt_private_key(me['private_key_enc'], session['temp_pwd'])
    
    for m in raw_msgs:
        try:
            msg_obj = dict(m)
            # If I am the sender, I can't decrypt it strictly speaking unless I stored my own copy 
            # (In this simple prototype, we only show decrypted if *I* am the receiver, 
            # OR we just show "Sent Encrypted" for my own messages to simplify)
            
            if m['sender_id'] == my_id:
                msg_obj['text'] = "(Encrypted Message Sent)" # Simplified for prototype
                msg_obj['is_me'] = True
            else:
                # I am the receiver: Decrypt!
                # 1. Decrypt Session Key using RSA
                session_key = rsa_decrypt_session_key(m['encrypted_session_key'], my_priv_key_pem)
                # 2. Decrypt Message using AES
                plaintext = aes_decrypt(m['ciphertext'], m['iv'], session_key)
                msg_obj['text'] = plaintext
                msg_obj['is_me'] = False
                
            decrypted_msgs.append(msg_obj)
        except Exception as e:
            print("Decryption Error:", e)
            
    return jsonify(decrypted_msgs)

if __name__ == '__main__':
    app.run(debug=True)