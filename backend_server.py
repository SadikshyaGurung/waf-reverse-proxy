from flask import Flask, request

app = Flask(__name__)

@app.route('/')
def home():
    user = request.args.get('name', 'Guest')
    return f"<h1>Welcome to the Secure Backend, {user}!</h1>"

@app.route('/login', methods=['POST'])
def login():
    return "<h1>Login Successful (Backend reached)</h1>"

if __name__ == '__main__':
    # Runs the actual app internally on Port 8000
    print("[*] Starting backend application on port 8000...")
    app.run(port=8000)