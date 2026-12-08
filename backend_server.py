from flask import Flask, request, jsonify
from markupsafe import escape

app = Flask(__name__)

@app.route('/')
def home():
    user = request.args.get('name', 'Guest')
    return f"<h1>Welcome to the Secure Backend,  {escape(user)}!</h1>"

@app.route('/profile/<int:user_id>', methods=['PATCH'])
def update_profile(user_id):
    data = request.get_json(silent=True) or {}

    return jsonify({
        "message": "PATCH request received",
        "user_id": user_id,
        "updated_fields": list(data.keys())
    })

@app.route('/profile/<int:user_id>', methods=['DELETE'])
def delete_profile(user_id):
    return jsonify({
        "message": "DELETE request received",
        "user_id": user_id
    })
@app.route('/profile/<int:user_id>', methods=['PUT'])
def replace_profile(user_id):
    data = request.get_json(silent=True) or {}

    return jsonify({
        "message": "PUT request received",
        "user_id": user_id,
        "received_data": data
    })

@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username', 'Guest')

    return f"<h1>Request received for {escape(username)}</h1>"
if __name__ == '__main__':
    # Runs the actual app internally on Port 8000
    print("[*] Starting backend application on port 8000...")
    app.run(port=8000)