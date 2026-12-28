from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

app = Flask(__name__)
CORS(app)  # Allows Discord's Electron app to talk to localhost


def serve_file(file_path):
    """Helper function to read and return any JS file."""
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            content = file.read()
        return content, 200, {'Content-Type': 'application/javascript'}
    except FileNotFoundError:
        return "File not found", 404

# 1. Serve the main bridge script to Discord
# @app.route('/widget.js', methods=['GET'])
# def serve_bridge_script():
#     # script_content =  """"""
#     file_path = './b-lw3.js'
#     with open(file_path, 'r', encoding='utf-8') as file:
#         script_content = file.read()
#     return script_content, 200, {'Content-Type': 'application/javascript'}


# @app.route('/widget.js', methods=['GET'])
# def serve_widget():
#     return serve_js_file('./b-lw3.js')

# @app.route('/tracker.js', methods=['GET'])
# def serve_tracker():
#     return serve_js_file('./b-fs.js')

@app.route('/js/<path:filename>', methods=['GET'])
def serve_script(filename):
    return send_from_directory('./', filename)

# 2. Handle incoming messages from the Discord UI panel
@app.route('/api/message', methods=['POST'])
def handle_message():
    data = request.json
    user_message = data.get('content', '')
    
    print(f"[Received from Discord UI]: {user_message}")
    
    # Do whatever you want with Python here (run local scripts, LLMs, home automation, etc.)
    b_reply = f"Echo from Python server: {user_message[::-1]}" # Example: reverses the string
    
    return jsonify({"status": "success", "reply": b_reply})

if __name__ == '__main__':
    print("Server running on http://127.0.0.1:3000")
    app.run(host='0.0.0.0', port=3000)