from flask import Flask, request
import json

app = Flask(__name__)

import sys
sys.stdout.reconfigure(encoding='utf-8')

@app.route('/webhook', methods=['POST'])
def webhook():
    data = request.json
    print("\n" + "="*50)
    print("[EXTERNAL ALERT RECEIVED AT WEBHOOK]")
    print("="*50)
    print(data.get("text", "No text provided"))
    print("="*50 + "\n")
    return {"status": "ok"}, 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
