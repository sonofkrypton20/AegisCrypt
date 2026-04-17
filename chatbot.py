import requests
import json
import os

# Securely load your Groq API Key from environment variables
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "PASTE_YOUR_KEY_HERE")
GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"

def send_message_to_groq(user_message):
    if GROQ_API_KEY == "PASTE_YOUR_KEY_HERE":
        return "Chatbot Error: Please provide a valid Groam API Key via environment variable GROQ_API_KEY."

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type": "application/json"
    }

    payload = {
        "model": "llama-3.3-70b-versatile",
        "messages": [
            {
                "role": "system",
                "content": "You are a specialized AI assistant for the AegisCrypt Cyber Threat Monitoring System. You can explain network security concepts, identify common threats, and provide advice on strengthening network defenses. Always maintain a professional and informative tone while keeping your answers concise."
            },
            {
                "role": "user",
                "content": user_message
            }
        ]
    }

    try:
        response = requests.post(GROQ_API_URL, headers=headers, data=json.dumps(payload))
        if response.status_code != 200:
            return f"AI Error ({response.status_code}): {response.text}"
        response.raise_for_status()
        result = response.json()
        return result['choices'][0]['message']['content']
    except Exception as e:
        return f"Error communicating with AI: {str(e)}"
