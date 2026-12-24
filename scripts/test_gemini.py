
import os
import time
from dotenv import load_dotenv
from google import genai

load_dotenv(override=True)

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    print("API key not found!")
    exit()

client = genai.Client(
    api_key=api_key,
    http_options={"timeout": 30000}
)

import os
import time
from dotenv import load_dotenv
from google import genai

load_dotenv(override=True)

api_key = os.getenv("GEMINI_API_KEY")
if not api_key:
    print("API key not found in .env!")
    exit()

client = genai.Client(api_key=api_key, http_options={"timeout": 30000})

print("=" * 60)
print("1. Querying Google for ALL available models on your account...")
print("=" * 60)

available_models = []
try:
    for m in client.models.list():
        m_name = getattr(m, "name", "") or ""
        clean = m_name.replace("models/", "")
        actions = getattr(m, "supported_actions", []) or []
        # Check if model can generate content
        is_gen = any("generateContent" in str(a) or "generate_content" in str(a) for a in actions) or not actions
        if clean and is_gen:
            available_models.append(clean)
            print(f"  • {clean}")
except Exception as e:
    print(f"Error querying model list: {e}")

if not available_models:
    available_models = [
        "gemini-3.8-flash",
        "gemini-3.7-flash",
        "gemini-3.6-flash",
        "gemini-3.5-flash",
        "gemini-3.1-flash-lite",
        "gemini-3.8-pro"
    ]

print("\n" + "=" * 60)
print(f"2. Testing {len(available_models)} models for live response...")
print("=" * 60)

working_model = None

for model in available_models:
    print(f"Testing model: {model}...", flush=True)
    try:
        response = client.models.generate_content(
            model=model,
            contents="Say exactly: OK"
        )
        if response and response.text:
            print(f"\n🎉 SUCCESS with model: {model}!")
            print(f"AI Response: {response.text.strip()}")
            working_model = model
            break
    except Exception as e:
        err = str(e)
        if "503" in err or "high demand" in err:
            print("  -> Busy (503). Retrying in 1s...")
            time.sleep(1)
            try:
                # Quick second attempt
                response = client.models.generate_content(model=model, contents="Say: OK")
                if response and response.text:
                    print(f"\n🎉 SUCCESS with model: {model} (on retry)!")
                    working_model = model
                    break
            except Exception:
                print("  -> Still busy. Trying next model...")
        else:
            print(f"  -> Error: {err[:60]}...")
    time.sleep(1)

if working_model:
    print("\n" + "=" * 60)
    print(f"✅ WORKING MODEL FOUND: {working_model}")
    env_path = os.path.join(os.path.dirname(__file__), ".env")
    with open(env_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    with open(env_path, "w", encoding="utf-8") as f:
        for line in lines:
            if line.startswith("GEMINI_MODEL="):
                f.write(f"GEMINI_MODEL={working_model}\n")
            else:
                f.write(line)
    print(f"✅ Automatically updated .env with GEMINI_MODEL={working_model}!")
    print("=" * 60)
else:
    print("\n⚠️ Google's servers for this API key tier are experiencing high demand right now.")
    print("Wait 1-2 minutes and re-run python test_gemini.py")
