import re
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Internal Domain Imports
from analyzer import calculate_pool_entropy, check_sequential_pattern, check_keyboard_patterns
from breach_checker import check_compromised_status
from recommendation import generate_mitigation_advisories

app = FastAPI(title="VaultTech Cryptographic Intelligence Engine")

# ==========================================================================
# CORS MIDDLEWARE CONFIGURATION
# ==========================================================================
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Adjust this to precise UI domains for live environments
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class PasswordRequest(BaseModel):
    password: str

# ==========================================================================
# CENTRAL ROUTING ANALYSIS PIPELINE
# ==========================================================================
@app.post("/analyze")
async def analyze_password(payload: PasswordRequest):
    password = payload.password
    if not password:
        raise HTTPException(status_code=400, detail="Empty payload buffer parsed.")

    # 1. Structural Metric Processing
    pass_len = len(password)
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))
    
    unique_chars = len(set(password))
    has_repeated = unique_chars < pass_len

    # 2. Pattern Matching Invocations
    is_seq_alpha = check_sequential_pattern(password, "abcdefghijklmnopqrstuvwxyz")
    is_seq_num = check_sequential_pattern(password, "0123456789")
    is_keyboard = check_keyboard_patterns(password)
    is_common, contains_dict_word = check_compromised_status(password)

    # 3. Dynamic Score Matrix Allocation Framework
    score = 0
    if pass_len >= 16: score += 30
    elif pass_len >= 12: score += 20
    elif pass_len >= 8: score += 10

    if has_upper: score += 10
    if has_lower: score += 10
    if has_digit: score += 10
    if has_symbol: score += 10

    if unique_chars >= (pass_len * 0.7): score += 20
    elif unique_chars >= (pass_len * 0.4): score += 10

    if is_common: score -= 50
    if is_seq_alpha or is_seq_num: score -= 15
    if is_keyboard: score -= 10
    
    score = max(0, min(100, score))

    # 4. Compiling Mitigation Advisory Reports
    recommendations = generate_mitigation_advisories({
        "pass_len": pass_len, "has_upper": has_upper, "has_lower": has_lower,
        "has_digit": has_digit, "has_symbol": has_symbol, "is_common": is_common,
        "is_seq_alpha": is_seq_alpha, "is_seq_num": is_seq_num, "is_keyboard": is_keyboard,
        "contains_dict_word": contains_dict_word
    })

    # 5. Cryptographic Keyspace & Threat Layer Formulations
    entropy = calculate_pool_entropy(password)
    
    if score < 30:
        crack_time, strength_str = "Instantaneous (Milliseconds)", "Vulnerable Core Definition"
    elif score < 60:
        crack_time, strength_str = "Minutes to Hours", "Weak"
    elif score < 80:
        crack_time, strength_str = "Days to Months", "Moderate Production Resiliency"
    else:
        crack_time, strength_str = "Centuries to Infinite", "Hardened Shell Guard"

    # 6. Synchronized Interface Response Payload Handshake
    return {
        "status": "success",
        "analysis": {
            "score": score,
            "entropy": entropy,
            "crack_time": crack_time,
            "strength": strength_str,
            "checks": {
                "length": pass_len >= 12,
                "uppercase": has_upper,
                "lowercase": has_lower,
                "number": has_digit,
                "symbol": has_symbol,
                "repeated": not has_repeated,
                "common": not is_common
            },
            "heuristics": {
                "dictionary_word": contains_dict_word,
                "sequential_alphabet": is_seq_alpha,
                "sequential_number": is_seq_num,
                "keyboard_pattern": is_keyboard
            }
        },
        "recommendations": recommendations
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)