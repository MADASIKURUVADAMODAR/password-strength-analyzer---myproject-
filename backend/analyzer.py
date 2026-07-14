import math
import re

def calculate_pool_entropy(password: str) -> float:
    """
    Calculates pool-based cryptographic entropy: E = L * log2(R)
    Provides an accurate measurement of brute-force keyspace boundaries.
    """
    if not password:
        return 0.0
    
    pool_size = 0
    if re.search(r"[a-z]", password): pool_size += 26
    if re.search(r"[A-Z]", password): pool_size += 26
    if re.search(r"[0-9]", password): pool_size += 10
    if re.search(r"[^A-Za-z0-9]", password): pool_size += 33 # Common special symbol set size
    
    if pool_size == 0:
        return 0.0
        
    entropy = len(password) * math.log2(pool_size)
    return round(entropy, 2)

def check_sequential_pattern(password: str, sequence_source: str, chunk_size: int = 3) -> bool:
    """Scans for predictable sequential strings (e.g., 'abc', '123') inside the token."""
    password_lower = password.lower()
    for i in range(len(sequence_source) - chunk_size + 1):
        sub_seq = sequence_source[i:i+chunk_size]
        if sub_seq in password_lower:
            return True
    return False

def check_keyboard_patterns(password: str) -> bool:
    """Scans for horizontal spatial paths across standard keyboard row sequences."""
    rows = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]
    password_lower = password.lower()
    for row in rows:
        for i in range(len(row) - 2):
            if row[i:i+3] in password_lower or row[i:i+3][::-1] in password_lower:
                return True
    return False