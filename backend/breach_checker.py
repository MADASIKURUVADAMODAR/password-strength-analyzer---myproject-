COMMON_BLACKLIST = ["password", "password123", "admin", "admin123", "welcome", "qwerty", "letmein"]
DICTIONARY_WORDS = ["pass", "word", "user", "admin", "test", "root"]

def check_compromised_status(password: str) -> tuple[bool, bool]:
    """
    Evaluates token against common lists and partial dictionary variants.
    Returns: (is_common, contains_dict_word)
    """
    password_lower = password.lower()
    is_common = password_lower in COMMON_BLACKLIST
    contains_dict_word = any(word in password_lower for word in DICTIONARY_WORDS)
    return is_common, contains_dict_word