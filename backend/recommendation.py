def generate_mitigation_advisories(metrics: dict) -> list[str]:
    """Evaluates Boolean rule criteria states to output structural feedback text blocks."""
    recommendations = []
    
    if metrics["pass_len"] < 12:
        recommendations.append("Increase length to at least 12 characters to maximize brute-force resistance.")
    if not (metrics["has_upper"] and metrics["has_lower"]):
        recommendations.append("Blend uppercase and lowercase characters to widen parameter sets.")
    if not metrics["has_digit"]:
        recommendations.append("Integrate numeric values ([0-9]) within internal token clusters.")
    if not metrics["has_symbol"]:
        recommendations.append("Deploy non-alphanumeric special characters (e.g., $, !, @) to escalate entropy.")
    if metrics["is_common"]:
        recommendations.append("CRITICAL RISK: Token is highly compromised. Re-architect via unique phrases.")
    if metrics["is_seq_alpha"] or metrics["is_seq_num"] or metrics["is_keyboard"]:
        recommendations.append("Purge alphabetical sequences, consecutive numbers, and spatial keyboard patterns.")
    if metrics["contains_dict_word"] and not metrics["is_common"]:
        recommendations.append("Avoid standard plain or partial dictionary words; consider abstract sentence tokens instead.")

    return recommendations if recommendations else ["Excellent password."]