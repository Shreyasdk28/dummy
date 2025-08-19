from thefuzz import fuzz

def fuzzy_cpe_match(software_list):
    """Fuzzy match software names to CPE format"""
    matches = []
    for name, version in software_list:
        # This would compare against known CPE patterns
        matches.append({
            "software": f"{name}:{version}",
            "cpe_match": f"cpe:2.3:a:*:{name.lower().replace(' ', '_')}:{version}:*:*:*:*:*:*:*",
            "confidence": fuzz.ratio(name, "nginx")  # Example
        })
    return matches