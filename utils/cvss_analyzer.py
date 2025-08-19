def analyze_vector(vector_string):
    """Parse CVSS vector string"""
    metrics = {
        "AV": "Attack Vector",
        "AC": "Attack Complexity",
        "PR": "Privileges Required"
    }
    return {metrics[k]: v for k, v in 
            [part.split(':') for part in vector_string.split('/')[1:]]}