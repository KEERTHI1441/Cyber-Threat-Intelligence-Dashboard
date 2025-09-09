import os, requests
from dotenv import load_dotenv
load_dotenv()
KEY = os.getenv('VT_KEY')
# NOTE: VirusTotal has multiple endpoints; this is a simple example for URLs/IPs/domains
API = 'https://www.virustotal.com/api/v3/ip_addresses/{}'

def check(ioc):
    if not KEY:
        return {'error': 'VT_KEY not set'}
    headers = {'x-apikey': KEY}
    r = requests.get(API.format(ioc), headers=headers, timeout=15)
    if r.status_code == 404:
        return {'provider': 'virustotal', 'score': 0, 'raw': None}
    r.raise_for_status()
    data = r.json()
    # naive scoring: count malicious engine detections if present
    # different VT endpoints return different schemas; adjust per type
    score = 0
    try:
        attributes = data.get('data', {}).get('attributes', {})
        last_analysis = attributes.get('last_analysis_stats', {})
        # sum of malicious + suspicious as a small heuristic
        score = last_analysis.get('malicious', 0) * 20 + last_analysis.get('suspicious', 0) * 10
        score = min(score, 100)
    except Exception:
        score = 0
    return {'provider': 'virustotal', 'score': int(score), 'raw': data}
