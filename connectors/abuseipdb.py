import os, requests
from dotenv import load_dotenv
load_dotenv()
KEY = os.getenv('ABUSEIPDB_KEY')
API = 'https://api.abuseipdb.com/api/v2/check'

def check(ioc):
    """Check an IP or domain in AbuseIPDB. Returns a normalized dict.
    Note: AbuseIPDB focuses on IP addresses. For domains, you'll need other feeds.
    """
    if not KEY:
        return {'error': 'ABUSEIPDB_KEY not set'}
    params = {'ipAddress': ioc, 'maxAgeInDays': 90}
    headers = {'Key': KEY, 'Accept': 'application/json'}
    r = requests.get(API, params=params, headers=headers, timeout=15)
    r.raise_for_status()
    data = r.json().get('data', {})
    confidence = int(data.get('abuseConfidenceScore', 0))
    return {'provider': 'abuseipdb', 'score': confidence, 'raw': data}
