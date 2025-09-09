# import os
# from flask import Flask, render_template, request, redirect, url_for, jsonify
# from dotenv import load_dotenv
# from pymongo import MongoClient
# from connectors import abuseipdb, virustotal
# from datetime import datetime

# load_dotenv()
# MONGO_URI = os.getenv('MONGODB_URI', 'mongodb://localhost:27017/cti')
# client = MongoClient(MONGO_URI)
# db = client.get_default_database()

# app = Flask(__name__)
# app.secret_key = os.getenv('FLASK_SECRET', 'change_me')

# @app.route('/')
# def index():
#     # Summary KPIs
#     total_iocs = db.iocs.count_documents({})
#     high = db.iocs.count_documents({'score': {'$gte': 80}})
#     recent = list(db.iocs.find().sort('last_seen', -1).limit(10))
#     return render_template('index.html', total=total_iocs, high=high, recent=recent)

# @app.route('/lookup', methods=['GET', 'POST'])
# def lookup():
#     if request.method == 'POST':
#         ioc = request.form.get('ioc', '').strip()
#         if not ioc:
#             return redirect(url_for('index'))
#         # Basic type detection
#         ioc_type = 'ip' if ioc.replace('.', '').isdigit() else 'domain'
#         # Call connectors (they return normalized dicts)
#         results = {}
#         try:
#             a = abuseipdb.check(ioc) if os.getenv('ABUSEIPDB_KEY') else {'error': 'No API key (ABUSEIPDB)'}
#         except Exception as e:
#             a = {'error': str(e)}
#         try:
#             v = virustotal.check(ioc) if os.getenv('VT_KEY') else {'error': 'No API key (VT)'}
#         except Exception as e:
#             v = {'error': str(e)}
#         # Simple score aggregation (stub logic)
#         score = 0
#         sources = []
#         for src in (a, v):
#             if isinstance(src, dict) and src.get('score') is not None:
#                 sources.append(src)
#                 score = max(score, src['score'])
#         now = datetime.utcnow()
#         doc = {
#             'type': ioc_type,
#             'value': ioc,
#             'score': int(score),
#             'sources': sources,
#             'first_seen': now,
#             'last_seen': now
#         }
#         db.iocs.update_one({'type': ioc_type, 'value': ioc}, {'$set': doc}, upsert=True)
#         return render_template('lookup.html', ioc=ioc, results={'abuseipdb': a, 'virustotal': v, 'score': score})
#     return render_template('lookup.html', ioc=None)

# @app.route('/api/iocs')
# def api_iocs():
#     # simple API endpoint for frontend tables
#     cursor = db.iocs.find().sort('last_seen', -1).limit(200)
#     out = []
#     for d in cursor:
#         d['_id'] = str(d.get('_id'))
#         out.append(d)
#     return jsonify(out)

# if __name__ == '__main__':
#     app.run(host='0.0.0.0', port=8000, debug=True)




import os
import re
from flask import Flask, render_template, request, redirect, url_for, jsonify
from dotenv import load_dotenv
from pymongo import MongoClient
from connectors import abuseipdb, virustotal
from datetime import datetime

load_dotenv()
MONGO_URI = os.getenv('MONGODB_URI', 'mongodb://localhost:27017/cti')
client = MongoClient(MONGO_URI)
db = client.get_default_database()

app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET', 'change_me')

# -----------------------------
# Helper: check if value is IPv4
# -----------------------------
def is_ip(ioc: str) -> bool:
    ipv4_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    return re.match(ipv4_pattern, ioc) is not None

@app.route('/')
def index():
    # Summary KPIs
    total_iocs = db.iocs.count_documents({})
    high = db.iocs.count_documents({'score': {'$gte': 80}})
    recent = list(db.iocs.find().sort('last_seen', -1).limit(10))
    return render_template('index.html', total=total_iocs, high=high, recent=recent)

@app.route('/lookup', methods=['GET', 'POST'])
def lookup():
    if request.method == 'POST':
        ioc = request.form.get('ioc', '').strip()
        if not ioc:
            return redirect(url_for('index'))

        # Determine type
        if is_ip(ioc):
            ioc_type = "ip"
        else:
            ioc_type = "domain"

        # Call connectors
        results = {}
        try:
            if is_ip(ioc) and os.getenv('ABUSEIPDB_KEY'):
                a = abuseipdb.check(ioc)
            elif is_ip(ioc):
                a = {'error': 'No API key (ABUSEIPDB)'}
            else:
                a = {'info': 'Not an IP, skipped AbuseIPDB'}
        except Exception as e:
            a = {'error': str(e)}

        try:
            v = virustotal.check(ioc) if os.getenv('VT_KEY') else {'error': 'No API key (VT)'}
        except Exception as e:
            v = {'error': str(e)}

        # Simple score aggregation (take max)
        score = 0
        sources = []
        for src in (a, v):
            if isinstance(src, dict) and src.get('score') is not None:
                sources.append(src)
                score = max(score, src['score'])

        now = datetime.utcnow()
        doc = {
            'type': ioc_type,
            'value': ioc,
            'score': int(score),
            'sources': sources,
            'first_seen': now,
            'last_seen': now
        }
        db.iocs.update_one({'type': ioc_type, 'value': ioc}, {'$set': doc}, upsert=True)

        return render_template('lookup.html', ioc=ioc, results={'abuseipdb': a, 'virustotal': v, 'score': score})

    return render_template('lookup.html', ioc=None)

@app.route('/api/iocs')
def api_iocs():
    # simple API endpoint for frontend tables
    cursor = db.iocs.find().sort('last_seen', -1).limit(200)
    out = []
    for d in cursor:
        d['_id'] = str(d.get('_id'))
        out.append(d)
    return jsonify(out)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000, debug=True)
